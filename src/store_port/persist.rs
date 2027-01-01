//! The adapter from the store port to the real storage engine
//! (`ciris_persist`). This is the ONLY file in the library that names a
//! `ciris_persist` type.
//!
//! The engine's calls are already `async`, so nothing here blocks the
//! executor and nothing needs `spawn_blocking`.
//!
//! What the engine answers at the pin, and what it does not:
//!
//! | Port verb | Engine call |
//! |---|---|
//! | `put` | `Engine::put_edition2_statement` |
//! | `apply` | `Engine::apply_replicated_statement_from` |
//! | `get`, `has` | `FederationDirectory::edition2_statement` |
//! | `get_for_peer` | `Engine::statement_for_peer_by_statement` |
//! | `statements_of` | `FederationDirectory::edition2_voices` |
//! | `since` | `FederationDirectory::edition2_statements_since` |
//! | `held_reason` | `ask::admit::lacks` (the rows its refs name that are not held), then `Engine::edition2_held_reason`; a statement held on a key is `waits_on_key_covering_record` or `waits_on_key_proof` |
//! | `id_of` | `receipts::statement_id_of` and `RowId::of_statement` (pure) |
//! | `blob_plan`, `plan_chunks` | `ask::blobs::file_row_of`; a chunked file's from `Engine::file_plan` and `Engine::file_chunks` (the stored and the plaintext lengths, which differ for a private room's file); no file row: `ask::rows::load_row` tells a row not held (a wait) from a held row that is not a file (`blob_row_not_a_file`, final) |
//! | `has_blobs` | `ask::blobs::has`; a chunk or manifest is held only at its place (`Engine::file_blobs_of`, `Engine::file_holdings`) |
//! | `may_serve_blob` | `ask::blobs::may_serve` (asked every time, never cached; `Undecided` is a wait by a fixed token) (a row not held is the store's own `Waiting`; a withdrawn file's bytes are cut by the store when the withdraw is admitted); a chunked file's: `ask::audience::may_receive`, then the length by `Engine::blob_len` (no body is read) |
//! | `get_blob` | `ask::blobs::get`; a chunked file's manifest with its head (`Engine::file_manifest`, `Engine::file_head`) |
//! | `may_offer_blob`, `may_receive_blob` | `ask::blobs::may_offer_blob` / `may_receive_blob`; a chunked file's blob (found by `Engine::file_blobs_of`, read from the store on every call) by `Engine::may_offer_file_blob` / `may_receive_file_blob` |
//! | `adopt_blobs` | `Engine::put_file_bytes`; a chunked file's manifest by `Engine::put_file_manifest`, each chunk at every position its manifest names by `Engine::put_file_chunk` |
//! | `holders_of` | `Engine::file_holders` (node keys with a `here` in force for the file's root object, this node left out, at most 64; no manifest yet, a row not held and bytes in the row are waits) |
//! | `owed_blobs` | `Engine::owed_files` with the wire's size bound (a work list; each pull is still gated) |
//! | `received_by` | `Engine::file_received_by` (node keys with a `here` in force for every stored object of the file) |
//! | `read_plain` | `may_serve`, then `get`, for a PUBLIC inline file; a sealed file is the final refusal `blob_sealed_not_plain`, never its sealed bytes |
//! | `begin_blob`, `write_part`, `finish_blob`, `abort_blob` | one-shot: parts are assembled in memory under the backend's `inline_bytes_cap` (bounded in size, parts and open writers); `finish_blob` hands the whole to `Engine::park_file_bytes`, and the store keeps it when a file row naming its digest is admitted through either put (a full park is a wait, `blob_park_full`; over the cap is `blob_over_inline_cap`); inline files only |
//! | `may_show_address`, `audience` | not built at this pin: `Unavailable` |
//!
//! Row ids the engine does not hand back beside a statement are computed by
//! the engine's own pure function `RowId::of_statement` from the statement's
//! bytes. A statement that is not a row statement (an object voice) has no
//! row id, so a verb that must return one answers `Unavailable` for it
//! rather than invent one.
//!
//! How a refusal is told from a wait: an `Err` from the engine is
//! `Waiting { on: Other(token) }` for an engine wait, else `Refused`, named by its stable token
//! (`Error::kind()`, or the `malformed_row` reason for a malformed row). A
//! storage failure (`Backend`, `PoolExhausted`) or an unsupported op is a
//! `PortError::Unavailable`, not a refusal.

use std::collections::{BTreeSet, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crate::rooms::store::{RoomStateStore, StoreFault};
use async_trait::async_trait;
use ciris_persist::ask::accord::{accord_set, AccordError, AccordKind, AccordSet};
use ciris_persist::ask::admit::identity_types_of;
use ciris_persist::ask::audience::{
    may_receive as engine_may_receive, may_receive_in, AudienceContext, AudienceError,
    MayReceive as EngineMayReceive,
};
use ciris_persist::ask::hello::{route_admission_set, AdmissionSet, HelloError};
use ciris_persist::ask::reads::{
    feed_item, may_show_address as engine_may_show_address, node_routes_changed_since,
    FeedClass as EngineFeedClass, NodesAt, ReadError, RouteAnswer as EngineRoute, ShowError,
};
use ciris_persist::ask::root::ReaderAcks;
use ciris_persist::ask::route::{
    route_of as engine_route_of, NodeRoute as EngineNodeRoute, RouteChange,
};
use ciris_persist::ask::route_read::{nodes_at, route_of_node, RouteReadError};
use ciris_persist::encrypted_kv::{EncryptedKVStore, KVError, XChaChaKvStore};
use ciris_persist::engine::Engine;
use ciris_persist::federation::edition2::genesis::{
    baked_statements, check_genesis_offer, reader_anchor, Anchor, PlacedSeat, BAKED_BUNDLES,
};
use ciris_persist::federation::edition2::ingest::{ReplicatedStatementOutcome, StatementOutcome};
use ciris_persist::federation::edition2::names::RowId as EngineRowId;
use ciris_persist::federation::edition2::receipts::statement_id_of;
use ciris_persist::federation::edition2::store::{ServedStatement, StatementCursor};
use ciris_persist::federation::types::identity_type;
use ciris_persist::federation::{Error as EngineError, FederationDirectory};

use super::{
    AccordItem as PortAccordItem, AccordSet as PortAccordSet, AdoptItem, AdoptOutcome,
    AnchorOutcome, AnswersFor, Audience, BlobId, BlobWriter, BootstrapHint, BootstrapHints,
    BootstrapKind, ChunkEntry, ConcludedGrant, ContactCode, ContactKind, Cursor, DialHint,
    DialHints, EarlierGrant, FeedItem, Holders, MayReceive, MayServe, MayShow, NodeAtAnswer,
    NodeRoute, NodeStanding, ObjectId, OwnerOutcome, Page, PeerRef, PersonPage, PersonRowOut,
    PersonWork, PlanStep, PortError, Published, PutOutcome, ReadAnswer, RefusalName, Refuses,
    RoomMember, RoomVoices, RouteAnswer, RouteWait, RowId, SetKept, Statement, StatementId,
    StorePort, TransitKey, Unreached, VoiceKey, VoiceKeys, WaitKind, WriteOutcome,
};

use ciris_persist::federation::edition2::contact as engine_contact;
use ciris_persist::federation::edition2::contact::{
    ContactKind as EngineContactKind, DialHint as EngineDialHint, DialHints as EngineDialHints,
    KernelOwner,
};
use ciris_verify_core::edition2::fedcode::{Endpoint, FedCodeE2, Kind as FedKind};

/// The code, decoded: its bytes are the displayed or QR text.
fn decode_contact_code(code: &ContactCode) -> Result<FedCodeE2, PortError> {
    let text = std::str::from_utf8(&code.0)
        .map_err(|_| PortError::Corrupt("contact code is not text".to_owned()))?;
    FedCodeE2::decode(text).map_err(|e| PortError::Corrupt(format!("contact code: {}", e.token())))
}

/// The nodes a code reaches: a node code's own, a user code's embedded ones.
fn contact_nodes(c: &FedCodeE2) -> Vec<([u8; 32], Endpoint)> {
    match (&c.endpoint, c.kind) {
        (Some(e), FedKind::Node) => vec![(c.kid, e.clone())],
        _ => c
            .nodes
            .iter()
            .map(|n| (n.kid, n.endpoint.clone()))
            .collect(),
    }
}

/// A failed record: a refusal by name is the code's fault, anything else the store's.
fn contact_port_error(e: &EngineError) -> PortError {
    match e {
        EngineError::MalformedRow { reason, .. } => {
            PortError::Corrupt(format!("contact dial hints refused: {reason}"))
        }
        other => port_error(other),
    }
}

/// What the pre-seal door decided, as the port's outcome for the code's node.
fn anchor_outcome_of(a: &engine_contact::PreSealAdmission, node: PeerRef) -> AnchorOutcome {
    use ciris_persist::federation::edition2::ingest::{
        ReplicatedStatementOutcome, StatementOutcome,
    };
    for o in [&a.key_record, &a.route] {
        if let ReplicatedStatementOutcome::Refused { reason } = o {
            return AnchorOutcome::Refused {
                token: reason.as_str(),
            };
        }
    }
    let pending = |o: &ReplicatedStatementOutcome| {
        matches!(
            o,
            ReplicatedStatementOutcome::Admitted(StatementOutcome::Pending { .. })
                | ReplicatedStatementOutcome::Unchanged(StatementOutcome::Pending { .. })
        )
    };
    if pending(&a.route) {
        return AnchorOutcome::Waiting(WaitKind::Other(Arc::from("route_pending")));
    }
    AnchorOutcome::Anchored { peer: node }
}

/// The wait of an owner check whose binding is not all here, or not all proven.
fn owner_binding_incomplete() -> OwnerOutcome {
    OwnerOutcome::Waiting(WaitKind::Other(Arc::from("owner_binding_incomplete")))
}

/// What the owner door decided, by its own answer alone ([`PersistStore::owner_outcome`]).
fn owner_outcome_of(o: &engine_contact::ContactOwner) -> OwnerOutcome {
    use ciris_persist::federation::edition2::ingest::ReplicatedStatementOutcome;
    for out in &o.outcomes {
        if let ReplicatedStatementOutcome::Refused { reason } = out {
            return OwnerOutcome::Refused {
                token: reason.as_str(),
            };
        }
    }
    match &o.kernel_owner {
        KernelOwner::Waiting { .. } => owner_binding_incomplete(),
        _ => OwnerOutcome::Admitted {
            resolved: o.owner_resolved,
        },
    }
}

/// The most statements the engine serves in one page, less one, so a page
/// of that size can ask for one more and learn whether the feed goes on.
const PAGE_CAP: usize = 999;

/// The fixed token of an audience read the engine does not answer.
pub const AUDIENCE_UNDECIDED: &str = "audience_undecided";
/// The fixed token of an audience read that answers no: the peer node is
/// outside the row's audience, as itself and as its one live owner.
pub const AUDIENCE_NO: &str = "audience_not_in_audience";
/// The fixed token of an audience read that waits on rows.
pub const AUDIENCE_WAITING: &str = "audience_waiting_on_rows";
/// The fixed token of a statement the store does not hold.
pub const AUDIENCE_NOT_HELD: &str = "audience_statement_not_held";

/// What the admission set of a route came to.
enum Closure {
    Route(Box<NodeRoute>),
    Unusable,
    NoRoute,
    Contested(usize),
    Wait(RouteWait),
    TooLarge,
}

/// The fixed token of a route read that found the own route's admission set
/// over the hello bound (never truncated).
pub use super::ROUTE_ADMISSION_TOO_LARGE;

/// The fixed token of an own route whose set depends on rows this node
/// itself lacks.
pub const ROUTE_ADMISSION_LACKS: &str = "route_admission_set_lacks";

/// Map the engine's admission set to the port's route. A set whose `lacks`
/// is non-empty is the wait, never a half closure. A route row with no
/// transit key is unusable.
fn closure_of_set(r: &EngineNodeRoute, set: &AdmissionSet) -> Closure {
    if !set.lacks.is_empty() {
        return Closure::Wait(RouteWait {
            token: ROUTE_ADMISSION_LACKS,
            count: set.lacks.len(),
        });
    }
    let statements: Vec<Statement> = set
        .statements
        .iter()
        .map(|i| Statement {
            statement_id: StatementId(i.statement_id),
            row_id: RowId(i.row.0),
            bytes: Arc::from(&i.bytes[..]),
        })
        .collect();
    match port_route(r, statements) {
        Some(route) => Closure::Route(Box::new(route)),
        None => Closure::Unusable,
    }
}

/// Map the engine's refusal to build the set. No route, a contest, an
/// undecided answer and a carried-through wait keep their kind; too large is
/// its own answer; a failed read is a port error.
fn closure_of_hello_error(e: &HelloError) -> Result<Closure, PortError> {
    Ok(match e {
        HelloError::NoRoute => Closure::NoRoute,
        HelloError::Contested(rows) => Closure::Contested(rows.len()),
        HelloError::Undecided(_) => Closure::Wait(RouteWait {
            token: "undecided",
            count: 1,
        }),
        HelloError::TooLarge { .. } => Closure::TooLarge,
        HelloError::Route(re) => match route_wait_of(re) {
            Some(w) => Closure::Wait(w),
            None => return Err(route_read_error(re)),
        },
        HelloError::Directory(d) => return Err(port_error(d)),
        other => return Err(PortError::Corrupt(format!("route admission set: {other}"))),
    })
}

/// The fixed token of a route row that carries no transit key.
pub const ROUTE_NO_TRANSIT_KEY: &str = "route_no_transit_key";

/// The store port over a real engine.
pub struct PersistStore {
    engine: Arc<Engine>,
    anchor: Option<Anchor>,
    non_row_skipped: AtomicU64,
    route_contested: AtomicU64,
    route_unusable: AtomicU64,
    audience_waits: AtomicU64,
    audience_lacks: AtomicU64,
    cited_other: AtomicU64,
    hello_objects_named: AtomicU64,
    uncounted: AtomicU64,
    destination_ambiguous: AtomicU64,
    get_for_peer_unservable: AtomicU64,
    bootstrap_built_in: AtomicU64,
    bootstrap_no_bundle: AtomicU64,
    blobs: blobs::BlobState,
    commit_groups: mls::CommitGroups,
    packages: mls::Packages,
    /// The questions put to the engine that read every MLS row it holds, by name.
    #[cfg(test)]
    mls_asked: std::sync::Mutex<std::collections::BTreeMap<&'static str, u64>>,
    /// Statements whose content the engine is still storing.
    settling: settling::Settling,
    /// Content whose sender the engine could not judge yet.
    unjudged: unjudged::UnjudgedSets,
}

/// Counters the adapter keeps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PersistCounters {
    /// Feed statements skipped because they are not row statements (no row
    /// id). A skipped statement at the tail of what a caller has read is
    /// seen again, and counted again, on the next call.
    pub store_port_feed_non_row_skipped: u64,
    /// Route reads that found contested rows. Never resolved to one.
    pub store_port_route_contested: u64,
    /// Route reads that found a route row with no transit key.
    pub store_port_route_unusable: u64,
    /// Audience reads answered as a wait (undecided or waiting on rows).
    pub store_port_audience_waits: u64,
    /// Rows those waits named, in all.
    pub store_port_audience_lacks: u64,
    /// Rows an accord bundle cites that are neither a key record nor a route
    /// binding. The port's accord type has no field for them.
    pub store_port_accord_cited_other: u64,
    /// Signed objects an own route's admission set names (not sendable as
    /// rows). Expected 0 for a plain node.
    pub store_port_hello_objects_named: u64,
    /// Held bundles the engine left out of an accord set because they do not
    /// count on this node (counted per read).
    pub store_port_accord_uncounted: u64,
    /// Destination reads that found more than one node. Never picked.
    pub store_port_destination_ambiguous: u64,
    /// Wants answered as for a row the peer may not have because the engine
    /// gave an error for that one row that asking again does not change
    /// (a causal past over its limit, a statement that does not decode). The
    /// peer sees the same Miss.
    pub store_port_get_for_peer_unservable: u64,
    /// Bootstrap reads answered with the seats of the bundle this build
    /// carries, because the store could not name the seats in force.
    pub store_port_bootstrap_built_in: u64,
    /// Bootstrap reads answered empty because the store holds no genesis
    /// bundle: its import at first open was refused, or the host opened it
    /// without one.
    pub store_port_bootstrap_no_bundle: u64,
}

/// Whom a row of a person's is for, where it names nobody.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PlacedFor {
    Everyone,
    OwnNodes,
}

impl PersistStore {
    /// A new adapter over this one's engine: what a restarted node has (the
    /// store's rows, none of the adapter's memory). Test only.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn reopened(&self) -> Self {
        Self::new(Arc::clone(&self.engine))
    }

    /// Wrap an open engine.
    pub fn new(engine: Arc<Engine>) -> Self {
        Self {
            engine,
            anchor: None,
            non_row_skipped: AtomicU64::new(0),
            route_contested: AtomicU64::new(0),
            route_unusable: AtomicU64::new(0),
            audience_waits: AtomicU64::new(0),
            audience_lacks: AtomicU64::new(0),
            cited_other: AtomicU64::new(0),
            hello_objects_named: AtomicU64::new(0),
            uncounted: AtomicU64::new(0),
            destination_ambiguous: AtomicU64::new(0),
            get_for_peer_unservable: AtomicU64::new(0),
            bootstrap_built_in: AtomicU64::new(0),
            bootstrap_no_bundle: AtomicU64::new(0),
            blobs: blobs::BlobState::default(),
            commit_groups: mls::CommitGroups::default(),
            packages: mls::Packages::default(),
            #[cfg(test)]
            mls_asked: std::sync::Mutex::default(),
            settling: settling::Settling::default(),
            unjudged: unjudged::UnjudgedSets::default(),
        }
    }

    /// Give the engine `set` for `row` as `presenter` sent it.
    async fn offer_set(
        &self,
        presenter: &PeerRef,
        row: &RowId,
        set: &[Vec<u8>],
    ) -> Result<SetKept, PortError> {
        use ciris_persist::ask::disclosures::KeepOutcome;
        use ciris_persist::federation::erasable::DisclosureSet;
        let set = DisclosureSet {
            disclosures: set.to_vec(),
        };
        let out = self
            .engine
            .put_disclosures(&presenter.0.to_string(), &EngineRowId(row.0), &set)
            .await
            .map_err(|e| PortError::Unavailable(format!("disclosures: {e}")))?;
        Ok(match out {
            KeepOutcome::NoDisclosures => SetKept::Refused(Arc::from("no_disclosures")),
            KeepOutcome::NoRow => SetKept::NoRow,
            KeepOutcome::NotInAudience => SetKept::NotInAudience,
            KeepOutcome::Withdrawn => SetKept::Withdrawn,
            KeepOutcome::NotOpened(_) => SetKept::Refused(Arc::from("not_opened")),
            KeepOutcome::NoTier(_) => SetKept::Refused(Arc::from("no_tier")),
            KeepOutcome::Kept {
                stored,
                held,
                erased,
                ..
            } => {
                if stored.is_empty() && held.is_empty() && !erased.is_empty() {
                    SetKept::Erased
                } else {
                    SetKept::Kept {
                        new: stored.len(),
                        held: held.len(),
                    }
                }
            }
        })
    }

    /// Name a statement that carries its content until the answer is dropped:
    /// the engine stores the two in two steps ([`settling`]). None for a
    /// statement that carries none.
    fn storing_content(&self, statement: &[u8]) -> Option<settling::Settle<'_>> {
        if !self.presents_disclosures(statement) {
            return None;
        }
        let id = statement_id_of(statement).map(StatementId)?;
        Some(self.settling.begin(id, row_of(statement)?))
    }

    /// Set the trust anchor the host configures for a first genesis bundle.
    ///
    /// **Trust root.** The anchor is NEVER taken from a peer's frame. It is set
    /// here, by the host, at construction, and defaults to none. For anything
    /// received from a peer, [`Self::apply_object_impl`] passes this anchor if
    /// the host set one, else none. With none, a genesis bundle is admitted
    /// only as the successor of a bundle the node already holds.
    #[must_use]
    pub fn with_anchor(mut self, anchor: Anchor) -> Self {
        self.anchor = Some(anchor);
        self
    }

    /// A copy of the adapter's counters.
    pub fn counters(&self) -> PersistCounters {
        PersistCounters {
            store_port_feed_non_row_skipped: self.non_row_skipped.load(Ordering::Relaxed),
            store_port_route_contested: self.route_contested.load(Ordering::Relaxed),
            store_port_route_unusable: self.route_unusable.load(Ordering::Relaxed),
            store_port_audience_waits: self.audience_waits.load(Ordering::Relaxed),
            store_port_audience_lacks: self.audience_lacks.load(Ordering::Relaxed),
            store_port_accord_cited_other: self.cited_other.load(Ordering::Relaxed),
            store_port_hello_objects_named: self.hello_objects_named.load(Ordering::Relaxed),
            store_port_accord_uncounted: self.uncounted.load(Ordering::Relaxed),
            store_port_destination_ambiguous: self.destination_ambiguous.load(Ordering::Relaxed),
            store_port_get_for_peer_unservable: self
                .get_for_peer_unservable
                .load(Ordering::Relaxed),
            store_port_bootstrap_built_in: self.bootstrap_built_in.load(Ordering::Relaxed),
            store_port_bootstrap_no_bundle: self.bootstrap_no_bundle.load(Ordering::Relaxed),
        }
    }

    fn dir(&self) -> Arc<dyn FederationDirectory> {
        self.engine.federation_directory()
    }

    /// This node's reader: which of the genesis bundles it holds it has
    /// accepted (`None`: it accepted none, and reads by the one its build
    /// starts from). A store can hold two; the pins and seats a node acts by
    /// are those of the bundle it accepted. Read at each call and never kept:
    /// an acceptance must count at the next read.
    async fn root_reader(&self) -> Result<Option<ReaderAcks>, RouteReadError> {
        Ok(self.engine.node_root_reader().await?)
    }

    /// Count an empty dial set that is empty because no genesis bundle is
    /// held, and say so once: a device whose import failed can reach no seat,
    /// and nothing else here would tell.
    async fn note_no_bundle(&self) {
        let Ok(g) = self.engine.genesis_in_force().await else {
            return;
        };
        if !g.is_held() && self.bootstrap_no_bundle.fetch_add(1, Ordering::Relaxed) == 0 {
            tracing::warn!(
                short = g.held,
                "the store holds no genesis bundle in force, so there is no seat to dial: its \
                 import at first open was refused, or the host opened the store without one"
            );
        }
    }
}

/// The seats of the genesis bundle this build carries, read without a store.
/// `None` where the node does not start from that bundle: the host configured
/// an anchor that does not root it, so its seats are another federation's.
fn built_in_seats(anchor: Option<&Anchor>) -> Option<Vec<PlacedSeat>> {
    let starts_from = anchor.cloned().unwrap_or_else(reader_anchor);
    let (_, bytes) = BAKED_BUNDLES.first()?;
    let statements = baked_statements(bytes)?;
    let now = std::time::SystemTime::now().into();
    let placed = check_genesis_offer(&statements, Some(&starts_from), now).ok()?;
    Some(placed.into_iter().next()?.seats)
}

/// The namespace the sealed store keeps edge's state under.
const KV_NS: &str = "edge-state";

/// The engine's sealed key-value store (`Engine::open_mls_state`, a general
/// sealed store despite its name): plaintext in, sealed at rest by the
/// engine. One namespace, four verbs.
pub struct SealedKv {
    kv: XChaChaKvStore,
    custody: String,
}

/// A fixed token for a sealed-store fault: no key bytes, namespaces or paths.
fn kv_token(e: &KVError) -> &'static str {
    match e {
        KVError::WrongPassphrase => "sealed_kv_wrong_passphrase",
        // Made anew: sealed under the content master this device had before, which
        // was lost. It opens again only if the host brings that one back.
        KVError::AuthFailure(_) | KVError::ContentMasterMadeAnew { .. } => StoreFault::UNREADABLE,
        KVError::ContentKeyMissing(_) => "sealed_kv_content_key_missing",
        KVError::Crypto(_) => "sealed_kv_crypto",
        KVError::Backend(_) => "sealed_kv_backend",
        KVError::InvalidArgument(_) => "sealed_kv_invalid_namespace",
        KVError::HardwareCustodyUnavailable(_) => "sealed_kv_hardware_custody_unavailable",
    }
}

/// A wrong passphrase or a failed authentication reaches the host as
/// [`PortError::Corrupt`]; every other fault is [`PortError::Unavailable`].
/// The text is the fixed token, never the engine's message (which may carry a
/// path).
fn kv_error(e: &KVError) -> PortError {
    let token = kv_token(e).to_owned();
    match e {
        KVError::WrongPassphrase
        | KVError::AuthFailure(_)
        | KVError::ContentMasterMadeAnew { .. } => PortError::Corrupt(token),
        _ => PortError::Unavailable(token),
    }
}

/// A fault of the room state store, by fixed token only.
fn kv_fault(e: &KVError) -> StoreFault {
    StoreFault(kv_token(e).to_owned())
}

/// The room state store over the engine's sealed key-value door: plaintext in,
/// sealed at rest by the engine under its one key root; edge seals nothing.
/// The caller's namespace is passed through. An empty or reserved namespace
/// is a fault. `list` is ordered by key (the engine's scan promises no
/// order).
#[async_trait]
impl RoomStateStore for SealedKv {
    async fn get(&self, namespace: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreFault> {
        self.kv.get(namespace, key).await.map_err(|e| kv_fault(&e))
    }

    async fn put(&self, namespace: &str, key: &[u8], value: &[u8]) -> Result<(), StoreFault> {
        self.kv
            .put(namespace, key, value)
            .await
            .map_err(|e| kv_fault(&e))
    }

    async fn delete(&self, namespace: &str, key: &[u8]) -> Result<(), StoreFault> {
        self.kv
            .delete(namespace, key)
            .await
            .map_err(|e| kv_fault(&e))
    }

    async fn list(
        &self,
        namespace: &str,
        prefix: &[u8],
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StoreFault> {
        let mut rows = self
            .kv
            .scan(namespace, prefix)
            .await
            .map_err(|e| kv_fault(&e))?;
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(rows)
    }
}

impl SealedKv {
    /// Open (or create) the sealed store at `path` under the engine's
    /// content root.
    pub async fn open(
        engine: &PersistStore,
        path: impl AsRef<std::path::Path>,
    ) -> Result<Self, PortError> {
        let (kv, custody) = engine
            .engine
            .open_mls_state(path)
            .await
            .map_err(|e| kv_error(&e))?;
        Ok(Self {
            kv,
            custody: format!("{:?}: {}", custody.kind, custody.descriptor),
        })
    }

    /// The custody class and provenance the engine reported at open (no key
    /// material), for the host to log.
    pub fn custody(&self) -> &str {
        &self.custody
    }

    /// The value at `key`, or `None`.
    pub async fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, PortError> {
        self.kv.get(KV_NS, key).await.map_err(|e| kv_error(&e))
    }

    /// Store `value` at `key`, replacing any value.
    pub async fn put(&self, key: &[u8], value: &[u8]) -> Result<(), PortError> {
        self.kv
            .put(KV_NS, key, value)
            .await
            .map_err(|e| kv_error(&e))
    }

    /// Delete `key`. Absent is not an error.
    pub async fn delete(&self, key: &[u8]) -> Result<(), PortError> {
        self.kv.delete(KV_NS, key).await.map_err(|e| kv_error(&e))
    }

    /// Every `(key, value)` whose key starts with `prefix`.
    pub async fn list(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, PortError> {
        self.kv.scan(KV_NS, prefix).await.map_err(|e| kv_error(&e))
    }
}

/// What the engine's `room_member(room, key)` read will answer (a stand-in
/// for hand-built values).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MemberReading {
    /// The key is a member.
    Member {
        /// The member's identity reference.
        identity: String,
        /// The member's verifying key.
        verifying_key: Vec<u8>,
        /// The 32-byte id of what proves it.
        over: [u8; 32],
    },
    /// The key is not a member.
    NotMember,
    /// The engine lacks these rows to say.
    Waiting {
        /// The rows it lacks.
        lacks: Vec<RowId>,
    },
}

/// What a route read means for the port, before the route's statements are
/// fetched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteClass {
    /// A usable route (`pinned`: the seat's binding).
    Usable {
        /// The engine's route.
        route: Box<EngineNodeRoute>,
        /// Whether a seat pins it.
        pinned: bool,
    },
    /// No route in force.
    NoRoute,
    /// This many bindings contest it; none is usable.
    Contested(usize),
    /// The engine cannot say yet.
    Waiting(RouteWait),
}

/// Classify the rule engine's answer one to one. Nothing is picked.
pub fn route_class(a: EngineRoute) -> RouteClass {
    match a {
        EngineRoute::None => RouteClass::NoRoute,
        EngineRoute::InForce(_, route) => RouteClass::Usable {
            route,
            pinned: false,
        },
        EngineRoute::Pinned(_, route) => RouteClass::Usable {
            route,
            pinned: true,
        },
        EngineRoute::Contested(rows) => RouteClass::Contested(rows.len()),
        EngineRoute::Undecided(_) => RouteClass::Waiting(RouteWait {
            token: "undecided",
            count: 1,
        }),
    }
}

/// A route-read error that is a wait, as a fixed token and a count; `None`
/// when it is a failure.
pub fn route_wait_of(e: &RouteReadError) -> Option<RouteWait> {
    match e {
        // A row held but not presentable yet is waited on as a missing one is.
        RouteReadError::Waiting {
            lacks,
            not_presentable,
        } => Some(RouteWait {
            token: "waiting_on_rows",
            count: lacks.len().saturating_add(not_presentable.len()),
        }),
        RouteReadError::Undecided { row, .. } => Some(RouteWait {
            token: "undecided",
            count: usize::from(row.is_some()),
        }),
        _ => None,
    }
}

fn read_error(e: &ReadError) -> PortError {
    match e {
        ReadError::Directory(d) => port_error(d),
        other => PortError::Corrupt(format!("route read: {other}")),
    }
}

fn route_read_error(e: &RouteReadError) -> PortError {
    match e {
        RouteReadError::Read(r) => read_error(r),
        other => PortError::Corrupt(format!("route read: {other}")),
    }
}

/// Map the engine's nodes-at-a-destination answer. A node that waits makes
/// the whole answer a wait (it might also be at the destination); more than
/// one node in force is `Ambiguous` and counted, never picked. Nodes whose
/// bindings are contested are not usable and are not named.
pub fn nodes_answer(n: &NodesAt, ambiguous: &AtomicU64) -> NodeAtAnswer {
    if !n.undecided.is_empty() {
        return NodeAtAnswer::Waiting(RouteWait {
            token: "undecided",
            count: n.undecided.len(),
        });
    }
    let mut peers: Vec<PeerRef> = n
        .in_force
        .iter()
        .map(|h| PeerRef::new(&h.node_key))
        .collect();
    peers.sort();
    peers.dedup();
    match peers.len() {
        0 => NodeAtAnswer::None,
        1 => NodeAtAnswer::One(peers.remove(0)),
        _ => {
            ambiguous.fetch_add(1, Ordering::Relaxed);
            NodeAtAnswer::Ambiguous(peers)
        }
    }
}

/// The nodes a page of route changes names, once each, in feed order.
pub fn changed_peers(changes: &[(EngineRowId, RouteChange)]) -> Vec<PeerRef> {
    let mut out: Vec<PeerRef> = Vec::new();
    for (_, c) in changes {
        let key = match c {
            RouteChange::Published { node_key }
            | RouteChange::Superseded { node_key, .. }
            | RouteChange::Withdrawn { node_key, .. } => node_key,
        };
        let p = PeerRef::new(key);
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// Map the engine's audience answer one to one. A `No` is the engine's own
/// (the peer is outside the row's audience); an answer the engine does not
/// give is a wait, by a fixed token, and never a `No`. A wait on rows names
/// the first row it lacks (`AUDIENCE_WAITING` where it names none). The count
/// is how many rows a wait named (0 otherwise); the engine's `why` is not
/// kept.
pub fn may_receive_from(a: &EngineMayReceive) -> (MayReceive, usize) {
    match a {
        EngineMayReceive::Yes => (MayReceive::Yes, 0),
        EngineMayReceive::No => (MayReceive::No(RefusalName::new(AUDIENCE_NO)), 0),
        EngineMayReceive::Undecided { .. } => (
            MayReceive::Waiting(WaitKind::Other(Arc::from(AUDIENCE_UNDECIDED))),
            0,
        ),
        EngineMayReceive::Waiting { lacks } => (
            MayReceive::Waiting(lacks.first().map_or_else(
                || WaitKind::Other(Arc::from(AUDIENCE_WAITING)),
                |r| WaitKind::MissingRow(RowId(r.0)),
            )),
            lacks.len(),
        ),
    }
}

/// The engine's audience answer to a "may this be shown to that peer"
/// question as the port's. `Undecided` (the store holds
/// rows it cannot order) and `Waiting` are both a wait: never a `No`, never a
/// `Yes`. A wait names the first row lacked.
#[must_use]
pub fn may_show_from(a: &EngineMayReceive) -> MayShow {
    match a {
        EngineMayReceive::Yes => MayShow::Yes,
        EngineMayReceive::No => MayShow::No,
        EngineMayReceive::Undecided { .. } => {
            MayShow::Waiting(WaitKind::Other(Arc::from(AUDIENCE_UNDECIDED)))
        }
        EngineMayReceive::Waiting { lacks } => MayShow::Waiting(lacks.first().map_or_else(
            || WaitKind::Other(Arc::from(AUDIENCE_WAITING)),
            |r| WaitKind::MissingRow(RowId(r.0)),
        )),
    }
}

/// The engine's audience answer, a wait it raised as an error taken back to
/// the answer it is (#1079). Persist v62.1.0 places a row and then reads the
/// peer's owner; a row that owner reading lacks comes back as
/// `AudienceError::Waiting`, not as `MayReceive::Waiting`. It names rows this
/// node does not hold: the row's answer is a wait on them, never a fault.
pub(crate) fn audience_answer(
    r: Result<EngineMayReceive, AudienceError>,
) -> Result<EngineMayReceive, AudienceError> {
    match r {
        Err(AudienceError::Waiting { lacks }) => Ok(EngineMayReceive::Waiting { lacks }),
        other => other,
    }
}

/// An audience read's error as the port's. A wait on rows is `Unavailable`
/// (asked again), never `Corrupt`; the audience reads themselves take it
/// back to an answer first ([`audience_answer`]), so only a caller that
/// cannot answer a wait (the blob plane's own errors) sees it here.
fn audience_error(e: &AudienceError) -> PortError {
    match e {
        AudienceError::Gather(ciris_persist::ask::rows::Error::Directory(d)) => port_error(d),
        AudienceError::Waiting { .. } => PortError::Unavailable(AUDIENCE_WAITING.to_owned()),
        other => PortError::Corrupt(format!("audience read: {other}")),
    }
}

/// What one disclosure read's error means for the asker.
#[derive(Debug)]
pub(crate) enum DisclosureFault {
    /// The store cannot answer now: wait and ask again.
    Transient(PortError),
    /// An answer for this one row that asking again does not change (a
    /// causal past over the engine's limit, a held statement that does not
    /// decode, a set that does not open at rest). The asker is answered as
    /// for a row it may not have, and the adapter counts it.
    Row,
}

/// A directory error a read can wait out: the same set `refusal_from` waits
/// on (the database or its pool, or an ops proxy that cannot carry the call).
/// Every other directory error is a named answer about what was read.
fn directory_transient(e: &EngineError) -> bool {
    matches!(
        e,
        EngineError::Backend(_)
            | EngineError::PoolExhausted { .. }
            | EngineError::Unsupported { .. }
    )
}

fn rows_fault(e: &ciris_persist::ask::rows::Error) -> DisclosureFault {
    use ciris_persist::ask::rows::Error as R;
    match e {
        R::Directory(d) if directory_transient(d) => DisclosureFault::Transient(port_error(d)),
        R::Directory(_)
        | R::Undecodable { .. }
        | R::NotARowStatement
        | R::LaneLimit { .. }
        | R::PastLimit { .. }
        | R::ScanLimit { .. } => DisclosureFault::Row,
    }
}

fn blob_fault(e: &ciris_persist::federation::blobs::BlobError) -> DisclosureFault {
    use ciris_persist::federation::blobs::BlobError as B;
    match e {
        B::Backend(_) | B::DiskPressureProxyRefused { .. } => {
            DisclosureFault::Transient(PortError::Unavailable(format!("{}: {e}", e.kind())))
        }
        // A key of this device is lost, and the store makes none until the host has
        // decided. That says nothing about the row, and it can end: by its name alone.
        B::ContentKeyMissing(_) => {
            DisclosureFault::Transient(PortError::Unavailable(e.kind().to_owned()))
        }
        B::HashMismatch { .. }
        | B::InlineSizeExceeded { .. }
        | B::InvalidArgument(_)
        | B::AttestationEmissionFailed(_)
        | B::TrustBelowThreshold { .. }
        | B::RangeNotSatisfiable { .. }
        | B::RangeSpansExternalChunk { .. }
        | B::NotGranted { .. }
        | B::ChunkKeyNotYetGranted { .. }
        | B::NotHeld { .. }
        | B::QuarantineWithheld { .. }
        | B::EpochNotCurrent { .. }
        | B::Evicted { .. }
        | B::NotPartyTo { .. }
        | B::SealDidNotOpen { .. }
        | B::Withdrawn { .. }
        | B::Purged { .. }
        | B::StreamEpochRotationRequired { .. }
        | B::StreamEpochDekExists { .. }
        | B::StreamNotAuthored { .. }
        | B::StreamEpochDekMissing { .. }
        | B::StreamKeyedChunkCommunityEpoch { .. } => DisclosureFault::Row,
    }
}

/// Classify a disclosure read's error, every arm of persist's enums named:
/// only a directory or byte-store read that can be waited out is transient.
/// `audience_error` draws the same line for the audience read.
pub(crate) fn disclosure_fault(
    e: &ciris_persist::ask::disclosures::DisclosureError,
) -> DisclosureFault {
    use ciris_persist::ask::accord::AccordError as Acc;
    use ciris_persist::ask::disclosures::DisclosureError as D;
    use ciris_persist::ask::seats::AskError as S;
    match e {
        D::Directory(d) if directory_transient(d) => DisclosureFault::Transient(port_error(d)),
        // `Person`: the person the node's key speaks for is not readable yet.
        // It is this row's wait; nothing is cut until it can be read.
        D::Directory(_) | D::AtRest(_) | D::Person(_) => DisclosureFault::Row,
        // The row is held and its text is being kept: the store waited for it
        // already. Without it the row goes nowhere, and "not held" would be
        // untrue: ask again.
        D::Arriving => DisclosureFault::Transient(PortError::Unavailable(e.to_string())),
        D::Rows(r) => rows_fault(r),
        D::Store(b) => blob_fault(b),
        D::Audience(a) => match a {
            AudienceError::Gather(r) => rows_fault(r),
            AudienceError::Seats(s) => match s.as_ref() {
                S::Directory(d) if directory_transient(d) => {
                    DisclosureFault::Transient(port_error(d))
                }
                S::Gather(r) => rows_fault(r),
                S::Directory(_)
                | S::Present { .. }
                | S::Waiting { .. }
                | S::SelfScoring
                | S::Undecided { .. }
                | S::UndecidedAt { .. }
                | S::Law(_)
                | S::NoRoom
                | S::Rivals(_) => DisclosureFault::Row,
            },
            AudienceError::Bundles(b) => match b.as_ref() {
                Acc::Directory(d) if directory_transient(d) => {
                    DisclosureFault::Transient(port_error(d))
                }
                Acc::Gather(r) => rows_fault(r),
                Acc::Directory(_) | Acc::Present { .. } => DisclosureFault::Row,
            },
            AudienceError::Waiting { .. }
            | AudienceError::SignedObject(_)
            | AudienceError::RoomUnresolved { .. } => DisclosureFault::Row,
        },
    }
}

/// The engine's answer to a Want, as the port gives it: a transient read
/// failure is `Unavailable` (the session waits and asks again); an error for
/// this one row is `None`, exactly as for a row the peer may not have, and is
/// counted in `unservable`. Asking again would give the same error, so a wait
/// would hold the peer's whole session on it.
pub(crate) fn get_for_peer_answer(
    got: Result<Option<Vec<u8>>, ciris_persist::ask::disclosures::DisclosureError>,
    unservable: &AtomicU64,
) -> Result<Option<Vec<u8>>, PortError> {
    match got {
        Ok(b) => Ok(b),
        Err(e) => match disclosure_fault(&e) {
            DisclosureFault::Transient(p) => Err(p),
            DisclosureFault::Row => {
                unservable.fetch_add(1, Ordering::Relaxed);
                Ok(None)
            }
        },
    }
}

/// The fixed token for an accord item's kind (telemetry only).
fn kind_token(k: AccordKind) -> &'static str {
    match k {
        AccordKind::Bundle => "bundle",
        AccordKind::CitedRecord => "cited_record",
        AccordKind::CitedBinding => "cited_binding",
        AccordKind::AccordRow => "accord_row",
    }
}

/// Map the engine's accord set onto the port's. Order and bytes are kept as
/// given; a bundle statement carries its object id and no row id. The counts
/// (`not_included`, `lacks`, `cited_other`) are counts only. `uncounted`
/// (held bundles that do not count on this node, left out of the items by the
/// engine) has no port field: it is counted by the adapter, not carried.
pub fn accord_out(
    set: &AccordSet,
    cited_other: &AtomicU64,
    uncounted: &AtomicU64,
) -> PortAccordSet {
    cited_other.fetch_add(set.cited_other.len() as u64, Ordering::Relaxed);
    uncounted.fetch_add(set.uncounted.len() as u64, Ordering::Relaxed);
    PortAccordSet {
        items: set
            .items
            .iter()
            .map(|i| PortAccordItem {
                statement_id: StatementId(i.statement_id),
                row_id: i.row.map(|r| RowId(r.0)),
                object_id: i.object_id.map(|o| ObjectId(o.0)),
                bytes: Arc::from(&i.bytes[..]),
                rank: i.rank,
                kind: Arc::from(kind_token(i.kind)),
            })
            .collect(),
        truncated: set.truncated,
        not_included_count: set.not_included_count,
        not_included: set.not_included_count,
        lacks: set.lacks.len(),
        cited_other: set.cited_other.len(),
    }
}

fn accord_error(e: &AccordError) -> PortError {
    match e {
        AccordError::Directory(d) => port_error(d),
        other => PortError::Corrupt(format!("accord set: {other}")),
    }
}

/// The port's route, from the engine's and the statements it names. `None`
/// when the row carries no transit key: it is in force but cannot be dialled.
pub fn port_route(r: &EngineNodeRoute, statements: Vec<Statement>) -> Option<NodeRoute> {
    let transit = r.transit_xwing_pubkey.clone()?;
    Some(NodeRoute {
        reticulum_x25519_pubkey: r.reticulum_x25519_pubkey,
        reticulum_ed25519_pubkey: r.reticulum_ed25519_pubkey,
        destination_hash: r.destination_hash,
        app_name: r.app_name.clone(),
        aspects: r.aspects.clone(),
        transit_xwing_pubkey: transit,
        row_id: RowId(r.row_id.0),
        statements,
    })
}

/// Map a membership read; a wait is never "not a member".
pub fn member_from(r: MemberReading) -> RoomMember {
    match r {
        MemberReading::Member {
            identity,
            verifying_key,
            over,
        } => RoomMember::Member {
            identity,
            verifying_key,
            over,
        },
        MemberReading::NotMember => RoomMember::NotMember,
        MemberReading::Waiting { lacks } => {
            RoomMember::Waiting(lacks.into_iter().map(WaitKind::MissingRow).collect())
        }
    }
}

impl PersistStore {
    /// The membership of a key in a room, read over the room's wrap and seat
    /// set (`ask::seats::room_member`). `Waiting` names the rows it lacks.
    pub async fn room_member_impl(
        &self,
        room: &[u8; 32],
        key: &[u8; 32],
    ) -> Result<RoomMember, PortError> {
        use ciris_persist::ask::seats::{room_member, AskError, Member};
        let dir = self.dir();
        // This device's own reading (CC 2.7.9): its later rows close older heads for it.
        let own = self.reported_keys();
        match room_member(
            dir.as_ref(),
            room,
            *key,
            ciris_persist::ask::seats::Reader::of_keys(own.as_ref()),
        )
        .await
        {
            Ok(Member::Member {
                identity,
                verifying_key,
                over,
            }) => Ok(member_from(MemberReading::Member {
                identity,
                verifying_key,
                over,
            })),
            Ok(Member::NotMember) => Ok(member_from(MemberReading::NotMember)),
            Ok(Member::Waiting { lacks }) => Ok(member_from(MemberReading::Waiting {
                lacks: lacks.into_iter().map(|r| RowId(r.0)).collect(),
            })),
            Err(AskError::Directory(d)) => Err(port_error(&d)),
            // Anything else the crate could not decide is a wait for the
            // caller, never a refusal.
            Err(other) => Err(PortError::Unavailable(format!("room_member: {other}"))),
        }
    }
}

/// The identity reference of a key thumbprint.
fn thumbprint_ref(thumb: &[u8; 32]) -> String {
    use base64::Engine as _;
    format!(
        "urn:ietf:params:oauth:ckt:sha-256:{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(thumb)
    )
}

/// An engine `Member` as the port's.
fn member_of(m: ciris_persist::ask::seats::Member) -> RoomMember {
    use ciris_persist::ask::seats::Member;
    match m {
        Member::Member {
            identity,
            verifying_key,
            over,
        } => member_from(MemberReading::Member {
            identity,
            verifying_key,
            over,
        }),
        Member::NotMember => RoomMember::NotMember,
        Member::Waiting { lacks } => RoomMember::Waiting(
            lacks
                .into_iter()
                .map(|r| WaitKind::MissingRow(RowId(r.0)))
                .collect(),
        ),
    }
}

impl PersistStore {
    /// Whether a node answers for an identity key: persist's one reading
    /// (`Engine::node_answers_for`, v62.6.0). The same key, or a node the
    /// key's person owns by a binding held here, is `Yes`. A node held as
    /// another person's, or one not among the person's known nodes, is `No`
    /// (the second until CIRISEdge#1098 rules on a person with announced and
    /// unannounced nodes). A key with no held record, or a person none of
    /// whose nodes this store knows (an unannounced person's owner binding is
    /// placed at `self` and never reaches a seat), is `UnknownKey`: never
    /// "no" -- except a node key, which only that node answers for. A wait is
    /// never "no".
    pub async fn node_answers_for_impl(
        &self,
        node: &[u8; 32],
        key: &[u8; 32],
    ) -> Result<AnswersFor, PortError> {
        use ciris_persist::ask::person::NodeAnswersFor;
        match self
            .engine
            .node_answers_for(&thumbprint_ref(node), &thumbprint_ref(key))
            .await
        {
            Ok(NodeAnswersFor::Yes) => Ok(AnswersFor::Yes),
            Ok(NodeAnswersFor::NoHeldAsAnothers { .. } | NodeAnswersFor::NoNotAmongKnown) => {
                Ok(AnswersFor::No)
            }
            // Persist 62.6.1 answers a node key claimed by another node as
            // `NoNotAmongKnown` (persist#1326), so "cannot say" here is only
            // a key the store truly cannot place.
            Ok(NodeAnswersFor::CannotSay) => Ok(AnswersFor::UnknownKey),
            Ok(NodeAnswersFor::Waiting { .. }) => Ok(AnswersFor::Waiting),
            Err(e) => Err(PortError::Unavailable(format!("node_answers_for: {e}"))),
        }
    }

    /// How a node stands in a room (`ask::seats::node_member`): its own key,
    /// or through an in-room owner binding. A wait is never a refusal.
    pub async fn node_member_impl(
        &self,
        room: &[u8; 32],
        node: &[u8; 32],
    ) -> Result<NodeStanding, PortError> {
        use ciris_persist::ask::seats::{node_member, AskError, NodeStanding as Ns};
        let dir = self.dir();
        match node_member(dir.as_ref(), room, *node).await {
            Ok(Ns::Itself(m)) => Ok(NodeStanding::Itself(member_of(m))),
            Ok(Ns::Through { binding, member }) => {
                let signing_key = self.binding_author_key(&binding).await?;
                Ok(NodeStanding::Through {
                    binding: RowId(binding.0),
                    member: member_of(member),
                    signing_key,
                })
            }
            Ok(Ns::NotMember) => Ok(NodeStanding::NotMember),
            Ok(Ns::Waiting { lacks }) => Ok(NodeStanding::Waiting(
                lacks
                    .into_iter()
                    .map(|r| WaitKind::MissingRow(RowId(r.0)))
                    .collect(),
            )),
            Err(AskError::Directory(d)) => Err(port_error(&d)),
            Err(other) => Err(PortError::Unavailable(format!("node_member: {other}"))),
        }
    }

    /// The keys the host reported this device holds, for a reading of this
    /// device's own: [`ciris_persist::ask::seats::Reader::of_keys`] reads one
    /// key as this device and anything else as everyone's. The one place a
    /// reader is chosen; what is owed to others is read as everyone's.
    fn reported_keys(&self) -> Option<std::collections::BTreeSet<String>> {
        match self.engine.local_device_keys() {
            ciris_persist::LocalDeviceKeys::Told(k) => Some(k),
            ciris_persist::LocalDeviceKeys::NeverTold => None,
        }
    }

    /// Whom a held row about this node or a device is for. `None`: for one contact it
    /// names, for a room, or it is not held.
    async fn placed_for(&self, row: &EngineRowId) -> Result<Option<PlacedFor>, PortError> {
        use ciris_verify_core::cde::Value;
        let voices = self
            .dir()
            .edition2_voices(row)
            .await
            .map_err(|e| port_error(&e))?;
        let read = voices
            .first()
            .and_then(|v| ciris_persist::ask::rows::decode_statement(v).ok());
        let Some(read) = read else {
            return Ok(None);
        };
        if read.payload.get_text("for_key_id").is_some() {
            return Ok(None);
        }
        let scope = read
            .payload
            .get_text("cohort_scope")
            .and_then(Value::as_text);
        Ok(match scope {
            Some("federation") => Some(PlacedFor::Everyone),
            Some("self") => Some(PlacedFor::OwnNodes),
            _ => None,
        })
    }

    /// The key that signed `binding` as its author's voice: the presented
    /// row's statement whose `iss` is the payload's `author`. Persist's
    /// member reading answers through the author (the voice), so the
    /// signing room key is read from the row itself. `None` where the row
    /// is not presented or has no such statement.
    async fn binding_author_key(&self, binding: &EngineRowId) -> Result<Option<String>, PortError> {
        use ciris_persist::ask::rows::{load_row, Loaded};
        let loaded = load_row(self.dir().as_ref(), binding)
            .await
            .map_err(|e| PortError::Unavailable(format!("node_member: binding: {e}")))?;
        let Loaded::Row(p) = loaded else {
            return Ok(None);
        };
        let Some(author) = p.author.as_deref() else {
            return Ok(None);
        };
        Ok(p.voices
            .iter()
            .find(|v| v.iss == author)
            .map(|v| v.key.clone()))
    }

    /// The room a room key is in (`ask::seats::room_of_key`).
    pub async fn room_of_key_impl(&self, key: &[u8; 32]) -> Result<Option<[u8; 32]>, PortError> {
        use ciris_persist::ask::seats::{room_of_key, AskError};
        let dir = self.dir();
        match room_of_key(dir.as_ref(), *key).await {
            Ok(g) => Ok(g),
            Err(AskError::Directory(d)) => Err(port_error(&d)),
            Err(other) => Err(PortError::Unavailable(format!("room_of_key: {other}"))),
        }
    }

    /// The seated voices of a room and each voice's live keys, as persist's
    /// `ConcludedRoom::wrap_to` states the wrap set: each key with the heads
    /// of its voice's key roster a grant cites (CC rc23 3.3.2). A further
    /// room key whose add has not concluded is held, not presented, so it is
    /// no key here yet. Each key's X-Wing key is read from its own concluded
    /// `key:record` for this room whose `key` hashes to the key's thumbprint.
    pub async fn room_voices_impl(&self, room: &[u8; 32]) -> Result<RoomVoices, PortError> {
        use ciris_persist::ask::seats::{concluded_room, group_text, AskError};
        let dir = self.dir();
        let cr = match concluded_room(dir.as_ref(), room).await {
            Ok(c) => c,
            Err(AskError::Waiting {
                lacks,
                not_presentable,
            }) => return Ok(RoomVoices::Waiting(waits_of(lacks, not_presentable))),
            Err(AskError::Directory(d)) => return Err(port_error(&d)),
            Err(other) => return Err(PortError::Unavailable(format!("room_voices: {other}"))),
        };
        let text = group_text(room);
        let mut voices: Vec<VoiceKeys> = Vec::new();
        for w in cr.wrap_to() {
            let key = VoiceKey {
                kem_xwing: room_key_kem(&cr, &text, &w.key),
                roster: w.roster_heads.iter().map(|r| RowId(r.0)).collect(),
                key: w.key,
            };
            match voices.iter_mut().find(|v| v.voice == w.voice) {
                Some(v) => v.keys.push(key),
                None => voices.push(VoiceKeys {
                    voice: w.voice,
                    keys: vec![key],
                }),
            }
        }
        Ok(RoomVoices::Seated(voices))
    }

    /// The held earlier-shape `key_grant:epoch:v1` rows about `sub` in
    /// `room` (no `recipient_key`), read for their minter, epoch and author.
    pub async fn earlier_grants_about_impl(
        &self,
        sub: &str,
        room: &str,
    ) -> Result<Vec<EarlierGrant>, PortError> {
        use ciris_persist::federation::edition2::door::raw_payload;
        use ciris_persist::federation::edition2::emit::family_of_dimension;
        use ciris_verify_core::cde::{self, Value};
        let family = family_of_dimension("key_grant:epoch:v1").ok_or_else(|| {
            PortError::Unavailable("earlier_grants_about: no family for key_grant:epoch:v1".into())
        })?;
        let held = self
            .dir()
            .edition2_statements_about(&family, sub)
            .await
            .map_err(|e| port_error(&e))?;
        let text = |p: &Value, m: &str| p.get_text(m).and_then(Value::as_text).map(str::to_owned);
        let mut out: Vec<EarlierGrant> = held
            .iter()
            .filter_map(|b| {
                let p = cde::decode(&raw_payload(b)?).ok()?;
                if p.get_text("recipient_key").is_some() {
                    return None;
                }
                Some(EarlierGrant {
                    room: text(&p, "community")?,
                    minter: text(&p, "minter")?,
                    epoch: p.get_text("epoch").and_then(Value::as_u64)?,
                    author: text(&p, "author"),
                })
            })
            .filter(|g| g.room == room)
            .collect();
        out.sort_by(|a, b| (&a.minter, a.epoch).cmp(&(&b.minter, b.epoch)));
        out.dedup();
        Ok(out)
    }

    /// The keys of the room's wrap set the mint `(room, minter, epoch)` has
    /// not reached (persist `ask::key_grants::unreached`).
    pub async fn unreached_impl(
        &self,
        room: &str,
        minter: &str,
        epoch: u64,
    ) -> Result<Unreached, PortError> {
        use ciris_persist::ask::key_grants::unreached;
        use ciris_persist::ask::seats::AskError;
        let dir = self.dir();
        match unreached(dir.as_ref(), room, &minter.to_owned(), epoch).await {
            Ok(w) => Ok(Unreached::Keys(w.into_iter().map(|w| w.key).collect())),
            Err(AskError::Waiting {
                lacks,
                not_presentable,
            }) => Ok(Unreached::Waiting(waits_of(lacks, not_presentable))),
            Err(AskError::Directory(d)) => Err(port_error(&d)),
            Err(other) => Err(PortError::Unavailable(format!("unreached: {other}"))),
        }
    }

    /// The grants to `voice` that conclude (persist
    /// `ask::key_grants::concluded_grants_to`), each read for its room,
    /// minter, epoch and wrap.
    pub async fn concluded_grants_to_impl(
        &self,
        voice: &str,
    ) -> Result<Vec<ConcludedGrant>, PortError> {
        use ciris_persist::ask::key_grants::concluded_grants_to;
        use ciris_persist::ask::rows::{load_row, Loaded};
        use ciris_persist::ask::seats::AskError;
        use ciris_verify_core::cde::Value;
        let dir = self.dir();
        let ask = |e: AskError| match e {
            AskError::Directory(d) => port_error(&d),
            other => PortError::Unavailable(format!("concluded_grants_to: {other}")),
        };
        let mut out = Vec::new();
        for (row, key) in concluded_grants_to(dir.as_ref(), &voice.to_owned())
            .await
            .map_err(ask)?
        {
            let Loaded::Row(p) = load_row(dir.as_ref(), &row)
                .await
                .map_err(|e| PortError::Unavailable(format!("concluded_grants_to: {e}")))?
            else {
                continue;
            };
            let Some(pl) = p.payload.as_ref() else {
                continue;
            };
            let text = |m: &str| pl.get_text(m).and_then(Value::as_text).map(str::to_owned);
            let (Some(room), Some(minter), Some(epoch), Some(wrap_algorithm), Some(wrapped)) = (
                text("community"),
                text("minter"),
                pl.get_text("epoch").and_then(Value::as_u64),
                text("wrap_algorithm"),
                pl.get_text("wrapped_dek").and_then(Value::as_bytes),
            ) else {
                continue;
            };
            out.push(ConcludedGrant {
                row: RowId(row.0),
                key,
                room,
                minter,
                epoch,
                wrap_algorithm,
                wrapped_dek: wrapped.to_vec(),
            });
        }
        Ok(out)
    }
}

/// A persist wait, as the port's.
fn waits_of(
    lacks: Vec<EngineRowId>,
    not_presentable: Vec<(EngineRowId, ciris_persist::present::PresentError)>,
) -> Vec<WaitKind> {
    lacks
        .into_iter()
        .chain(not_presentable.into_iter().map(|(r, _)| r))
        .map(|r| WaitKind::MissingRow(RowId(r.0)))
        .collect()
}

/// The X-Wing key of room key `key`: its own concluded `key:record`, placed
/// in `room`, whose `key` member hashes to the key's thumbprint.
fn room_key_kem(
    cr: &ciris_persist::ask::seats::ConcludedRoom,
    room: &str,
    key: &str,
) -> Option<Box<[u8; 1216]>> {
    use ciris_crypto::composite::CompositePublicKey;
    use ciris_verify_core::cde::Value;
    use ciris_verify_core::edition2::{identity_ref_thumbprint, thumbprint};
    let thumb = identity_ref_thumbprint(key)?;
    let p = cr.presented();
    p.read(|sc, _| {
        p.rows()
            .iter()
            .filter(|r| r.family == "key:record" && r.sub == key && sc.concluded_id(&r.id))
            .filter_map(|r| r.payload.as_ref())
            .filter(|pl| pl.get_text("room").and_then(Value::as_text) == Some(room))
            .filter(|pl| {
                pl.get_text("key")
                    .and_then(|k| k.get_int(-1))
                    .and_then(Value::as_bytes)
                    .and_then(|b| CompositePublicKey::from_bytes(b).ok())
                    .is_some_and(|pk| thumbprint(&pk) == thumb)
            })
            .find_map(|pl| {
                let b = pl.get_text("kem_xwing_pubkey")?.as_bytes()?;
                <[u8; 1216]>::try_from(b).ok().map(Box::new)
            })
    })
}

/// What the genesis door's answer is. `Admitted` only when the engine PLACED
/// a bundle (Verify read it Valid). An `Ok` that placed nothing is not an
/// admission: the first bundle not placed is a wait when it waits on a row
/// or its predecessor, else a terminal refusal under the engine's own token
/// (for example `genesis_bundle_count_unmet`).
pub fn admission_outcome(
    adm: &ciris_persist::federation::edition2::genesis::GenesisAdmission,
) -> PutOutcome {
    if !adm.placed.is_empty() {
        return PutOutcome::Admitted;
    }
    match adm.not_placed.first() {
        Some(np) if np.waiting => wait_outcome(np.token),
        Some(np) => PutOutcome::Refused {
            name: RefusalName::new(np.token),
            retryable: false,
        },
        None => PutOutcome::Refused {
            name: RefusalName::new("genesis_bundle_malformed"),
            retryable: false,
        },
    }
}

/// What an engine outcome says before the held reason is looked up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mapped {
    /// The answer is complete.
    Done(PutOutcome),
    /// The row is kept and waits: the caller asks the engine why.
    HeldNew(RowId),
}

/// Map a local-door outcome. A statement already held is `AlreadyHeld`.
pub fn outcome_from(o: &StatementOutcome) -> Mapped {
    use StatementOutcome::{Dropped, KeyPlane, Pending, Row, Voice};
    match o {
        // Not kept: the row was erased and this node holds the record that
        // erased it (CC 3.1.3.4). A deletion duty, not an error and not a
        // verdict on the row: a named, final outcome, so the id is not wanted
        // again.
        Dropped { .. } => Mapped::Done(PutOutcome::Refused {
            name: RefusalName::new(ROW_DROPPED_ERASED),
            retryable: false,
        }),
        KeyPlane { new, .. } | Voice { new, .. } | Row { new, .. } => Mapped::Done(if *new {
            PutOutcome::Admitted
        } else {
            PutOutcome::AlreadyHeld
        }),
        Pending { row_id, new } => {
            if *new {
                Mapped::HeldNew(RowId(row_id.0))
            } else {
                Mapped::Done(PutOutcome::AlreadyHeld)
            }
        }
    }
}

/// The name of the outcome for a statement whose row was erased here and not
/// kept again (`StatementOutcome::Dropped`).
pub const ROW_DROPPED_ERASED: &str = "row_dropped_erased";

pub use super::PURGE_TOMBSTONED;

/// Whether a refusal named `name` may be offered again, given what the engine
/// says. A refusal that is a deletion duty is never retried, whatever the
/// engine's own answer.
#[must_use]
pub fn retryable_refusal(name: &str, engine_says: bool) -> bool {
    engine_says && name != PURGE_TOMBSTONED
}

/// Map a replicated-door outcome. `Unchanged` is `AlreadyHeld` whatever it
/// was; a `Refused` carries the engine's token and its own retry answer.
pub fn replicated_outcome_from(o: &ReplicatedStatementOutcome) -> Mapped {
    match o {
        ReplicatedStatementOutcome::Admitted(s) => outcome_from(s),
        ReplicatedStatementOutcome::Unchanged(_) => Mapped::Done(PutOutcome::AlreadyHeld),
        ReplicatedStatementOutcome::Refused { reason } => Mapped::Done(PutOutcome::Refused {
            name: RefusalName::new(reason.as_str()),
            retryable: retryable_refusal(reason.as_str(), reason.is_retryable()),
        }),
    }
}

/// The stable name of an engine refusal: the reason of a malformed row, else
/// the error's own kind token.
pub fn refusal_name(e: &EngineError) -> &'static str {
    match e {
        EngineError::MalformedRow { reason, .. } => reason,
        other => other.kind(),
    }
}

/// Map an engine `Err`: a storage failure or unsupported op is a port error,
/// anything else is a refusal, retryable when the engine says it is a wait.
pub fn refusal_from(e: &EngineError) -> Result<PutOutcome, PortError> {
    match e {
        EngineError::Backend(_)
        | EngineError::PoolExhausted { .. }
        | EngineError::Unsupported { .. } => {
            Err(PortError::Unavailable(format!("{}: {e}", e.kind())))
        }
        other if other.is_wait() => Ok(wait_outcome(refusal_name(other))),
        other => Ok(PutOutcome::Refused {
            name: RefusalName::new(refusal_name(other)),
            retryable: false,
        }),
    }
}

/// The one place a wait (an engine `Err` whose `is_wait()` holds: not kept,
/// offer again later) becomes a port outcome.
fn wait_outcome(kind: &str) -> PutOutcome {
    PutOutcome::Waiting {
        on: WaitKind::Other(kind.into()),
    }
}

/// The wait a statement held on a key is: the store's reason `waits_on_key`
/// names which key wait in its detail (`CoveringRecord`: no record of the
/// signer covers the statement's instant; `Proof`: the key is not yet proven
/// of its issuer). Any other reason is the store's own token.
pub fn held_wait(reason: &str, detail: &str) -> WaitKind {
    let token = if reason == "waits_on_key" {
        if detail.contains("CoveringRecord") {
            KEY_WAIT_COVERING_RECORD
        } else if detail.contains("Proof") {
            KEY_WAIT_PROOF
        } else {
            reason
        }
    } else {
        reason
    };
    WaitKind::Other(Arc::from(token))
}

/// The fixed wait of a statement no key record of its signer covers.
pub const KEY_WAIT_COVERING_RECORD: &str = "waits_on_key_covering_record";
/// The fixed wait of a statement whose key is not yet proven of its issuer.
pub const KEY_WAIT_PROOF: &str = "waits_on_key_proof";

fn port_error(e: &EngineError) -> PortError {
    PortError::Unavailable(format!("{}: {e}", e.kind()))
}

fn unavailable<T>(verb: &str) -> Result<T, PortError> {
    Err(PortError::Unavailable(format!(
        "store_port: {verb} is not built in the engine at this pin"
    )))
}

fn row_of(bytes: &[u8]) -> Option<RowId> {
    EngineRowId::of_statement(bytes).map(|r| RowId(r.0))
}

/// The port's serving class for the engine's feed class: 0 identity, trust
/// and the accord's rows; 1 membership, rosters, key grants and consent; 2
/// chat, files and everything else. The engine's finer order (chat before the
/// rest, files last) is its own within a page; the port's three classes are
/// the order a node serves in when a link is tight.
#[must_use]
pub fn serving_class(c: EngineFeedClass) -> u8 {
    match c {
        EngineFeedClass::Identity | EngineFeedClass::Accord => 0,
        EngineFeedClass::Membership => 1,
        EngineFeedClass::Chat | EngineFeedClass::Rest | EngineFeedClass::File => 2,
    }
}

/// The feed item for a served statement, named and classed by the engine's
/// own `feed_item`. `Ok(None)` when it is a signed object, not a row (it has
/// no row id and no class); a statement that does not decode is a named
/// error, never a default class.
/// What a row statement's bytes say of who it concerns and where it is
/// placed (CC 5.2's requested-or-required rule reads these): its stated
/// placement, its `iss`, `sub`, `author` and addressee. A pure decode of the
/// wire, as admitted; `None` for bytes that are not a row statement.
#[must_use]
pub fn row_facts_of(bytes: &[u8]) -> Option<super::RowFacts> {
    use ciris_persist::ask::rows::decode_statement;
    use ciris_persist::federation::edition2::store::placement_of;
    // A signed object (a genesis bundle) is not a row: it has no family and
    // is never judged by the rule.
    EngineRowId::of_statement(bytes)?;
    let row = decode_statement(bytes).ok()?;
    let (scope, recipient) = placement_of(&row);
    let commons = matches!(
        scope.as_deref(),
        None | Some("federation" | "species" | "biosphere")
    );
    let everyone = commons && recipient.is_none();
    let mut names: Vec<Arc<str>> = Vec::with_capacity(4);
    for n in [
        Some(&row.iss),
        Some(&row.sub),
        row.author.as_ref(),
        recipient.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        if !n.is_empty() && !names.iter().any(|x| x.as_ref() == n.as_str()) {
            names.push(Arc::from(n.as_str()));
        }
    }
    Some(super::RowFacts {
        everyone,
        revocation: super::is_revocation_family(&row.family),
        signer: Arc::from(row.iss.as_str()),
        family: Arc::from(row.family.as_str()),
        names,
    })
}

/// The route of `node` a hello set carries, checked as the pre-seal answer's
/// door checks it (CC 5.3.3.10 E1 steps 5 to 9) and stored nowhere: the key
/// record and the bind are the node's own, both verify under the recorded key
/// alone, and both cover `at_ms`.
fn checked_route_of(
    node: &str,
    statements: &[(RowId, Arc<[u8]>)],
    at_ms: i64,
) -> Option<EngineNodeRoute> {
    use ciris_persist::ask::rows::decode_statement;
    use ciris_persist::federation::edition2::door::admit_row;
    use ciris_persist::present::PRow;
    use ciris_verify_core::edition2::family::SelectContext;
    let stmts: Vec<&[u8]> = statements.iter().map(|(_, b)| &b[..]).collect();
    let (record, bind) = engine_contact::pre_seal_rows(node, &stmts).ok()?;
    let rec = ciris_verify_core::edition2::keys::check_key_record(
        &decode_statement(record).ok()?.payload,
    )
    .ok()?;
    let mut keys = std::collections::BTreeMap::new();
    keys.insert(rec.kid, rec.key);
    let record = admit_row(record, &keys, None, SelectContext::default()).ok()?;
    let bind = admit_row(bind, &keys, None, SelectContext::default()).ok()?;
    let at = u64::try_from(at_ms).ok()?;
    let until = record
        .payload
        .get_text("valid_until")
        .and_then(ciris_verify_core::cde::Value::as_u64);
    if until.is_some_and(|u| u <= at) || bind.author.as_deref() != Some(node) {
        return None;
    }
    let row = PRow::from_voices(std::slice::from_ref(&bind), &[None]).ok()?;
    let route = engine_route_of(&row).ok().flatten()?;
    (route.node_key == node
        && route.identity == node
        && route.valid_until_ms.is_none_or(|u| u > at_ms))
    .then_some(route)
}

/// What the limit on strangers' rows reads off a statement.
pub fn stranger_facts_of(bytes: &[u8]) -> Option<super::StrangerFacts> {
    use ciris_persist::ask::rows::decode_statement;
    let everyone = row_facts_of(bytes)?.everyone;
    let row = decode_statement(bytes).ok()?;
    let own = ciris_verify_core::edition2::identity_ref(&row.kid);
    let room = cuts::room_of(&row.payload);
    let cuts = cuts::kind_of(&row).is_some();
    let rule = cuts
        || super::is_key_plane_family(&row.family)
        || row.row_type == "delegates_to"
        || ["self:", "membership:", "group:"]
            .iter()
            .any(|f| row.family.starts_with(f));
    Some(super::StrangerFacts {
        everyone,
        signed_by: (own == row.iss).then(|| Arc::from(own.as_str())),
        key: Some(Arc::from(own.as_str())),
        room,
        cuts,
        rule,
    })
}

pub fn feed_item_of(s: &ServedStatement) -> Result<Option<FeedItem>, PortError> {
    match feed_item(&s.bytes) {
        Ok(fi) => Ok(Some(FeedItem {
            cursor: Cursor {
                admitted_us: s.cursor.admitted_us,
                statement_id: s.cursor.statement_id,
            },
            statement_id: StatementId(fi.statement_id),
            row_id: RowId(fi.row.0),
            class: serving_class(fi.class),
            family: Arc::from(fi.family.as_str()),
            size: fi.size,
            facts: row_facts_of(&s.bytes).map(Arc::new),
        })),
        Err(ReadError::NotARowStatement) => Ok(None),
        Err(e) => Err(PortError::Corrupt(format!(
            "feed statement {} does not read: {e}",
            StatementId(s.cursor.statement_id)
        ))),
    }
}

impl PersistStore {
    /// Offer a signed OBJECT (a genesis bundle) received from a peer, whole:
    /// every statement of it, and optionally the rows it names, in one list.
    /// The engine admits it in one transaction under the host-configured
    /// anchor (see [`Self::with_anchor`]) or refuses it by its own token.
    /// Not yet the trait method: it forwards here when the trait gains
    /// `apply_object`.
    ///
    /// A wait (`federation_attester_key_unknown`) is [`PutOutcome::Waiting`];
    /// every other refusal is terminal under its own token; a storage failure
    /// is a [`PortError`]. When every statement is already held the answer is
    /// `AlreadyHeld` and the engine is not asked.
    pub async fn apply_object_impl(
        &self,
        _from: &PeerRef,
        statements: &[Arc<[u8]>],
    ) -> Result<PutOutcome, PortError> {
        let mut all_held = !statements.is_empty();
        for st in statements {
            match statement_id_of(st) {
                Some(id) if self.has(&StatementId(id)).await? => {}
                _ => {
                    all_held = false;
                    break;
                }
            }
        }
        if all_held {
            return Ok(PutOutcome::AlreadyHeld);
        }
        let list: Vec<Vec<u8>> = statements.iter().map(|s| s.to_vec()).collect();
        match self
            .engine
            .put_genesis_bundle(&list, self.anchor.as_ref())
            .await
        {
            Ok(adm) => Ok(admission_outcome(&adm)),
            Err(e) => refusal_from(&e),
        }
    }

    /// **The admission set of a route**, one private function. For this
    /// node's OWN route it is persist's `route_admission_set` read: the
    /// ordered statements a stranger needs to admit it (the key record(s) and
    /// whatever the route row names, then the route row), nothing assembled
    /// here. For another node's route the statements stay what the store
    /// holds for that route (its row), since only the own hello needs the
    /// closure. A route row is always the node's own, so an owned node needs
    /// no special case. `reader` is the one `r` was read by.
    async fn admission_set_of_route(
        &self,
        r: &EngineNodeRoute,
        at_ms: i64,
        reader: Option<&ReaderAcks>,
    ) -> Result<Closure, PortError> {
        let dir = self.dir();
        if dir.node_key_id().is_some_and(|k| k == r.node_key) {
            return match route_admission_set(
                dir.as_ref(),
                &r.node_key,
                at_ms,
                reader,
                &BTreeSet::new(),
            )
            .await
            {
                Ok(set) => {
                    self.hello_objects_named
                        .fetch_add(set.objects_named.len() as u64, Ordering::Relaxed);
                    Ok(closure_of_set(r, &set))
                }
                Err(e) => closure_of_hello_error(&e),
            };
        }
        let mut statements = Vec::with_capacity(r.statements.len());
        for st in &r.statements {
            let Some(bytes) = dir
                .edition2_statement(&st.statement_id)
                .await
                .map_err(|e| port_error(&e))?
            else {
                return Err(PortError::Corrupt(
                    "store_port: a route names a statement the store does not hold".into(),
                ));
            };
            statements.push(Statement {
                statement_id: StatementId(st.statement_id),
                row_id: RowId(r.row_id.0),
                bytes: Arc::from(bytes),
            });
        }
        Ok(match port_route(r, statements) {
            Some(route) => Closure::Route(Box::new(route)),
            None => Closure::Unusable,
        })
    }

    /// What a kept row waits on, computed on demand (persist stores no
    /// verdict): the first row its signed `refs` name that this node does not
    /// hold (`ask::admit::lacks`), else the old fold's reason where one is
    /// recorded, else `None`.
    async fn wait_of_row(&self, row: &RowId) -> Result<Option<WaitKind>, PortError> {
        let dir = self.dir();
        let lacks = ciris_persist::ask::admit::lacks(dir.as_ref(), &EngineRowId(row.0))
            .await
            .map_err(|e| port_error(&e))?;
        if let Some(first) = lacks.first() {
            return Ok(Some(WaitKind::MissingRow(RowId(first.0))));
        }
        let held = self
            .engine
            .edition2_held_reason(row.0)
            .await
            .map_err(|e| port_error(&e))?;
        Ok(held.map(|h| held_wait(&h.reason, &h.detail)))
    }

    /// What the owner door decided about `binding`.
    ///
    /// Since persist v63.10.0 the reading goes on without a statement whose key is not
    /// proven yet, and says "no owner" where it said "waits". It is still a wait: with that
    /// key's record the binding counts. Taken for an answer it would end a contact code's
    /// owner check for good. The statements themselves are asked, not this door's outcomes:
    /// asked a second time those say only that the rows are held. And only those given
    /// here: what anybody else signs over the same row makes nobody wait.
    async fn owner_outcome(
        &self,
        o: &engine_contact::ContactOwner,
        binding: &[Arc<[u8]>],
    ) -> Result<OwnerOutcome, PortError> {
        use ciris_persist::ask::admit::VoiceReading;
        let out = owner_outcome_of(o);
        if !matches!(out, OwnerOutcome::Admitted { resolved: false }) {
            return Ok(out);
        }
        let given: BTreeSet<[u8; 32]> = binding
            .iter()
            .filter_map(|st| statement_id_of(st))
            .collect();
        let rows: BTreeSet<[u8; 32]> = binding
            .iter()
            .filter_map(|st| row_of(st))
            .map(|r| r.0)
            .collect();
        for row in rows {
            let read = self.engine.voice_readings(&row).await;
            let waits = |(id, v): &([u8; 32], VoiceReading)| {
                given.contains(id) && matches!(v, VoiceReading::Waiting(_))
            };
            if read.map_err(|e| port_error(&e))?.iter().any(waits) {
                return Ok(owner_binding_incomplete());
            }
        }
        Ok(out)
    }

    async fn finish(&self, r: Result<Mapped, EngineError>) -> Result<PutOutcome, PortError> {
        match r {
            Ok(Mapped::Done(o)) => Ok(o),
            Ok(Mapped::HeldNew(row)) => Ok(PutOutcome::Held {
                // A kept statement that waits. What it waits on is read from
                // the store; when nothing it names is missing (it waits on a
                // key), the fixed token `pending`.
                waiting_on: self
                    .wait_of_row(&row)
                    .await?
                    .unwrap_or_else(|| WaitKind::Other(Arc::from("pending"))),
            }),
            Err(e) => refusal_from(&e),
        }
    }
}

#[async_trait]
impl StorePort for PersistStore {
    /// Persist's `own_list_mark`: this node's person (its first key) and a
    /// mark over every row of that person's list and their held statements.
    async fn own_device_list(&self) -> Result<Option<super::OwnDeviceList>, PortError> {
        let read = self
            .engine
            .own_list_mark()
            .await
            .map_err(|e| PortError::Unavailable(format!("own_device_list: {e}")))?;
        Ok(read.map(|(person, mark)| super::OwnDeviceList {
            person: PeerRef::new(&person),
            mark,
        }))
    }

    /// Persist's `list_owed` (v63.3: the Kernel's `seat::device_list_owed`,
    /// CC 3.3.6.4): the full list of `person`'s list rows `peer` is owed, by
    /// row id, or none. "Nothing owed" and "person unknown" are both empty.
    async fn device_list_owed(
        &self,
        person: &PeerRef,
        peer: &PeerRef,
    ) -> Result<Vec<RowId>, PortError> {
        let owed = self
            .engine
            .list_owed(&person.0.to_string(), &peer.0.to_string())
            .await
            .map_err(|e| PortError::Unavailable(format!("device_list_owed: {e}")))?;
        Ok(owed.into_iter().map(|r| RowId(r.0)).collect())
    }

    /// Persist's `lists_missing_here`: each person whose list rows this node
    /// lacks, with the ids to ask for. Rows that are held and wait on a key
    /// are not asked for.
    async fn device_lists_missing(&self) -> Result<Vec<super::DeviceListMissing>, PortError> {
        let missing = self
            .engine
            .lists_missing_here()
            .await
            .map_err(|e| PortError::Unavailable(format!("device_lists_missing: {e}")))?;
        Ok(missing
            .into_iter()
            .filter(|m| !m.lacks.is_empty())
            .map(|m| super::DeviceListMissing {
                person: PeerRef::new(&m.person),
                rows: m.lacks.into_iter().map(|r| RowId(r.0)).collect(),
            })
            .collect())
    }

    async fn put(
        &self,
        statement: Arc<[u8]>,
        offered_row_id: Option<RowId>,
    ) -> Result<PutOutcome, PortError> {
        let _content = self.storing_content(&statement);
        let r = self
            .engine
            .put_edition2_statement(&statement, offered_row_id.map(|r| r.0))
            .await
            .map(|o| outcome_from(&o));
        self.finish(r).await
    }

    async fn apply(
        &self,
        from: &PeerRef,
        statement: Arc<[u8]>,
        offered_row_id: RowId,
    ) -> Result<PutOutcome, PortError> {
        let _content = self.storing_content(&statement);
        let r = self
            .engine
            .apply_replicated_statement_from(&statement, &offered_row_id.0, &from.0.to_string())
            .await
            .map(|o| replicated_outcome_from(&o));
        let out = self.finish(r).await?;
        // The engine does not say what became of the content. Offered again
        // it is held already, or it waits here until its sender can be judged.
        if matches!(
            out,
            PutOutcome::Admitted
                | PutOutcome::AlreadyHeld
                | PutOutcome::Held { .. }
                | PutOutcome::Waiting { .. }
        ) {
            use ciris_persist::federation::erasable;
            if let (Some((_, set)), Some(row)) = (erasable::split(&statement), row_of(&statement)) {
                if !set.is_empty() {
                    let _ = self.put_disclosures(from, &row, &set.disclosures).await;
                }
            }
        }
        Ok(out)
    }

    async fn get(&self, id: &StatementId) -> Result<Option<Statement>, PortError> {
        let Some(bytes) = self
            .dir()
            .edition2_statement(&id.0)
            .await
            .map_err(|e| port_error(&e))?
        else {
            return Ok(None);
        };
        let Some(row_id) = row_of(&bytes) else {
            return Ok(None);
        };
        Ok(Some(Statement {
            statement_id: *id,
            row_id,
            bytes: Arc::from(bytes),
        }))
    }

    async fn get_for_peer(
        &self,
        peer: &PeerRef,
        id: &StatementId,
    ) -> Result<Option<Statement>, PortError> {
        self.settling.settled(id).await;
        let got = self
            .engine
            .statement_for_peer_by_statement(&peer.0.to_string(), &id.0)
            .await;
        let Some(bytes) = get_for_peer_answer(got, &self.get_for_peer_unservable)? else {
            return Ok(None);
        };
        // A genesis bundle voice has no row: the engine serves it by its own
        // statement id, so that id stands as its row here.
        let row_id = row_of(&bytes).unwrap_or(RowId(id.0));
        Ok(Some(Statement {
            statement_id: *id,
            row_id,
            bytes: Arc::from(bytes),
        }))
    }

    fn presents_disclosures(&self, bytes: &[u8]) -> bool {
        ciris_persist::federation::erasable::split(bytes).is_some_and(|(_, set)| !set.is_empty())
    }

    async fn fetch_disclosures(
        &self,
        peer: &PeerRef,
        row: &RowId,
    ) -> Result<Option<Vec<Vec<u8>>>, PortError> {
        use ciris_persist::ask::disclosures::Fetched;
        let got = self
            .engine
            .fetch_disclosures(&peer.0.to_string(), &EngineRowId(row.0))
            .await
            .map_err(|e| PortError::Unavailable(format!("disclosures: {e}")))?;
        // One answer for everything but a readable set: a stranger, a row
        // still waiting, an undecided audience, an empty or erased set, and a
        // set kept sealed all read as nothing.
        Ok(match got {
            Fetched::Disclosed(set) if !set.is_empty() => Some(set.disclosures),
            _ => None,
        })
    }

    async fn put_disclosures(
        &self,
        presenter: &PeerRef,
        row: &RowId,
        set: &[Vec<u8>],
    ) -> Result<SetKept, PortError> {
        let out = self.offer_set(presenter, row, set).await;
        if matches!(
            out,
            Ok(SetKept::NotInAudience | SetKept::NoRow) | Err(PortError::Unavailable(_))
        ) {
            self.unjudged.keep(unjudged::Unjudged::new(
                presenter.clone(),
                *row,
                set.to_vec(),
            ));
        }
        out
    }

    async fn settle_disclosures(&self) -> usize {
        let mut kept = 0;
        for u in self.unjudged.take() {
            match self.offer_set(&u.presenter, &u.row, &u.set).await {
                Ok(SetKept::Kept { new, .. }) => kept += usize::from(new > 0),
                Ok(SetKept::NotInAudience | SetKept::NoRow) | Err(_) => self.unjudged.keep(u),
                // Erased, withdrawn, or not this row's: it is never kept.
                Ok(_) => {}
            }
        }
        kept
    }

    async fn disclosures_wanted_since(
        &self,
        cursor: Option<[u8; 32]>,
        limit: u32,
    ) -> Result<(Vec<RowId>, Option<[u8; 32]>), PortError> {
        let Some(me) = self.dir().node_key_id() else {
            return Ok((Vec::new(), cursor));
        };
        let (rows, next) = self
            .engine
            .disclosures_wanted_since(&me, cursor.as_ref(), limit)
            .await
            .map_err(|e| PortError::Unavailable(format!("disclosures: {e}")))?;
        // Content the engine is still storing is not missing.
        let rows = rows.into_iter().map(|r| RowId(r.0));
        Ok((rows.filter(|r| !self.settling.has_row(r)).collect(), next))
    }

    async fn has(&self, id: &StatementId) -> Result<bool, PortError> {
        Ok(self
            .dir()
            .edition2_statement(&id.0)
            .await
            .map_err(|e| port_error(&e))?
            .is_some())
    }

    async fn statements_of(&self, row: &RowId) -> Result<Vec<StatementId>, PortError> {
        let voices = self
            .dir()
            .edition2_voices(&EngineRowId(row.0))
            .await
            .map_err(|e| port_error(&e))?;
        Ok(voices
            .iter()
            .filter_map(|b| statement_id_of(b).map(StatementId))
            .collect())
    }

    async fn since(&self, cursor: Option<Cursor>, limit: usize) -> Result<Page, PortError> {
        let want = limit.min(PAGE_CAP);
        let mut from = cursor.map(|c| StatementCursor {
            admitted_us: c.admitted_us,
            statement_id: c.statement_id,
        });
        let mut items: Vec<FeedItem> = Vec::new();
        // A statement that is not a row statement is skipped and the read
        // goes on past it, so one of them cannot stall a feed.
        loop {
            let room = want - items.len();
            let fetch = u32::try_from(room + 1).unwrap_or(u32::MAX);
            let served = self
                .dir()
                .edition2_statements_since(from.as_ref(), fetch)
                .await
                .map_err(|e| port_error(&e))?;
            let reached_end = served.len() <= room;
            for s in served.iter().take(room) {
                from = Some(s.cursor);
                match feed_item_of(s)? {
                    Some(item) => items.push(item),
                    None => {
                        self.non_row_skipped.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            if reached_end {
                return Ok(Page { items, more: false });
            }
            if items.len() >= want {
                return Ok(Page { items, more: true });
            }
        }
    }

    async fn held_reason(&self, row: &RowId) -> Result<Option<WaitKind>, PortError> {
        self.wait_of_row(row).await
    }

    async fn person_rows(
        &self,
        identity: &str,
        peer: &PeerRef,
        limit: u32,
        cursor: Option<&RowId>,
    ) -> Result<PersonPage, PortError> {
        let after = cursor.map(|r| EngineRowId(r.0));
        let page = self
            .engine
            .person_rows(
                &identity.to_owned(),
                &peer.0.to_string(),
                usize::try_from(limit).unwrap_or(usize::MAX),
                after.as_ref(),
            )
            .await
            .map_err(|e| PortError::Unavailable(format!("person_rows: {e}")))?;
        let dir = self.dir();
        let mut rows = Vec::with_capacity(page.rows.len());
        for r in page.rows {
            // The family of the row, read from one of its statements: the
            // handler's reachability rule names families.
            let mut family: Arc<str> = Arc::from("");
            if let Some(first) = r.statements.first() {
                if let Some(bytes) = dir
                    .edition2_statement(first)
                    .await
                    .map_err(|e| port_error(&e))?
                {
                    if let Ok(fi) = feed_item(&bytes) {
                        family = Arc::from(fi.family.as_str());
                    }
                }
            }
            rows.push(PersonRowOut {
                row: RowId(r.row.0),
                family,
                statements: r.statements.iter().map(|s| StatementId(*s)).collect(),
                class: serving_class(r.class),
            });
        }
        Ok(PersonPage {
            rows,
            next: page.next.map(|r| RowId(r.0)),
            work: PersonWork {
                store_reads: page.work.store_reads,
                candidates: page.work.candidates,
            },
        })
    }

    async fn may_receive(&self, peer: &PeerRef, id: &StatementId) -> Result<MayReceive, PortError> {
        // The engine's read is per row; the port asks per statement.
        let Some(bytes) = self
            .dir()
            .edition2_statement(&id.0)
            .await
            .map_err(|e| port_error(&e))?
        else {
            return Ok(MayReceive::Waiting(WaitKind::Other(Arc::from(
                AUDIENCE_NOT_HELD,
            ))));
        };
        let Some(row) = row_of(&bytes) else {
            // A signed object has no placement; the engine says so as an
            // undecided answer, so it is asked the same way below.
            self.audience_waits.fetch_add(1, Ordering::Relaxed);
            return Ok(MayReceive::Waiting(WaitKind::Other(Arc::from(
                AUDIENCE_UNDECIDED,
            ))));
        };
        let dir = self.dir();
        let ans = audience_answer(
            engine_may_receive(dir.as_ref(), &EngineRowId(row.0), &peer.0.to_string()).await,
        )
        .map_err(|e| audience_error(&e))?;
        let (out, lacks) = may_receive_from(&ans);
        if matches!(out, MayReceive::Waiting(_)) {
            self.audience_waits.fetch_add(1, Ordering::Relaxed);
            self.audience_lacks
                .fetch_add(lacks as u64, Ordering::Relaxed);
        }
        Ok(out)
    }

    async fn room_member(&self, room: &[u8; 32], key: &[u8; 32]) -> Result<RoomMember, PortError> {
        self.room_member_impl(room, key).await
    }

    async fn node_member(
        &self,
        room: &[u8; 32],
        node: &[u8; 32],
    ) -> Result<NodeStanding, PortError> {
        self.node_member_impl(room, node).await
    }

    async fn node_answers_for(
        &self,
        node: &[u8; 32],
        key: &[u8; 32],
    ) -> Result<AnswersFor, PortError> {
        self.node_answers_for_impl(node, key).await
    }

    async fn room_of_key(&self, key: &[u8; 32]) -> Result<Option<[u8; 32]>, PortError> {
        self.room_of_key_impl(key).await
    }

    async fn room_voices(&self, room: &[u8; 32]) -> Result<RoomVoices, PortError> {
        self.room_voices_impl(room).await
    }

    async fn earlier_grants_about(
        &self,
        sub: &str,
        room: &str,
    ) -> Result<Vec<EarlierGrant>, PortError> {
        self.earlier_grants_about_impl(sub, room).await
    }

    async fn unreached(
        &self,
        room: &str,
        minter: &str,
        epoch: u64,
    ) -> Result<Unreached, PortError> {
        self.unreached_impl(room, minter, epoch).await
    }

    async fn concluded_grants_to(&self, voice: &str) -> Result<Vec<ConcludedGrant>, PortError> {
        self.concluded_grants_to_impl(voice).await
    }

    async fn may_receive_rows(
        &self,
        peer: &PeerRef,
        rows: &[(StatementId, RowId)],
    ) -> Result<Vec<MayReceive>, PortError> {
        // The caller holds each statement's row id (the feed read gave it):
        // no statement is read back and decoded here to learn it again. One
        // audience context for the page; each row answered over it, in order.
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let dir = self.dir();
        let ctx = AudienceContext::load(dir.as_ref())
            .await
            .map_err(|e| audience_error(&e))?;
        let key = peer.0.to_string();
        let mut out = Vec::with_capacity(rows.len());
        for (_, row) in rows {
            let row = EngineRowId(row.0);
            let ans = audience_answer(may_receive_in(dir.as_ref(), &ctx, &row, &key).await)
                .map_err(|e| audience_error(&e))?;
            let (m, lacks) = may_receive_from(&ans);
            if matches!(m, MayReceive::Waiting(_)) {
                self.audience_waits.fetch_add(1, Ordering::Relaxed);
                self.audience_lacks
                    .fetch_add(lacks as u64, Ordering::Relaxed);
            }
            out.push(m);
        }
        Ok(out)
    }

    async fn may_receive_many(
        &self,
        peer: &PeerRef,
        ids: &[StatementId],
    ) -> Result<Vec<MayReceive>, PortError> {
        // One audience context for the whole page: loaded once, and each row
        // answered over it, in the order asked, one per id; a statement not
        // held or with no placement is a wait and is not put to the engine.
        // The rows are asked one by one here (persist's `may_receive_many` is
        // this loop) so that one row's wait on rows answers THAT row (#1079):
        // persist v62.1.0 fails its whole page at a row whose owner reading
        // waits. A row's fault still fails the page; the driver asks such a
        // page again row by row.
        let dir = self.dir();
        let mut out: Vec<Option<MayReceive>> = Vec::with_capacity(ids.len());
        let mut rows: Vec<EngineRowId> = Vec::new();
        let mut at: Vec<usize> = Vec::new();
        for (i, id) in ids.iter().enumerate() {
            let held = dir
                .edition2_statement(&id.0)
                .await
                .map_err(|e| port_error(&e))?;
            match held.as_deref().map(row_of) {
                None => out.push(Some(MayReceive::Waiting(WaitKind::Other(Arc::from(
                    AUDIENCE_NOT_HELD,
                ))))),
                Some(None) => {
                    self.audience_waits.fetch_add(1, Ordering::Relaxed);
                    out.push(Some(MayReceive::Waiting(WaitKind::Other(Arc::from(
                        AUDIENCE_UNDECIDED,
                    )))));
                }
                Some(Some(row)) => {
                    rows.push(EngineRowId(row.0));
                    at.push(i);
                    out.push(None);
                }
            }
        }
        if !rows.is_empty() {
            let ctx = AudienceContext::load(dir.as_ref())
                .await
                .map_err(|e| audience_error(&e))?;
            let key = peer.0.to_string();
            for (i, row) in at.into_iter().zip(rows.iter()) {
                let ans = audience_answer(may_receive_in(dir.as_ref(), &ctx, row, &key).await)
                    .map_err(|e| audience_error(&e))?;
                let (m, lacks) = may_receive_from(&ans);
                if matches!(m, MayReceive::Waiting(_)) {
                    self.audience_waits.fetch_add(1, Ordering::Relaxed);
                    self.audience_lacks
                        .fetch_add(lacks as u64, Ordering::Relaxed);
                }
                out[i] = Some(m);
            }
        }
        out.into_iter()
            .map(|m| {
                m.ok_or_else(|| PortError::Corrupt("audience read: unanswered row".to_owned()))
            })
            .collect()
    }

    /// Persist's `ask::reads::may_show_address`: No for a peer `me` refuses,
    /// read before all else (v63.4.0); Yes for a node of `me`'s own person, for
    /// a peer `me`'s person added or accepted (a live owner binding addressed to
    /// it), and for a peer one of `me`'s standing route rows is addressed to. A
    /// route row placed for everyone or in a room does not count: the route
    /// rows' audience (`may_show_route`) is Yes to anyone for an announced node.
    async fn may_go_direct(&self, me: &PeerRef, peer: &PeerRef) -> Result<MayShow, PortError> {
        let dir = self.dir();
        let ctx = AudienceContext::load(dir.as_ref())
            .await
            .map_err(|e| audience_error(&e))?;
        let (me, peer) = (me.0.to_string(), peer.0.to_string());
        match engine_may_show_address(dir.as_ref(), &ctx, &me, &peer).await {
            Ok(a) => Ok(may_show_from(&a)),
            // A wait raised as an error is the answer it is (#1079).
            Err(ShowError::Audience(AudienceError::Waiting { lacks })) => {
                Ok(may_show_from(&EngineMayReceive::Waiting { lacks }))
            }
            Err(ShowError::Audience(e)) => Err(audience_error(&e)),
            Err(ShowError::Read(e)) => Err(read_error(&e)),
        }
    }

    async fn refuses(&self, me: &PeerRef, peer: &PeerRef) -> Result<Refuses, PortError> {
        use ciris_persist::ask::claims::{refused_at, RefusedAt};
        use ciris_persist::ask::seats::AskError;
        let wait = |lacks: Vec<EngineRowId>, what: &str| {
            Refuses::Waiting(lacks.first().map_or_else(
                || WaitKind::Other(Arc::from(what)),
                |r| WaitKind::MissingRow(RowId(r.0)),
            ))
        };
        match refused_at(self.dir().as_ref(), &me.0, &peer.0).await {
            Ok(RefusedAt::No) => Ok(Refuses::No),
            Ok(RefusedAt::Refused { .. }) => Ok(Refuses::Yes),
            Ok(RefusedAt::Waiting(lacks)) => Ok(wait(lacks, "a refusal's own reading")),
            Err(AskError::Waiting { lacks, .. }) => Ok(wait(lacks, "whose key it is")),
            Err(AskError::Directory(d)) => Err(port_error(&d)),
            Err(e) => Err(PortError::Corrupt(format!("refusal read: {e}"))),
        }
    }

    /// The call plane's question has no persist read: a wait, and the running
    /// call's roster decides (see the port's doc).
    async fn may_show_address(&self, _peer: &PeerRef) -> Result<MayShow, PortError> {
        unavailable("may_show_address")
    }

    async fn blob_plan(&self, row: &RowId) -> Result<PlanStep, PortError> {
        self.blob_plan_impl(row).await
    }

    async fn declared_size(&self, row: &RowId) -> Result<Option<u64>, PortError> {
        self.declared_size_impl(row).await
    }

    async fn plan_chunks(
        &self,
        row: &RowId,
        from_seq: u32,
        limit: u32,
    ) -> Result<Vec<ChunkEntry>, PortError> {
        self.plan_chunks_impl(row, from_seq, limit).await
    }

    async fn holders_of(&self, row: &RowId) -> Result<Holders, PortError> {
        self.holders_of_impl(row).await
    }

    async fn has_blobs(&self, row: &RowId, ids: &[BlobId]) -> Result<Vec<bool>, PortError> {
        self.has_blobs_impl(row, ids).await
    }

    async fn may_serve_blob(
        &self,
        peer: &PeerRef,
        row: &RowId,
        id: &BlobId,
    ) -> Result<MayServe, PortError> {
        self.may_serve_blob_impl(peer, row, id).await
    }

    async fn get_blob(&self, id: &BlobId) -> Result<Option<Arc<[u8]>>, PortError> {
        self.get_blob_impl(id).await
    }

    async fn blob_part(
        &self,
        id: &BlobId,
        from: u64,
        len: u32,
    ) -> Result<Option<crate::store_port::BlobPart>, PortError> {
        self.blob_part_impl(id, from, len).await
    }

    async fn receive_begin(
        &self,
        row: &RowId,
        id: &BlobId,
        declared: u32,
        _from: &PeerRef,
    ) -> Result<crate::store_port::ReceiveBegun, PortError> {
        self.receive_begin_impl(row, id, declared).await
    }

    async fn receive_write(
        &self,
        receiving: &mut crate::store_port::BlobReceiving,
        bytes: &[u8],
    ) -> Result<bool, PortError> {
        blobs::receive_write(receiving, bytes).await
    }

    async fn receive_finish(
        &self,
        receiving: crate::store_port::BlobReceiving,
    ) -> Result<AdoptOutcome, PortError> {
        self.receive_finish_impl(receiving).await
    }

    async fn receive_abort(&self, receiving: crate::store_port::BlobReceiving) {
        blobs::receive_abort(receiving).await;
    }

    async fn adopt_blobs(
        &self,
        row: &RowId,
        items: &[AdoptItem],
    ) -> Result<Vec<AdoptOutcome>, PortError> {
        self.adopt_blobs_impl(row, items).await
    }

    async fn owed_blobs(
        &self,
        after: Option<RowId>,
        limit: usize,
        max_size: Option<u64>,
    ) -> Result<Vec<RowId>, PortError> {
        self.owed_blobs_impl(after, limit, max_size).await
    }

    async fn read_plain(
        &self,
        row: &RowId,
        viewer: &PeerRef,
        offset: u64,
        len: u32,
    ) -> Result<ReadAnswer, PortError> {
        self.read_plain_impl(row, viewer, offset, len).await
    }

    async fn begin_blob(
        &self,
        _ctx: &[u8],
        declared_len: u64,
    ) -> Result<Result<BlobWriter, RefusalName>, PortError> {
        Ok(self.begin_blob_impl(declared_len))
    }

    async fn write_part(
        &self,
        w: BlobWriter,
        seq: u32,
        plaintext: &[u8],
    ) -> Result<WriteOutcome, PortError> {
        Ok(self.write_part_impl(w, seq, plaintext))
    }

    async fn finish_blob(
        &self,
        w: BlobWriter,
    ) -> Result<Result<Published, RefusalName>, PortError> {
        self.finish_blob_impl(w)
    }

    async fn abort_blob(&self, w: BlobWriter) -> Result<(), PortError> {
        self.abort_blob_impl(w);
        Ok(())
    }

    async fn received_by(&self, row: &RowId) -> Result<Vec<PeerRef>, PortError> {
        self.received_by_impl(row).await
    }

    async fn audience(&self, _id: &StatementId) -> Result<Option<Audience>, PortError> {
        unavailable("audience")
    }

    async fn id_of(&self, bytes: &[u8]) -> Result<Option<(StatementId, RowId)>, PortError> {
        let (Some(s), Some(r)) = (statement_id_of(bytes), EngineRowId::of_statement(bytes)) else {
            return Ok(None);
        };
        Ok(Some((StatementId(s), RowId(r.0))))
    }

    async fn statement_id_of(&self, bytes: &[u8]) -> Result<Option<StatementId>, PortError> {
        Ok(statement_id_of(bytes).map(StatementId))
    }

    async fn accord_set(
        &self,
        max_statements: usize,
        max_bytes: usize,
    ) -> Result<PortAccordSet, PortError> {
        let dir = self.dir();
        let set = accord_set(dir.as_ref(), max_statements, max_bytes)
            .await
            .map_err(|e| accord_error(&e))?;
        Ok(accord_out(&set, &self.cited_other, &self.uncounted))
    }

    async fn apply_object(
        &self,
        from: &PeerRef,
        statements: &[Arc<[u8]>],
    ) -> Result<PutOutcome, PortError> {
        self.apply_object_impl(from, statements).await
    }

    async fn record_dial_hints(&self, code: &ContactCode) -> Result<DialHints, PortError> {
        let decoded = decode_contact_code(code)?;
        let nodes = contact_nodes(&decoded);
        let identity = (decoded.kind == FedKind::User)
            .then(|| ciris_verify_core::edition2::identity_ref(&decoded.kid));
        let kind = match decoded.kind {
            FedKind::User => Some(EngineContactKind::User),
            FedKind::Node => Some(EngineContactKind::Node),
            _ => None,
        };
        let mut first: Option<DialHints> = None;
        for (kid, endpoint) in nodes {
            let mut hints = Vec::new();
            for h in &endpoint.hints {
                // A hint the parser cannot name is skipped, as a dialler skips it.
                if let Ok((tag, body)) = ciris_verify_core::edition2::fedcode::hint_parts(h) {
                    hints.push(EngineDialHint { tag, body });
                }
            }
            let node = ciris_verify_core::edition2::identity_ref(&kid);
            let record = EngineDialHints {
                node: node.clone(),
                transport_identity: endpoint.transport_identity.to_vec(),
                hints,
                identity: identity.clone(),
                kind,
                recorded_at_ms: 0,
            };
            self.engine
                .record_dial_hints(record)
                .await
                .map_err(|e| contact_port_error(&e))?;
            if first.is_none() {
                first = Some(DialHints {
                    node: PeerRef::new(&node),
                    transport_identity: Box::new(endpoint.transport_identity),
                    hints: endpoint
                        .hints
                        .iter()
                        .filter_map(|h| {
                            ciris_verify_core::edition2::fedcode::hint_parts(h)
                                .ok()
                                .map(|(tag, body)| DialHint { tag, body })
                        })
                        .collect(),
                    identity: identity.as_deref().map(PeerRef::new),
                    kind: match decoded.kind {
                        FedKind::User => Some(ContactKind::User),
                        FedKind::Node => Some(ContactKind::Node),
                        _ => None,
                    },
                });
            }
        }
        // A user code carries several nodes and the port answers the first;
        // every one is recorded. A code with no node has nothing to dial.
        first.ok_or_else(|| PortError::Corrupt("contact code names no node".to_owned()))
    }

    async fn admit_dialled_hello(
        &self,
        code: &ContactCode,
        statements: &[(RowId, Arc<[u8]>)],
    ) -> Result<AnchorOutcome, PortError> {
        let decoded = decode_contact_code(code)?;
        let mut refusal: Option<&'static str> = None;
        for (kid, _) in contact_nodes(&decoded) {
            let dialled = ciris_verify_core::edition2::identity_ref(&kid);
            let stmts: Vec<&[u8]> = statements.iter().map(|(_, b)| &b[..]).collect();
            let (record, route) = match engine_contact::pre_seal_rows(&dialled, &stmts) {
                Ok(p) => p,
                Err(EngineError::MalformedRow { reason, .. }) => {
                    refusal.get_or_insert(reason);
                    continue;
                }
                Err(e) => return Err(port_error(&e)),
            };
            return match self
                .engine
                .admit_pre_seal_answer(&dialled, record, route)
                .await
            {
                Ok(a) => Ok(anchor_outcome_of(&a, PeerRef::new(&dialled))),
                Err(EngineError::MalformedRow { reason, .. }) => {
                    Ok(AnchorOutcome::Refused { token: reason })
                }
                Err(e) => Err(port_error(&e)),
            };
        }
        Ok(AnchorOutcome::Refused {
            token: refusal.unwrap_or("code_node_key_mismatch"),
        })
    }

    async fn own_owner_rows(&self) -> Result<Option<crate::store_port::OwnerRows>, PortError> {
        use ciris_persist::ask::seats::{devices_of, owner_heads, owner_reading};
        use ciris_persist::federation::edition2::emit::KEY_RECORD_FAMILY;
        let node = self
            .engine
            .local_derived_key_id()
            .await
            .map_err(|e| PortError::Unavailable(format!("own_owner_rows: node key: {e}")))?;
        let dir = self.dir();
        // This device's own reading (CC 2.7.9): its later rows close older heads for it.
        let own = self.reported_keys();
        // The node's own owner binding, read over the store's rows about the
        // node: the newest live one that is for everybody, else the newest for the
        // person's own nodes. One that is addressed to a contact is for that contact
        // alone, and nobody else can use it.
        let heads = owner_heads(dir.as_ref(), &node)
            .await
            .map_err(|e| PortError::Unavailable(format!("own_owner_rows: {e}")))?;
        let mut row = None;
        for head in heads.head.into_iter().chain(heads.further_heads) {
            match self.placed_for(&head).await? {
                Some(PlacedFor::Everyone) => {
                    row = Some(head);
                    break;
                }
                Some(PlacedFor::OwnNodes) => row = row.or(Some(head)),
                None => {}
            }
        }
        let Some(row) = row else {
            return Ok(None);
        };
        let Some(owner) = owner_reading(
            dir.as_ref(),
            &node,
            std::slice::from_ref(&row),
            ciris_persist::ask::seats::Reader::of_keys(own.as_ref()),
        )
        .await
        .map_err(|e| PortError::Unavailable(format!("own_owner_rows: {e}")))?
        .owner
        else {
            return Ok(None);
        };
        let nob_owner = owner;
        let binding: Vec<Arc<[u8]>> = dir
            .edition2_voices(&row)
            .await
            .map_err(|e| port_error(&e))?
            .into_iter()
            .map(|v| Arc::from(v.as_slice()))
            .collect();
        if binding.is_empty() {
            return Ok(None);
        }
        // The person's own key record (its `sub` is the person's key). The
        // dialler's owner check refuses one that is not the code's person's.
        let records = dir
            .edition2_statements_about(KEY_RECORD_FAMILY, &nob_owner)
            .await
            .map_err(|e| port_error(&e))?;
        let Some(record) = records.first() else {
            return Ok(None);
        };
        // The person's live device occurrence on this node: the one a contact
        // seals to. This node's own key first; else every live device of the
        // person that carries the room-binding key.
        // Every row of a device, the oldest first: the newest one may be addressed to a
        // contact, as its binding.
        let devices = devices_of(
            dir.as_ref(),
            &nob_owner,
            true,
            ciris_persist::ask::seats::Reader::of_keys(own.as_ref()),
        )
        .await
        .map_err(|e| PortError::Unavailable(format!("own_owner_rows: devices: {e}")))?;
        let mut newest = std::collections::BTreeMap::new();
        for d in &devices {
            let Some(row) = d.occurrence_row.as_ref() else {
                continue;
            };
            if d.live
                && d.room_binding_xwing_pubkey.is_some()
                && self.placed_for(row).await?.is_some()
                && ciris_persist::ask::seats::occurrence_concluded(dir.as_ref(), row)
                    .await
                    .unwrap_or(false)
            {
                newest.insert(d.key.clone(), row);
            }
        }
        let sealable: Vec<_> = newest.iter().map(|(k, r)| (*k == node, *r)).collect();
        let mine: Vec<_> = sealable.iter().filter(|(own, _)| *own).collect();
        let pick: Vec<_> = if mine.is_empty() {
            sealable.iter().collect()
        } else {
            mine
        };
        let mut occurrences: Vec<Arc<[u8]>> = Vec::new();
        for (_, row) in pick {
            for v in dir.edition2_voices(row).await.map_err(|e| port_error(&e))? {
                occurrences.push(Arc::from(v.as_slice()));
            }
        }
        Ok(Some(crate::store_port::OwnerRows {
            owner: PeerRef::new(&nob_owner),
            key_record: Arc::from(record.as_slice()),
            binding,
            occurrences,
        }))
    }

    async fn admit_peer_owner(
        &self,
        peer: &PeerRef,
        owner_key_record: &[u8],
        binding: &[Arc<[u8]>],
    ) -> Result<OwnerOutcome, PortError> {
        use ciris_persist::federation::edition2::ingest::statement_kid;
        let Some(kid) = statement_kid(owner_key_record) else {
            return Ok(OwnerOutcome::Refused {
                token: "code_owner_mismatch",
            });
        };
        let identity = ciris_verify_core::edition2::identity_ref(&kid);
        match self
            .engine
            .admit_contact_owner_rows(&peer.0, &identity, owner_key_record, binding)
            .await
        {
            Ok(o) => self.owner_outcome(&o, binding).await,
            Err(EngineError::MalformedRow { reason, .. }) => {
                Ok(OwnerOutcome::Refused { token: reason })
            }
            Err(e) => Err(port_error(&e)),
        }
    }

    async fn admit_contact_owner(
        &self,
        code: &ContactCode,
        owner_key_record: &[u8],
        binding: &[Arc<[u8]>],
    ) -> Result<OwnerOutcome, PortError> {
        let decoded = decode_contact_code(code)?;
        if decoded.kind != FedKind::User {
            // A node code has no owner step: nothing to check, nothing stored.
            return Ok(OwnerOutcome::Admitted { resolved: false });
        }
        let identity = ciris_verify_core::edition2::identity_ref(&decoded.kid);
        let mut refusal: Option<&'static str> = None;
        for (kid, _) in contact_nodes(&decoded) {
            let node = ciris_verify_core::edition2::identity_ref(&kid);
            match self
                .engine
                .admit_contact_owner_rows(&node, &identity, owner_key_record, binding)
                .await
            {
                Ok(o) => return self.owner_outcome(&o, binding).await,
                // Nothing stored on a refusal: try the code's next node.
                Err(EngineError::MalformedRow { reason, .. }) => {
                    refusal.get_or_insert(reason);
                }
                Err(e) => return Err(port_error(&e)),
            }
        }
        Ok(OwnerOutcome::Refused {
            token: refusal.unwrap_or("code_owner_binding_not_for_node"),
        })
    }

    fn row_facts(&self, bytes: &[u8]) -> Option<super::RowFacts> {
        row_facts_of(bytes)
    }

    fn stranger_facts(&self, bytes: &[u8]) -> Option<super::StrangerFacts> {
        stranger_facts_of(bytes)
    }

    async fn key_held_since(&self, key: &PeerRef) -> Result<Option<i64>, PortError> {
        self.first_held_ms(&key.0).await
    }

    async fn takes_out(&self, bytes: &[u8], at_ms: i64) -> Result<bool, PortError> {
        self.takes_out_impl(bytes, at_ms).await
    }

    async fn signers_naming(&self, row: &RowId) -> Result<Vec<PeerRef>, PortError> {
        self.signers_naming_impl(row).await
    }

    async fn signers_of(&self, row: &RowId) -> Result<Vec<PeerRef>, PortError> {
        self.signers_of_rows([EngineRowId(row.0)]).await
    }

    async fn rows_signed_by(&self, key: &PeerRef) -> Result<Vec<RowId>, PortError> {
        self.rows_signed_by_impl(key).await
    }

    async fn check_hello(
        &self,
        statements: &[(RowId, Arc<[u8]>)],
        at_ms: i64,
    ) -> Result<Option<super::CheckedHello>, PortError> {
        use ciris_persist::ask::reads::KeyState;
        use ciris_persist::ask::route_read::key_state_of;
        let mut seen: Vec<Arc<str>> = Vec::new();
        for (_, b) in statements {
            let Some(node) = stranger_facts_of(b).and_then(|f| f.signed_by) else {
                continue;
            };
            if seen.contains(&node) {
                continue;
            }
            seen.push(Arc::clone(&node));
            let Some(route) = checked_route_of(&node, statements, at_ms) else {
                continue;
            };
            let held = self.statements_of(&RowId(route.row_id.0)).await?;
            if !held.is_empty() {
                continue;
            }
            match key_state_of(self.dir().as_ref(), &node, at_ms).await {
                Ok(KeyState::Revoked) => continue,
                Ok(KeyState::Live | KeyState::Lapsed) => {}
                Err(e) if route_wait_of(&e).is_some() => continue,
                Err(e) => return Err(route_read_error(&e)),
            }
            let Some(transit) = route.transit_xwing_pubkey else {
                continue;
            };
            return Ok(Some(super::CheckedHello {
                node: PeerRef(node),
                destination_hash: route.destination_hash,
                transit,
            }));
        }
        Ok(None)
    }

    async fn trusted_signers(&self) -> Result<Vec<PeerRef>, PortError> {
        let mut out = self.serve_seats().await?;
        if let Ok(own) = self.node_identities(None).await {
            out.extend(own.names.iter().map(|n| PeerRef(Arc::clone(n))));
        }
        // A holder's invocation must reach a node whoever carries it.
        let holders = self
            .engine
            .accord_holders()
            .await
            .map_err(|e| PortError::Unavailable(format!("trusted_signers: {e}")))?;
        out.extend(holders.iter().map(|h| PeerRef::new(&h.identity_ref)));
        Ok(out)
    }

    async fn serve_seats(&self) -> Result<Vec<PeerRef>, PortError> {
        let seats = self
            .engine
            .seats_in_force_for_node()
            .await
            .map_err(|e| PortError::Unavailable(format!("serve_seats: {e}")))?;
        Ok(seats
            .iter()
            .map(|s| PeerRef::new(&s.identity_ref))
            .collect())
    }

    async fn node_identities(
        &self,
        node: Option<&PeerRef>,
    ) -> Result<super::NodeIdentities, PortError> {
        use ciris_persist::ask::seats::{
            devices_of, owner_heads, owner_reading, person_of_key, AskError,
        };
        let node =
            match node {
                Some(n) => n.0.to_string(),
                None => self.engine.local_derived_key_id().await.map_err(|e| {
                    PortError::Unavailable(format!("node_identities: node key: {e}"))
                })?,
            };
        let dir = self.dir();
        // This device's own reading (CC 2.7.9): its later rows close older heads for it.
        let own = self.reported_keys();
        let mut names: Vec<Arc<str>> = vec![Arc::from(node.as_str())];
        let add = |k: &str, names: &mut Vec<Arc<str>>| {
            if !k.is_empty() && !names.iter().any(|x| x.as_ref() == k) {
                names.push(Arc::from(k));
            }
        };
        // Each reading that waits on rows not held yet leaves its names out:
        // a later refresh reads them. Any other failure is the store's.
        let soft = |e: AskError| -> Result<(), PortError> {
            if matches!(e, AskError::Waiting { .. }) {
                Ok(())
            } else {
                Err(PortError::Unavailable(format!("node_identities: {e}")))
            }
        };
        match owner_heads(dir.as_ref(), &node).await {
            Ok(h) => {
                if let Some(row) = h.head {
                    match owner_reading(
                        dir.as_ref(),
                        &node,
                        std::slice::from_ref(&row),
                        ciris_persist::ask::seats::Reader::of_keys(own.as_ref()),
                    )
                    .await
                    {
                        Ok(o) => {
                            if let Some(owner) = o.owner {
                                add(&owner, &mut names);
                            }
                        }
                        Err(e) => soft(e)?,
                    }
                }
            }
            Err(e) => soft(e)?,
        }
        let mut persons: Vec<String> = Vec::new();
        for k in names.clone() {
            match person_of_key(
                dir.as_ref(),
                &k.to_string(),
                ciris_persist::ask::seats::Reader::of_keys(own.as_ref()),
            )
            .await
            {
                Ok(Some(p)) => {
                    add(&p, &mut names);
                    if !persons.contains(&p) {
                        persons.push(p);
                    }
                }
                Ok(None) => {}
                Err(e) => soft(e)?,
            }
        }
        for p in persons {
            match devices_of(
                dir.as_ref(),
                &p,
                false,
                ciris_persist::ask::seats::Reader::of_keys(own.as_ref()),
            )
            .await
            {
                Ok(ds) => {
                    for d in ds.iter().filter(|d| d.live) {
                        add(&d.key, &mut names);
                    }
                }
                Err(e) => soft(e)?,
            }
        }
        Ok(super::NodeIdentities {
            node: Some(PeerRef::new(&node)),
            names,
        })
    }

    async fn bootstrap_hints(&self) -> Result<BootstrapHints, PortError> {
        use ciris_verify_core::edition2::fedcode::Hint;
        let seats = match self.engine.seats_in_force_for_node().await {
            Ok(seats) => seats,
            // Whom to dial is asked before anything else is known: with no
            // answer a new device could reach nobody, so the seats its build
            // carries are named instead.
            Err(e) => {
                let Some(seats) = built_in_seats(self.anchor.as_ref()) else {
                    return Err(PortError::Unavailable(format!("bootstrap_hints: {e}")));
                };
                self.bootstrap_built_in.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    seats = seats.len(),
                    "the store could not name the seats in force; dialling the built-in bundle's"
                );
                seats
            }
        };
        if seats.is_empty() {
            self.note_no_bundle().await;
        }
        let mut out = BootstrapHints::default();
        let hints = seats.into_iter().flat_map(|s| {
            let seat = s.identity_ref;
            s.dial_hints.into_iter().map(move |h| (seat.clone(), h))
        });
        for (seat, hint) in hints {
            // A hint of a kind no reader knows is skipped, not counted.
            if matches!(hint, Hint::Unknown { .. }) {
                continue;
            }
            let (kind, host, port) = match hint {
                Hint::Tcp { host, port } => (BootstrapKind::Tcp, host, port),
                Hint::Udp { host, port } => (BootstrapKind::Udp, host, port),
                Hint::Auto { .. } => {
                    *out.skipped.entry("auto").or_insert(0) += 1;
                    continue;
                }
                Hint::RNode { .. } => {
                    *out.skipped.entry("rnode").or_insert(0) += 1;
                    continue;
                }
                Hint::Http { .. } => {
                    *out.skipped.entry("http").or_insert(0) += 1;
                    continue;
                }
                Hint::I2p { .. } => {
                    *out.skipped.entry("i2p").or_insert(0) += 1;
                    continue;
                }
                Hint::Kiss { .. } => {
                    *out.skipped.entry("kiss").or_insert(0) += 1;
                    continue;
                }
                Hint::Ble => {
                    *out.skipped.entry("ble").or_insert(0) += 1;
                    continue;
                }
                _ => {
                    *out.skipped.entry("other").or_insert(0) += 1;
                    continue;
                }
            };
            out.hints.push(BootstrapHint {
                seat: PeerRef::new(&seat),
                kind,
                host,
                port,
            });
        }
        Ok(out)
    }

    async fn node_route(&self, node: &PeerRef, at_ms: i64) -> Result<RouteAnswer, PortError> {
        let dir = self.dir();
        let read = async {
            let reader = self.root_reader().await?;
            let a = route_of_node(dir.as_ref(), &node.0, at_ms, reader.as_ref()).await?;
            Ok((a, reader))
        };
        match read.await {
            Ok((a, reader)) => match route_class(a) {
                RouteClass::Usable { route, pinned } => {
                    match self
                        .admission_set_of_route(&route, at_ms, reader.as_ref())
                        .await?
                    {
                        Closure::Route(route) => Ok(RouteAnswer::Usable {
                            route: *route,
                            pinned,
                        }),
                        Closure::Unusable => {
                            self.route_unusable.fetch_add(1, Ordering::Relaxed);
                            Ok(RouteAnswer::Unusable(ROUTE_NO_TRANSIT_KEY))
                        }
                        Closure::Wait(w) => Ok(RouteAnswer::Waiting(w)),
                        Closure::NoRoute => Ok(RouteAnswer::NoRoute),
                        Closure::Contested(n) => {
                            self.route_contested.fetch_add(1, Ordering::Relaxed);
                            Ok(RouteAnswer::Contested(n))
                        }
                        Closure::TooLarge => Ok(RouteAnswer::Unusable(ROUTE_ADMISSION_TOO_LARGE)),
                    }
                }
                RouteClass::NoRoute => Ok(RouteAnswer::NoRoute),
                RouteClass::Contested(n) => {
                    self.route_contested.fetch_add(1, Ordering::Relaxed);
                    Ok(RouteAnswer::Contested(n))
                }
                RouteClass::Waiting(w) => Ok(RouteAnswer::Waiting(w)),
            },
            Err(e) => route_wait_of(&e).map_or_else(
                || Err(route_read_error(&e)),
                |w| Ok(RouteAnswer::Waiting(w)),
            ),
        }
    }

    async fn transit_key(&self, node: &PeerRef, route: &RowId) -> Result<TransitKey, PortError> {
        use ciris_persist::ask::rows::{load_row, Error as RowsError, Loaded};
        let dir = self.dir();
        // The route row's key, as the engine reads a route from the row: its
        // occurrence key (the CWT `sub`).
        let loaded = load_row(dir.as_ref(), &EngineRowId(route.0))
            .await
            .map_err(|e| match &e {
                RowsError::Directory(d) => port_error(d),
                other => PortError::Corrupt(format!("transit key: route row: {other}")),
            })?;
        let row = match loaded {
            Loaded::Row(r) => r,
            // Asked for by id: a route row none of whose statements is proven
            // yet (persist 62.8, CC 2.6.1.8 step 8) reads as not held, and
            // waits on the row by name until its signer's proof lands.
            Loaded::Absent | Loaded::NotPresentable { .. } | Loaded::Unproven { .. } => {
                return Ok(TransitKey::Waiting(WaitKind::MissingRow(*route)));
            }
            // A signed object carries no route of any key.
            Loaded::Object { .. } => return Ok(TransitKey::OtherKey),
        };
        match engine_route_of(&row) {
            Ok(Some(r)) if *r.node_key == *node.0 => {}
            Ok(_) => return Ok(TransitKey::OtherKey),
            Err(e) => {
                return Err(PortError::Corrupt(format!(
                    "transit key: the route row does not read: {e}"
                )));
            }
        }
        // The key's identity types, from its own key records that verify by
        // their own signature; none held, or records that disagree, is a
        // wait and never "not a node".
        match identity_types_of(dir.as_ref(), &node.0)
            .await
            .map_err(|e| port_error(&e))?
        {
            None => Ok(TransitKey::Waiting(WaitKind::MissingKey(
                node.0.to_string(),
            ))),
            Some(t) if t.iter().any(|x| x == identity_type::NODE) => Ok(TransitKey::Node),
            Some(_) => Ok(TransitKey::NotANode),
        }
    }

    async fn node_at(&self, destination: &[u8; 16], at_ms: i64) -> Result<NodeAtAnswer, PortError> {
        let dir = self.dir();
        let read = async {
            let reader = self.root_reader().await?;
            nodes_at(dir.as_ref(), *destination, at_ms, reader.as_ref()).await
        };
        match read.await {
            Ok(n) => Ok(nodes_answer(&n, &self.destination_ambiguous)),
            Err(e) => route_wait_of(&e).map_or_else(
                || Err(route_read_error(&e)),
                |w| Ok(NodeAtAnswer::Waiting(w)),
            ),
        }
    }

    async fn routes_changed_since(
        &self,
        cursor: Option<Cursor>,
        limit: usize,
    ) -> Result<(Vec<PeerRef>, Option<Cursor>), PortError> {
        let from = cursor.map(|c| StatementCursor {
            admitted_us: c.admitted_us,
            statement_id: c.statement_id,
        });
        let page = node_routes_changed_since(
            self.dir().as_ref(),
            from.as_ref(),
            u32::try_from(limit).unwrap_or(u32::MAX),
        )
        .await
        .map_err(|e| read_error(&e))?;
        let next = page
            .next
            .map(|c| Cursor {
                admitted_us: c.admitted_us,
                statement_id: c.statement_id,
            })
            .or(cursor);
        Ok((changed_peers(&page.changes), next))
    }

    async fn may_offer_blob(
        &self,
        peer: &PeerRef,
        row: &RowId,
        id: &BlobId,
        link: &crate::store_port::BlobLink,
        bytes_held: bool,
    ) -> Result<crate::store_port::BlobVerdict, PortError> {
        self.may_offer_blob_impl(peer, row, id, link, bytes_held)
            .await
    }

    async fn may_receive_blob(
        &self,
        from: &PeerRef,
        row: &RowId,
        id: &BlobId,
        link: &crate::store_port::BlobLink,
    ) -> Result<crate::store_port::BlobVerdict, PortError> {
        self.may_receive_blob_impl(from, row, id, link).await
    }

    async fn own_blob_receipt(
        &self,
        row: &RowId,
        id: &BlobId,
        state: crate::store_port::ReceiptState,
    ) -> Result<crate::store_port::OwnReceipt, PortError> {
        self.own_blob_receipt_impl(row, id, state).await
    }

    async fn sign_blob_receipt(
        &self,
        draft: &crate::store_port::ReceiptDraft,
    ) -> Result<Arc<[u8]>, PortError> {
        self.sign_blob_receipt_impl(draft).await
    }

    async fn cut_blob_if_withdrawn(&self, row: &RowId) -> Result<bool, PortError> {
        Box::pin(self.cut_blob_if_withdrawn_impl(row)).await
    }

    async fn mls_node_kid(&self) -> Result<[u8; 32], PortError> {
        self.mls_node_kid_impl().await
    }

    async fn mls_signer_seat(
        &self,
        device: &str,
    ) -> Result<crate::store_port::mls::MlsSignerSeat, PortError> {
        self.mls_signer_seat_impl(device).await
    }

    async fn mls_row_voice(
        &self,
        row: &RowId,
    ) -> Result<crate::store_port::mls::MlsRead<Option<String>>, PortError> {
        self.mls_row_voice_impl(row).await
    }

    async fn mls_draft_key_package(
        &self,
        pen: &crate::store_port::mls::MlsPen,
        req: &crate::store_port::mls::KeyPackageDraft,
    ) -> Result<crate::store_port::mls::MlsDraft, PortError> {
        Self::mls_draft_key_package_impl(pen, req)
    }

    async fn mls_draft_commit(
        &self,
        pen: &crate::store_port::mls::MlsPen,
        req: &crate::store_port::mls::CommitDraft,
    ) -> Result<crate::store_port::mls::MlsDraft, PortError> {
        Self::mls_draft_commit_impl(pen, req)
    }

    async fn mls_draft_welcome(
        &self,
        pen: &crate::store_port::mls::MlsPen,
        req: &crate::store_port::mls::WelcomeDraft,
    ) -> Result<crate::store_port::mls::MlsDraft, PortError> {
        Self::mls_draft_welcome_impl(pen, req)
    }

    async fn mls_draft_leaf_vouch(
        &self,
        pen: &crate::store_port::mls::MlsPen,
        req: &crate::store_port::mls::LeafVouchDraft,
    ) -> Result<crate::store_port::mls::MlsBlindDraft, PortError> {
        Self::mls_draft_leaf_vouch_impl(pen, req)
    }

    async fn mls_door_read(
        &self,
        presentation: &[u8],
        at: crate::store_port::mls::MlsDoorAt,
    ) -> Result<crate::store_port::mls::MlsDoorRead, PortError> {
        self.mls_door_read_impl(presentation, at).await
    }

    async fn mls_draft_ends(
        &self,
        room: &str,
        commit: crate::store_port::mls::MlsEndsDraft<'_>,
    ) -> Result<crate::store_port::mls::MlsRead<Vec<crate::store_port::mls::MlsVouchEnd>>, PortError>
    {
        self.mls_draft_ends_impl(room, commit).await
    }

    async fn mls_uncited_withdrawals(
        &self,
        room: &str,
        group: crate::store_port::mls::MlsGroupSel,
        on: Option<RowId>,
        adds: &[String],
        trees: crate::store_port::mls::MlsTrees<'_>,
    ) -> Result<
        crate::store_port::mls::MlsRead<Vec<crate::store_port::mls::MlsWithdrawal>>,
        PortError,
    > {
        self.mls_uncited_withdrawals_impl(room, group, on, adds, trees)
            .await
    }

    async fn mls_roster_heads(
        &self,
        room: &str,
        ask: crate::store_port::mls::MlsHeadsDraft<'_>,
    ) -> Result<crate::store_port::mls::MlsRead<crate::store_port::mls::MlsRosterHeads>, PortError>
    {
        self.mls_roster_heads_impl(room, ask).await
    }

    async fn mls_uncited_key_endings(
        &self,
        room: &str,
        group: crate::store_port::mls::MlsGroupSel,
        adds: &[String],
        trees: crate::store_port::mls::MlsTrees<'_>,
    ) -> Result<crate::store_port::mls::MlsRead<Vec<RowId>>, PortError> {
        self.mls_uncited_key_endings_impl(room, group, adds, trees)
            .await
    }

    async fn mls_device_seated(
        &self,
        room: &str,
        device: &str,
    ) -> Result<crate::store_port::mls::MlsRead<bool>, PortError> {
        self.mls_device_seated_impl(room, device).await
    }

    async fn mls_draft_vouch_withdrawal(
        &self,
        pen: &crate::store_port::mls::MlsPen,
        presentation: &[u8],
        room: &crate::store_port::mls::MlsRoomRef,
        asserted_at_ms: u64,
    ) -> Result<crate::store_port::mls::MlsWithdrawalDraft, PortError> {
        self.mls_draft_vouch_withdrawal_impl(pen, presentation, room, asserted_at_ms)
            .await
    }

    async fn mls_key_package_message(
        &self,
        row: &RowId,
    ) -> Result<crate::store_port::mls::MlsRead<Option<Vec<u8>>>, PortError> {
        self.mls_key_package_message_impl(row).await
    }

    async fn mls_commit_head(
        &self,
        room: &str,
        group: crate::store_port::mls::MlsGroupSel,
        trees: crate::store_port::mls::MlsTrees<'_>,
    ) -> Result<crate::store_port::mls::CommitHeadAnswer, PortError> {
        self.mls_commit_head_impl(room, group, trees).await
    }

    async fn mls_welcome_starts(
        &self,
        room: &str,
        group: crate::store_port::mls::MlsGroupSel,
        welcome: &crate::store_port::mls::WelcomeRow,
        trees: crate::store_port::mls::MlsTrees<'_>,
    ) -> Result<crate::store_port::mls::MlsRead<bool>, PortError> {
        self.mls_welcome_starts_impl(room, group, welcome, trees)
            .await
    }

    async fn mls_welcome_counts(
        &self,
        welcome: &crate::store_port::mls::WelcomeRow,
        trees: crate::store_port::mls::MlsTrees<'_>,
    ) -> Result<crate::store_port::mls::MlsRead<bool>, PortError> {
        self.mls_welcome_counts_impl(welcome, trees).await
    }

    async fn mls_branch_standing(
        &self,
        room: &str,
        commit: &RowId,
        trees: crate::store_port::mls::MlsTrees<'_>,
    ) -> Result<crate::store_port::mls::MlsRead<bool>, PortError> {
        self.mls_branch_standing_impl(room, commit, trees).await
    }

    async fn mls_commit_delta(
        &self,
        room: &str,
        commit: &RowId,
        trees: crate::store_port::mls::MlsTrees<'_>,
    ) -> Result<crate::store_port::mls::MlsRead<crate::store_port::mls::MlsDelta>, PortError> {
        self.mls_commit_delta_impl(room, commit, trees).await
    }

    async fn mls_key_package_spent_by(
        &self,
        room: &str,
        package: &RowId,
        trees: crate::store_port::mls::MlsTrees<'_>,
    ) -> Result<crate::store_port::mls::MlsRead<std::collections::BTreeSet<RowId>>, PortError> {
        self.mls_key_package_spent_by_impl(room, package, trees)
            .await
    }

    async fn mls_key_package_servable(
        &self,
        package: &RowId,
        trees: crate::store_port::mls::MlsTrees<'_>,
    ) -> Result<crate::store_port::mls::MlsRead<bool>, PortError> {
        self.mls_key_package_servable_impl(package, trees).await
    }

    async fn mls_unspent_key_packages(
        &self,
        room: &str,
        member: &str,
        trees: crate::store_port::mls::MlsTrees<'_>,
    ) -> Result<
        crate::store_port::mls::MlsRead<Vec<crate::store_port::mls::KeyPackageRow>>,
        PortError,
    > {
        self.mls_unspent_key_packages_impl(room, member, trees)
            .await
    }

    async fn mls_welcomes_for(
        &self,
        joiner: &str,
        cursor: Option<&crate::store_port::mls::MlsCursor>,
    ) -> Result<crate::store_port::mls::MlsPage<crate::store_port::mls::WelcomeRow>, PortError>
    {
        self.mls_welcomes_for_impl(joiner, cursor).await
    }

    async fn mls_welcomes_unread(
        &self,
        joiner: &str,
        read: &HashSet<RowId>,
    ) -> Result<(Vec<RowId>, Vec<super::mls::WelcomeRow>), PortError> {
        self.mls_welcomes_unread_impl(joiner, read).await
    }

    async fn mls_commits_after(
        &self,
        room: &str,
        group: crate::store_port::mls::MlsGroupSel,
        cursor: Option<&crate::store_port::mls::MlsCursor>,
    ) -> Result<crate::store_port::mls::MlsPage<crate::store_port::mls::CommitRow>, PortError> {
        self.mls_commits_after_impl(room, group, cursor).await
    }
}

#[cfg(test)]
mod store_port_persist_tests {
    use ciris_persist::federation::attestation_apply::AttestationRefusalReason as Why;

    use super::*;

    const R: EngineRowId = EngineRowId([7; 32]);

    /// Breaks if a `new: false` statement is booked as admitted, or a new
    /// one as already held, on any kept form.
    #[test]
    fn store_port_persist_kept_forms_map_on_new() {
        for new in [true, false] {
            let want = if new {
                PutOutcome::Admitted
            } else {
                PutOutcome::AlreadyHeld
            };
            for o in [
                StatementOutcome::KeyPlane { row_id: R, new },
                StatementOutcome::Voice { row_id: R, new },
                StatementOutcome::Row { row_id: R, new },
            ] {
                assert_eq!(outcome_from(&o), Mapped::Done(want.clone()));
            }
        }
    }

    /// Rule 3. Breaks if a pending (kept, waiting) row is booked as a
    /// refusal or as admitted.
    #[test]
    fn store_port_persist_pending_is_held_not_refused() {
        assert_eq!(
            outcome_from(&StatementOutcome::Pending {
                row_id: R,
                new: true
            }),
            Mapped::HeldNew(RowId([7; 32]))
        );
        assert_eq!(
            outcome_from(&StatementOutcome::Pending {
                row_id: R,
                new: false
            }),
            Mapped::Done(PutOutcome::AlreadyHeld)
        );
    }

    /// Breaks if an unchanged replicated statement is booked as new, or a
    /// refusal loses its token or its retry answer.
    #[test]
    fn store_port_persist_replicated_outcomes_map() {
        let kept = StatementOutcome::Row {
            row_id: R,
            new: true,
        };
        assert_eq!(
            replicated_outcome_from(&ReplicatedStatementOutcome::Admitted(kept.clone())),
            Mapped::Done(PutOutcome::Admitted)
        );
        assert_eq!(
            replicated_outcome_from(&ReplicatedStatementOutcome::Unchanged(
                StatementOutcome::Pending {
                    row_id: R,
                    new: true
                }
            )),
            Mapped::Done(PutOutcome::AlreadyHeld)
        );
        for (why, retry) in [
            (Why::StoreConflict, true),
            (Why::NotInAudience, true),
            (Why::AccordRootNotHeld, true),
            (Why::ConflictingAttestation, false),
            (Why::KeyPlaneRefused, false),
        ] {
            assert_eq!(
                replicated_outcome_from(&ReplicatedStatementOutcome::Refused { reason: why }),
                Mapped::Done(PutOutcome::Refused {
                    name: RefusalName::new(why.as_str()),
                    retryable: retry
                })
            );
        }
    }

    /// Would catch a tombstoned row retried with backoff: a refusal named
    /// `purge_tombstoned` is final whatever the engine says of retrying, and
    /// the final refusal ends the id (the replication session counts it and
    /// never wants it again).
    #[test]
    fn store_port_persist_a_purge_tombstoned_refusal_is_final() {
        assert!(!retryable_refusal(PURGE_TOMBSTONED, true));
        assert!(!retryable_refusal(PURGE_TOMBSTONED, false));
        assert!(retryable_refusal("not_in_audience", true));
        assert!(!retryable_refusal("not_in_audience", false));
    }

    /// Breaks if a statement that is no row statement gets a feed item (it
    /// has no row id) instead of being skipped.
    #[test]
    fn store_port_persist_a_non_row_statement_has_no_feed_item() {
        let junk = ServedStatement {
            cursor: StatementCursor {
                admitted_us: 5,
                statement_id: [1; 32],
            },
            bytes: vec![0xde, 0xad],
        };
        assert!(feed_item_of(&junk).unwrap().is_none());
        assert!(row_of(&[0xde, 0xad]).is_none());
    }

    /// Breaks if a wait is decided anywhere but `wait_outcome`, or a
    /// terminal refusal is marked retryable.
    #[test]
    fn store_port_persist_every_wait_goes_through_wait_outcome() {
        let wait = EngineError::AttesterKeyUnknown {
            attesting_key_id: "k".into(),
            plane: "attestation",
        };
        assert_eq!(
            refusal_from(&wait).unwrap(),
            wait_outcome("federation_attester_key_unknown")
        );
        let terminal = EngineError::Conflict("x".into());
        assert!(matches!(
            refusal_from(&terminal).unwrap(),
            PutOutcome::Refused {
                retryable: false,
                ..
            }
        ));
    }

    fn engine_route(n: u8, transit: bool) -> EngineNodeRoute {
        EngineNodeRoute {
            node_key: format!("node-{n}"),
            identity: "id".into(),
            device_class: "server".into(),
            reticulum_x25519_pubkey: [n; 32],
            reticulum_ed25519_pubkey: [n; 32],
            destination_hash: [n; 16],
            app_name: "a".into(),
            aspects: vec!["x".into()],
            transit_xwing_pubkey: transit.then(|| Box::new([n; 1216])),
            onion_hop_xwing_pubkey: None,
            onion_relay_opt_out: false,
            hop_key_ignored_under_opt_out: false,
            onion_relay_malformed: false,
            dial_hints: None,
            dial_hints_malformed: false,
            head: EngineRowId([0; 32]),
            row_id: EngineRowId([n; 32]),
            statements: vec![],
            asserted_at_ms: 0,
            valid_until_ms: None,
        }
    }

    /// Breaks if a contested route is picked, an undecided one is read as
    /// none, or a pinned route loses its flag.
    #[test]
    fn store_port_persist_route_answer_maps_one_to_one() {
        let r = || Box::new(engine_route(1, true));
        let id = EngineRowId([5; 32]);
        assert_eq!(
            route_class(EngineRoute::InForce(id, r())),
            RouteClass::Usable {
                route: r(),
                pinned: false
            }
        );
        assert_eq!(
            route_class(EngineRoute::Pinned(id, r())),
            RouteClass::Usable {
                route: r(),
                pinned: true
            }
        );
        assert_eq!(route_class(EngineRoute::None), RouteClass::NoRoute);
        assert_eq!(
            route_class(EngineRoute::Contested([id, EngineRowId([6; 32])].into())),
            RouteClass::Contested(2)
        );
        assert_eq!(
            route_class(EngineRoute::Undecided(id)),
            RouteClass::Waiting(RouteWait {
                token: "undecided",
                count: 1
            })
        );
    }

    /// Breaks if a wait or an undecided read of "may this node's address be
    /// shown" becomes a Yes or a No: only the engine's Yes shows an address,
    /// only its No refuses one, and a wait names the first row lacked.
    #[test]
    fn store_port_persist_a_show_read_that_waits_is_neither_yes_nor_no() {
        assert_eq!(may_show_from(&EngineMayReceive::Yes), MayShow::Yes);
        assert_eq!(may_show_from(&EngineMayReceive::No), MayShow::No);
        assert_eq!(
            may_show_from(&EngineMayReceive::Undecided { why: "x" }),
            MayShow::Waiting(WaitKind::Other(Arc::from(AUDIENCE_UNDECIDED)))
        );
        assert_eq!(
            may_show_from(&EngineMayReceive::Waiting {
                lacks: vec![EngineRowId([7; 32]), EngineRowId([8; 32])],
            }),
            MayShow::Waiting(WaitKind::MissingRow(RowId([7; 32])))
        );
        assert_eq!(
            may_show_from(&EngineMayReceive::Waiting { lacks: vec![] }),
            MayShow::Waiting(WaitKind::Other(Arc::from(AUDIENCE_WAITING)))
        );
    }

    /// Breaks if a wait error is read as a failure, a failure as a wait, or a
    /// wait token carries a name.
    #[test]
    fn store_port_persist_route_read_waits_are_tokens_and_counts() {
        let w = RouteReadError::Waiting {
            lacks: vec![EngineRowId([1; 32]), EngineRowId([2; 32])],
            not_presentable: vec![(EngineRowId([3; 32]), "no proof yet".into())],
        };
        assert_eq!(
            route_wait_of(&w),
            Some(RouteWait {
                token: "waiting_on_rows",
                count: 3
            })
        );
        let u = RouteReadError::Undecided {
            what: "a withdrawal by a stranger".into(),
            row: None,
        };
        assert_eq!(
            route_wait_of(&u),
            Some(RouteWait {
                token: "undecided",
                count: 0
            })
        );
        let bad = RouteReadError::Present {
            row: None,
            why: "x".into(),
        };
        assert_eq!(route_wait_of(&bad), None);
        assert!(matches!(route_read_error(&bad), PortError::Corrupt(_)));
    }

    /// Breaks if a route without a transit key is given a made-up one.
    #[test]
    fn store_port_persist_a_route_without_a_transit_key_has_no_port_route() {
        assert!(port_route(&engine_route(1, false), vec![]).is_none());
        let ok = port_route(&engine_route(3, true), vec![]).unwrap();
        assert_eq!((ok.row_id, ok.destination_hash), (RowId([3; 32]), [3; 16]));
    }

    fn hit(n: u8) -> ciris_persist::ask::reads::NodeAtHit {
        ciris_persist::ask::reads::NodeAtHit {
            node_key: format!("node-{n}"),
            row: EngineRowId([n; 32]),
            route: Box::new(engine_route(n, true)),
            pinned: false,
        }
    }

    /// Breaks if zero, one or many nodes at a destination are mapped wrong,
    /// if many are not counted and left unpicked, or if a waiting node is
    /// read as absent.
    #[test]
    fn store_port_persist_destination_answer_never_picks() {
        let c = AtomicU64::new(0);
        let mut n = NodesAt::default();
        assert_eq!(nodes_answer(&n, &c), NodeAtAnswer::None);
        n.in_force.push(hit(1));
        assert_eq!(
            nodes_answer(&n, &c),
            NodeAtAnswer::One(PeerRef::new("node-1"))
        );
        assert_eq!(c.load(Ordering::Relaxed), 0);
        n.in_force.push(hit(2));
        assert_eq!(
            nodes_answer(&n, &c),
            NodeAtAnswer::Ambiguous(vec![PeerRef::new("node-1"), PeerRef::new("node-2")])
        );
        assert_eq!(c.load(Ordering::Relaxed), 1);
        n.undecided.push(("node-3".into(), EngineRowId([9; 32])));
        assert_eq!(
            nodes_answer(&n, &c),
            NodeAtAnswer::Waiting(RouteWait {
                token: "undecided",
                count: 1
            })
        );
    }

    /// Breaks if a node changed twice on a page is named twice.
    #[test]
    fn store_port_persist_changed_peers_are_named_once() {
        let id = EngineRowId([1; 32]);
        let ch = vec![
            (
                id,
                RouteChange::Published {
                    node_key: "a".into(),
                },
            ),
            (
                id,
                RouteChange::Withdrawn {
                    node_key: "b".into(),
                    target: id,
                },
            ),
            (
                id,
                RouteChange::Superseded {
                    node_key: "a".into(),
                    previous: id,
                },
            ),
        ];
        assert_eq!(
            changed_peers(&ch),
            vec![PeerRef::new("a"), PeerRef::new("b")]
        );
    }

    /// Breaks if an audience answer the engine does not give is made up: no
    /// `No` is ever produced, and a wait carries a fixed token, not text.
    #[test]
    fn store_port_persist_audience_answers_are_yes_or_a_wait() {
        assert_eq!(
            may_receive_from(&EngineMayReceive::Yes),
            (MayReceive::Yes, 0)
        );
        let (u, n) = may_receive_from(&EngineMayReceive::Undecided {
            why: "secret words",
        });
        assert_eq!(
            u,
            MayReceive::Waiting(WaitKind::Other(Arc::from(AUDIENCE_UNDECIDED)))
        );
        assert_eq!(n, 0);
        let (w, n) = may_receive_from(&EngineMayReceive::Waiting {
            lacks: vec![EngineRowId([1; 32]), EngineRowId([2; 32])],
        });
        assert_eq!(w, MayReceive::Waiting(WaitKind::MissingRow(RowId([1; 32]))));
        assert_eq!(n, 2);
        let (e, n) = may_receive_from(&EngineMayReceive::Waiting { lacks: vec![] });
        assert_eq!(
            e,
            MayReceive::Waiting(WaitKind::Other(Arc::from(AUDIENCE_WAITING)))
        );
        assert_eq!(n, 0);
    }

    /// Breaks if a wait the engine raises as an audience error (#1079: the
    /// owner reading lacks a row) is a fault: it is that row's wait, naming
    /// the row, and where it reaches the port as an error it is
    /// `Unavailable`, never `Corrupt`.
    #[test]
    fn store_port_persist_an_audience_wait_raised_as_an_error_is_a_wait() {
        let lacks = vec![EngineRowId([3; 32])];
        let lifted = audience_answer(Err(AudienceError::Waiting {
            lacks: lacks.clone(),
        }))
        .expect("a wait is an answer");
        assert_eq!(
            may_receive_from(&lifted),
            (MayReceive::Waiting(WaitKind::MissingRow(RowId([3; 32]))), 1)
        );
        assert!(matches!(
            audience_error(&AudienceError::Waiting { lacks }),
            PortError::Unavailable(_)
        ));
        assert!(matches!(
            audience_answer(Err(AudienceError::SignedObject(EngineRowId([4; 32])))),
            Err(AudienceError::SignedObject(_))
        ));
        assert!(matches!(
            audience_error(&AudienceError::SignedObject(EngineRowId([4; 32]))),
            PortError::Corrupt(_)
        ));
    }

    /// Breaks if the accord set is reordered, a row id invented for a bundle,
    /// or a count lost.
    #[test]
    fn store_port_persist_accord_set_keeps_order_bytes_and_counts() {
        use ciris_persist::ask::accord::AccordItem;
        let item = |n: u8, kind: AccordKind, rank: u8, row: bool| AccordItem {
            statement_id: [n; 32],
            row: row.then_some(EngineRowId([n; 32])),
            object_id: (!row).then_some(EngineRowId([n; 32])),
            bytes: vec![n; 3],
            kind,
            rank,
        };
        let set = AccordSet {
            items: vec![
                item(1, AccordKind::Bundle, 0, false),
                item(2, AccordKind::CitedRecord, 1, true),
                item(3, AccordKind::CitedBinding, 1, true),
            ],
            truncated: true,
            not_included: vec![],
            not_included_count: 4,
            uncounted: vec![EngineRowId([5; 32])],
            cited_other: vec![EngineRowId([9; 32])],
            lacks: vec![EngineRowId([8; 32]), EngineRowId([7; 32])],
            // Pending bundles are sent to nobody yet (#1188).
            ..AccordSet::default()
        };
        let other = AtomicU64::new(0);
        let unc = AtomicU64::new(0);
        let out = accord_out(&set, &other, &unc);
        assert_eq!(unc.load(Ordering::Relaxed), 1);
        assert_eq!(out.items[0].object_id, Some(ObjectId([1; 32])));
        assert_eq!(out.items[1].object_id, None);
        assert_eq!(
            out.items
                .iter()
                .map(|i| i.statement_id.0[0])
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert_eq!(out.items[0].row_id, None);
        assert_eq!(out.items[1].row_id, Some(RowId([2; 32])));
        assert_eq!(&*out.items[2].bytes, &[3, 3, 3]);
        assert_eq!(
            out.items.iter().map(|i| &*i.kind).collect::<Vec<_>>(),
            vec!["bundle", "cited_record", "cited_binding"]
        );
        assert_eq!(
            (out.truncated, out.not_included_count, out.lacks),
            (true, 4, 2)
        );
        assert_eq!(other.load(Ordering::Relaxed), 1);
    }

    /// Breaks if a refusal to build the own set is mapped to the wrong
    /// answer: a missing route, a contest, a wait and a too-large set each
    /// keep their kind and none is truncated or called none.
    #[test]
    fn store_port_persist_hello_errors_keep_their_kind() {
        let id = EngineRowId([3; 32]);
        assert!(matches!(
            closure_of_hello_error(&HelloError::NoRoute).unwrap(),
            Closure::NoRoute
        ));
        assert!(matches!(
            closure_of_hello_error(&HelloError::Contested([id, EngineRowId([4; 32])].into()))
                .unwrap(),
            Closure::Contested(2)
        ));
        assert!(matches!(
            closure_of_hello_error(&HelloError::Undecided(id)).unwrap(),
            Closure::Wait(RouteWait {
                token: "undecided",
                count: 1
            })
        ));
        assert!(matches!(
            closure_of_hello_error(&HelloError::TooLarge {
                statements: 33,
                limit: 32
            })
            .unwrap(),
            Closure::TooLarge
        ));
        let waiting = HelloError::Route(RouteReadError::Waiting {
            lacks: vec![id],
            not_presentable: Vec::new(),
        });
        assert!(matches!(
            closure_of_hello_error(&waiting).unwrap(),
            Closure::Wait(RouteWait {
                token: "waiting_on_rows",
                count: 1
            })
        ));
        assert!(closure_of_hello_error(&HelloError::Statement(id)).is_err());
    }

    /// Breaks if a set that lacks a row it depends on is sent as a half
    /// closure, or a complete set loses its order or bytes.
    #[test]
    fn store_port_persist_a_set_with_lacks_is_a_wait_and_a_whole_set_keeps_order() {
        use ciris_persist::ask::hello::AdmissionItem;
        let item = |n: u8| AdmissionItem {
            statement_id: [n; 32],
            row: EngineRowId([n; 32]),
            bytes: vec![n; 2],
        };
        let mut set = AdmissionSet {
            statements: vec![item(1), item(2)],
            lacks: vec![EngineRowId([9; 32])],
            objects_named: vec![],
            route: EngineRowId([2; 32]),
        };
        let r = engine_route(2, true);
        assert!(matches!(
            closure_of_set(&r, &set),
            Closure::Wait(RouteWait {
                token: ROUTE_ADMISSION_LACKS,
                count: 1
            })
        ));
        set.lacks.clear();
        let Closure::Route(route) = closure_of_set(&r, &set) else {
            panic!("a whole set is a route")
        };
        assert_eq!(
            route
                .statements
                .iter()
                .map(|s| s.statement_id.0[0])
                .collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert!(matches!(
            closure_of_set(&engine_route(2, false), &set),
            Closure::Unusable
        ));
    }

    /// Breaks if a wait on rows is read as "not a member", or a member loses
    /// a field.
    #[test]
    fn store_port_persist_member_reading_keeps_a_wait_a_wait() {
        assert_eq!(member_from(MemberReading::NotMember), RoomMember::NotMember);
        assert_eq!(
            member_from(MemberReading::Member {
                identity: "urn:x".into(),
                verifying_key: vec![1, 2],
                over: [3; 32]
            }),
            RoomMember::Member {
                identity: "urn:x".into(),
                verifying_key: vec![1, 2],
                over: [3; 32]
            }
        );
        assert_eq!(
            member_from(MemberReading::Waiting {
                lacks: vec![RowId([4; 32])]
            }),
            RoomMember::Waiting(vec![WaitKind::MissingRow(RowId([4; 32]))])
        );
    }

    /// Breaks if a storage failure is booked as a refusal, a wait as
    /// terminal, or a malformed row loses its reason token.
    /// Catches the engine's six feed classes leaking into the port's three
    /// serving classes, or a chat or file row not being told apart for the
    /// plane rule.
    #[test]
    fn the_engines_feed_classes_map_onto_three_serving_classes() {
        use EngineFeedClass as C;
        assert_eq!(serving_class(C::Identity), 0);
        assert_eq!(serving_class(C::Accord), 0);
        assert_eq!(serving_class(C::Membership), 1);
        for c in [C::Chat, C::Rest, C::File] {
            assert_eq!(serving_class(c), 2);
        }
    }

    #[test]
    fn store_port_persist_errors_map_by_class() {
        assert!(matches!(
            refusal_from(&EngineError::Backend("disk".into())),
            Err(PortError::Unavailable(_))
        ));
        assert!(matches!(
            refusal_from(&EngineError::PoolExhausted {
                waited: std::time::Duration::from_secs(1)
            }),
            Err(PortError::Unavailable(_))
        ));
        let wait = EngineError::AttesterKeyUnknown {
            attesting_key_id: "k".into(),
            plane: "attestation",
        };
        assert_eq!(
            refusal_from(&wait).unwrap(),
            PutOutcome::Waiting {
                on: WaitKind::Other("federation_attester_key_unknown".into())
            }
        );
        let bad = EngineError::MalformedRow {
            plane: "edition2",
            reason: "row_id_mismatch",
            message: "x".into(),
        };
        assert_eq!(
            refusal_from(&bad).unwrap(),
            PutOutcome::Refused {
                name: RefusalName::new("row_id_mismatch"),
                retryable: false
            }
        );
    }

    /// Breaks if an engine error that asking again does not change (one per
    /// kind persist's disclosure read can give) is waited out, which holds
    /// the asking peer's whole session, or if a store that cannot answer now
    /// is told to the peer as a Miss.
    #[test]
    fn store_port_persist_a_row_error_on_a_want_is_a_counted_miss_and_a_store_failure_waits() {
        use ciris_persist::ask::accord::AccordError as Acc;
        use ciris_persist::ask::disclosures::DisclosureError as D;
        use ciris_persist::ask::rows::Error as Rows;
        use ciris_persist::ask::seats::AskError as S;
        use ciris_persist::federation::blobs::BlobError as B;
        let row_faults = vec![
            D::Rows(Rows::PastLimit { limit: 1 }),
            D::Rows(Rows::LaneLimit { limit: 1 }),
            D::Rows(Rows::ScanLimit { limit: 1 }),
            D::Rows(Rows::Undecodable { row: R, why: "x" }),
            D::Rows(Rows::NotARowStatement),
            D::Audience(AudienceError::Gather(Rows::PastLimit { limit: 1 })),
            D::Audience(AudienceError::Seats(Box::new(S::NoRoom))),
            D::Audience(AudienceError::Seats(Box::new(S::Gather(Rows::ScanLimit {
                limit: 1,
            })))),
            D::Audience(AudienceError::Bundles(Box::new(Acc::Present {
                id: None,
                why: "x".to_owned(),
            }))),
            D::AtRest("x".to_owned()),
            D::Directory(EngineError::InvalidArgument("x".to_owned())),
            D::Store(B::InvalidArgument("x".to_owned())),
        ];
        let n = row_faults.len() as u64;
        let count = AtomicU64::new(0);
        for e in row_faults {
            let shown = e.to_string();
            assert!(
                matches!(get_for_peer_answer(Err(e), &count), Ok(None)),
                "{shown}"
            );
        }
        assert_eq!(count.load(Ordering::Relaxed), n);
        let waits = vec![
            D::Directory(EngineError::Backend("x".to_owned())),
            D::Directory(EngineError::PoolExhausted {
                waited: std::time::Duration::from_secs(1),
            }),
            D::Rows(Rows::Directory(Box::new(EngineError::Backend(
                "x".to_owned(),
            )))),
            D::Audience(AudienceError::Gather(Rows::Directory(Box::new(
                EngineError::Backend("x".to_owned()),
            )))),
            D::Audience(AudienceError::Seats(Box::new(S::Directory(Box::new(
                EngineError::Backend("x".to_owned()),
            ))))),
            D::Audience(AudienceError::Bundles(Box::new(Acc::Directory(Box::new(
                EngineError::Backend("x".to_owned()),
            ))))),
            D::Store(B::Backend("x".to_owned())),
            D::Arriving,
        ];
        for e in waits {
            let shown = e.to_string();
            assert!(
                matches!(
                    get_for_peer_answer(Err(e), &count),
                    Err(PortError::Unavailable(_))
                ),
                "{shown}"
            );
        }
        assert_eq!(
            count.load(Ordering::Relaxed),
            n,
            "a wait is not counted as a row"
        );
    }
}

mod blobs;
mod cuts;
mod mls;
mod settling;
mod unjudged;

#[cfg(test)]
pub(crate) mod live_blobs;
#[cfg(test)]
pub(crate) mod live_call;
#[cfg(test)]
mod live_disclosure;
#[cfg(test)]
pub(crate) mod live_files;
#[cfg(test)]
mod live_holders;
#[cfg(all(test, feature = "rooms-mls"))]
mod live_mls;
#[cfg(test)]
mod live_person;
#[cfg(test)]
pub(crate) mod live_tree;
#[cfg(test)]
pub(crate) mod live_two_devices;
#[cfg(test)]
mod live_voice;

#[cfg(test)]
pub(crate) mod live_tests;
