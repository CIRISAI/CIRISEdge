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
//! | `apply` | `Engine::apply_replicated_statement` |
//! | `get`, `has` | `FederationDirectory::edition2_statement` |
//! | `statements_of` | `FederationDirectory::edition2_voices` |
//! | `since` | `FederationDirectory::edition2_statements_since` |
//! | `held_reason` | `Engine::edition2_held_reason` |
//! | `id_of` | `receipts::statement_id_of` and `RowId::of_statement` (pure) |
//! | `may_receive`, `may_show_address`, `audience`, `node_route`, `routes_changed_since`, `node_at_impl`, and every blob verb (`blob_plan`, `plan_chunks`, `holders_of`, `has_blobs`, `may_serve_blob`, `get_blob`, `adopt_blobs`, `owed_blobs`, `read_plain`, `begin_blob`, `write_part`, `finish_blob`, `abort_blob`, `received_by`) | not built at this pin: `Unavailable` |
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

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use ciris_persist::encrypted_kv::{EncryptedKVStore, KVError, XChaChaKvStore};
use ciris_persist::engine::Engine;
use ciris_persist::federation::edition2::ingest::{ReplicatedStatementOutcome, StatementOutcome};
use ciris_persist::federation::edition2::names::RowId as EngineRowId;
use ciris_persist::federation::edition2::receipts::statement_id_of;
use ciris_persist::federation::edition2::store::{ServedStatement, StatementCursor};
use ciris_persist::federation::{Error as EngineError, FederationDirectory};

use super::{
    AdoptItem, AdoptOutcome, Audience, BlobId, BlobWriter, ChunkEntry, Cursor, FeedItem, Holders,
    MayReceive, MayServe, MayShow, NodeRoute, Page, PeerRef, PlanStep, PortError, Published,
    PutOutcome, ReadAnswer, RefusalName, RowId, Statement, StatementId, StorePort, WaitKind,
    WriteOutcome,
};

/// The most statements the engine serves in one page, less one, so a page
/// of that size can ask for one more and learn whether the feed goes on.
const PAGE_CAP: usize = 999;

/// The store port over a real engine.
pub struct PersistStore {
    engine: Arc<Engine>,
    non_row_skipped: AtomicU64,
    route_contested: AtomicU64,
    destination_ambiguous: AtomicU64,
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
    /// Destination reads that found more than one node. Never picked.
    pub store_port_destination_ambiguous: u64,
}

impl PersistStore {
    /// Wrap an open engine.
    pub fn new(engine: Arc<Engine>) -> Self {
        Self {
            engine,
            non_row_skipped: AtomicU64::new(0),
            route_contested: AtomicU64::new(0),
            destination_ambiguous: AtomicU64::new(0),
        }
    }

    /// A copy of the adapter's counters.
    pub fn counters(&self) -> PersistCounters {
        PersistCounters {
            store_port_feed_non_row_skipped: self.non_row_skipped.load(Ordering::Relaxed),
            store_port_route_contested: self.route_contested.load(Ordering::Relaxed),
            store_port_destination_ambiguous: self.destination_ambiguous.load(Ordering::Relaxed),
        }
    }

    fn dir(&self) -> Arc<dyn FederationDirectory> {
        self.engine.federation_directory()
    }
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

fn kv_error(e: &KVError) -> PortError {
    match e {
        KVError::WrongPassphrase | KVError::AuthFailure(_) => PortError::Corrupt(e.to_string()),
        _ => PortError::Unavailable(e.to_string()),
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

/// What the engine's `node_route` read will answer, one to one with the rule
/// engine (not built at the pinned rev; a stand-in for hand-built values).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteReading {
    /// The route in force.
    InForce(NodeRoute),
    /// The route a seat pins.
    Pinned(NodeRoute),
    /// Several rows contest the route; the engine does not pick.
    Contested(Vec<RowId>),
    /// No route held.
    None,
    /// The rule engine cannot decide until this row is held.
    Undecided(RowId),
}

/// The port's answer to "what is this node's route". `Waiting` is a wait,
/// never "none".
///
/// Integration: `StorePort::node_route` returns
/// `Result<RouteAnswer, PortError>` instead of `Result<Option<NodeRoute>, _>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteAnswer {
    /// A route to use; `pinned` says a seat pins it, so it can be checked.
    Usable {
        /// The route.
        route: NodeRoute,
        /// Whether it is the pinned one.
        pinned: bool,
    },
    /// No route is held.
    NoRoute,
    /// Several rows contest it; none was chosen.
    Contested,
    /// Waiting on a row to be held.
    Waiting(WaitKind),
}

/// The nodes in force at a destination hash, as the engine will list them.
pub type NodeAtReading = Vec<PeerRef>;

/// The port's answer to "which node is at this destination".
///
/// Integration: `StorePort::node_at` returns `Result<NodeAtAnswer, PortError>`
/// instead of `Result<Option<PeerRef>, _>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeAtAnswer {
    /// No node is in force there.
    None,
    /// Exactly one.
    One(PeerRef),
    /// More than one (the count); none was chosen.
    Ambiguous(usize),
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

/// The port's answer to "is this key a member of this room".
///
/// Integration: a new `StorePort::room_member(&self, room: &[u8; 32], key:
/// &[u8; 32]) -> Result<RoomMember, PortError>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RoomMember {
    /// A member.
    Member {
        /// The member's identity reference.
        identity: String,
        /// The member's verifying key.
        verifying_key: Vec<u8>,
        /// The 32-byte id of what proves it.
        over: [u8; 32],
    },
    /// Not a member.
    NotMember,
    /// Waiting on rows; never read as "not a member".
    Waiting(Vec<WaitKind>),
}

/// Map a route read; `Contested` is counted and never resolved to one row.
pub fn route_from(r: RouteReading, contested: &AtomicU64) -> RouteAnswer {
    match r {
        RouteReading::InForce(route) => RouteAnswer::Usable {
            route,
            pinned: false,
        },
        RouteReading::Pinned(route) => RouteAnswer::Usable {
            route,
            pinned: true,
        },
        RouteReading::Contested(_) => {
            contested.fetch_add(1, Ordering::Relaxed);
            RouteAnswer::Contested
        }
        RouteReading::None => RouteAnswer::NoRoute,
        RouteReading::Undecided(row) => RouteAnswer::Waiting(WaitKind::MissingRow(row)),
    }
}

/// Map a destination read; more than one node is counted and never picked.
pub fn node_at_from(mut nodes: NodeAtReading, ambiguous: &AtomicU64) -> NodeAtAnswer {
    match nodes.len() {
        0 => NodeAtAnswer::None,
        1 => nodes.pop().map_or(NodeAtAnswer::None, NodeAtAnswer::One),
        n => {
            ambiguous.fetch_add(1, Ordering::Relaxed);
            NodeAtAnswer::Ambiguous(n)
        }
    }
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
    /// Map a `node_route` read (not wired until the engine answers it).
    pub fn route_answer(&self, r: RouteReading) -> RouteAnswer {
        route_from(r, &self.route_contested)
    }

    /// Map a `node_at` read (not wired until the engine answers it).
    pub fn node_at_answer(&self, r: NodeAtReading) -> NodeAtAnswer {
        node_at_from(r, &self.destination_ambiguous)
    }

    /// The membership of a key in a room. Not built at this pin.
    pub async fn room_member_impl(
        &self,
        _room: &[u8; 32],
        _key: &[u8; 32],
    ) -> Result<RoomMember, PortError> {
        unavailable("room_member")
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
    use StatementOutcome::{KeyPlane, Pending, Row, Voice};
    match o {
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

/// Map a replicated-door outcome. `Unchanged` is `AlreadyHeld` whatever it
/// was; a `Refused` carries the engine's token and its own retry answer.
pub fn replicated_outcome_from(o: &ReplicatedStatementOutcome) -> Mapped {
    match o {
        ReplicatedStatementOutcome::Admitted(s) => outcome_from(s),
        ReplicatedStatementOutcome::Unchanged(_) => Mapped::Done(PutOutcome::AlreadyHeld),
        ReplicatedStatementOutcome::Refused { reason } => Mapped::Done(PutOutcome::Refused {
            name: RefusalName::new(reason.as_str()),
            retryable: reason.is_retryable(),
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

/// The feed item for a served statement; `None` when it is not a row
/// statement (no row id).
pub fn feed_item_of(s: &ServedStatement) -> Option<FeedItem> {
    Some(FeedItem {
        cursor: Cursor {
            admitted_us: s.cursor.admitted_us,
            statement_id: s.cursor.statement_id,
        },
        statement_id: StatementId(s.cursor.statement_id),
        row_id: row_of(&s.bytes)?,
        // The engine hands back no serving class at this pin: the last class,
        // "everything else", so no row is served ahead of another by a guess.
        class: 2,
    })
}

impl PersistStore {
    /// The node whose route has this destination hash. Not built at this
    /// pin: the engine has no read from a destination hash to a node, and
    /// the route decode (`ask::route::route_of`) needs a presented row whose
    /// liveness (supersedes, withdraws) the rule crate decides, which no
    /// store read hands back. Never answered from a guess.
    ///
    /// The trait's `node_at` forwards here.
    pub async fn node_at_impl(
        &self,
        _destination: &[u8; 16],
    ) -> Result<Option<PeerRef>, PortError> {
        unavailable("node_at")
    }

    async fn finish(&self, r: Result<Mapped, EngineError>) -> Result<PutOutcome, PortError> {
        match r {
            Ok(Mapped::Done(o)) => Ok(o),
            Ok(Mapped::HeldNew(row)) => {
                let reason = self
                    .engine
                    .edition2_held_reason(row.0)
                    .await
                    .map_err(|e| port_error(&e))?;
                let name = reason.map_or_else(|| "pending".to_string(), |h| h.reason);
                Ok(PutOutcome::Held {
                    waiting_on: WaitKind::Other(Arc::from(name.as_str())),
                })
            }
            Err(e) => refusal_from(&e),
        }
    }
}

#[async_trait]
impl StorePort for PersistStore {
    async fn put(
        &self,
        statement: Arc<[u8]>,
        offered_row_id: Option<RowId>,
    ) -> Result<PutOutcome, PortError> {
        let r = self
            .engine
            .put_edition2_statement(&statement, offered_row_id.map(|r| r.0))
            .await
            .map(|o| outcome_from(&o));
        self.finish(r).await
    }

    async fn apply(
        &self,
        _from: &PeerRef,
        statement: Arc<[u8]>,
        offered_row_id: RowId,
    ) -> Result<PutOutcome, PortError> {
        let r = self
            .engine
            .apply_replicated_statement(&statement, &offered_row_id.0)
            .await
            .map(|o| replicated_outcome_from(&o));
        self.finish(r).await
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
                match feed_item_of(s) {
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
        let held = self
            .engine
            .edition2_held_reason(row.0)
            .await
            .map_err(|e| port_error(&e))?;
        Ok(held.map(|h| WaitKind::Other(Arc::from(h.reason.as_str()))))
    }

    async fn may_receive(
        &self,
        _peer: &PeerRef,
        _id: &StatementId,
    ) -> Result<MayReceive, PortError> {
        unavailable("may_receive")
    }

    async fn may_show_address(&self, _peer: &PeerRef) -> Result<MayShow, PortError> {
        unavailable("may_show_address")
    }

    async fn blob_plan(&self, _row: &RowId) -> Result<PlanStep, PortError> {
        unavailable("blob_plan")
    }

    async fn plan_chunks(
        &self,
        _row: &RowId,
        _from_seq: u32,
        _limit: u32,
    ) -> Result<Vec<ChunkEntry>, PortError> {
        unavailable("plan_chunks")
    }

    async fn holders_of(&self, _row: &RowId) -> Result<Holders, PortError> {
        unavailable("holders_of")
    }

    async fn has_blobs(&self, _ids: &[BlobId]) -> Result<Vec<bool>, PortError> {
        unavailable("has_blobs")
    }

    async fn may_serve_blob(
        &self,
        _peer: &PeerRef,
        _row: &RowId,
        _id: &BlobId,
    ) -> Result<MayServe, PortError> {
        unavailable("may_serve_blob")
    }

    async fn get_blob(&self, _id: &BlobId) -> Result<Option<Arc<[u8]>>, PortError> {
        unavailable("get_blob")
    }

    async fn adopt_blobs(
        &self,
        _row: &RowId,
        _items: &[AdoptItem],
    ) -> Result<Vec<AdoptOutcome>, PortError> {
        unavailable("adopt_blobs")
    }

    async fn owed_blobs(
        &self,
        _after: Option<RowId>,
        _limit: usize,
    ) -> Result<Vec<RowId>, PortError> {
        unavailable("owed_blobs")
    }

    async fn read_plain(
        &self,
        _row: &RowId,
        _viewer: &PeerRef,
        _offset: u64,
        _len: u32,
    ) -> Result<ReadAnswer, PortError> {
        unavailable("read_plain")
    }

    async fn begin_blob(
        &self,
        _ctx: &[u8],
        _declared_len: u64,
    ) -> Result<Result<BlobWriter, RefusalName>, PortError> {
        unavailable("begin_blob")
    }

    async fn write_part(
        &self,
        _w: BlobWriter,
        _seq: u32,
        _plaintext: &[u8],
    ) -> Result<WriteOutcome, PortError> {
        unavailable("write_part")
    }

    async fn finish_blob(
        &self,
        _w: BlobWriter,
    ) -> Result<Result<Published, RefusalName>, PortError> {
        unavailable("finish_blob")
    }

    async fn abort_blob(&self, _w: BlobWriter) -> Result<(), PortError> {
        unavailable("abort_blob")
    }

    async fn received_by(&self, _row: &RowId) -> Result<Vec<PeerRef>, PortError> {
        unavailable("received_by")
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

    async fn node_at(&self, destination: &[u8; 16]) -> Result<Option<PeerRef>, PortError> {
        self.node_at_impl(destination).await
    }

    async fn node_route(&self, _node: &PeerRef) -> Result<Option<NodeRoute>, PortError> {
        unavailable("node_route")
    }

    async fn routes_changed_since(
        &self,
        _cursor: Option<Cursor>,
        _limit: usize,
    ) -> Result<(Vec<PeerRef>, Option<Cursor>), PortError> {
        unavailable("routes_changed_since")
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
        assert!(feed_item_of(&junk).is_none());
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

    fn route(n: u8) -> NodeRoute {
        NodeRoute {
            reticulum_x25519_pubkey: [n; 32],
            reticulum_ed25519_pubkey: [n; 32],
            destination_hash: [n; 16],
            app_name: "a".into(),
            aspects: vec![],
            transit_xwing_pubkey: Box::new([n; 1216]),
            row_id: RowId([n; 32]),
            statements: vec![],
        }
    }

    /// Breaks if a contested route is picked, an undecided one is read as
    /// none, or a pinned route loses its flag.
    #[test]
    fn store_port_persist_route_reading_maps_one_to_one() {
        let n = AtomicU64::new(0);
        assert_eq!(
            route_from(RouteReading::InForce(route(1)), &n),
            RouteAnswer::Usable {
                route: route(1),
                pinned: false
            }
        );
        assert_eq!(
            route_from(RouteReading::Pinned(route(2)), &n),
            RouteAnswer::Usable {
                route: route(2),
                pinned: true
            }
        );
        assert_eq!(route_from(RouteReading::None, &n), RouteAnswer::NoRoute);
        assert_eq!(
            route_from(RouteReading::Undecided(RowId([9; 32])), &n),
            RouteAnswer::Waiting(WaitKind::MissingRow(RowId([9; 32])))
        );
        assert_eq!(n.load(Ordering::Relaxed), 0);
        let c = RouteReading::Contested(vec![RowId([1; 32]), RowId([2; 32])]);
        assert_eq!(route_from(c.clone(), &n), RouteAnswer::Contested);
        assert_eq!(route_from(c, &n), RouteAnswer::Contested);
        assert_eq!(n.load(Ordering::Relaxed), 2);
    }

    /// Breaks if zero, one or many nodes at a destination are mapped wrong,
    /// or if many are not counted and left unpicked.
    #[test]
    fn store_port_persist_destination_reading_never_picks() {
        let n = AtomicU64::new(0);
        let (a, b) = (PeerRef::new("a"), PeerRef::new("b"));
        assert_eq!(node_at_from(vec![], &n), NodeAtAnswer::None);
        assert_eq!(
            node_at_from(vec![a.clone()], &n),
            NodeAtAnswer::One(a.clone())
        );
        assert_eq!(n.load(Ordering::Relaxed), 0);
        assert_eq!(node_at_from(vec![a, b], &n), NodeAtAnswer::Ambiguous(2));
        assert_eq!(n.load(Ordering::Relaxed), 1);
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
}

#[cfg(test)]
mod live_tests;
