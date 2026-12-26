//! Room MLS state at rest (lifted from `src/mls/scope_state.rs`, 138f5afa;
//! the boot re-address of `boot.rs` is cut, see below).
//!
//! # Whose key
//!
//! State at rest is sealed under the storage engine's ONE sealed key root.
//! This library holds no second root and derives no passphrase. So
//! [`RoomStateStore`] takes and returns PLAINTEXT values, and the
//! engine-backed implementation (written beside the engine port, not here)
//! seals them: the old code's `open_mls_state` / `MlsStateCustody` shape. The
//! only implementation in this crate, [`MemoryRoomStateStore`], keeps plaintext
//! in a map and is **for tests only**.
//!
//! # How MLS state is durable
//!
//! The room group snapshots openmls's storage map into this store on every
//! commit and restores it with `MlsGroup::load` on open: openmls's libcrux
//! `Provider` fixes its storage to a private in-memory map, so the snapshot is
//! the mechanism.
//!
//! # Namespace conventions
//!
//! Per-room state is namespaced `mls/{room_id}/{kind}`; the store's namespace
//! isolation is the engine's. Kinds:
//! - [`KIND_GROUP_STATE`] -- the openmls storage snapshot per epoch, plus the
//!   head and ledger slots the group keeps beside it;
//! - [`KIND_ARCHIVE_MODE`] -- the per-room archive policy;
//! - [`KIND_PENDING_JOIN`] -- a published KeyPackage's private material while
//!   its Welcome is in flight;
//! - [`KIND_MEMBER_JOINS`] -- per-member add instants.
//!
//! A room whose kept state does not read begins again in the next PLACE
//! ([`RoomState::set_aside`]): `mls/{room_id}/{kind}/{place}`. What was kept
//! before stays where it is, untouched, for a later build to read.
//!
//! The store has no cross-namespace listing, so the rooms this node holds are
//! indexed under [`ROOMS_INDEX_NAMESPACE`] by [`RoomState::group_state_put`] and
//! enumerated by [`RoomState::persisted_room_ids`].
//!
//! # Cut from the old tree
//!
//! - `boot::readdress_persisted_rooms` re-installed every persisted room's
//!   scope-native addresses into the scope lifecycle. Addressing is gone; what
//!   survives of it is [`RoomState::persisted_room_ids`], which the caller walks
//!   and opens each room from.
//! - `open_mls_state`, `MlsStateUnavailable`, `MlsStateCustody`: the engine's
//!   opener and its custody class belong to the engine adapter.
//! - `ScopeStateProvider::ephemeral()`: a production degraded posture over an
//!   engine store; here it is [`MemoryRoomStateStore`], tests only.
//! - Member joins and archive mode were JSON at rest; they are compact binary
//!   now (they never leave the node).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};

#[cfg(any(test, feature = "mesh-harness"))]
use super::super::store::MemoryRoomStateStore;
use super::super::store::{RoomStateStore, StoreFault};
use chrono::{DateTime, Utc};

use super::archive_mode::{ArchiveMode, ArchiveModeError, ARCHIVE_MODE_NAMESPACE};

/// MLS group-state kind -- the openmls storage snapshot per epoch (and the
/// head / ledger slots the group keeps at reserved epochs).
pub const KIND_GROUP_STATE: &str = "group_state";

/// Archive-mode kind -- see [`ARCHIVE_MODE_NAMESPACE`].
pub const KIND_ARCHIVE_MODE: &str = ARCHIVE_MODE_NAMESPACE;

/// A published KeyPackage's private material, held until its Welcome arrives
/// (one slot per room; the next publish overwrites it; a successful join
/// deletes it).
pub const KIND_PENDING_JOIN: &str = "pending_join";

/// `{member_key_id -> added_at}` for the room's current members, written
/// beside every group-state snapshot.
pub const KIND_MEMBER_JOINS: &str = "member_joins";

/// The index of rooms this node holds state for: one key per room id, value
/// `b"1"`. Never a room's own namespace, so a room id can neither collide with
/// nor enumerate another.
pub const ROOMS_INDEX_NAMESPACE: &str = "mls/__rooms__/index";

/// The place a room's state is kept in, where it is not the first: one key per
/// room id, valued with the number.
const ROOMS_PLACE_NAMESPACE: &str = "mls/__rooms__/place";

/// The single-slot key used by the per-room kinds that hold one value.
const SLOT_KEY: &[u8] = b"v1";

fn namespace_for(room_id: &str, kind: &str) -> String {
    format!("mls/{room_id}/{kind}")
}

/// Errors from [`RoomState`].
#[derive(Debug, thiserror::Error)]
pub enum RoomStateError {
    /// The underlying store failed.
    #[error(transparent)]
    Store(#[from] StoreFault),
    /// Archive-mode codec / validation error.
    #[error(transparent)]
    ArchiveMode(#[from] ArchiveModeError),
    /// A stored value did not decode.
    #[error("codec error: {0}")]
    Codec(String),
}

/// The typed view of a [`RoomStateStore`] every room group persists through.
///
/// Cheap to clone; clones share the store.
#[derive(Clone)]
pub struct RoomState {
    store: Arc<dyn RoomStateStore>,
    /// The places read so far ([`ROOMS_PLACE_NAMESPACE`]).
    places: Arc<Mutex<HashMap<String, u64>>>,
    /// Test-only failure injection: while set, `group_state_put` fails (a
    /// store double for the "ack write failed" witness).
    #[cfg(test)]
    pub(crate) fail_group_state_puts: Arc<std::sync::atomic::AtomicBool>,
}

impl std::fmt::Debug for RoomState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoomState").finish_non_exhaustive()
    }
}

impl RoomState {
    /// Wrap a store.
    #[must_use]
    pub fn new(store: Arc<dyn RoomStateStore>) -> Self {
        Self {
            store,
            places: Arc::default(),
            #[cfg(test)]
            fail_group_state_puts: Arc::default(),
        }
    }

    /// A [`RoomState`] over a fresh [`MemoryRoomStateStore`]. **Tests only**:
    /// plaintext, process-lifetime state.
    #[cfg(any(test, feature = "mesh-harness"))]
    #[must_use]
    pub fn in_memory_for_tests() -> Self {
        Self::new(Arc::new(MemoryRoomStateStore::new()))
    }

    async fn place(&self, room_id: &str) -> Result<u64, RoomStateError> {
        let known = self
            .places
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(room_id)
            .copied();
        if let Some(n) = known {
            return Ok(n);
        }
        let n = match self
            .store
            .get(ROOMS_PLACE_NAMESPACE, room_id.as_bytes())
            .await?
        {
            None => 0,
            Some(b) => b
                .try_into()
                .map(u64::from_be_bytes)
                .map_err(|_| StoreFault("the place of a room's state".into()))?,
        };
        self.places
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(room_id.to_owned(), n);
        Ok(n)
    }

    /// The namespace of `kind` in the room's present place.
    async fn namespace(&self, room_id: &str, kind: &str) -> Result<String, RoomStateError> {
        Ok(match self.place(room_id).await? {
            0 => namespace_for(room_id, kind),
            n => format!("mls/{room_id}/{kind}/{n}"),
        })
    }

    /// The room's kept state does not read: from now on it holds none, and what
    /// it keeps next goes to a new place. Nothing kept so far is deleted or
    /// written over.
    ///
    /// # Errors
    /// A store fault; then nothing changed.
    pub async fn set_aside(&self, room_id: &str) -> Result<(), RoomStateError> {
        let next = self.place(room_id).await?.saturating_add(1);
        self.store
            .put(
                ROOMS_PLACE_NAMESPACE,
                room_id.as_bytes(),
                &next.to_be_bytes(),
            )
            .await?;
        self.places
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(room_id.to_owned(), next);
        Ok(())
    }

    /// Read the per-room [`ArchiveMode`], or `None` if none is configured.
    ///
    /// # Errors
    /// A store fault, or a stored value that does not decode.
    pub async fn archive_mode_get(
        &self,
        room_id: &str,
    ) -> Result<Option<ArchiveMode>, RoomStateError> {
        let ns = namespace_for(room_id, KIND_ARCHIVE_MODE);
        match self.store.get(&ns, SLOT_KEY).await? {
            None => Ok(None),
            Some(bytes) => Ok(Some(ArchiveMode::from_bytes(&bytes)?)),
        }
    }

    /// Write the per-room [`ArchiveMode`], validated first.
    ///
    /// # Errors
    /// A validation fault or a store fault.
    pub async fn archive_mode_put(
        &self,
        room_id: &str,
        mode: ArchiveMode,
    ) -> Result<(), RoomStateError> {
        mode.validate()?;
        let ns = namespace_for(room_id, KIND_ARCHIVE_MODE);
        self.store.put(&ns, SLOT_KEY, &mode.to_bytes()).await?;
        Ok(())
    }

    /// Read the MLS group-state snapshot for `(room_id, epoch)`.
    ///
    /// # Errors
    /// A store fault.
    pub async fn group_state_get(
        &self,
        room_id: &str,
        epoch: u64,
    ) -> Result<Option<Vec<u8>>, RoomStateError> {
        let ns = self.namespace(room_id, KIND_GROUP_STATE).await?;
        Ok(self.store.get(&ns, &epoch.to_be_bytes()).await?)
    }

    /// Write the MLS group-state snapshot for `(room_id, epoch)`, overwriting,
    /// and record the room in [`ROOMS_INDEX_NAMESPACE`] (idempotent).
    ///
    /// # Errors
    /// A store fault.
    pub async fn group_state_put(
        &self,
        room_id: &str,
        epoch: u64,
        bytes: &[u8],
    ) -> Result<(), RoomStateError> {
        #[cfg(test)]
        if self
            .fail_group_state_puts
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(RoomStateError::Codec("injected put failure".into()));
        }
        let ns = self.namespace(room_id, KIND_GROUP_STATE).await?;
        self.store.put(&ns, &epoch.to_be_bytes(), bytes).await?;
        self.store
            .put(ROOMS_INDEX_NAMESPACE, room_id.as_bytes(), b"1")
            .await?;
        Ok(())
    }

    /// Delete the snapshot for `(room_id, epoch)` -- the rotate-forward
    /// past-epoch prune. The room stays indexed; see [`Self::forget_room`].
    ///
    /// # Errors
    /// A store fault.
    pub async fn group_state_delete(
        &self,
        room_id: &str,
        epoch: u64,
    ) -> Result<(), RoomStateError> {
        let ns = self.namespace(room_id, KIND_GROUP_STATE).await?;
        self.store.delete(&ns, &epoch.to_be_bytes()).await?;
        Ok(())
    }

    /// Every room this store holds group state for, sorted.
    ///
    /// # Errors
    /// A store fault.
    pub async fn persisted_room_ids(&self) -> Result<Vec<String>, RoomStateError> {
        let rows = self.store.list(ROOMS_INDEX_NAMESPACE, b"").await?;
        let mut ids: Vec<String> = rows
            .into_iter()
            .filter_map(|(k, _)| String::from_utf8(k).ok())
            .collect();
        ids.sort();
        ids.dedup();
        Ok(ids)
    }

    /// Leave a room: delete every persisted slot for it (group state at every
    /// epoch, the ledger/head slots, the pending material, the member joins)
    /// and drop it from the index. State set aside before ([`Self::set_aside`])
    /// stays.
    ///
    /// # Errors
    /// A store fault.
    pub async fn forget_room(&self, room_id: &str) -> Result<(), RoomStateError> {
        let ns = self.namespace(room_id, KIND_GROUP_STATE).await?;
        for (key, _) in self.store.list(&ns, b"").await? {
            self.store.delete(&ns, &key).await?;
        }
        self.pending_join_delete(room_id).await?;
        let joins = self.namespace(room_id, KIND_MEMBER_JOINS).await?;
        self.store.delete(&joins, SLOT_KEY).await?;
        self.store
            .delete(ROOMS_INDEX_NAMESPACE, room_id.as_bytes())
            .await?;
        Ok(())
    }

    /// [`Self::forget_room`], and what was set aside before: nothing of the
    /// room's groups stays, for a device that has left it.
    ///
    /// # Errors
    /// A store fault: what is not deleted yet is found again by the next call.
    pub async fn forget_every_place(&self, room_id: &str) -> Result<(), RoomStateError> {
        for n in 0..self.place(room_id).await? {
            for kind in [KIND_GROUP_STATE, KIND_PENDING_JOIN, KIND_MEMBER_JOINS] {
                let ns = match n {
                    0 => namespace_for(room_id, kind),
                    n => format!("mls/{room_id}/{kind}/{n}"),
                };
                for (key, _) in self.store.list(&ns, b"").await? {
                    self.store.delete(&ns, &key).await?;
                }
            }
        }
        self.forget_room(room_id).await
    }

    /// The pending-join material for `room_id`, if a KeyPackage was published
    /// and no Welcome consumed yet.
    ///
    /// # Errors
    /// A store fault.
    pub async fn pending_join_get(&self, room_id: &str) -> Result<Option<Vec<u8>>, RoomStateError> {
        let ns = self.namespace(room_id, KIND_PENDING_JOIN).await?;
        Ok(self.store.get(&ns, SLOT_KEY).await?)
    }

    /// Write the pending-join material (overwrites: the newest published
    /// KeyPackage is the one a Welcome will be sealed to).
    ///
    /// # Errors
    /// A store fault.
    pub async fn pending_join_put(
        &self,
        room_id: &str,
        bytes: &[u8],
    ) -> Result<(), RoomStateError> {
        let ns = self.namespace(room_id, KIND_PENDING_JOIN).await?;
        self.store.put(&ns, SLOT_KEY, bytes).await?;
        Ok(())
    }

    /// Delete the pending-join material (on a successful join, or when the
    /// room is abandoned).
    ///
    /// # Errors
    /// A store fault.
    pub async fn pending_join_delete(&self, room_id: &str) -> Result<(), RoomStateError> {
        let ns = self.namespace(room_id, KIND_PENDING_JOIN).await?;
        self.store.delete(&ns, SLOT_KEY).await?;
        Ok(())
    }

    /// `{member_key_id -> added_at}` for `room_id`'s current members, or `None`
    /// before the first persist.
    ///
    /// # Errors
    /// A store fault, or a value that does not decode.
    pub async fn member_joins_get(
        &self,
        room_id: &str,
    ) -> Result<Option<HashMap<String, DateTime<Utc>>>, RoomStateError> {
        let ns = self.namespace(room_id, KIND_MEMBER_JOINS).await?;
        match self.store.get(&ns, SLOT_KEY).await? {
            None => Ok(None),
            Some(bytes) => decode_joins(&bytes).map(Some),
        }
    }

    /// Test-only: drop a room's join map, to reproduce a store persisted
    /// before the map existed.
    #[cfg(test)]
    pub(crate) async fn member_joins_delete(&self, room_id: &str) -> Result<(), RoomStateError> {
        let ns = self.namespace(room_id, KIND_MEMBER_JOINS).await?;
        self.store.delete(&ns, SLOT_KEY).await?;
        Ok(())
    }

    /// Write `{member_key_id -> added_at}` for `room_id`.
    ///
    /// # Errors
    /// A store fault, or a member id too long to encode.
    pub async fn member_joins_put(
        &self,
        room_id: &str,
        joins: &HashMap<String, DateTime<Utc>>,
    ) -> Result<(), RoomStateError> {
        let ns = self.namespace(room_id, KIND_MEMBER_JOINS).await?;
        self.store.put(&ns, SLOT_KEY, &encode_joins(joins)?).await?;
        Ok(())
    }
}

/// `u32_be(count)` then, per member in key order, `u16_be(len) || id utf-8 ||
/// i64_be(unix millis)`. Local state at rest; never leaves the node.
fn encode_joins(joins: &HashMap<String, DateTime<Utc>>) -> Result<Vec<u8>, RoomStateError> {
    let sorted: BTreeMap<&String, &DateTime<Utc>> = joins.iter().collect();
    let count = u32::try_from(sorted.len())
        .map_err(|_| RoomStateError::Codec("too many members".into()))?;
    let mut out = count.to_be_bytes().to_vec();
    for (id, at) in sorted {
        let len = u16::try_from(id.len())
            .map_err(|_| RoomStateError::Codec("member id too long".into()))?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(id.as_bytes());
        out.extend_from_slice(&at.timestamp_millis().to_be_bytes());
    }
    Ok(out)
}

fn decode_joins(mut bytes: &[u8]) -> Result<HashMap<String, DateTime<Utc>>, RoomStateError> {
    fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Result<&'a [u8], RoomStateError> {
        if bytes.len() < n {
            return Err(RoomStateError::Codec("member joins truncated".into()));
        }
        let (head, tail) = bytes.split_at(n);
        *bytes = tail;
        Ok(head)
    }
    let count = u32::from_be_bytes(take(&mut bytes, 4)?.try_into().expect("4 bytes"));
    let mut joins = HashMap::new();
    for _ in 0..count {
        let len = u16::from_be_bytes(take(&mut bytes, 2)?.try_into().expect("2 bytes"));
        let id = String::from_utf8(take(&mut bytes, usize::from(len))?.to_vec())
            .map_err(|e| RoomStateError::Codec(e.to_string()))?;
        let ms = i64::from_be_bytes(take(&mut bytes, 8)?.try_into().expect("8 bytes"));
        let at = DateTime::from_timestamp_millis(ms)
            .ok_or_else(|| RoomStateError::Codec("instant out of range".into()))?;
        joins.insert(id, at);
    }
    if !bytes.is_empty() {
        return Err(RoomStateError::Codec("member joins: trailing bytes".into()));
    }
    Ok(joins)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_provider() -> RoomState {
        RoomState::in_memory_for_tests()
    }

    #[tokio::test]
    async fn archive_mode_roundtrip() {
        let provider = open_provider();
        assert_eq!(
            provider.archive_mode_get("community-1").await.unwrap(),
            None
        );

        let mode = ArchiveMode::RotateForward { window_days: 7 };
        provider
            .archive_mode_put("community-1", mode)
            .await
            .unwrap();
        let back = provider.archive_mode_get("community-1").await.unwrap();
        assert_eq!(back, Some(mode));
    }

    #[tokio::test]
    async fn archive_mode_per_community_isolation() {
        let provider = open_provider();
        provider
            .archive_mode_put("community-A", ArchiveMode::default())
            .await
            .unwrap();
        provider
            .archive_mode_put("community-B", ArchiveMode::Retain)
            .await
            .unwrap();
        assert_eq!(
            provider.archive_mode_get("community-A").await.unwrap(),
            Some(ArchiveMode::default())
        );
        assert_eq!(
            provider.archive_mode_get("community-B").await.unwrap(),
            Some(ArchiveMode::Retain)
        );
    }

    #[tokio::test]
    async fn archive_mode_rejects_invalid_window() {
        let provider = open_provider();
        let bad = ArchiveMode::RotateForward { window_days: 0 };
        assert!(matches!(
            provider.archive_mode_put("community-c", bad).await,
            Err(RoomStateError::ArchiveMode(
                ArchiveModeError::WindowDaysOutOfBounds(0)
            ))
        ));
    }

    #[tokio::test]
    async fn group_state_roundtrip() {
        let provider = open_provider();
        assert_eq!(provider.group_state_get("c1", 0).await.unwrap(), None);

        let payload = b"opaque mls group serialization".to_vec();
        provider.group_state_put("c1", 0, &payload).await.unwrap();
        assert_eq!(
            provider.group_state_get("c1", 0).await.unwrap(),
            Some(payload.clone())
        );

        // Distinct epoch is independent.
        assert_eq!(provider.group_state_get("c1", 1).await.unwrap(), None);

        // Delete the epoch -- gone.
        provider.group_state_delete("c1", 0).await.unwrap();
        assert_eq!(provider.group_state_get("c1", 0).await.unwrap(), None);
    }

    #[tokio::test]
    async fn group_state_overwrites_per_epoch() {
        let provider = open_provider();
        provider.group_state_put("c1", 5, b"v1").await.unwrap();
        provider.group_state_put("c1", 5, b"v2").await.unwrap();
        assert_eq!(
            provider.group_state_get("c1", 5).await.unwrap(),
            Some(b"v2".to_vec())
        );
    }

    /// Every room a snapshot was written for is enumerable, once, sorted; a
    /// pruned epoch keeps the room indexed; `forget_room` removes it and
    /// everything under it.
    #[tokio::test]
    async fn persisted_rooms_are_indexed_by_the_snapshot_write_and_forgotten_whole() {
        let provider = open_provider();
        assert!(provider.persisted_room_ids().await.unwrap().is_empty());
        for room in ["chat:room:v1:b", "chat:room:v1:a", "person-x"] {
            provider.group_state_put(room, 0, b"s0").await.unwrap();
            provider.group_state_put(room, 1, b"s1").await.unwrap();
        }
        assert_eq!(
            provider.persisted_room_ids().await.unwrap(),
            vec!["chat:room:v1:a", "chat:room:v1:b", "person-x"],
            "sorted, deduplicated across epochs"
        );
        // Pruning an epoch is not leaving the room.
        provider.group_state_delete("person-x", 0).await.unwrap();
        assert_eq!(provider.persisted_room_ids().await.unwrap().len(), 3);
        provider
            .pending_join_put("person-x", b"material")
            .await
            .unwrap();
        provider.forget_room("person-x").await.unwrap();
        assert_eq!(
            provider.persisted_room_ids().await.unwrap(),
            vec!["chat:room:v1:a", "chat:room:v1:b"]
        );
        assert_eq!(provider.group_state_get("person-x", 1).await.unwrap(), None);
        assert_eq!(provider.pending_join_get("person-x").await.unwrap(), None);
    }

    /// Would catch: a room that begins again reading, deleting or writing over
    /// what it kept before; the new place forgotten at a restart; another room
    /// moved with it.
    #[tokio::test]
    async fn a_room_set_aside_begins_again_and_keeps_what_it_had() {
        let kv = Arc::new(MemoryRoomStateStore::new());
        let s = RoomState::new(kv.clone());
        for room in ["room-a", "room-b"] {
            s.group_state_put(room, 0, b"old").await.unwrap();
            s.pending_join_put(room, b"old").await.unwrap();
        }
        s.set_aside("room-a").await.unwrap();
        assert_eq!(s.group_state_get("room-a", 0).await.unwrap(), None);
        assert_eq!(s.pending_join_get("room-a").await.unwrap(), None);
        s.group_state_put("room-a", 0, b"new").await.unwrap();

        let s = RoomState::new(kv.clone());
        let at = |r: &'static str| s.group_state_get(r, 0);
        assert_eq!(at("room-a").await.unwrap().as_deref(), Some(&b"new"[..]));
        assert_eq!(at("room-b").await.unwrap().as_deref(), Some(&b"old"[..]));
        s.forget_room("room-a").await.unwrap();
        assert_eq!(at("room-a").await.unwrap(), None);
        let first = namespace_for("room-a", KIND_GROUP_STATE);
        assert_eq!(kv.raw(&first, &0u64.to_be_bytes()).unwrap(), b"old");
    }

    /// The two side slots round-trip and are per room.
    #[tokio::test]
    async fn pending_join_and_member_joins_round_trip_per_room() {
        let provider = open_provider();
        assert_eq!(provider.pending_join_get("r").await.unwrap(), None);
        provider.pending_join_put("r", b"km-1").await.unwrap();
        provider.pending_join_put("r", b"km-2").await.unwrap();
        assert_eq!(
            provider.pending_join_get("r").await.unwrap(),
            Some(b"km-2".to_vec()),
            "the newest published KeyPackage's material wins"
        );
        assert_eq!(provider.pending_join_get("other").await.unwrap(), None);
        provider.pending_join_delete("r").await.unwrap();
        assert_eq!(provider.pending_join_get("r").await.unwrap(), None);

        let mut joins = HashMap::new();
        joins.insert(
            "node-a".to_owned(),
            DateTime::from_timestamp_millis(1_700_000_000_000).unwrap(),
        );
        provider.member_joins_put("r", &joins).await.unwrap();
        assert_eq!(provider.member_joins_get("r").await.unwrap(), Some(joins));
        assert_eq!(provider.member_joins_get("other").await.unwrap(), None);
    }

    /// The binary joins form refuses truncation and trailing bytes.
    #[test]
    fn member_joins_codec_refuses_malformed() {
        let mut joins = HashMap::new();
        joins.insert("n".to_owned(), DateTime::from_timestamp_millis(5).unwrap());
        let good = encode_joins(&joins).unwrap();
        assert_eq!(decode_joins(&good).unwrap(), joins);
        assert!(decode_joins(&good[..good.len() - 1]).is_err());
        let mut long = good;
        long.push(0);
        assert!(decode_joins(&long).is_err());
    }

    /// Two in-memory stores never share rows (ported from the
    /// `ephemeral_stores_are_independent` witness).
    #[tokio::test]
    async fn in_memory_stores_are_independent() {
        let a = RoomState::in_memory_for_tests();
        let b = RoomState::in_memory_for_tests();
        a.group_state_put("r", 0, b"only in a").await.unwrap();
        assert_eq!(b.group_state_get("r", 0).await.unwrap(), None);
    }
}
