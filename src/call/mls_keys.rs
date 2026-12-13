//! The call keys of a call's MLS group (CC 5.3.3, CC 5.1).
//!
//! A live call is keyed by its own **call group** (`GroupRef::Call`), never by
//! the room's chat group and never by the publisher's room key:
//!
//! ```text
//! DEK(stream, epoch) = HKDF-SHA256( ikm  = MLS-Exporter("ciris-stream-dek/v1", "", 32),
//!                                   salt = "",
//!                                   info = "ciris-stream-dek/v1" ‖ utf8(stream_id) ‖ epoch_be8 )
//! ```
//!
//! where `epoch` is the **call group's** epoch, which is also every stream
//! binding's `epoch` field (CC part_5:490; Q-CC-3). Every member of the group
//! derives the same DEK for a stream at an epoch, whoever publishes it, so the
//! [`KeyName`]'s `minter` is **ignored** here: the room names the call group and
//! the epoch names the seed.
//!
//! [`MlsCallKeys`] is the synchronous table the call reads ([`CallKeys`] is a
//! sync trait; the group is behind an async mutex). The group fills it on each
//! standing epoch ([`MlsCallKeys::refresh`]), and it holds the seeds of the two
//! newest epochs per group, so chunks in flight across a roll still open.
//!
//! **The pause (K-3, the kernel's strict reading).** From the moment the group's
//! reading says a removal is pending at the current epoch's head, until a Commit
//! stands at the new head, this table holds **no** key for the call: every seed
//! of the group is evicted, nothing is sealed or opened, no previous epoch's key
//! is used and there is no grace window. The pause is counted once, when it
//! starts (`call_key_paused_removal_pending`), never folded into the per-chunk
//! miss (`call_key_not_held`). A branch that does not stand (or a stranded
//! node) holds no key either.
//!
//! **Members.** [`CallKeys::call_members`] answers with the call group's vouched
//! members (the signer of each leaf's vouch, never the leaf key) at the newest
//! epoch held: the binding door refuses a publisher outside it
//! (`av_binding_publisher_not_member`) and a node dials only them.
//!
//! # RUNTIME HOOKUP (the MLS runtime's)
//!
//! - Construct one `Arc<MlsCallKeys>` and give it to `CallWireConfig.keys`.
//! - After every change to a call group's applied state or to its standing
//!   reading (a Commit applied, a Welcome joined, a fork resolved, the roster
//!   head moving), call [`MlsCallKeys::refresh`] with that group. On
//!   [`Refresh::Roll`], call `CallWire::roll_call_epoch(roll)`: the call rolls in
//!   the CC order. A start's `JoinSpec.key` is [`MlsCallKeys::key_name`].
//! - When the call ends, [`MlsCallKeys::forget`] its room.
//! - Add [`MlsCallKeys::counts`] to the node's totals beside the wire's.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use ciris_crypto::stream_dek::{stream_dek as derive, STREAM_DEK_LEN};
use zeroize::Zeroizing;

use super::inner::StreamDek;
use super::keys::{CallKeys, CallMembers};
use super::types::{stream_label, KeyName, RoomRef, StreamId};
use crate::store_port::PeerRef;

/// The epochs whose seeds are held per call group: the newest and the one
/// before it.
pub const MLS_CALL_EPOCHS_HELD: usize = 2;

/// Tokens this table counts.
pub mod token {
    /// A standing epoch's exporter seed was installed.
    pub const SEED_INSTALLED: &str = "call_key_mls_seed_installed";
    /// A seed was dropped: past the two newest, at a pause, or at the call's end.
    pub const SEED_EVICTED: &str = "call_key_mls_seed_evicted";
    /// A removal became pending at the current epoch's head: the call's key is
    /// paused. Counted once per pause, when it starts.
    pub const PAUSED_REMOVAL_PENDING: &str = "call_key_paused_removal_pending";
    /// The current epoch's Commit does not stand here (or the node is
    /// stranded): no key. Counted once per such pause, when it starts.
    pub const PAUSED_NOT_STANDING: &str = "call_key_paused_not_standing";
    /// A chat group was offered: a call is keyed only by its call group.
    pub const NOT_A_CALL_GROUP: &str = "call_key_mls_not_a_call_group";
}

/// Why the call's key is paused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pause {
    /// The current epoch's Commit does not stand here, or the node is stranded.
    NotStanding,
    /// A removal is pending at the current epoch's head (K-3).
    RemovalPending,
}

/// A roll the call must make: the call group reached a newer standing epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochRoll {
    /// The call's room.
    pub room: RoomRef,
    /// The call group's new epoch.
    pub epoch: u64,
    /// The call group's vouched members at it.
    pub members: Vec<PeerRef>,
}

impl EpochRoll {
    /// The key name `me` publishes under at this epoch (the minter is ignored
    /// by [`MlsCallKeys`], and names the publisher for the call's own tables).
    #[must_use]
    pub fn key_name(&self, me: &PeerRef) -> KeyName {
        KeyName {
            room: self.room.clone(),
            minter: me.clone(),
            epoch: self.epoch,
        }
    }
}

/// What [`MlsCallKeys::install`] / [`MlsCallKeys::refresh`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "a Roll must reach the call: CallWire::roll_call_epoch"]
pub enum Refresh {
    /// A newer epoch than any held was installed: the call rolls to it.
    Roll(EpochRoll),
    /// A pause was lifted at the epoch the call is already at: its key is held
    /// again and the call keeps its chunk numbering (a roll here would restart
    /// it under the same key).
    Resumed,
    /// Nothing changed: the epoch was already held, or is older than the newest.
    Held,
    /// The call's key is paused, and why.
    Paused(Pause),
    /// The group is not a call group: nothing installed.
    NotACallGroup,
}

struct GroupKeys {
    room: RoomRef,
    seeds: BTreeMap<u64, Zeroizing<[u8; STREAM_DEK_LEN]>>,
    newest: Option<u64>,
    members: Vec<PeerRef>,
    paused: Option<Pause>,
}

#[derive(Default)]
struct Table {
    /// The call group of each room's call.
    rooms: HashMap<RoomRef, [u8; 32]>,
    groups: HashMap<[u8; 32], GroupKeys>,
}

impl Table {
    fn of_room(&self, room: &RoomRef) -> Option<&GroupKeys> {
        self.groups.get(self.rooms.get(room)?)
    }
}

/// The call keys of call groups: a [`CallKeys`] over the exporter seeds of each
/// call group's two newest standing epochs. See the module documentation.
#[derive(Default)]
pub struct MlsCallKeys {
    table: RwLock<Table>,
    counts: Mutex<BTreeMap<&'static str, u64>>,
}

impl std::fmt::Debug for MlsCallKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlsCallKeys").finish_non_exhaustive()
    }
}

impl MlsCallKeys {
    /// An empty table: no call holds a key until its group fills it.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn read(&self) -> RwLockReadGuard<'_, Table> {
        self.table.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Table> {
        self.table.write().unwrap_or_else(PoisonError::into_inner)
    }

    fn counts_mut(&self) -> MutexGuard<'_, BTreeMap<&'static str, u64>> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn bump(&self, token: &'static str, n: u64) {
        if n > 0 {
            *self.counts_mut().entry(token).or_insert(0) += n;
        }
    }

    /// How many times `token` was counted.
    #[must_use]
    pub fn count(&self, token: &str) -> u64 {
        self.counts_mut().get(token).copied().unwrap_or(0)
    }

    /// Every count, for the node's totals.
    #[must_use]
    pub fn counts(&self) -> BTreeMap<&'static str, u64> {
        self.counts_mut().clone()
    }

    /// Install a standing epoch of the call group `group` of `room`'s call: its
    /// exporter seed under `ciris-stream-dek/v1` and the tree's vouched members.
    ///
    /// A room whose call names another group drops the old group's seeds first
    /// (a new call). A pause is lifted. Past [`MLS_CALL_EPOCHS_HELD`] epochs the
    /// oldest seed is evicted. An epoch older than the newest installed is not
    /// installed.
    pub fn install(
        &self,
        room: &RoomRef,
        group: [u8; 32],
        epoch: u64,
        seed: &[u8; STREAM_DEK_LEN],
        members: Vec<PeerRef>,
    ) -> Refresh {
        let mut evicted = 0u64;
        let out = {
            let mut t = self.write();
            if let Some(old) = t.rooms.insert(room.clone(), group) {
                if old != group {
                    evicted += t.groups.remove(&old).map_or(0, |g| g.seeds.len() as u64);
                }
            }
            let g = t.groups.entry(group).or_insert_with(|| GroupKeys {
                room: room.clone(),
                seeds: BTreeMap::new(),
                newest: None,
                members: Vec::new(),
                paused: None,
            });
            let was_paused = g.paused.take().is_some();
            match g.newest {
                Some(n) if epoch < n => Refresh::Held,
                Some(n) if epoch == n && g.seeds.contains_key(&epoch) => Refresh::Held,
                Some(n) if epoch == n => {
                    // The pause lifted at the epoch the call is at.
                    g.seeds.insert(epoch, Zeroizing::new(*seed));
                    g.members = members;
                    self.bump(token::SEED_INSTALLED, 1);
                    if was_paused {
                        Refresh::Roll(EpochRoll {
                            room: g.room.clone(),
                            epoch,
                            members: g.members.clone(),
                        })
                    } else {
                        Refresh::Held
                    }
                }
                _ => {
                    g.seeds.insert(epoch, Zeroizing::new(*seed));
                    g.newest = Some(epoch);
                    g.members.clone_from(&members);
                    while g.seeds.len() > MLS_CALL_EPOCHS_HELD {
                        if g.seeds.pop_first().is_some() {
                            evicted += 1;
                        }
                    }
                    self.bump(token::SEED_INSTALLED, 1);
                    Refresh::Roll(EpochRoll {
                        room: g.room.clone(),
                        epoch,
                        members,
                    })
                }
            }
        };
        self.bump(token::SEED_EVICTED, evicted);
        out
    }

    /// The call group `group` of `room` holds no key now, because of `why`:
    /// every seed of it is evicted, so nothing is sealed or opened under any of
    /// its epochs until a standing epoch is installed again. The pause is
    /// counted when it starts, not again while it lasts.
    pub fn pause(&self, room: &RoomRef, group: [u8; 32], why: Pause) -> Refresh {
        let (evicted, started) = {
            let mut t = self.write();
            if let Some(old) = t.rooms.insert(room.clone(), group) {
                if old != group {
                    t.groups.remove(&old);
                }
            }
            let g = t.groups.entry(group).or_insert_with(|| GroupKeys {
                room: room.clone(),
                seeds: BTreeMap::new(),
                newest: None,
                members: Vec::new(),
                paused: None,
            });
            let evicted = g.seeds.len() as u64;
            g.seeds.clear();
            let started = g.paused != Some(why);
            g.paused = Some(why);
            (evicted, started)
        };
        self.bump(token::SEED_EVICTED, evicted);
        if started {
            self.bump(
                match why {
                    Pause::RemovalPending => token::PAUSED_REMOVAL_PENDING,
                    Pause::NotStanding => token::PAUSED_NOT_STANDING,
                },
                1,
            );
        }
        Refresh::Paused(why)
    }

    /// The call in `room` ended: its group's seeds are dropped.
    pub fn forget(&self, room: &RoomRef) {
        let evicted = {
            let mut t = self.write();
            t.rooms
                .remove(room)
                .and_then(|g| t.groups.remove(&g))
                .map_or(0, |g| g.seeds.len() as u64)
        };
        self.bump(token::SEED_EVICTED, evicted);
    }

    /// The key name `me` publishes under now in `room`: the call group's newest
    /// epoch, while it is held. `None` before the first standing epoch and
    /// during a pause.
    #[must_use]
    pub fn key_name(&self, room: &RoomRef, me: &PeerRef) -> Option<KeyName> {
        let t = self.read();
        let g = t.of_room(room)?;
        let epoch = g.newest.filter(|e| g.seeds.contains_key(e))?;
        Some(KeyName {
            room: room.clone(),
            minter: me.clone(),
            epoch,
        })
    }

    fn seed_of(&self, key: &KeyName) -> Option<Zeroizing<[u8; STREAM_DEK_LEN]>> {
        let t = self.read();
        let g = t.of_room(&key.room)?;
        if g.paused.is_some() {
            return None;
        }
        g.seeds.values().next_back().cloned()
    }
}

impl CallKeys for MlsCallKeys {
    /// The DEK of `stream` at the call group's epoch `key.epoch`. The
    /// `minter` is ignored: every member derives one DEK per stream and epoch.
    fn stream_dek(&self, key: &KeyName, stream: &StreamId) -> Option<StreamDek> {
        let seed = self.seed_of(key)?;
        let dek = derive(&seed, &stream_label(*stream), key.epoch).ok()?;
        Some(StreamDek::new(*dek))
    }

    fn holds(&self, key: &KeyName) -> bool {
        self.seed_of(key).is_some()
    }

    fn call_members(&self, room: &RoomRef) -> CallMembers {
        let t = self.read();
        match t.of_room(room) {
            Some(g) if g.newest.is_some() => CallMembers::Of(g.members.clone()),
            _ => CallMembers::Waiting,
        }
    }
}

#[cfg(feature = "rooms-mls")]
impl MlsCallKeys {
    /// Fill the table from `group`'s current epoch, read under one lock of the
    /// group: a standing epoch is installed with its members; an epoch whose
    /// Commit does not stand, or one with a removal pending at its head, pauses
    /// the call's key ([`Pause`]).
    ///
    /// # Errors
    /// The group's [`RoomGroupError`](crate::rooms::mls::RoomGroupError) where
    /// its id or exporter cannot be read.
    pub async fn refresh(
        &self,
        group: &crate::rooms::mls::RoomGroup,
    ) -> Result<Refresh, crate::rooms::mls::RoomGroupError> {
        use crate::rooms::mls::{CallKeyGate, CallSeed, GroupRef};
        let gref = group.group_ref();
        let GroupRef::Call { room, .. } = gref else {
            self.bump(token::NOT_A_CALL_GROUP, 1);
            return Ok(Refresh::NotACallGroup);
        };
        let id = gref.group_id()?;
        let room: RoomRef = std::sync::Arc::from(room.as_str());
        Ok(match group.call_epoch().await? {
            CallSeed::Open(e) => self.install(
                &room,
                id,
                e.epoch,
                e.seed.as_bytes(),
                e.members.iter().map(|m| PeerRef::new(m)).collect(),
            ),
            CallSeed::Closed {
                gate: CallKeyGate::NotStanding,
                ..
            } => Refresh::Held,
            CallSeed::Closed { gate, .. } => self.pause(
                &room,
                id,
                if gate == CallKeyGate::RemovalPending {
                    Pause::RemovalPending
                } else {
                    Pause::NotStanding
                },
            ),
        })
    }
}

#[cfg(all(test, feature = "rooms-mls"))]
#[path = "mls_keys_tests.rs"]
mod tests;
