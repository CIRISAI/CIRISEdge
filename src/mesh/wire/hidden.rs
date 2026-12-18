//! Hidden groups, connected for the runtime.
//!
//! A room's members answer at addresses derived from the room's keys that
//! outsiders cannot see or link to the room (EDGE_47_FILES_DESIGN 2A). The
//! pure cores are `mesh::hidden::{derive, table, resolve}`; this file is the
//! one piece the runtime calls: one listening address per held room key
//! registered with the link layer, rotation with the key and the 300 s
//! overlap, admission of an inbound scoped link, and resolution from held
//! keys only.
//!
//! **OFF by default.** Hidden groups are not day one. [`HiddenConfig::enabled`]
//! is `false` unless the host sets it; while it is off every call here is a
//! no-op that returns the empty answer (nothing registered, every inbound
//! scoped address `Unknown`, every resolution a miss), so the integrated
//! build carries the code without changing day-one behaviour.
//!
//! **Cost.** A node listens at one address per room key it holds, so its
//! listening set grows with the number of writing devices in its rooms.
//!
//! # RUNTIME HOOKUP
//!
//! Do not add the `mod` line here (the integrator does:
//! `pub mod hidden;` in `src/mesh/wire/mod.rs`, creating it if absent).
//!
//! **Config (`MeshConfig` in `node.rs`).** Add
//! `pub hidden: Option<Arc<Hidden>>` (default `None`), built by the host:
//! `Hidden::new(HiddenConfig { enabled: true, ..Default::default() },
//! &me, scoped_links, key_bytes)`. `None` and `enabled: false` both mean off.
//!
//! **`MeshHandle` methods to add** (each a thin pass-through):
//! - `hidden_sync_room(&self, room: &str, held: &[HeldKey]) -> HiddenReport`
//!   calls [`Hidden::sync_room`] with `clock.now_ms()`.
//! - `hidden_leave_room(&self, room: &str) -> HiddenReport` calls
//!   [`Hidden::leave_room`].
//! - `hidden_resolve(&self, room: &str, peer: &PeerRef, round: usize)
//!   -> HiddenResolve` calls [`Hidden::resolve`].
//!
//! **Calls the runtime must make.**
//! 1. Whenever the host installs, drops or rotates a room key (the rooms
//!    module's install and removal paths), call `hidden_sync_room(room,
//!    keys_of(room))` with the room's current held keys as [`HeldKey`]s
//!    (`handle` is the `KeyHandle` bytes, `minter` and `epoch` from its
//!    `KeyName`). The call diffs against what it holds: new keys register, a
//!    newer epoch of the same minter supersedes the older (kept 300 s), a
//!    key no longer listed retires at once.
//! 2. When the host leaves a room, `hidden_leave_room(room)`.
//! 3. In the node's timer arm (the one that already wakes for the dialer),
//!    call [`Hidden::on_tick`] at or after [`Hidden::poll_timeout`]; it
//!    retires keys whose overlap ended.
//! 4. In `peer.rs`, where a responder's `LinkEvent::Up` names the local
//!    destination the link arrived at (needs `local_destination:
//!    Option<[u8; 16]>` on `Up`, see the layer hooks): call
//!    [`Hidden::admit`]. `Admission::Unknown` for a destination that is not
//!    the named one: close the link with NO frame sent and count
//!    `mesh_scope_unknown_address`; `Scoped { room, .. }`: the link's plane
//!    is `Scoped` for that room (rows on it are dropped, `H-R7`).
//! 5. In the blob plane's dial (Part 1), before dialling a holder: call
//!    `hidden_resolve(room, peer, round)`; on `Hit`, dial the first address
//!    with the layer's `dial_scoped`, and on a dial timeout try the next
//!    round while `more`. Resolving sends nothing (`ResolveEmitsNothing`).
//!
//! **Layer hooks** (`link.rs`, `rns.rs`; not edited here): implement
//! [`ScopedLinks`] over the link layer: `register` builds the explicit-hash
//! destination for the hash (announce suppressed, `accepts_links`),
//! `retire` is `unregister_destination` (idempotent; established links
//! survive). Add `local_destination` to `LinkEvent::Up` and a
//! `dial_scoped(hash)` method to `LinkLayer`.
//!
//! **Rooms hook** (`rooms/keys.rs`; not edited here): implement
//! [`KeyBytes`] for `Rooms`: the 32 key bytes under a `KeyHandle`'s bytes
//! (`None` once dropped), a clone into `Zeroizing`.
//!
//! **Counters** (returned in [`HiddenReport::counts`]; the caller feeds them
//! to `Metrics::count(token, Scope::Node)`): `mesh_hidden_table_full`,
//! `mesh_scope_key_not_held`, `mesh_scope_derive_failed`,
//! `mesh_scope_duplicate_address`, `mesh_hidden_register_failed`.
//!
//! **Store-port verbs used:** none. Membership and who may have a row stay
//! the store's answer; this file never reads the store.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

use zeroize::Zeroizing;

use crate::mesh::hidden::derive::ScopeHash;
use crate::mesh::hidden::resolve::{Miss, Resolved};
use crate::mesh::hidden::table::{
    Admission, HeldKeys, KeyId, ScopeBook, ScopeConfig, ScopeIn, ScopeOut,
};
use crate::store_port::PeerRef;

/// The counter of a registration the link layer refused.
pub const COUNT_REGISTER_FAILED: &str = "mesh_hidden_register_failed";

/// Settings. Off unless the host turns it on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HiddenConfig {
    /// Whether hidden groups run. `false` (the default) makes every call a
    /// no-op.
    pub enabled: bool,
    /// The table's bounds and overlap.
    pub scope: ScopeConfig,
}

/// The link layer's two verbs for scoped addresses.
pub trait ScopedLinks: Send + Sync {
    /// Answer at `hash` (never announce it).
    ///
    /// # Errors
    /// A counter token for the refusal.
    fn register(&self, hash: &ScopeHash, room: &str) -> Result<(), &'static str>;

    /// Stop answering at `hash`. Idempotent; established links survive.
    fn retire(&self, hash: &ScopeHash);
}

/// The key store's one verb for this feature.
pub trait KeyBytes: Send + Sync {
    /// The 32 bytes of the key under `handle` (the rooms `KeyHandle` bytes);
    /// `None` once it is no longer held.
    fn bytes(&self, handle: &[u8; 16]) -> Option<Zeroizing<[u8; 32]>>;
}

/// One held room key, as the rooms module lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldKey {
    /// The `KeyHandle` bytes.
    pub handle: [u8; 16],
    /// The minting device's identity reference.
    pub minter: String,
    /// The epoch.
    pub epoch: u64,
}

/// What a call did that the caller must route.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HiddenReport {
    /// Counters to bump, by token.
    pub counts: Vec<&'static str>,
    /// Installs refused for want of room: `(room, key handle)`.
    pub refused: Vec<(String, [u8; 16])>,
}

/// A resolution, by address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HiddenResolve {
    /// Addresses to try this round, likeliest first.
    Hit {
        /// At most two.
        addresses: Vec<ScopeHash>,
        /// Another round holds more.
        more: bool,
    },
    /// Nothing to dial (hidden groups off, no key, or the peer is this node).
    Miss(Miss),
}

struct Inner {
    book: ScopeBook,
    ids: BTreeMap<[u8; 16], KeyId>,
    rev: BTreeMap<KeyId, [u8; 16]>,
    rooms: BTreeMap<String, BTreeSet<[u8; 16]>>,
    next: u64,
}

/// The hidden-groups state the runtime owns.
pub struct Hidden {
    enabled: bool,
    inner: Mutex<Inner>,
    links: Arc<dyn ScopedLinks>,
    keys: Arc<dyn KeyBytes>,
}

impl std::fmt::Debug for Hidden {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hidden")
            .field("enabled", &self.enabled)
            .finish_non_exhaustive()
    }
}

/// The key bytes the table reads, by its own ids.
struct Bridge<'a> {
    keys: &'a dyn KeyBytes,
    rev: &'a BTreeMap<KeyId, [u8; 16]>,
}

impl HeldKeys for Bridge<'_> {
    fn key(&self, handle: KeyId) -> Option<Zeroizing<[u8; 32]>> {
        self.keys.bytes(self.rev.get(&handle)?)
    }
}

impl Hidden {
    /// The runtime state for node `me` (its device identity reference).
    #[must_use]
    pub fn new(
        cfg: HiddenConfig,
        me: &PeerRef,
        links: Arc<dyn ScopedLinks>,
        keys: Arc<dyn KeyBytes>,
    ) -> Self {
        Self {
            enabled: cfg.enabled,
            inner: Mutex::new(Inner {
                book: ScopeBook::new(cfg.scope, me.0.to_string()),
                ids: BTreeMap::new(),
                rev: BTreeMap::new(),
                rooms: BTreeMap::new(),
                next: 1,
            }),
            links,
            keys,
        }
    }

    /// Whether the feature runs.
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn feed(&self, inner: &mut Inner, now_ms: u64, ev: ScopeIn, report: &mut HiddenReport) {
        let mut out = Vec::new();
        let Inner { book, rev, .. } = &mut *inner;
        let bridge = Bridge {
            keys: self.keys.as_ref(),
            rev,
        };
        book.handle(now_ms, ev, &bridge, &mut out);
        for o in out {
            match o {
                ScopeOut::Register { hash, room, .. } => {
                    if let Err(token) = self.links.register(&hash, &room) {
                        report.counts.push(token);
                        report.counts.push(COUNT_REGISTER_FAILED);
                    }
                }
                ScopeOut::Retire { hash } => self.links.retire(&hash),
                ScopeOut::Refused { room, handle } => {
                    if let Some(h) = inner.rev.get(&handle) {
                        report.refused.push((room, *h));
                    }
                }
                ScopeOut::Count(c) => report.counts.push(c),
            }
        }
    }

    /// The room's held keys are `held` now: new keys register, a newer
    /// epoch of one minter supersedes its older key (kept for the overlap),
    /// a key no longer listed retires at once.
    pub fn sync_room(&self, now_ms: u64, room: &str, held: &[HeldKey]) -> HiddenReport {
        let mut report = HiddenReport::default();
        if !self.enabled {
            return report;
        }
        let mut inner = self.lock();
        let known: BTreeSet<[u8; 16]> = inner.rooms.get(room).cloned().unwrap_or_default();
        let listed: BTreeSet<[u8; 16]> = held.iter().map(|k| k.handle).collect();
        for gone in known.difference(&listed) {
            if let Some(id) = inner.ids.remove(gone) {
                inner.rev.remove(&id);
                self.feed(
                    &mut inner,
                    now_ms,
                    ScopeIn::KeyDropped { handle: id },
                    &mut report,
                );
            }
        }
        for k in held {
            if known.contains(&k.handle) {
                continue;
            }
            let id = KeyId(inner.next);
            inner.next += 1;
            inner.ids.insert(k.handle, id);
            inner.rev.insert(id, k.handle);
            let before = report.refused.len();
            self.feed(
                &mut inner,
                now_ms,
                ScopeIn::KeyHeld {
                    room: room.to_owned(),
                    handle: id,
                    minter: k.minter.clone(),
                    epoch: k.epoch,
                },
                &mut report,
            );
            // A refused install is not held: forget it so a later sync
            // retries it once there is room.
            if report.refused.len() > before {
                inner.ids.remove(&k.handle);
                inner.rev.remove(&id);
            }
        }
        let now_held: BTreeSet<[u8; 16]> = listed
            .into_iter()
            .filter(|h| inner.ids.contains_key(h))
            .collect();
        if now_held.is_empty() {
            inner.rooms.remove(room);
        } else {
            inner.rooms.insert(room.to_owned(), now_held);
        }
        report
    }

    /// This node left `room`: every address under it retires now.
    pub fn leave_room(&self, now_ms: u64, room: &str) -> HiddenReport {
        let mut report = HiddenReport::default();
        if !self.enabled {
            return report;
        }
        let mut inner = self.lock();
        if let Some(handles) = inner.rooms.remove(room) {
            for h in handles {
                if let Some(id) = inner.ids.remove(&h) {
                    inner.rev.remove(&id);
                }
            }
        }
        self.feed(
            &mut inner,
            now_ms,
            ScopeIn::RoomLeft {
                room: room.to_owned(),
            },
            &mut report,
        );
        report
    }

    /// Time passed: keys whose overlap ended retire.
    pub fn on_tick(&self, now_ms: u64) -> HiddenReport {
        let mut report = HiddenReport::default();
        if !self.enabled {
            return report;
        }
        let mut inner = self.lock();
        self.feed(&mut inner, now_ms, ScopeIn::Tick, &mut report);
        report
    }

    /// When the next [`Self::on_tick`] is wanted (ms), if any.
    #[must_use]
    pub fn poll_timeout(&self) -> Option<u64> {
        if !self.enabled {
            return None;
        }
        self.lock().book.poll_timeout()
    }

    /// Judge an inbound link at local destination `local`. Off: always
    /// `Unknown`.
    #[must_use]
    pub fn admit(&self, local: &[u8; 16]) -> Admission {
        if !self.enabled {
            return Admission::Unknown;
        }
        self.lock().book.admit(local)
    }

    /// `peer`'s addresses for `room`, `round` of a dial, from the held keys
    /// and the derivation only. Sends nothing.
    #[must_use]
    pub fn resolve(&self, room: &str, peer: &PeerRef, round: usize) -> HiddenResolve {
        if !self.enabled {
            return HiddenResolve::Miss(Miss::NoKey);
        }
        let inner = self.lock();
        let bridge = Bridge {
            keys: self.keys.as_ref(),
            rev: &inner.rev,
        };
        match inner.book.resolve(room, &peer.0, round, &bridge) {
            Resolved::Hit { addresses, more } => HiddenResolve::Hit {
                addresses: addresses.into_iter().map(|c| c.hash).collect(),
                more,
            },
            Resolved::Miss(m) => HiddenResolve::Miss(m),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh::hidden::derive::scope_address;
    use std::sync::Mutex as StdMutex;

    #[derive(Default)]
    struct FakeLinks {
        registered: StdMutex<Vec<ScopeHash>>,
        retired: StdMutex<Vec<ScopeHash>>,
    }

    impl ScopedLinks for FakeLinks {
        fn register(&self, hash: &ScopeHash, _room: &str) -> Result<(), &'static str> {
            self.registered.lock().expect("lock").push(*hash);
            Ok(())
        }
        fn retire(&self, hash: &ScopeHash) {
            self.retired.lock().expect("lock").push(*hash);
        }
    }

    struct FakeKeys(BTreeMap<[u8; 16], [u8; 32]>);

    impl KeyBytes for FakeKeys {
        fn bytes(&self, handle: &[u8; 16]) -> Option<Zeroizing<[u8; 32]>> {
            self.0.get(handle).map(|k| Zeroizing::new(*k))
        }
    }

    fn keys(n: u8) -> Arc<FakeKeys> {
        Arc::new(FakeKeys((1..=n).map(|i| ([i; 16], [i; 32])).collect()))
    }

    fn held(i: u8, minter: &str, epoch: u64) -> HeldKey {
        HeldKey {
            handle: [i; 16],
            minter: minter.into(),
            epoch,
        }
    }

    fn rig(enabled: bool, n: u8) -> (Hidden, Arc<FakeLinks>) {
        let links = Arc::new(FakeLinks::default());
        let h = Hidden::new(
            HiddenConfig {
                enabled,
                ..HiddenConfig::default()
            },
            &PeerRef::new("me"),
            links.clone(),
            keys(n),
        );
        (h, links)
    }

    /// Off by default, and while off every call is a no-op: nothing is
    /// registered, an inbound address is unknown, a resolution a miss.
    #[test]
    fn off_changes_nothing() {
        assert!(!HiddenConfig::default().enabled);
        let (h, links) = rig(false, 1);
        let r = h.sync_room(0, "r", &[held(1, "me", 1)]);
        assert_eq!(r, HiddenReport::default());
        assert!(links.registered.lock().expect("lock").is_empty());
        let a = scope_address(&[1; 32], "r", "me", 1, "me").expect("derives");
        assert_eq!(h.admit(&a), Admission::Unknown);
        assert_eq!(
            h.resolve("r", &PeerRef::new("p"), 0),
            HiddenResolve::Miss(Miss::NoKey)
        );
        assert_eq!(h.poll_timeout(), None);
    }

    /// On: one registered address per held key, admitted as scoped; a key
    /// no longer listed retires at once; a newer epoch keeps the older one
    /// for the overlap and the tick retires it.
    #[test]
    fn registers_rotates_and_retires() {
        let (h, links) = rig(true, 3);
        let _ = h.sync_room(0, "r", &[held(1, "me", 1), held(2, "dev2", 1)]);
        assert_eq!(links.registered.lock().expect("lock").len(), 2);
        let a1 = scope_address(&[1; 32], "r", "me", 1, "me").expect("derives");
        assert!(matches!(h.admit(&a1), Admission::Scoped { .. }));
        // me mints epoch 2: epoch 1 stays inside the overlap.
        let _ = h.sync_room(
            1_000,
            "r",
            &[held(1, "me", 1), held(2, "dev2", 1), held(3, "me", 2)],
        );
        assert!(links.retired.lock().expect("lock").is_empty());
        let t = h.poll_timeout().expect("an overlap is running");
        let _ = h.on_tick(t);
        assert_eq!(*links.retired.lock().expect("lock"), vec![a1]);
        assert_eq!(h.admit(&a1), Admission::Unknown);
        // dev2's key leaves the room: retired at once.
        let a2 = scope_address(&[2; 32], "r", "dev2", 1, "me").expect("derives");
        let _ = h.sync_room(t + 1, "r", &[held(3, "me", 2)]);
        assert!(links.retired.lock().expect("lock").contains(&a2));
        let _ = h.leave_room(t + 2, "r");
        assert_eq!(h.poll_timeout(), None);
    }

    /// Resolution is from held keys and the derivation only, and it names
    /// the peer's address under each key.
    #[test]
    fn resolves_from_held_keys() {
        let (h, _links) = rig(true, 2);
        let _ = h.sync_room(0, "r", &[held(1, "me", 1), held(2, "dev2", 1)]);
        let HiddenResolve::Hit { addresses, more } = h.resolve("r", &PeerRef::new("peer"), 0)
        else {
            panic!("a hit");
        };
        assert!(!more);
        assert_eq!(
            addresses[0],
            scope_address(&[1; 32], "r", "me", 1, "peer").expect("derives"),
            "own key first"
        );
        assert_eq!(addresses.len(), 2);
        assert_eq!(
            h.resolve("r", &PeerRef::new("me"), 0),
            HiddenResolve::Miss(Miss::SelfPeer)
        );
    }

    /// A full table refuses by name and reports the key, and a later sync
    /// retries it.
    #[test]
    fn a_full_table_reports_the_refusal() {
        let links = Arc::new(FakeLinks::default());
        let h = Hidden::new(
            HiddenConfig {
                enabled: true,
                scope: ScopeConfig {
                    max_own_addresses: 1,
                    ..ScopeConfig::default()
                },
            },
            &PeerRef::new("me"),
            links,
            keys(2),
        );
        let r = h.sync_room(0, "r", &[held(1, "me", 1), held(2, "dev2", 1)]);
        assert!(r.counts.contains(&"mesh_hidden_table_full"));
        assert_eq!(r.refused, vec![("r".to_owned(), [2; 16])]);
    }
}
