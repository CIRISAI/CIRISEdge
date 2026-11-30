//! The scoped-address table: the addresses this node answers at.
//!
//! A pure core: events in ([`ScopeIn`]), actions out ([`ScopeOut`]), time
//! passed in, every table bounded. It registers only this node's OWN
//! addresses, one per held key (H-R5: a peer's address is never registered,
//! since two registrations of one hash make unicast ambiguous).
//!
//! **Per-device keys.** A key is named `(room, minter, epoch)`; each writing
//! device mints its own, and keys rotate on a removal only. So a room holds
//! several live keys, one per minting device at least, and this node answers
//! at one address per held key. Nothing is "current": a node listens under
//! every key it holds (a superset of whatever any peer dials) and a dialler
//! chooses among the keys it holds ([`super::resolve`]).
//!
//! **Rotation.** A newer epoch of the same minter supersedes the older key:
//! the older address stays registered for `convergence_ms` (a peer that has
//! not yet received the new key still dials it), then is retired. A key the
//! host drops (a removal) is retired at once. Retiring is idempotent and an
//! established link keeps running (the link layer's contract).
//!
//! **Cost.** A node listens at one address per room key it holds, so its
//! listening set grows with the number of writing devices in its rooms (the
//! old exporter gave one per room). If that bites at scale the remedy is a
//! rule for which key a room's members dial under, taken up then; the table
//! is bounded meanwhile and refuses by name at the bound
//! ([`COUNT_FULL`], [`ScopeOut::Refused`]), never dropping a room or an
//! address silently.
//!
//! **Silence.** An inbound link or body at an address not in the table is
//! refused with nothing sent ([`Admission::Unknown`]); the table never
//! answers, emits nothing but registrations and counters, and never names a
//! derived hash outside [`ScopeOut`].

use std::collections::btree_map::Entry as Entry2;
use std::collections::BTreeMap;

use zeroize::Zeroizing;

use super::derive::{scope_address, ScopeHash};

/// The host's handle for one held key (rooms' `KeyHandle`): several keys may
/// sit under one name, each its own handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId(pub u64);

/// What the table needs of the key store: the bytes of a held key, local and
/// synchronous. `None` = no longer held.
pub trait HeldKeys {
    /// The key's bytes.
    fn key(&self, handle: KeyId) -> Option<Zeroizing<[u8; 32]>>;
}

/// Events in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeIn {
    /// A key is held in `room`, minted by `minter` at `epoch`.
    KeyHeld {
        /// The room.
        room: String,
        /// The key's handle.
        handle: KeyId,
        /// The minting device.
        minter: String,
        /// The epoch.
        epoch: u64,
    },
    /// The key is gone (a removal rotated it out, or the host dropped it):
    /// its address is retired now.
    KeyDropped {
        /// The key.
        handle: KeyId,
    },
    /// This node left the room: every address under it is retired now.
    RoomLeft {
        /// The room.
        room: String,
    },
    /// Time passed.
    Tick,
}

/// Actions out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeOut {
    /// Answer at `hash` (the link layer registers it, never announces it).
    Register {
        /// The address.
        hash: ScopeHash,
        /// The room it belongs to.
        room: String,
        /// The key it derives from.
        handle: KeyId,
    },
    /// Stop answering at `hash`.
    Retire {
        /// The address.
        hash: ScopeHash,
    },
    /// An install was refused because the table is full (at a bound):
    /// named, counted ([`COUNT_FULL`]) and returned here so the caller can
    /// tell the host. Nothing else was dropped or evicted.
    Refused {
        /// The room.
        room: String,
        /// The key that found no room.
        handle: KeyId,
    },
    /// A counter to bump.
    Count(&'static str),
}

/// Bounds and timing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopeConfig {
    /// How long a superseded key's address stays registered.
    pub convergence_ms: u64,
    /// Most rooms with addresses.
    pub max_rooms: usize,
    /// Most keys (addresses) per room: every minting device's, plus the
    /// superseded ones inside their window.
    pub keys_per_room: usize,
    /// Most addresses in all. An install past it is refused by name
    /// ([`COUNT_FULL`]); nothing is evicted silently.
    pub max_own_addresses: usize,
}

impl Default for ScopeConfig {
    fn default() -> Self {
        Self {
            convergence_ms: 300_000,
            max_rooms: 256,
            keys_per_room: 16,
            max_own_addresses: 1024,
        }
    }
}

/// The counter of an install refused for want of room.
pub const COUNT_FULL: &str = "mesh_hidden_table_full";
/// The counter of an inbound link at an address that is not in the table.
pub const COUNT_UNKNOWN: &str = "mesh_scope_unknown_address";

#[derive(Debug, Clone)]
struct Entry {
    handle: KeyId,
    minter: String,
    epoch: u64,
    hash: ScopeHash,
    /// When a newer epoch of the same minter replaced it.
    superseded_at: Option<u64>,
}

/// An inbound address, judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    /// One of ours: the link is scoped, of this room.
    Scoped {
        /// The room.
        room: String,
        /// The key.
        handle: KeyId,
        /// The key is superseded and inside its window.
        superseded: bool,
    },
    /// Not ours: refuse with silence.
    Unknown,
}

/// This node's scoped addresses.
#[derive(Debug)]
pub struct ScopeBook {
    cfg: ScopeConfig,
    me: String,
    rooms: BTreeMap<String, Vec<Entry>>,
    by_hash: BTreeMap<ScopeHash, (String, KeyId)>,
    count: usize,
}

impl ScopeBook {
    /// An empty table for node `me` (its attributed key id).
    #[must_use]
    pub fn new(cfg: ScopeConfig, me: String) -> Self {
        Self {
            cfg,
            me,
            rooms: BTreeMap::new(),
            by_hash: BTreeMap::new(),
            count: 0,
        }
    }

    /// Fold one event at `now_ms`.
    pub fn handle(
        &mut self,
        now_ms: u64,
        ev: ScopeIn,
        keys: &dyn HeldKeys,
        out: &mut Vec<ScopeOut>,
    ) {
        match ev {
            ScopeIn::KeyHeld {
                room,
                handle,
                minter,
                epoch,
            } => self.held(now_ms, room, handle, minter, epoch, keys, out),
            ScopeIn::KeyDropped { handle } => {
                let room = self
                    .rooms
                    .iter()
                    .find(|(_, es)| es.iter().any(|e| e.handle == handle))
                    .map(|(r, _)| r.clone());
                if let Some(room) = room {
                    self.remove_where(&room, |e| e.handle == handle, out);
                }
            }
            ScopeIn::RoomLeft { room } => self.remove_where(&room, |_| true, out),
            ScopeIn::Tick => {
                let rooms: Vec<String> = self.rooms.keys().cloned().collect();
                let window = self.cfg.convergence_ms;
                for room in rooms {
                    self.remove_where(
                        &room,
                        |e| {
                            e.superseded_at
                                .is_some_and(|at| now_ms >= at.saturating_add(window))
                        },
                        out,
                    );
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn held(
        &mut self,
        now_ms: u64,
        room: String,
        handle: KeyId,
        minter: String,
        epoch: u64,
        keys: &dyn HeldKeys,
        out: &mut Vec<ScopeOut>,
    ) {
        if self
            .rooms
            .get(&room)
            .is_some_and(|es| es.iter().any(|e| e.handle == handle))
        {
            return;
        }
        let Some(key) = keys.key(handle) else {
            out.push(ScopeOut::Count("mesh_scope_key_not_held"));
            return;
        };
        let Ok(hash) = scope_address(&key, &room, &minter, epoch, &self.me) else {
            out.push(ScopeOut::Count("mesh_scope_derive_failed"));
            return;
        };
        let new_room = !self.rooms.contains_key(&room);
        let in_room = self.rooms.get(&room).map_or(0, Vec::len);
        if (new_room && self.rooms.len() >= self.cfg.max_rooms)
            || in_room >= self.cfg.keys_per_room
            || self.count >= self.cfg.max_own_addresses
        {
            out.push(ScopeOut::Count(COUNT_FULL));
            out.push(ScopeOut::Refused { room, handle });
            return;
        }
        let entries = self.rooms.entry(room.clone()).or_default();
        // A newer epoch of the same minter supersedes its older keys.
        for e in entries.iter_mut() {
            if e.minter == minter && e.epoch < epoch && e.superseded_at.is_none() {
                e.superseded_at = Some(now_ms);
            }
        }
        // An older epoch arriving late is superseded on arrival.
        let superseded_at = entries
            .iter()
            .any(|e| e.minter == minter && e.epoch > epoch)
            .then_some(now_ms);
        entries.push(Entry {
            handle,
            minter,
            epoch,
            hash,
            superseded_at,
        });
        self.count += 1;
        match self.by_hash.entry(hash) {
            Entry2::Occupied(_) => out.push(ScopeOut::Count("mesh_scope_duplicate_address")),
            Entry2::Vacant(v) => {
                v.insert((room.clone(), handle));
                out.push(ScopeOut::Register { hash, room, handle });
            }
        }
    }

    fn remove_where(&mut self, room: &str, pred: impl Fn(&Entry) -> bool, out: &mut Vec<ScopeOut>) {
        let Some(entries) = self.rooms.get_mut(room) else {
            return;
        };
        let (gone, kept): (Vec<Entry>, Vec<Entry>) =
            std::mem::take(entries).into_iter().partition(|e| pred(e));
        *entries = kept;
        let empty = entries.is_empty();
        let still: Vec<ScopeHash> = entries.iter().map(|e| e.hash).collect();
        self.count -= gone.len();
        for e in gone {
            if !still.contains(&e.hash) && self.by_hash.remove(&e.hash).is_some() {
                out.push(ScopeOut::Retire { hash: e.hash });
            }
        }
        if empty {
            self.rooms.remove(room);
        }
    }

    /// Judge an inbound link or body at `local`, the address it arrived at.
    /// An unknown address is [`Admission::Unknown`]: the caller refuses with
    /// silence (nothing sent), and counts [`COUNT_UNKNOWN`].
    #[must_use]
    pub fn admit(&self, local: &ScopeHash) -> Admission {
        let Some((room, handle)) = self.by_hash.get(local) else {
            return Admission::Unknown;
        };
        let superseded = self
            .rooms
            .get(room)
            .and_then(|es| es.iter().find(|e| e.handle == *handle))
            .is_some_and(|e| e.superseded_at.is_some());
        Admission::Scoped {
            room: room.clone(),
            handle: *handle,
            superseded,
        }
    }

    /// When the table next wants a [`ScopeIn::Tick`].
    #[must_use]
    pub fn poll_timeout(&self) -> Option<u64> {
        self.rooms
            .values()
            .flatten()
            .filter_map(|e| e.superseded_at)
            .map(|at| at.saturating_add(self.cfg.convergence_ms))
            .min()
    }

    /// How many addresses this node answers at.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_hash.len()
    }

    /// Whether no address is registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_hash.is_empty()
    }
}

impl ScopeBook {
    pub(super) fn me(&self) -> &str {
        &self.me
    }

    /// The room's keys, newest first among each minter's, for the resolver:
    /// `(handle, minter, epoch, superseded)`.
    pub(super) fn keys_of(&self, room: &str) -> Vec<(KeyId, &str, u64, bool)> {
        self.rooms
            .get(room)
            .map(|es| {
                es.iter()
                    .map(|e| {
                        (
                            e.handle,
                            e.minter.as_str(),
                            e.epoch,
                            e.superseded_at.is_some(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// A key store fixture.
    #[derive(Default)]
    pub(crate) struct Keys(pub BTreeMap<KeyId, [u8; 32]>);

    impl Keys {
        pub fn with(mut self, h: u64, fill: u8) -> Self {
            self.0.insert(KeyId(h), [fill; 32]);
            self
        }
    }

    impl HeldKeys for Keys {
        fn key(&self, handle: KeyId) -> Option<Zeroizing<[u8; 32]>> {
            self.0.get(&handle).map(|k| Zeroizing::new(*k))
        }
    }

    pub(crate) fn held(room: &str, h: u64, minter: &str, epoch: u64) -> ScopeIn {
        ScopeIn::KeyHeld {
            room: room.into(),
            handle: KeyId(h),
            minter: minter.into(),
            epoch,
        }
    }

    pub(crate) fn feed(b: &mut ScopeBook, now: u64, ev: ScopeIn, k: &Keys) -> Vec<ScopeOut> {
        let mut out = Vec::new();
        b.handle(now, ev, k, &mut out);
        out
    }

    fn registered(out: &[ScopeOut]) -> Vec<ScopeHash> {
        out.iter()
            .filter_map(|o| match o {
                ScopeOut::Register { hash, .. } => Some(*hash),
                _ => None,
            })
            .collect()
    }

    fn retired(out: &[ScopeOut]) -> Vec<ScopeHash> {
        out.iter()
            .filter_map(|o| match o {
                ScopeOut::Retire { hash } => Some(*hash),
                _ => None,
            })
            .collect()
    }

    /// **`DeviceKeysUnlinked`, `Unlinkable`**: one node's addresses under two
    /// devices' keys (or two rooms' keys) share nothing an observer without
    /// the keys can use to join them: here, they are distinct 16-byte values
    /// and neither is derivable from the other without a key. A node answers
    /// at one address per held key, each its own, derived
    /// for ITSELF only (H-R5), and an inbound link at one is admitted as
    /// scoped to its room.
    #[test]
    fn one_own_address_per_held_key() {
        let k = Keys::default().with(1, 1).with(2, 2);
        let mut b = ScopeBook::new(ScopeConfig::default(), "me".into());
        let o1 = feed(&mut b, 0, held("r", 1, "me", 1), &k);
        let o2 = feed(&mut b, 0, held("r", 2, "dev2", 1), &k);
        let (a1, a2) = (registered(&o1)[0], registered(&o2)[0]);
        assert_ne!(a1, a2, "each device's key is its own address");
        assert_eq!(
            a1,
            scope_address(&[1; 32], "r", "me", 1, "me").expect("derives")
        );
        assert_eq!(b.len(), 2);
        assert_eq!(
            b.admit(&a2),
            Admission::Scoped {
                room: "r".into(),
                handle: KeyId(2),
                superseded: false
            }
        );
        // Idempotent: the same key twice registers nothing more.
        assert!(feed(&mut b, 0, held("r", 2, "dev2", 1), &k).is_empty());
        assert_eq!(b.len(), 2);
    }

    /// An address that is not in the table is refused with silence: the
    /// admission names nothing and the table sends nothing.
    #[test]
    fn an_unknown_address_is_refused_with_silence() {
        let k = Keys::default().with(1, 1);
        let mut b = ScopeBook::new(ScopeConfig::default(), "me".into());
        let _ = feed(&mut b, 0, held("r", 1, "me", 1), &k);
        assert_eq!(b.admit(&[9; 16]), Admission::Unknown);
        // The address of ANOTHER node under the same key is not ours either.
        let theirs = scope_address(&[1; 32], "r", "me", 1, "peer").expect("derives");
        assert_eq!(b.admit(&theirs), Admission::Unknown);
    }

    /// Rotation: a newer epoch of the same minter keeps the older address
    /// registered for the convergence window, then retires it (and only it);
    /// the superseded address is admitted, flagged, in between. A removal
    /// (`KeyDropped`) retires at once.
    #[test]
    fn a_newer_epoch_retires_the_older_address_after_the_window() {
        let cfg = ScopeConfig::default();
        let k = Keys::default().with(1, 1).with(2, 2).with(3, 3);
        let mut b = ScopeBook::new(cfg, "me".into());
        let old = registered(&feed(&mut b, 0, held("r", 1, "me", 1), &k))[0];
        let new = registered(&feed(&mut b, 1_000, held("r", 2, "me", 2), &k))[0];
        assert_eq!(b.poll_timeout(), Some(1_000 + cfg.convergence_ms));
        assert!(retired(&feed(
            &mut b,
            1_000 + cfg.convergence_ms - 1,
            ScopeIn::Tick,
            &k
        ))
        .is_empty());
        assert!(matches!(
            b.admit(&old),
            Admission::Scoped {
                superseded: true,
                ..
            }
        ));
        let out = feed(&mut b, 1_000 + cfg.convergence_ms, ScopeIn::Tick, &k);
        assert_eq!(retired(&out), vec![old]);
        assert_eq!(b.admit(&old), Admission::Unknown);
        assert!(matches!(b.admit(&new), Admission::Scoped { .. }));
        assert_eq!(b.poll_timeout(), None);
        // Another minter's epoch 1 is not superseded by this minter's 2.
        let other = registered(&feed(&mut b, 5, held("r", 3, "dev2", 1), &k))[0];
        assert!(matches!(
            b.admit(&other),
            Admission::Scoped {
                superseded: false,
                ..
            }
        ));
        // A removal retires at once, whatever the window.
        let out = feed(&mut b, 6, ScopeIn::KeyDropped { handle: KeyId(3) }, &k);
        assert_eq!(retired(&out), vec![other]);
    }

    /// Leaving a room retires every address under it, and only those.
    #[test]
    fn leaving_a_room_retires_its_addresses() {
        let k = Keys::default().with(1, 1).with(2, 2);
        let mut b = ScopeBook::new(ScopeConfig::default(), "me".into());
        let a = registered(&feed(&mut b, 0, held("r", 1, "me", 1), &k))[0];
        let z = registered(&feed(&mut b, 0, held("z", 2, "me", 1), &k))[0];
        let out = feed(&mut b, 1, ScopeIn::RoomLeft { room: "r".into() }, &k);
        assert_eq!(retired(&out), vec![a]);
        assert!(matches!(b.admit(&z), Admission::Scoped { .. }));
        assert_eq!(b.len(), 1);
    }

    /// The 1,025th own address is refused by name and nothing registered
    /// before it is retired; the room and per-room bounds the same.
    #[test]
    fn the_table_is_bounded_and_refuses_by_name() {
        let cfg = ScopeConfig {
            max_own_addresses: 4,
            keys_per_room: 3,
            max_rooms: 2,
            ..ScopeConfig::default()
        };
        let mut k = Keys::default();
        for h in 1..=8 {
            k = k.with(h, u8::try_from(h).expect("small"));
        }
        let mut b = ScopeBook::new(cfg, "me".into());
        for (h, room) in [(1, "r"), (2, "r"), (3, "r")] {
            assert_eq!(
                registered(&feed(&mut b, 0, held(room, h, &format!("m{h}"), 1), &k)).len(),
                1
            );
        }
        let out = feed(&mut b, 0, held("r", 4, "m4", 1), &k);
        assert!(out.contains(&ScopeOut::Count(COUNT_FULL)), "per room");
        assert!(
            matches!(out.last(), Some(ScopeOut::Refused { .. })),
            "named"
        );
        assert_eq!(
            registered(&feed(&mut b, 0, held("s", 5, "m5", 1), &k)).len(),
            1
        );
        let out = feed(&mut b, 0, held("t", 6, "m6", 1), &k);
        assert!(out.contains(&ScopeOut::Count(COUNT_FULL)), "rooms or total");
        assert_eq!(b.len(), 4);
        assert!(retired(&out).is_empty());
    }

    /// A key the store no longer holds installs nothing.
    #[test]
    fn a_key_not_held_installs_nothing() {
        let k = Keys::default();
        let mut b = ScopeBook::new(ScopeConfig::default(), "me".into());
        let out = feed(&mut b, 0, held("r", 1, "me", 1), &k);
        assert_eq!(out, vec![ScopeOut::Count("mesh_scope_key_not_held")]);
        assert!(b.is_empty());
    }
}
