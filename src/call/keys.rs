//! The call's view of the room keys.
//!
//! The room-key store owns the keys and derives each stream's key from a named
//! room key. A call sees only the [`CallKeys`] trait: two synchronous, local
//! reads that never wait.
//!
//! **Whose key.** The minter of a room key is the writing device, and each
//! device counts its own epochs. So a stream's key derives from the
//! **publisher's own** key: its [`KeyName`] is `(room, minter = the publisher,
//! epoch = the binding's epoch field)`. A receiver finds the key by the binding's
//! publisher and the chunk's epoch ([`open_chunk`]). A sender seals under its own
//! current mint ([`OwnKeys`]). There is no room-wide key, and nothing here tries
//! one key after another.
//!
//! **A missing key is a wait, not a refusal.** A chunk whose key is not held
//! (`call_key_not_held`) is dropped and counted, because the grant has not
//! arrived. The same chunk number's successors open once it does. Nothing is
//! blamed on the sender.
//!
//! [`OwnKeys::use_key`] applies to this node's own published streams only. On a
//! removal each publisher rolls when its own host hands it a new mint; the old
//! and the new epoch overlap, and two stay.

#[cfg(any(test, feature = "mesh-harness"))]
use std::collections::HashMap;

#[cfg(any(test, feature = "mesh-harness"))]
use ciris_crypto::kdf::hkdf_sha256;
use thiserror::Error;
#[cfg(any(test, feature = "mesh-harness"))]
use zeroize::Zeroizing;

pub use super::inner::StreamDek;
#[cfg(any(test, feature = "mesh-harness"))]
use super::inner::KEY_LEN;
use super::inner::{open_inner, Opened, SealError};
use super::types::{KeyName, RoomRef, StreamId};
use crate::store_port::PeerRef;

/// The room-key store as the call reads it.
pub trait CallKeys: Send + Sync + 'static {
    /// The key of `stream` under the named room key. Synchronous and local: it
    /// reads only key material already installed. `None` exactly when
    /// [`CallKeys::holds`] is false for `key`.
    fn stream_dek(&self, key: &KeyName, stream: &StreamId) -> Option<StreamDek>;
    /// Whether the named room key is held.
    fn holds(&self, key: &KeyName) -> bool;
    /// Who may take part in the call in `room`, as this key source knows it.
    /// A source keyed by a call group answers with the group's vouched members
    /// (CC 5.3.3: the publisher is in the group; a node dials only the group's
    /// members). The default, a source that names no group, leaves it to the
    /// room's roster and the store.
    fn call_members(&self, room: &RoomRef) -> CallMembers {
        let _ = room;
        CallMembers::Roster
    }
}

/// Who may take part in a call, as the key source knows it
/// ([`CallKeys::call_members`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallMembers {
    /// The source names no call group: the room's roster and the store decide.
    Roster,
    /// The room's call group has held no standing epoch here yet: a wait, never
    /// "not a member".
    Waiting,
    /// The vouched members of the room's call group at the newest epoch held.
    Of(Vec<PeerRef>),
}

impl CallMembers {
    /// Whether this answer rules `peer` out: only a group's member list can.
    #[must_use]
    pub fn excludes(&self, peer: &PeerRef) -> bool {
        matches!(self, CallMembers::Of(m) if !m.contains(peer))
    }
}

pub use super::mls_keys::MlsCallKeys;

/// Why a chunk could not be opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KeyError {
    /// The publisher's key for the chunk's epoch is not held. A wait: the grant
    /// has not arrived. Not a refusal.
    #[error("the publisher's key for the chunk's epoch is not held")]
    EpochNotHeld,
    /// The key is held and the chunk did not open under it.
    #[error("chunk does not open: {0}")]
    Seal(SealError),
}

impl KeyError {
    /// A stable lowercase token for telemetry.
    pub const fn token(&self) -> &'static str {
        match self {
            KeyError::EpochNotHeld => "call_key_not_held",
            KeyError::Seal(e) => e.token(),
        }
    }
}

/// The name of `publisher`'s room key at `epoch`.
pub fn stream_key_name(room: &RoomRef, publisher: &PeerRef, epoch: u64) -> KeyName {
    KeyName {
        room: room.clone(),
        minter: publisher.clone(),
        epoch,
    }
}

/// Open chunk `seq` of `epoch` of `stream`, published by `publisher`.
///
/// The key is looked up by the publisher and the epoch. It is held or it is not:
/// there is nothing to try.
pub fn open_chunk(
    keys: &dyn CallKeys,
    room: &RoomRef,
    publisher: &PeerRef,
    stream: StreamId,
    epoch: u64,
    seq: u64,
    ciphertext: &[u8],
) -> Result<Opened, KeyError> {
    let name = stream_key_name(room, publisher, epoch);
    let dek = keys
        .stream_dek(&name, &stream)
        .ok_or(KeyError::EpochNotHeld)?;
    open_inner(&dek, stream, epoch, seq, ciphertext).map_err(KeyError::Seal)
}

/// This node's own current mints, for sealing its own streams: the newest and
/// the one before it.
#[derive(Debug, Clone, Default)]
pub struct OwnKeys {
    current: Option<KeyName>,
    previous: Option<KeyName>,
}

impl OwnKeys {
    /// Start with `first` as the current mint.
    pub fn new(first: KeyName) -> Self {
        Self {
            current: Some(first),
            previous: None,
        }
    }

    /// The host handed this node a new mint. It becomes current and the old one
    /// is kept as the previous, so chunks in flight across the roll still open.
    /// Naming the current key again changes nothing.
    pub fn use_key(&mut self, name: KeyName) {
        if self.current.as_ref() == Some(&name) {
            return;
        }
        self.previous = self.current.replace(name);
    }

    /// The mint own streams seal under.
    pub fn current(&self) -> Option<&KeyName> {
        self.current.as_ref()
    }

    /// The mint before it.
    pub fn previous(&self) -> Option<&KeyName> {
        self.previous.as_ref()
    }

    /// The key to seal own `stream` under now, and its name. `None` when no mint
    /// is named or the store does not hold it.
    pub fn seal_key(&self, keys: &dyn CallKeys, stream: &StreamId) -> Option<(KeyName, StreamDek)> {
        let name = self.current.clone()?;
        let dek = keys.stream_dek(&name, stream)?;
        Some((name, dek))
    }
}

/// A [`CallKeys`] over the room-key store: the real derivation (HKDF over the
/// publisher's own epoch key with the deterministic-CBOR info
/// `["CEG-stream-dek/1", room group id, minter, epoch, stream_id]`, the store's
/// known answer). The name's minter is the PUBLISHER device.
pub struct RoomsKeys(pub std::sync::Arc<crate::rooms::keys::Rooms>);

impl RoomsKeys {
    fn rooms_name(key: &KeyName) -> crate::rooms::keys::KeyName {
        crate::rooms::keys::KeyName {
            room: crate::rooms::keys::RoomId(key.room.to_string()),
            minter: key.minter.0.to_string(),
            epoch: key.epoch,
        }
    }
}

impl CallKeys for RoomsKeys {
    fn stream_dek(&self, key: &KeyName, stream: &StreamId) -> Option<StreamDek> {
        let handle = *self.0.keys_under(&Self::rooms_name(key)).first()?;
        let dek = self.0.stream_dek(&handle, &stream.0).ok()?;
        Some(StreamDek::new(*dek.as_bytes()))
    }

    fn holds(&self, key: &KeyName) -> bool {
        self.0.holds(&Self::rooms_name(key))
    }
}

#[cfg(any(test, feature = "mesh-harness"))]
/// The label of `FixedKeys`' own derivation (not the room store's).
pub const STREAM_DEK_LABEL: &[u8] = b"CEG-stream-dek/1";

/// A [`CallKeys`] over a fixed set of seeds: a TEST DOUBLE. It exists only in
/// test builds and the `mesh-harness` feature, never in a release build, because
/// it derives with its own info and is not the ruled derivation (use
/// [`RoomsKeys`]).
///
/// Its derivation is HKDF-SHA256 over the seed with the label, the room, the
/// minter, the epoch and the stream id, each length-prefixed. It stands in for
/// the room-key store's derivation and is **not** that derivation's known
/// answer, which belongs to the store.
#[cfg(any(test, feature = "mesh-harness"))]
#[derive(Debug, Clone, Default)]
pub struct FixedKeys {
    seeds: HashMap<KeyName, Zeroizing<[u8; KEY_LEN]>>,
}

#[cfg(any(test, feature = "mesh-harness"))]
impl FixedKeys {
    /// No keys.
    pub fn new() -> Self {
        Self::default()
    }

    /// Hold `name` with `seed`.
    #[must_use]
    pub fn with_key(mut self, name: KeyName, seed: [u8; KEY_LEN]) -> Self {
        self.seeds.insert(name, Zeroizing::new(seed));
        self
    }

    /// Stop holding `name`.
    #[must_use]
    pub fn without_key(mut self, name: &KeyName) -> Self {
        self.seeds.remove(name);
        self
    }

    fn info(name: &KeyName, stream: &StreamId) -> Vec<u8> {
        let mut v = STREAM_DEK_LABEL.to_vec();
        for part in [name.room.as_bytes(), name.minter.0.as_bytes()] {
            v.extend_from_slice(&u16::try_from(part.len()).unwrap_or(u16::MAX).to_be_bytes());
            v.extend_from_slice(part);
        }
        v.extend_from_slice(&name.epoch.to_be_bytes());
        v.extend_from_slice(&stream.0);
        v
    }
}

#[cfg(any(test, feature = "mesh-harness"))]
impl CallKeys for FixedKeys {
    fn stream_dek(&self, key: &KeyName, stream: &StreamId) -> Option<StreamDek> {
        let seed = self.seeds.get(key)?;
        let out =
            Zeroizing::new(hkdf_sha256(&seed[..], &[], &Self::info(key, stream), KEY_LEN).ok()?);
        let arr: [u8; KEY_LEN] = out.as_slice().try_into().ok()?;
        Some(StreamDek::new(arr))
    }

    fn holds(&self, key: &KeyName) -> bool {
        self.seeds.contains_key(key)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::call::inner::seal_inner;

    fn room() -> RoomRef {
        Arc::from("room-k")
    }

    fn name(minter: &str, epoch: u64) -> KeyName {
        stream_key_name(&room(), &PeerRef::new(minter), epoch)
    }

    fn sid(n: u8) -> StreamId {
        StreamId([n; 32])
    }

    fn probe(dek: &StreamDek) -> Vec<u8> {
        // The key's behaviour is the witness: seal a fixed text and compare.
        seal_inner(dek, sid(0), 0, 0, false, b"probe").unwrap()
    }

    #[test]
    fn two_members_with_the_same_named_key_derive_the_same_stream_key() {
        let k = name("m1", 5);
        let a = FixedKeys::new().with_key(k.clone(), [7; 32]);
        let b = FixedKeys::new().with_key(k.clone(), [7; 32]);
        assert_eq!(
            probe(&a.stream_dek(&k, &sid(1)).unwrap()),
            probe(&b.stream_dek(&k, &sid(1)).unwrap())
        );
    }

    #[test]
    fn the_stream_key_differs_per_stream_key_name_and_seed() {
        let (k1, k2, k3) = (name("m1", 5), name("m2", 5), name("m1", 6));
        let keys = FixedKeys::new()
            .with_key(k1.clone(), [7; 32])
            .with_key(k2.clone(), [7; 32])
            .with_key(k3.clone(), [7; 32]);
        let p = |k: &KeyName, s: u8| probe(&keys.stream_dek(k, &sid(s)).unwrap());
        let base = p(&k1, 1);
        assert_ne!(base, p(&k1, 2), "per stream");
        assert_ne!(base, p(&k2, 1), "per minter");
        assert_ne!(base, p(&k3, 1), "per epoch");
        let other_room = KeyName {
            room: Arc::from("other"),
            ..k1.clone()
        };
        let keys = keys.with_key(other_room.clone(), [7; 32]);
        assert_ne!(
            base,
            probe(&keys.stream_dek(&other_room, &sid(1)).unwrap()),
            "per room"
        );
        let reseeded = FixedKeys::new().with_key(k1.clone(), [8; 32]);
        assert_ne!(
            base,
            probe(&reseeded.stream_dek(&k1, &sid(1)).unwrap()),
            "per seed"
        );
    }

    #[test]
    fn a_key_not_held_gives_none() {
        let keys = FixedKeys::new().with_key(name("m1", 5), [7; 32]);
        assert!(keys.holds(&name("m1", 5)));
        assert!(!keys.holds(&name("m1", 6)));
        assert!(keys.stream_dek(&name("m1", 6), &sid(1)).is_none());
        assert!(!keys.without_key(&name("m1", 5)).holds(&name("m1", 5)));
    }

    /// Each device mints with its own epoch count, so two publishers can both be
    /// at epoch 3 under different keys. A receiver finds each by the publisher.
    #[test]
    fn two_publishers_at_the_same_epoch_number_each_open_under_their_own_key() {
        let (ka, kb) = (name("alice", 3), name("bob", 3));
        let store = FixedKeys::new()
            .with_key(ka.clone(), [1; 32])
            .with_key(kb.clone(), [2; 32]);
        let (sa, sb) = (sid(1), sid(2));
        let ca = seal_inner(
            &store.stream_dek(&ka, &sa).unwrap(),
            sa,
            3,
            0,
            false,
            b"from alice",
        )
        .unwrap();
        let cb = seal_inner(
            &store.stream_dek(&kb, &sb).unwrap(),
            sb,
            3,
            0,
            false,
            b"from bob",
        )
        .unwrap();
        let (alice, bob) = (PeerRef::new("alice"), PeerRef::new("bob"));
        let r = room();
        assert_eq!(
            open_chunk(&store, &r, &alice, sa, 3, 0, &ca)
                .unwrap()
                .plaintext,
            b"from alice"
        );
        assert_eq!(
            open_chunk(&store, &r, &bob, sb, 3, 0, &cb)
                .unwrap()
                .plaintext,
            b"from bob"
        );
        // Looked up under the wrong publisher, the key is another key.
        assert!(open_chunk(&store, &r, &bob, sa, 3, 0, &ca).is_err());
    }

    /// `use_key` is for own streams: the new mint seals, the old one stays as the
    /// previous, and chunks sealed under the old one still open for a receiver
    /// that holds it.
    #[test]
    fn use_key_rolls_own_streams_and_the_old_epoch_still_opens() {
        let (k5, k6, k7) = (name("me", 5), name("me", 6), name("me", 7));
        let store = FixedKeys::new()
            .with_key(k5.clone(), [5; 32])
            .with_key(k6.clone(), [6; 32])
            .with_key(k7.clone(), [7; 32]);
        let me = PeerRef::new("me");
        let r = room();
        let s = sid(9);
        let mut own = OwnKeys::new(k5.clone());
        let (n5, d5) = own.seal_key(&store, &s).unwrap();
        assert_eq!(n5, k5);
        let c5 = seal_inner(&d5, s, 5, 0, false, b"old").unwrap();
        own.use_key(k6.clone());
        assert_eq!((own.current(), own.previous()), (Some(&k6), Some(&k5)));
        let (n6, d6) = own.seal_key(&store, &s).unwrap();
        assert_eq!(n6, k6);
        let c6 = seal_inner(&d6, s, 6, 0, true, b"new").unwrap();
        // A receiver holding both opens both: old in flight, new after the roll.
        assert_eq!(
            open_chunk(&store, &r, &me, s, 5, 0, &c5).unwrap().plaintext,
            b"old"
        );
        let o = open_chunk(&store, &r, &me, s, 6, 0, &c6).unwrap();
        assert!(o.last);
        // Naming the same mint again changes nothing; a third keeps two.
        own.use_key(k6.clone());
        assert_eq!(own.previous(), Some(&k5));
        own.use_key(k7.clone());
        assert_eq!((own.current(), own.previous()), (Some(&k7), Some(&k6)));
        // A node with no key named, or whose store lacks it, seals nothing.
        assert!(OwnKeys::default().seal_key(&store, &s).is_none());
        assert!(OwnKeys::new(name("me", 99)).seal_key(&store, &s).is_none());
    }

    /// A removed member never opens a chunk after the roll: it never holds the
    /// publisher's new mint.
    #[test]
    fn a_removed_member_hears_nothing_after_the_roll() {
        let (k1, k2) = (name("host", 1), name("host", 2));
        let everyone = FixedKeys::new()
            .with_key(k1.clone(), [1; 32])
            .with_key(k2.clone(), [2; 32]);
        let removed = FixedKeys::new().with_key(k1.clone(), [1; 32]);
        let host = PeerRef::new("host");
        let r = room();
        let s = sid(4);
        let mut own = OwnKeys::new(k1.clone());
        let before = seal_inner(
            &own.seal_key(&everyone, &s).unwrap().1,
            s,
            1,
            0,
            false,
            b"hello",
        )
        .unwrap();
        assert_eq!(
            open_chunk(&removed, &r, &host, s, 1, 0, &before)
                .unwrap()
                .plaintext,
            b"hello"
        );
        own.use_key(k2.clone());
        let after = seal_inner(
            &own.seal_key(&everyone, &s).unwrap().1,
            s,
            2,
            0,
            false,
            b"secret",
        )
        .unwrap();
        let e = open_chunk(&removed, &r, &host, s, 2, 0, &after).unwrap_err();
        assert_eq!(e, KeyError::EpochNotHeld);
        assert_eq!(e.token(), "call_key_not_held");
        // The old epoch's key does not open the new key's chunk either.
        assert!(open_chunk(&removed, &r, &host, s, 1, 1, &after).is_err());
    }

    /// A missing key is a wait: when the grant arrives, the same chunk opens.
    #[test]
    fn a_missing_key_is_a_wait_and_the_grant_ends_it() {
        let k = name("pub", 4);
        let (r, publisher, s) = (room(), PeerRef::new("pub"), sid(6));
        let sender = FixedKeys::new().with_key(k.clone(), [4; 32]);
        let chunk =
            seal_inner(&sender.stream_dek(&k, &s).unwrap(), s, 4, 0, false, b"late").unwrap();
        let before_grant = FixedKeys::new();
        assert_eq!(
            open_chunk(&before_grant, &r, &publisher, s, 4, 0, &chunk).unwrap_err(),
            KeyError::EpochNotHeld
        );
        let after_grant = before_grant.with_key(k, [4; 32]);
        assert_eq!(
            open_chunk(&after_grant, &r, &publisher, s, 4, 0, &chunk)
                .unwrap()
                .plaintext,
            b"late"
        );
        // A held key that does not open the chunk is a different error: a blame.
        let wrong = FixedKeys::new().with_key(name("pub", 4), [5; 32]);
        let e = open_chunk(&wrong, &r, &publisher, s, 4, 0, &chunk).unwrap_err();
        assert!(matches!(e, KeyError::Seal(_)));
        assert_eq!(e.token(), "call_inner_open_failed");
    }

    #[test]
    fn the_stream_key_never_prints_its_bytes() {
        let k = name("m", 1);
        let dek = FixedKeys::new()
            .with_key(k.clone(), [9; 32])
            .stream_dek(&k, &sid(1))
            .unwrap();
        assert_eq!(format!("{dek:?}"), "StreamDek(..)");
    }

    /// The room-key store's known answer (`the_stream_dek_has_this_known_answer`,
    /// seed 00..1f, room "room-group-id-1", minter "bob@example", epoch 7, stream
    /// id 80..9f) is what the call derives through `RoomsKeys`.
    #[tokio::test]
    async fn the_calls_stream_key_through_the_room_store_is_the_known_answer() {
        use crate::rooms::keys::{KeyName as RoomKeyName, RoomId, Rooms};
        use crate::rooms::store::MemoryRoomStateStore;
        use ciris_crypto::xwing::XWingSecretKey;
        use ciris_verify_core::edition2::room::{seal_room_wrap, RoomSealed};

        let rooms = Rooms::open_store(Arc::new(MemoryRoomStateStore::new()))
            .await
            .unwrap();
        let sk = XWingSecretKey::generate().unwrap();
        let wrapped = seal_room_wrap(
            &sk.public_key().as_bytes()[..],
            &RoomSealed {
                dek: Some(std::array::from_fn(|i| u8::try_from(i).unwrap())),
                ..RoomSealed::default()
            },
        )
        .unwrap();
        let rn = RoomKeyName {
            room: RoomId("room-group-id-1".into()),
            minter: "bob@example".into(),
            epoch: 7,
        };
        rooms
            .install_room_grant(&rn, &wrapped, &sk, 0)
            .await
            .unwrap();
        let keys = RoomsKeys(Arc::new(rooms));
        let name = KeyName {
            room: Arc::from("room-group-id-1"),
            minter: PeerRef::new("bob@example"),
            epoch: 7,
        };
        let stream = StreamId(std::array::from_fn(|i| 0x80 + u8::try_from(i).unwrap()));
        assert!(keys.holds(&name));
        let got = keys.stream_dek(&name, &stream).unwrap();
        let want: [u8; 32] =
            hex::decode("c7d62b54ba07d5d065dc2bf81e07de679bd3edc64f1edc278801475765b66c6d")
                .unwrap()
                .try_into()
                .unwrap();
        assert_eq!(probe(&got), probe(&StreamDek::new(want)));
        // A different publisher's name, or an epoch not held, is a wait.
        let other = KeyName {
            minter: PeerRef::new("carol@example"),
            ..name.clone()
        };
        assert!(!keys.holds(&other) && keys.stream_dek(&other, &stream).is_none());
    }

    /// The test double exists in a test or harness build (and, by the gate, in no
    /// other: a default-feature `cargo check` of `use crate::call::keys::FixedKeys`
    /// does not resolve).
    #[cfg(feature = "mesh-harness")]
    #[test]
    fn the_fixed_keys_double_exists_in_the_harness_build() {
        let k = FixedKeys::new().with_key(name("m", 1), [1; 32]);
        assert!(k.holds(&name("m", 1)));
    }
}
