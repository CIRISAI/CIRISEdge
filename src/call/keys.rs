//! The call's view of the room keys.
//!
//! The room-key store owns the keys and derives each stream's key from a named
//! room key. A call sees only the [`CallKeys`] trait: two synchronous, local
//! reads that never wait. There is no watch in the trait. The host names the
//! current key, and [`HeldKeys`] keeps the few names the call may seal and open
//! under.
//!
//! **Sealing** always uses the key the host named. **Opening** reads the chunk's
//! epoch number and tries the held keys with that number. Two members that mint
//! at once can give two held keys one number, so a receiver tries at most two and
//! remembers the one that authenticated, per `(stream, epoch)`. A chunk whose
//! epoch matches no held key is `call_epoch_not_held`.

use std::collections::{HashMap, VecDeque};

use ciris_crypto::kdf::hkdf_sha256;
use thiserror::Error;
use zeroize::Zeroizing;

pub use super::inner::StreamDek;
use super::inner::{open_inner, Opened, SealError, KEY_LEN};
use super::types::{KeyName, StreamId};

/// Keys the call holds at once: the current key and the ones before it.
pub const MAX_HELD_KEYS: usize = 4;
/// Held keys that may share one epoch number, so the most opens one chunk costs.
pub const MAX_TRIALS: usize = 2;
/// Winners remembered, so a later chunk opens at the first try.
pub const MAX_WINNERS: usize = 128;

/// The room-key store as the call reads it.
pub trait CallKeys: Send + Sync + 'static {
    /// The key of `stream` under the named room key. Synchronous and local: it
    /// reads only key material already installed. `None` exactly when
    /// [`CallKeys::holds`] is false for `key`.
    fn stream_dek(&self, key: &KeyName, stream: &StreamId) -> Option<StreamDek>;
    /// Whether the named room key is held.
    fn holds(&self, key: &KeyName) -> bool;
}

/// Why a chunk could not be opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KeyError {
    /// No held key has the chunk's epoch number, or none of those is installed.
    #[error("no held key has the chunk's epoch")]
    EpochNotHeld,
    /// A held key was tried and the chunk did not open under it.
    #[error("chunk does not open: {0}")]
    Seal(SealError),
}

impl KeyError {
    /// A stable lowercase token for telemetry.
    pub const fn token(&self) -> &'static str {
        match self {
            KeyError::EpochNotHeld => "call_epoch_not_held",
            KeyError::Seal(e) => e.token(),
        }
    }
}

/// The room keys the host has named for this call, newest first, and the
/// winners of past opens.
#[derive(Debug, Clone)]
pub struct HeldKeys {
    names: Vec<KeyName>,
    winners: VecDeque<((StreamId, u64), KeyName)>,
}

impl HeldKeys {
    /// Start with `first` as the current key.
    pub fn new(first: KeyName) -> Self {
        Self {
            names: vec![first],
            winners: VecDeque::new(),
        }
    }

    /// The host named a newer key. It becomes current, the older ones follow,
    /// and the oldest past [`MAX_HELD_KEYS`] is forgotten. Naming a key already
    /// held moves it to the front.
    pub fn set_current(&mut self, name: KeyName) {
        self.names.retain(|n| n != &name);
        self.names.insert(0, name);
        self.names.truncate(MAX_HELD_KEYS);
        let names = &self.names;
        self.winners.retain(|(_, w)| names.contains(w));
    }

    /// The key the host named: the one sealing uses.
    pub fn current(&self) -> Option<&KeyName> {
        self.names.first()
    }

    /// The held names, newest first.
    pub fn names(&self) -> &[KeyName] {
        &self.names
    }

    /// The held keys with this epoch number, newest first, at most
    /// [`MAX_TRIALS`].
    pub fn with_epoch(&self, epoch: u64) -> impl Iterator<Item = &KeyName> {
        self.names
            .iter()
            .filter(move |n| n.epoch == epoch)
            .take(MAX_TRIALS)
    }

    /// The key to seal `stream` under now: the current key's stream key.
    pub fn seal_key(&self, keys: &dyn CallKeys, stream: &StreamId) -> Option<(KeyName, StreamDek)> {
        let name = self.current()?.clone();
        let dek = keys.stream_dek(&name, stream)?;
        Some((name, dek))
    }

    /// Open chunk `seq` of `epoch` of `stream`. The remembered winner is tried
    /// first; otherwise each held key of that epoch, at most [`MAX_TRIALS`]. The
    /// winner is remembered.
    pub fn open(
        &mut self,
        keys: &dyn CallKeys,
        stream: StreamId,
        epoch: u64,
        seq: u64,
        ciphertext: &[u8],
    ) -> Result<(KeyName, Opened), KeyError> {
        let id = (stream, epoch);
        if let Some(w) = self
            .winners
            .iter()
            .find(|(k, _)| *k == id)
            .map(|(_, w)| w.clone())
        {
            if let Some(dek) = keys.stream_dek(&w, &stream) {
                if let Ok(o) = open_inner(&dek, stream, epoch, seq, ciphertext) {
                    return Ok((w, o));
                }
            }
            // The winner no longer opens it: forget it and try the held keys.
            self.winners.retain(|(k, _)| *k != id);
        }
        let mut last = KeyError::EpochNotHeld;
        let tries: Vec<KeyName> = self.with_epoch(epoch).cloned().collect();
        for name in tries {
            let Some(dek) = keys.stream_dek(&name, &stream) else {
                continue;
            };
            match open_inner(&dek, stream, epoch, seq, ciphertext) {
                Ok(o) => {
                    self.remember(id, name.clone());
                    return Ok((name, o));
                }
                Err(e) => last = KeyError::Seal(e),
            }
        }
        Err(last)
    }

    fn remember(&mut self, id: (StreamId, u64), name: KeyName) {
        // At most two epochs of one stream, as the bound-key table holds.
        let mine = self.winners.iter().filter(|((s, _), _)| *s == id.0).count();
        if mine >= 2 {
            if let Some(at) = self.winners.iter().position(|((s, _), _)| *s == id.0) {
                self.winners.remove(at);
            }
        }
        if self.winners.len() >= MAX_WINNERS {
            self.winners.pop_front();
        }
        self.winners.push_back((id, name));
    }
}

/// The label of a stream key's derivation.
pub const STREAM_DEK_LABEL: &[u8] = b"CEG-stream-dek/1";

/// A [`CallKeys`] over a fixed set of seeds, for tests and for the call's own
/// witnesses.
///
/// Its derivation is HKDF-SHA256 over the seed with the label, the room, the
/// minter, the epoch and the stream id, each length-prefixed. It stands in for
/// the room-key store's derivation and is **not** that derivation's known
/// answer, which belongs to the store.
#[derive(Debug, Clone, Default)]
pub struct FixedKeys {
    seeds: HashMap<KeyName, Zeroizing<[u8; KEY_LEN]>>,
}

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
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use super::*;
    use crate::call::inner::seal_inner;
    use crate::store_port::PeerRef;

    fn name(minter: &str, epoch: u64) -> KeyName {
        KeyName {
            room: Arc::from("room-k"),
            minter: PeerRef::new(minter),
            epoch,
        }
    }

    fn sid(n: u8) -> StreamId {
        StreamId([n; 32])
    }

    fn bytes(dek: &StreamDek) -> Vec<u8> {
        // The key's behaviour is the witness: seal a fixed text and compare.
        seal_inner(dek, sid(0), 0, 0, false, b"probe").unwrap()
    }

    /// A store that counts how many stream keys the call derived.
    struct Counting(FixedKeys, AtomicUsize);

    impl CallKeys for Counting {
        fn stream_dek(&self, k: &KeyName, s: &StreamId) -> Option<StreamDek> {
            self.1.fetch_add(1, Ordering::SeqCst);
            self.0.stream_dek(k, s)
        }
        fn holds(&self, k: &KeyName) -> bool {
            self.0.holds(k)
        }
    }

    #[test]
    fn two_members_with_the_same_named_key_derive_the_same_stream_key() {
        let k = name("m1", 5);
        let (a, b) = (
            FixedKeys::new().with_key(k.clone(), [7; 32]),
            FixedKeys::new().with_key(k.clone(), [7; 32]),
        );
        assert_eq!(
            bytes(&a.stream_dek(&k, &sid(1)).unwrap()),
            bytes(&b.stream_dek(&k, &sid(1)).unwrap())
        );
    }

    #[test]
    fn the_stream_key_differs_per_stream_key_name_and_seed() {
        let (k1, k2, k3) = (name("m1", 5), name("m2", 5), name("m1", 6));
        let keys = FixedKeys::new()
            .with_key(k1.clone(), [7; 32])
            .with_key(k2.clone(), [7; 32])
            .with_key(k3.clone(), [7; 32]);
        let probe = |k: &KeyName, s: u8| bytes(&keys.stream_dek(k, &sid(s)).unwrap());
        let base = probe(&k1, 1);
        assert_ne!(base, probe(&k1, 2), "per stream");
        assert_ne!(base, probe(&k2, 1), "per minter");
        assert_ne!(base, probe(&k3, 1), "per epoch");
        let other_room = KeyName {
            room: Arc::from("other"),
            ..k1.clone()
        };
        let keys = keys.with_key(other_room.clone(), [7; 32]);
        assert_ne!(
            base,
            bytes(&keys.stream_dek(&other_room, &sid(1)).unwrap()),
            "per room"
        );
        let reseeded = FixedKeys::new().with_key(k1.clone(), [8; 32]);
        assert_ne!(
            base,
            bytes(&reseeded.stream_dek(&k1, &sid(1)).unwrap()),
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

    #[test]
    fn the_host_names_the_current_key_and_two_newest_epochs_still_open() {
        let (k5, k6, k7) = (name("m1", 5), name("m1", 6), name("m1", 7));
        let keys = FixedKeys::new()
            .with_key(k5.clone(), [5; 32])
            .with_key(k6.clone(), [6; 32])
            .with_key(k7.clone(), [7; 32]);
        let mut held = HeldKeys::new(k5.clone());
        let s = sid(9);
        let (n5, d5) = held.seal_key(&keys, &s).unwrap();
        assert_eq!(n5, k5);
        let c5 = seal_inner(&d5, s, 5, 0, false, b"old").unwrap();
        held.set_current(k6.clone());
        assert_eq!(held.current(), Some(&k6));
        // The old key's chunk still opens: it is one of the two newest.
        let (who, o) = held.open(&keys, s, 5, 0, &c5).unwrap();
        assert_eq!(who, k5);
        assert_eq!(o.plaintext, b"old");
        // Sealing now uses the new key and chunk_seq restarts at 0.
        let (n6, d6) = held.seal_key(&keys, &s).unwrap();
        assert_eq!(n6, k6);
        let c6 = seal_inner(&d6, s, 6, 0, true, b"new").unwrap();
        let (who, o) = held.open(&keys, s, 6, 0, &c6).unwrap();
        assert_eq!((who, o.last), (k6.clone(), true));
        // A key naming repeats and an epoch nobody holds.
        held.set_current(k6.clone());
        assert_eq!(held.names().len(), 1 + 1);
        let e = held.open(&keys, s, 9, 0, &c6).unwrap_err();
        assert_eq!(e, KeyError::EpochNotHeld);
        assert_eq!(e.token(), "call_epoch_not_held");
        held.set_current(k7);
        assert_eq!(held.names().len(), 3);
    }

    #[test]
    fn at_most_four_names_are_held() {
        let mut held = HeldKeys::new(name("m", 0));
        for e in 1..10 {
            held.set_current(name("m", e));
        }
        assert_eq!(held.names().len(), MAX_HELD_KEYS);
        assert_eq!(held.current().unwrap().epoch, 9);
        assert_eq!(held.names().last().unwrap().epoch, 6);
    }

    /// Two members minted at once: two held keys, one epoch number. The sender
    /// seals under the one the host named; a receiver holding both opens with the
    /// one that authenticates, tries the other at most once, and remembers.
    #[test]
    fn two_held_keys_of_one_epoch_open_with_the_one_that_authenticates() {
        let (ka, kb) = (name("alice", 8), name("bob", 8));
        let store = FixedKeys::new()
            .with_key(ka.clone(), [1; 32])
            .with_key(kb.clone(), [2; 32]);
        let s = sid(3);
        // The sender's host named bob's key.
        let mut sender = HeldKeys::new(ka.clone());
        sender.set_current(kb.clone());
        let (name_used, dek) = sender.seal_key(&store, &s).unwrap();
        assert_eq!(name_used, kb);
        let c0 = seal_inner(&dek, s, 8, 0, false, b"zero").unwrap();
        let c1 = seal_inner(&dek, s, 8, 1, false, b"one").unwrap();
        // The receiver's newest is alice's, so bob's is the second try.
        let counting = Counting(store.clone(), AtomicUsize::new(0));
        let mut rx = HeldKeys::new(kb.clone());
        rx.set_current(ka.clone());
        assert_eq!(rx.with_epoch(8).count(), 2);
        let (who, o) = rx.open(&counting, s, 8, 0, &c0).unwrap();
        assert_eq!((who, o.plaintext.as_slice()), (kb.clone(), &b"zero"[..]));
        assert_eq!(
            counting.1.load(Ordering::SeqCst),
            2,
            "the wrong one once, then the right one"
        );
        // The winner is remembered: the next chunk opens at the first try.
        let (who, _) = rx.open(&counting, s, 8, 1, &c1).unwrap();
        assert_eq!(who, kb);
        assert_eq!(counting.1.load(Ordering::SeqCst), 3);
        // A chunk under neither key costs at most two derivations and no more.
        let mut other = HeldKeys::new(name("carol", 8));
        let carol = FixedKeys::new().with_key(name("carol", 8), [3; 32]);
        let junk = seal_inner(
            &carol.stream_dek(&name("carol", 8), &s).unwrap(),
            s,
            8,
            2,
            false,
            b"j",
        )
        .unwrap();
        counting.1.store(0, Ordering::SeqCst);
        let e = rx.open(&counting, s, 8, 2, &junk).unwrap_err();
        assert!(matches!(e, KeyError::Seal(_)));
        assert!(
            counting.1.load(Ordering::SeqCst) <= 3,
            "the winner, then at most two held keys"
        );
        assert!(other.open(&store, s, 8, 2, &junk).is_err());
    }

    #[test]
    fn a_third_key_of_one_epoch_is_never_tried() {
        let names = [name("a", 4), name("b", 4), name("c", 4)];
        let mut held = HeldKeys::new(names[0].clone());
        held.set_current(names[1].clone());
        held.set_current(names[2].clone());
        assert_eq!(held.with_epoch(4).count(), MAX_TRIALS);
    }

    /// A removed member never opens a chunk after the host names the next key:
    /// it never holds it, so the new epoch is not held, and the old one cannot
    /// open the new key's chunk.
    #[test]
    fn a_removed_member_hears_nothing_after_the_roll() {
        let (k1, k2) = (name("host", 1), name("host", 2));
        let everyone = FixedKeys::new()
            .with_key(k1.clone(), [1; 32])
            .with_key(k2.clone(), [2; 32]);
        let removed = FixedKeys::new().with_key(k1.clone(), [1; 32]);
        let s = sid(4);
        let mut sender = HeldKeys::new(k1.clone());
        let (_, d1) = sender.seal_key(&everyone, &s).unwrap();
        let before = seal_inner(&d1, s, 1, 0, false, b"hello").unwrap();
        let mut ex = HeldKeys::new(k1.clone());
        assert_eq!(
            ex.open(&removed, s, 1, 0, &before).unwrap().1.plaintext,
            b"hello"
        );
        // The roll.
        sender.set_current(k2.clone());
        let (_, d2) = sender.seal_key(&everyone, &s).unwrap();
        let after = seal_inner(&d2, s, 2, 0, false, b"secret").unwrap();
        let e = ex.open(&removed, s, 2, 0, &after).unwrap_err();
        assert_eq!(e, KeyError::EpochNotHeld);
        // Even with the new name, without the key it opens nothing.
        ex.set_current(k2.clone());
        assert_eq!(
            ex.open(&removed, s, 2, 0, &after).unwrap_err(),
            KeyError::EpochNotHeld
        );
        assert!(removed.stream_dek(&k2, &s).is_none());
        // And a chunk of the new key under the old epoch number does not open.
        assert!(ex.open(&removed, s, 1, 1, &after).is_err());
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
}
