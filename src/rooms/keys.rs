//! The room's epoch keys, the key grants that carry them, and the content seal
//! (the day-one path; no MLS import).
//!
//! # Who mints
//! The MINTER of a room key is the WRITING DEVICE itself. Each writing device
//! mints its own keys with its own epoch count, wraps them to the entitled
//! devices, and always seals under its own current mint. `minter` in a
//! [`KeyName`] is the sealing device's own identity reference; a receiver holds
//! one key per `(minter, epoch)` it has been granted and looks it up by the
//! row's `minter` and `epoch`. A chunked file's stream key derives from the
//! WRITING device's own key. A room key rotates on a REMOVAL only, never on an
//! admission.
//!
//! # Names and handles
//! A key is NAMED `(room, minter, epoch)`, but a name does not identify one key:
//! two devices of one minter may each mint the same number, and several keys
//! can stand under one name, all valid. Every held key therefore has a LOCAL
//! [`KeyHandle`] (random, persisted with the key, never derived from its bytes,
//! never leaving the node). A reader tries each key under the name and the AEAD
//! tag decides; a writer seals under the handle the host picks.
//!
//! # Derivations (final, from the specification's authors)
//! * chat content key = HKDF-SHA256(ikm = epoch key, salt = empty,
//!   info = `cde::encode([ "CEG-chat-key/1", room group id, author, kid ])`), 32
//!   bytes, where `kid` is the 32-byte thumbprint of the key that signs the row;
//!   AES-256-GCM, nonce = 12 RANDOM bytes per seal, `sealed = nonce || ct || tag`.
//!   There is no nonce state. With random nonces one content key is good for
//!   about 2^32 seals; one signing key in one room epoch never approaches that.
//! * stream key = HKDF-SHA256(ikm = epoch key, salt = empty,
//!   info = `cde::encode([ "CEG-stream-dek/1", room group id, minter, epoch, stream_id ])`).
//!   It seals the chunks of a private room's file that is past one blob: the host
//!   keeps such files for good, so this derivation must go on opening them. A
//!   call's streams do not use it; theirs come from the call's own MLS group
//!   (`call::keys`).
//! * grants: `xwing_hpke_aes256_gcm_hkdf_sha256` (`ciris_crypto::hpke`, RFC 9180
//!   base mode over X-Wing); `wrapped_dek = encapsulation (1120) || AEAD
//!   ciphertext (32-byte key + 16 tag)`; HPKE `info` is the caller's, HPKE `aad`
//!   is empty. The engine does not constrain the layout (it carries the string).
//!
//! The library's `edition2::room` defines no per-(room, author) info, so none is
//! reused; the arrays above are the specification's. `room group id` is a text
//! the HOST passes as [`RoomId`]; it is not computed here. The names enter the
//! content key (room, author, kid) and the stream key (room, minter, epoch,
//! stream id), so a key installed under the wrong name derives a different
//! content key; the AAD is additionally the host's.
//!
//! State at rest is PLAINTEXT through [`RoomStateStore`] (the engine seals it
//! under its one key root); one blob per room under namespace `rooms/keys`.
//! Local state in a compact binary form; no JSON.
//!
//! # A record that does not read
//! It costs its own room only, and it is never deleted or written over: it may
//! hold the only key to old messages, and a later build may read it. The room
//! begins again in the next PLACE (namespace `rooms/keys/1`, then `/2`), and
//! [`Rooms::unread_rooms`] names it to the host. The grants this device was
//! given are rows it still holds, so installing them again brings back every
//! key but the ones it minted itself. A key installed so may be older than a
//! removal this device has forgotten: it opens and does not seal until the
//! device has minted there again. A build that reads the old record takes its
//! keys in, for opening only.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use ciris_crypto::hpke::{self, HpkeSealed};
use ciris_crypto::key_grant::{self, KeyGrantWrapV2, KEY_GRANT_ALGORITHM_V2};
use ciris_crypto::xwing::{XWingPublicKey, XWingSecretKey, XWING_CIPHERTEXT_LEN};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::room::{
    open_room_wrap, seal_room_wrap, RoomError, RoomSealed, ROOM_WRAP_ALGORITHM,
};
use zeroize::{Zeroize, Zeroizing};

use super::store::{RoomStateStore, StoreFault};

/// The wrap algorithm name carried on a grant row.
pub const WRAP_ALGORITHM: &str = "xwing_hpke_aes256_gcm_hkdf_sha256";
/// Most keys held under one name.
pub const MAX_KEYS_PER_NAME: usize = 8;
/// Most names held per room.
pub const MAX_NAMES_PER_ROOM: usize = 256;
/// Own newest mints that are never evicted.
pub const PROTECTED_OWN_MINTS: usize = 8;
/// Most rooms loaded eagerly at open.
pub const MAX_LOADED_ROOMS: usize = 4096;

const NS: &str = "rooms/keys";

/// The namespace of a room's record in `place`: 0, or the next after each record
/// that does not read.
fn place_ns(place: usize) -> String {
    if place == 0 {
        NS.to_owned()
    } else {
        format!("{NS}/{place}")
    }
}
const MAGIC: &[u8; 4] = b"RKY3";
const CHAT_KEY_LABEL: &str = "CEG-chat-key/1";
const STREAM_DEK_LABEL: &str = "CEG-stream-dek/1";

/// The room's group id as text, supplied by the host.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RoomId(pub String);

/// What names a key (not unique: see the module docs).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeyName {
    /// The room.
    pub room: RoomId,
    /// Identity reference of who minted it.
    pub minter: String,
    /// The room-level epoch number, from 1.
    pub epoch: u64,
}

/// One key this device minted, as [`Rooms::own_mints`] lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnMint {
    /// Its name.
    pub name: KeyName,
    /// Its local handle.
    pub handle: KeyHandle,
    /// When this device minted it (the host's clock, ms).
    pub minted_at_ms: u64,
}

/// A local handle to one held key. Random; never leaves the node.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyHandle([u8; 16]);

impl std::fmt::Debug for KeyHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyHandle(<local>)")
    }
}

/// A device's or room's X-Wing encryption public key.
#[derive(Clone, PartialEq, Eq)]
pub struct RecipientKey(pub Box<[u8; 1216]>);

impl std::fmt::Debug for RecipientKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecipientKey(..)")
    }
}

impl RecipientKey {
    /// From the 1,216-byte X-Wing public key.
    ///
    /// # Errors
    /// [`RoomsError::Length`] on any other length.
    pub fn from_bytes(b: &[u8]) -> Result<Self, RoomsError> {
        let a: [u8; 1216] = b.try_into().map_err(|_| RoomsError::Length {
            what: "X-Wing public key",
            want: 1216,
            got: b.len(),
        })?;
        Ok(Self(Box::new(a)))
    }
    /// The key of a secret.
    #[must_use]
    pub fn of(sk: &XWingSecretKey) -> Self {
        Self(Box::new(*sk.public_key().as_bytes()))
    }
}

/// Opens a grant addressed to one of this node's keys.
pub trait Decap {
    /// HPKE `open_base`; any failure (wrong key included) is `None`.
    fn open(&self, sealed: &HpkeSealed, info: &[u8]) -> Option<Vec<u8>>;
}

impl Decap for XWingSecretKey {
    fn open(&self, sealed: &HpkeSealed, info: &[u8]) -> Option<Vec<u8>> {
        hpke::open_base(self, sealed, info, b"").ok()
    }
}

/// A grant row's key material and algorithm string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The `wrap_algorithm` string.
    pub algorithm: &'static str,
    /// The `wrapped_dek` bytes.
    pub wrapped_dek: Vec<u8>,
}

/// A device's content-KEM public keys (its occurrence row's `encryption_pubkeys`).
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceKemKeys {
    /// X25519, 32 bytes.
    pub x25519: [u8; 32],
    /// ML-KEM-768 encapsulation key, 1184 bytes.
    pub ml_kem_768: Box<[u8; 1184]>,
}

impl std::fmt::Debug for DeviceKemKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeviceKemKeys(..)")
    }
}

/// A device's content-KEM secrets, HKDF-derived from its Ed25519 seed by
/// `ciris_crypto::self_enc` (same seed, same keys). Zeroed on drop.
pub struct DeviceKemSecrets {
    x25519_secret: [u8; 32],
    ml_kem_dk_seed: Vec<u8>,
    public: DeviceKemKeys,
}

impl std::fmt::Debug for DeviceKemSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeviceKemSecrets(<redacted>)")
    }
}

impl Drop for DeviceKemSecrets {
    fn drop(&mut self) {
        self.x25519_secret.zeroize();
        self.ml_kem_dk_seed.zeroize();
    }
}

impl DeviceKemSecrets {
    /// Derive from an Ed25519 seed.
    ///
    /// # Errors
    /// ML-KEM key generation failure.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, RoomsError> {
        let (x25519_secret, x25519) = ciris_crypto::self_enc::derive_self_enc_x25519(seed);
        let (ml_kem_dk_seed, ek) = ciris_crypto::self_enc::derive_self_enc_mlkem768(seed)
            .map_err(|e| RoomsError::Crypto(e.to_string()))?;
        let ml_kem_768: Box<[u8; 1184]> = ek
            .try_into()
            .map(Box::new)
            .map_err(|_| RoomsError::Crypto("ml-kem key length".into()))?;
        Ok(Self {
            x25519_secret,
            ml_kem_dk_seed,
            public: DeviceKemKeys { x25519, ml_kem_768 },
        })
    }

    /// The public halves.
    #[must_use]
    pub fn public(&self) -> &DeviceKemKeys {
        &self.public
    }
}

/// A sealed body and the name parts a row needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// The epoch of the key.
    pub epoch: u64,
    /// The key's minter.
    pub minter: String,
    /// `nonce(12) || ciphertext || tag`.
    pub sealed: Vec<u8>,
}

/// The result of an open.
#[derive(Debug, PartialEq, Eq)]
pub enum OpenOutcome {
    /// Opened, by this held key.
    Plain {
        /// The plaintext.
        bytes: Vec<u8>,
        /// The key that authenticated it.
        key: KeyHandle,
    },
    /// No held key authenticates it (yet): a missing sibling key under the same
    /// name is indistinguishable from a forged body until it arrives.
    Wait,
}

/// The result of installing a grant.
#[derive(Debug, PartialEq, Eq)]
pub enum Installed {
    /// A new key is held.
    New(KeyHandle),
    /// These key bytes were already held under the name.
    AlreadyHeld(KeyHandle),
    /// The grant does not open with this node's key.
    NotForMe,
}

/// Errors.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RoomsError {
    /// Epoch 0 is not a valid epoch.
    #[error("epoch must be at least 1")]
    EpochZero,
    /// No key under this handle.
    #[error("key not held")]
    KeyNotHeld,
    /// The key was closed by `require_fresh_epoch`.
    #[error("key is closed for sealing")]
    EpochClosed,
    /// The ninth key under one name.
    #[error("too many keys under one name")]
    TooManyKeysUnderName,
    /// The room holds the most names and none may be evicted.
    #[error("too many names in room")]
    TooManyNames,
    /// A body held keys but none authenticated it (`open_or_fail`).
    #[error("open failed")]
    OpenFailed,
    /// A body or wrap is too short or malformed.
    #[error("malformed: {0}")]
    Malformed(&'static str),
    /// RNG failure.
    #[error("rng: {0}")]
    Rng(String),
    /// Crypto failure.
    #[error("crypto: {0}")]
    Crypto(String),
    /// A key of the wrong length.
    #[error("{what} must be {want} bytes, got {got}")]
    Length {
        /// Which.
        what: &'static str,
        /// Required.
        want: usize,
        /// Given.
        got: usize,
    },
    /// The key was minted here but no grant has been produced from it: the
    /// write has no wrap target. Token: `write_author_has_no_wrap_target`.
    #[error("write_author_has_no_wrap_target")]
    NoWrapTarget,
    /// A device grant of the wrong length.
    #[error("malformed grant: wrong length")]
    MalformedGrant,
    /// A room-key wrap whose plaintext is not the sealed map (e.g. a bare key).
    #[error("not a room wrap: plaintext is not a room-sealed map")]
    NotARoomWrap,
    /// The room wrap opened but carries no key.
    #[error("room wrap carries no key")]
    NoKeyInWrap,
    /// The stored state did not decode.
    #[error("stored key state is corrupt")]
    StateCorrupt,
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreFault),
}

impl RoomsError {
    /// The specification's token for a named refusal, or `None`.
    #[must_use]
    pub fn token(&self) -> Option<&'static str> {
        match self {
            Self::NoWrapTarget => Some(NO_WRAP_TARGET_TOKEN),
            _ => None,
        }
    }
}

/// The refusal token of a write with no wrap target.
pub const NO_WRAP_TARGET_TOKEN: &str = "write_author_has_no_wrap_target";
const RECIPIENT_EXCLUDED_PREFIX: &str = "hard_case:recipient_excluded:";

/// A stream key. Zeroed on drop; no Debug of bytes.
pub struct StreamDek(Zeroizing<[u8; 32]>);

impl StreamDek {
    /// The key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for StreamDek {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StreamDek(<redacted>)")
    }
}

struct Entry {
    minter: String,
    epoch: u64,
    handle: [u8; 16],
    key: Zeroizing<[u8; 32]>,
    closed: bool,
    minted: bool,
    order: u64,
    installed_at_ms: u64,
    /// Grants produced from this key by THIS device (own-minted keys only).
    grants: u32,
}

#[derive(Default)]
struct RoomKeys {
    entries: Vec<Entry>,
    next_order: u64,
    /// Where the record is written ([`place_ns`]).
    place: usize,
    /// An earlier record of the room is kept and does not read.
    unread: bool,
}

impl RoomKeys {
    /// Take in an earlier record's keys, for opening only: what it says of
    /// sealing is from before this record began.
    fn take_in(&mut self, earlier: RoomKeys) {
        for e in &mut self.entries {
            e.order = e.order.saturating_add(earlier.next_order);
        }
        self.next_order = self.next_order.saturating_add(earlier.next_order);
        for mut e in earlier.entries {
            let held = self
                .entries
                .iter()
                .any(|h| h.minter == e.minter && h.epoch == e.epoch && ct_eq(&h.key, &e.key));
            if !held {
                e.closed = true;
                self.entries.push(e);
            }
        }
    }
}

/// A room's record as the store keeps it, over all its places.
async fn read_room(state: &dyn RoomStateStore, room: &str) -> Result<RoomKeys, RoomsError> {
    let mut read: Vec<(usize, RoomKeys)> = Vec::new();
    let mut places = 0;
    loop {
        match state.get(&place_ns(places), room.as_bytes()).await {
            Ok(None) => break,
            Ok(Some(b)) => {
                let b = Zeroizing::new(b);
                if let Ok(r) = decode(&b) {
                    read.push((places, r));
                }
            }
            Err(e) if e.is_unreadable() => {}
            Err(e) => return Err(e.into()),
        }
        places += 1;
    }
    let unread = read.len() < places;
    let earliest = read.first().map_or(places, |(p, _)| *p);
    let several = read.len() > 1;
    // The places at the end that are taken in below, last first.
    let spare: Vec<usize> = read
        .iter()
        .rev()
        .enumerate()
        .take_while(|(n, (p, _))| *p > earliest && p + n + 1 == places)
        .map(|(_, (p, _))| *p)
        .collect();
    let mut keys = read.pop().map(|(_, r)| r).unwrap_or_default();
    while let Some((_, earlier)) = read.pop() {
        keys.take_in(earlier);
    }
    keys.place = earliest;
    keys.unread = unread;
    if several {
        let b = Zeroizing::new(encode(&keys));
        state.put(&place_ns(earliest), room.as_bytes(), &b).await?;
        for p in spare {
            state.delete(&place_ns(p), room.as_bytes()).await?;
        }
    }
    Ok(keys)
}

/// The room key store.
pub struct Rooms {
    state: Arc<dyn RoomStateStore>,
    #[allow(clippy::struct_field_names)]
    rooms: Mutex<HashMap<String, RoomKeys>>,
    gate: tokio::sync::Mutex<()>,
    unloaded: usize,
    /// The rooms with a kept record that does not read.
    unread: Mutex<BTreeSet<String>>,
    excluded: std::sync::atomic::AtomicU64,
}

impl std::fmt::Debug for Rooms {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rooms").finish_non_exhaustive()
    }
}

fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

fn rng<const N: usize>() -> Result<[u8; N], RoomsError> {
    let mut b = [0u8; N];
    ciris_crypto::random::fill(&mut b).map_err(|e| RoomsError::Rng(e.to_string()))?;
    Ok(b)
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// The HKDF info of the chat content key. ONE place: a change is one line.
#[must_use]
pub fn chat_key_info(room: &RoomId, author: &str, kid: &[u8; 32]) -> Vec<u8> {
    cde::encode(&Value::Array(vec![
        t(CHAT_KEY_LABEL),
        t(&room.0),
        t(author),
        Value::Bytes(kid.to_vec()),
    ]))
}

/// The HKDF info of a stream key. ONE place.
#[must_use]
pub fn stream_dek_info(room: &RoomId, minter: &str, epoch: u64, stream_id: &[u8; 32]) -> Vec<u8> {
    cde::encode(&Value::Array(vec![
        t(STREAM_DEK_LABEL),
        t(&room.0),
        t(minter),
        Value::Uint(epoch),
        Value::Bytes(stream_id.to_vec()),
    ]))
}

fn hkdf(ikm: &[u8; 32], info: &[u8]) -> Result<Zeroizing<[u8; 32]>, RoomsError> {
    let v = ciris_crypto::kdf::hkdf_sha256(ikm, b"", info, 32)
        .map_err(|e| RoomsError::Crypto(e.to_string()))?;
    let a: [u8; 32] = v
        .try_into()
        .map_err(|_| RoomsError::Crypto("hkdf length".into()))?;
    Ok(Zeroizing::new(a))
}

fn content_key(
    ikm: &[u8; 32],
    room: &RoomId,
    author: &str,
    kid: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, RoomsError> {
    hkdf(ikm, &chat_key_info(room, author, kid))
}

fn seal_with_nonce(
    ikm: &[u8; 32],
    room: &RoomId,
    author: &str,
    kid: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, RoomsError> {
    let k = content_key(ikm, room, author, kid)?;
    let ct = ciris_crypto::aes_gcm::encrypt_aad(&k, nonce, aad, plaintext)
        .map_err(|e| RoomsError::Crypto(e.to_string()))?;
    let mut out = nonce.to_vec();
    out.extend(ct);
    Ok(out)
}

impl Rooms {
    /// Open over a store, loading the keys of the first [`MAX_LOADED_ROOMS`] stored
    /// rooms by key order. Rooms beyond that are counted
    /// ([`Rooms::unloaded_rooms`]) and loaded on demand by the async entry points
    /// (`mint`, `install_*`, `require_fresh_epoch`, [`Rooms::ensure_loaded`],
    /// [`Rooms::open_loaded`]). The sync `open`, `grant_to_*`, `seal` and
    /// `stream_dek` see only loaded rooms.
    ///
    /// A record that does not read costs its own room ([`Rooms::unread_rooms`]).
    /// Where its seal fails, the store lists none of them, and every room is
    /// loaded on demand.
    ///
    /// # Errors
    /// A store fault.
    pub async fn open_store(state: Arc<dyn RoomStateStore>) -> Result<Rooms, RoomsError> {
        Self::open_store_bounded(state, MAX_LOADED_ROOMS).await
    }

    /// As [`Rooms::open_store`] with an explicit bound on eagerly loaded rooms.
    ///
    /// # Errors
    /// As `open_store`.
    pub async fn open_store_bounded(
        state: Arc<dyn RoomStateStore>,
        max_rooms: usize,
    ) -> Result<Rooms, RoomsError> {
        let listed = match state.list(NS, b"").await {
            Err(e) if e.is_unreadable() => {
                tracing::warn!(
                    "a kept room key record does not open, so none are listed: each room is \
                     loaded when it is used"
                );
                Vec::new()
            }
            listed => listed?,
        };
        // The rooms that began again. Usually none, and then no room is read twice.
        let again: Option<HashSet<Vec<u8>>> = match state.list(&place_ns(1), b"").await {
            Ok(l) => Some(l.into_iter().map(|(k, _)| k).collect()),
            Err(e) if e.is_unreadable() => None,
            Err(e) => return Err(e.into()),
        };
        let out = Rooms {
            state,
            rooms: Mutex::new(HashMap::new()),
            gate: tokio::sync::Mutex::new(()),
            unloaded: listed.len().saturating_sub(max_rooms),
            unread: Mutex::new(BTreeSet::new()),
            excluded: std::sync::atomic::AtomicU64::new(0),
        };
        for (k, v) in listed.into_iter().take(max_rooms) {
            let v = Zeroizing::new(v);
            let Ok(room) = String::from_utf8(k) else {
                tracing::warn!("a kept room key record names no room; it is left as it is");
                continue;
            };
            let began_again = again.as_ref().is_none_or(|a| a.contains(room.as_bytes()));
            match decode(&v) {
                Ok(r) if !began_again => {
                    out.lock().insert(room, r);
                }
                _ => out.load(&RoomId(room)).await?,
            }
        }
        Ok(out)
    }

    /// The rooms with a kept key record this build cannot read, sorted: told once
    /// in the log, named here. Each began again without its earlier keys. The
    /// host installs the grants it holds for this device there, as on any
    /// opening of the room, and tells the person that messages under keys this
    /// device minted before may stay closed. A room loaded on demand is listed
    /// from then on.
    #[must_use]
    pub fn unread_rooms(&self) -> Vec<RoomId> {
        self.unread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .map(RoomId)
            .collect()
    }

    /// How many stored rooms were left unloaded at open (they load on demand).
    #[must_use]
    pub fn unloaded_rooms(&self) -> usize {
        self.unloaded
    }

    /// Load a room's keys from the store if they are not loaded yet.
    ///
    /// # Errors
    /// A store fault.
    pub async fn ensure_loaded(&self, room: &RoomId) -> Result<(), RoomsError> {
        self.load(room).await
    }

    /// [`Rooms::open`], loading the room on demand first.
    ///
    /// # Errors
    /// As `open`, plus load faults.
    pub async fn open_loaded(
        &self,
        name: &KeyName,
        author: &str,
        kid: &[u8; 32],
        sealed: &[u8],
        aad: &[u8],
    ) -> Result<OpenOutcome, RoomsError> {
        self.load(&name.room).await?;
        self.open(name, author, kid, sealed, aad)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, RoomKeys>> {
        self.rooms.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn load(&self, room: &RoomId) -> Result<(), RoomsError> {
        if self.lock().contains_key(&room.0) {
            return Ok(());
        }
        // Held over the read: it may write the room's record.
        let _g = self.gate.lock().await;
        if self.lock().contains_key(&room.0) {
            return Ok(());
        }
        let loaded = read_room(self.state.as_ref(), &room.0).await?;
        if loaded.unread {
            let mut unread = self.unread.lock().unwrap_or_else(PoisonError::into_inner);
            if unread.insert(room.0.clone()) {
                tracing::warn!(
                    rooms = unread.len(),
                    "a room's kept keys do not read: they are left as they are and the room \
                     begins again without them"
                );
            }
        }
        self.lock().insert(room.0.clone(), loaded);
        Ok(())
    }

    async fn persist(&self, room: &RoomId) -> Result<(), RoomsError> {
        let _g = self.gate.lock().await;
        let (place, mut blob) = match self.lock().get(&room.0) {
            Some(r) => (r.place, Zeroizing::new(encode(r))),
            None => return Ok(()),
        };
        self.state
            .put(&place_ns(place), room.0.as_bytes(), &blob)
            .await?;
        blob.zeroize();
        Ok(())
    }

    #[allow(clippy::similar_names)]
    fn insert(
        &self,
        room: &RoomId,
        minter: &str,
        epoch: u64,
        key: [u8; 32],
        minted: bool,
        now_ms: u64,
    ) -> Result<Installed, RoomsError> {
        let mut map = self.lock();
        let r = map.entry(room.0.clone()).or_default();
        for e in r
            .entries
            .iter()
            .filter(|e| e.minter == minter && e.epoch == epoch)
        {
            if ct_eq(&e.key, &key) {
                return Ok(Installed::AlreadyHeld(KeyHandle(e.handle)));
            }
        }
        let under = r
            .entries
            .iter()
            .filter(|e| e.minter == minter && e.epoch == epoch)
            .count();
        if under >= MAX_KEYS_PER_NAME {
            return Err(RoomsError::TooManyKeysUnderName);
        }
        if under == 0 {
            let mut names: Vec<(&str, u64)> = Vec::new();
            for e in &r.entries {
                if !names.iter().any(|(m, ep)| *m == e.minter && *ep == e.epoch) {
                    names.push((&e.minter, e.epoch));
                }
            }
            if names.len() >= MAX_NAMES_PER_ROOM {
                // Protect the newest own-minted names; drop the oldest other.
                let mut own: Vec<(u64, &str, u64)> = r
                    .entries
                    .iter()
                    .filter(|e| e.minted)
                    .map(|e| (e.order, e.minter.as_str(), e.epoch))
                    .collect();
                own.sort_unstable_by_key(|x| std::cmp::Reverse(x.0));
                let mut protected: Vec<(&str, u64)> = Vec::new();
                for (_, m, ep) in own {
                    if !protected.contains(&(m, ep)) {
                        protected.push((m, ep));
                    }
                    if protected.len() == PROTECTED_OWN_MINTS {
                        break;
                    }
                }
                let victim = r
                    .entries
                    .iter()
                    .filter(|e| !protected.contains(&(e.minter.as_str(), e.epoch)))
                    .min_by_key(|e| e.order)
                    .map(|e| (e.minter.clone(), e.epoch));
                let Some((vm, ve)) = victim else {
                    return Err(RoomsError::TooManyNames);
                };
                r.entries.retain(|e| !(e.minter == vm && e.epoch == ve));
            }
        }
        let handle = rng::<16>()?;
        // Which removals came after this key is forgotten with the record that
        // does not read.
        let closed = r.unread && !minted && !r.entries.iter().any(|e| e.minted);
        let order = r.next_order;
        r.next_order += 1;
        r.entries.push(Entry {
            minter: minter.to_owned(),
            epoch,
            handle,
            key: Zeroizing::new(key),
            closed,
            minted,
            order,
            installed_at_ms: now_ms,
            grants: 0,
        });
        Ok(Installed::New(KeyHandle(handle)))
    }

    /// This device mints its next key for the room: a fresh key named
    /// `(room, minter, epoch)`; the host decides the number. Always succeeds for `epoch >= 1`, even if keys stand under the name.
    ///
    /// # Errors
    /// [`RoomsError::EpochZero`], bounds, RNG, store.
    pub async fn mint(
        &self,
        room: &RoomId,
        minter: &str,
        epoch: u64,
        now_ms: u64,
    ) -> Result<(KeyName, KeyHandle), RoomsError> {
        if epoch == 0 {
            return Err(RoomsError::EpochZero);
        }
        self.load(room).await?;
        let mut key = rng::<32>()?;
        let res = self.insert(room, minter, epoch, key, true, now_ms);
        key.zeroize();
        let (Installed::New(h) | Installed::AlreadyHeld(h)) = res? else {
            unreachable!("insert never answers NotForMe");
        };
        self.persist(room).await?;
        Ok((
            KeyName {
                room: room.clone(),
                minter: minter.to_owned(),
                epoch,
            },
            h,
        ))
    }

    fn with_entry<T>(
        &self,
        h: &KeyHandle,
        f: impl FnOnce(&str, &RoomKeys, &Entry) -> T,
    ) -> Option<T> {
        // A handle is global to the node: search all loaded rooms.
        let map = self.lock();
        for (room, r) in map.iter() {
            if let Some(e) = r.entries.iter().find(|e| e.handle == h.0) {
                return Some(f(room, r, e));
            }
        }
        None
    }

    /// Count one successful grant from `handle` and persist it with the key.
    async fn record_grant(&self, handle: &KeyHandle) -> Result<(), RoomsError> {
        let room = {
            let mut map = self.lock();
            let mut found = None;
            for (room, r) in map.iter_mut() {
                if let Some(e) = r.entries.iter_mut().find(|e| e.handle == handle.0) {
                    e.grants = e.grants.saturating_add(1);
                    found = Some(room.clone());
                    break;
                }
            }
            found.ok_or(RoomsError::KeyNotHeld)?
        };
        self.persist(&RoomId(room)).await
    }

    /// The host calls this when a grant to one recipient failed (for example the
    /// recipient has no usable encryption key): the write proceeds for the
    /// others, and the exclusion is reported by name. Returns exactly
    /// `hard_case:recipient_excluded:<scope_key_id>` and counts it.
    pub fn recipient_excluded(&self, scope_key_id: &str) -> String {
        self.excluded
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        format!("{RECIPIENT_EXCLUDED_PREFIX}{scope_key_id}")
    }

    /// How many exclusions were reported since open.
    #[must_use]
    pub fn excluded_count(&self) -> u64 {
        self.excluded.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn held_key(&self, handle: &KeyHandle) -> Result<Zeroizing<[u8; 32]>, RoomsError> {
        self.with_entry(handle, |_, _, e| e.key.clone())
            .ok_or(RoomsError::KeyNotHeld)
    }

    /// Grant a held key to a ROOM KEY (private rooms). The library's wrap
    /// (`edition2::room::seal_room_wrap`): HPKE base over X-Wing, info
    /// `CEG-room-wrap/2`, empty aad, plaintext = the deterministic encoding of
    /// `RoomSealed { dek: Some(key), .. }`; `wrapped_dek = enc(1120) || ct`.
    ///
    /// # Errors
    /// [`RoomsError::KeyNotHeld`] or a crypto fault.
    pub async fn grant_to_room_key(
        &self,
        handle: &KeyHandle,
        recipient_xwing: &[u8; 1216],
    ) -> Result<Grant, RoomsError> {
        let key = self.held_key(handle)?;
        let sealed = RoomSealed {
            dek: Some(*key),
            ..RoomSealed::default()
        };
        let wrapped_dek = seal_room_wrap(recipient_xwing, &sealed)
            .map_err(|e| RoomsError::Crypto(e.token().to_owned()))?;
        self.record_grant(handle).await?;
        Ok(Grant {
            algorithm: ROOM_WRAP_ALGORITHM,
            wrapped_dek,
        })
    }

    /// Install a grant to this node's room key; the key becomes held under
    /// `name`. Returns the other members of the opened `RoomSealed` (a binding's
    /// claim, challenge, confirmation: the host's) with the key removed.
    ///
    /// # Errors
    /// [`RoomsError::NotARoomWrap`] when the plaintext is not the sealed map (the
    /// old bare-key form), [`RoomsError::NoKeyInWrap`], bounds, store.
    pub async fn install_room_grant(
        &self,
        name: &KeyName,
        wrapped: &[u8],
        mine: &XWingSecretKey,
        now_ms: u64,
    ) -> Result<(Installed, RoomSealed), RoomsError> {
        if name.epoch == 0 {
            return Err(RoomsError::EpochZero);
        }
        let mut opened = match open_room_wrap(mine, wrapped) {
            Ok(o) => o,
            Err(RoomError::Open) => return Ok((Installed::NotForMe, RoomSealed::default())),
            Err(RoomError::Encoding) => return Err(RoomsError::NotARoomWrap),
            Err(e) => return Err(RoomsError::Crypto(e.token().to_owned())),
        };
        let mut key = opened.dek.take().ok_or(RoomsError::NoKeyInWrap)?;
        let out = self.store_installed(name, key, now_ms).await;
        key.zeroize();
        Ok((out?, opened))
    }

    /// Grant a held key to a DEVICE's content-KEM keys (identity rooms), by the
    /// library's `key_grant::wrap_dek_for_recipient_v2`. That function takes no
    /// context parameter, so none is taken here. `wrapped_dek` is 1,180 bytes:
    /// `ml_kem_ct(1088) || ephemeral_x25519(32) || nonce(12) || aead(32+16)` (ruled
    /// by the specification's authors; see `encode_device_wrap`).
    ///
    /// # Errors
    /// [`RoomsError::KeyNotHeld`] or a crypto fault.
    pub async fn grant_to_device(
        &self,
        handle: &KeyHandle,
        recipient: &DeviceKemKeys,
    ) -> Result<Grant, RoomsError> {
        let key = self.held_key(handle)?;
        let w = key_grant::wrap_dek_for_recipient_v2(
            &recipient.x25519,
            &recipient.ml_kem_768[..],
            &key,
        )
        .map_err(|e| RoomsError::Crypto(format!("{e:?}")))?;
        let out = encode_device_wrap(&w);
        self.record_grant(handle).await?;
        Ok(Grant {
            algorithm: KEY_GRANT_ALGORITHM_V2,
            wrapped_dek: out,
        })
    }

    /// Install a device grant opened with this device's content-KEM secrets.
    ///
    /// # Errors
    /// [`RoomsError::MalformedGrant`] for a wrong-length wrap (distinct from a
    /// well-formed wrap that is for someone else: `NotForMe`), bounds, store.
    pub async fn install_device_grant(
        &self,
        name: &KeyName,
        wrapped: &[u8],
        mine: &DeviceKemSecrets,
        now_ms: u64,
    ) -> Result<Installed, RoomsError> {
        if name.epoch == 0 {
            return Err(RoomsError::EpochZero);
        }
        let w = decode_device_wrap(wrapped)?;
        let Ok(mut key) = key_grant::unwrap_dek_v2(
            &mine.x25519_secret,
            &mine.ml_kem_dk_seed,
            &mine.public.ml_kem_768[..],
            &w,
        ) else {
            return Ok(Installed::NotForMe);
        };
        let out = self.store_installed(name, key, now_ms).await;
        key.zeroize();
        out
    }

    async fn store_installed(
        &self,
        name: &KeyName,
        key: [u8; 32],
        now_ms: u64,
    ) -> Result<Installed, RoomsError> {
        self.load(&name.room).await?;
        let out = self.insert(&name.room, &name.minter, name.epoch, key, false, now_ms)?;
        if matches!(out, Installed::New(_)) {
            self.persist(&name.room).await?;
        }
        Ok(out)
    }

    /// Seal under a held key. Synchronous: there is no nonce state to persist.
    /// An own-minted key with no grant recorded is refused with
    /// [`RoomsError::NoWrapTarget`] (`write_author_has_no_wrap_target`): nothing
    /// is sealed or stored; a key installed from another's grant is not subject
    /// to the rule.
    ///
    /// # Errors
    /// [`RoomsError::KeyNotHeld`], [`RoomsError::EpochClosed`], RNG, crypto.
    pub fn seal(
        &self,
        handle: &KeyHandle,
        author: &str,
        kid: &[u8; 32],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Sealed, RoomsError> {
        self.seal_checked(handle, author, kid, plaintext, aad, false)
    }

    /// As [`Rooms::seal`] but allowed under an own-minted key with no grant
    /// recorded: for a room whose only member is the writer.
    ///
    /// # Errors
    /// As `seal`, minus `NoWrapTarget`.
    pub fn seal_alone(
        &self,
        handle: &KeyHandle,
        author: &str,
        kid: &[u8; 32],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Sealed, RoomsError> {
        self.seal_checked(handle, author, kid, plaintext, aad, true)
    }

    fn seal_checked(
        &self,
        handle: &KeyHandle,
        author: &str,
        kid: &[u8; 32],
        plaintext: &[u8],
        aad: &[u8],
        alone: bool,
    ) -> Result<Sealed, RoomsError> {
        let (room, minter, epoch, key, closed, ungranted) = self
            .with_entry(handle, |room, _, e| {
                (
                    room.to_owned(),
                    e.minter.clone(),
                    e.epoch,
                    e.key.clone(),
                    e.closed,
                    e.minted && e.grants == 0,
                )
            })
            .ok_or(RoomsError::KeyNotHeld)?;
        if closed {
            return Err(RoomsError::EpochClosed);
        }
        if ungranted && !alone {
            return Err(RoomsError::NoWrapTarget);
        }
        let nonce = rng::<12>()?;
        let sealed = seal_with_nonce(&key, &RoomId(room), author, kid, &nonce, plaintext, aad)?;
        Ok(Sealed {
            epoch,
            minter,
            sealed,
        })
    }

    fn open_inner(
        &self,
        name: &KeyName,
        author: &str,
        kid: &[u8; 32],
        sealed: &[u8],
        aad: &[u8],
        fail: bool,
    ) -> Result<OpenOutcome, RoomsError> {
        if sealed.len() < 12 + 16 {
            return Err(RoomsError::Malformed("sealed body too short"));
        }
        let nonce: [u8; 12] = sealed[..12].try_into().expect("12");
        let keys: Vec<([u8; 16], Zeroizing<[u8; 32]>)> = self
            .lock()
            .get(&name.room.0)
            .map(|r| {
                r.entries
                    .iter()
                    .filter(|e| e.minter == name.minter && e.epoch == name.epoch)
                    .map(|e| (e.handle, e.key.clone()))
                    .collect()
            })
            .unwrap_or_default();
        if keys.is_empty() {
            return Ok(OpenOutcome::Wait);
        }
        for (h, key) in &keys {
            let k = content_key(key, &name.room, author, kid)?;
            if let Ok(bytes) = ciris_crypto::aes_gcm::decrypt_aad(&k, &nonce, aad, &sealed[12..]) {
                return Ok(OpenOutcome::Plain {
                    bytes,
                    key: KeyHandle(*h),
                });
            }
        }
        if fail {
            Err(RoomsError::OpenFailed)
        } else {
            Ok(OpenOutcome::Wait)
        }
    }

    /// Open by name, trying every key under it. `Wait` when none is held or
    /// none authenticates: a missing sibling key under the same name is
    /// indistinguishable from a forged body until it arrives.
    ///
    /// # Errors
    /// Malformed body, crypto fault.
    pub fn open(
        &self,
        name: &KeyName,
        author: &str,
        kid: &[u8; 32],
        sealed: &[u8],
        aad: &[u8],
    ) -> Result<OpenOutcome, RoomsError> {
        self.open_inner(name, author, kid, sealed, aad, false)
    }

    /// As [`Rooms::open`], but keys held and none authenticating is `OpenFailed`
    /// (for a caller that knows every sibling has arrived).
    ///
    /// # Errors
    /// As `open`, plus [`RoomsError::OpenFailed`].
    pub fn open_or_fail(
        &self,
        name: &KeyName,
        author: &str,
        kid: &[u8; 32],
        sealed: &[u8],
        aad: &[u8],
    ) -> Result<OpenOutcome, RoomsError> {
        self.open_inner(name, author, kid, sealed, aad, true)
    }

    /// Is any key held under the name?
    #[must_use]
    pub fn holds(&self, name: &KeyName) -> bool {
        !self.keys_under(name).is_empty()
    }

    /// Handles under a name.
    #[must_use]
    pub fn keys_under(&self, name: &KeyName) -> Vec<KeyHandle> {
        self.lock()
            .get(&name.room.0)
            .map(|r| {
                r.entries
                    .iter()
                    .filter(|e| e.minter == name.minter && e.epoch == name.epoch)
                    .map(|e| KeyHandle(e.handle))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Every held key of a room, oldest first.
    #[must_use]
    pub fn keys_of(&self, room: &RoomId) -> Vec<(KeyName, KeyHandle)> {
        self.lock()
            .get(&room.0)
            .map(|r| {
                r.entries
                    .iter()
                    .map(|e| {
                        (
                            KeyName {
                                room: room.clone(),
                                minter: e.minter.clone(),
                                epoch: e.epoch,
                            },
                            KeyHandle(e.handle),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The loaded rooms in which this device holds a key it minted itself.
    #[must_use]
    pub fn rooms_minted(&self) -> Vec<RoomId> {
        let mut out: Vec<RoomId> = self
            .lock()
            .iter()
            .filter(|(_, r)| r.entries.iter().any(|e| e.minted))
            .map(|(room, _)| RoomId(room.clone()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// The keys of `room` this device minted itself and still holds, oldest
    /// epoch first. Only these may it grant to a member's new device: only
    /// the minter grants its own epochs (CC 4.4.3.16).
    #[must_use]
    pub fn own_mints(&self, room: &RoomId) -> Vec<OwnMint> {
        let mut out: Vec<OwnMint> = self
            .lock()
            .get(&room.0)
            .map(|r| {
                r.entries
                    .iter()
                    .filter(|e| e.minted)
                    .map(|e| OwnMint {
                        name: KeyName {
                            room: room.clone(),
                            minter: e.minter.clone(),
                            epoch: e.epoch,
                        },
                        handle: KeyHandle(e.handle),
                        minted_at_ms: e.installed_at_ms,
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.sort_by_key(|m| m.name.epoch);
        out
    }

    /// After a REMOVAL, this device must mint before it seals again: this closes
    /// every key held for the room for sealing (they still open). The host calls
    /// it after a removal only; a room key rotates on a removal, never on an
    /// admission. Keys minted or installed afterwards seal. Persisted.
    ///
    /// # Errors
    /// Store.
    pub async fn require_fresh_epoch(&self, room: &RoomId) -> Result<(), RoomsError> {
        self.load(room).await?;
        if let Some(r) = self.lock().get_mut(&room.0) {
            for e in &mut r.entries {
                e.closed = true;
            }
        }
        self.persist(room).await
    }

    /// The epoch for `minter`'s NEXT mint in `room`: one more than the greatest
    /// epoch held under that minter (this device counts its own epochs), 1 if none.
    #[must_use]
    pub fn next_epoch(&self, room: &RoomId, minter: &str) -> u64 {
        self.lock()
            .get(&room.0)
            .and_then(|r| {
                r.entries
                    .iter()
                    .filter(|e| e.minter == minter)
                    .map(|e| e.epoch)
                    .max()
            })
            .map_or(1, |m| m.saturating_add(1))
    }

    /// `minter`'s CURRENT key in `room`: its highest epoch held here and not
    /// closed for sealing. The key a joiner is granted (the current one only,
    /// no past epochs) and the key a writer seals under.
    #[must_use]
    pub fn current_key(&self, room: &RoomId, minter: &str) -> Option<(KeyName, KeyHandle)> {
        let map = self.lock();
        let r = map.get(&room.0)?;
        r.entries
            .iter()
            .filter(|e| e.minter == minter && !e.closed)
            .max_by_key(|e| (e.epoch, e.order))
            .map(|e| {
                (
                    KeyName {
                        room: room.clone(),
                        minter: e.minter.clone(),
                        epoch: e.epoch,
                    },
                    KeyHandle(e.handle),
                )
            })
    }

    /// Seal under `minter`'s own current mint: no handle to choose. Refuses as
    /// `seal` does; `EpochClosed` when every key of the minter is closed (mint
    /// before the next write), `KeyNotHeld` when it has none.
    ///
    /// # Errors
    /// As [`Rooms::seal`].
    pub fn seal_current(
        &self,
        room: &RoomId,
        minter: &str,
        author: &str,
        kid: &[u8; 32],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Sealed, RoomsError> {
        if let Some((_, h)) = self.current_key(room, minter) {
            return self.seal(&h, author, kid, plaintext, aad);
        }
        let held = self
            .lock()
            .get(&room.0)
            .is_some_and(|r| r.entries.iter().any(|e| e.minter == minter));
        Err(if held {
            RoomsError::EpochClosed
        } else {
            RoomsError::KeyNotHeld
        })
    }

    /// Delete past-epoch keys installed before `cutoff_ms` (the room's archive
    /// mode says so). Never removes the newest key of any minter (its highest
    /// epoch). `cutoff_ms` is clamped to `now_ms`. Returns how many were removed.
    /// Time is always a parameter.
    ///
    /// # Errors
    /// Store.
    pub async fn expire_older_than(
        &self,
        room: &RoomId,
        cutoff_ms: u64,
        now_ms: u64,
    ) -> Result<usize, RoomsError> {
        self.load(room).await?;
        let cutoff = cutoff_ms.min(now_ms);
        let removed = {
            let mut map = self.lock();
            let Some(r) = map.get_mut(&room.0) else {
                return Ok(0);
            };
            let mut newest: HashMap<String, u64> = HashMap::new();
            for e in &r.entries {
                let n = newest.entry(e.minter.clone()).or_insert(0);
                *n = (*n).max(e.epoch);
            }
            let before = r.entries.len();
            r.entries
                .retain(|e| e.installed_at_ms >= cutoff || newest.get(&e.minter) == Some(&e.epoch));
            before - r.entries.len()
        };
        if removed > 0 {
            self.persist(room).await?;
        }
        Ok(removed)
    }

    /// The stream key of a held key: a chunked file's (`stream_id` is the file's),
    /// under the writer's own epoch key. Not a call's.
    ///
    /// # Errors
    /// [`RoomsError::KeyNotHeld`], crypto.
    pub fn stream_dek(
        &self,
        handle: &KeyHandle,
        stream_id: &[u8; 32],
    ) -> Result<StreamDek, RoomsError> {
        self.with_entry(handle, |room, _, e| {
            hkdf(
                &e.key,
                &stream_dek_info(&RoomId(room.to_owned()), &e.minter, e.epoch, stream_id),
            )
        })
        .ok_or(RoomsError::KeyNotHeld)?
        .map(StreamDek)
    }

    /// The stream key of every key under a name, for a receiver that tries each.
    ///
    /// # Errors
    /// Crypto.
    pub fn stream_deks(
        &self,
        name: &KeyName,
        stream_id: &[u8; 32],
    ) -> Result<Vec<(KeyHandle, StreamDek)>, RoomsError> {
        self.keys_under(name)
            .into_iter()
            .map(|h| Ok((h, self.stream_dek(&h, stream_id)?)))
            .collect()
    }

    /// Seal `plaintext` to a recipient's key (an invitation and its return).
    ///
    /// # Errors
    /// Crypto.
    pub fn seal_to(
        recipient: &RecipientKey,
        info: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, RoomsError> {
        wrap(recipient, info, plaintext)
    }

    /// Open [`Rooms::seal_to`] output.
    ///
    /// # Errors
    /// Malformed, or [`RoomsError::OpenFailed`] for a wrong key.
    pub fn open_sealed(
        mine: &dyn Decap,
        info: &[u8],
        sealed: &[u8],
    ) -> Result<Vec<u8>, RoomsError> {
        let s = split_wrapped(sealed)?;
        mine.open(&s, info).ok_or(RoomsError::OpenFailed)
    }
}

/// Length of a device key-grant wrap.
pub const DEVICE_WRAP_LEN: usize = 1088 + 32 + 12 + 48;

/// The byte layout of `x25519_mlkem768_aes256_gcm_hkdf_sha256`'s `wrapped_dek`
/// (the library has no byte form for the struct; this layout is the specification
/// authors' ruling): ML-KEM-768 ciphertext (1088) || ephemeral X25519 public key
/// (32) || AES-GCM nonce (12) || ciphertext of the 32-byte key with tag (48).
/// ONE pair of functions: a correction is here only.
fn encode_device_wrap(w: &KeyGrantWrapV2) -> Vec<u8> {
    let mut out = w.ml_kem_ciphertext.clone();
    out.extend_from_slice(&w.ephemeral_x25519_public_key);
    out.extend_from_slice(&w.nonce);
    out.extend_from_slice(&w.ciphertext);
    out
}

/// Strict inverse of [`encode_device_wrap`]: exactly [`DEVICE_WRAP_LEN`] bytes.
fn decode_device_wrap(b: &[u8]) -> Result<KeyGrantWrapV2, RoomsError> {
    if b.len() != DEVICE_WRAP_LEN {
        return Err(RoomsError::MalformedGrant);
    }
    Ok(KeyGrantWrapV2 {
        ml_kem_ciphertext: b[..1088].to_vec(),
        ephemeral_x25519_public_key: b[1088..1120].try_into().expect("32"),
        nonce: b[1120..1132].try_into().expect("12"),
        ciphertext: b[1132..].to_vec(),
    })
}

fn wrap(recipient: &RecipientKey, info: &[u8], pt: &[u8]) -> Result<Vec<u8>, RoomsError> {
    let pk = XWingPublicKey::from_bytes(&recipient.0[..])
        .map_err(|e| RoomsError::Crypto(e.to_string()))?;
    let s = hpke::seal_base(&pk, info, b"", pt).map_err(|e| RoomsError::Crypto(e.to_string()))?;
    let mut out = s.encapsulation;
    out.extend(s.ciphertext);
    Ok(out)
}

fn split_wrapped(w: &[u8]) -> Result<HpkeSealed, RoomsError> {
    if w.len() <= XWING_CIPHERTEXT_LEN + 16 {
        return Err(RoomsError::Malformed("wrap too short"));
    }
    Ok(HpkeSealed {
        encapsulation: w[..XWING_CIPHERTEXT_LEN].to_vec(),
        ciphertext: w[XWING_CIPHERTEXT_LEN..].to_vec(),
    })
}

fn encode(r: &RoomKeys) -> Vec<u8> {
    let mut o = MAGIC.to_vec();
    o.extend_from_slice(&r.next_order.to_be_bytes());
    o.extend_from_slice(
        &u32::try_from(r.entries.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    for e in &r.entries {
        let m = e.minter.as_bytes();
        o.extend_from_slice(&u16::try_from(m.len()).unwrap_or(u16::MAX).to_be_bytes());
        o.extend_from_slice(m);
        o.extend_from_slice(&e.epoch.to_be_bytes());
        o.extend_from_slice(&e.handle);
        o.extend_from_slice(&*e.key);
        o.push(u8::from(e.closed) | (u8::from(e.minted) << 1));
        o.extend_from_slice(&e.order.to_be_bytes());
        o.extend_from_slice(&e.installed_at_ms.to_be_bytes());
        o.extend_from_slice(&e.grants.to_be_bytes());
    }
    o
}

fn decode(mut b: &[u8]) -> Result<RoomKeys, RoomsError> {
    fn take<'a>(b: &mut &'a [u8], n: usize) -> Result<&'a [u8], RoomsError> {
        if b.len() < n {
            return Err(RoomsError::StateCorrupt);
        }
        let (h, t) = b.split_at(n);
        *b = t;
        Ok(h)
    }
    if take(&mut b, 4)? != MAGIC {
        return Err(RoomsError::StateCorrupt);
    }
    let next_order = u64::from_be_bytes(take(&mut b, 8)?.try_into().expect("8"));
    let n = u32::from_be_bytes(take(&mut b, 4)?.try_into().expect("4"));
    let mut entries = Vec::new();
    for _ in 0..n {
        let ml = u16::from_be_bytes(take(&mut b, 2)?.try_into().expect("2"));
        let minter = String::from_utf8(take(&mut b, usize::from(ml))?.to_vec())
            .map_err(|_| RoomsError::StateCorrupt)?;
        let epoch = u64::from_be_bytes(take(&mut b, 8)?.try_into().expect("8"));
        let handle: [u8; 16] = take(&mut b, 16)?.try_into().expect("16");
        let key: [u8; 32] = take(&mut b, 32)?.try_into().expect("32");
        let flags = take(&mut b, 1)?[0];
        let order = u64::from_be_bytes(take(&mut b, 8)?.try_into().expect("8"));
        let installed_at_ms = u64::from_be_bytes(take(&mut b, 8)?.try_into().expect("8"));
        let grants = u32::from_be_bytes(take(&mut b, 4)?.try_into().expect("4"));
        entries.push(Entry {
            minter,
            epoch,
            handle,
            key: Zeroizing::new(key),
            closed: flags & 1 != 0,
            minted: flags & 2 != 0,
            order,
            installed_at_ms,
            grants,
        });
    }
    if !b.is_empty() {
        return Err(RoomsError::StateCorrupt);
    }
    Ok(RoomKeys {
        entries,
        next_order,
        ..RoomKeys::default()
    })
}

#[cfg(test)]
#[allow(clippy::many_single_char_names, clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use crate::rooms::store::MemoryRoomStateStore;
    use ciris_verify_core::edition2::room::ROOM_WRAP_INFO;

    const INFO: &[u8] = b"test-wrap-info";

    async fn install(r: &Rooms, n: &KeyName, w: &[u8], sk: &XWingSecretKey) -> Installed {
        r.install_room_grant(n, w, sk, 0).await.unwrap().0
    }

    trait MintGranted {
        async fn mint_granted(
            &self,
            room: &RoomId,
            minter: &str,
            epoch: u64,
            now_ms: u64,
        ) -> Result<(KeyName, KeyHandle), RoomsError>;
    }
    impl MintGranted for Rooms {
        async fn mint_granted(
            &self,
            room: &RoomId,
            minter: &str,
            epoch: u64,
            now_ms: u64,
        ) -> Result<(KeyName, KeyHandle), RoomsError> {
            let (n, h) = self.mint(room, minter, epoch, now_ms).await?;
            self.record_grant(&h).await?;
            Ok((n, h))
        }
    }

    trait RoomsExt {
        async fn install_grant(
            &self,
            name: &KeyName,
            w: &[u8],
            sk: &XWingSecretKey,
            _info: &[u8],
        ) -> Result<Installed, RoomsError>;
    }
    impl RoomsExt for Rooms {
        async fn install_grant(
            &self,
            name: &KeyName,
            w: &[u8],
            sk: &XWingSecretKey,
            _info: &[u8],
        ) -> Result<Installed, RoomsError> {
            Ok(self.install_room_grant(name, w, sk, 0).await?.0)
        }
    }
    const KID: [u8; 32] = [0x40; 32];

    fn room() -> RoomId {
        RoomId("room-1".into())
    }
    async fn rooms_over(s: &Arc<MemoryRoomStateStore>) -> Rooms {
        Rooms::open_store(s.clone()).await.unwrap()
    }
    async fn fresh() -> (Rooms, Arc<MemoryRoomStateStore>) {
        let s = Arc::new(MemoryRoomStateStore::new());
        (rooms_over(&s).await, s)
    }
    fn keypair() -> (XWingSecretKey, RecipientKey) {
        let sk = XWingSecretKey::generate().unwrap();
        let pk = RecipientKey::of(&sk);
        (sk, pk)
    }
    fn aad() -> Vec<u8> {
        b"aad".to_vec()
    }

    #[tokio::test]
    async fn mint_grant_install_round_trip_between_two_rooms() {
        let (a, _) = fresh().await;
        let (b, _) = fresh().await;
        let (sk, pk) = keypair();
        let (name, h) = a.mint_granted(&room(), "alice", 1, 0).await.unwrap();
        let w = a.grant_to_room_key(&h, &pk.0).await.unwrap().wrapped_dek;
        assert_eq!(w.len(), 1120 + 39 + 16, "enc + sealed map + tag");
        let Installed::New(hb) = install(&b, &name, &w, &sk).await else {
            panic!()
        };
        let s = a.seal(&h, "alice", &KID, b"hi", &aad()).unwrap();
        assert_eq!((s.epoch, s.minter.as_str()), (1, "alice"));
        match b.open(&name, "alice", &KID, &s.sealed, &aad()).unwrap() {
            OpenOutcome::Plain { bytes, key } => {
                assert_eq!(bytes, b"hi");
                assert_eq!(key, hb);
            }
            OpenOutcome::Wait => panic!(),
        }
        assert!(matches!(
            install(&b, &name, &w, &sk).await,
            Installed::AlreadyHeld(_)
        ));
    }

    #[tokio::test]
    async fn the_wrong_recipient_or_info_is_not_for_me() {
        let (a, _) = fresh().await;
        let (b, _) = fresh().await;
        let (_sk, pk) = keypair();
        let (other, _) = keypair();
        let (name, h) = a.mint_granted(&room(), "alice", 1, 0).await.unwrap();
        let w = a.grant_to_room_key(&h, &pk.0).await.unwrap().wrapped_dek;
        assert_eq!(install(&b, &name, &w, &other).await, Installed::NotForMe);
        assert!(!b.holds(&name));
    }

    #[tokio::test]
    async fn wait_until_the_key_arrives_then_open() {
        let (a, _) = fresh().await;
        let (b, _) = fresh().await;
        let (sk, pk) = keypair();
        let (name, h) = a.mint_granted(&room(), "alice", 1, 0).await.unwrap();
        let s = a.seal(&h, "alice", &KID, b"x", &aad()).unwrap();
        assert_eq!(
            b.open(&name, "alice", &KID, &s.sealed, &aad()).unwrap(),
            OpenOutcome::Wait
        );
        b.install_grant(
            &name,
            &a.grant_to_room_key(&h, &pk.0).await.unwrap().wrapped_dek,
            &sk,
            INFO,
        )
        .await
        .unwrap();
        assert!(matches!(
            b.open(&name, "alice", &KID, &s.sealed, &aad()).unwrap(),
            OpenOutcome::Plain { .. }
        ));
    }

    #[tokio::test]
    async fn wrong_author_kid_room_aad_or_tamper_fails() {
        let (a, _) = fresh().await;
        let (name, h) = a.mint_granted(&room(), "alice", 1, 0).await.unwrap();
        let s = a.seal(&h, "alice", &KID, b"x", &aad()).unwrap();
        let ok = |n: &KeyName, au: &str, kid: &[u8; 32], aad: &[u8], body: &[u8]| {
            matches!(
                a.open(n, au, kid, body, aad).unwrap(),
                OpenOutcome::Plain { .. }
            )
        };
        assert!(ok(&name, "alice", &KID, &aad(), &s.sealed));
        assert!(!ok(&name, "bob", &KID, &aad(), &s.sealed));
        assert!(
            !ok(&name, "alice", &[0x41; 32], &aad(), &s.sealed),
            "other kid"
        );
        assert!(!ok(&name, "alice", &KID, b"other", &s.sealed));
        let mut t = s.sealed.clone();
        *t.last_mut().unwrap() ^= 1;
        assert!(!ok(&name, "alice", &KID, &aad(), &t));
        // Same key bytes under another room's name: different content key.
        let (n2, ()) = (
            KeyName {
                room: RoomId("room-2".into()),
                ..name.clone()
            },
            (),
        );
        let (sk, pk) = keypair();
        let w = a.grant_to_room_key(&h, &pk.0).await.unwrap().wrapped_dek;
        install(&a, &n2, &w, &sk).await;
        assert!(!ok(&n2, "alice", &KID, &aad(), &s.sealed));
        assert_eq!(
            a.open_or_fail(&name, "bob", &KID, &s.sealed, &aad()),
            Err(RoomsError::OpenFailed)
        );
        assert!(matches!(
            a.open(&name, "alice", &KID, &[0; 5], &aad()),
            Err(RoomsError::Malformed(_))
        ));
    }

    #[tokio::test]
    async fn two_keys_under_one_name_each_seal_and_open_by_name() {
        let (a, _) = fresh().await;
        let (name, h1) = a.mint_granted(&room(), "alice", 3, 0).await.unwrap();
        let (_, h2) = a.mint_granted(&room(), "alice", 3, 0).await.unwrap();
        assert_ne!(h1, h2);
        assert_eq!(a.keys_under(&name).len(), 2);
        for h in [h1, h2] {
            let s = a.seal(&h, "alice", &KID, b"m", &aad()).unwrap();
            match a.open(&name, "alice", &KID, &s.sealed, &aad()).unwrap() {
                OpenOutcome::Plain { key, .. } => assert_eq!(key, h),
                OpenOutcome::Wait => panic!(),
            }
        }
        assert_eq!(a.keys_of(&room()).len(), 2);
        assert_eq!(a.stream_deks(&name, &[1; 32]).unwrap().len(), 2);
    }

    /// A private room's large file, through the calls its host makes: sealed in
    /// chunks under the stream key of the writer's epoch key, and opened again by
    /// a process that has only the kept room state.
    ///
    /// Would catch: the stream key gone, or derived otherwise after a restart,
    /// which leaves every large file kept so far unreadable.
    #[tokio::test]
    async fn a_large_file_opens_after_a_restart() {
        use ciris_persist::ask::chunks::{open_chunk, plan_file, StreamKey};
        const CHUNK: usize = 64 * 1024;
        let (a, kept) = fresh().await;
        let (name, _) = a.mint_granted(&room(), "alice", 4, 0).await.unwrap();
        let sid = [0x5f; 32];
        let stream = format!("file-{}", hex::encode(sid));
        let len = usize::try_from(ciris_persist::ask::produce::FILE_BYTES_IN_ROW_MAX).unwrap();
        let file: Vec<u8> = (0..len + 3 * CHUNK + 17)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        a.ensure_loaded(&room()).await.unwrap();
        let h = a.keys_under(&name)[0];
        let key = StreamKey {
            dek: *a.stream_dek(&h, &sid).unwrap().as_bytes(),
            epoch: name.epoch,
        };
        let plan = plan_file(&stream, &file, CHUNK, Some(&key)).unwrap();
        assert!(plan.chunks.len() > 3);
        drop((a, key));

        let a = rooms_over(&kept).await;
        a.ensure_loaded(&room()).await.unwrap();
        let h = a.keys_under(&name)[0];
        let key = StreamKey {
            dek: *a.stream_dek(&h, &sid).unwrap().as_bytes(),
            epoch: name.epoch,
        };
        let n = plan.chunks.len();
        let mut opened = Vec::with_capacity(file.len());
        for (i, stored) in plan.chunks.iter().enumerate() {
            let slot = (u32::try_from(i).unwrap(), i + 1 == n);
            opened.extend(open_chunk(&stream, &key, i as u64, slot, stored).unwrap());
        }
        assert!(opened == file, "the file as it was written");
    }

    /// Bob's kept record of room-1 (alice's key and his own) made unreadable by
    /// `harm`, beside a sound one of room-2. Returns what is needed to look at
    /// him after the restart.
    async fn one_room_harmed(
        harm: impl Fn(&MemoryRoomStateStore),
    ) -> (Rooms, Arc<MemoryRoomStateStore>, Grant, XWingSecretKey) {
        let (a, _) = fresh().await;
        let (b, kept) = fresh().await;
        let (sk, pk) = keypair();
        let (name, h) = a.mint(&room(), "alice", 1, 0).await.unwrap();
        let g = a.grant_to_room_key(&h, &pk.0).await.unwrap();
        install(&b, &name, &g.wrapped_dek, &sk).await;
        b.mint_granted(&room(), "bob", 1, 0).await.unwrap();
        b.mint_granted(&RoomId("room-2".into()), "bob", 1, 0)
            .await
            .unwrap();
        drop(b);
        harm(&kept);
        (rooms_over(&kept).await, kept, g, sk)
    }

    fn garble(kept: &MemoryRoomStateStore) -> Vec<u8> {
        let mut b = kept.raw(NS, b"room-1").unwrap();
        b[3] = b'9';
        b
    }

    /// Would catch: a node that does not start over one room's record; the
    /// record written over or deleted by the room that begins again; a room that
    /// cannot take its held grants a second time, or loses them at the next
    /// restart; a key that may be older than a forgotten removal used to seal.
    #[tokio::test]
    async fn a_record_that_does_not_read_costs_its_room_only_and_is_kept() {
        let alice = KeyName {
            room: room(),
            minter: "alice".into(),
            epoch: 1,
        };
        for seal in [false, true] {
            let (b, kept, g, sk) = one_room_harmed(|k| {
                if seal {
                    k.break_seal(NS, b"room-1");
                } else {
                    let bytes = garble(k);
                    k.set_raw(NS, b"room-1", &bytes);
                }
            })
            .await;
            let old = kept.raw(NS, b"room-1").unwrap();
            let two = RoomId("room-2".into());
            b.ensure_loaded(&two).await.unwrap();
            assert_eq!(b.keys_of(&two).len(), 1, "the other room");
            b.ensure_loaded(&room()).await.unwrap();
            assert_eq!(b.unread_rooms(), vec![room()]);
            assert!(b.keys_of(&room()).is_empty());

            // The grant is a row he still holds.
            install(&b, &alice, &g.wrapped_dek, &sk).await;
            assert!(b.holds(&alice));
            assert!(
                b.current_key(&room(), "alice").is_none(),
                "it opens; it does not seal"
            );
            b.mint_granted(&room(), "bob", 2, 0).await.unwrap();
            assert!(b.current_key(&room(), "bob").is_some());
            drop(b);

            let b = rooms_over(&kept).await;
            b.ensure_loaded(&room()).await.unwrap();
            assert!(b.holds(&alice));
            assert_eq!(b.keys_of(&room()).len(), 2);
            assert_eq!(b.unread_rooms(), vec![room()], "named at each start");
            assert_eq!(kept.raw(NS, b"room-1").unwrap(), old, "never touched");
        }
    }

    /// Would catch: a store that does not answer taken for a record that does not
    /// read, so that the room begins again beside keys it still has.
    #[tokio::test]
    async fn a_store_that_does_not_answer_starts_no_room_again() {
        struct Silent;
        #[async_trait::async_trait]
        impl RoomStateStore for Silent {
            async fn get(&self, _: &str, _: &[u8]) -> Result<Option<Vec<u8>>, StoreFault> {
                Err(StoreFault("busy".into()))
            }
            async fn put(&self, _: &str, _: &[u8], _: &[u8]) -> Result<(), StoreFault> {
                panic!("nothing is written")
            }
            async fn delete(&self, _: &str, _: &[u8]) -> Result<(), StoreFault> {
                panic!("nothing is deleted")
            }
            async fn list(&self, _: &str, _: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StoreFault> {
                Ok(Vec::new())
            }
        }
        let r = Rooms::open_store(Arc::new(Silent)).await.unwrap();
        assert!(matches!(
            r.ensure_loaded(&room()).await,
            Err(RoomsError::Store(_))
        ));
        assert!(r.unread_rooms().is_empty());
    }

    /// The old record reads again (a later build). Would catch: its keys not
    /// taken in; one of them used to seal, over the key minted since; the room
    /// still named as unread; a key lost with the place that is given up.
    #[tokio::test]
    async fn an_old_record_that_reads_again_gives_its_keys_back_for_opening() {
        let good = Arc::new(Mutex::new(Vec::new()));
        let (b, kept, _, _) = one_room_harmed(|k| {
            *good.lock().unwrap() = k.raw(NS, b"room-1").unwrap();
            let bytes = garble(k);
            k.set_raw(NS, b"room-1", &bytes);
        })
        .await;
        let (new, _) = b.mint_granted(&room(), "bob", 1, 0).await.unwrap();
        let body = b
            .seal_current(&room(), "bob", "bob", &KID, b"since", &aad())
            .unwrap();
        drop(b);
        let good = good.lock().unwrap().clone();
        kept.set_raw(NS, b"room-1", &good);
        for _ in 0..2 {
            let b = rooms_over(&kept).await;
            assert!(b.unread_rooms().is_empty());
            assert_eq!(b.keys_of(&room()).len(), 3, "alice's, bob's two");
            let again = b
                .seal_current(&room(), "bob", "bob", &KID, b"again", &aad())
                .unwrap();
            assert_eq!(again.epoch, new.epoch);
            assert!(matches!(
                b.open(&new, "bob", &KID, &body.sealed, &aad()).unwrap(),
                OpenOutcome::Plain { .. }
            ));
        }
        assert!(kept.raw(&place_ns(1), b"room-1").is_none());
    }

    #[tokio::test]
    async fn a_sibling_key_arriving_later_opens_its_bodies() {
        let (a, _) = fresh().await;
        let (c, _) = fresh().await;
        let (sk, pk) = keypair();
        let (name, h1) = a.mint_granted(&room(), "alice", 2, 0).await.unwrap();
        let (_, h2) = a.mint_granted(&room(), "alice", 2, 0).await.unwrap();
        let s2 = a.seal(&h2, "alice", &KID, b"two", &aad()).unwrap();
        c.install_grant(
            &name,
            &a.grant_to_room_key(&h1, &pk.0).await.unwrap().wrapped_dek,
            &sk,
            INFO,
        )
        .await
        .unwrap();
        assert_eq!(
            c.open(&name, "alice", &KID, &s2.sealed, &aad()).unwrap(),
            OpenOutcome::Wait,
            "held keys, none authenticates: still Wait"
        );
        c.install_grant(
            &name,
            &a.grant_to_room_key(&h2, &pk.0).await.unwrap().wrapped_dek,
            &sk,
            INFO,
        )
        .await
        .unwrap();
        assert!(matches!(
            c.open(&name, "alice", &KID, &s2.sealed, &aad()).unwrap(),
            OpenOutcome::Plain { .. }
        ));
    }

    #[tokio::test]
    async fn the_ninth_key_under_a_name_is_refused() {
        let (a, _) = fresh().await;
        for _ in 0..MAX_KEYS_PER_NAME {
            a.mint_granted(&room(), "m", 1, 0).await.unwrap();
        }
        assert_eq!(
            a.mint_granted(&room(), "m", 1, 0).await.unwrap_err(),
            RoomsError::TooManyKeysUnderName
        );
        assert_eq!(
            a.mint_granted(&room(), "m", 0, 0).await.unwrap_err(),
            RoomsError::EpochZero
        );
    }

    #[tokio::test]
    async fn same_epoch_different_minters_are_distinct() {
        let (a, _) = fresh().await;
        let (n1, h1) = a.mint_granted(&room(), "alice", 5, 0).await.unwrap();
        let (n2, h2) = a.mint_granted(&room(), "bob", 5, 0).await.unwrap();
        let s = a.seal(&h1, "alice", &KID, b"x", &aad()).unwrap();
        assert!(matches!(
            a.open(&n1, "alice", &KID, &s.sealed, &aad()).unwrap(),
            OpenOutcome::Plain { .. }
        ));
        assert_eq!(
            a.open(&n2, "alice", &KID, &s.sealed, &aad()).unwrap(),
            OpenOutcome::Wait
        );
        let _ = h2;
    }

    #[tokio::test]
    async fn removal_the_removed_recipient_cannot_open_new_bodies() {
        let (a, _) = fresh().await;
        let (staying, removed) = (fresh().await.0, fresh().await.0);
        let (sk_s, pk_s) = keypair();
        let (sk_r, pk_r) = keypair();
        let (n1, h1) = a.mint_granted(&room(), "alice", 1, 0).await.unwrap();
        for (r, sk, pk) in [(&staying, &sk_s, &pk_s), (&removed, &sk_r, &pk_r)] {
            r.install_grant(
                &n1,
                &a.grant_to_room_key(&h1, &pk.0).await.unwrap().wrapped_dek,
                sk,
                INFO,
            )
            .await
            .unwrap();
        }
        let old = a.seal(&h1, "alice", &KID, b"old", &aad()).unwrap();
        a.require_fresh_epoch(&room()).await.unwrap();
        assert_eq!(
            a.seal(&h1, "alice", &KID, b"x", &aad()).unwrap_err(),
            RoomsError::EpochClosed
        );
        assert!(matches!(
            a.open(&n1, "alice", &KID, &old.sealed, &aad()).unwrap(),
            OpenOutcome::Plain { .. }
        ));
        let (n2, h2) = a.mint_granted(&room(), "alice", 2, 0).await.unwrap();
        let w = a.grant_to_room_key(&h2, &pk_s.0).await.unwrap().wrapped_dek;
        install(&staying, &n2, &w, &sk_s).await;
        assert_eq!(install(&removed, &n2, &w, &sk_r).await, Installed::NotForMe);
        let new = a.seal(&h2, "alice", &KID, b"new", &aad()).unwrap();
        assert!(matches!(
            staying
                .open(&n2, "alice", &KID, &new.sealed, &aad())
                .unwrap(),
            OpenOutcome::Plain { .. }
        ));
        assert_eq!(
            removed
                .open(&n2, "alice", &KID, &new.sealed, &aad())
                .unwrap(),
            OpenOutcome::Wait
        );
        assert!(matches!(
            removed
                .open(&n1, "alice", &KID, &old.sealed, &aad())
                .unwrap(),
            OpenOutcome::Plain { .. }
        ));
    }

    #[tokio::test]
    async fn a_key_installed_after_the_mark_seals_and_the_mark_survives_reload() {
        let (a, s) = fresh().await;
        let (b, _) = fresh().await;
        let (sk, pk) = keypair();
        let (_n, h) = a.mint_granted(&room(), "alice", 1, 0).await.unwrap();
        a.require_fresh_epoch(&room()).await.unwrap();
        let a2 = rooms_over(&s).await;
        let old = a2.keys_of(&room())[0].1;
        assert_eq!(old, h, "handle persists");
        assert_eq!(
            a2.seal(&old, "alice", &KID, b"x", &aad()).unwrap_err(),
            RoomsError::EpochClosed
        );
        let (n2, h2) = b.mint_granted(&room(), "bob", 2, 0).await.unwrap();
        let Installed::New(hi) = a2
            .install_grant(
                &n2,
                &b.grant_to_room_key(&h2, &RecipientKey::of(&sk).0)
                    .await
                    .unwrap()
                    .wrapped_dek,
                &sk,
                INFO,
            )
            .await
            .unwrap()
        else {
            panic!()
        };
        a2.seal(&hi, "alice", &KID, b"x", &aad()).unwrap();
        let _ = pk;
    }

    #[tokio::test]
    async fn state_survives_save_and_reload_and_holds_no_nonce_counters() {
        let (a, s) = fresh().await;
        let (name, h) = a.mint_granted(&room(), "alice", 1, 0).await.unwrap();
        let sealed = a.seal(&h, "alice", &KID, b"x", &aad()).unwrap();
        let before = s.get(NS, b"room-1").await.unwrap().unwrap();
        for _ in 0..50 {
            a.seal(&h, "alice", &KID, b"x", &aad()).unwrap();
        }
        assert_eq!(
            s.get(NS, b"room-1").await.unwrap().unwrap(),
            before,
            "sealing writes nothing"
        );
        assert_eq!(
            before.len(),
            4 + 8 + 4 + 2 + 5 + 8 + 16 + 32 + 1 + 8 + 8 + 4
        );
        let b = rooms_over(&s).await;
        assert!(matches!(
            b.open(&name, "alice", &KID, &sealed.sealed, &aad())
                .unwrap(),
            OpenOutcome::Plain { .. }
        ));
    }

    #[tokio::test]
    async fn ten_thousand_seals_have_distinct_nonces_and_two_instances_interoperate() {
        let (a, s) = fresh().await;
        let (name, h) = a.mint_granted(&room(), "alice", 1, 0).await.unwrap();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..10_000 {
            let x = a.seal(&h, "alice", &KID, b"p", &aad()).unwrap();
            assert!(seen.insert(x.sealed[..12].to_vec()));
        }
        let b = rooms_over(&s).await;
        let hb = b.keys_of(&room())[0].1;
        let sa = a.seal(&h, "alice", &KID, b"same", &aad()).unwrap();
        let sb = b.seal(&hb, "alice", &KID, b"same", &aad()).unwrap();
        assert_ne!(sa.sealed, sb.sealed);
        assert!(matches!(
            a.open(&name, "alice", &KID, &sb.sealed, &aad()).unwrap(),
            OpenOutcome::Plain { .. }
        ));
        assert!(matches!(
            b.open(&name, "alice", &KID, &sa.sealed, &aad()).unwrap(),
            OpenOutcome::Plain { .. }
        ));
    }

    #[tokio::test]
    async fn the_chat_key_and_the_stream_dek_differ_and_names_are_bounded() {
        let (a, _) = fresh().await;
        let (_n, h) = a.mint_granted(&room(), "alice", 1, 0).await.unwrap();
        let dek = a.stream_dek(&h, &[7; 32]).unwrap();
        let key = a.with_entry(&h, |_, _, e| e.key.clone()).unwrap();
        let ck = content_key(&key, &room(), "alice", &KID).unwrap();
        assert_ne!(dek.as_bytes(), &*ck);
        for e in 1..=MAX_NAMES_PER_ROOM as u64 + 5 {
            a.mint_granted(&room(), "bob", e + 10, 0).await.unwrap();
        }
        let names: std::collections::HashSet<_> = a
            .keys_of(&room())
            .into_iter()
            .map(|(n, _)| (n.minter, n.epoch))
            .collect();
        assert_eq!(names.len(), MAX_NAMES_PER_ROOM);
    }

    #[test]
    fn seal_to_round_trips_and_a_wrong_key_fails() {
        let (sk, pk) = keypair();
        let (other, _) = keypair();
        let s = Rooms::seal_to(&pk, b"invite", b"hello").unwrap();
        assert_eq!(Rooms::open_sealed(&sk, b"invite", &s).unwrap(), b"hello");
        assert_eq!(
            Rooms::open_sealed(&other, b"invite", &s),
            Err(RoomsError::OpenFailed)
        );
        assert_eq!(
            Rooms::open_sealed(&sk, b"other", &s),
            Err(RoomsError::OpenFailed)
        );
    }

    #[tokio::test]
    async fn no_secret_in_debug() {
        let (a, _) = fresh().await;
        let (_n, h) = a.mint_granted(&room(), "alice", 1, 0).await.unwrap();
        let d = a.stream_dek(&h, &[0; 32]).unwrap();
        let out = format!("{d:?} {h:?} {a:?}");
        assert!(out.contains("redacted"));
        let k = a.with_entry(&h, |_, _, e| e.key.to_vec()).unwrap();
        assert!(!out.contains(&hex::encode(k)));
    }

    struct Fixed(Vec<u8>);
    impl rand::RngCore for Fixed {
        fn next_u32(&mut self) -> u32 {
            unimplemented!()
        }
        fn next_u64(&mut self) -> u64 {
            unimplemented!()
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            let rest = self.0.split_off(dest.len());
            dest.copy_from_slice(&self.0);
            self.0 = rest;
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl rand::CryptoRng for Fixed {}

    /// The library's `room_wrap` vector `wrap_dek_only`
    /// (CIRISVerify v23.8.1, private_room_v1.json): opens, and reproduces.
    #[tokio::test]
    async fn the_librarys_room_wrap_vector_opens_and_reproduces() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("vectors/room_wrap_dek_only.json")).unwrap();
        let h = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
        let sk = XWingSecretKey::from_seed(h("kem_seed_hex").try_into().unwrap());
        let (r, _) = fresh().await;
        let name = KeyName {
            room: room(),
            minter: "m".into(),
            epoch: 1,
        };
        let (inst, rest) = r
            .install_room_grant(&name, &h("sealed_hex"), &sk, 0)
            .await
            .unwrap();
        let Installed::New(hd) = inst else { panic!() };
        assert_eq!(rest, RoomSealed::default());
        let key = r.held_key(&hd).unwrap();
        assert_eq!(key.to_vec(), h("dek_hex"));
        let sealed = RoomSealed {
            dek: Some(h("dek_hex").try_into().unwrap()),
            ..RoomSealed::default()
        };
        let again = ciris_verify_core::edition2::room::seal_room_wrap_with_rng(
            &h("kem_key_hex"),
            &sealed,
            &mut Fixed(h("eseed_hex")),
        )
        .unwrap();
        assert_eq!(again, h("sealed_hex"));
    }

    /// Two more of the library's `room_wrap` cases (v23.8.1 private_room_v1.json):
    /// `wrap_with_claim_and_occurrence` and
    /// `wrap_with_challenge_and_confirmation`. Each opens to the vector's key,
    /// hands every binding flow back intact, and reproduces byte for byte.
    #[tokio::test]
    async fn room_wraps_carrying_binding_flows_hand_every_flow_back() {
        use ciris_verify_core::edition2::room::{BindingClaim, BindingConfirmation};
        let cases: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("vectors/room_wrap_flows.json")).unwrap();
        assert_eq!(cases.len(), 2);
        for c in &cases {
            let h = |v: &serde_json::Value| hex::decode(v.as_str().unwrap()).unwrap();
            let sk = XWingSecretKey::from_seed(h(&c["kem_seed_hex"]).try_into().unwrap());
            let dek: [u8; 32] = h(&c["dek_hex"]).try_into().unwrap();
            let mut want = RoomSealed::default();
            if let Some(cl) = c.get("claim") {
                want.claim = Some(BindingClaim {
                    person: cl["person"].as_str().unwrap().to_owned(),
                    occurrence: cl["occurrence_hex"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(h)
                        .collect(),
                });
            }
            if let Some(ch) = c.get("challenge_hex") {
                want.challenge = Some(h(ch));
            }
            if let Some(cf) = c.get("confirmation") {
                want.confirmation = Some(BindingConfirmation {
                    enc: h(&cf["enc_hex"]),
                    ct: h(&cf["ct_hex"]),
                });
            }
            let (r, _) = fresh().await;
            let name = KeyName {
                room: room(),
                minter: "m".into(),
                epoch: 1,
            };
            let (inst, rest) = r
                .install_room_grant(&name, &h(&c["sealed_hex"]), &sk, 0)
                .await
                .unwrap();
            let Installed::New(hd) = inst else { panic!() };
            assert_eq!(*r.held_key(&hd).unwrap(), dek, "{}", c["id"]);
            assert_eq!(rest, want, "{}: every flow comes back intact", c["id"]);
            let mut with_key = want.clone();
            with_key.dek = Some(dek);
            let again = ciris_verify_core::edition2::room::seal_room_wrap_with_rng(
                &h(&c["kem_key_hex"]),
                &with_key,
                &mut Fixed(h(&c["eseed_hex"])),
            )
            .unwrap();
            assert_eq!(again, h(&c["sealed_hex"]), "{}", c["id"]);
        }
    }

    #[tokio::test]
    async fn a_bare_key_room_wrap_is_refused_by_name() {
        let (r, _) = fresh().await;
        let (sk, pk) = keypair();
        let bare = Rooms::seal_to(&pk, ROOM_WRAP_INFO.as_bytes(), &[7u8; 32]).unwrap();
        let name = KeyName {
            room: room(),
            minter: "m".into(),
            epoch: 1,
        };
        assert_eq!(
            r.install_room_grant(&name, &bare, &sk, 0)
                .await
                .unwrap_err(),
            RoomsError::NotARoomWrap
        );
        assert!(!r.holds(&name));
    }

    #[tokio::test]
    async fn a_room_grant_carries_the_hosts_other_flows_back() {
        let (a, _) = fresh().await;
        let (sk, pk) = keypair();
        let (name, h) = a.mint_granted(&room(), "alice", 1, 0).await.unwrap();
        let g = a.grant_to_room_key(&h, &pk.0).await.unwrap();
        assert_eq!(g.algorithm, "xwing_hpke_aes256_gcm_hkdf_sha256");
        let flows = RoomSealed {
            dek: Some(*a.held_key(&h).unwrap()),
            challenge: Some(vec![9; 1120]),
            ..RoomSealed::default()
        };
        let w = seal_room_wrap(&pk.0[..], &flows).unwrap();
        let (b, _) = fresh().await;
        let (_, rest) = b.install_room_grant(&name, &w, &sk, 0).await.unwrap();
        assert_eq!(rest.challenge, Some(vec![9; 1120]));
        assert_eq!(rest.dek, None);
    }

    #[tokio::test]
    async fn a_device_grant_round_trips_and_only_that_device_opens_it() {
        let (a, _) = fresh().await;
        let (b, _) = fresh().await;
        let dev = DeviceKemSecrets::from_seed(&[0x42; 32]).unwrap();
        let other = DeviceKemSecrets::from_seed(&[0x11; 32]).unwrap();
        let (name, h) = a.mint_granted(&room(), "alice", 1, 0).await.unwrap();
        let g = a.grant_to_device(&h, dev.public()).await.unwrap();
        assert_eq!(g.algorithm, "x25519_mlkem768_aes256_gcm_hkdf_sha256");
        assert_eq!(
            b.install_device_grant(&name, &g.wrapped_dek, &other, 0)
                .await
                .unwrap(),
            Installed::NotForMe
        );
        let Installed::New(hb) = b
            .install_device_grant(&name, &g.wrapped_dek, &dev, 0)
            .await
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(*b.held_key(&hb).unwrap(), *a.held_key(&h).unwrap());
        let mut bad = g.wrapped_dek.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(
            b.install_device_grant(&name, &bad, &dev, 0).await.unwrap(),
            Installed::NotForMe
        );
        assert!(matches!(
            b.install_device_grant(&name, &bad[..10], &dev, 0).await,
            Err(RoomsError::MalformedGrant)
        ));
    }

    #[tokio::test]
    async fn expired_keys_no_longer_open_and_are_gone_after_reload() {
        let (a, s) = fresh().await;
        let (n1, h1) = a.mint_granted(&room(), "alice", 1, 1_000).await.unwrap();
        let (n2, h2) = a.mint_granted(&room(), "alice", 2, 5_000).await.unwrap();
        let (_n3, _) = a.mint_granted(&room(), "bob", 1, 100).await.unwrap();
        let old = a.seal(&h1, "alice", &KID, b"old", &aad()).unwrap();
        let new = a.seal(&h2, "alice", &KID, b"new", &aad()).unwrap();
        // alice epoch 1 (t=1000) expires; alice's newest (epoch 2) and bob's
        // only key survive even though bob's is older than the cutoff.
        assert_eq!(
            a.expire_older_than(&room(), 3_000, 10_000).await.unwrap(),
            1
        );
        assert_eq!(
            a.open(&n1, "alice", &KID, &old.sealed, &aad()).unwrap(),
            OpenOutcome::Wait
        );
        assert!(matches!(
            a.open(&n2, "alice", &KID, &new.sealed, &aad()).unwrap(),
            OpenOutcome::Plain { .. }
        ));
        assert_eq!(a.keys_of(&room()).len(), 2);
        // A cutoff in the future is clamped to now; the newest of each minter stays.
        assert_eq!(
            a.expire_older_than(&room(), u64::MAX, 10_000)
                .await
                .unwrap(),
            0
        );
        let b = rooms_over(&s).await;
        assert_eq!(b.keys_of(&room()).len(), 2);
        assert!(!b.holds(&n1));
        assert!(b.holds(&n2));
    }

    fn device_kat_inputs() -> (DeviceKemSecrets, [u8; 32]) {
        (
            DeviceKemSecrets::from_seed(&[0x42; 32]).unwrap(),
            std::array::from_fn(|i| u8::try_from(i).unwrap()),
        )
    }

    /// Generator for the pinned wrap (the library has no deterministic entry
    /// point for `wrap_dek_for_recipient_v2`). Writes the capture and the KAT text.
    #[test]
    #[ignore = "generator: run by hand to re-capture the pinned device wrap"]
    fn capture_device_wrap() {
        let dir = "/tmp/claude-1000/-home-emoore-CIRISEdge/5aada876-b698-4ddb-b67b-6f4aba443cf2/scratchpad/s47r";
        let (dev, key) = device_kat_inputs();
        let w = key_grant::wrap_dek_for_recipient_v2(
            &dev.public().x25519,
            &dev.public().ml_kem_768[..],
            &key,
        )
        .unwrap();
        let bytes = encode_device_wrap(&w);
        std::fs::write(
            format!("{dir}/device_wrap_capture.hex"),
            hex::encode(&bytes),
        )
        .unwrap();
        let txt = format!(
            "DEVICE KEY GRANT WRAP KAT (x25519_mlkem768_aes256_gcm_hkdf_sha256)\nrecipient seed (Ed25519, self_enc derivation) = 42 x32\nrecipient x25519 public = {}\nrecipient ml-kem-768 public (1184) = {}\nkey wrapped = 00..1f\nephemeral x25519 public = {}\nnonce = {}\nlayout: ml_kem_ct [0..1088) | ephemeral x25519 [1088..1120) | nonce [1120..1132) | aead ct+tag [1132..1180)\nwrapped_dek (1180) = {}\nNOTE: the library has no deterministic entry point for this wrap; the bytes are a pinned capture, opened by the recipient secret.\n",
            hex::encode(dev.public().x25519),
            hex::encode(&dev.public().ml_kem_768[..]),
            hex::encode(w.ephemeral_x25519_public_key),
            hex::encode(w.nonce),
            hex::encode(&bytes),
        );
        std::fs::write(format!("{dir}/device_wrap_kat.txt"), txt).unwrap();
    }

    #[tokio::test]
    async fn the_device_key_grant_wrap_has_this_known_answer() {
        let (dev, key) = device_kat_inputs();
        let pinned = hex::decode(include_str!("vectors/device_wrap_kat.hex").trim()).unwrap();
        assert_eq!(pinned.len(), 1180);
        assert_eq!(
            encode_device_wrap(&decode_device_wrap(&pinned).unwrap()),
            pinned
        );
        let (r, _) = fresh().await;
        let name = KeyName {
            room: room(),
            minter: "m".into(),
            epoch: 1,
        };
        let Installed::New(h) = r
            .install_device_grant(&name, &pinned, &dev, 0)
            .await
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(*r.held_key(&h).unwrap(), key);
        let (a, _) = fresh().await;
        let (_, ha) = a.mint_granted(&room(), "x", 1, 0).await.unwrap();
        let g = a.grant_to_device(&ha, dev.public()).await.unwrap();
        assert_eq!(g.wrapped_dek.len(), DEVICE_WRAP_LEN);
        let mut short = pinned.clone();
        short.pop();
        assert_eq!(
            r.install_device_grant(&name, &short, &dev, 0)
                .await
                .unwrap_err(),
            RoomsError::MalformedGrant
        );
    }

    #[tokio::test]
    async fn a_key_with_no_grant_refuses_to_seal_until_granted_or_alone() {
        let (a, s) = fresh().await;
        let (_n, h) = a.mint(&room(), "alice", 1, 0).await.unwrap();
        let err = a.seal(&h, "alice", &KID, b"x", &aad()).unwrap_err();
        assert_eq!(err, RoomsError::NoWrapTarget);
        assert_eq!(err.token(), Some("write_author_has_no_wrap_target"));
        // A one-member room may write, explicitly.
        a.seal_alone(&h, "alice", &KID, b"x", &aad()).unwrap();
        // A grant makes the ordinary seal legal, and the count survives a reload.
        let (_, pk) = keypair();
        a.grant_to_room_key(&h, &pk.0).await.unwrap();
        a.seal(&h, "alice", &KID, b"x", &aad()).unwrap();
        let b = rooms_over(&s).await;
        let hb = b.keys_of(&room())[0].1;
        b.seal(&hb, "alice", &KID, b"x", &aad()).unwrap();
        // A device grant counts too.
        let (_, h2) = a.mint(&room(), "alice", 2, 0).await.unwrap();
        let dev = DeviceKemSecrets::from_seed(&[1; 32]).unwrap();
        a.grant_to_device(&h2, dev.public()).await.unwrap();
        a.seal(&h2, "alice", &KID, b"x", &aad()).unwrap();
    }

    #[tokio::test]
    async fn a_failed_grant_is_not_counted_and_an_installed_key_is_not_subject() {
        let (a, _) = fresh().await;
        let (b, _) = fresh().await;
        let (sk, pk) = keypair();
        let (name, h) = a.mint(&room(), "alice", 1, 0).await.unwrap();
        let w = a.grant_to_room_key(&h, &pk.0).await.unwrap().wrapped_dek;
        let Installed::New(hb) = install(&b, &name, &w, &sk).await else {
            panic!()
        };
        // Installed from someone else's grant: no zero-grant rule.
        b.seal(&hb, "alice", &KID, b"x", &aad()).unwrap();
        let (_, hz) = a.mint(&room(), "alice", 2, 0).await.unwrap();
        let bad = DeviceKemKeys {
            x25519: [9; 32],
            ml_kem_768: Box::new([0xff; 1184]),
        };
        assert!(a.grant_to_device(&hz, &bad).await.is_err());
        assert_eq!(
            a.seal(&hz, "alice", &KID, b"x", &aad()).unwrap_err(),
            RoomsError::NoWrapTarget,
            "a failed grant is not recorded"
        );
    }

    #[test]
    fn recipient_excluded_has_one_spelling_and_is_counted() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let a = rt.block_on(async { fresh().await.0 });
        assert_eq!(
            a.recipient_excluded("scope-key-7"),
            "hard_case:recipient_excluded:scope-key-7"
        );
        a.recipient_excluded("x");
        assert_eq!(a.excluded_count(), 2);
    }

    #[tokio::test]
    async fn a_writer_counts_its_own_epochs_and_seals_under_its_current_mint_without_a_handle() {
        let (a, _) = fresh().await;
        assert_eq!(a.next_epoch(&room(), "dev-a"), 1);
        let (n1, _) = a
            .mint_granted(&room(), "dev-a", a.next_epoch(&room(), "dev-a"), 0)
            .await
            .unwrap();
        // Another minter's epochs do not move this device's count.
        a.mint_granted(&room(), "dev-b", 9, 0).await.unwrap();
        assert_eq!(a.next_epoch(&room(), "dev-a"), 2);
        assert_eq!(a.current_key(&room(), "dev-a").unwrap().0, n1);
        let s1 = a
            .seal_current(&room(), "dev-a", "al", &KID, b"one", &aad())
            .unwrap();
        assert_eq!((s1.epoch, s1.minter.as_str()), (1, "dev-a"));
        // A removal: every key closes; the writer must mint before writing again.
        a.require_fresh_epoch(&room()).await.unwrap();
        assert!(a.current_key(&room(), "dev-a").is_none());
        assert_eq!(
            a.seal_current(&room(), "dev-a", "al", &KID, b"x", &aad())
                .unwrap_err(),
            RoomsError::EpochClosed
        );
        let (n2, _) = a
            .mint_granted(&room(), "dev-a", a.next_epoch(&room(), "dev-a"), 0)
            .await
            .unwrap();
        assert_eq!(n2.epoch, 2);
        let s2 = a
            .seal_current(&room(), "dev-a", "al", &KID, b"two", &aad())
            .unwrap();
        assert_eq!(s2.epoch, 2);
        // The old body still opens by its own name.
        assert!(matches!(
            a.open(&n1, "al", &KID, &s1.sealed, &aad()).unwrap(),
            OpenOutcome::Plain { .. }
        ));
        // No key for an unknown minter.
        assert_eq!(
            a.seal_current(&room(), "nobody", "al", &KID, b"x", &aad())
                .unwrap_err(),
            RoomsError::KeyNotHeld
        );
    }

    #[tokio::test]
    async fn keys_are_usable_after_a_restart_with_no_other_call() {
        let (a, s) = fresh().await;
        let (name, h) = a.mint_granted(&room(), "alice", 1, 0).await.unwrap();
        let sealed = a.seal(&h, "alice", &KID, b"before", &aad()).unwrap();
        drop(a);
        let b = rooms_over(&s).await;
        assert!(matches!(
            b.open(&name, "alice", &KID, &sealed.sealed, &aad())
                .unwrap(),
            OpenOutcome::Plain { .. }
        ));
    }

    #[tokio::test]
    async fn rooms_beyond_the_bound_load_on_demand() {
        let (a, s) = fresh().await;
        let r1 = RoomId("r1".into());
        let r2 = RoomId("r2".into());
        let (_, h1) = a.mint_granted(&r1, "alice", 1, 0).await.unwrap();
        let (n2, h2) = a.mint_granted(&r2, "alice", 1, 0).await.unwrap();
        let s2 = a.seal(&h2, "alice", &KID, b"two", &aad()).unwrap();
        let _ = h1;
        drop(a);
        let b = Rooms::open_store_bounded(s.clone(), 1).await.unwrap();
        assert_eq!(b.unloaded_rooms(), 1);
        assert_eq!(
            b.open(&n2, "alice", &KID, &s2.sealed, &aad()).unwrap(),
            OpenOutcome::Wait,
            "sync open sees only loaded rooms"
        );
        assert!(matches!(
            b.open_loaded(&n2, "alice", &KID, &s2.sealed, &aad())
                .await
                .unwrap(),
            OpenOutcome::Plain { .. }
        ));
    }

    fn hx(b: &[u8]) -> String {
        hex::encode(b)
    }

    /// PROVISIONAL-FREE known answers (final arrays). Also written to
    /// chat_body_kat.txt by the first run of `kat_file`.
    fn kat_text() -> String {
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let kid: [u8; 32] = std::array::from_fn(|i| 0x40 + i as u8);
        let room = RoomId("room-group-id-1".into());
        let (author, minter, epoch, family) =
            ("alice@example", "bob@example", 7u64, "chat-message");
        let nonce: [u8; 12] = std::array::from_fn(|i| 0xa0 + i as u8);
        let ad = cde::encode(&Value::Array(vec![
            t("CEG-chat-body/1"),
            t(&room.0),
            t(author),
            t(minter),
            Value::Uint(epoch),
            t(family),
        ]));
        let key_info = chat_key_info(&room, author, &kid);
        let ck = content_key(&seed, &room, author, &kid).unwrap();
        let sealed = seal_with_nonce(&seed, &room, author, &kid, &nonce, b"hello", &ad).unwrap();
        let sid: [u8; 32] = std::array::from_fn(|i| 0x80 + i as u8);
        let sinfo = stream_dek_info(&room, minter, epoch, &sid);
        let dek = hkdf(&seed, &sinfo).unwrap();
        format!(
            "CHAT BODY KAT (final arrays)\nepoch key = 00..1f\nroom group id = {:?}\nauthor = {author:?}\nkid = 40..5f\nnonce = {}\nplaintext = \"hello\"\nminter = {minter:?}\nepoch = {epoch}\nfamily id = {family:?}\nHKDF salt = empty\nkey info fn = rooms::keys::chat_key_info = cde::encode([\"CEG-chat-key/1\", room, author, kid])\nkey info = {}\ncontent key = {}\nAD fn = cde::encode([\"CEG-chat-body/1\", room, author, minter, epoch, family])\nAD = {}\nsealed = {}\n\nSTREAM DEK\nseed = 00..1f\nroom = {:?}\nminter = {minter:?}\nepoch = {epoch}\nstream id = 80..9f\ninfo fn = rooms::keys::stream_dek_info = cde::encode([\"CEG-stream-dek/1\", room, minter, epoch, stream_id])\ninfo = {}\ndek = {}\n",
            room.0, hx(&nonce), hx(&key_info), hx(&*ck), hx(&ad), hx(&sealed), room.0, hx(&sinfo), hx(&*dek)
        )
    }

    /// Known answer, final arrays (CEG-chat-key/1, CEG-chat-body/1).
    #[test]
    fn the_chat_body_suite_has_this_known_answer() {
        let k = kat_text();
        for want in [
            "key info = 846e4345472d636861742d6b65792f316f726f6f6d2d67726f75702d69642d316d616c696365406578616d706c6558204041424344454647 48494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
            "content key = dd36cded45e4b374048de7157321cf8a844e0e9fb697e4225dd6c735ee76173a",
            "AD = 866f4345472d636861742d626f64792f316f726f6f6d2d67726f75702d69642d316d616c696365406578616d706c656b626f62406578616d706c65076c636861742d6d657373616765",
            "sealed = a0a1a2a3a4a5a6a7a8a9aaabfc7c7304890c799dc7add76196d467bdcedf10c8f2",
        ] {
            let want = want.replace(' ', "");
            assert!(k.replace(' ', "").contains(&want), "missing {want}");
        }
    }

    /// Known answer, final arrays (CEG-stream-dek/1).
    #[test]
    fn the_stream_dek_has_this_known_answer() {
        let k = kat_text();
        for want in [
            "info = 85704345472d73747265616d2d64656b2f316f726f6f6d2d67726f75702d69642d316b626f62406578616d706c65075820808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
            "dek = c7d62b54ba07d5d065dc2bf81e07de679bd3edc64f1edc278801475765b66c6d",
        ] {
            assert!(k.contains(want), "missing {want}");
        }
    }

    #[test]
    fn kat_file() {
        let p = "/tmp/claude-1000/-home-emoore-CIRISEdge/5aada876-b698-4ddb-b67b-6f4aba443cf2/scratchpad/s47r/chat_body_kat.txt";
        let _ = std::fs::write(p, kat_text());
    }

    // ─── Verify's independent chat-body known answers (CC 3.1.3.2) ───

    const CHAT_BODY_V1: &str = include_str!("vectors/chat_body_v1.json");

    fn jhex(j: &serde_json::Value) -> Vec<u8> {
        hex::decode(j.as_str().unwrap()).unwrap()
    }

    fn jarr<const N: usize>(j: &serde_json::Value) -> [u8; N] {
        jhex(j).try_into().unwrap()
    }

    fn chat_doc() -> serde_json::Value {
        serde_json::from_str(CHAT_BODY_V1).unwrap()
    }

    /// Seal under edge's own code from one case's inputs, checking each
    /// intermediate against the case.
    fn check_case_with_edges_code(c: &serde_json::Value) {
        let id = c["id"].as_str().unwrap();
        let room = RoomId(c["room"].as_str().unwrap().to_owned());
        let (author, minter, family) = (
            c["author"].as_str().unwrap(),
            c["minter"].as_str().unwrap(),
            c["family"].as_str().unwrap(),
        );
        let epoch = c["epoch"].as_u64().unwrap();
        let rk: [u8; 32] = jarr(&c["room_key_hex"]);
        let kid: [u8; 32] = jarr(&c["kid_hex"]);
        let nonce: [u8; 12] = jarr(&c["nonce_hex"]);
        let pt = jhex(&c["plaintext_hex"]);
        assert_eq!(
            chat_key_info(&room, author, &kid),
            jhex(&c["key_info_hex"]),
            "{id}: key info"
        );
        assert_eq!(
            content_key(&rk, &room, author, &kid).unwrap().to_vec(),
            jhex(&c["content_key_hex"]),
            "{id}: content key"
        );
        let aad = crate::mesh::wire::rooms::chat_aad(&room, author, minter, epoch, family);
        assert_eq!(aad, jhex(&c["aad_hex"]), "{id}: aad");
        let sealed = seal_with_nonce(&rk, &room, author, &kid, &nonce, &pt, &aad).unwrap();
        assert_eq!(sealed, jhex(&c["sealed_hex"]), "{id}: sealed");
        assert_eq!(
            open_chat(&rk, &room, author, &kid, &aad, &sealed),
            Some(pt),
            "{id}: opens"
        );
    }

    /// AES-256-GCM open of `nonce ‖ ct` under the content key; `None` on any failure.
    fn open_chat(
        rk: &[u8; 32],
        room: &RoomId,
        author: &str,
        kid: &[u8; 32],
        aad: &[u8],
        sealed: &[u8],
    ) -> Option<Vec<u8>> {
        if sealed.len() < 12 {
            return None;
        }
        let k = content_key(rk, room, author, kid).ok()?;
        let nonce: [u8; 12] = sealed[..12].try_into().ok()?;
        ciris_crypto::aes_gcm::decrypt_aad(&k, &nonce, aad, &sealed[12..]).ok()
    }

    #[test]
    fn the_vendored_chat_body_vectors_are_verifys_v23_11_0_file() {
        use sha2::{Digest, Sha256};
        assert_eq!(
            hex::encode(Sha256::digest(CHAT_BODY_V1.as_bytes())),
            "9e40e084054fae8bc5f8adcfee26a32151329bfa75499db2443125daf12e53da"
        );
    }

    #[test]
    fn edges_v47_chat_body_answer_is_verifys_edge_v47_case() {
        let doc = chat_doc();
        let c = doc["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "edge_v47")
            .expect("edge_v47");
        // The case's inputs are `kat_text`'s inputs.
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let kid: [u8; 32] = std::array::from_fn(|i| 0x40 + i as u8);
        let nonce: [u8; 12] = std::array::from_fn(|i| 0xa0 + i as u8);
        assert_eq!(jarr::<32>(&c["room_key_hex"]), seed);
        assert_eq!(jarr::<32>(&c["kid_hex"]), kid);
        assert_eq!(jarr::<12>(&c["nonce_hex"]), nonce);
        assert_eq!(jhex(&c["plaintext_hex"]), b"hello");
        assert_eq!(
            (
                c["room"].as_str(),
                c["author"].as_str(),
                c["minter"].as_str()
            ),
            (
                Some("room-group-id-1"),
                Some("alice@example"),
                Some("bob@example")
            )
        );
        assert_eq!(
            (c["epoch"].as_u64(), c["family"].as_str()),
            (Some(7), Some("chat-message"))
        );
        check_case_with_edges_code(c);
        // And edge's own text form agrees with the same file.
        let k = kat_text();
        for key in ["key_info_hex", "content_key_hex", "aad_hex", "sealed_hex"] {
            assert!(k.contains(c[key].as_str().unwrap()), "{key}");
        }
    }

    #[test]
    fn every_published_chat_body_case_seals_and_opens_with_edges_code() {
        let doc = chat_doc();
        let cases = doc["cases"].as_array().unwrap();
        let ids: Vec<&str> = cases.iter().map(|c| c["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["edge_v47", "group_and_identity_refs", "large_epoch"]);
        assert!(cases[2]["epoch"].as_u64().unwrap() > u64::from(u32::MAX));
        for c in cases {
            check_case_with_edges_code(c);
        }
    }

    #[test]
    fn every_published_chat_body_refusal_does_not_open() {
        let doc = chat_doc();
        let cases = doc["cases"].as_array().unwrap();
        let refusals = doc["refusals"].as_array().unwrap();
        let ids: Vec<&str> = refusals.iter().map(|r| r["id"].as_str().unwrap()).collect();
        assert_eq!(
            ids,
            [
                "other_family",
                "other_epoch",
                "other_minter",
                "other_author",
                "other_kid",
                "other_room_key",
                "tag_flipped",
                "truncated"
            ]
        );
        for r in refusals {
            let id = r["id"].as_str().unwrap();
            let mut c = cases.iter().find(|c| c["id"] == r["base"]).unwrap().clone();
            for (k, v) in r.as_object().unwrap() {
                if k != "id" && k != "base" {
                    c[k.as_str()] = v.clone();
                }
            }
            let room = RoomId(c["room"].as_str().unwrap().to_owned());
            let author = c["author"].as_str().unwrap();
            let aad = crate::mesh::wire::rooms::chat_aad(
                &room,
                author,
                c["minter"].as_str().unwrap(),
                c["epoch"].as_u64().unwrap(),
                c["family"].as_str().unwrap(),
            );
            let opened = open_chat(
                &jarr(&c["room_key_hex"]),
                &room,
                author,
                &jarr(&c["kid_hex"]),
                &aad,
                &jhex(&c["sealed_hex"]),
            );
            assert!(opened.is_none(), "{id} must not open");
        }
    }
}
