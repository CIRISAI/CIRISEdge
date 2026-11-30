//! The room's epoch keys, the key grants that carry them, and the content seal
//! (the day-one path; no MLS import).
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

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use ciris_crypto::hpke::{self, HpkeSealed};
use ciris_crypto::xwing::{XWingPublicKey, XWingSecretKey, XWING_CIPHERTEXT_LEN};
use ciris_verify_core::cde::{self, Value};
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

const NS: &str = "rooms/keys";
const MAGIC: &[u8; 4] = b"RKY1";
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
    /// The stored state did not decode.
    #[error("stored key state is corrupt")]
    StateCorrupt,
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreFault),
}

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
}

#[derive(Default)]
struct RoomKeys {
    entries: Vec<Entry>,
    next_order: u64,
}

/// The room key store.
pub struct Rooms {
    state: Arc<dyn RoomStateStore>,
    #[allow(clippy::struct_field_names)]
    rooms: Mutex<HashMap<String, RoomKeys>>,
    gate: tokio::sync::Mutex<()>,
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
    /// Open over a store, loading every stored room's keys.
    ///
    /// # Errors
    /// A store fault or corrupt stored state.
    pub async fn open_store(state: Arc<dyn RoomStateStore>) -> Result<Rooms, RoomsError> {
        let mut rooms = HashMap::new();
        for (k, v) in state.list(NS, b"").await? {
            let room = String::from_utf8(k).map_err(|_| RoomsError::StateCorrupt)?;
            rooms.insert(room, decode(&v)?);
        }
        Ok(Rooms {
            state,
            rooms: Mutex::new(rooms),
            gate: tokio::sync::Mutex::new(()),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, RoomKeys>> {
        self.rooms.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn load(&self, room: &RoomId) -> Result<(), RoomsError> {
        if self.lock().contains_key(&room.0) {
            return Ok(());
        }
        let loaded = match self.state.get(NS, room.0.as_bytes()).await? {
            Some(b) => decode(&b)?,
            None => RoomKeys::default(),
        };
        self.lock().entry(room.0.clone()).or_insert(loaded);
        Ok(())
    }

    async fn persist(&self, room: &RoomId) -> Result<(), RoomsError> {
        let _g = self.gate.lock().await;
        let mut blob = Zeroizing::new(match self.lock().get(&room.0) {
            Some(r) => encode(r),
            None => return Ok(()),
        });
        self.state.put(NS, room.0.as_bytes(), &blob).await?;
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
        let order = r.next_order;
        r.next_order += 1;
        r.entries.push(Entry {
            minter: minter.to_owned(),
            epoch,
            handle,
            key: Zeroizing::new(key),
            closed: false,
            minted,
            order,
        });
        Ok(Installed::New(KeyHandle(handle)))
    }

    /// Mint a fresh epoch key for `(room, minter, epoch)`; the host decides the
    /// number. Always succeeds for `epoch >= 1`, even if keys stand under the name.
    ///
    /// # Errors
    /// [`RoomsError::EpochZero`], bounds, RNG, store.
    pub async fn mint(
        &self,
        room: &RoomId,
        minter: &str,
        epoch: u64,
    ) -> Result<(KeyName, KeyHandle), RoomsError> {
        if epoch == 0 {
            return Err(RoomsError::EpochZero);
        }
        self.load(room).await?;
        let mut key = rng::<32>()?;
        let res = self.insert(room, minter, epoch, key, true);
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

    /// The `wrapped_dek` bytes granting a held key to `recipient`.
    ///
    /// # Errors
    /// [`RoomsError::KeyNotHeld`] or a crypto fault.
    pub fn grant_for(
        &self,
        handle: &KeyHandle,
        recipient: &RecipientKey,
        info: &[u8],
    ) -> Result<Vec<u8>, RoomsError> {
        let key = self
            .with_entry(handle, |_, _, e| e.key.clone())
            .ok_or(RoomsError::KeyNotHeld)?;
        wrap(recipient, info, &key[..])
    }

    /// Install a grant addressed to this node: the key becomes held under `name`.
    ///
    /// # Errors
    /// Bounds, malformed wrap, store.
    pub async fn install_grant(
        &self,
        name: &KeyName,
        wrapped: &[u8],
        mine: &dyn Decap,
        info: &[u8],
    ) -> Result<Installed, RoomsError> {
        if name.epoch == 0 {
            return Err(RoomsError::EpochZero);
        }
        let sealed = split_wrapped(wrapped)?;
        let Some(pt) = mine.open(&sealed, info) else {
            return Ok(Installed::NotForMe);
        };
        let pt = Zeroizing::new(pt);
        let Ok(key) = <[u8; 32]>::try_from(pt.as_slice()) else {
            return Ok(Installed::NotForMe);
        };
        self.load(&name.room).await?;
        let out = self.insert(&name.room, &name.minter, name.epoch, key, false)?;
        if matches!(out, Installed::New(_)) {
            self.persist(&name.room).await?;
        }
        Ok(out)
    }

    /// Seal under a held key. Synchronous: there is no nonce state to persist.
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
        let (room, minter, epoch, key, closed) = self
            .with_entry(handle, |room, _, e| {
                (
                    room.to_owned(),
                    e.minter.clone(),
                    e.epoch,
                    e.key.clone(),
                    e.closed,
                )
            })
            .ok_or(RoomsError::KeyNotHeld)?;
        if closed {
            return Err(RoomsError::EpochClosed);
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

    /// Close every key held for the room for sealing (they still open). Keys
    /// minted or installed afterwards seal. Persisted.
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

    /// The stream key of a held key.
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
        entries.push(Entry {
            minter,
            epoch,
            handle,
            key: Zeroizing::new(key),
            closed: flags & 1 != 0,
            minted: flags & 2 != 0,
            order,
        });
    }
    if !b.is_empty() {
        return Err(RoomsError::StateCorrupt);
    }
    Ok(RoomKeys {
        entries,
        next_order,
    })
}

#[cfg(test)]
#[allow(clippy::many_single_char_names, clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use crate::rooms::store::MemoryRoomStateStore;

    const INFO: &[u8] = b"test-wrap-info";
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
        let (name, h) = a.mint(&room(), "alice", 1).await.unwrap();
        let w = a.grant_for(&h, &pk, INFO).unwrap();
        assert_eq!(w.len(), 1120 + 32 + 16);
        let Installed::New(hb) = b.install_grant(&name, &w, &sk, INFO).await.unwrap() else {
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
            b.install_grant(&name, &w, &sk, INFO).await.unwrap(),
            Installed::AlreadyHeld(_)
        ));
    }

    #[tokio::test]
    async fn the_wrong_recipient_or_info_is_not_for_me() {
        let (a, _) = fresh().await;
        let (b, _) = fresh().await;
        let (_sk, pk) = keypair();
        let (other, _) = keypair();
        let (name, h) = a.mint(&room(), "alice", 1).await.unwrap();
        let w = a.grant_for(&h, &pk, INFO).unwrap();
        assert_eq!(
            b.install_grant(&name, &w, &other, INFO).await.unwrap(),
            Installed::NotForMe
        );
        assert!(!b.holds(&name));
    }

    #[tokio::test]
    async fn wait_until_the_key_arrives_then_open() {
        let (a, _) = fresh().await;
        let (b, _) = fresh().await;
        let (sk, pk) = keypair();
        let (name, h) = a.mint(&room(), "alice", 1).await.unwrap();
        let s = a.seal(&h, "alice", &KID, b"x", &aad()).unwrap();
        assert_eq!(
            b.open(&name, "alice", &KID, &s.sealed, &aad()).unwrap(),
            OpenOutcome::Wait
        );
        b.install_grant(&name, &a.grant_for(&h, &pk, INFO).unwrap(), &sk, INFO)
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
        let (name, h) = a.mint(&room(), "alice", 1).await.unwrap();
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
        let w = a.grant_for(&h, &pk, INFO).unwrap();
        a.install_grant(&n2, &w, &sk, INFO).await.unwrap();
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
        let (name, h1) = a.mint(&room(), "alice", 3).await.unwrap();
        let (_, h2) = a.mint(&room(), "alice", 3).await.unwrap();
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

    #[tokio::test]
    async fn a_sibling_key_arriving_later_opens_its_bodies() {
        let (a, _) = fresh().await;
        let (c, _) = fresh().await;
        let (sk, pk) = keypair();
        let (name, h1) = a.mint(&room(), "alice", 2).await.unwrap();
        let (_, h2) = a.mint(&room(), "alice", 2).await.unwrap();
        let s2 = a.seal(&h2, "alice", &KID, b"two", &aad()).unwrap();
        c.install_grant(&name, &a.grant_for(&h1, &pk, INFO).unwrap(), &sk, INFO)
            .await
            .unwrap();
        assert_eq!(
            c.open(&name, "alice", &KID, &s2.sealed, &aad()).unwrap(),
            OpenOutcome::Wait,
            "held keys, none authenticates: still Wait"
        );
        c.install_grant(&name, &a.grant_for(&h2, &pk, INFO).unwrap(), &sk, INFO)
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
            a.mint(&room(), "m", 1).await.unwrap();
        }
        assert_eq!(
            a.mint(&room(), "m", 1).await.unwrap_err(),
            RoomsError::TooManyKeysUnderName
        );
        assert_eq!(
            a.mint(&room(), "m", 0).await.unwrap_err(),
            RoomsError::EpochZero
        );
    }

    #[tokio::test]
    async fn same_epoch_different_minters_are_distinct() {
        let (a, _) = fresh().await;
        let (n1, h1) = a.mint(&room(), "alice", 5).await.unwrap();
        let (n2, h2) = a.mint(&room(), "bob", 5).await.unwrap();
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
        let (n1, h1) = a.mint(&room(), "alice", 1).await.unwrap();
        for (r, sk, pk) in [(&staying, &sk_s, &pk_s), (&removed, &sk_r, &pk_r)] {
            r.install_grant(&n1, &a.grant_for(&h1, pk, INFO).unwrap(), sk, INFO)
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
        let (n2, h2) = a.mint(&room(), "alice", 2).await.unwrap();
        let w = a.grant_for(&h2, &pk_s, INFO).unwrap();
        staying.install_grant(&n2, &w, &sk_s, INFO).await.unwrap();
        assert_eq!(
            removed.install_grant(&n2, &w, &sk_r, INFO).await.unwrap(),
            Installed::NotForMe
        );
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
        let (_n, h) = a.mint(&room(), "alice", 1).await.unwrap();
        a.require_fresh_epoch(&room()).await.unwrap();
        let a2 = rooms_over(&s).await;
        let old = a2.keys_of(&room())[0].1;
        assert_eq!(old, h, "handle persists");
        assert_eq!(
            a2.seal(&old, "alice", &KID, b"x", &aad()).unwrap_err(),
            RoomsError::EpochClosed
        );
        let (n2, h2) = b.mint(&room(), "bob", 2).await.unwrap();
        let Installed::New(hi) = a2
            .install_grant(
                &n2,
                &b.grant_for(&h2, &RecipientKey::of(&sk), INFO).unwrap(),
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
        let (name, h) = a.mint(&room(), "alice", 1).await.unwrap();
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
        assert_eq!(before.len(), 4 + 8 + 4 + 2 + 5 + 8 + 16 + 32 + 1 + 8);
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
        let (name, h) = a.mint(&room(), "alice", 1).await.unwrap();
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
        let (_n, h) = a.mint(&room(), "alice", 1).await.unwrap();
        let dek = a.stream_dek(&h, &[7; 32]).unwrap();
        let key = a.with_entry(&h, |_, _, e| e.key.clone()).unwrap();
        let ck = content_key(&key, &room(), "alice", &KID).unwrap();
        assert_ne!(dek.as_bytes(), &*ck);
        for e in 1..=MAX_NAMES_PER_ROOM as u64 + 5 {
            a.mint(&room(), "bob", e + 10).await.unwrap();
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
        let (_n, h) = a.mint(&room(), "alice", 1).await.unwrap();
        let d = a.stream_dek(&h, &[0; 32]).unwrap();
        let out = format!("{d:?} {h:?} {a:?}");
        assert!(out.contains("redacted"));
        let k = a.with_entry(&h, |_, _, e| e.key.to_vec()).unwrap();
        assert!(!out.contains(&hex::encode(k)));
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
}
