//! The room-key store, connected for the runtime and the host.
//!
//! [`RoomsWire`] holds the [`Rooms`] key store and the small bounded state the
//! runtime needs around it: the removal debounce, the archive windows, and the
//! counters. Edge builds NO row: a chat body is sealed here and the sealed bytes
//! (with the `{epoch, minter}` that name the key) go to the host, which hands
//! them to the storage engine's row producer. On receipt the host reads the
//! sealed bytes and the named `{epoch, minter}` from the row and asks
//! [`RoomsWire::open_body`]. Wraps (`wrapped_dek`, `wrap_algorithm`) leave the
//! same way, as [`GrantOut`] values.
//!
//! Time is always an input: every call that needs it takes `now_ms`.
//!
//! # RUNTIME HOOKUP
//!
//! The integrator wires this file; nothing here edits `node.rs` or `peer.rs`.
//!
//! * `MeshConfig` gains `room_state: Arc<dyn crate::rooms::store::RoomStateStore>`
//!   and `rooms: RoomsWireConfig`. The state store is the storage engine's sealed
//!   key-value door: the adapter (beside `store_port/persist.rs`) implements
//!   `RoomStateStore` over it (the engine's `open_mls_state` opener and the
//!   key-value `get`, `put`, `delete`, `scan`), so room keys at rest are sealed
//!   under the engine's one key root. Edge seals nothing itself. There is no
//!   `StorePort` verb for it.
//! * `Mesh::start` calls `RoomsWire::open(cfg.room_state.clone(), me, cfg.rooms)`
//!   once (it loads every stored room's keys) and keeps the result in `Shared`.
//! * `MeshHandle` gains `rooms(&self) -> &RoomsWire` (or one thin method per call
//!   below). The host reaches `mint_for_recipients`, `grant_current_to`,
//!   `install_room_grant`, `install_device_grant`, `seal_body`, `open_body`,
//!   `note_removal` and `set_archive_window` through it.
//! * The runtime's existing periodic tick (the one that feeds `DialEvent::Tick`,
//!   `node.rs` near the dialler tick) also calls
//!   `rooms.on_tick(now_ms)` (on the host's clock, which counts the time asleep) and forwards each returned
//!   [`RoomsOut`] to the host's event stream: `MintDue` (the host mints,
//!   grants the remaining recipients) and `Expired` (telemetry).
//! * The host calls `note_removal(room, now_ms)` when a member is removed, resigns
//!   or a device is revoked. That closes every key held for the room at once (a
//!   write waits, as `EpochClosed`), and one `MintDue` follows after
//!   [`RoomsWireConfig::coalesce_ms`] (2 s), however many removals fell inside the
//!   window. No rotation is ever triggered by a join.
//! * Store-port verbs used: none. The only external trait is `RoomStateStore`.
//! * The host re-supplies each room's archive window at start
//!   (`set_archive_window`); it is not persisted here.
//! * The same tick calls `rooms.voice_pass(store, now_ms, changed)`, with
//!   whether the store changed since the last tick (CIRISEdge#1085, see
//!   [`voice`]). A [`RoomsOut::VoiceKeyGrants`] it returns goes to the host,
//!   which writes each grant as a `key_grant:epoch:v1` row in the room, signed
//!   under its room key, addressed to the event's key. Store-port verbs used
//!   by the pass: `node_member`, `room_voices`, `epoch_grants_to`.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};

use ciris_crypto::xwing::XWingSecretKey;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::room::RoomSealed;

use crate::rooms::keys::{
    DeviceKemKeys, DeviceKemSecrets, Grant, Installed, KeyHandle, KeyName, OpenOutcome, RoomId,
    Rooms, RoomsError,
};
use crate::rooms::store::RoomStateStore;
use crate::store_port::RowId;

#[path = "rooms_voice.rs"]
pub mod voice;

/// The coalescing window for removals, in ms.
pub const COALESCE_MS: u64 = 2_000;

/// The runtime's limits.
#[derive(Debug, Clone, Copy)]
pub struct RoomsWireConfig {
    /// A burst of removals inside this window makes ONE mint due.
    pub coalesce_ms: u64,
    /// The least time between two expiry sweeps of one room.
    pub expire_every_ms: u64,
    /// Rooms swept per tick.
    pub expire_rooms_per_tick: usize,
    /// Rooms with a removal pending at once; past it the mint is due at once.
    pub max_pending: usize,
    /// Rooms with an archive window.
    pub max_archive_rooms: usize,
    /// **The voice grant, on or off (default OFF).** When on, the rooms tick
    /// runs [`RoomsWire::voice_pass`]: after a store change it reads the feed
    /// and grants a voice's new key the epochs this device minted
    /// ([`RoomsOut::VoiceKeyGrants`], CIRISEdge#1085). A host that writes its
    /// own key grants (wrapping with `Rooms::grant_to_room_key` over persist's
    /// `key_grants::unreached`) leaves it off: then the pass reads nothing,
    /// emits nothing and counts nothing, and no grant is held pending.
    /// [`RoomsWire::install_voice_grants`] works either way.
    pub voice_grants: bool,
    /// The voice grant: rooms read per pass.
    pub voice_rooms_per_pass: usize,
    /// The voice grant: grants made per pass.
    pub voice_grants_per_pass: usize,
    /// The voice grant: the backstop, every room this device minted in is
    /// read again this often (bounded per pass like any other read).
    pub voice_sweep_ms: u64,
    /// The voice grant: feed items read per page.
    pub voice_feed_page: usize,
    /// The voice grant: feed pages read per pass.
    pub voice_feed_pages_per_pass: usize,
    /// The voice grant: how long a grant made counts as held while its row
    /// is written; the room is read again after it.
    pub voice_pending_ms: u64,
    /// The voice grant: grants pending at once.
    pub max_voice_pending: usize,
    /// The voice grant: settled keys remembered (cleared when full).
    pub max_voice_settled: usize,
}

impl Default for RoomsWireConfig {
    fn default() -> Self {
        Self {
            coalesce_ms: COALESCE_MS,
            expire_every_ms: 60_000,
            expire_rooms_per_tick: 16,
            max_pending: 4_096,
            max_archive_rooms: 4_096,
            voice_grants: false,
            voice_rooms_per_pass: 16,
            voice_grants_per_pass: 256,
            voice_sweep_ms: 600_000,
            voice_feed_page: 512,
            voice_feed_pages_per_pass: 4,
            voice_pending_ms: 60_000,
            max_voice_pending: 16_384,
            max_voice_settled: 65_536,
        }
    }
}

/// Who a key is granted to. A grant is addressed to the recipient's VOICE
/// and wrapped to one KEY of it (CC rc23 3.3.2, 4.4.3.16): `voice` is the
/// row's `sub`, `id` its `recipient_key`, and `roster` the head of the
/// voice's key roster that seats the key, which the row cites.
#[derive(Clone)]
pub enum Recipient {
    /// A room key (a private room's seat): the X-Wing public key, 1,216 bytes.
    RoomKey {
        /// The key's identity reference (`recipient_key`; named on an
        /// exclusion).
        id: String,
        /// The voice the key is of (`sub`): a private room's seated voice,
        /// named by its first key.
        voice: String,
        /// The heads of the voice's key roster the grant cites (persist's
        /// `WrapTo::roster_heads`; the voice's own first record while
        /// nothing has been added).
        roster: Vec<RowId>,
        /// The room key's X-Wing public key.
        key: Box<[u8; 1216]>,
    },
    /// A device's content-KEM keys (an identity room).
    Device {
        /// The device key's identity reference (`recipient_key`).
        id: String,
        /// The person the device is of (`sub`).
        voice: String,
        /// The heads of the person's self roster the grant cites.
        roster: Vec<RowId>,
        /// The device's content-KEM public keys.
        keys: DeviceKemKeys,
    },
}

impl Recipient {
    fn id(&self) -> &str {
        match self {
            Self::RoomKey { id, .. } | Self::Device { id, .. } => id,
        }
    }

    fn voice(&self) -> &str {
        match self {
            Self::RoomKey { voice, .. } | Self::Device { voice, .. } => voice,
        }
    }

    fn roster(&self) -> Vec<RowId> {
        match self {
            Self::RoomKey { roster, .. } | Self::Device { roster, .. } => roster.clone(),
        }
    }
}

impl std::fmt::Debug for Recipient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recipient")
            .field("id", &self.id())
            .finish_non_exhaustive()
    }
}

/// One grant for the host's row producer: one `key_grant:epoch:v1` row,
/// addressed to `voice`, wrapped to `recipient`, citing `roster` and
/// `signer_roster` (the exact producer call is on
/// [`RoomsOut::VoiceKeyGrants`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantOut {
    /// The key the wrap is made to (`GrantTo::key`, the row's
    /// `recipient_key`).
    pub recipient: String,
    /// The voice the grant is addressed to (`GrantTo::voice`, the row's
    /// `sub`).
    pub voice: String,
    /// The heads of the voice's key roster the grant cites (`GrantTo::roster`,
    /// under `refs.also.cites`).
    pub roster: Vec<RowId>,
    /// The heads of the SIGNER's own voice key roster: the roster that
    /// seats the room key this device signs with (persist's
    /// `key_grant_signed` `signer_roster`, cited beside `roster`). A grant
    /// concludes only when its signing key is placed in the signer's voice,
    /// so a device whose room key is not its voice's first key must cite
    /// them. Empty where the signing key is its voice's first key.
    pub signer_roster: Vec<RowId>,
    /// The key the grant carries.
    pub name: KeyName,
    /// The `wrap_algorithm` string and `wrapped_dek` bytes.
    pub grant: Grant,
}

/// What a mint or a grant round produced.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GrantRound {
    /// The grants made, in the recipients' order.
    pub grants: Vec<GrantOut>,
    /// `hard_case:recipient_excluded:<id>` for each recipient that could not be
    /// wrapped to. The write goes on for the others.
    pub excluded: Vec<String>,
}

/// A sealed body, with the names the row must carry so a reader finds the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBody {
    /// The key's epoch.
    pub epoch: u64,
    /// The key's minter.
    pub minter: String,
    /// `nonce(12) || ciphertext || tag`.
    pub sealed: Vec<u8>,
}

/// What the runtime tells the host on a tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoomsOut {
    /// The removal window ended: mint this device's next key for the room and
    /// grant it to the remaining recipients. Until then a write is refused as
    /// `EpochClosed`.
    MintDue {
        /// The room.
        room: RoomId,
    },
    /// Past-epoch keys were deleted after the room's archive window.
    Expired {
        /// The room.
        room: RoomId,
        /// How many keys were deleted.
        removed: usize,
    },
    /// A seated voice's key is owed epochs this device minted that the
    /// voice's other keys hold (a member's new device, CC 4.4.3.16;
    /// CIRISEdge#1085).
    ///
    /// **Host contract (host-signed; CC rc23 3.3.2).** Edge holds no room key,
    /// so it writes no row. For each `g` in `grants` (and in every
    /// [`GrantRound`] of `mint_for_recipients` / `grant_current_to`) the host
    /// writes ONE `key_grant:epoch:v1` row in `room`, ADDRESSED TO THE VOICE
    /// and wrapped to one key of it, signed under THIS device's room key in
    /// that room (`kid` the room key, `iss` this device's voice), with
    /// persist's producer (v62.8):
    ///
    /// ```text
    /// ask::produce::key_grant_signed(
    ///     &room_key_pen,                  // kid: this device's room key; iss: its voice
    ///     &g.signer_roster,               // the heads of the roster seating the signing key
    ///     &GrantTo {
    ///         voice: &g.voice,            // the row's `sub` (== `voice`)
    ///         key: &g.recipient,          // `recipient_key` (== `key`)
    ///         roster: &heads,             // g.roster as persist RowIds: the heads cited
    ///     },
    ///     &GrantAxis::Epoch { community: &room.0, minter: &g.name.minter, epoch: g.name.epoch },
    ///     &GrantAt::PrivateRoom {
    ///         kind: GroupKind::Community, // Family for a family's room
    ///         id: &room.0,
    ///         head: &roster_head,         // a room roster head the RECIPIENT voice is seated at
    ///         further_heads: &others,     // empty where that head seats this device's voice too; else the other heads
    ///         voice: &voice_head,         // the head of this device's voice's key roster
    ///     },
    ///     g.grant.algorithm,              // "xwing_hpke_aes256_gcm_hkdf_sha256"
    ///     &g.grant.wrapped_dek,
    ///     now_ms,
    /// )
    /// ```
    ///
    /// then signs the draft and puts the statement. A grant made with
    /// `key_grant` (no `signer_roster`) concludes only when the signing key
    /// is its voice's first key; one signed by a voice's added room key that
    /// does not cite `g.signer_roster` concludes nothing. Edge holds each grant as
    /// pending for `voice_pending_ms`; one whose row is still not held after
    /// it is counted `rooms_voice_grant_unwritten` and made again. An event
    /// the host's queue cannot take is counted per grant,
    /// `mesh_rooms_voice_grants_dropped`, and is made again the same way.
    VoiceKeyGrants {
        /// The room.
        room: RoomId,
        /// The voice the key is of.
        voice: String,
        /// The key granted to (an identity reference).
        key: String,
        /// The grants, one per epoch.
        grants: Vec<GrantOut>,
        /// Epochs the voice holds that are held here past the archive
        /// window: not granted.
        past_window: u64,
        /// Epochs this device minted that are deleted after the window.
        expired: u64,
    },
}

#[derive(Default)]
struct Wire {
    /// Room -> the time its mint is due (first removal + the coalescing window).
    pending: BTreeMap<String, u64>,
    /// Room -> archive window in ms (`None` retains for ever).
    archive: BTreeMap<String, Option<u64>>,
    /// Room -> time of its last expiry sweep.
    swept: HashMap<String, u64>,
    /// Round-robin cursor over `archive`.
    cursor: Option<String>,
    counts: BTreeMap<&'static str, u64>,
    /// The voice grant's state.
    voice: voice::VoiceState,
}

impl Wire {
    fn bump(&mut self, k: &'static str) {
        let n = self.counts.entry(k).or_insert(0);
        *n = n.saturating_add(1);
    }
}

/// The room-key store as the runtime holds it. This device's identity reference
/// is the minter of every key it mints.
pub struct RoomsWire {
    rooms: Rooms,
    /// The sealed key-value door the keys live behind; the voice grant keeps
    /// its feed cursor there.
    state: Arc<dyn RoomStateStore>,
    me: String,
    cfg: RoomsWireConfig,
    wire: Mutex<Wire>,
}

impl std::fmt::Debug for RoomsWire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoomsWire").finish_non_exhaustive()
    }
}

/// The additional authenticated data of a chat body, built by the HOST as the
/// specification fixes it: `cde(["CEG-chat-body/1", room group id, author, minter,
/// epoch, family id])`. Provided here so the host and the known answer share one
/// encoder.
#[must_use]
pub fn chat_aad(room: &RoomId, author: &str, minter: &str, epoch: u64, family: &str) -> Vec<u8> {
    let t = |s: &str| Value::Text(s.to_owned());
    cde::encode(&Value::Array(vec![
        t("CEG-chat-body/1"),
        t(&room.0),
        t(author),
        t(minter),
        Value::Uint(epoch),
        t(family),
    ]))
}

impl RoomsWire {
    /// Open over the engine's sealed key-value door (as a [`RoomStateStore`]),
    /// loading every stored room's keys. `me` is this device's identity
    /// reference: the minter of its keys.
    ///
    /// # Errors
    /// A store fault. A room whose record does not read is named by
    /// [`Rooms::unread_rooms`] and stops nothing.
    pub async fn open(
        state: Arc<dyn RoomStateStore>,
        me: impl Into<String>,
        cfg: RoomsWireConfig,
    ) -> Result<Self, RoomsError> {
        Ok(Self {
            rooms: Rooms::open_store(Arc::clone(&state)).await?,
            state,
            me: me.into(),
            cfg,
            wire: Mutex::new(Wire::default()),
        })
    }

    /// The key store itself, for the functions this wire does not wrap (a chunked
    /// file's stream key).
    #[must_use]
    pub fn store(&self) -> &Rooms {
        &self.rooms
    }

    fn w(&self) -> std::sync::MutexGuard<'_, Wire> {
        self.wire.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The counters, for telemetry (names only, no identities).
    #[must_use]
    pub fn counts(&self) -> BTreeMap<&'static str, u64> {
        let mut counts = self.w().counts.clone();
        let unread = self.rooms.unread_rooms().len();
        if unread > 0 {
            counts.insert("rooms_keys_unread", unread as u64);
        }
        counts
    }

    async fn round(
        &self,
        name: &KeyName,
        handle: &KeyHandle,
        recipients: &[Recipient],
        signer_roster: &[RowId],
        now_ms: u64,
    ) -> GrantRound {
        let mut out = GrantRound::default();
        for r in recipients {
            let made = match r {
                Recipient::RoomKey { key, .. } => self.rooms.grant_to_room_key(handle, key).await,
                Recipient::Device { keys, .. } => self.rooms.grant_to_device(handle, keys).await,
            };
            if let Ok(grant) = made {
                // The voice pass (when on) reads this key as reached while
                // its row is written, and grants it nothing twice.
                if self.cfg.voice_grants {
                    self.w().voice.note_granted(name, r.id(), now_ms);
                }
                out.grants.push(GrantOut {
                    recipient: r.id().to_owned(),
                    voice: r.voice().to_owned(),
                    roster: r.roster(),
                    signer_roster: signer_roster.to_vec(),
                    name: name.clone(),
                    grant,
                });
            } else {
                out.excluded.push(self.rooms.recipient_excluded(r.id()));
                self.w().bump("rooms_recipient_excluded");
            }
        }
        out
    }

    /// This device mints its next key for `room` (its epoch is one more than its
    /// own greatest) and grants it to `recipients`. A recipient that cannot be
    /// wrapped to is reported by name in [`GrantRound::excluded`]; the others
    /// still get theirs. The pending removal window of the room, if any, ends:
    /// the key it waited for exists. `signer_roster` is the heads of this
    /// device's own voice key roster, the roster seating its room key in
    /// `room` (the tips whose head the host gives as
    /// `GrantAt::PrivateRoom.voice`); empty where that key is its voice's
    /// first key. Each grant carries it as [`GrantOut::signer_roster`].
    ///
    /// # Errors
    /// Bounds and store faults.
    pub async fn mint_for_recipients(
        &self,
        room: &RoomId,
        now_ms: u64,
        recipients: &[Recipient],
        signer_roster: &[RowId],
    ) -> Result<(KeyName, GrantRound), RoomsError> {
        let epoch = self.rooms.next_epoch(room, &self.me);
        let (name, handle) = self.rooms.mint(room, &self.me, epoch, now_ms).await?;
        {
            let mut w = self.w();
            w.pending.remove(&room.0);
            w.bump("rooms_minted");
        }
        let round = self
            .round(&name, &handle, recipients, signer_roster, now_ms)
            .await;
        Ok((name, round))
    }

    /// On an admission: grant `minter`'s CURRENT key in `room` (this
    /// device's own mint; a room's writer mints under its voice) to the
    /// joiner's keys, each addressed to the joiner's voice. Past epochs are
    /// never granted, and nothing rotates. `signer_roster` is as on
    /// [`Self::mint_for_recipients`].
    ///
    /// # Errors
    /// [`RoomsError::KeyNotHeld`] when this device has no open key for the room
    /// (mint first).
    pub async fn grant_current_to(
        &self,
        room: &RoomId,
        minter: &str,
        recipients: &[Recipient],
        signer_roster: &[RowId],
        now_ms: u64,
    ) -> Result<GrantRound, RoomsError> {
        let (name, handle) = self
            .rooms
            .current_key(room, minter)
            .ok_or(RoomsError::KeyNotHeld)?;
        self.w().bump("rooms_admission_grants");
        Ok(self
            .round(&name, &handle, recipients, signer_roster, now_ms)
            .await)
    }

    /// Install a grant addressed to a room key this node holds; returns the other
    /// members of the opened sealed map (a binding's flows) for the host.
    ///
    /// # Errors
    /// As `Rooms::install_room_grant`.
    pub async fn install_room_grant(
        &self,
        name: &KeyName,
        wrapped: &[u8],
        mine: &XWingSecretKey,
        now_ms: u64,
    ) -> Result<(Installed, RoomSealed), RoomsError> {
        self.rooms
            .install_room_grant(name, wrapped, mine, now_ms)
            .await
    }

    /// Install a grant addressed to one of this node's devices.
    ///
    /// # Errors
    /// As `Rooms::install_device_grant`.
    pub async fn install_device_grant(
        &self,
        name: &KeyName,
        wrapped: &[u8],
        mine: &DeviceKemSecrets,
        now_ms: u64,
    ) -> Result<Installed, RoomsError> {
        self.rooms
            .install_device_grant(name, wrapped, mine, now_ms)
            .await
    }

    /// Seal a chat body under this device's own current mint for `room`: no key
    /// choice. The caller (the host) builds `aad` ([`chat_aad`]) and hands the
    /// returned bytes with `{epoch, minter}` to the engine's row producer.
    ///
    /// # Errors
    /// `EpochClosed` after a removal until a mint (the host waits for
    /// [`RoomsOut::MintDue`]); `NoWrapTarget` before the first grant; `KeyNotHeld`
    /// before the first mint.
    pub fn seal_body(
        &self,
        room: &RoomId,
        author: &str,
        kid: &[u8; 32],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<SealedBody, RoomsError> {
        let s = self
            .rooms
            .seal_current(room, &self.me, author, kid, plaintext, aad)?;
        Ok(SealedBody {
            epoch: s.epoch,
            minter: s.minter,
            sealed: s.sealed,
        })
    }

    /// Open a body read from a row: the key is named by the row's `{epoch,
    /// minter}`. `Wait` is not a refusal: the grant has not arrived. The room is
    /// loaded on demand.
    ///
    /// # Errors
    /// A malformed body; a store fault.
    #[allow(clippy::too_many_arguments)]
    pub async fn open_body(
        &self,
        room: &RoomId,
        minter: &str,
        epoch: u64,
        author: &str,
        kid: &[u8; 32],
        sealed: &[u8],
        aad: &[u8],
    ) -> Result<OpenOutcome, RoomsError> {
        let name = KeyName {
            room: room.clone(),
            minter: minter.to_owned(),
            epoch,
        };
        self.rooms
            .open_loaded(&name, author, kid, sealed, aad)
            .await
    }

    /// A member was removed, resigned, or a device was revoked: close every key
    /// held for the room for sealing NOW (a write waits), and start (or join) the
    /// room's coalescing window. One [`RoomsOut::MintDue`] follows on the first
    /// tick at or after `now_ms + coalesce_ms` of the FIRST removal in the window.
    ///
    /// # Errors
    /// A store fault.
    pub async fn note_removal(&self, room: &RoomId, now_ms: u64) -> Result<(), RoomsError> {
        self.rooms.require_fresh_epoch(room).await?;
        let mut w = self.w();
        w.bump("rooms_removal_noted");
        if w.pending.len() >= self.cfg.max_pending && !w.pending.contains_key(&room.0) {
            // Over the bound: due at the next tick.
            w.pending.insert(room.0.clone(), now_ms);
            w.bump("rooms_pending_full");
        } else {
            let due_at = now_ms.saturating_add(self.cfg.coalesce_ms);
            w.pending.entry(room.0.clone()).or_insert(due_at);
        }
        Ok(())
    }

    /// The room's archive window: past-epoch keys older than `window_ms` are
    /// deleted on the tick; `None` keeps them. The newest key of every minter is
    /// never deleted.
    pub fn set_archive_window(&self, room: &RoomId, window_ms: Option<u64>) -> bool {
        let mut w = self.w();
        if !w.archive.contains_key(&room.0) && w.archive.len() >= self.cfg.max_archive_rooms {
            w.bump("rooms_archive_full");
            return false;
        }
        w.archive.insert(room.0.clone(), window_ms);
        true
    }

    /// The runtime's tick: ends removal windows (one `MintDue` each) and sweeps
    /// past-epoch keys, a bounded number of rooms per tick.
    ///
    /// # Errors
    /// A store fault (the sweep stops; what was done stays done).
    pub async fn on_tick(&self, now_ms: u64) -> Result<Vec<RoomsOut>, RoomsError> {
        let mut out = Vec::new();
        {
            let mut w = self.w();
            let due: Vec<String> = w
                .pending
                .iter()
                .filter(|(_, due_at)| now_ms >= **due_at)
                .map(|(r, _)| r.clone())
                .collect();
            for r in due {
                w.pending.remove(&r);
                w.bump("rooms_mint_due");
                out.push(RoomsOut::MintDue { room: RoomId(r) });
            }
        }
        // Expiry: next rooms after the cursor, at most `expire_rooms_per_tick`.
        let batch: Vec<(String, u64)> = {
            let w = self.w();
            let after = w.cursor.clone();
            let mut keys: Vec<&String> = w.archive.keys().collect();
            if let Some(c) = &after {
                keys.sort();
                let split = keys.partition_point(|k| *k <= c);
                keys.rotate_left(split);
            }
            keys.into_iter()
                .filter_map(|k| {
                    let window = (*w.archive.get(k)?)?;
                    let due = w
                        .swept
                        .get(k)
                        .is_none_or(|t| now_ms >= t.saturating_add(self.cfg.expire_every_ms));
                    due.then(|| (k.clone(), window))
                })
                .take(self.cfg.expire_rooms_per_tick)
                .collect()
        };
        for (room, window) in batch {
            let cutoff = now_ms.saturating_sub(window);
            let removed = self
                .rooms
                .expire_older_than(&RoomId(room.clone()), cutoff, now_ms)
                .await?;
            let mut w = self.w();
            w.swept.insert(room.clone(), now_ms);
            w.cursor = Some(room.clone());
            if removed > 0 {
                w.bump("rooms_keys_expired");
                out.push(RoomsOut::Expired {
                    room: RoomId(room),
                    removed,
                });
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::rooms::keys::RecipientKey;
    use crate::rooms::store::MemoryRoomStateStore;

    const KID: [u8; 32] = [0x40; 32];
    const ME: &str = "dev-me";

    fn room() -> RoomId {
        RoomId("room-w".into())
    }

    async fn wire_over(s: &Arc<MemoryRoomStateStore>) -> RoomsWire {
        RoomsWire::open(s.clone(), ME, RoomsWireConfig::default())
            .await
            .unwrap()
    }

    async fn wire() -> (RoomsWire, Arc<MemoryRoomStateStore>) {
        let s = Arc::new(MemoryRoomStateStore::new());
        (wire_over(&s).await, s)
    }

    fn room_recipient(id: &str) -> (XWingSecretKey, Recipient) {
        let sk = XWingSecretKey::generate().unwrap();
        let key = RecipientKey::of(&sk).0;
        (
            sk,
            Recipient::RoomKey {
                id: id.to_owned(),
                voice: id.to_owned(),
                roster: Vec::new(),
                key,
            },
        )
    }

    #[tokio::test]
    async fn a_burst_of_removals_closes_keys_at_once_and_makes_one_mint_due_after_the_window() {
        let (w, _) = wire().await;
        let (_sk, r) = room_recipient("seat-1");
        let (_, round) = w
            .mint_for_recipients(&room(), 0, std::slice::from_ref(&r), &[])
            .await
            .unwrap();
        assert_eq!(round.grants.len(), 1);
        let aad = chat_aad(&room(), "al", ME, 1, "chat");
        w.seal_body(&room(), "al", &KID, b"before", &aad).unwrap();

        w.note_removal(&room(), 10_000).await.unwrap();
        w.note_removal(&room(), 10_500).await.unwrap();
        w.note_removal(&room(), 11_900).await.unwrap();
        // Closed at once: a write waits.
        assert_eq!(
            w.seal_body(&room(), "al", &KID, b"x", &aad).unwrap_err(),
            RoomsError::EpochClosed
        );
        // Inside the window of the FIRST removal: nothing due.
        assert!(w.on_tick(11_999).await.unwrap().is_empty());
        // At first + 2 s: exactly one MintDue, however many removals.
        assert_eq!(
            w.on_tick(12_000).await.unwrap(),
            vec![RoomsOut::MintDue { room: room() }]
        );
        assert!(w.on_tick(12_001).await.unwrap().is_empty(), "once");
        // The host mints and grants the remaining recipient; writes resume.
        let (name, round) = w
            .mint_for_recipients(&room(), 12_100, &[r], &[])
            .await
            .unwrap();
        assert_eq!(name.epoch, 2);
        assert_eq!(round.grants.len(), 1);
        let aad2 = chat_aad(&room(), "al", ME, 2, "chat");
        assert_eq!(
            w.seal_body(&room(), "al", &KID, b"after", &aad2)
                .unwrap()
                .epoch,
            2
        );
        assert_eq!(w.counts()["rooms_mint_due"], 1);
    }

    #[tokio::test]
    async fn a_mint_before_the_window_ends_cancels_the_mint_due() {
        let (w, _) = wire().await;
        let (_sk, r) = room_recipient("seat");
        w.mint_for_recipients(&room(), 0, std::slice::from_ref(&r), &[])
            .await
            .unwrap();
        w.note_removal(&room(), 100).await.unwrap();
        w.mint_for_recipients(&room(), 200, &[r], &[])
            .await
            .unwrap();
        assert!(w.on_tick(5_000).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_admission_grants_only_the_current_key_and_rotates_nothing() {
        let (w, _) = wire().await;
        let (_sk, old) = room_recipient("old-member");
        w.mint_for_recipients(&room(), 0, std::slice::from_ref(&old), &[])
            .await
            .unwrap();
        w.note_removal(&room(), 10).await.unwrap();
        w.mint_for_recipients(&room(), 3_000, &[old], &[])
            .await
            .unwrap();
        // A joiner arrives: it is granted epoch 2 and no other.
        let (joiner_sk, joiner) = room_recipient("joiner");
        let round = w
            .grant_current_to(&room(), ME, &[joiner], &[], 0)
            .await
            .unwrap();
        assert_eq!(round.grants.len(), 1);
        assert_eq!(round.grants[0].name.epoch, 2);
        // The joiner's side installs it and holds epoch 2 only.
        let (jw, _) = wire().await;
        let g = &round.grants[0];
        let (inst, _) = jw
            .install_room_grant(&g.name, &g.grant.wrapped_dek, &joiner_sk, 5)
            .await
            .unwrap();
        assert!(matches!(inst, Installed::New(_)));
        let held: Vec<u64> = jw
            .store()
            .keys_of(&room())
            .iter()
            .map(|(n, _)| n.epoch)
            .collect();
        assert_eq!(held, vec![2]);
        // Nothing rotated: the writer still seals under its open epoch-2 key.
        let aad = chat_aad(&room(), "al", ME, 2, "chat");
        assert_eq!(
            w.seal_body(&room(), "al", &KID, b"x", &aad).unwrap().epoch,
            2
        );
        assert!(w.on_tick(60_000).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_body_goes_to_the_host_as_bytes_and_a_reader_opens_it_by_the_rows_names() {
        let (w1, _) = wire().await;
        let (sk, r) = room_recipient("reader");
        let (_, round) = w1.mint_for_recipients(&room(), 0, &[r], &[]).await.unwrap();
        let aad = chat_aad(&room(), "alice", ME, 1, "chat-message");
        let body = w1
            .seal_body(&room(), "alice", &KID, b"hello", &aad)
            .unwrap();
        assert_eq!((body.epoch, body.minter.as_str()), (1, ME));
        // The reader node has not got the grant yet: Wait, never an error.
        let (w2, _) = wire().await;
        assert_eq!(
            w2.open_body(
                &room(),
                &body.minter,
                body.epoch,
                "alice",
                &KID,
                &body.sealed,
                &aad
            )
            .await
            .unwrap(),
            OpenOutcome::Wait
        );
        let g = &round.grants[0];
        w2.install_room_grant(&g.name, &g.grant.wrapped_dek, &sk, 1)
            .await
            .unwrap();
        match w2
            .open_body(
                &room(),
                &body.minter,
                body.epoch,
                "alice",
                &KID,
                &body.sealed,
                &aad,
            )
            .await
            .unwrap()
        {
            OpenOutcome::Plain { bytes, .. } => assert_eq!(bytes, b"hello"),
            OpenOutcome::Wait => panic!("the grant arrived"),
        }
    }

    #[tokio::test]
    async fn the_chat_aad_is_the_known_answers_associated_data() {
        let ad = chat_aad(
            &RoomId("room-group-id-1".into()),
            "alice@example",
            "bob@example",
            7,
            "chat-message",
        );
        assert_eq!(
            hex::encode(ad),
            "866f4345472d636861742d626f64792f316f726f6f6d2d67726f75702d69642d316d616c696365406578616d706c656b626f62406578616d706c65076c636861742d6d657373616765"
        );
    }

    #[tokio::test]
    async fn past_epoch_keys_are_deleted_after_the_archive_window_on_the_tick() {
        let (w, s) = wire().await;
        let (_sk, r) = room_recipient("seat");
        w.mint_for_recipients(&room(), 1_000, std::slice::from_ref(&r), &[])
            .await
            .unwrap();
        w.note_removal(&room(), 1_100).await.unwrap();
        w.mint_for_recipients(&room(), 5_000, &[r], &[])
            .await
            .unwrap();
        assert!(w.set_archive_window(&room(), Some(10_000)));
        // Not yet old enough.
        assert!(w.on_tick(10_999).await.unwrap().is_empty());
        assert_eq!(w.store().keys_of(&room()).len(), 2);
        // Epoch 1 (installed at 1,000) is past the window at 11,000 + sweep gap.
        let out = w.on_tick(71_000).await.unwrap();
        assert_eq!(
            out,
            vec![RoomsOut::Expired {
                room: room(),
                removed: 1
            }]
        );
        let left = w.store().keys_of(&room());
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].0.epoch, 2, "the newest key of the minter is kept");
        // Gone from the state after a reload.
        let again = wire_over(&s).await;
        assert_eq!(again.store().keys_of(&room()).len(), 1);
        // A room that retains for ever is never swept.
        w.set_archive_window(&room(), None);
        assert!(w.on_tick(10_000_000).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_recipient_that_cannot_be_wrapped_to_is_named_and_the_others_still_get_their_grant() {
        let (w, _) = wire().await;
        let (_sk, good) = room_recipient("seat-good");
        let bad = Recipient::Device {
            id: "dev-bad".into(),
            voice: "person-bad".into(),
            roster: Vec::new(),
            keys: DeviceKemKeys {
                x25519: [9; 32],
                ml_kem_768: Box::new([0xff; 1184]),
            },
        };
        let (_, round) = w
            .mint_for_recipients(&room(), 0, &[bad, good], &[])
            .await
            .unwrap();
        assert_eq!(round.grants.len(), 1);
        assert_eq!(round.grants[0].recipient, "seat-good");
        assert_eq!(
            round.excluded,
            vec!["hard_case:recipient_excluded:dev-bad".to_owned()]
        );
        assert_eq!(w.counts()["rooms_recipient_excluded"], 1);
        assert_eq!(w.store().excluded_count(), 1);
    }

    #[tokio::test]
    async fn the_wire_opens_on_stored_state_and_keys_survive_a_restart() {
        let (w, s) = wire().await;
        let (_sk, r) = room_recipient("seat");
        w.mint_for_recipients(&room(), 0, &[r], &[]).await.unwrap();
        let aad = chat_aad(&room(), "al", ME, 1, "chat");
        let body = w.seal_body(&room(), "al", &KID, b"kept", &aad).unwrap();
        drop(w);
        let again = wire_over(&s).await;
        match again
            .open_body(&room(), ME, 1, "al", &KID, &body.sealed, &aad)
            .await
            .unwrap()
        {
            OpenOutcome::Plain { bytes, .. } => assert_eq!(bytes, b"kept"),
            OpenOutcome::Wait => panic!("keys are loaded at open"),
        }
    }

    #[tokio::test]
    async fn the_pending_table_is_bounded() {
        let s = Arc::new(MemoryRoomStateStore::new());
        let w = RoomsWire::open(
            s,
            ME,
            RoomsWireConfig {
                max_pending: 2,
                ..RoomsWireConfig::default()
            },
        )
        .await
        .unwrap();
        for i in 0..3 {
            w.note_removal(&RoomId(format!("r{i}")), 1_000)
                .await
                .unwrap();
        }
        // The third room was over the bound: due at the first tick, the others wait.
        let out = w.on_tick(1_500).await.unwrap();
        assert_eq!(
            out,
            vec![RoomsOut::MintDue {
                room: RoomId("r2".into())
            }]
        );
        assert_eq!(w.counts()["rooms_pending_full"], 1);
    }
}
