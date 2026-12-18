//! A member's new device in a room: this device grants it the epochs it
//! minted that the member's other devices already hold (CIRISEdge#1085).
//!
//! CC 4.4.3.16: "A member's new device at those scopes is granted every epoch
//! that member's other devices already hold, by the minter's receive doors and
//! sweep. Only the minter grants its own epochs." In a private room (CC
//! 3.1.3.2) a member is a VOICE, and a new device is a further room key of the
//! voice, seated by an `identity:occurrence` counted over the voice's live keys
//! (`self_roster_add`). The wrap goes to the room key's own X-Wing key
//! (`key_grant_recipient_not_seat` refuses any other recipient).
//!
//! # What is read, and from where
//!
//! Everything is the store's answer, through the port; nothing is read off a
//! row here:
//!
//! * `node_member(room, this node)`: the voice this node stands in the room
//!   through (its own voice), and the room key that owns it.
//! * `room_voices(room)`: every seated voice and its LIVE keys, each with the
//!   X-Wing key of its own room record and the roster heads a grant to it
//!   cites (persist `ConcludedRoom::wrap_to`). A further key appears only once its
//!   add concluded (persist holds the key's record, unpresented, until then).
//! * `unreached(room, minter, epoch)`: the keys of the room's wrap set a mint
//!   has not reached (persist `key_grants::unreached`). A mint REACHED key K
//!   exactly when a grant of it that concludes names K in `recipient_key` (CC
//!   rc23 3.3.2, 4.4.3.22). Asked for each LIVE mint of this device (within
//!   the archive window, or each minter's newest).
//! * `earlier_grants_about(sub, room)`: grants of the earlier shape (no
//!   `recipient_key`). They are no reach, so their key is granted the epoch
//!   again in rc23's shape (the flag day); they still show what the voice was
//!   entitled to. Only rows this node's voice wrote, naming a minter this
//!   device minted under, count.
//! * `concluded_grants_to(voice)`: the install read
//!   ([`RoomsWire::install_voice_grants`]).
//!
//! # The rule
//!
//! For each live key K of a seated voice V, and each key this device MINTED
//! for the room and still holds: K is granted the key when V holds it through
//! another key, or it is this device's CURRENT key (a key the minter's wrap
//! set gains is granted the current epoch, CC 4.4.3.16), and K does not hold
//! it yet. An epoch is named `(minter, epoch)` as the store's grant rows name
//! it. A grant to a voice's first key is a grant to the voice's name (a voice
//! is named by its first key), and is read as such. A key past the room's archive
//! window (older than the window, and not this device's newest) is NOT
//! granted and is counted (`rooms_voice_epoch_past_window`); an epoch already
//! deleted after the window is counted as gone (`rooms_voice_epoch_expired`).
//! Neither is skipped silently.
//!
//! # Off by default
//!
//! The pass runs only with `RoomsWireConfig::voice_grants` on. A host that
//! writes its own grants over persist's `key_grants::unreached` leaves it
//! off; [`RoomsWire::install_voice_grants`] is callable either way.
//!
//! # Trigger, bounds, idempotence
//!
//! The runtime's rooms tick calls [`RoomsWire::voice_pass`] once a second
//! with whether the store changed. After a change the pass reads the store's
//! feed from its own cursor (kept in the sealed state, so a restart resumes
//! it), at most [`RoomsWireConfig::voice_feed_pages_per_pass`] pages, as a
//! cheap gate: only when a new item's family (the store's own name) is
//! `identity:occurrence` or `key:record` are the rooms this device minted
//! in read; otherwise no room is read (`rooms_voice_pass_skipped`). A
//! backstop sweep marks every such room every
//! [`RoomsWireConfig::voice_sweep_ms`] (and at start, and when the feed is
//! first read to its end). A pass reads at most
//! [`RoomsWireConfig::voice_rooms_per_pass`] marked rooms and makes at most
//! [`RoomsWireConfig::voice_grants_per_pass`] grants. With no change and no
//! sweep due there is no read. A grant made is pending for
//! [`RoomsWireConfig::voice_pending_ms`] (the host writes its row meanwhile)
//! and the room is read again after it; a grant whose row is still not held
//! then is counted (`rooms_voice_grant_unwritten`) and made again. A key
//! that is owed nothing is settled until this device mints again, so a
//! re-run reads nothing for it and grants nothing new; the store's own grant
//! rows make a re-run after a restart grant nothing new either.
//!
//! The grants leave as [`RoomsOut::VoiceKeyGrants`]: the host writes each as
//! an ordinary `key_grant:epoch:v1` row in the room, signed under its room
//! key. No wire format changes.
//!
//! [`RoomsWireConfig::voice_feed_pages_per_pass`]: super::RoomsWireConfig::voice_feed_pages_per_pass
//! [`RoomsWireConfig::voice_sweep_ms`]: super::RoomsWireConfig::voice_sweep_ms
//! [`RoomsWireConfig::voice_rooms_per_pass`]: super::RoomsWireConfig::voice_rooms_per_pass
//! [`RoomsWireConfig::voice_grants_per_pass`]: super::RoomsWireConfig::voice_grants_per_pass
//! [`RoomsWireConfig::voice_pending_ms`]: super::RoomsWireConfig::voice_pending_ms

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::{GrantOut, RoomsOut, RoomsWire};
use crate::rooms::keys::{KeyName, OwnMint, RoomId};
use crate::store_port::{
    peer_thumbprint, room_group_id, Cursor, NodeStanding, PeerRef, RoomMember, RoomVoices, RowId,
    StorePort, Unreached, VoiceKey, VoiceKeys,
};

/// A pass ran.
pub const ROOMS_VOICE_PASS: &str = "rooms_voice_pass";
/// The backstop sweep marked every room this device minted in.
pub const ROOMS_VOICE_SWEEP: &str = "rooms_voice_sweep";
/// A feed item of a voice family marked every room this device minted in.
pub const ROOMS_VOICE_FEED_MARKED: &str = "rooms_voice_feed_marked";
/// A store change whose new feed items held no voice family: no room read.
pub const ROOMS_VOICE_PASS_SKIPPED: &str = "rooms_voice_pass_skipped";
/// The feed could not be read (a wait); read again on the next change.
pub const ROOMS_VOICE_FEED_WAITS: &str = "rooms_voice_feed_waits";
/// A grant's pending window ended with no row held (the host did not write
/// it); it is granted again.
pub const ROOMS_VOICE_GRANT_UNWRITTEN: &str = "rooms_voice_grant_unwritten";
/// A room's voices were read.
pub const ROOMS_VOICE_ROOM_READ: &str = "rooms_voice_room_read";
/// A room's voices could not be read yet (a wait); read again later.
pub const ROOMS_VOICE_ROOM_WAITS: &str = "rooms_voice_room_waits";
/// This node's standing in a room could not be read yet (a wait).
pub const ROOMS_VOICE_STANDING_WAITS: &str = "rooms_voice_standing_waits";
/// This node does not stand in a room it minted in: it grants nothing there.
pub const ROOMS_VOICE_NOT_STANDING: &str = "rooms_voice_not_standing";
/// A room's text is no group id.
pub const ROOMS_VOICE_NOT_A_GROUP: &str = "rooms_voice_not_a_group";
/// This node's own reference is no identity reference.
pub const ROOMS_VOICE_NO_NODE_KEY: &str = "rooms_voice_no_node_key";
/// One epoch granted to a voice's key.
pub const ROOMS_VOICE_KEY_GRANTED: &str = "rooms_voice_key_granted";
/// An epoch the key already holds (or was granted and is pending).
pub const ROOMS_VOICE_EPOCH_HELD: &str = "rooms_voice_epoch_held";
/// An epoch the voice's other keys do not hold: not granted.
pub const ROOMS_VOICE_EPOCH_NOT_THE_VOICES: &str = "rooms_voice_epoch_not_the_voices";
/// An epoch held here, past the room's archive window: not granted.
pub const ROOMS_VOICE_EPOCH_PAST_WINDOW: &str = "rooms_voice_epoch_past_window";
/// An epoch this device minted that is deleted after the archive window.
pub const ROOMS_VOICE_EPOCH_EXPIRED: &str = "rooms_voice_epoch_expired";
/// A voice's key with no room record X-Wing key here: nothing to wrap to.
pub const ROOMS_VOICE_KEY_NO_KEM: &str = "rooms_voice_key_no_kem";
/// A wrap failed (crypto or the key store); read again later.
pub const ROOMS_VOICE_GRANT_FAILED: &str = "rooms_voice_grant_failed";
/// A key's held grants could not be read yet (a wait).
pub const ROOMS_VOICE_GRANTS_WAIT: &str = "rooms_voice_grants_wait";
/// A pass reached its grant bound; the room is read again on the next.
pub const ROOMS_VOICE_DEFERRED: &str = "rooms_voice_deferred";
/// The pending set is full; the room is read again on the next pass.
pub const ROOMS_VOICE_PENDING_FULL: &str = "rooms_voice_pending_full";
/// A key owed nothing: settled until this device mints again.
pub const ROOMS_VOICE_KEY_SETTLED: &str = "rooms_voice_key_settled";
/// A key whose seating roster head is not held here: no grant to it yet.
pub const ROOMS_VOICE_ROSTER_NOT_HELD: &str = "rooms_voice_roster_not_held";
/// This device's own room key is an added key of its voice and the roster
/// seating it is not held here: a grant it signed would conclude nothing
/// (persist v62.8 places the signing key in the signer's voice), so the room
/// grants nothing and is read again.
pub const ROOMS_VOICE_SIGNER_ROSTER_NOT_HELD: &str = "rooms_voice_signer_roster_not_held";
/// This node stands through an in-room binding whose signing room key the
/// store does not present: the room grants nothing and is read again.
pub const ROOMS_VOICE_NO_SIGNING_KEY: &str = "rooms_voice_no_signing_key";
/// An epoch a key held only by a grant of the earlier shape, granted again
/// in rc23's shape.
pub const ROOMS_VOICE_EARLIER_REGRANTED: &str = "rooms_voice_earlier_regranted";
/// An epoch key installed from a concluding grant to this node's voice.
pub const ROOMS_VOICE_INSTALLED: &str = "rooms_voice_installed";
/// A concluding grant whose epoch key was already held.
pub const ROOMS_VOICE_INSTALL_ALREADY_HELD: &str = "rooms_voice_install_already_held";
/// A concluding grant to this key that did not open with its secret.
pub const ROOMS_VOICE_INSTALL_NOT_FOR_ME: &str = "rooms_voice_install_not_for_me";

/// The voice grant's bounded state, inside the wire's lock.
#[derive(Default)]
pub(super) struct VoiceState {
    /// The first pass marks every room and loads the feed cursor.
    started: bool,
    /// When every room was last marked (the backstop sweep).
    swept_at: Option<u64>,
    /// The feed cursor, and the one last saved.
    cursor: Option<Cursor>,
    saved: Option<Cursor>,
    /// The feed was read to its end once since start.
    caught_up: bool,
    /// The last page said there is more.
    feed_more: bool,
    /// Rooms to read.
    dirty: BTreeSet<String>,
    /// Room -> when to read it again (a wait, or grants pending).
    recheck: BTreeMap<String, u64>,
    /// (room, key, epoch) -> when it was granted; held until its row lands.
    pending: HashMap<(String, String, Ep), u64>,
    /// Grants whose pending window ended with no row held: the host did not
    /// write them. Counted when granted again.
    unwritten: HashSet<(String, String, Ep)>,
    /// (room, key) -> this device's newest epoch when the key was owed nothing.
    settled: HashMap<(String, String), Mints>,
}

/// The families of a row that can give a voice a key: the voice's
/// occurrence placing it, and the key's own record (as the store names them).
fn voice_family(family: &str) -> bool {
    family == "identity:occurrence" || family == "key:record"
}

const CURSOR_NS: &str = "rooms/voice";
const CURSOR_KEY: &[u8] = b"feed_cursor";

fn cursor_bytes(c: &Cursor) -> Vec<u8> {
    let mut b = c.admitted_us.to_be_bytes().to_vec();
    b.extend_from_slice(&c.statement_id);
    b
}

fn cursor_of(b: &[u8]) -> Option<Cursor> {
    let us = <[u8; 8]>::try_from(b.get(..8)?).ok()?;
    let id = <[u8; 32]>::try_from(b.get(8..)?).ok()?;
    Some(Cursor {
        admitted_us: i64::from_be_bytes(us),
        statement_id: id,
    })
}

/// What the store says of this device's live mints in a room, and what this
/// node has granted and not yet seen reached.
struct Reach {
    /// Every key of the room's wrap set.
    wrap: BTreeSet<String>,
    /// Per live own mint: the keys it has not reached (persist
    /// `key_grants::unreached`).
    unreached: BTreeMap<Ep, BTreeSet<String>>,
    /// Per key: the mints wrapped to it by an earlier-shape grant (no
    /// reach; entitlement only).
    earlier: HashMap<String, BTreeSet<Ep>>,
    /// Per key: the mints granted here whose rows are not reached yet.
    pending: HashMap<String, BTreeSet<Ep>>,
}

impl Reach {
    fn reached(&self, key: &str, ep: &Ep) -> bool {
        self.unreached
            .get(ep)
            .is_some_and(|u| self.wrap.contains(key) && !u.contains(key))
    }

    fn pending(&self, key: &str, ep: &Ep) -> bool {
        self.pending.get(key).is_some_and(|p| p.contains(ep))
    }

    fn earlier(&self, key: &str) -> BTreeSet<Ep> {
        self.earlier.get(key).cloned().unwrap_or_default()
    }

    /// The mints a voice holds through `key`: reached, granted here, or
    /// wrapped in the earlier shape.
    fn held_through(&self, key: &str) -> BTreeSet<Ep> {
        let mut out: BTreeSet<Ep> = self
            .unreached
            .keys()
            .filter(|ep| self.reached(key, ep))
            .cloned()
            .collect();
        out.extend(self.earlier(key));
        out.extend(self.pending.get(key).cloned().unwrap_or_default());
        out
    }
}

impl VoiceState {
    /// A grant of `name` to `key` was made here (a mint's or an admission's
    /// round): pending until its row is held.
    pub(super) fn note_granted(&mut self, name: &KeyName, key: &str, now_ms: u64) {
        self.pending.insert(
            (
                name.room.0.clone(),
                key.to_owned(),
                (name.minter.clone(), name.epoch),
            ),
            now_ms,
        );
    }
}

/// One epoch key, named as the store names it: `(minter, epoch)`. The minter
/// is whatever this device minted under (the host chooses it: a room's
/// writer mints under its voice), never assumed to be this node's key.
type Ep = (String, u64);

/// What this device's own mints in a room were when a key settled: how many
/// and the greatest epoch. A new mint changes it.
type Mints = (usize, u64);

/// This device's own mints in a room, summed up.
struct OwnSummary {
    /// Each minter this device minted under, and its newest epoch.
    newest: BTreeMap<String, u64>,
    /// How many, and the greatest epoch: a settled key's marker.
    mints: Mints,
    /// The minters.
    minters: BTreeSet<String>,
    /// Every own epoch held.
    distinct: BTreeSet<Ep>,
    /// Own epochs 1..=newest of each minter no longer held: deleted after
    /// the archive window (the newest is never deleted).
    expired: u64,
}

impl OwnSummary {
    fn of(own: &[OwnMint]) -> Option<Self> {
        let mut newest: BTreeMap<String, u64> = BTreeMap::new();
        for m in own {
            let n = newest.entry(m.name.minter.clone()).or_insert(0);
            *n = (*n).max(m.name.epoch);
        }
        let top = *newest.values().max()?;
        let distinct: BTreeSet<Ep> = own
            .iter()
            .map(|m| (m.name.minter.clone(), m.name.epoch))
            .collect();
        let expired = newest
            .iter()
            .map(|(minter, n)| {
                let held = distinct.iter().filter(|(m, _)| m == minter).count();
                n.saturating_sub(u64::try_from(held).unwrap_or(u64::MAX))
            })
            .sum();
        Some(Self {
            minters: newest.keys().cloned().collect(),
            mints: (own.len(), top),
            newest,
            distinct,
            expired,
        })
    }
}

/// Where a grant goes: the voice it is addressed to, the key it is wrapped
/// to, the roster head it cites, and the heads of the roster seating this
/// device's own signing key.
struct Target<'a> {
    room: &'a RoomId,
    voice: &'a str,
    key: &'a str,
    roster: &'a [RowId],
    signer_roster: &'a [RowId],
    kem: &'a [u8; 1216],
}

/// The heads of the roster seating this device's room key `own_key` in its
/// voice `own_voice`, as the room read gives them: what a grant this device
/// signs cites as persist's `signer_roster`. Empty where the key is the
/// voice's first key (a private room's voice is named by its first key),
/// which persist places with no roster cited. `None` where the key is an
/// added key and the read gives no heads for it: a grant would conclude
/// nothing.
fn signer_roster(
    voices: &[VoiceKeys],
    own_voice: &str,
    own_key: Option<&str>,
) -> Option<Vec<RowId>> {
    let Some(own_key) = own_key.filter(|k| *k != own_voice) else {
        return Some(Vec::new());
    };
    voices
        .iter()
        .filter(|v| v.voice == own_voice)
        .flat_map(|v| v.keys.iter())
        .find(|k| k.key == own_key)
        .map(|k| k.roster.clone())
        .filter(|r| !r.is_empty())
}

/// What [`RoomsWire::install_voice_grants`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InstallCount {
    /// Epoch keys newly held.
    pub new: u64,
    /// Epoch keys already held.
    pub already: u64,
    /// Grants that did not open with the key's secret.
    pub not_for_me: u64,
}

/// What one key of a voice is owed this pass.
struct KeyRound {
    grants: Vec<GrantOut>,
    past_window: u64,
    /// The key could not be fully read or granted: read the room again.
    retry: bool,
}

/// The identity reference of a composite verifying key, or `None`.
fn key_ref(verifying_key: &[u8]) -> Option<String> {
    let pk = ciris_crypto::composite::CompositePublicKey::from_bytes(verifying_key).ok()?;
    Some(ciris_verify_core::edition2::identity_ref(
        &ciris_verify_core::edition2::thumbprint(&pk),
    ))
}

impl RoomsWire {
    /// The voice grant (see the module docs): read the feed after a store
    /// change and mark the rooms its voice rows are placed in, mark every
    /// room on the backstop sweep, read at most the configured number of
    /// rooms, and grant what each voice's new keys are owed. `changed`: the
    /// store changed since the last pass. `now_ms` is the host's clock, as
    /// the archive window reads it.
    pub async fn voice_pass(
        &self,
        store: &dyn StorePort,
        now_ms: u64,
        changed: bool,
    ) -> Vec<RoomsOut> {
        // Off by default (`RoomsWireConfig::voice_grants`): no read, no emit.
        if !self.cfg.voice_grants {
            return Vec::new();
        }
        let minted = self.rooms.rooms_minted();
        if !self.w().voice.started {
            let saved = match self.state.get(CURSOR_NS, CURSOR_KEY).await {
                Ok(b) => b.as_deref().and_then(cursor_of),
                Err(_) => None,
            };
            let mut w = self.w();
            w.voice.started = true;
            w.voice.cursor = saved;
            w.voice.saved = saved;
        }
        {
            let mut w = self.w();
            let (sweep, pending_ms) = (self.cfg.voice_sweep_ms, self.cfg.voice_pending_ms);
            let v = &mut w.voice;
            let mut ended = Vec::new();
            v.pending.retain(|k, at| {
                let live = now_ms < at.saturating_add(pending_ms);
                if !live {
                    ended.push(k.clone());
                }
                live
            });
            for k in ended {
                if v.unwritten.len() < self.cfg.max_voice_pending {
                    v.unwritten.insert(k);
                }
            }
            if v.swept_at.is_none_or(|t| now_ms >= t.saturating_add(sweep)) {
                v.swept_at = Some(now_ms);
                v.dirty.extend(minted.iter().map(|r| r.0.clone()));
                w.bump(ROOMS_VOICE_SWEEP);
            }
        }
        self.voice_feed(store, &minted, changed).await;
        let picked: Vec<String> = {
            let mut w = self.w();
            let v = &mut w.voice;
            let due: Vec<String> = v
                .recheck
                .iter()
                .filter(|(_, at)| now_ms >= **at)
                .map(|(r, _)| r.clone())
                .collect();
            for r in due {
                v.recheck.remove(&r);
                v.dirty.insert(r);
            }
            let picked: Vec<String> = v
                .dirty
                .iter()
                .take(self.cfg.voice_rooms_per_pass)
                .cloned()
                .collect();
            for r in &picked {
                v.dirty.remove(r);
            }
            if !picked.is_empty() {
                w.bump(ROOMS_VOICE_PASS);
            }
            picked
        };
        let mut out = Vec::new();
        let mut budget = self.cfg.voice_grants_per_pass;
        for room in picked {
            self.voice_room(store, &RoomId(room), now_ms, &mut budget, &mut out)
                .await;
        }
        out
    }

    /// The cheap gate: read the feed from the saved cursor, at most the
    /// configured pages, after a change or while a page said there is more.
    /// Only when a new item's family is a voice placement or a key record
    /// is every room this device minted in marked; otherwise the pass reads
    /// no room (`rooms_voice_pass_skipped`). Until the feed has been read to
    /// its end once, items are not looked at: the start's sweep covers
    /// them, and every room is marked again when the end is reached.
    async fn voice_feed(&self, store: &dyn StorePort, minted: &[RoomId], changed: bool) {
        let (mut cursor, caught_up, more) = {
            let w = self.w();
            (w.voice.cursor, w.voice.caught_up, w.voice.feed_more)
        };
        if !(changed || more || !caught_up) {
            return;
        }
        let mut reached_end = false;
        let mut hit = false;
        let mut read_ok = true;
        for _ in 0..self.cfg.voice_feed_pages_per_pass.max(1) {
            let Ok(page) = store.since(cursor, self.cfg.voice_feed_page).await else {
                self.w().bump(ROOMS_VOICE_FEED_WAITS);
                read_ok = false;
                break;
            };
            for item in &page.items {
                cursor = Some(item.cursor);
                hit |= voice_family(&item.family);
            }
            if !page.more {
                reached_end = true;
                break;
            }
        }
        let save = {
            let mut w = self.w();
            let v = &mut w.voice;
            v.cursor = cursor;
            v.feed_more = !reached_end;
            let first_end = reached_end && !v.caught_up;
            if first_end {
                v.caught_up = true;
            }
            let mark = first_end || (caught_up && hit);
            if mark {
                v.dirty.extend(minted.iter().map(|r| r.0.clone()));
            }
            let save = (v.cursor != v.saved).then_some(v.cursor).flatten();
            if mark {
                w.bump(ROOMS_VOICE_FEED_MARKED);
            } else if caught_up && read_ok {
                w.bump(ROOMS_VOICE_PASS_SKIPPED);
            }
            save
        };
        if let Some(c) = save {
            if self
                .state
                .put(CURSOR_NS, CURSOR_KEY, &cursor_bytes(&c))
                .await
                .is_ok()
            {
                self.w().voice.saved = Some(c);
            }
        }
    }

    /// Install, from the store, every grant to `voice` in `room` that
    /// concludes and is wrapped to `key` (persist
    /// `key_grants::concluded_grants_to`, kept to this key): the install
    /// read of CC rc23, where a grant is addressed to the voice. Opened with
    /// `mine`, the key's X-Wing secret. Keys already held are counted, not
    /// installed twice. A grant that does not open with `mine` is counted
    /// `rooms_voice_install_not_for_me`.
    ///
    /// # Errors
    /// A store read fault (a wait), or the key store's.
    pub async fn install_voice_grants(
        &self,
        store: &dyn StorePort,
        room: &RoomId,
        voice: &str,
        key: &str,
        mine: &ciris_crypto::xwing::XWingSecretKey,
        now_ms: u64,
    ) -> Result<InstallCount, crate::rooms::keys::RoomsError> {
        use crate::rooms::keys::{Installed, RoomsError};
        let grants = store
            .concluded_grants_to(voice)
            .await
            .map_err(|e| RoomsError::Store(crate::rooms::store::StoreFault(e.to_string())))?;
        let mut n = InstallCount::default();
        for g in grants.iter().filter(|g| g.room == room.0 && g.key == key) {
            let name = KeyName {
                room: room.clone(),
                minter: g.minter.clone(),
                epoch: g.epoch,
            };
            let (out, _) = self
                .rooms
                .install_room_grant(&name, &g.wrapped_dek, mine, now_ms)
                .await?;
            let token = match out {
                Installed::New(_) => {
                    n.new += 1;
                    ROOMS_VOICE_INSTALLED
                }
                Installed::AlreadyHeld(_) => {
                    n.already += 1;
                    ROOMS_VOICE_INSTALL_ALREADY_HELD
                }
                Installed::NotForMe => {
                    n.not_for_me += 1;
                    ROOMS_VOICE_INSTALL_NOT_FOR_ME
                }
            };
            self.w().bump(token);
        }
        Ok(n)
    }

    fn voice_recheck(&self, room: &RoomId, now_ms: u64) {
        let at = now_ms.saturating_add(self.cfg.voice_pending_ms);
        self.w()
            .voice
            .recheck
            .entry(room.0.clone())
            .and_modify(|t| *t = (*t).min(at))
            .or_insert(at);
    }

    /// This node's own voice in the room and the room key it signs with
    /// there. Through an in-room binding that is the key that signed the
    /// binding as the voice (`NodeStanding::Through::signing_key`), not the
    /// member reading's key: an added room key signs as its VOICE (CC
    /// 3.1.3.2), so the member reading names the voice's first key.
    async fn own_voice(
        &self,
        store: &dyn StorePort,
        room: &RoomId,
        gid: &[u8; 32],
        now_ms: u64,
    ) -> Option<(String, Option<String>)> {
        let Some(node) = peer_thumbprint(&PeerRef::new(&self.me)) else {
            self.w().bump(ROOMS_VOICE_NO_NODE_KEY);
            return None;
        };
        let (member, through) = match store.node_member(gid, &node).await {
            Ok(NodeStanding::Itself(m)) => (m, None),
            Ok(NodeStanding::Through {
                member,
                signing_key,
                ..
            }) => (member, Some(signing_key)),
            Ok(NodeStanding::NotMember) => {
                self.w().bump(ROOMS_VOICE_NOT_STANDING);
                return None;
            }
            Ok(NodeStanding::Waiting(_)) | Err(_) => {
                self.w().bump(ROOMS_VOICE_STANDING_WAITS);
                self.voice_recheck(room, now_ms);
                return None;
            }
        };
        match member {
            RoomMember::Member {
                identity,
                verifying_key,
                ..
            } => match through {
                None => Some((identity, key_ref(&verifying_key))),
                Some(Some(key)) => Some((identity, Some(key))),
                Some(None) => {
                    self.w().bump(ROOMS_VOICE_NO_SIGNING_KEY);
                    self.voice_recheck(room, now_ms);
                    None
                }
            },
            RoomMember::NotMember => {
                self.w().bump(ROOMS_VOICE_NOT_STANDING);
                None
            }
            RoomMember::Waiting(_) => {
                self.w().bump(ROOMS_VOICE_STANDING_WAITS);
                self.voice_recheck(room, now_ms);
                None
            }
        }
    }

    /// What the store says of this device's live mints in `room`: for each,
    /// the keys it has not reached (persist `key_grants::unreached`); for the
    /// keys of `voices`, the earlier-shape grants this node's voice wrote
    /// them, naming a minter this device minted under; and what is granted
    /// here and pending. `None` (counted) where a read fails or waits.
    async fn read_reach(
        &self,
        store: &dyn StorePort,
        room: &RoomId,
        live: &[Ep],
        voices: &[&VoiceKeys],
        wrap: BTreeSet<String>,
        who: (&str, &BTreeSet<String>),
    ) -> Option<Reach> {
        let (own_voice, minters) = who;
        let mut unreached = BTreeMap::new();
        for ep in live {
            match store.unreached(&room.0, &ep.0, ep.1).await {
                Ok(Unreached::Keys(k)) => {
                    unreached.insert(ep.clone(), k.into_iter().collect());
                }
                Ok(Unreached::Waiting(_)) | Err(_) => {
                    self.w().bump(ROOMS_VOICE_GRANTS_WAIT);
                    return None;
                }
            }
        }
        let mut earlier: HashMap<String, BTreeSet<Ep>> = HashMap::new();
        for v in voices {
            // A voice is named by its first key: earlier-shape grants to that
            // key are about the voice's name.
            let mut subs: Vec<&str> = vec![v.voice.as_str()];
            subs.extend(
                v.keys
                    .iter()
                    .map(|k| k.key.as_str())
                    .filter(|k| *k != v.voice),
            );
            for sub in subs {
                let Ok(rows) = store.earlier_grants_about(sub, &room.0).await else {
                    self.w().bump(ROOMS_VOICE_GRANTS_WAIT);
                    return None;
                };
                for g in rows {
                    if g.author.as_deref() == Some(own_voice) && minters.contains(&g.minter) {
                        earlier
                            .entry(sub.to_owned())
                            .or_default()
                            .insert((g.minter, g.epoch));
                    }
                }
            }
        }
        let mut pending: HashMap<String, BTreeSet<Ep>> = HashMap::new();
        for (r, k, ep) in self.w().voice.pending.keys() {
            if *r == room.0 {
                pending.entry(k.clone()).or_default().insert(ep.clone());
            }
        }
        Some(Reach {
            wrap,
            unreached,
            earlier,
            pending,
        })
    }

    /// A key owed nothing: settled until this device mints again. The
    /// epochs it can no longer be given are counted here, once.
    fn settle(&self, key: (String, String), mints: Mints, expired: u64) {
        let mut w = self.w();
        if w.voice.settled.len() >= self.cfg.max_voice_settled {
            w.voice.settled.clear();
        }
        w.voice.settled.insert(key, mints);
        w.bump(ROOMS_VOICE_KEY_SETTLED);
        for _ in 0..expired {
            w.bump(ROOMS_VOICE_EPOCH_EXPIRED);
        }
    }

    /// This device's CURRENT epoch under each minter: a key the minter's
    /// wrap set gains is granted it, whatever the voice's other keys hold
    /// (CC 4.4.3.16).
    fn current_epochs(&self, room: &RoomId, minters: &BTreeSet<String>) -> BTreeSet<Ep> {
        minters
            .iter()
            .filter_map(|m| self.rooms.current_key(room, m))
            .map(|(n, _)| (n.minter, n.epoch))
            .collect()
    }

    /// This node's own voice and room key in `room`, and the room's seated
    /// voices; `None` (counted, and read again later where it is a wait)
    /// when either cannot be read.
    async fn room_reads(
        &self,
        store: &dyn StorePort,
        room: &RoomId,
        now_ms: u64,
    ) -> Option<(String, Option<String>, Vec<VoiceKeys>)> {
        let Some(gid) = room_group_id(&room.0) else {
            self.w().bump(ROOMS_VOICE_NOT_A_GROUP);
            return None;
        };
        let (own_voice, own_key) = self.own_voice(store, room, &gid, now_ms).await?;
        match store.room_voices(&gid).await {
            Ok(RoomVoices::Seated(v)) => {
                self.w().bump(ROOMS_VOICE_ROOM_READ);
                Some((own_voice, own_key, v))
            }
            Ok(RoomVoices::Waiting(_)) | Err(_) => {
                self.w().bump(ROOMS_VOICE_ROOM_WAITS);
                self.voice_recheck(room, now_ms);
                None
            }
        }
    }

    /// This device's LIVE mints in `room`: within the room's archive window,
    /// or each minter's newest (never deleted).
    fn live_mints(
        &self,
        room: &RoomId,
        own: &[OwnMint],
        newest: &BTreeMap<String, u64>,
        now_ms: u64,
    ) -> Vec<Ep> {
        let cutoff = self
            .w()
            .archive
            .get(&room.0)
            .copied()
            .flatten()
            .map(|window| now_ms.saturating_sub(window));
        own.iter()
            .filter(|m| {
                newest.get(&m.name.minter) == Some(&m.name.epoch)
                    || cutoff.is_none_or(|c| m.minted_at_ms >= c)
            })
            .map(|m| (m.name.minter.clone(), m.name.epoch))
            .collect()
    }

    async fn voice_room(
        &self,
        store: &dyn StorePort,
        room: &RoomId,
        now_ms: u64,
        budget: &mut usize,
        out: &mut Vec<RoomsOut>,
    ) {
        let own = self.rooms.own_mints(room);
        let Some(OwnSummary {
            newest,
            mints,
            minters,
            distinct,
            expired,
        }) = OwnSummary::of(&own)
        else {
            return;
        };
        let Some((own_voice, own_key, voices)) = self.room_reads(store, room, now_ms).await else {
            return;
        };
        let who = (own_voice.as_str(), &minters);
        let Some(signer) = signer_roster(&voices, &own_voice, own_key.as_deref()) else {
            self.w().bump(ROOMS_VOICE_SIGNER_ROSTER_NOT_HELD);
            self.voice_recheck(room, now_ms);
            return;
        };
        let current = self.current_epochs(room, &minters);
        let settled = |k: &str| {
            k == own_key.as_deref().unwrap_or_default()
                || self.w().voice.settled.get(&(room.0.clone(), k.to_owned())) == Some(&mints)
        };
        let open: Vec<&VoiceKeys> = voices
            .iter()
            .filter(|v| v.keys.iter().any(|k| !settled(&k.key)))
            .collect();
        if open.is_empty() {
            return;
        }
        let live = self.live_mints(room, &own, &newest, now_ms);
        let wrap = voices
            .iter()
            .flat_map(|v| v.keys.iter().map(|k| k.key.clone()))
            .collect();
        let Some(reach) = self.read_reach(store, room, &live, &open, wrap, who).await else {
            self.voice_recheck(room, now_ms);
            return;
        };
        let mut retry = false;
        'voices: for v in open {
            let mine = v.voice == own_voice;
            for k in v.keys.iter().filter(|k| !settled(&k.key)) {
                let Some((kem, roster)) = self.grant_target(k, &v.voice) else {
                    retry |= k.kem_xwing.is_some();
                    continue;
                };
                // What the voice holds through its OTHER keys (all of this
                // device's own epochs for its own voice), this device's
                // current epochs, and what this key was wrapped in the
                // earlier shape.
                let mut owed: BTreeSet<Ep> = if mine {
                    distinct.clone()
                } else {
                    v.keys
                        .iter()
                        .filter(|o| o.key != k.key)
                        .flat_map(|o| reach.held_through(&o.key))
                        .collect()
                };
                owed.extend(current.iter().cloned());
                owed.extend(reach.earlier(&k.key));
                let to = Target {
                    room,
                    voice: &v.voice,
                    key: &k.key,
                    roster,
                    signer_roster: &signer,
                    kem,
                };
                let round = self
                    .grant_key(&own, &owed, &reach, &to, now_ms, budget)
                    .await;
                retry |= round.retry;
                let made = !round.grants.is_empty();
                if made {
                    out.push(RoomsOut::VoiceKeyGrants {
                        room: room.clone(),
                        voice: v.voice.clone(),
                        key: k.key.clone(),
                        grants: round.grants,
                        past_window: round.past_window,
                        expired,
                    });
                } else if !round.retry {
                    self.settle((room.0.clone(), k.key.clone()), mints, expired);
                }
                retry |= made;
                if *budget == 0 {
                    self.w().bump(ROOMS_VOICE_DEFERRED);
                    self.w().voice.dirty.insert(room.0.clone());
                    break 'voices;
                }
            }
        }
        if retry {
            self.voice_recheck(room, now_ms);
        }
    }

    /// The key's X-Wing key and the roster heads a grant to it cites; `None`
    /// (counted) where the key has no X-Wing key here, or a further key of a
    /// voice has no roster head held: no grant is made to it yet.
    fn grant_target<'k>(
        &self,
        k: &'k VoiceKey,
        voice: &str,
    ) -> Option<(&'k [u8; 1216], &'k [RowId])> {
        let Some(kem) = k.kem_xwing.as_deref() else {
            self.w().bump(ROOMS_VOICE_KEY_NO_KEM);
            return None;
        };
        if k.roster.is_empty() && k.key != voice {
            self.w().bump(ROOMS_VOICE_ROSTER_NOT_HELD);
            return None;
        }
        Some((kem, &k.roster))
    }

    async fn grant_key(
        &self,
        own: &[OwnMint],
        owed: &BTreeSet<Ep>,
        reach: &Reach,
        to: &Target<'_>,
        now_ms: u64,
        budget: &mut usize,
    ) -> KeyRound {
        let (room, key) = (to.room, to.key);
        let mut r = KeyRound {
            grants: Vec::new(),
            past_window: 0,
            retry: false,
        };
        for m in own {
            let e: Ep = (m.name.minter.clone(), m.name.epoch);
            if !owed.contains(&e) {
                self.w().bump(ROOMS_VOICE_EPOCH_NOT_THE_VOICES);
                continue;
            }
            if !reach.unreached.contains_key(&e) {
                // Not live: held here past the archive window.
                r.past_window += 1;
                self.w().bump(ROOMS_VOICE_EPOCH_PAST_WINDOW);
                continue;
            }
            if reach.reached(key, &e) {
                let mut w = self.w();
                w.voice
                    .unwritten
                    .remove(&(room.0.clone(), key.to_owned(), e.clone()));
                w.bump(ROOMS_VOICE_EPOCH_HELD);
                continue;
            }
            if reach.pending(key, &e) {
                // Granted; its row is not read as a reach yet: read again,
                // do not settle.
                r.retry = true;
                continue;
            }
            if *budget == 0 {
                r.retry = true;
                break;
            }
            {
                let mut w = self.w();
                if w.voice.pending.len() >= self.cfg.max_voice_pending {
                    w.bump(ROOMS_VOICE_PENDING_FULL);
                    r.retry = true;
                    break;
                }
            }
            let Ok(grant) = self.rooms.grant_to_room_key(&m.handle, to.kem).await else {
                self.w().bump(ROOMS_VOICE_GRANT_FAILED);
                r.retry = true;
                continue;
            };
            *budget -= 1;
            {
                let mut w = self.w();
                if w.voice
                    .unwritten
                    .remove(&(room.0.clone(), key.to_owned(), e.clone()))
                {
                    w.bump(ROOMS_VOICE_GRANT_UNWRITTEN);
                }
                if reach.earlier(key).contains(&e) {
                    w.bump(ROOMS_VOICE_EARLIER_REGRANTED);
                }
                w.voice
                    .pending
                    .insert((room.0.clone(), key.to_owned(), e), now_ms);
                w.bump(ROOMS_VOICE_KEY_GRANTED);
            }
            r.grants.push(GrantOut {
                recipient: key.to_owned(),
                voice: to.voice.to_owned(),
                roster: to.roster.to_vec(),
                signer_roster: to.signer_roster.to_vec(),
                name: m.name.clone(),
                grant,
            });
        }
        r
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::many_single_char_names
)]
mod tests {
    use std::sync::Arc;

    use base64::Engine as _;
    use ciris_crypto::composite::CompositeSigningKey;
    use ciris_crypto::xwing::XWingSecretKey;

    use super::*;
    use crate::mesh::wire::rooms::{Recipient, RoomsWireConfig};
    use crate::rooms::keys::{OpenOutcome, RecipientKey};
    use crate::rooms::store::MemoryRoomStateStore;
    use crate::store_port::mem::{IdRule, MemStore};
    use crate::store_port::{ConcludedGrant, EarlierGrant, RowId, VoiceKey, VoiceKeys};

    const GID: [u8; 32] = [0x77; 32];
    const KID: [u8; 32] = [0x40; 32];

    fn iref(b: u8) -> String {
        ciris_verify_core::edition2::identity_ref(&[b; 32])
    }

    fn room() -> RoomId {
        RoomId(format!(
            "group-{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(GID)
        ))
    }

    fn cfg() -> RoomsWireConfig {
        RoomsWireConfig {
            voice_grants: true,
            ..RoomsWireConfig::default()
        }
    }

    /// A room key: its secret, its X-Wing public key, a composite verifying key.
    struct Key {
        sk: XWingSecretKey,
        r: String,
        vk: Vec<u8>,
    }

    fn key(seed: u8) -> Key {
        let sk = XWingSecretKey::generate().unwrap();
        let c = CompositeSigningKey::from_seeds(&[seed ^ 0x55; 32], &[seed; 32]);
        let vk = c.public_key().as_bytes().to_vec();
        Key {
            r: key_ref(&vk).unwrap(),
            sk,
            vk,
        }
    }

    impl Key {
        fn voice_key(&self) -> VoiceKey {
            VoiceKey {
                key: self.r.clone(),
                kem_xwing: Some(RecipientKey::of(&self.sk).0),
                roster: vec![RowId([0x5e; 32])],
            }
        }
        fn recipient(&self) -> Recipient {
            Recipient::RoomKey {
                id: self.r.clone(),
                voice: self.r.clone(),
                roster: Vec::new(),
                key: RecipientKey::of(&self.sk).0,
            }
        }
    }

    /// The minter's wire (this node, `iref(0x11)`), with epochs minted at the
    /// given times, each granted to `to` (the voice's first key).
    async fn minter(times: &[u64], to: &Key) -> RoomsWire {
        let s = Arc::new(MemoryRoomStateStore::new());
        let w = RoomsWire::open(s, iref(0x11), cfg()).await.unwrap();
        for t in times {
            w.mint_for_recipients(&room(), *t, &[to.recipient()], &[])
                .await
                .unwrap();
        }
        w
    }

    /// This node's own voice `voice-o` as the room read lists it: seated
    /// through `own`, an added key of the voice, with its seating heads.
    fn own_seat(own: &Key) -> VoiceKeys {
        VoiceKeys {
            voice: "voice-o".into(),
            keys: vec![own.voice_key()],
        }
    }

    /// This node stands in the room through `own` of voice `voice`.
    fn standing(store: &MemStore, voice: &str, own: &Key) {
        standing_signed(store, voice, own, Some(own.r.clone()));
    }

    /// This node stands in the room through a binding whose member reading
    /// names `member` and whose voice statement `signing` signed.
    fn standing_signed(store: &MemStore, voice: &str, member: &Key, signing: Option<String>) {
        store.set_node_member(
            GID,
            [0x11; 32],
            NodeStanding::Through {
                binding: RowId([0xb1; 32]),
                member: RoomMember::Member {
                    identity: voice.to_owned(),
                    verifying_key: member.vk.clone(),
                    over: [0; 32],
                },
                signing_key: signing,
            },
        );
    }

    /// A concluding rc23 grant of this minter's epoch, wrapped to `key`.
    fn grant(epoch: u64, key: &Key) -> ConcludedGrant {
        grant_by(&iref(0x11), epoch, key)
    }

    fn epochs(out: &[RoomsOut]) -> Vec<(String, Vec<u64>)> {
        out.iter()
            .filter_map(|e| match e {
                RoomsOut::VoiceKeyGrants { key, grants, .. } => {
                    Some((key.clone(), grants.iter().map(|g| g.name.epoch).collect()))
                }
                _ => None,
            })
            .collect()
    }

    #[tokio::test]
    async fn voice_grant_another_voices_new_key_gets_only_what_its_sibling_holds() {
        let (own, k1, k2) = (key(1), key(2), key(3));
        let w = minter(&[10, 20, 30], &own).await;
        let store = MemStore::new(IdRule::Sha256);
        standing(&store, "voice-o", &own);
        store.set_room_voices(
            GID,
            RoomVoices::Seated(vec![
                VoiceKeys {
                    voice: "voice-o".into(),
                    keys: vec![own.voice_key()],
                },
                VoiceKeys {
                    voice: "voice-v".into(),
                    keys: vec![k1.voice_key(), k2.voice_key()],
                },
            ]),
        );
        // V joined at epoch 2: its first key holds 2 and 3 from this minter.
        // A grant by another author, or naming another minter, proves nothing.
        store.hold_concluded_grant("voice-v", grant(2, &k1));
        store.hold_concluded_grant("voice-v", grant(3, &k1));
        // An earlier-shape grant another voice wrote proves nothing.
        store.hold_earlier_grant(&k1.r, earlier(1, "voice-x"));
        let out = w.voice_pass(&store, 100, true).await;
        assert_eq!(epochs(&out), vec![(k2.r.clone(), vec![2, 3])]);
        let c = w.counts();
        assert_eq!(c.get(ROOMS_VOICE_KEY_GRANTED), Some(&2));
        assert!(
            c.get(ROOMS_VOICE_EPOCH_NOT_THE_VOICES)
                .copied()
                .unwrap_or(0)
                >= 1
        );
        // The grants open with the new key's own secret.
        let b = RoomsWire::open(
            Arc::new(MemoryRoomStateStore::new()),
            iref(0x22),
            RoomsWireConfig::default(),
        )
        .await
        .unwrap();
        let RoomsOut::VoiceKeyGrants { grants, .. } = &out[0] else {
            panic!("a voice grant")
        };
        for g in grants {
            let (i, _) = b
                .install_room_grant(&g.name, &g.grant.wrapped_dek, &k2.sk, 0)
                .await
                .unwrap();
            assert!(matches!(i, crate::rooms::keys::Installed::New(_)));
        }
        // A re-run while the grants are pending grants nothing new.
        assert!(epochs(&w.voice_pass(&store, 200, true).await).is_empty());
        // The host wrote the rows; past the pending window nothing new either,
        // and the key is settled.
        for e in [2, 3] {
            store.hold_concluded_grant("voice-v", grant(e, &k2));
        }
        let later = 200 + cfg().voice_pending_ms + 1;
        assert!(epochs(&w.voice_pass(&store, later, true).await).is_empty());
        let c = w.counts();
        assert_eq!(c.get(ROOMS_VOICE_KEY_GRANTED), Some(&2));
        assert!(c.get(ROOMS_VOICE_KEY_SETTLED).copied().unwrap_or(0) >= 2);
    }

    #[tokio::test]
    async fn voice_grant_own_voices_new_key_gets_every_epoch_and_the_own_key_none() {
        let (own, b) = (key(1), key(4));
        let w = minter(&[10, 20, 30], &own).await;
        let store = MemStore::new(IdRule::Sha256);
        standing(&store, "voice-o", &own);
        store.set_room_voices(
            GID,
            RoomVoices::Seated(vec![VoiceKeys {
                voice: "voice-o".into(),
                keys: vec![own.voice_key(), b.voice_key()],
            }]),
        );
        let out = w.voice_pass(&store, 100, true).await;
        assert_eq!(epochs(&out), vec![(b.r.clone(), vec![1, 2, 3])]);
        // Every earlier seal opens at B after the install.
        let bw = RoomsWire::open(
            Arc::new(MemoryRoomStateStore::new()),
            iref(0x22),
            RoomsWireConfig::default(),
        )
        .await
        .unwrap();
        let RoomsOut::VoiceKeyGrants { grants, .. } = &out[0] else {
            panic!("a voice grant")
        };
        for g in grants {
            bw.install_room_grant(&g.name, &g.grant.wrapped_dek, &b.sk, 0)
                .await
                .unwrap();
        }
        let sealed = w.seal_body(&room(), "voice-o", &KID, b"3", b"aad").unwrap();
        let opened = bw
            .open_body(
                &room(),
                &sealed.minter,
                sealed.epoch,
                "voice-o",
                &KID,
                &sealed.sealed,
                b"aad",
            )
            .await
            .unwrap();
        assert!(matches!(opened, OpenOutcome::Plain { ref bytes, .. } if bytes == b"3"));
    }

    #[tokio::test]
    async fn voice_grant_past_the_archive_window_is_counted_and_not_granted() {
        let (own, b) = (key(1), key(5));
        let w = minter(&[0, 1_000, 2_000, 100_000], &own).await;
        // Epoch 1 is deleted after the window; 2 and 3 are held but past it.
        assert!(w.set_archive_window(&room(), Some(10_000)));
        assert_eq!(
            w.store()
                .expire_older_than(&room(), 500, 100_500)
                .await
                .unwrap(),
            1
        );
        let store = MemStore::new(IdRule::Sha256);
        standing(&store, "voice-o", &own);
        store.set_room_voices(
            GID,
            RoomVoices::Seated(vec![VoiceKeys {
                voice: "voice-o".into(),
                keys: vec![own.voice_key(), b.voice_key()],
            }]),
        );
        let out = w.voice_pass(&store, 100_500, true).await;
        assert_eq!(epochs(&out), vec![(b.r.clone(), vec![4])]);
        let RoomsOut::VoiceKeyGrants {
            past_window,
            expired,
            ..
        } = &out[0]
        else {
            panic!("a voice grant")
        };
        assert_eq!((*past_window, *expired), (2, 1));
        assert_eq!(w.counts().get(ROOMS_VOICE_EPOCH_PAST_WINDOW), Some(&2));
    }

    #[tokio::test]
    async fn voice_grant_a_device_that_minted_nothing_grants_nothing() {
        let (own, b) = (key(1), key(6));
        let a = minter(&[10], &own).await;
        // This device holds A's key by a grant; it minted none.
        let s = Arc::new(MemoryRoomStateStore::new());
        let w = RoomsWire::open(s, iref(0x11), cfg()).await.unwrap();
        let round = a
            .grant_current_to(&room(), &iref(0x11), &[own.recipient()], &[], 0)
            .await
            .unwrap();
        let g = &round.grants[0];
        w.install_room_grant(&g.name, &g.grant.wrapped_dek, &own.sk, 0)
            .await
            .unwrap();
        let store = MemStore::new(IdRule::Sha256);
        standing(&store, "voice-o", &own);
        store.set_room_voices(
            GID,
            RoomVoices::Seated(vec![VoiceKeys {
                voice: "voice-o".into(),
                keys: vec![own.voice_key(), b.voice_key()],
            }]),
        );
        assert!(w.voice_pass(&store, 100, true).await.is_empty());
        assert_eq!(w.counts().get(ROOMS_VOICE_ROOM_READ), None);
    }

    #[tokio::test]
    async fn voice_grant_a_wait_is_read_again_later_and_no_change_reads_nothing() {
        let (own, b) = (key(1), key(7));
        let w = minter(&[10], &own).await;
        let store = MemStore::new(IdRule::Sha256);
        standing(&store, "voice-o", &own);
        // The room's voices are not readable yet: a wait, read again later.
        assert!(w.voice_pass(&store, 100, true).await.is_empty());
        assert_eq!(w.counts().get(ROOMS_VOICE_ROOM_WAITS), Some(&1));
        store.set_room_voices(
            GID,
            RoomVoices::Seated(vec![VoiceKeys {
                voice: "voice-o".into(),
                keys: vec![own.voice_key(), b.voice_key()],
            }]),
        );
        // No change and before the recheck: nothing is read.
        assert!(w.voice_pass(&store, 200, false).await.is_empty());
        assert_eq!(w.counts().get(ROOMS_VOICE_ROOM_READ), None);
        // The recheck comes due.
        let out = w
            .voice_pass(&store, 100 + cfg().voice_pending_ms, false)
            .await;
        assert_eq!(epochs(&out), vec![(b.r.clone(), vec![1])]);
    }

    /// Put a row of `family` into the in-memory store (its feed names it).
    async fn put_row(store: &MemStore, bytes: &[u8], family: &str) {
        let (id, _) = store.ids_for(bytes).unwrap();
        store.set_family_of_statement(id, family);
        store.put(Arc::from(bytes), None).await.unwrap();
    }

    #[tokio::test]
    async fn voice_grant_chat_rows_read_no_room_and_a_voice_occurrence_runs_the_pass() {
        let (own, b) = (key(1), key(8));
        let w = minter(&[10], &own).await;
        let store = MemStore::new(IdRule::Sha256);
        standing(&store, "voice-o", &own);
        store.set_room_voices(
            GID,
            RoomVoices::Seated(vec![VoiceKeys {
                voice: "voice-o".into(),
                keys: vec![own.voice_key()],
            }]),
        );
        // Start: the sweep reads the room once; the feed is read to its end.
        assert!(w.voice_pass(&store, 100, false).await.is_empty());
        assert_eq!(store.room_voices_reads(), 1);
        // Three store changes with chat rows only: no room is read.
        for (i, t) in [200u64, 300, 400].into_iter().enumerate() {
            put_row(&store, format!("chat-{i}").as_bytes(), "chat:message:v1").await;
            assert!(w.voice_pass(&store, t, true).await.is_empty());
        }
        assert_eq!(store.room_voices_reads(), 1, "chat rows read no room");
        assert_eq!(w.counts().get(ROOMS_VOICE_PASS_SKIPPED), Some(&3));
        // B's key joins the voice: the occurrence row runs the pass.
        store.set_room_voices(
            GID,
            RoomVoices::Seated(vec![VoiceKeys {
                voice: "voice-o".into(),
                keys: vec![own.voice_key(), b.voice_key()],
            }]),
        );
        put_row(&store, b"occurrence-of-b", "identity:occurrence").await;
        let out = w.voice_pass(&store, 500, true).await;
        assert_eq!(store.room_voices_reads(), 2);
        assert_eq!(epochs(&out), vec![(b.r.clone(), vec![1])]);
        assert_eq!(w.counts().get(ROOMS_VOICE_FEED_MARKED), Some(&2));
    }

    /// A writer mints under its VOICE, as a room's host does (the minter
    /// named in the store's grant rows is the voice, not this node's key).
    async fn voice_minter(voice: &str, to: &Key, epochs: u64) -> RoomsWire {
        let s = Arc::new(MemoryRoomStateStore::new());
        let w = RoomsWire::open(s, iref(0x11), cfg()).await.unwrap();
        for e in 1..=epochs {
            let (_, h) = w.store().mint(&room(), voice, e, e * 10).await.unwrap();
            w.store()
                .grant_to_room_key(&h, &RecipientKey::of(&to.sk).0)
                .await
                .unwrap();
        }
        w
    }

    fn grant_by(minter: &str, epoch: u64, key: &Key) -> ConcludedGrant {
        ConcludedGrant {
            row: RowId([u8::try_from(epoch).unwrap_or(0); 32]),
            key: key.r.clone(),
            room: room().0,
            minter: minter.to_owned(),
            epoch,
            wrap_algorithm: "xwing_hpke_aes256_gcm_hkdf_sha256".into(),
            wrapped_dek: Vec::new(),
        }
    }

    #[tokio::test]
    async fn voice_grant_a_minter_under_its_voice_grants_another_persons_new_key_and_stops_at_the_row(
    ) {
        // Bob minted epoch 1 under his voice and granted it to Alice's key
        // A (the store holds that row, minter Bob's voice). Alice's voice
        // gains K: Bob grants K epoch 1.
        let (bob, a, k) = (key(11), key(12), key(13));
        let w = voice_minter("voice-b", &a, 1).await;
        let store = MemStore::new(IdRule::Sha256);
        standing(&store, "voice-b", &bob);
        store.set_room_voices(
            GID,
            RoomVoices::Seated(vec![
                VoiceKeys {
                    voice: "voice-b".into(),
                    keys: vec![bob.voice_key()],
                },
                VoiceKeys {
                    voice: "voice-a".into(),
                    keys: vec![a.voice_key(), k.voice_key()],
                },
            ]),
        );
        store.hold_concluded_grant("voice-a", grant_by("voice-b", 1, &a));
        let out = w.voice_pass(&store, 100, true).await;
        assert_eq!(epochs(&out), vec![(k.r.clone(), vec![1])]);
        let RoomsOut::VoiceKeyGrants { grants, .. } = &out[0] else {
            panic!("a voice grant")
        };
        assert_eq!(grants[0].name.minter, "voice-b");
        // The host writes the row as the contract says (minter: the grant's
        // name). Past the pending window nothing is made again.
        store.hold_concluded_grant("voice-a", grant_by("voice-b", 1, &k));
        for t in [
            100 + cfg().voice_pending_ms + 1,
            100 + 3 * cfg().voice_pending_ms,
        ] {
            assert!(w.voice_pass(&store, t, true).await.is_empty());
        }
        let c = w.counts();
        assert_eq!(c.get(ROOMS_VOICE_KEY_GRANTED), Some(&1));
        assert_eq!(c.get(ROOMS_VOICE_GRANT_UNWRITTEN), None);
        assert!(c.get(ROOMS_VOICE_KEY_SETTLED).copied().unwrap_or(0) >= 1);
    }

    #[tokio::test]
    async fn voice_grant_a_new_key_gets_the_minters_current_epoch_even_if_its_voice_lacks_it() {
        // V's first key holds epoch 1 only (say it had no wrap key when 2
        // was minted). Its new key gets 1 (the voice holds it) and 2 (the
        // minter's current epoch, CC 4.4.3.16); the first key gets 2 too.
        let (own, k1, k2) = (key(1), key(21), key(22));
        let w = minter(&[10, 20], &own).await;
        let store = MemStore::new(IdRule::Sha256);
        standing(&store, "voice-o", &own);
        store.set_room_voices(
            GID,
            RoomVoices::Seated(vec![
                own_seat(&own),
                VoiceKeys {
                    voice: "voice-v".into(),
                    keys: vec![k1.voice_key(), k2.voice_key()],
                },
            ]),
        );
        store.hold_concluded_grant("voice-v", grant(1, &k1));
        let out = w.voice_pass(&store, 100, true).await;
        let mut got = epochs(&out);
        got.sort();
        let mut want = vec![(k1.r.clone(), vec![2]), (k2.r.clone(), vec![1, 2])];
        want.sort();
        assert_eq!(got, want);
    }

    /// A grant of the earlier shape (no `recipient_key`; its `sub` the key).
    fn earlier(epoch: u64, author: &str) -> EarlierGrant {
        EarlierGrant {
            room: room().0,
            minter: iref(0x11),
            epoch,
            author: Some(author.to_owned()),
        }
    }

    #[tokio::test]
    async fn voice_grant_a_key_held_only_by_earlier_shape_grants_is_granted_again_in_rc23_shape() {
        // K1 was wrapped epochs 1 and 2 by grants of the earlier shape; the
        // flag day leaves them unread. K1 and its sibling K2 are each
        // granted 1, 2 and the current 3, addressed to the voice.
        let (own, k1, k2) = (key(1), key(31), key(32));
        let w = minter(&[10, 20, 30], &own).await;
        let store = MemStore::new(IdRule::Sha256);
        standing(&store, "voice-o", &own);
        store.set_room_voices(
            GID,
            RoomVoices::Seated(vec![
                own_seat(&own),
                VoiceKeys {
                    voice: "voice-v".into(),
                    keys: vec![k1.voice_key(), k2.voice_key()],
                },
            ]),
        );
        for e in [1, 2] {
            store.hold_earlier_grant(&k1.r, earlier(e, "voice-o"));
        }
        let out = w.voice_pass(&store, 100, true).await;
        let mut got = epochs(&out);
        got.sort();
        let mut want = vec![(k1.r.clone(), vec![1, 2, 3]), (k2.r.clone(), vec![1, 2, 3])];
        want.sort();
        assert_eq!(got, want);
        for e in &out {
            let RoomsOut::VoiceKeyGrants {
                voice, key, grants, ..
            } = e
            else {
                continue;
            };
            assert!(grants
                .iter()
                .all(|g| g.voice == *voice && g.recipient == *key && !g.roster.is_empty()));
            // Signed by this device's added room key: each grant cites the
            // heads seating it (persist v62.8 `signer_roster`).
            assert!(grants
                .iter()
                .all(|g| g.signer_roster == own.voice_key().roster));
        }
        assert_eq!(w.counts().get(ROOMS_VOICE_EARLIER_REGRANTED), Some(&2));
    }

    #[tokio::test]
    async fn voice_grant_a_key_whose_seating_head_is_not_held_gets_no_grant() {
        let (own, k1, k2) = (key(1), key(41), key(42));
        let w = minter(&[10], &own).await;
        let store = MemStore::new(IdRule::Sha256);
        standing(&store, "voice-o", &own);
        let mut lost = k2.voice_key();
        lost.roster = Vec::new();
        store.set_room_voices(
            GID,
            RoomVoices::Seated(vec![
                own_seat(&own),
                VoiceKeys {
                    voice: "voice-v".into(),
                    keys: vec![k1.voice_key(), lost],
                },
            ]),
        );
        store.hold_concluded_grant("voice-v", grant(1, &k1));
        let out = w.voice_pass(&store, 100, true).await;
        assert!(epochs(&out).is_empty(), "{out:?}");
        let c = w.counts();
        assert_eq!(c.get(ROOMS_VOICE_ROSTER_NOT_HELD), Some(&1));
        assert_eq!(c.get(ROOMS_VOICE_KEY_GRANTED), None);
    }

    #[tokio::test]
    async fn voice_grant_signs_nothing_while_its_own_added_key_has_no_seating_heads() {
        // This device signs with an added room key of its voice; the read
        // gives no heads seating it, so a grant would conclude nothing
        // (persist v62.8): the room grants nothing, counts it, and is read
        // again.
        let (own, k1) = (key(1), key(61));
        let w = minter(&[10], &own).await;
        let store = MemStore::new(IdRule::Sha256);
        standing(&store, "voice-o", &own);
        let mut unseated = own.voice_key();
        unseated.roster = Vec::new();
        store.set_room_voices(
            GID,
            RoomVoices::Seated(vec![
                VoiceKeys {
                    voice: "voice-o".into(),
                    keys: vec![unseated],
                },
                VoiceKeys {
                    voice: "voice-v".into(),
                    keys: vec![k1.voice_key()],
                },
            ]),
        );
        let out = w.voice_pass(&store, 100, true).await;
        assert!(epochs(&out).is_empty(), "{out:?}");
        let c = w.counts();
        assert_eq!(c.get(ROOMS_VOICE_SIGNER_ROSTER_NOT_HELD), Some(&1));
        assert_eq!(c.get(ROOMS_VOICE_KEY_GRANTED), None);
    }

    #[tokio::test]
    async fn voice_grant_cites_the_roster_of_the_key_that_signed_its_binding_not_the_member_readings(
    ) {
        // As production writes it: this device's added room key RK signs the
        // node's in-room binding as its VOICE (CC 3.1.3.2), so the member
        // reading names the voice's FIRST key. The binding's signing key is
        // RK; every grant cites RK's seating heads, not the first key's
        // empty roster, and RK is owed nothing.
        let (first, rk, k1) = (key(1), key(2), key(71));
        let w = minter(&[10], &first).await;
        let store = MemStore::new(IdRule::Sha256);
        standing_signed(&store, &first.r, &first, Some(rk.r.clone()));
        let mut first_seat = first.voice_key();
        first_seat.roster = vec![RowId([0x10; 32])];
        let mut rk_seat = rk.voice_key();
        rk_seat.roster = vec![RowId([0x2a; 32])];
        store.set_room_voices(
            GID,
            RoomVoices::Seated(vec![
                VoiceKeys {
                    voice: first.r.clone(),
                    keys: vec![first_seat, rk_seat],
                },
                VoiceKeys {
                    voice: "voice-v".into(),
                    keys: vec![k1.voice_key()],
                },
            ]),
        );
        let out = w.voice_pass(&store, 100, true).await;
        let grants: Vec<&GrantOut> = out
            .iter()
            .filter_map(|e| match e {
                RoomsOut::VoiceKeyGrants { grants, .. } => Some(grants.iter()),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(!grants.is_empty(), "{out:?}");
        assert!(
            grants
                .iter()
                .all(|g| g.signer_roster == vec![RowId([0x2a; 32])]),
            "{grants:?}"
        );
        assert!(grants.iter().all(|g| g.recipient != rk.r));
    }

    #[tokio::test]
    async fn voice_grant_grants_nothing_while_its_bindings_signing_key_is_not_presented() {
        let (own, k1) = (key(1), key(81));
        let w = minter(&[10], &own).await;
        let store = MemStore::new(IdRule::Sha256);
        standing_signed(&store, "voice-o", &own, None);
        store.set_room_voices(
            GID,
            RoomVoices::Seated(vec![
                own_seat(&own),
                VoiceKeys {
                    voice: "voice-v".into(),
                    keys: vec![k1.voice_key()],
                },
            ]),
        );
        let out = w.voice_pass(&store, 100, true).await;
        assert!(epochs(&out).is_empty(), "{out:?}");
        let c = w.counts();
        assert_eq!(c.get(ROOMS_VOICE_NO_SIGNING_KEY), Some(&1));
        assert_eq!(c.get(ROOMS_VOICE_KEY_GRANTED), None);
    }

    #[tokio::test]
    async fn voice_grant_is_off_by_default_and_then_reads_and_emits_nothing() {
        let (own, b) = (key(1), key(51));
        let s = Arc::new(MemoryRoomStateStore::new());
        let w = RoomsWire::open(s, iref(0x11), RoomsWireConfig::default())
            .await
            .unwrap();
        assert!(!RoomsWireConfig::default().voice_grants);
        w.mint_for_recipients(&room(), 10, &[own.recipient()], &[])
            .await
            .unwrap();
        let store = MemStore::new(IdRule::Sha256);
        standing(&store, "voice-o", &own);
        store.set_room_voices(
            GID,
            RoomVoices::Seated(vec![VoiceKeys {
                voice: "voice-o".into(),
                keys: vec![own.voice_key(), b.voice_key()],
            }]),
        );
        put_row(&store, b"occurrence-of-b", "identity:occurrence").await;
        // The same store, with the pass on, grants B (the other tests); off,
        // nothing is read, emitted or counted, on a change or a sweep.
        for (t, changed) in [(100, true), (200, true), (100 + 10 * 600_000, false)] {
            assert!(w.voice_pass(&store, t, changed).await.is_empty());
        }
        assert_eq!(store.room_voices_reads(), 0);
        assert!(
            w.counts().keys().all(|k| !k.starts_with("rooms_voice_")),
            "{:?}",
            w.counts()
        );
        assert!(w.w().voice.pending.is_empty(), "no grant is held pending");
    }

    fn vk(key: &str, roster: Vec<RowId>) -> VoiceKey {
        VoiceKey {
            key: key.to_owned(),
            kem_xwing: None,
            roster,
        }
    }

    /// A grant this device signs cites the heads of the roster seating its
    /// own room key (persist v62.8 `key_grant_signed`): empty for the
    /// voice's first key, the key's own heads for an added key, and `None`
    /// (no grant) for an added key whose heads the read does not give.
    #[test]
    fn signer_roster_is_the_heads_seating_the_signing_key() {
        let heads = vec![RowId([0x71; 32]), RowId([0x72; 32])];
        let voices = vec![
            VoiceKeys {
                voice: "voice-a".into(),
                keys: vec![
                    vk("voice-a", vec![RowId([0x70; 32])]),
                    vk("key-a2", heads.clone()),
                    vk("key-a3", Vec::new()),
                ],
            },
            VoiceKeys {
                voice: "voice-b".into(),
                keys: vec![vk("key-b2", vec![RowId([0x99; 32])])],
            },
        ];
        // The first key: persist places it with no roster cited.
        assert_eq!(
            signer_roster(&voices, "voice-a", Some("voice-a")),
            Some(Vec::new())
        );
        assert_eq!(signer_roster(&voices, "voice-a", None), Some(Vec::new()));
        // An added key: its own seating heads.
        assert_eq!(
            signer_roster(&voices, "voice-a", Some("key-a2")),
            Some(heads)
        );
        // An added key with no heads held, or not listed under its own
        // voice (another voice's key is not this voice's seat): no grant.
        assert_eq!(signer_roster(&voices, "voice-a", Some("key-a3")), None);
        assert_eq!(signer_roster(&voices, "voice-a", Some("key-b2")), None);
        assert_eq!(signer_roster(&voices, "voice-a", Some("key-gone")), None);
    }
}
