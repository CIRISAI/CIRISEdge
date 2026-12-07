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
//!   X-Wing key of its own room record. A further key appears only once its
//!   add concluded (persist holds the key's record, unpresented, until then).
//! * `epoch_grants_to(key)`: the held `key_grant:epoch:v1` rows addressed to
//!   a key. A voice holds an epoch of this device when one of its other live
//!   keys is addressed by such a row of this room, naming this device as
//!   minter and written by this node's own voice. This node's own voice holds
//!   every epoch it minted.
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
use crate::rooms::keys::{OwnMint, RoomId};
use crate::store_port::{
    peer_thumbprint, room_group_id, Cursor, NodeStanding, PeerRef, RoomMember, RoomVoices,
    StorePort, VoiceKey, VoiceKeys,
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

/// What a key holds of this device's epochs: by the store's rows, and
/// granted but not yet held as a row.
#[derive(Clone, Default)]
struct Held {
    stored: BTreeSet<Ep>,
    pending: BTreeSet<Ep>,
}

impl Held {
    fn all(&self) -> BTreeSet<Ep> {
        self.stored.union(&self.pending).cloned().collect()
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

    fn voice_recheck(&self, room: &RoomId, now_ms: u64) {
        let at = now_ms.saturating_add(self.cfg.voice_pending_ms);
        self.w()
            .voice
            .recheck
            .entry(room.0.clone())
            .and_modify(|t| *t = (*t).min(at))
            .or_insert(at);
    }

    /// This node's own voice in the room and the room key that owns it.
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
        let member = match store.node_member(gid, &node).await {
            Ok(NodeStanding::Itself(m) | NodeStanding::Through { member: m, .. }) => m,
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
            } => Some((identity, key_ref(&verifying_key))),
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

    /// The epochs of this device's own mints in `room` that `key` holds by
    /// the store's grant rows (written by `own_voice`, naming a minter this
    /// device minted under), and those granted and pending (their rows not
    /// held yet).
    async fn held_by_key(
        &self,
        store: &dyn StorePort,
        room: &RoomId,
        key: &str,
        own_voice: &str,
        minters: &BTreeSet<String>,
    ) -> Option<Held> {
        let rows = store.epoch_grants_to(key).await.ok()?;
        let stored: BTreeSet<Ep> = rows
            .into_iter()
            .filter(|g| {
                g.room == room.0
                    && minters.contains(&g.minter)
                    && g.author.as_deref() == Some(own_voice)
            })
            .map(|g| (g.minter, g.epoch))
            .collect();
        let pending: BTreeSet<Ep> = self
            .w()
            .voice
            .pending
            .keys()
            .filter(|(r, k, _)| *r == room.0 && k == key)
            .map(|(_, _, e)| e.clone())
            .filter(|e| !stored.contains(e))
            .collect();
        Some(Held { stored, pending })
    }

    /// `read[key]`, read from the store the first time it is asked.
    async fn held_cached(
        &self,
        read: &mut HashMap<String, Option<Held>>,
        store: &dyn StorePort,
        room: &RoomId,
        key: &str,
        who: (&str, &BTreeSet<String>),
    ) -> Option<Held> {
        if !read.contains_key(key) {
            let h = self.held_by_key(store, room, key, who.0, who.1).await;
            read.insert(key.to_owned(), h);
        }
        read.get(key).cloned().flatten()
    }

    /// The epochs of this device another voice holds through its keys other
    /// than `key`; `None` when one of them could not be read.
    async fn voice_holds(
        &self,
        read: &mut HashMap<String, Option<Held>>,
        store: &dyn StorePort,
        room: &RoomId,
        keys: &[VoiceKey],
        key: &str,
        who: (&str, &BTreeSet<String>),
    ) -> Option<BTreeSet<Ep>> {
        let mut all = BTreeSet::new();
        for other in keys.iter().filter(|o| o.key != key) {
            all.extend(
                self.held_cached(read, store, room, &other.key, who)
                    .await?
                    .all(),
            );
        }
        Some(all)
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
        let current = self.current_epochs(room, &minters);
        let cutoff = self
            .w()
            .archive
            .get(&room.0)
            .copied()
            .flatten()
            .map(|window| now_ms.saturating_sub(window));
        let mut retry = false;
        'voices: for v in voices {
            let mine = v.voice == own_voice;
            // A lone key of another voice holds nothing beyond itself.
            if !mine && v.keys.len() < 2 {
                continue;
            }
            let mut read: HashMap<String, Option<Held>> = HashMap::new();
            for k in &v.keys {
                if own_key.as_deref() == Some(k.key.as_str()) {
                    continue;
                }
                let settled_key = (room.0.clone(), k.key.clone());
                if self.w().voice.settled.get(&settled_key) == Some(&mints) {
                    continue;
                }
                let Some(kem) = k.kem_xwing.as_deref() else {
                    self.w().bump(ROOMS_VOICE_KEY_NO_KEM);
                    continue;
                };
                // What the voice holds through its OTHER keys.
                let by_voice = if mine {
                    Some(distinct.clone())
                } else {
                    self.voice_holds(&mut read, store, room, &v.keys, &k.key, who)
                        .await
                };
                let by_key = self.held_cached(&mut read, store, room, &k.key, who).await;
                let by_voice = by_voice.map(|mut held| {
                    held.extend(current.iter().cloned());
                    held
                });
                let (Some(by_voice), Some(by_key)) = (by_voice, by_key) else {
                    self.w().bump(ROOMS_VOICE_GRANTS_WAIT);
                    retry = true;
                    continue;
                };
                let round = self
                    .grant_key(
                        &own, &newest, cutoff, &by_voice, &by_key, room, &k.key, kem, now_ms,
                        budget,
                    )
                    .await;
                retry |= round.retry;
                let made = !round.grants.is_empty();
                if made {
                    // Granted now: held by this key from here on.
                    let e: BTreeSet<Ep> = round
                        .grants
                        .iter()
                        .map(|g| (g.name.minter.clone(), g.name.epoch))
                        .collect();
                    if let Some(Some(h)) = read.get_mut(&k.key) {
                        h.pending.extend(e);
                    }
                    out.push(RoomsOut::VoiceKeyGrants {
                        room: room.clone(),
                        voice: v.voice.clone(),
                        key: k.key.clone(),
                        grants: round.grants,
                        past_window: round.past_window,
                        expired,
                    });
                } else if !round.retry {
                    self.settle(settled_key, mints, expired);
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

    #[allow(clippy::too_many_arguments)]
    async fn grant_key(
        &self,
        own: &[OwnMint],
        newest: &BTreeMap<String, u64>,
        cutoff: Option<u64>,
        by_voice: &BTreeSet<Ep>,
        by_key: &Held,
        room: &RoomId,
        key: &str,
        kem: &[u8; 1216],
        now_ms: u64,
        budget: &mut usize,
    ) -> KeyRound {
        let mut r = KeyRound {
            grants: Vec::new(),
            past_window: 0,
            retry: false,
        };
        for m in own {
            let e: Ep = (m.name.minter.clone(), m.name.epoch);
            if !by_voice.contains(&e) {
                self.w().bump(ROOMS_VOICE_EPOCH_NOT_THE_VOICES);
                continue;
            }
            if by_key.stored.contains(&e) {
                let mut w = self.w();
                w.voice
                    .unwritten
                    .remove(&(room.0.clone(), key.to_owned(), e.clone()));
                w.bump(ROOMS_VOICE_EPOCH_HELD);
                continue;
            }
            if by_key.pending.contains(&e) {
                // Granted; its row is not held yet: read again, do not settle.
                r.retry = true;
                continue;
            }
            let is_newest = newest.get(&m.name.minter) == Some(&m.name.epoch);
            if !is_newest && cutoff.is_some_and(|c| m.minted_at_ms < c) {
                r.past_window += 1;
                self.w().bump(ROOMS_VOICE_EPOCH_PAST_WINDOW);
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
            let Ok(grant) = self.rooms.grant_to_room_key(&m.handle, kem).await else {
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
                w.voice
                    .pending
                    .insert((room.0.clone(), key.to_owned(), e), now_ms);
                w.bump(ROOMS_VOICE_KEY_GRANTED);
            }
            r.grants.push(GrantOut {
                recipient: key.to_owned(),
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
    use crate::store_port::{EpochGrantHeld, RowId, VoiceKey, VoiceKeys};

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
        RoomsWireConfig::default()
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
            }
        }
        fn recipient(&self) -> Recipient {
            Recipient::RoomKey {
                id: self.r.clone(),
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
            w.mint_for_recipients(&room(), *t, &[to.recipient()])
                .await
                .unwrap();
        }
        w
    }

    /// This node stands in the room through `own` of voice `voice`.
    fn standing(store: &MemStore, voice: &str, own: &Key) {
        store.set_node_member(
            GID,
            [0x11; 32],
            NodeStanding::Through {
                binding: RowId([0xb1; 32]),
                member: RoomMember::Member {
                    identity: voice.to_owned(),
                    verifying_key: own.vk.clone(),
                    over: [0; 32],
                },
            },
        );
    }

    fn grant(epoch: u64, author: &str) -> EpochGrantHeld {
        EpochGrantHeld {
            room: room().0,
            minter: iref(0x11),
            epoch,
            author: Some(author.to_owned()),
        }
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
        store.hold_epoch_grant(&k1.r, grant(2, "voice-o"));
        store.hold_epoch_grant(&k1.r, grant(3, "voice-o"));
        store.hold_epoch_grant(&k1.r, grant(1, "voice-x"));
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
            store.hold_epoch_grant(&k2.r, grant(e, "voice-o"));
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
            .grant_current_to(&room(), &[own.recipient()])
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

    fn grant_by(minter: &str, epoch: u64) -> EpochGrantHeld {
        EpochGrantHeld {
            room: room().0,
            minter: minter.to_owned(),
            epoch,
            author: Some(minter.to_owned()),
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
        store.hold_epoch_grant(&a.r, grant_by("voice-b", 1));
        let out = w.voice_pass(&store, 100, true).await;
        assert_eq!(epochs(&out), vec![(k.r.clone(), vec![1])]);
        let RoomsOut::VoiceKeyGrants { grants, .. } = &out[0] else {
            panic!("a voice grant")
        };
        assert_eq!(grants[0].name.minter, "voice-b");
        // The host writes the row as the contract says (minter: the grant's
        // name). Past the pending window nothing is made again.
        store.hold_epoch_grant(&k.r, grant_by("voice-b", 1));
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
            RoomVoices::Seated(vec![VoiceKeys {
                voice: "voice-v".into(),
                keys: vec![k1.voice_key(), k2.voice_key()],
            }]),
        );
        store.hold_epoch_grant(&k1.r, grant(1, "voice-o"));
        let out = w.voice_pass(&store, 100, true).await;
        let mut got = epochs(&out);
        got.sort();
        let mut want = vec![(k1.r.clone(), vec![2]), (k2.r.clone(), vec![1, 2])];
        want.sort();
        assert_eq!(got, want);
    }
}
