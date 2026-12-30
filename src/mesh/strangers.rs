//! The limit on what strangers leave in this node's store (#1157).
//!
//! A stranger is a key outside the node's trust set (CC 5.2). A node may keep
//! a stranger's rows for convenience, but a key and a link cost nothing, so
//! without one total limit strangers could fill the disk. This module is that
//! limit: one bucket per node, asked before each of the five places where a
//! row from a link reaches the store (the hello, replication, the dialler's
//! owner rows, accord rows, device lists).
//!
//! # Rules
//!
//! 1. **One bucket, which empties with time.** Each stranger's row that is
//!    newly kept fills it by what the row takes on disk. It empties by a fixed
//!    amount per day, so it is never full for good. A row already held costs
//!    nothing, and neither does a row the store did not keep.
//! 2. **A share per link.** One link can fill only a part of the bucket.
//! 3. **Who is not counted.** A link this node chose to dial (a contact code,
//!    a wanted or preferred node; never one dialled on its announce alone) and
//!    any other link of the key it proved, a peer that may be shown this node's address (its own devices, its
//!    contacts) or is a serve seat, a room member's rows in that room, rows
//!    this node asked for by id, and rows signed by a seat, an accord holder
//!    or this node's own person.
//! 4. **When it is full** a row is put back, never refused: the peer offers
//!    it again, and it is counted [`TOKEN_FULL`]. A row whose link is gone
//!    when it comes here has no share to take from and is put back too, but
//!    nothing is full: it is counted [`TOKEN_LINK_GONE`], not noted (rule 11),
//!    and a seat's log says nothing.
//! 5. **What is taken although it is full**, and fills the bucket beyond its
//!    size, so that it takes longer to empty (counted [`TOKEN_OVER`]):
//!    * a row that takes something out of what this node keeps (CC 2.7.3: the
//!      end of a seat, a withdrawal, a recant, a takedown notice, a key
//!      revocation). [`StorePort::takes_out`] says whether it does; where the
//!      store cannot say, the row is taken. A purge notice concludes only
//!      from the accord holders, whose rows are never counted;
//!    * a row that a held row by a trusted key names (CC 5.2), and the key
//!      record of its signer, once that row is held. Such a row by a key not
//!      held here cannot be checked yet, so one statement per key is taken,
//!      and only a few of one row by keys not held (`UNPROVEN_MAX`).
//!
//!    What takes something out needs no such help: its signer's record is held,
//!    or it concludes nothing here yet. A second revocation of a key, with an
//!    earlier date than the one in force here, is counted like any other row.
//!
//!    A row by a key with standing is taken too, and not counted.
//! 6. **The reserve.** A second, smaller bucket takes what a person needs to
//!    reach this node's person while the first is full: rows addressed to that
//!    person, the dialler's owner rows, and the key rows that come with them.
//!    On a node that announces itself anyone can use the reserve up; it
//!    empties within a day. What it takes fills the bucket too, beyond its
//!    size, so in the long run both together take no more than the bucket's
//!    daily amount.
//! 7. **A seat keeps half for the keys it knows.** Half of a seat's bucket
//!    takes only rows by keys whose record the seat held before the current
//!    day (UTC), so many new keys on one day never stop the people already
//!    there.
//! 8. **Accord objects** are not counted here; the store decides which it keeps.
//! 9. **First contact from memory.** A hello that has no room is kept with
//!    its link and checked as the store's door checks it, so a stranger still
//!    gets a link. It goes to the store with the first row that needs it (one
//!    addressed to this node's person), or once the peer has standing; else it
//!    is gone with the link, and the peer sends it again on the next.
//! 10. **A restart grants nothing.** The buckets are written to a small file
//!     beside the transport identity.
//! 11. **A row put back is not fetched again only to be put back again**
//!     (CIRISEdge#1222). What the decision rested on is kept with the row's id.
//!     When the row is offered again, on any link, the same questions are
//!     asked of the notes, and it is wanted only where the answer changed:
//!     there is room (each such row holds its place until it comes or two
//!     minutes have passed), the link or the key has standing now, or a
//!     trusted key's row names it. Notes that do not fit are not taken, and
//!     such a row is fetched as before. Kept in memory alone.
//! 12. **Who has standing is read once and kept for a short time.** A row that
//!     can change it ends what was kept at once (`StrangerGate::kept_row`),
//!     and so does the host's own write ([`StrangerGate::standing_changed`]).

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::driver::Clock;
use super::gauge::Scope;
use super::link::LinkHandle;
use super::metrics::Recorder;
use super::shape::BudgetClass;
use super::wire::anchor::CodeAnchors;
use crate::store_port::{
    CheckedHello, MayShow, NodeStanding, PeerRef, PutOutcome, RoomMember, RowFacts, RowId,
    StatementId, StorePort, StrangerFacts,
};

/// Count: a stranger's row was put back because the limit is reached. The
/// peer offers it again.
pub const TOKEN_FULL: &str = "mesh_stranger_rows_full";
/// Count, with each [`TOKEN_FULL`]: the node's whole bucket is full.
pub const TOKEN_FULL_NODE: &str = "mesh_stranger_rows_full_node";
/// The same: a seat's half for keys it has not held since before today is full,
/// and the half for the keys it knows is not (rule 7).
pub const TOKEN_FULL_NEW_KEYS: &str = "mesh_stranger_rows_full_new_keys";
/// The same: the link has used up its own share, and the node has room.
pub const TOKEN_FULL_LINK: &str = "mesh_stranger_rows_full_link";
/// The same: there is room for the row, and none for the hello of its peer,
/// which goes in first.
pub const TOKEN_FULL_HELLO: &str = "mesh_stranger_rows_full_hello";
/// Count: a stranger's row came to its turn after its link had closed, and was
/// not kept: a closed link has no share. There may be room; the peer offers the
/// row again on its next link.
pub const TOKEN_LINK_GONE: &str = "mesh_stranger_rows_link_gone";
/// Count: a link was brought up with a hello that was checked and not stored.
pub const TOKEN_FROM_MEMORY: &str = "mesh_stranger_hello_unstored";
/// Count: the file that keeps the limit's count could not be read or written.
pub const TOKEN_FILE_FAILED: &str = "mesh_stranger_rows_file_failed";

/// Count: a row put back before was offered again and not asked for: it would
/// be put back again.
pub const TOKEN_NOT_ASKED: &str = "mesh_stranger_rows_not_asked";
/// Count: a row was put back and there was no place left to remember it.
pub const TOKEN_NOT_NOTED: &str = "mesh_stranger_rows_not_noted";

/// Count: a row was taken although the limit is reached, because it takes
/// something out of what this node keeps or a trusted key's row names it.
pub const TOKEN_OVER: &str = "mesh_stranger_rows_over";

const DAY_MS: u128 = 86_400_000;
const HOUR_MS: u64 = 3_600_000;
/// The part of the bucket one link may fill.
const LINK_SHARE: u64 = 16;
/// The reserve's size, as a part of the bucket's.
const RESERVE_PART: u64 = 8;
/// The part of the reserve one link may fill.
const RESERVE_LINK_SHARE: u64 = 8;
/// How long an answer about who is trusted is used before it is read again.
const REREAD_MS: u64 = 30_000;
/// How often the count is written, at most.
const WRITE_EVERY_MS: u64 = 10_000;
const INVITES_MAX: usize = 1024;
const ROOMS_MAX: usize = 256;
const SINCE_MAX: usize = 4096;
/// The signers of rows naming one row whose standing is read, at most.
const NAMERS_MAX: usize = 16;
/// The statements of one row a trusted key names that are taken while full and
/// not all provable, at most.
const UNPROVEN_MAX: usize = 4;
/// Most rows put back that are remembered: on a seat, which is offered every
/// row there is, and elsewhere. A note takes about 300 bytes.
const NOTES_SEAT: usize = 32_768;
const NOTES: usize = 4_096;
/// How long a row that was let through keeps its place in the room.
const PLACE_MS: u64 = 120_000;
/// A row that may take something out can only be judged from its bytes: it is
/// fetched again after this long.
const CUT_AGAIN_MS: u64 = 10 * 60 * 1_000;
/// A note not asked about for this long may give its place to another.
const NOTE_IDLE_MS: u64 = 6 * HOUR_MS;
const MIB: u64 = 1024 * 1024;

/// What a statement takes in the store's file, in tenths of its own bytes: its
/// columns and index entries come on top of it. Read off a running serve
/// seat's database (the file's size against the statements in it); the test
/// `persist_adapter_the_limit_counts_about_what_rows_take_on_disk` holds it
/// against the store of this build.
pub const DISK_TENTHS: u64 = 27;

/// What keeping a statement of `len` bytes is counted as.
#[must_use]
pub fn disk_cost(len: usize) -> u64 {
    u64::try_from(len)
        .unwrap_or(u64::MAX)
        .saturating_mul(DISK_TENTHS)
        / 10
}

/// The host's settings for the limit, in bytes on disk ([`disk_cost`]). The
/// default sets nothing: both follow the device class ([`Limit::of`]).
#[derive(Debug, Clone, Default)]
pub struct StrangerRowsConfig {
    /// The bucket's size.
    pub size: Option<u64>,
    /// How much empties per day.
    pub refill_per_day: Option<u64>,
    /// Where the count is kept. `None`: beside the transport identity, and in
    /// memory alone where the link layer has no such place.
    pub counter_file: Option<PathBuf>,
}

/// The limit a node starts with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    /// The bucket's size, in bytes on disk.
    pub size: u64,
    /// How much empties per day.
    pub per_day: u64,
    /// A serve seat: half is kept for the keys it knows (rule 7), and the log
    /// says when the bucket is full.
    pub seat: bool,
}

impl Limit {
    /// A phone, and where the device class is not stated.
    pub const PHONE: Self = Self::daily_eighth(16 * MIB);
    /// A home node or a server.
    pub const DESKTOP: Self = Self::daily_eighth(64 * MIB);
    /// A serve seat.
    pub const SEAT: Self = Self {
        size: 512 * MIB,
        per_day: 256 * MIB,
        seat: true,
    };

    const fn daily_eighth(size: u64) -> Self {
        Self {
            size,
            per_day: size / 8,
            seat: false,
        }
    }

    /// The limit for a device class.
    #[must_use]
    pub fn of(class: Option<BudgetClass>, seat: bool) -> Self {
        if seat {
            return Self::SEAT;
        }
        match class {
            Some(BudgetClass::Seat) => Self::SEAT,
            Some(BudgetClass::Home | BudgetClass::Server) => Self::DESKTOP,
            Some(BudgetClass::Off | BudgetClass::PhoneCellular | BudgetClass::PhoneWifi) | None => {
                Self::PHONE
            }
        }
    }
}

/// A bucket that empties with time. Exact: it counts in 1/`DAY_MS` units.
#[derive(Debug, Clone)]
struct Bucket {
    size: u64,
    per_day: u64,
    level: u128,
    at_ms: i64,
}

impl Bucket {
    const fn new(size: u64, per_day: u64, at_ms: i64) -> Self {
        Self {
            size,
            per_day,
            level: 0,
            at_ms,
        }
    }

    /// Let out what the time since the last call allows. A clock that went
    /// back lets out nothing, and time is counted from there.
    fn empty_to(&mut self, now_ms: i64) {
        let ms = u128::try_from(now_ms.saturating_sub(self.at_ms)).unwrap_or(0);
        self.at_ms = now_ms;
        self.level = self
            .level
            .saturating_sub(ms.saturating_mul(u128::from(self.per_day)));
    }

    fn has_room(&self, a: u64) -> bool {
        self.level + u128::from(a) * DAY_MS <= u128::from(self.size) * DAY_MS
    }

    fn fill(&mut self, a: u64) {
        self.level = self.level.saturating_add(u128::from(a) * DAY_MS);
    }

    fn give_back(&mut self, a: u64) {
        self.level = self.level.saturating_sub(u128::from(a) * DAY_MS);
    }

    fn used(&self) -> u64 {
        u64::try_from(self.level.div_ceil(DAY_MS)).unwrap_or(u64::MAX)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum From {
    Main,
    /// The half a seat keeps for the keys it knows.
    Known,
    Reserve,
}

#[derive(Debug)]
struct Link {
    main: Bucket,
    reserve: Bucket,
    /// A link this node chose to dial.
    invited: bool,
    /// A row addressed to this node's person came on this link: the key rows
    /// that come with it may use the reserve.
    reaches_us: bool,
    /// The peer's hello set, where it had no room in the store.
    hello: Vec<(RowId, Arc<[u8]>)>,
    /// The peer, its standing, and when that was read.
    standing: Option<(PeerRef, u64, bool)>,
    /// Rooms the peer is or is not a member of, and when that was read.
    rooms: HashMap<[u8; 32], (u64, bool)>,
}

/// A row that was put back: what the decision rested on, read off its bytes.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)] // independent facts of one row
struct Note {
    row: RowId,
    /// What it takes on disk.
    cost: u64,
    key: Option<Arc<str>>,
    signed_by: Option<Arc<str>>,
    room: Option<[u8; 32]>,
    cuts: bool,
    /// Addressed to this node's person.
    to_us: bool,
    key_plane: bool,
    key_record: bool,
    /// When its bytes were last looked at.
    judged_ms: u64,
    /// When it was last offered.
    seen_ms: u64,
}

/// A row let through again, and the room it holds until it comes.
#[derive(Debug, Clone, Copy)]
struct Place {
    link: LinkHandle,
    cost: u64,
    at_ms: u64,
}

/// Who the node trusts by itself, and who it is.
#[derive(Debug, Default, Clone)]
struct Known {
    read_ms: Option<u64>,
    trusted: Arc<HashSet<Arc<str>>>,
    own: Arc<HashSet<Arc<str>>>,
}

#[derive(Debug)]
struct Inner {
    main: Bucket,
    /// On a seat alone: for the keys it held before the current day.
    known_keys: Option<Bucket>,
    reserve: Bucket,
    links: HashMap<LinkHandle, Link>,
    invites: VecDeque<[u8; 16]>,
    /// The keys of nodes this node chose to dial: named by the host, or proven
    /// on a link it chose. Where both ends dial at once the other's link may be
    /// the one that stays, and its rows are still the chosen node's. A link the
    /// far end dialled does not prove the destination it states, so the key is
    /// what is remembered.
    chosen: VecDeque<PeerRef>,
    known: Known,
    /// Counts the changes of standing: an answer read before one is not kept.
    changes: u64,
    /// When this node first held a key's record. It never changes.
    since: HashMap<Arc<str>, i64>,
    /// The rows put back, by statement.
    notes: HashMap<StatementId, Note>,
    /// When the notes were last looked through for idle ones.
    notes_swept_ms: Option<u64>,
    /// The rows let through again and not yet here.
    places: HashMap<StatementId, Place>,
    /// When the log last said that the bucket is full.
    said_ms: Option<u64>,
    dirty: bool,
    written_ms: Option<u64>,
}

impl Inner {
    fn empty_to(&mut self, wall_ms: i64) {
        self.main.empty_to(wall_ms);
        if let Some(k) = &mut self.known_keys {
            k.empty_to(wall_ms);
        }
        self.reserve.empty_to(wall_ms);
    }

    fn forget_standing(&mut self) {
        self.changes += 1;
        self.known.read_ms = None;
        for l in self.links.values_mut() {
            l.standing = None;
            l.rooms.clear();
        }
    }

    /// Room held for rows that were let through and have not come: on `link`,
    /// and in all.
    fn held_places(&mut self, link: LinkHandle, now_ms: u64) -> (u64, u64) {
        self.places
            .retain(|_, p| now_ms.saturating_sub(p.at_ms) < PLACE_MS);
        self.places.values().fold((0, 0), |(l, all), p| {
            (l + if p.link == link { p.cost } else { 0 }, all + p.cost)
        })
    }

    fn written_lately(&self, now_ms: u64) -> bool {
        self.written_ms
            .is_some_and(|at| now_ms.saturating_sub(at) < WRITE_EVERY_MS)
    }
}

/// What the limit reads now, in bytes on disk ([`disk_cost`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StrangerRowsReading {
    /// The bucket's size (both halves on a seat).
    pub size: u64,
    /// How much of it is used; more than `size` after rows that are taken
    /// although it is full.
    pub used: u64,
    /// How much of the half for keys a seat knows is used.
    pub known_used: u64,
    /// The reserve's size.
    pub reserve_size: u64,
    /// How much of the reserve is used.
    pub reserve_used: u64,
}

/// The node's one limit on strangers' rows.
pub struct StrangerGate {
    me: PeerRef,
    store: Arc<dyn StorePort>,
    clock: Arc<dyn Clock>,
    rec: Arc<Recorder>,
    anchors: Option<Arc<CodeAnchors>>,
    /// Destinations the host prefers: always chosen.
    prefer: Vec<[u8; 16]>,
    /// A seat says in its log that the limit is reached.
    seat: bool,
    file: Option<PathBuf>,
    /// Held while the file is written, so two writes never cross.
    writing: Mutex<()>,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for StrangerGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StrangerGate").finish_non_exhaustive()
    }
}

/// What a row may draw on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// An offered row.
    Offered,
    /// A row this node asked for by its id.
    Asked,
    /// The dialler's own owner rows: they may use the reserve.
    OwnerRows,
}

/// Leave to store one row. [`Permit::settle`] it with the store's outcome;
/// dropped unsettled, what it took is given back.
#[derive(Debug)]
#[must_use]
pub struct Permit {
    gate: Arc<StrangerGate>,
    link: LinkHandle,
    bytes: Arc<[u8]>,
    took: Option<(From, u64)>,
}

impl Permit {
    /// Count the row if the store kept it as new.
    pub fn settle(mut self, outcome: &PutOutcome) {
        if matches!(outcome, PutOutcome::Admitted | PutOutcome::Held { .. }) {
            self.keep();
        }
    }

    /// Count the row as newly kept.
    pub fn keep(&mut self) {
        self.took = None;
        self.gate.kept_row(&self.bytes);
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        if let Some((from, a)) = self.took.take() {
            let mut g = self.gate.lock();
            let g = &mut *g;
            let link = g.links.get_mut(&self.link);
            let (node, share) = match from {
                From::Main => (Some(&mut g.main), link.map(|l| &mut l.main)),
                From::Known => (g.known_keys.as_mut(), link.map(|l| &mut l.main)),
                From::Reserve => {
                    g.main.give_back(a);
                    (Some(&mut g.reserve), link.map(|l| &mut l.reserve))
                }
            };
            for b in node.into_iter().chain(share) {
                b.give_back(a);
            }
        }
    }
}

/// What [`StrangerGate::room_for`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Room {
    Yes,
    No,
    /// Not even the peer's hello set has any.
    HelloWaits,
}

/// The limit as one link's work asks it.
#[derive(Debug, Clone)]
pub struct LinkGate {
    gate: Arc<StrangerGate>,
    link: LinkHandle,
    /// The peer, once the link proved it.
    peer: Option<PeerRef>,
}

impl LinkGate {
    /// Leave to store `bytes`, or `None` when it must be put back (counted).
    pub async fn admit(&self, bytes: &Arc<[u8]>, why: Why) -> Option<Permit> {
        self.gate
            .admit(self.link, self.peer.as_ref(), bytes, why)
            .await
    }

    /// Whether the row `id`, offered on this link, was put back before and
    /// would be put back again: then it is not worth fetching (counted).
    pub async fn turned_away(&self, id: &StatementId) -> bool {
        let yes = self
            .gate
            .turned_away(self.link, self.peer.as_ref(), id)
            .await;
        if yes {
            self.gate.rec.count(TOKEN_NOT_ASKED, Scope::Link(self.link));
        }
        yes
    }

    /// Whether the link has closed: it takes nothing any more.
    pub fn closed(&self) -> bool {
        !self.gate.lock().links.contains_key(&self.link)
    }

    /// The row `id` is held here: nothing about it is remembered.
    pub fn is_held(&self, id: &StatementId) {
        let mut g = self.gate.lock();
        g.notes.remove(id);
        g.places.remove(id);
    }

    /// Keep the link's hello set beside it: it had no room in the store.
    pub fn keep_hello(&self, rows: Vec<(RowId, Arc<[u8]>)>) {
        if let Some(l) = self.gate.lock().links.get_mut(&self.link) {
            l.hello = rows;
        }
    }

    /// The route the kept hello set proves, if it does.
    pub async fn hello_route(&self, at_ms: i64) -> Option<CheckedHello> {
        let rows = self.gate.lock().links.get(&self.link)?.hello.clone();
        if rows.is_empty() {
            return None;
        }
        let found = self.gate.store.check_hello(&rows, at_ms).await.ok()??;
        self.gate
            .rec
            .count(TOKEN_FROM_MEMORY, Scope::Link(self.link));
        Some(found)
    }
}

impl StrangerGate {
    /// The node's limit, with the count its file keeps.
    #[must_use]
    #[allow(clippy::too_many_arguments)] // built once, at the node's start
    pub fn new(
        me: PeerRef,
        store: Arc<dyn StorePort>,
        clock: Arc<dyn Clock>,
        rec: Arc<Recorder>,
        anchors: Option<Arc<CodeAnchors>>,
        prefer: Vec<[u8; 16]>,
        cfg: &StrangerRowsConfig,
        class: Limit,
    ) -> Arc<Self> {
        let size = cfg.size.unwrap_or(class.size);
        // A size the host set empties in as many days as its class's does.
        let per_day = cfg.refill_per_day.unwrap_or_else(|| {
            let own = u128::from(size) * u128::from(class.per_day) / u128::from(class.size.max(1));
            u64::try_from(own).unwrap_or(u64::MAX)
        });
        let now = clock.wall_ms();
        let halves = if class.seat { 2 } else { 1 };
        let mut main = Bucket::new(size / halves, per_day / halves, now);
        let mut known_keys = class.seat.then(|| main.clone());
        let reserve_size = size / RESERVE_PART;
        // What the reserve takes fills the bucket too, so it may not empty
        // faster than that does.
        let mut reserve = Bucket::new(reserve_size, reserve_size.min(main.per_day), now);
        if let Some(f) = &cfg.counter_file {
            match std::fs::read_to_string(f) {
                Ok(s) => {
                    if let Some([m, k, r, at]) = parse(&s) {
                        let at = i64::try_from(at).unwrap_or(now);
                        let read = [
                            (Some(&mut main), m),
                            (known_keys.as_mut(), k),
                            (Some(&mut reserve), r),
                        ];
                        for (b, level) in read {
                            if let Some(b) = b {
                                (b.level, b.at_ms) = (level, at);
                                b.empty_to(now);
                            }
                        }
                    } else {
                        rec.count(TOKEN_FILE_FAILED, Scope::Node);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => rec.count(TOKEN_FILE_FAILED, Scope::Node),
            }
        }
        Arc::new(Self {
            me,
            store,
            clock,
            rec,
            anchors,
            prefer,
            seat: class.seat,
            file: cfg.counter_file.clone(),
            writing: Mutex::new(()),
            inner: Mutex::new(Inner {
                main,
                known_keys,
                reserve,
                links: HashMap::new(),
                invites: VecDeque::new(),
                chosen: VecDeque::new(),
                known: Known::default(),
                changes: 0,
                since: HashMap::new(),
                notes: HashMap::new(),
                notes_swept_ms: None,
                places: HashMap::new(),
                said_ms: None,
                dirty: false,
                written_ms: None,
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The host wants a link to `destination`: what it brings is not counted.
    pub fn invite(&self, destination: [u8; 16]) {
        let mut g = self.lock();
        if !g.invites.contains(&destination) {
            if g.invites.len() >= INVITES_MAX {
                g.invites.pop_front();
            }
            g.invites.push_back(destination);
        }
    }

    /// The host no longer wants a link to `destination`.
    pub fn uninvite(&self, destination: [u8; 16]) {
        self.lock().invites.retain(|d| *d != destination);
    }

    /// `peer` is a node this node chose: what it brings is not counted, on
    /// whichever link.
    pub fn choose(&self, peer: &PeerRef) {
        let mut g = self.lock();
        if !g.chosen.contains(peer) {
            if g.chosen.len() >= INVITES_MAX {
                g.chosen.pop_front();
            }
            g.chosen.push_back(peer.clone());
        }
    }

    /// The host no longer wants `peer`.
    pub fn unchoose(&self, peer: &PeerRef) {
        self.lock().chosen.retain(|p| p != peer);
    }

    /// `link` proved that its far end holds `peer`.
    pub fn proved(&self, link: LinkHandle, peer: &PeerRef) {
        if self.lock().links.get(&link).is_some_and(|l| l.invited) {
            self.choose(peer);
        }
    }

    /// A link came up; `dialled` is its destination where this node dialled.
    pub fn link_up(&self, link: LinkHandle, dialled: Option<[u8; 16]>) {
        let by_code = dialled.is_some_and(|d| {
            self.anchors
                .as_ref()
                .is_some_and(|a| a.is_code_dial(link, d))
        });
        let now = self.clock.wall_ms();
        let mut g = self.lock();
        let invited =
            by_code || dialled.is_some_and(|d| self.prefer.contains(&d) || g.invites.contains(&d));
        let share = |b: &Bucket, n| Bucket::new(b.size / n, b.per_day / n, now);
        let l = Link {
            main: share(&g.main, LINK_SHARE),
            reserve: share(&g.reserve, RESERVE_LINK_SHARE),
            invited,
            reaches_us: false,
            hello: Vec::new(),
            standing: None,
            rooms: HashMap::new(),
        };
        g.links.insert(link, l);
    }

    /// The link is gone.
    pub fn link_down(&self, link: LinkHandle) {
        let mut g = self.lock();
        g.links.remove(&link);
        g.places.retain(|_, p| p.link != link);
    }

    /// The limit as `link` asks it; `peer` only where the link proved it.
    #[must_use]
    pub fn for_link(self: &Arc<Self>, link: LinkHandle, peer: Option<PeerRef>) -> LinkGate {
        LinkGate {
            gate: Arc::clone(self),
            link,
            peer,
        }
    }

    /// What the limit reads now.
    #[must_use]
    pub fn reading(&self) -> StrangerRowsReading {
        let now = self.clock.wall_ms();
        let mut g = self.lock();
        g.empty_to(now);
        let (known_size, known_used) = g.known_keys.as_ref().map_or((0, 0), |k| (k.size, k.used()));
        StrangerRowsReading {
            size: g.main.size + known_size,
            used: g.main.used().saturating_add(known_used),
            known_used,
            reserve_size: g.reserve.size,
            reserve_used: g.reserve.used(),
        }
    }

    /// The host wrote to the store: who has standing is read again.
    pub fn standing_changed(&self) {
        self.lock().forget_standing();
    }

    /// The store kept `bytes` as new. A row that can change who has standing
    /// ends the answers kept about the keys it names: all of them where a key
    /// this node trusts made it or is named in it, and where it is of a kind
    /// that takes something out.
    fn kept_row(&self, bytes: &[u8]) {
        let facts = self.store.stranger_facts(bytes).unwrap_or_default();
        if !facts.rule {
            return;
        }
        let names = self.store.row_facts(bytes).map_or(Vec::new(), |f| f.names);
        let mut g = self.lock();
        let g = &mut *g;
        let ours = |k: &Arc<str>| g.known.trusted.contains(k) || g.known.own.contains(k);
        if facts.cuts || facts.key.iter().chain(&names).any(ours) {
            g.forget_standing();
            return;
        }
        g.changes += 1;
        for l in g.links.values_mut() {
            if matches!(&l.standing, Some((p, ..)) if names.contains(&p.0)) {
                l.standing = None;
            }
        }
    }

    async fn admit(
        self: &Arc<Self>,
        link: LinkHandle,
        peer: Option<&PeerRef>,
        bytes: &Arc<[u8]>,
        why: Why,
    ) -> Option<Permit> {
        if why == Why::Asked || self.lock().links.get(&link).is_some_and(|l| l.invited) {
            return Some(self.free(link, bytes));
        }
        if peer.is_some_and(|p| self.lock().chosen.contains(p)) {
            return Some(self.free(link, bytes));
        }
        if let Some(p) = peer {
            if self.peer_stands(link, p).await {
                // It has room now, whatever the bucket reads.
                self.store_hello(link, p, true).await;
                return Some(self.free(link, bytes));
            }
        }
        // The owner rows' door does not say which rows it held already.
        if why == Why::OwnerRows && self.holds(bytes).await {
            return Some(self.free(link, bytes));
        }
        let facts = self.store.stranger_facts(bytes).unwrap_or_default();
        if let (Some(p), Some(room)) = (peer, facts.room) {
            if self.in_room(link, p, room).await {
                return Some(self.free(link, bytes));
            }
        }
        let known = self.known().await;
        if let Some(k) = &facts.signed_by {
            if known.trusted.contains(k) && self.holds_key(k).await {
                return Some(self.free(link, bytes));
            }
        }
        // It came: from here on it takes its own room, or none.
        let id = self.store.id_of(bytes).await.ok().flatten();
        if let Some((id, _)) = &id {
            self.lock().places.remove(id);
        }
        let names = self.store.row_facts(bytes);
        let to_us = why == Why::OwnerRows
            || (!facts.everyone
                && facts.room.is_none()
                && names
                    .as_ref()
                    .is_some_and(|f| f.names.iter().any(|n| known.own.contains(n))));
        if to_us {
            if let Some(l) = self.lock().links.get_mut(&link) {
                l.reaches_us = true;
            }
        }
        // Without its signer's key record and route, held beside the link
        // since its hello found no room, a row can neither be read nor
        // answered: they go in first, or this row waits with them.
        if let Some(p) = peer {
            if !self.store_hello(link, p, false).await {
                if self.link_gone(link) {
                    return None;
                }
                self.note(id, bytes, &facts, names.as_ref(), to_us);
                self.put_back(link, bytes.len());
                return None;
            }
        }
        if let Some(p) = self.take_main(link, bytes, &facts).await {
            return Some(p);
        }
        // Full. Nothing below is asked while there is room.
        if let Some(p) = self.still_taken(link, bytes, &facts, &known).await {
            return Some(p);
        }
        let with_it = to_us
            || (names.as_ref().is_some_and(RowFacts::key_plane)
                && self.lock().links.get(&link).is_some_and(|l| l.reaches_us));
        if with_it {
            if let Some(p) = self.take(link, From::Reserve, bytes) {
                return Some(p);
            }
        }
        if self.link_gone(link) {
            return None;
        }
        self.note(id, bytes, &facts, names.as_ref(), to_us);
        self.put_back(link, bytes.len());
        None
    }

    /// Remember a row that is put back (rule 11).
    fn note(
        &self,
        id: Option<(StatementId, RowId)>,
        bytes: &Arc<[u8]>,
        facts: &StrangerFacts,
        names: Option<&RowFacts>,
        to_us: bool,
    ) {
        let Some((id, row)) = id else {
            return;
        };
        let now = self.clock.now_ms();
        let max = if self.seat { NOTES_SEAT } else { NOTES };
        let mut g = self.lock();
        if g.notes.len() >= max && !g.notes.contains_key(&id) {
            // Looked through at most once an hour, for a node at its bound.
            if g.notes_swept_ms
                .is_none_or(|at| now.saturating_sub(at) >= HOUR_MS)
            {
                g.notes_swept_ms = Some(now);
                g.notes
                    .retain(|_, n| now.saturating_sub(n.seen_ms) < NOTE_IDLE_MS);
            }
            if g.notes.len() >= max {
                drop(g);
                self.rec.count(TOKEN_NOT_NOTED, Scope::Node);
                return;
            }
        }
        g.notes.insert(
            id,
            Note {
                row,
                cost: disk_cost(bytes.len()),
                key: facts.key.clone(),
                signed_by: facts.signed_by.clone(),
                room: facts.room,
                cuts: facts.cuts,
                to_us,
                key_plane: names.is_some_and(RowFacts::key_plane),
                key_record: names.is_some_and(RowFacts::key_record),
                judged_ms: now,
                seen_ms: now,
            },
        );
    }

    /// [`Self::admit`]'s questions in its order, asked of the note: true only
    /// where the row would be put back again. In doubt it is fetched.
    async fn turned_away(
        self: &Arc<Self>,
        link: LinkHandle,
        peer: Option<&PeerRef>,
        id: &StatementId,
    ) -> bool {
        let now = self.clock.now_ms();
        let n = {
            let mut g = self.lock();
            let g = &mut *g;
            let Some(n) = g.notes.get_mut(id) else {
                return false;
            };
            n.seen_ms = now;
            // Already let through: on this link it is on its way, and another
            // need not send it too.
            if let Some(p) = g.places.get(id) {
                if now.saturating_sub(p.at_ms) < PLACE_MS {
                    return p.link != link;
                }
            }
            if g.links.get(&link).is_none_or(|l| l.invited)
                || peer.is_some_and(|p| g.chosen.contains(p))
            {
                return false;
            }
            n.clone()
        };
        if let Some(p) = peer {
            if self.peer_stands(link, p).await {
                return false;
            }
            if let Some(room) = n.room {
                if self.in_room(link, p, room).await {
                    return false;
                }
            }
        }
        let known = self.known().await;
        if let Some(k) = &n.signed_by {
            if known.trusted.contains(k) && self.holds_key(k).await {
                return false;
            }
        }
        let known_key = match &n.key {
            Some(k) if self.seat => self.known_before_today(k).await,
            _ => false,
        };
        match self.room_for(link, id, &n, known_key, now) {
            Room::Yes => return false,
            Room::HelloWaits => return true,
            Room::No => {}
        }
        let Some(key) = &n.key else {
            return true;
        };
        let key_held = self.holds_key(key).await;
        if key_held {
            if n.cuts && now.saturating_sub(n.judged_ms) >= CUT_AGAIN_MS {
                return false;
            }
            if self.may_go_direct(&PeerRef(Arc::clone(key))).await {
                return false;
            }
        }
        if self.named_by_trusted(&n.row, &known).await {
            let by = self.store.signers_of(&n.row).await.unwrap_or_default();
            return !(by.iter().all(|k| k.0 != *key) && (key_held || by.len() < UNPROVEN_MAX));
        }
        !(!key_held && n.key_record && self.signed_a_named_row(key, &known).await)
    }

    /// Whether the noted row has room now, beside the rows let through before
    /// it. Where it has, it holds its place.
    fn room_for(
        &self,
        link: LinkHandle,
        id: &StatementId,
        n: &Note,
        known_key: bool,
        now: u64,
    ) -> Room {
        let wall = self.clock.wall_ms();
        let mut g = self.lock();
        let g = &mut *g;
        g.empty_to(wall);
        let (on_link, in_all) = g.held_places(link, now);
        let Some(l) = g.links.get_mut(&link) else {
            return Room::Yes;
        };
        l.main.empty_to(wall);
        l.reserve.empty_to(wall);
        let fits = |node: &Bucket, share: &Bucket, cost: u64| {
            node.has_room(in_all + cost) && share.has_room(on_link + cost)
        };
        let main = |cost| {
            fits(&g.main, &l.main, cost)
                || (known_key
                    && g.known_keys
                        .as_ref()
                        .is_some_and(|k| fits(k, &l.main, cost)))
        };
        let reserve = |cost| fits(&g.reserve, &l.reserve, cost);
        // The peer's hello set goes in before its rows, and they wait with it.
        if let Some((_, first)) = l.hello.first() {
            let cost = disk_cost(first.len());
            if !main(cost) && !reserve(cost) {
                return Room::HelloWaits;
            }
        }
        let with_it = n.to_us || (n.key_plane && l.reaches_us);
        if main(n.cost) || (with_it && reserve(n.cost)) {
            g.places.insert(
                *id,
                Place {
                    link,
                    cost: n.cost,
                    at_ms: now,
                },
            );
            return Room::Yes;
        }
        Room::No
    }

    /// Whether `link` has closed, which says nothing about the limit (counted).
    fn link_gone(&self, link: LinkHandle) -> bool {
        let gone = !self.lock().links.contains_key(&link);
        if gone {
            self.rec.count(TOKEN_LINK_GONE, Scope::Link(link));
        }
        gone
    }

    /// Which part of the limit has no room for a row that costs `a`.
    fn which_is_full(&self, link: LinkHandle, a: u64) -> &'static str {
        let g = self.lock();
        let known_full = g.known_keys.as_ref().is_none_or(|k| !k.has_room(a));
        let share_full = g.links.get(&link).is_some_and(|l| !l.main.has_room(a));
        match (g.main.has_room(a), known_full, share_full) {
            (false, true, _) => TOKEN_FULL_NODE,
            (false, false, _) => TOKEN_FULL_NEW_KEYS,
            (true, _, true) => TOKEN_FULL_LINK,
            (true, _, false) => TOKEN_FULL_HELLO,
        }
    }

    /// Count a row put back. A seat's operator is told in the log as well, at
    /// most once an hour: the host can set a larger limit.
    fn put_back(&self, link: LinkHandle, len: usize) {
        self.rec.count(TOKEN_FULL, Scope::Link(link));
        self.rec
            .count(self.which_is_full(link, disk_cost(len)), Scope::Link(link));
        if !self.seat {
            return;
        }
        let now = self.clock.now_ms();
        let mut g = self.lock();
        if g.said_ms.is_none_or(|at| now.saturating_sub(at) >= HOUR_MS) {
            g.said_ms = Some(now);
            drop(g);
            tracing::warn!(
                "the limit on what unknown keys leave in this seat's store is reached: \
                 new ones still get a link, but their rows wait; \
                 WireConfig::stranger_rows raises the limit"
            );
        }
    }

    fn free(self: &Arc<Self>, link: LinkHandle, bytes: &Arc<[u8]>) -> Permit {
        Permit {
            gate: Arc::clone(self),
            link,
            bytes: Arc::clone(bytes),
            took: None,
        }
    }

    /// Store the hello set kept with `link`, if there is one: free where the
    /// peer has standing, else from the bucket or the reserve. False where
    /// there was no room for all of it; what is left stays with the link.
    async fn store_hello(self: &Arc<Self>, link: LinkHandle, peer: &PeerRef, free: bool) -> bool {
        let rows = match self.lock().links.get_mut(&link) {
            Some(l) => std::mem::take(&mut l.hello),
            None => return true,
        };
        for (i, (row, bytes)) in rows.iter().enumerate() {
            if self.holds(bytes).await {
                continue;
            }
            let permit = if free {
                Some(self.free(link, bytes))
            } else {
                let facts = self.store.stranger_facts(bytes).unwrap_or_default();
                match self.take_main(link, bytes, &facts).await {
                    Some(p) => Some(p),
                    None => self.take(link, From::Reserve, bytes),
                }
            };
            let stored = match permit {
                None => None,
                Some(p) => match self.store.apply(peer, Arc::clone(bytes), *row).await {
                    Ok(o) => {
                        p.settle(&o);
                        Some(())
                    }
                    Err(_) => None,
                },
            };
            if stored.is_none() {
                if let Some(l) = self.lock().links.get_mut(&link) {
                    l.hello = rows[i..].to_vec();
                }
                return false;
            }
        }
        true
    }

    /// Room in the bucket: on a seat a key it knows has its own half first.
    async fn take_main(
        self: &Arc<Self>,
        link: LinkHandle,
        bytes: &Arc<[u8]>,
        facts: &StrangerFacts,
    ) -> Option<Permit> {
        if let (true, Some(k)) = (self.seat, &facts.key) {
            if self.known_before_today(k).await {
                if let Some(p) = self.take(link, From::Known, bytes) {
                    return Some(p);
                }
            }
        }
        self.take(link, From::Main, bytes)
    }

    fn take(self: &Arc<Self>, link: LinkHandle, from: From, bytes: &Arc<[u8]>) -> Option<Permit> {
        let a = disk_cost(bytes.len());
        let now = self.clock.wall_ms();
        let mut g = self.lock();
        let g = &mut *g;
        g.empty_to(now);
        // A link that is gone takes nothing; its peer offers again on the next.
        let l = g.links.get_mut(&link)?;
        let (node, share) = match from {
            From::Main => (&mut g.main, &mut l.main),
            From::Known => (g.known_keys.as_mut()?, &mut l.main),
            From::Reserve => (&mut g.reserve, &mut l.reserve),
        };
        share.empty_to(now);
        if !node.has_room(a) || !share.has_room(a) {
            return None;
        }
        node.fill(a);
        share.fill(a);
        if from == From::Reserve {
            g.main.fill(a);
        }
        g.dirty = true;
        let mut p = self.free(link, bytes);
        p.took = Some((from, a));
        Some(p)
    }

    /// Take a row although the bucket is full, and fill it beyond its size:
    /// ordinary rows then wait longer.
    fn take_over(self: &Arc<Self>, link: LinkHandle, bytes: &Arc<[u8]>) -> Permit {
        self.rec.count(TOKEN_OVER, Scope::Link(link));
        let a = disk_cost(bytes.len());
        let mut g = self.lock();
        g.main.fill(a);
        if let Some(l) = g.links.get_mut(&link) {
            l.main.fill(a);
        }
        g.dirty = true;
        drop(g);
        let mut p = self.free(link, bytes);
        p.took = Some((From::Main, a));
        p
    }

    /// What is taken although the bucket is full (rule 5).
    async fn still_taken(
        self: &Arc<Self>,
        link: LinkHandle,
        bytes: &Arc<[u8]>,
        facts: &StrangerFacts,
        known: &Known,
    ) -> Option<Permit> {
        let (id, row) = self.store.id_of(bytes).await.ok()??;
        if self.store.has(&id).await.unwrap_or(false) {
            return Some(self.free(link, bytes));
        }
        let key = facts.key.as_ref()?;
        let key_held = self.holds_key(key).await;
        // Only a key this node holds can take something out here, and only
        // then does the store check the signature.
        if key_held {
            if facts.cuts {
                match self.store.takes_out(bytes, self.clock.wall_ms()).await {
                    Ok(false) => {}
                    // In doubt it is taken.
                    Ok(true) | Err(_) => return Some(self.take_over(link, bytes)),
                }
            }
            if self.may_go_direct(&PeerRef(Arc::clone(key))).await {
                return Some(self.free(link, bytes));
            }
        }
        let taken = if self.named_by_trusted(&row, known).await {
            // In doubt it is taken.
            let by = self.store.signers_of(&row).await.unwrap_or_default();
            by.iter().all(|k| k.0 != *key) && (key_held || by.len() < UNPROVEN_MAX)
        } else {
            !key_held
                && self.store.row_facts(bytes).is_some_and(|f| f.key_record())
                && self.signed_a_named_row(key, known).await
        };
        taken.then(|| self.take_over(link, bytes))
    }

    /// Whether `key`, whose record is not held, signed a held row that a
    /// trusted key names: its record goes with that row. In doubt it did; it is
    /// one record, and once held it is no longer asked.
    async fn signed_a_named_row(&self, key: &Arc<str>, known: &Known) -> bool {
        let Ok(rows) = self.store.rows_signed_by(&PeerRef(Arc::clone(key))).await else {
            return true;
        };
        if rows.len() > NAMERS_MAX {
            return true;
        }
        for row in &rows {
            if self.named_by_trusted(row, known).await {
                return true;
            }
        }
        false
    }

    /// Whether a held row by a trusted key names `row`. In doubt it does, also
    /// where more other keys name it than are read: each of those rows was
    /// counted itself.
    async fn named_by_trusted(&self, row: &RowId, known: &Known) -> bool {
        let Ok(namers) = self.store.signers_naming(row).await else {
            return true;
        };
        if namers.iter().any(|n| known.trusted.contains(&n.0)) || namers.len() > NAMERS_MAX {
            return true;
        }
        for n in &namers {
            if self.may_go_direct(n).await {
                return true;
            }
        }
        false
    }

    /// Whether this node held `key`'s record before the current day (UTC).
    async fn known_before_today(&self, key: &Arc<str>) -> bool {
        let kept = self.lock().since.get(key).copied();
        let since = match kept {
            Some(at) => at,
            None => match self.store.key_held_since(&PeerRef(Arc::clone(key))).await {
                Ok(Some(at)) => {
                    let mut g = self.lock();
                    if g.since.len() >= SINCE_MAX {
                        g.since.clear();
                    }
                    g.since.insert(Arc::clone(key), at);
                    at
                }
                _ => return false,
            },
        };
        let day = i64::try_from(DAY_MS).unwrap_or(i64::MAX);
        since.div_euclid(day) < self.clock.wall_ms().div_euclid(day)
    }

    async fn holds(&self, bytes: &Arc<[u8]>) -> bool {
        match self.store.id_of(bytes).await {
            Ok(Some((id, _))) => self.store.has(&id).await.unwrap_or(false),
            _ => false,
        }
    }

    async fn holds_key(&self, key: &Arc<str>) -> bool {
        self.store
            .key_held_since(&PeerRef(Arc::clone(key)))
            .await
            .is_ok_and(|at| at.is_some())
    }

    async fn may_go_direct(&self, peer: &PeerRef) -> bool {
        matches!(
            self.store.may_go_direct(&self.me, peer).await,
            Ok(MayShow::Yes)
        )
    }

    /// Whether the proven peer of `link` has standing here. A wait is "not
    /// yet"; the answer is read again after [`REREAD_MS`].
    async fn peer_stands(&self, link: LinkHandle, peer: &PeerRef) -> bool {
        let now = self.clock.now_ms();
        let before = {
            let g = self.lock();
            if let Some((p, at, yes)) = g.links.get(&link).and_then(|l| l.standing.as_ref()) {
                if p == peer && now.saturating_sub(*at) < REREAD_MS {
                    return *yes;
                }
            }
            g.changes
        };
        let yes = self.known().await.trusted.contains(&peer.0) || self.may_go_direct(peer).await;
        let mut g = self.lock();
        // Not kept where standing changed while it was read.
        if g.changes == before {
            if let Some(l) = g.links.get_mut(&link) {
                l.standing = Some((peer.clone(), now, yes));
            }
        }
        yes
    }

    async fn in_room(&self, link: LinkHandle, peer: &PeerRef, room: [u8; 32]) -> bool {
        let now = self.clock.now_ms();
        let before = {
            let g = self.lock();
            if let Some((at, yes)) = g.links.get(&link).and_then(|l| l.rooms.get(&room)) {
                if now.saturating_sub(*at) < REREAD_MS {
                    return *yes;
                }
            }
            g.changes
        };
        let yes = match crate::store_port::peer_thumbprint(peer) {
            Some(node) => matches!(
                self.store.node_member(&room, &node).await,
                Ok(NodeStanding::Itself(RoomMember::Member { .. })
                    | NodeStanding::Through {
                        member: RoomMember::Member { .. },
                        ..
                    })
            ),
            None => false,
        };
        let mut g = self.lock();
        if g.changes == before {
            if let Some(l) = g.links.get_mut(&link) {
                if l.rooms.len() >= ROOMS_MAX {
                    l.rooms.clear();
                }
                l.rooms.insert(room, (now, yes));
            }
        }
        yes
    }

    async fn known(&self) -> Known {
        let now = self.clock.now_ms();
        let (kept, before) = {
            let g = self.lock();
            (g.known.clone(), g.changes)
        };
        if kept
            .read_ms
            .is_some_and(|at| now.saturating_sub(at) < REREAD_MS)
        {
            return kept;
        }
        // A read that fails keeps the last answer.
        let trusted = match self.store.trusted_signers().await {
            Ok(v) => Arc::new(v.into_iter().map(|p| p.0).collect()),
            Err(_) => kept.trusted,
        };
        let own = match self.store.node_identities(None).await {
            Ok(v) => Arc::new(v.names.into_iter().collect()),
            Err(_) => kept.own,
        };
        let new = Known {
            read_ms: Some(now),
            trusted,
            own,
        };
        let mut g = self.lock();
        if new.own != g.known.own {
            // Whether a row is addressed to this node's person was read against
            // the names before.
            g.notes.clear();
        }
        g.known = new.clone();
        if g.changes != before {
            g.known.read_ms = None;
        }
        new
    }

    /// Whether the count changed and was not written just now.
    #[must_use]
    pub fn write_due(&self) -> bool {
        let now = self.clock.now_ms();
        let g = self.lock();
        self.file.is_some() && g.dirty && !g.written_lately(now)
    }

    /// Write the count if it changed and was not written just now. It blocks
    /// for one small file; call it off the runtime's workers.
    pub fn write_if_due(&self, last: bool) {
        let Some(path) = &self.file else { return };
        let _one = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        let now = self.clock.now_ms();
        let line = {
            let mut g = self.lock();
            if !g.dirty || (g.written_lately(now) && !last) {
                return;
            }
            g.dirty = false;
            g.written_ms = Some(now);
            let wall = self.clock.wall_ms();
            g.empty_to(wall);
            format!(
                "1 {} {} {} {}\n",
                g.main.level,
                g.known_keys.as_ref().map_or(0, |k| k.level),
                g.reserve.level,
                wall.max(0)
            )
        };
        // Written beside and renamed, so a crash leaves the old count whole.
        let tmp = path.with_extension("new");
        if std::fs::write(&tmp, line)
            .and_then(|()| std::fs::rename(&tmp, path))
            .is_err()
        {
            self.lock().dirty = true;
            self.rec.count(TOKEN_FILE_FAILED, Scope::Node);
        }
    }
}

/// The four numbers of the count file, or `None` for anything else.
fn parse(s: &str) -> Option<[u128; 4]> {
    let mut it = s.split_ascii_whitespace();
    if it.next() != Some("1") {
        return None;
    }
    let mut out = [0u128; 4];
    for o in &mut out {
        *o = it.next()?.parse().ok()?;
    }
    it.next().is_none().then_some(out)
}

#[cfg(test)]
mod tests;
