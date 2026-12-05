//! The late reader (CC 2.6.1.10): a row held bare whose disclosure set this
//! node may now read.
//!
//! A row arrives bare at a node that is not yet in its audience, or at one
//! whose audience read had not settled. Later the node may read it, and the
//! store lists the row ([`StorePort::disclosures_wanted_since`]). This task
//! finds such rows and asks for their sets again, bounded.
//!
//! **Finding rows.** Two inputs, read only when something changed:
//!
//! * the admission feed ([`StorePort::since`]) from its tail at start
//!   ([`StorePort::feed_tail`]): each statement admitted since is
//!   point-checked ([`wanted_now`]), so a row that arrives bare at a node that
//!   already reads it, or a held row released (persist stamps it again), is
//!   found by itself, at a cost of one read per admission, whatever the
//!   store's size. The tail can sit below the real one (persist stamps
//!   admissions `max(now, last + 1)`, so positions can run ahead of the
//!   clock): the first reads after start may re-check rows the lap also
//!   covers, harmlessly, paced like any feed read (`pages_per_pass` pages per
//!   `pass_gap_ms`). A store with no tail is read from its start, counted
//!   ([`TOKEN_LATE_NO_TAIL`]);
//! * a lap: one pass over every held statement in id order. It runs once at
//!   start, and again only when this node's reading rights change
//!   ([`LateHost::reading_rights`] answers differently after an identity or
//!   membership statement was admitted): rows already held may have become
//!   readable anywhere in id order. A change during a lap does not restart
//!   it: the lap carries on, wraps, and ends where it stood at the last
//!   change, so many changes cost one lap.
//!
//! What the rights digest does not see waits for the next lap (the next
//! change it does see, or a restart): a roster version that seats this node
//! with no membership row about any of its keys, and a newly held bundle
//! that makes the rows it cites commons. TODO(#1073): persist's own
//! reading-rights read, a real feed-tail read, a point read of one row's
//! wanted state, and the signer of each wanted row (for fairness by source)
//! replace the interims here.
//!
//! **Trying rows.** Found rows wait in a bounded queue (reading stops, the
//! cursor held, while it is full: nothing found is dropped). A bounded active
//! set takes them in order. Each row gets [`TRIES`] tries per
//! [`LateReaderConfig::window_ms`]: at once, after
//! [`LateReaderConfig::gap_ms`], and at [`LateReaderConfig::last_try_ms`]
//! after the first (that one waits in the spent set, holding no active
//! place), then nothing until its window ends, when it is queued again if
//! still wanted. The first try asks the peers for the row again (a set up to
//! 16 KiB rides back with it); the others fetch the set on an unshaped link,
//! the only way a set over 16 KiB moves, and ask again if no fetch could
//! start. Each try first checks the row is still wanted. A try that reached
//! no session is not spent: the row goes back to the head of the queue and
//! the reader waits for a link.
//!
//! **Bounds.** At most [`TRIES`] tries per row per window. A row leaves the
//! active set at most `gap_ms` after it entered, so at most
//! `active × window_ms / gap_ms` rows can be spent in a window; that is the
//! spent set's size (32 × 720 = 23,040 rows, about 2 MiB, at the defaults).
//! A queued row waits behind at most `queue` rows plus those found before
//! it. No timer reads the store when nothing changed and nothing is owed.
//! The cursors are in memory: a restart takes one lap.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::watch;

use crate::store_port::{Cursor, PeerRef, PortError, RowId, StatementId, StorePort};

/// A try at a row: asked of the peers again, or fetched.
pub const TOKEN_REWANT_ROW: &str = "mesh_disclosure_rewant_row";
/// A row found again while its window's tries are spent.
pub const TOKEN_REWANT_CAPPED: &str = "mesh_disclosure_rewant_capped";
/// A read of the store that could not be answered yet.
pub const TOKEN_LATE_UNAVAILABLE: &str = "mesh_disclosure_late_unavailable";
/// A fetch the late reader asked for.
pub const TOKEN_LATE_FETCH: &str = "mesh_disclosure_late_fetch";
/// A row no longer wanted when its try came (its set arrived, or it was cut).
pub const TOKEN_LATE_RESOLVED: &str = "mesh_disclosure_late_resolved";
/// A try that reached no session: not spent, the reader waits for a link.
pub const TOKEN_LATE_NO_SESSION: &str = "mesh_disclosure_late_no_session";
/// A lap over the held statements began.
pub const TOKEN_LATE_LAP: &str = "mesh_disclosure_late_lap";
/// Reading stopped with the queue full; the cursor waits.
pub const TOKEN_LATE_QUEUE_FULL: &str = "mesh_disclosure_late_queue_full";
/// The store gave no feed tail: the admission feed is read from its start.
pub const TOKEN_LATE_NO_TAIL: &str = "mesh_disclosure_late_no_tail";
/// A spent row forgotten early because the spent set was full (the bound
/// says this never happens; a count means the bound is wrong).
pub const TOKEN_LATE_SPENT_EVICTED: &str = "mesh_disclosure_late_spent_evicted";

/// Tries per row per window.
pub const TRIES: u8 = 3;

/// The late reader's limits.
#[derive(Debug, Clone)]
pub struct LateReaderConfig {
    /// Statements read per page.
    pub page: u32,
    /// Pages per lap step, so a lap over a large store is paced.
    pub pages_per_pass: u32,
    /// The least time between two steps (a lap step, or a read of what a
    /// store change admitted), in milliseconds.
    pub pass_gap_ms: u64,
    /// The time from a row's first try to its second, in milliseconds.
    pub gap_ms: u64,
    /// The time from a row's first try to its last, in milliseconds.
    pub last_try_ms: u64,
    /// A row's window: [`TRIES`] tries in it, in milliseconds.
    pub window_ms: u64,
    /// Rows found and not yet tried.
    pub queue: usize,
    /// Rows between their first and second try.
    pub active: usize,
}

impl Default for LateReaderConfig {
    fn default() -> Self {
        Self {
            page: 256,
            pages_per_pass: 8,
            pass_gap_ms: 5_000,
            gap_ms: 2 * 60 * 1_000,
            last_try_ms: 60 * 60 * 1_000,
            window_ms: 24 * 60 * 60 * 1_000,
            queue: 256,
            active: 32,
        }
    }
}

impl LateReaderConfig {
    /// The spent set's size: every row that can leave the active set in one
    /// window, so none is forgotten inside its window.
    #[must_use]
    pub fn spent_cap(&self) -> usize {
        let per_window = self.window_ms.div_ceil(self.gap_ms.max(1));
        self.active
            .saturating_mul(usize::try_from(per_window).unwrap_or(usize::MAX))
            .saturating_add(self.active)
    }
}

#[derive(Debug, Clone, Copy)]
struct Live {
    tries: u8,
    window_start: u64,
    due: u64,
}

/// What a row found is to the book.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    /// Queued for its first try.
    Queued,
    /// Queued, active, or spent already: nothing new.
    Known,
    /// The queue is full: find it again later.
    Full,
}

/// The rows the late reader knows: queued, active, or spent for their
/// window. Every set is bounded.
#[derive(Debug)]
pub struct LateBook {
    cfg: LateReaderConfig,
    queue: VecDeque<RowId>,
    queued: HashSet<RowId>,
    active: HashMap<RowId, Live>,
    spent: HashMap<RowId, Live>,
    spent_due: BTreeSet<(u64, RowId)>,
}

impl LateBook {
    /// An empty book.
    #[must_use]
    pub fn new(cfg: LateReaderConfig) -> Self {
        Self {
            cfg,
            queue: VecDeque::new(),
            queued: HashSet::new(),
            active: HashMap::new(),
            spent: HashMap::new(),
            spent_due: BTreeSet::new(),
        }
    }

    /// Whether the book holds `row` in any state.
    #[must_use]
    pub fn knows(&self, row: &RowId) -> bool {
        self.queued.contains(row) || self.active.contains_key(row) || self.spent.contains_key(row)
    }

    /// Free places in the queue.
    #[must_use]
    pub fn room(&self) -> usize {
        self.cfg.queue.saturating_sub(self.queue.len())
    }

    /// A row was found wanted.
    pub fn found(&mut self, row: RowId) -> Found {
        if self.knows(&row) {
            return Found::Known;
        }
        if self.room() == 0 {
            return Found::Full;
        }
        self.queued.insert(row);
        self.queue.push_back(row);
        Found::Queued
    }

    /// Whether `row` is spent for its window (found again, it waits).
    #[must_use]
    pub fn spent(&self, row: &RowId) -> bool {
        self.spent.get(row).is_some_and(|l| l.tries >= TRIES)
    }

    /// Move queued rows into the active set while it has places; each is
    /// due at once.
    pub fn start(&mut self, now: u64) {
        while self.active.len() < self.cfg.active {
            let Some(row) = self.queue.pop_front() else {
                return;
            };
            self.queued.remove(&row);
            self.active.insert(
                row,
                Live {
                    tries: 0,
                    window_start: now,
                    due: now,
                },
            );
        }
    }

    /// The rows owed a try at `now`, at most `max`, active ones first.
    #[must_use]
    pub fn due(&self, now: u64, max: usize) -> Vec<RowId> {
        let mut out: Vec<RowId> = self
            .active
            .iter()
            .filter(|(_, l)| l.due <= now)
            .map(|(r, _)| *r)
            .collect();
        out.sort_by_key(|r| self.active.get(r).map(|l| l.due));
        for (due, row) in &self.spent_due {
            if *due > now || out.len() >= max {
                break;
            }
            if self.spent.get(row).is_some_and(|l| l.tries < TRIES) {
                out.push(*row);
            }
        }
        out.truncate(max);
        out
    }

    /// Spent rows whose window has ended at `now`, at most `max`.
    #[must_use]
    pub fn ended(&self, now: u64, max: usize) -> Vec<RowId> {
        self.spent_due
            .iter()
            .take_while(|(due, _)| *due <= now)
            .filter(|(_, r)| self.spent(r))
            .map(|(_, r)| *r)
            .take(max)
            .collect()
    }

    /// The tries `row` has taken in its window.
    #[must_use]
    pub fn tries(&self, row: &RowId) -> u8 {
        self.active
            .get(row)
            .or_else(|| self.spent.get(row))
            .map_or(0, |l| l.tries)
    }

    /// A try at `row` reached someone: count it and set the next.
    pub fn tried(&mut self, row: RowId, now: u64) {
        if let Some(mut l) = self.active.remove(&row) {
            l.tries += 1;
            if l.tries == 1 {
                l.due = now.saturating_add(self.cfg.gap_ms);
                self.active.insert(row, l);
            } else {
                l.due = l.window_start.saturating_add(self.cfg.last_try_ms);
                self.put_spent(row, l);
            }
        } else if let Some(mut l) = self.take_spent(&row) {
            l.tries += 1;
            l.due = l.window_start.saturating_add(self.cfg.window_ms);
            self.put_spent(row, l);
        }
    }

    /// A try at `row` reached no session: nothing is spent. An active row goes
    /// back to the head of the queue; a spent one keeps its due time.
    pub fn unreached(&mut self, row: RowId) {
        if let Some(l) = self.active.remove(&row) {
            if l.tries == 0 {
                self.queued.insert(row);
                self.queue.push_front(row);
            } else {
                self.active.insert(row, l);
            }
        }
    }

    /// `row` is no longer wanted: forget it.
    pub fn resolved(&mut self, row: &RowId) {
        self.active.remove(row);
        self.take_spent(row);
        if self.queued.remove(row) {
            self.queue.retain(|r| r != row);
        }
    }

    /// `row`'s window ended: it leaves the spent set and, if the queue has
    /// room, is queued for a new window (the caller asks only for rows still
    /// wanted). False when the queue is full: it stays spent, due now.
    pub fn renew(&mut self, row: RowId) -> bool {
        if self.room() == 0 {
            return false;
        }
        self.take_spent(&row);
        self.queued.insert(row);
        self.queue.push_back(row);
        true
    }

    /// A new link came up: a spent row's remaining try may be taken now.
    pub fn link_up(&mut self, now: u64) {
        let early: Vec<RowId> = self
            .spent
            .iter()
            .filter(|(_, l)| l.tries < TRIES && l.due > now)
            .map(|(r, _)| *r)
            .collect();
        for row in early {
            if let Some(mut l) = self.take_spent(&row) {
                l.due = now;
                self.put_spent(row, l);
            }
        }
    }

    /// When the next try, or the end of a spent window, falls due.
    #[must_use]
    pub fn next_due_ms(&self) -> Option<u64> {
        let active = self.active.values().map(|l| l.due).min();
        let spent = self.spent_due.first().map(|(d, _)| *d);
        match (active, spent) {
            (Some(a), Some(s)) => Some(a.min(s)),
            (a, s) => a.or(s),
        }
    }

    /// Whether a queued row waits for an active place.
    #[must_use]
    pub fn startable(&self) -> bool {
        !self.queue.is_empty() && self.active.len() < self.cfg.active
    }

    /// Rows queued, active, and spent.
    #[must_use]
    pub fn sizes(&self) -> (usize, usize, usize) {
        (self.queue.len(), self.active.len(), self.spent.len())
    }

    fn take_spent(&mut self, row: &RowId) -> Option<Live> {
        let l = self.spent.remove(row)?;
        self.spent_due.remove(&(l.due, *row));
        Some(l)
    }

    /// Returns whether an entry had to be forgotten to make room.
    fn put_spent(&mut self, row: RowId, l: Live) -> bool {
        let mut evicted = false;
        if self.spent.len() >= self.cfg.spent_cap() {
            if let Some(&(_, old)) = self.spent_due.first() {
                self.take_spent(&old);
                evicted = true;
            }
        }
        self.spent_due.insert((l.due, row));
        self.spent.insert(row, l);
        evicted
    }
}

/// The statement id just before `id` in id order, or `None` for the least.
fn before(id: &[u8; 32]) -> Option<[u8; 32]> {
    let mut out = *id;
    for b in out.iter_mut().rev() {
        if *b > 0 {
            *b -= 1;
            return Some(out);
        }
        *b = 0xff;
    }
    None
}

/// **Is the row of statement `id` wanted now?** `Some(row)` when the store
/// lists it.
///
/// Leans on [`StorePort::disclosures_wanted_since`] reading `limit`
/// statements SCANNED from the cursor (persist's
/// `edition2_statement_ids_since(cursor, limit)`): a scan of one statement
/// from just before `id` reads exactly `id`. If the store ever counted rows
/// listed instead, this would read on until a wanted row; the answer would
/// still be checked against `id` here, but the read would widen, so the
/// persist witness `the_wanted_scan_reads_exactly_limit_statements` pins it.
/// TODO(#1073): persist's point read of one row's wanted state replaces this.
///
/// # Errors
/// The store's.
pub async fn wanted_now(
    store: &dyn StorePort,
    id: &StatementId,
) -> Result<Option<RowId>, PortError> {
    let (rows, next) = store.disclosures_wanted_since(before(&id.0), 1).await?;
    if next != Some(id.0) {
        // The statement is not held: the one scanned was another.
        return Ok(None);
    }
    Ok(rows.into_iter().next())
}

/// What the task needs of the node.
#[async_trait]
pub trait LateHost: Send + Sync {
    /// The peers to ask for `row` again, at most a few.
    async fn readers(&self, row: RowId, ids: &[StatementId]) -> Vec<PeerRef>;
    /// Ask `peers` for these held statements again; how many took the list.
    /// None means nobody was asked.
    fn rewant_to(&self, peers: &[PeerRef], ids: Vec<StatementId>) -> usize;
    /// Fetch `row`'s set on an unshaped link; how many peers were asked.
    async fn fetch(&self, row: RowId) -> u32;
    /// Whether a session would take a re-want now.
    fn listening(&self) -> bool;
    /// Whether any peer is linked (its session may not listen yet).
    fn linked(&self) -> bool;
    /// The feed position to read admissions from at start: the tail.
    async fn feed_tail(&self) -> Option<Cursor>;
    /// A digest of what this node may read (its bindings, owner, keys and
    /// seats). It changes when they do. `None`: the store cannot say, and a
    /// statement that may change them takes a lap.
    async fn reading_rights(&self) -> Option<[u8; 32]>;
    /// Count a token.
    fn count(&self, token: &'static str);
    /// The clock, in milliseconds.
    fn now_ms(&self) -> u64;
}

/// Where a lap stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    /// At the end of the list.
    End,
    /// After wrapping, once the cursor reaches this point.
    Wrap(Option<[u8; 32]>),
    /// Past this point (after a wrap).
    At([u8; 32]),
}

#[derive(Debug, Clone, Copy)]
struct Lap {
    pos: Option<[u8; 32]>,
    stop: Stop,
}

/// Where the admission feed is read from.
#[derive(Debug, Clone, Copy)]
enum Feed {
    /// Not started: the tail is asked for at start.
    Unknown,
    /// After this position (`None`: from the start).
    At(Option<Cursor>),
}

/// The late reader's state: the cursors, the book, the last rights read.
pub struct LateReader {
    cfg: LateReaderConfig,
    store: Arc<dyn StorePort>,
    host: Arc<dyn LateHost>,
    book: LateBook,
    feed: Feed,
    lap: Option<Lap>,
    rights: Option<[u8; 32]>,
    /// A try reached no session: wait for a link before the next.
    no_session: bool,
}

impl LateReader {
    /// A late reader over `store`.
    #[must_use]
    pub fn new(cfg: LateReaderConfig, store: Arc<dyn StorePort>, host: Arc<dyn LateHost>) -> Self {
        Self {
            book: LateBook::new(cfg.clone()),
            cfg,
            store,
            host,
            feed: Feed::Unknown,
            lap: None,
            rights: None,
            no_session: false,
        }
    }

    /// Start: read admissions from the feed's tail on, take one lap over
    /// what is held, and note the reading rights.
    pub async fn boot(&mut self) {
        self.feed = Feed::At(if let Some(t) = self.host.feed_tail().await {
            Some(t)
        } else {
            self.host.count(TOKEN_LATE_NO_TAIL);
            None
        });
        self.rights = self.host.reading_rights().await;
        self.mark_lap();
    }

    /// Take (or extend) a lap: what this node may read changed, so rows held
    /// anywhere in id order may have become wanted.
    pub fn mark_lap(&mut self) {
        match &mut self.lap {
            None => {
                self.host.count(TOKEN_LATE_LAP);
                self.lap = Some(Lap {
                    pos: None,
                    stop: Stop::End,
                });
            }
            Some(lap) => {
                lap.stop = match lap.pos {
                    // Not started yet: the lap as it stands covers it.
                    None if lap.stop == Stop::End => Stop::End,
                    p => Stop::Wrap(p),
                };
            }
        }
    }

    /// Whether a lap is under way.
    #[must_use]
    pub fn lapping(&self) -> bool {
        self.lap.is_some()
    }

    /// Read what the store admitted since the last read: point-check each
    /// statement, and take a lap if one may have changed what this node
    /// reads. Stops, the cursor held, while the queue is full.
    ///
    /// Returns whether more was admitted than one call reads
    /// (`pages_per_pass` pages): the caller reads again after a gap.
    pub async fn admitted(&mut self) -> bool {
        let Feed::At(mut at) = self.feed else {
            return false;
        };
        let mut rights_may_move = false;
        let mut more = false;
        for _ in 0..self.cfg.pages_per_pass {
            let room = self.book.room();
            if room == 0 {
                self.host.count(TOKEN_LATE_QUEUE_FULL);
                break;
            }
            let limit = room.min(self.cfg.page as usize);
            let Ok(page) = self.store.since(at, limit).await else {
                self.host.count(TOKEN_LATE_UNAVAILABLE);
                break;
            };
            for item in &page.items {
                if item.class <= 1 {
                    rights_may_move = true;
                } else {
                    match wanted_now(self.store.as_ref(), &item.statement_id).await {
                        Ok(Some(row)) => self.take(row),
                        Ok(None) => {}
                        Err(_) => {
                            self.host.count(TOKEN_LATE_UNAVAILABLE);
                            self.feed = Feed::At(at);
                            return true;
                        }
                    }
                }
                at = Some(item.cursor);
            }
            more = page.more && !page.items.is_empty();
            if !more {
                break;
            }
        }
        self.feed = Feed::At(at);
        if rights_may_move {
            let now = self.host.reading_rights().await;
            if now.is_none() || now != self.rights {
                self.rights = now;
                self.mark_lap();
            }
        }
        more || self.book.room() == 0
    }

    fn take(&mut self, row: RowId) {
        if self.book.found(row) == Found::Known && self.book.spent(&row) {
            self.host.count(TOKEN_REWANT_CAPPED);
        }
    }

    /// One lap step: at most `pages_per_pass` pages, each read only while
    /// the queue has room for a whole page of rows.
    pub async fn lap_step(&mut self) {
        let Some(mut lap) = self.lap else {
            return;
        };
        for _ in 0..self.cfg.pages_per_pass {
            if self.book.room() < self.cfg.page as usize {
                self.host.count(TOKEN_LATE_QUEUE_FULL);
                break;
            }
            let before = lap.pos;
            let Ok((rows, next)) = self
                .store
                .disclosures_wanted_since(before, self.cfg.page)
                .await
            else {
                self.host.count(TOKEN_LATE_UNAVAILABLE);
                break;
            };
            for row in rows {
                self.take(row);
            }
            lap.pos = next;
            if let Stop::At(end) = lap.stop {
                if next.is_some_and(|n| n >= end) || next == before {
                    self.lap = None;
                    return;
                }
            }
            if next == before {
                // The end of the list.
                match lap.stop {
                    // A change marked at the front is covered by reaching
                    // the end.
                    Stop::End | Stop::At(_) | Stop::Wrap(None) => {
                        self.lap = None;
                        return;
                    }
                    Stop::Wrap(Some(p)) => {
                        lap.pos = None;
                        lap.stop = Stop::At(p);
                    }
                }
            }
        }
        self.lap = Some(lap);
    }

    /// Take the tries owed now: start queued rows, try the due ones, renew
    /// the rows whose window ended. At most `active` tries per call.
    pub async fn work(&mut self) {
        let now = self.host.now_ms();
        for row in self.book.ended(now, self.cfg.active) {
            match self.still_wanted(row).await {
                Some(true) => {
                    if !self.book.renew(row) {
                        break;
                    }
                }
                Some(false) => self.book.resolved(&row),
                None => return,
            }
        }
        if self.no_session {
            return;
        }
        self.book.start(now);
        for row in self.book.due(now, self.cfg.active) {
            if !self.try_row(row, now).await {
                return;
            }
        }
        self.book.start(now);
    }

    /// Whether `row` is still wanted; `None` when the store cannot say.
    async fn still_wanted(&self, row: RowId) -> Option<bool> {
        let Ok(ids) = self.store.statements_of(&row).await else {
            self.host.count(TOKEN_LATE_UNAVAILABLE);
            return None;
        };
        let Some(first) = ids.first() else {
            return Some(false);
        };
        match wanted_now(self.store.as_ref(), first).await {
            Ok(r) => Some(r == Some(row)),
            Err(_) => {
                self.host.count(TOKEN_LATE_UNAVAILABLE);
                None
            }
        }
    }

    /// One try at `row`. False when it reached no session (stop trying).
    async fn try_row(&mut self, row: RowId, now: u64) -> bool {
        let Ok(ids) = self.store.statements_of(&row).await else {
            self.host.count(TOKEN_LATE_UNAVAILABLE);
            return true;
        };
        let wanted = match ids.first() {
            None => Ok(None),
            Some(first) => wanted_now(self.store.as_ref(), first).await,
        };
        match wanted {
            Ok(Some(r)) if r == row => {}
            Ok(_) => {
                self.host.count(TOKEN_LATE_RESOLVED);
                self.book.resolved(&row);
                return true;
            }
            Err(_) => {
                self.host.count(TOKEN_LATE_UNAVAILABLE);
                return true;
            }
        }
        let mut reached = 0usize;
        if self.book.tries(&row) > 0 {
            self.host.count(TOKEN_LATE_FETCH);
            reached = self.host.fetch(row).await as usize;
        }
        if reached == 0 {
            let peers = self.host.readers(row, &ids).await;
            if !peers.is_empty() {
                reached = self.host.rewant_to(&peers, ids);
            }
        }
        if reached == 0 {
            self.host.count(TOKEN_LATE_NO_SESSION);
            self.book.unreached(row);
            self.no_session = true;
            return false;
        }
        self.host.count(TOKEN_REWANT_ROW);
        self.book.tried(row, now);
        true
    }

    /// A link came up: tries may reach someone again, and a spent row's
    /// remaining try may be taken now.
    pub fn link_up(&mut self) {
        self.no_session = false;
        self.book.link_up(self.host.now_ms());
    }

    /// When the next owed try (or window end) falls due, in the host's clock.
    /// `None` while no session was reached: only a link wakes the reader.
    #[must_use]
    pub fn next_due_ms(&self) -> Option<u64> {
        if self.no_session {
            return None;
        }
        if self.book.startable() {
            return Some(self.host.now_ms());
        }
        self.book.next_due_ms()
    }

    /// The book's sizes: queued, active, spent.
    #[must_use]
    pub fn sizes(&self) -> (usize, usize, usize) {
        self.book.sizes()
    }

    /// The tries `row` has taken in its window.
    #[must_use]
    pub fn tries(&self, row: &RowId) -> u8 {
        self.book.tries(row)
    }
}

/// Run the late reader until shutdown. At start it reads the feed's tail and
/// takes one lap. Then it wakes for: a store change (what was admitted is
/// read, changes within `pass_gap_ms` share one read); a link change (tries
/// may reach someone); the next lap step while a lap is under way; and the
/// next owed try. Nothing else: with nothing changed and nothing owed it
/// reads nothing. Its timers park while the node is quiet.
pub async fn run(
    mut reader: LateReader,
    mut changes: Vec<watch::Receiver<u64>>,
    mut links: Option<watch::Receiver<u64>>,
    quiet: watch::Receiver<bool>,
    mut shutdown: watch::Receiver<bool>,
) {
    let gap = Duration::from_millis(reader.cfg.pass_gap_ms);
    reader.boot().await;
    let mut last_read: Option<tokio::time::Instant> = None;
    let mut change_owed = false;
    let mut lap_next = tokio::time::Instant::now();
    loop {
        let now = tokio::time::Instant::now();
        if change_owed && last_read.is_none_or(|t| now >= t + gap) {
            last_read = Some(now);
            change_owed = reader.admitted().await;
        }
        if reader.lapping() && now >= lap_next {
            reader.lap_step().await;
            lap_next = tokio::time::Instant::now() + gap;
        }
        reader.work().await;
        // The next instant something is owed.
        let mut at: Option<tokio::time::Instant> = None;
        let mut soonest = |t: tokio::time::Instant| {
            at = Some(at.map_or(t, |a| a.min(t)));
        };
        if change_owed {
            soonest(last_read.map_or(now, |t| t + gap));
        }
        if reader.lapping() {
            soonest(lap_next);
        }
        if let Some(due) = reader.next_due_ms() {
            let wait = due.saturating_sub(reader.host.now_ms());
            soonest(tokio::time::Instant::now() + Duration::from_millis(wait.max(1)));
        }
        if reader.no_session && reader.host.linked() {
            // A peer is linked and its session does not listen yet: there is
            // no event for a session starting to listen, so this looks again
            // after a gap. It reads no store, and runs only in that window.
            soonest(now + gap);
        }
        let timer = async {
            match at {
                Some(t) => {
                    let d = t.saturating_duration_since(tokio::time::Instant::now());
                    crate::mesh::pressure::sleep_unless_quiet(d, &quiet).await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        let change = async {
            let mut futs: Vec<_> = changes
                .iter_mut()
                .map(|w| Box::pin(async move { w.changed().await.is_ok() }))
                .collect();
            if futs.is_empty() {
                std::future::pending::<bool>().await
            } else {
                futures::future::select_all(futs.drain(..)).await.0
            }
        };
        let link = async {
            match links.as_mut() {
                Some(l) => l.changed().await.is_ok(),
                None => std::future::pending::<bool>().await,
            }
        };
        tokio::select! {
            r = shutdown.changed() => {
                if r.is_err() || *shutdown.borrow() {
                    return;
                }
            }
            alive = change => {
                if alive {
                    for w in &mut changes {
                        w.borrow_and_update();
                    }
                    change_owed = true;
                } else {
                    changes.clear();
                }
            }
            alive = link => {
                if alive {
                    reader.link_up();
                } else {
                    links = None;
                }
            }
            () = timer => {
                if reader.no_session && reader.host.listening() {
                    reader.link_up();
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::store_port::mem::{IdRule, MemStore};
    use crate::store_port::Page;
    use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
    use std::sync::Mutex;

    const MIN: u64 = 60_000;

    fn cfg() -> LateReaderConfig {
        LateReaderConfig {
            page: 4,
            pages_per_pass: 2,
            pass_gap_ms: 1_000,
            gap_ms: 2 * MIN,
            last_try_ms: 60 * MIN,
            window_ms: 24 * 60 * MIN,
            queue: 8,
            active: 2,
        }
    }

    fn row(n: u8) -> RowId {
        RowId([n; 32])
    }

    /// The store, counting the reads the late reader makes.
    struct Counting {
        inner: Arc<MemStore>,
        reads: AtomicU64,
        unavailable: std::sync::atomic::AtomicBool,
    }

    impl Counting {
        fn read(&self) -> Result<(), PortError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if self.unavailable.load(Ordering::SeqCst) {
                return Err(PortError::Unavailable("test".into()));
            }
            Ok(())
        }
    }

    #[async_trait]
    impl StorePort for Counting {
        async fn disclosures_wanted_since(
            &self,
            cursor: Option<[u8; 32]>,
            limit: u32,
        ) -> Result<(Vec<RowId>, Option<[u8; 32]>), PortError> {
            self.read()?;
            self.inner.disclosures_wanted_since(cursor, limit).await
        }
        async fn statements_of(&self, row: &RowId) -> Result<Vec<StatementId>, PortError> {
            self.read()?;
            self.inner.statements_of(row).await
        }
        async fn since(&self, cursor: Option<Cursor>, limit: usize) -> Result<Page, PortError> {
            self.read()?;
            self.inner.since(cursor, limit).await
        }
    }

    struct Host {
        start: tokio::time::Instant,
        sessions: AtomicUsize,
        rewants: Mutex<Vec<Vec<StatementId>>>,
        fetches: Mutex<Vec<RowId>>,
        fetch_reach: AtomicU32,
        rights: Mutex<Option<[u8; 32]>>,
        rights_reads: AtomicU64,
        tail: Mutex<Option<Cursor>>,
        counts: Mutex<Vec<&'static str>>,
    }

    impl Host {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                start: tokio::time::Instant::now(),
                sessions: AtomicUsize::new(1),
                rewants: Mutex::new(Vec::new()),
                fetches: Mutex::new(Vec::new()),
                fetch_reach: AtomicU32::new(0),
                rights: Mutex::new(Some([0; 32])),
                rights_reads: AtomicU64::new(0),
                tail: Mutex::new(None),
                counts: Mutex::new(Vec::new()),
            })
        }
        fn counted(&self, token: &str) -> usize {
            self.counts
                .lock()
                .unwrap()
                .iter()
                .filter(|t| **t == token)
                .count()
        }
        /// How many times the row whose only statement is `id` was asked.
        fn asked(&self, id: StatementId) -> usize {
            self.rewants
                .lock()
                .unwrap()
                .iter()
                .filter(|v| v.contains(&id))
                .count()
        }
    }

    #[async_trait]
    impl LateHost for Host {
        async fn readers(&self, _row: RowId, _ids: &[StatementId]) -> Vec<PeerRef> {
            (0..self.sessions.load(Ordering::SeqCst))
                .map(|i| PeerRef::new(&format!("urn:p{i}")))
                .collect()
        }
        fn rewant_to(&self, peers: &[PeerRef], ids: Vec<StatementId>) -> usize {
            self.rewants.lock().unwrap().push(ids);
            peers.len()
        }
        async fn fetch(&self, row: RowId) -> u32 {
            self.fetches.lock().unwrap().push(row);
            self.fetch_reach.load(Ordering::SeqCst)
        }
        fn listening(&self) -> bool {
            self.sessions.load(Ordering::SeqCst) > 0
        }
        fn linked(&self) -> bool {
            self.sessions.load(Ordering::SeqCst) > 0
        }
        async fn feed_tail(&self) -> Option<Cursor> {
            *self.tail.lock().unwrap()
        }
        async fn reading_rights(&self) -> Option<[u8; 32]> {
            self.rights_reads.fetch_add(1, Ordering::SeqCst);
            *self.rights.lock().unwrap()
        }
        fn count(&self, token: &'static str) {
            self.counts.lock().unwrap().push(token);
        }
        fn now_ms(&self) -> u64 {
            u64::try_from(self.start.elapsed().as_millis()).unwrap()
        }
    }

    /// A store holding `n` statements; `wanted` of them (by index) are rows
    /// this node wants. Returns the statement ids in id order.
    async fn store_with(n: u8, wanted: &[usize]) -> (Arc<MemStore>, Vec<StatementId>) {
        let store = Arc::new(MemStore::new(IdRule::Sha256));
        let mut ids = Vec::new();
        for i in 0..n {
            let bytes = vec![b'r', i];
            let (sid, _) = store.ids_for(&bytes).unwrap();
            store.put(Arc::from(&bytes[..]), None).await.unwrap();
            ids.push(sid);
        }
        ids.sort_by_key(|s| s.0);
        for i in wanted {
            store.want_disclosures(RowId(ids[*i].0));
        }
        (store, ids)
    }

    /// Put one more statement (a row this node wants when `want`), as an
    /// admission would, with its feed class.
    async fn admit(store: &MemStore, tag: u8, class: u8, want: bool) -> StatementId {
        let bytes = vec![b'n', tag];
        let (sid, row) = store.ids_for(&bytes).unwrap();
        store.set_class_of_statement(sid, class);
        store.put(Arc::from(&bytes[..]), None).await.unwrap();
        if want {
            store.want_disclosures(row);
        }
        sid
    }

    async fn tail_of(store: &MemStore) -> Option<Cursor> {
        let mut at = None;
        loop {
            let p = store.since(at, 256).await.unwrap();
            if let Some(last) = p.items.last() {
                at = Some(last.cursor);
            }
            if !p.more {
                return at;
            }
        }
    }

    fn reader(
        cfg: LateReaderConfig,
        store: &Arc<MemStore>,
        host: &Arc<Host>,
    ) -> (LateReader, Arc<Counting>) {
        let counting = Arc::new(Counting {
            inner: Arc::clone(store),
            reads: AtomicU64::new(0),
            unavailable: std::sync::atomic::AtomicBool::new(false),
        });
        let r = LateReader::new(cfg, counting.clone(), host.clone());
        (r, counting)
    }

    /// Lap to its end.
    async fn lap_out(r: &mut LateReader) {
        for _ in 0..1_000 {
            if !r.lapping() {
                return;
            }
            r.lap_step().await;
        }
        panic!("the lap never ended");
    }

    // ---- the book -------------------------------------------------------

    /// Would catch a row tried more than three times in its window: tries at
    /// once, after the gap, and an hour after the first; found again while
    /// spent it waits; its window's end queues it for a new one.
    #[test]
    fn a_row_is_tried_three_times_in_its_window_and_no_more() {
        let c = cfg();
        let mut b = LateBook::new(c.clone());
        let r = row(1);
        assert_eq!(b.found(r), Found::Queued);
        b.start(0);
        assert_eq!(b.due(0, 8), vec![r]);
        b.tried(r, 0);
        assert!(b.due(c.gap_ms - 1, 8).is_empty());
        assert_eq!(b.due(c.gap_ms, 8), vec![r]);
        b.tried(r, c.gap_ms);
        assert_eq!(b.sizes(), (0, 0, 1), "the third try holds no active place");
        assert!(b.due(c.last_try_ms - 1, 8).is_empty());
        assert_eq!(b.due(c.last_try_ms, 8), vec![r]);
        b.tried(r, c.last_try_ms);
        assert_eq!(b.tries(&r), 3);
        assert!(b.spent(&r));
        assert_eq!(b.found(r), Found::Known, "found again: it waits");
        assert!(b.due(c.window_ms - 1, 8).is_empty());
        assert!(b.ended(c.window_ms - 1, 8).is_empty());
        assert_eq!(b.ended(c.window_ms, 8), vec![r]);
        assert!(b.renew(r));
        b.start(c.window_ms);
        assert_eq!(b.due(c.window_ms, 8), vec![r], "a new window");
    }

    /// Would catch a link-up handing out a fourth try: a spent row with a try
    /// left takes it at once; one with none left gets nothing.
    #[test]
    fn a_link_up_brings_a_remaining_try_forward_and_never_a_fourth() {
        let c = cfg();
        let mut b = LateBook::new(c.clone());
        let (left, done) = (row(1), row(2));
        for r in [left, done] {
            b.found(r);
        }
        b.start(0);
        for r in [left, done] {
            b.tried(r, 0);
            b.tried(r, c.gap_ms);
        }
        b.tried(done, c.gap_ms);
        b.link_up(c.gap_ms + 1);
        assert_eq!(b.due(c.gap_ms + 1, 8), vec![left]);
        assert_eq!(b.tries(&done), 3);
    }

    /// Would catch an unbounded book: the queue refuses past its size, the
    /// active set takes at most its places, and the spent set's size covers
    /// every row that can leave the active set in a window.
    #[test]
    fn every_set_in_the_book_is_bounded() {
        let c = cfg();
        let mut b = LateBook::new(c.clone());
        for n in 0..8 {
            assert_eq!(b.found(row(n)), Found::Queued);
        }
        assert_eq!(b.found(row(9)), Found::Full);
        b.start(0);
        assert_eq!(b.sizes(), (6, 2, 0));
        assert_eq!(
            LateReaderConfig::default().spent_cap(),
            32 * 720 + 32,
            "a row leaves the active set at most gap_ms after entering"
        );
    }

    // ---- finding rows ---------------------------------------------------

    /// Would catch a point check that reads past the statement asked about:
    /// it answers for exactly that statement, and an id not held is no row.
    #[tokio::test]
    async fn the_point_check_answers_for_exactly_one_statement() {
        let (store, ids) = store_with(6, &[1, 4]).await;
        for (i, id) in ids.iter().enumerate() {
            let got = wanted_now(store.as_ref(), id).await.unwrap();
            let want = (i == 1 || i == 4).then_some(RowId(id.0));
            assert_eq!(got, want, "statement {i}");
        }
        assert_eq!(
            wanted_now(store.as_ref(), &StatementId([0xEE; 32]))
                .await
                .unwrap(),
            None
        );
        assert_eq!(before(&[0; 32]), None);
        let mut x = [0; 32];
        x[31] = 1;
        x[30] = 0;
        assert_eq!(before(&x), Some([0; 32]));
        let mut y = [0; 32];
        y[30] = 1;
        let mut y1 = [0; 32];
        y1[31] = 0xff;
        assert_eq!(before(&y), Some(y1));
    }

    /// Would catch an admission that is never looked at: a bare row this
    /// node already reads, admitted after start, is found by its point check
    /// with no lap.
    #[tokio::test]
    async fn a_row_admitted_bare_to_a_reader_is_found_without_a_lap() {
        let (store, _) = store_with(20, &[]).await;
        let host = Host::new();
        *host.tail.lock().unwrap() = tail_of(&store).await;
        let (mut r, _) = reader(cfg(), &store, &host);
        r.boot().await;
        lap_out(&mut r).await;
        assert_eq!(host.counted(TOKEN_LATE_LAP), 1);
        let id = admit(&store, 1, 2, true).await;
        r.admitted().await;
        assert!(!r.lapping(), "no lap for an ordinary admission");
        r.work().await;
        assert_eq!(host.asked(id), 1);
    }

    /// Would catch a lap taken on every identity or membership admission: a
    /// class 0/1 statement that leaves this node's reading rights unchanged
    /// takes no lap; one that changes them does.
    #[tokio::test]
    async fn only_a_change_in_what_this_node_reads_takes_a_lap() {
        let (store, _) = store_with(20, &[]).await;
        let host = Host::new();
        *host.tail.lock().unwrap() = tail_of(&store).await;
        let (mut r, _) = reader(cfg(), &store, &host);
        r.boot().await;
        lap_out(&mut r).await;
        admit(&store, 1, 0, false).await;
        admit(&store, 2, 1, false).await;
        r.admitted().await;
        assert!(!r.lapping(), "rights unchanged: no lap");
        assert_eq!(host.counted(TOKEN_LATE_LAP), 1);
        *host.rights.lock().unwrap() = Some([1; 32]);
        admit(&store, 3, 1, false).await;
        r.admitted().await;
        assert!(r.lapping(), "rights changed: a lap");
        assert_eq!(host.counted(TOKEN_LATE_LAP), 2);
    }

    /// Would catch a lap that restarts on each change (the front read for
    /// ever, the rest never): with the rights moving at every lap step, the
    /// lap still ends, and a wanted row at the far end and one that became
    /// wanted behind the cursor are both found.
    #[tokio::test]
    async fn changes_during_a_lap_extend_it_and_never_restart_it() {
        // 60 statements, 40 of them wanted (the in-memory scan pages over
        // wanted rows): pages of 4, two pages a step, five steps a lap.
        let wanted: Vec<usize> = (10..50).collect();
        let (store, ids) = store_with(60, &wanted).await;
        let host = Host::new();
        *host.tail.lock().unwrap() = tail_of(&store).await;
        let c = LateReaderConfig {
            queue: 64,
            active: 64,
            ..cfg()
        };
        let (mut r, _) = reader(c, &store, &host);
        r.boot().await;
        r.lap_step().await;
        store.want_disclosures(RowId(ids[1].0));
        store.want_disclosures(RowId(ids[59].0));
        let mut flip = 2u8;
        for _ in 0..40 {
            if !r.lapping() {
                break;
            }
            *host.rights.lock().unwrap() = Some([flip; 32]);
            admit(&store, flip, 1, false).await;
            flip = flip.wrapping_add(1);
            r.admitted().await;
            r.lap_step().await;
        }
        assert!(!r.lapping(), "the lap ended while changes kept coming");
        r.work().await;
        assert_eq!(host.asked(ids[59]), 1, "the far end was reached");
        assert_eq!(host.asked(ids[1]), 1, "the row behind the cursor was found");
    }

    /// Would catch rows that never resolve starving later ones (the full
    /// book): ten wanted rows that never get their set, two active places,
    /// a queue of eight, and a row admitted later is still tried, within the
    /// bound: the rows ahead of it over two per gap.
    #[tokio::test(start_paused = true)]
    async fn rows_that_never_resolve_do_not_stop_a_later_row() {
        let (store, _) = store_with(10, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]).await;
        let host = Host::new();
        *host.tail.lock().unwrap() = tail_of(&store).await;
        let c = cfg();
        let (mut r, _) = reader(c.clone(), &store, &host);
        r.boot().await;
        let late = admit(&store, 1, 2, true).await;
        // Ten ahead, two per gap: five gaps; one more for its own turn.
        let bound = 6 * c.gap_ms;
        let t0 = host.now_ms();
        while host.now_ms() - t0 <= bound && host.asked(late) == 0 {
            r.admitted().await;
            r.lap_step().await;
            r.work().await;
            tokio::time::advance(Duration::from_millis(c.gap_ms / 4)).await;
        }
        assert_eq!(
            host.asked(late),
            1,
            "the later row was tried within the bound"
        );
    }

    /// Would catch a try spent on nobody: with no session the row is not
    /// charged, the reader waits for a link (no due time), and a link brings
    /// the same first try.
    #[tokio::test]
    async fn a_try_that_reaches_no_session_is_not_spent_and_waits_for_a_link() {
        let (store, ids) = store_with(3, &[1]).await;
        let host = Host::new();
        host.sessions.store(0, Ordering::SeqCst);
        let (mut r, _) = reader(cfg(), &store, &host);
        r.boot().await;
        lap_out(&mut r).await;
        r.work().await;
        assert_eq!(host.counted(TOKEN_LATE_NO_SESSION), 1);
        assert_eq!(r.tries(&RowId(ids[1].0)), 0);
        assert_eq!(r.next_due_ms(), None, "only a link wakes it");
        host.sessions.store(1, Ordering::SeqCst);
        r.link_up();
        r.work().await;
        assert_eq!(host.asked(ids[1]), 1, "asked once a session listens");
        assert_eq!(r.tries(&RowId(ids[1].0)), 1);
    }

    /// Would catch the fetch never being reached: the second and third tries
    /// fetch; a fetch that reached no one asks again the ordinary way.
    #[tokio::test]
    async fn the_later_tries_fetch_and_fall_back_to_asking_again() {
        let (store, ids) = store_with(3, &[1]).await;
        let host = Host::new();
        let c = cfg();
        let (mut r, _) = reader(c.clone(), &store, &host);
        tokio::time::pause();
        r.boot().await;
        lap_out(&mut r).await;
        r.work().await;
        assert!(
            host.fetches.lock().unwrap().is_empty(),
            "the first only asks"
        );
        tokio::time::advance(Duration::from_millis(c.gap_ms)).await;
        r.work().await;
        assert_eq!(host.fetches.lock().unwrap().len(), 1);
        assert_eq!(host.asked(ids[1]), 2, "the fetch reached no one");
        host.fetch_reach.store(1, Ordering::SeqCst);
        tokio::time::advance(Duration::from_millis(c.last_try_ms)).await;
        r.work().await;
        assert_eq!(host.fetches.lock().unwrap().len(), 2);
        assert_eq!(
            host.asked(ids[1]),
            2,
            "a fetch that started does not ask too"
        );
        tokio::time::advance(Duration::from_millis(c.gap_ms)).await;
        r.work().await;
        assert_eq!(host.fetches.lock().unwrap().len(), 2, "spent");
    }

    /// Would catch a row asked again after its set arrived: the try checks
    /// first, and a row no longer wanted leaves the book.
    #[tokio::test]
    async fn a_row_whose_set_arrived_is_not_asked_again() {
        let (store, ids) = store_with(3, &[1]).await;
        let host = Host::new();
        let c = cfg();
        let (mut r, _) = reader(c.clone(), &store, &host);
        tokio::time::pause();
        r.boot().await;
        lap_out(&mut r).await;
        r.work().await;
        store.hold_disclosures(RowId(ids[1].0), vec![vec![1]]);
        tokio::time::advance(Duration::from_millis(c.gap_ms)).await;
        r.work().await;
        assert_eq!(host.asked(ids[1]), 1);
        assert_eq!(host.counted(TOKEN_LATE_RESOLVED), 1);
        assert_eq!(r.sizes(), (0, 0, 0));
        assert_eq!(r.next_due_ms(), None);
    }

    /// Would catch a store that cannot answer being read as an empty list.
    #[tokio::test]
    async fn a_store_that_cannot_list_is_counted_not_read_as_empty() {
        let (store, _) = store_with(3, &[1]).await;
        let host = Host::new();
        let (mut r, counting) = reader(cfg(), &store, &host);
        counting.unavailable.store(true, Ordering::SeqCst);
        r.boot().await;
        r.lap_step().await;
        assert_eq!(host.counted(TOKEN_LATE_UNAVAILABLE), 1);
        assert!(r.lapping(), "the lap waits, it is not over");
    }

    // ---- run() ----------------------------------------------------------

    struct Running {
        changes: watch::Sender<u64>,
        links: watch::Sender<u64>,
        shutdown: watch::Sender<bool>,
        task: tokio::task::JoinHandle<()>,
    }

    fn spawn_run(r: LateReader) -> Running {
        let (changes, crx) = watch::channel(0u64);
        let (links, lrx) = watch::channel(0u64);
        let (shutdown, srx) = watch::channel(false);
        let (_quiet_tx, quiet) = watch::channel(false);
        let task = tokio::spawn(async move {
            let _keep = _quiet_tx;
            run(r, vec![crx], Some(lrx), quiet, srx).await;
        });
        Running {
            changes,
            links,
            shutdown,
            task,
        }
    }

    /// Let the task run until it parks.
    async fn settle() {
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
    }

    /// Would catch a sweep at idle: once the boot lap is done and every try
    /// is taken, a day passes with no store read; a change reads only what
    /// it admitted (one feed page); a rights change takes one lap.
    #[tokio::test(start_paused = true)]
    async fn run_reads_nothing_at_idle_and_on_a_change_only_what_changed() {
        let (store, _) = store_with(12, &[]).await;
        let host = Host::new();
        *host.tail.lock().unwrap() = tail_of(&store).await;
        let c = cfg();
        let (r, counting) = reader(c.clone(), &store, &host);
        let h = spawn_run(r);
        // The boot lap: 12 statements, pages of 4.
        for _ in 0..8 {
            settle().await;
            tokio::time::advance(Duration::from_millis(c.pass_gap_ms)).await;
        }
        settle().await;
        assert_eq!(host.counted(TOKEN_LATE_LAP), 1);
        let after_boot = counting.reads.load(Ordering::SeqCst);
        tokio::time::advance(Duration::from_millis(24 * 60 * MIN)).await;
        settle().await;
        assert_eq!(
            counting.reads.load(Ordering::SeqCst),
            after_boot,
            "a day with nothing changed reads nothing"
        );
        // An ordinary admission: one feed page and one point check.
        let id = admit(&store, 1, 2, true).await;
        h.changes.send_modify(|n| *n += 1);
        settle().await;
        assert!(host.asked(id) == 1, "{:?}", host.counts.lock().unwrap());
        assert_eq!(host.counted(TOKEN_LATE_LAP), 1, "no lap for it");
        // A rights change: one lap.
        *host.rights.lock().unwrap() = Some([9; 32]);
        admit(&store, 2, 1, false).await;
        h.changes.send_modify(|n| *n += 1);
        tokio::time::advance(Duration::from_millis(c.pass_gap_ms)).await;
        settle().await;
        assert_eq!(host.counted(TOKEN_LATE_LAP), 2);
        h.links.send_modify(|n| *n += 1);
        h.shutdown.send(true).unwrap();
        settle().await;
        assert!(h.task.is_finished(), "shutdown is heard at once");
    }
}
