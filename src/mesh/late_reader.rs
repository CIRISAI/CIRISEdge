//! The late reader (CC 2.6.1.10): a row held bare whose disclosure set this
//! node may now read.
//!
//! A row arrives bare to a node that is not yet in its audience, or to one
//! whose audience read had not settled. Later the node may read it, and the
//! store lists the row ([`StorePort::disclosures_wanted_since`]). This task
//! pages that list after each store change and on a slow tick, and for each
//! row it asks again, bounded:
//!
//! * the first attempt asks every session's peer for the row again; a peer
//!   that may present it sends it with its set, and the store keeps the set
//!   from the presenter ([`StorePort::apply`] names the peer);
//! * a later attempt also fetches the set on an unshaped link, which is the
//!   only way a set over 16 KiB moves ([`crate::mesh::wire::disclosure`]).
//!
//! A row is asked for until it arrives, at a bounded rate. Most content that
//! is missing is missing for a moment, because a peer passed the row on
//! before its content was stored there: the second and the third try come
//! after [`LateReaderConfig::quick_ms`], for at most
//! [`LateReaderConfig::quick_rows`] rows at a time. After that a try comes
//! [`LateReaderConfig::gap_ms`] after the last, and each gap after that
//! doubles up to [`LateReaderConfig::max_gap_ms`]. A row that never
//! arrives costs at most one try per `max_gap_ms` from then on (one re-want
//! to the sessions, one fetch of at most three peers, one store read of its
//! statements). A try that reached no session is given back, gap and all.
//! A row stops being asked when the store stops listing it: its set arrived,
//! or this node may no longer read it. The tries are remembered in a bounded
//! LRU of [`LateReaderConfig::rows`] rows. The cursor and the book are in
//! memory: a restart rescans from the start.
//!
//! Two things need no try at all. Content that came before its sender could be
//! judged waits in the store's adapter, and is offered to the store again
//! before each pass ([`StorePort::settle_disclosures`]). And a new link asks
//! for the rows tried last at once: their tries may have gone into the link
//! it replaces, or to peers that have nothing.
//!
//! A try is spent when it reached any session, holder of the row or not:
//! the re-want is one message to every session, and asking only the peers
//! that may hold the row needs the audience read per peer (#1076, #1073).
//! The doubling gap is what keeps such a try from leaving the row unasked.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::watch;

use crate::store_port::{RowId, StatementId, StorePort};

/// A row re-asked of the peers that may hold it, or fetched.
pub const TOKEN_REWANT_ROW: &str = "mesh_disclosure_rewant_row";
/// A try at a row after its first: the row is still listed as wanted.
pub const TOKEN_REWANT_RETRY: &str = "mesh_disclosure_rewant_retry";
/// A row whose gap between tries reached its longest: it is asked at most
/// once per [`LateReaderConfig::max_gap_ms`] from here. Once per row, where
/// the gap stops doubling.
pub const TOKEN_REWANT_SLOW: &str = "mesh_disclosure_rewant_slow";
/// A page of the store's list that the store could not answer yet.
pub const TOKEN_LATE_UNAVAILABLE: &str = "mesh_disclosure_late_unavailable";
/// Content that waited until its sender could be judged, and is kept now.
pub const TOKEN_LATE_SETTLED: &str = "mesh_disclosure_late_settled";
/// A fetch the late reader asked for.
pub const TOKEN_LATE_FETCH: &str = "mesh_disclosure_late_fetch";

/// The late reader's limits.
#[derive(Debug, Clone)]
pub struct LateReaderConfig {
    /// Statements scanned per page.
    pub page: u32,
    /// Pages per pass, so a pass over a large store is bounded.
    pub pages_per_pass: u32,
    /// The slow tick, in milliseconds.
    pub tick_ms: u64,
    /// The waits before a row's second and third try, in milliseconds.
    pub quick_ms: [u64; 2],
    /// Rows that may be in their quick tries at once; a row past it is asked
    /// on the slow gaps from its first try.
    pub quick_rows: usize,
    /// The time between a row's last quick try and the next, in milliseconds.
    /// Each later gap doubles, up to `max_gap_ms`.
    pub gap_ms: u64,
    /// The longest time between two tries at one row, in milliseconds: a row
    /// that never arrives is asked at most once per this.
    pub max_gap_ms: u64,
    /// The least time between two passes started by store changes, in
    /// milliseconds: changes that come close together share one pass.
    pub pass_gap_ms: u64,
    /// Rows remembered.
    pub rows: usize,
}

impl Default for LateReaderConfig {
    fn default() -> Self {
        Self {
            page: 256,
            pages_per_pass: 8,
            tick_ms: 60_000,
            quick_ms: [3_000, 15_000],
            quick_rows: 64,
            gap_ms: 2 * 60 * 1_000,
            max_gap_ms: 15 * 60 * 1_000,
            pass_gap_ms: 5_000,
            rows: 4_096,
        }
    }
}

/// What to do about a row listed as wanted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attempt {
    /// Ask the peers for the row again.
    Rewant,
    /// Ask again and fetch the set on an unshaped link.
    Fetch,
    /// Tried lately: not yet.
    TooSoon,
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    /// Tries that reached a session.
    tries: u32,
    /// When the last try was made.
    last_ms: u64,
    /// When the try before it was made: a refund puts it back.
    prev_ms: u64,
    /// The row has quick tries first.
    quick: bool,
}

/// How many tries follow a quick wait.
const QUICK_TRIES: u32 = 2;

impl Entry {
    /// The next try comes after a quick wait.
    fn quick_next(&self) -> bool {
        self.quick && (1..=QUICK_TRIES).contains(&self.tries)
    }

    /// The tries made at the slow gaps, the last quick one among them.
    fn slow_tries(&self) -> u32 {
        if self.quick {
            self.tries.saturating_sub(QUICK_TRIES)
        } else {
            self.tries
        }
    }
}

/// The bounded memory of attempts per row.
#[derive(Debug)]
pub struct LateBook {
    cfg: LateReaderConfig,
    rows: HashMap<RowId, Entry>,
    order: VecDeque<RowId>,
}

impl LateBook {
    /// An empty book.
    #[must_use]
    pub fn new(cfg: LateReaderConfig) -> Self {
        Self {
            cfg,
            rows: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Give back the try an attempt made when it reached no one: its count
    /// and its place in time, so the next pass may try again. A quick try keeps
    /// its time and is due again one wait later: nothing but that wait stands
    /// between two of them, and without it they never end while no one is there.
    pub fn refund(&mut self, row: RowId) {
        if let Some(e) = self.rows.get_mut(&row) {
            e.tries = e.tries.saturating_sub(1);
            if e.tries == 0 {
                e.last_ms = 0;
            } else if !e.quick_next() {
                e.last_ms = e.prev_ms;
            }
        }
    }

    /// No one is there to ask: these wait as if they had been tried now.
    fn rest(&mut self, rows: &[RowId], now_ms: u64) {
        for row in rows {
            if let Some(e) = self.rows.get_mut(row) {
                e.last_ms = now_ms;
            }
        }
    }

    /// The least time after a row's `tries`-th try before the next, in
    /// milliseconds: `gap_ms` doubled per try after the first, at most
    /// `max_gap_ms` (and never less than `gap_ms`).
    #[must_use]
    pub fn gap_after(&self, tries: u32) -> u64 {
        if tries == 0 {
            return 0;
        }
        let ceiling = self.cfg.max_gap_ms.max(self.cfg.gap_ms);
        let doublings = (tries - 1).min(63);
        self.cfg
            .gap_ms
            .saturating_mul(1u64 << doublings)
            .min(ceiling)
    }

    /// The least time after an entry's last try before its next.
    fn gap_of(&self, e: &Entry) -> u64 {
        if e.quick_next() {
            self.cfg.quick_ms[usize::from(e.tries > 1)]
        } else {
            self.gap_after(e.slow_tries())
        }
    }

    /// Whether this try is the one from which a row's gap is the longest.
    fn slowest_now(&self, row: RowId) -> bool {
        self.rows.get(&row).is_some_and(|e| {
            let slow = e.slow_tries();
            !e.quick_next() && self.at_ceiling(slow) && !self.at_ceiling(slow.saturating_sub(1))
        })
    }

    /// The rows whose quick try is due.
    fn quick_due(&self, now_ms: u64) -> Vec<RowId> {
        self.rows
            .iter()
            .filter(|(_, e)| e.quick_next() && now_ms >= e.last_ms.saturating_add(self.gap_of(e)))
            .map(|(r, _)| *r)
            .collect()
    }

    /// How long until the next quick try is due; none where no row has one.
    fn quick_wait(&self, now_ms: u64) -> Option<u64> {
        self.rows
            .values()
            .filter(|e| e.quick_next())
            .map(|e| {
                e.last_ms
                    .saturating_add(self.gap_of(e))
                    .saturating_sub(now_ms)
            })
            .min()
    }

    /// The rows tried last, at most `quick_rows`, back at their first try: a
    /// peer that may have them is here now.
    fn restart(&mut self) -> Vec<RowId> {
        let mut tried: Vec<(u64, RowId)> = self
            .rows
            .iter()
            .filter(|(_, e)| e.tries > 0)
            .map(|(r, e)| (e.last_ms, *r))
            .collect();
        tried.sort_unstable_by(|a, b| b.cmp(a));
        tried.truncate(self.cfg.quick_rows);
        for (_, row) in &tried {
            if let Some(e) = self.rows.get_mut(row) {
                (e.tries, e.quick) = (0, true);
            }
        }
        tried.into_iter().map(|(_, r)| r).collect()
    }

    /// Forget `row`: its content is here, or it is not for this node.
    fn forget(&mut self, row: RowId) {
        self.rows.remove(&row);
        self.order.retain(|r| *r != row);
    }

    /// `row` takes no quick try more.
    fn calm(&mut self, row: RowId) {
        if let Some(e) = self.rows.get_mut(&row) {
            e.quick = false;
        }
    }

    /// Whether the gap after `tries` tries is the longest one.
    #[must_use]
    pub fn at_ceiling(&self, tries: u32) -> bool {
        tries > 0 && self.gap_after(tries) >= self.cfg.max_gap_ms.max(self.cfg.gap_ms)
    }

    /// Tries made at `row` that reached a session (0 when not remembered).
    #[must_use]
    pub fn tries(&self, row: RowId) -> u32 {
        self.rows.get(&row).map_or(0, |e| e.tries)
    }

    /// Decide an attempt at `row` at `now_ms`, and count it if made.
    pub fn attempt(&mut self, row: RowId, now_ms: u64) -> Attempt {
        let mut e = self.rows.get(&row).copied().unwrap_or_else(|| Entry {
            tries: 0,
            last_ms: 0,
            prev_ms: 0,
            quick: self.rows.values().filter(|e| e.quick_next()).count() < self.cfg.quick_rows,
        });
        if e.tries > 0 && now_ms.saturating_sub(e.last_ms) < self.gap_of(&e) {
            self.put(row, e);
            return Attempt::TooSoon;
        }
        let kind = if e.tries == 0 {
            Attempt::Rewant
        } else {
            Attempt::Fetch
        };
        e.tries = e.tries.saturating_add(1);
        e.prev_ms = e.last_ms;
        e.last_ms = now_ms;
        self.put(row, e);
        kind
    }

    fn put(&mut self, row: RowId, e: Entry) {
        if self.rows.insert(row, e).is_none() {
            self.order.push_back(row);
            while self.order.len() > self.cfg.rows {
                if let Some(old) = self.order.pop_front() {
                    self.rows.remove(&old);
                }
            }
        } else if let Some(i) = self.order.iter().position(|r| *r == row) {
            // Most recently used last.
            self.order.remove(i);
            self.order.push_back(row);
        }
    }

    /// Rows remembered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether none is.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

/// What the task needs of the node.
#[async_trait]
pub trait LateHost: Send + Sync {
    /// Ask every session's peer for these held statements again.
    /// How many sessions were listening: none means nobody was asked.
    fn rewant(&self, ids: Vec<StatementId>) -> usize;
    /// Fetch `row`'s set on an unshaped link; how many peers were asked.
    async fn fetch(&self, row: RowId) -> u32;
    /// Count a token.
    fn count(&self, token: &'static str);
    /// The clock, in milliseconds.
    fn now_ms(&self) -> u64;
}

/// The late reader's state: the cursor and the book.
pub struct LateReader {
    cfg: LateReaderConfig,
    store: Arc<dyn StorePort>,
    host: Arc<dyn LateHost>,
    book: LateBook,
    cursor: Option<[u8; 32]>,
    at_end: bool,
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
            cursor: None,
            at_end: false,
        }
    }

    /// One pass: page the store's list from the cursor, at most
    /// `pages_per_pass` pages, and act on each row listed. A pass that had
    /// reached the end starts again from the beginning: the list is in
    /// statement-id order, so a statement admitted since can sit anywhere
    /// before the cursor.
    pub async fn pass(&mut self) {
        self.settle().await;
        if self.at_end {
            self.cursor = None;
            self.at_end = false;
        }
        for _ in 0..self.cfg.pages_per_pass {
            let before = self.cursor;
            let Ok((rows, next)) = self
                .store
                .disclosures_wanted_since(before, self.cfg.page)
                .await
            else {
                self.host.count(TOKEN_LATE_UNAVAILABLE);
                return;
            };
            self.cursor = next;
            for row in rows {
                self.act(row).await;
            }
            if next == before {
                self.at_end = true;
                return;
            }
        }
    }

    /// Offer the store again the content whose sender it could not judge.
    pub async fn settle(&mut self) {
        for _ in 0..self.store.settle_disclosures().await {
            self.host.count(TOKEN_LATE_SETTLED);
        }
    }

    /// The quick tries that are due. Where the first finds no one to ask, the
    /// others are not looked up in the store either.
    pub async fn quick_pass(&mut self) {
        let due = self.book.quick_due(self.host.now_ms());
        for (i, row) in due.iter().enumerate() {
            if self.ask_listed(*row).await == Some(0) {
                self.book.rest(&due[i + 1..], self.host.now_ms());
                return;
            }
        }
    }

    /// A link to a peer is up: the rows tried last are asked for again now.
    pub async fn peer_came(&mut self) {
        self.settle().await;
        for row in self.book.restart() {
            self.ask_listed(row).await;
        }
    }

    /// Ask for `row` if the store still lists it; how many were asked. The list
    /// is in statement-id order and a pass may end before it reaches a row, so
    /// the store is asked about the row itself.
    async fn ask_listed(&mut self, row: RowId) -> Option<u32> {
        let listed = match self.store.statements_of(&row).await {
            Ok(ids) => match ids.first() {
                Some(id) => self
                    .store
                    .disclosures_wanted_since(Some(just_before(id)), 1)
                    .await
                    .map(|(rows, _)| rows.contains(&row)),
                None => Ok(false),
            },
            Err(e) => Err(e),
        };
        match listed {
            Ok(true) => return self.act(row).await,
            Ok(false) => self.book.forget(row),
            Err(_) => {
                self.host.count(TOKEN_LATE_UNAVAILABLE);
                self.book.calm(row);
            }
        }
        None
    }

    /// How long until [`Self::quick_pass`] has something to do.
    #[must_use]
    pub fn quick_wait(&self) -> Option<Duration> {
        self.book
            .quick_wait(self.host.now_ms())
            .map(Duration::from_millis)
    }

    /// Try `row` if it is due; how many were asked.
    async fn act(&mut self, row: RowId) -> Option<u32> {
        let now = self.host.now_ms();
        let kind = self.book.attempt(row, now);
        match kind {
            Attempt::TooSoon => return None,
            Attempt::Rewant | Attempt::Fetch => {}
        }
        self.host.count(TOKEN_REWANT_ROW);
        if kind == Attempt::Fetch {
            self.host.count(TOKEN_REWANT_RETRY);
        }
        let mut asked = 0;
        if kind == Attempt::Fetch {
            self.host.count(TOKEN_LATE_FETCH);
            asked = self.host.fetch(row).await;
        }
        // A fetch that reached no one asks again the ordinary way.
        let mut reached = asked;
        if asked == 0 {
            if let Ok(ids) = self.store.statements_of(&row).await {
                if !ids.is_empty() {
                    reached = u32::try_from(self.host.rewant(ids)).unwrap_or(u32::MAX);
                }
            }
        }
        // An attempt that reached no one is not spent: no link was up.
        if reached == 0 {
            self.book.refund(row);
        } else {
            // Where the gap stops doubling, once per row.
            if self.book.slowest_now(row) {
                self.host.count(TOKEN_REWANT_SLOW);
            }
        }
        Some(reached)
    }

    /// Rows remembered.
    #[must_use]
    pub fn remembered(&self) -> usize {
        self.book.len()
    }

    /// The cursor.
    #[must_use]
    pub fn cursor(&self) -> Option<[u8; 32]> {
        self.cursor
    }
}

/// The id just before `id` in the store's order: what follows it is `id`.
fn just_before(id: &StatementId) -> [u8; 32] {
    let mut b = id.0;
    for x in b.iter_mut().rev() {
        let (less, borrowed) = x.overflowing_sub(1);
        *x = less;
        if !borrowed {
            return b;
        }
    }
    [0; 32]
}

/// How long after a link came up its session is asked: it must be listening.
const LINK_SETTLES: Duration = Duration::from_secs(1);

/// Run the late reader: a pass on each wake, and on the slow tick and the quick
/// tries (both parked while the node is quiet), until shutdown.
pub async fn run(
    mut reader: LateReader,
    mut wakes: Vec<watch::Receiver<u64>>,
    mut links: watch::Receiver<u64>,
    quiet: watch::Receiver<bool>,
    mut shutdown: watch::Receiver<bool>,
) {
    let (tick_ms, cfg_gap_ms) = (reader.cfg.tick_ms, reader.cfg.pass_gap_ms);
    let mut tick = tokio::time::interval(Duration::from_millis(tick_ms.max(1)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    let gap = Duration::from_millis(cfg_gap_ms);
    let mut last: Option<tokio::time::Instant> = None;
    let mut links_gone = false;
    loop {
        let wake = async {
            let mut futs: Vec<_> = wakes
                .iter_mut()
                .map(|w| Box::pin(async move { w.changed().await.is_ok() }))
                .collect();
            if futs.is_empty() {
                std::future::pending::<bool>().await
            } else {
                futures::future::select_all(futs.drain(..)).await.0
            }
        };
        let quick_wait = reader.quick_wait();
        let mut awake = quiet.clone();
        let quick = async {
            match quick_wait {
                Some(w) => tokio::time::sleep(w).await,
                None => std::future::pending().await,
            }
            // A quiet node has nobody to ask. Without its sender it is not quiet.
            let _ = awake.wait_for(|quiet| !*quiet).await;
        };
        tokio::select! {
            r = shutdown.changed() => {
                if r.is_err() || *shutdown.borrow() {
                    return;
                }
            }
            r = links.changed(), if !links_gone => {
                if r.is_err() {
                    links_gone = true;
                    continue;
                }
                // Links that come up together are asked together.
                let ask = async {
                    tokio::time::sleep(LINK_SETTLES).await;
                    links.borrow_and_update();
                    reader.peer_came().await;
                };
                if !until_stopped(&mut shutdown, ask).await {
                    return;
                }
            }
            () = quick => {
                if !until_stopped(&mut shutdown, reader.quick_pass()).await {
                    return;
                }
            }
            alive = wake => {
                if !alive {
                    wakes.clear();
                }
                // Changes close together share one pass. The wait and the
                // pass both end at a stop: a node told to stop does not sit
                // out a gap or a store read first.
                let gap_then_pass = async {
                    reader.settle().await;
                    if let Some(at) = last {
                        tokio::time::sleep_until(at + gap).await;
                    }
                    for w in &mut wakes {
                        w.borrow_and_update();
                    }
                    reader.pass().await;
                };
                if !until_stopped(&mut shutdown, gap_then_pass).await {
                    return;
                }
                last = Some(tokio::time::Instant::now());
            }
            () = crate::mesh::pressure::tick_unless_quiet(&mut tick, &quiet) => {
                if !until_stopped(&mut shutdown, reader.pass()).await {
                    return;
                }
                last = Some(tokio::time::Instant::now());
            }
        }
    }
}

/// Run `work` unless the node is told to stop first: `true` when it ran to
/// its end, `false` on a stop (the work is dropped).
async fn until_stopped(
    shutdown: &mut watch::Receiver<bool>,
    work: impl std::future::Future<Output = ()>,
) -> bool {
    if *shutdown.borrow() {
        return false;
    }
    tokio::select! {
        () = work => true,
        r = shutdown.wait_for(|s| *s) => {
            let _ = r;
            false
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::store_port::mem::{IdRule, MemStore};
    use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
    use std::sync::Mutex;

    fn cfg() -> LateReaderConfig {
        LateReaderConfig {
            gap_ms: 100,
            max_gap_ms: 800,
            rows: 3,
            page: 2,
            pages_per_pass: 2,
            quick_rows: 0,
            ..LateReaderConfig::default()
        }
    }

    fn row(n: u8) -> RowId {
        RowId([n; 32])
    }

    /// Would catch a re-want with no bound, or one that gives up: the gaps
    /// between tries double from `gap_ms` up to `max_gap_ms` and stay there;
    /// the first try asks the peers again and the later ones fetch.
    #[test]
    fn a_late_reader_re_want_doubles_its_gap_up_to_the_ceiling() {
        let mut b = LateBook::new(cfg());
        let r = row(1);
        assert_eq!(b.attempt(r, 0), Attempt::Rewant);
        assert_eq!(b.attempt(r, 99), Attempt::TooSoon);
        assert_eq!(b.attempt(r, 100), Attempt::Fetch, "gap 100");
        assert_eq!(b.attempt(r, 299), Attempt::TooSoon);
        assert_eq!(b.attempt(r, 300), Attempt::Fetch, "gap 200");
        assert_eq!(b.attempt(r, 699), Attempt::TooSoon);
        assert_eq!(b.attempt(r, 700), Attempt::Fetch, "gap 400");
        assert_eq!(b.attempt(r, 1_499), Attempt::TooSoon);
        assert_eq!(b.attempt(r, 1_500), Attempt::Fetch, "gap 800, the ceiling");
        assert_eq!(b.attempt(r, 2_299), Attempt::TooSoon);
        assert_eq!(b.attempt(r, 2_300), Attempt::Fetch, "still 800");
        assert_eq!(
            (1..=70).map(|n| b.gap_after(n)).max(),
            Some(800),
            "no gap past the ceiling, no overflow"
        );
        assert!(!b.at_ceiling(3) && b.at_ceiling(4));
    }

    /// Would catch a try that reached no session being spent: the count and
    /// the gap are given back, so the next pass may try again at once.
    #[test]
    fn an_attempt_that_reached_no_one_is_given_back() {
        let mut b = LateBook::new(cfg());
        let r = row(7);
        assert_eq!(b.attempt(r, 0), Attempt::Rewant);
        b.refund(r);
        assert_eq!(b.attempt(r, 1), Attempt::Rewant, "still the first try");
        assert_eq!(b.attempt(r, 101), Attempt::Fetch);
        assert_eq!(b.attempt(r, 301), Attempt::Fetch);
        b.refund(r);
        assert_eq!(b.tries(r), 2);
        assert_eq!(b.attempt(r, 302), Attempt::Fetch, "the gap runs from 101");
    }

    /// Would catch a book that grows without bound: it holds at most its rows,
    /// the least recently used out first.
    #[test]
    fn the_book_is_a_bounded_lru() {
        let mut b = LateBook::new(cfg());
        for n in 1..=3 {
            b.attempt(row(n), 0);
        }
        // Touch row 1 so row 2 is the least recently used.
        b.attempt(row(1), 1);
        b.attempt(row(4), 2);
        assert_eq!(b.len(), 3);
        assert_eq!(b.attempt(row(2), 3), Attempt::Rewant, "2 was forgotten");
        assert_eq!(b.attempt(row(1), 4), Attempt::TooSoon, "1 was kept");
    }

    /// Catches #1230's two minutes: a row whose first try came too early is
    /// tried again within seconds, twice, and only then on the slow gaps; and
    /// not every row of a long list is, so a store full of missing content
    /// asks no more than before.
    #[test]
    fn the_first_tries_come_quickly_for_a_bounded_number_of_rows() {
        let mut b = LateBook::new(LateReaderConfig {
            quick_ms: [30, 60],
            quick_rows: 2,
            ..cfg()
        });
        for (n, quick) in [(1, true), (2, true), (3, false)] {
            assert_eq!(b.attempt(row(n), 0), Attempt::Rewant);
            let again = b.attempt(row(n), 30);
            assert_eq!(again == Attempt::Fetch, quick, "row {n}: {again:?}");
        }
        assert_eq!(b.attempt(row(1), 89), Attempt::TooSoon);
        assert_eq!(b.attempt(row(1), 90), Attempt::Fetch, "the third try");
        assert_eq!(b.attempt(row(1), 189), Attempt::TooSoon);
        assert_eq!(b.attempt(row(1), 190), Attempt::Fetch, "then the slow gap");
        assert_eq!(b.attempt(row(1), 389), Attempt::TooSoon, "which doubles");
        assert_eq!(b.quick_wait(40), Some(50), "row 2's third try, at 90");
        assert_eq!(b.quick_due(90), vec![row(2)]);
        b.calm(row(2));
        assert_eq!(b.quick_wait(90), None);
    }

    #[test]
    fn the_id_just_before_another_is_one_less() {
        let mut id = [7; 32];
        id[31] = 0;
        let mut want = [7; 32];
        (want[30], want[31]) = (6, 255);
        assert_eq!(just_before(&StatementId(id)), want);
        assert_eq!(just_before(&StatementId([0; 32])), [0; 32]);
    }

    /// Catches a quick try that waits for a pass to reach the row, and one
    /// made at a row that is no longer missing.
    #[tokio::test]
    async fn a_quick_try_asks_about_the_row_itself() {
        let (mut r, host, store, rows) = setup(&[b"one", b"two"]).await;
        r.book = LateBook::new(LateReaderConfig {
            quick_ms: [30, 60],
            quick_rows: 2,
            ..cfg()
        });
        r.pass().await;
        assert_eq!(r.quick_wait(), Some(Duration::from_millis(30)));
        store.hold_disclosures(rows[0], vec![vec![1]]);
        host.now.store(30, Ordering::Relaxed);
        r.quick_pass().await;
        assert_eq!(*host.fetches.lock().unwrap(), vec![rows[1]]);
        assert_eq!(r.quick_wait(), Some(Duration::from_millis(60)));
    }

    /// Catches the story of #1230: the first device was silent, the one try
    /// went into the link that was being replaced, and the next was two
    /// minutes away though the new link stood. A new link asks at once, and
    /// the quick tries follow again.
    #[tokio::test]
    async fn a_new_link_asks_at_once_for_what_was_tried_in_vain() {
        let (mut r, host, store, rows) = setup(&[b"one", b"two"]).await;
        r.book = LateBook::new(LateReaderConfig {
            quick_ms: [30, 60],
            quick_rows: 2,
            ..cfg()
        });
        r.pass().await;
        for at in [30, 90] {
            host.now.store(at, Ordering::Relaxed);
            r.quick_pass().await;
        }
        let before = ask_times(&host).len();
        assert_eq!(before, 6, "two rows, three tries each");
        assert_eq!(r.quick_wait(), None, "only the slow gaps are left");
        store.hold_disclosures(rows[1], vec![vec![1]]);
        host.now.store(95, Ordering::Relaxed);
        r.peer_came().await;
        assert_eq!(ask_times(&host)[before..], [95], "only what is missing");
        assert_eq!(r.quick_wait(), Some(Duration::from_millis(30)));
        assert_eq!(r.remembered(), 1, "the row that came is forgotten");
    }

    /// Catches a node with no link that asks nobody, over and over without a pause: a quick
    /// try that reached no one was given back with its time and was due again at once. And
    /// one that then asks nobody when somebody is there again.
    #[tokio::test]
    async fn with_nobody_there_the_quick_tries_have_their_waits() {
        let (mut r, host, _store, _rows) = setup(&[b"one", b"two", b"three"]).await;
        r.book = LateBook::new(LateReaderConfig {
            quick_ms: [3_000, 15_000],
            quick_rows: 3,
            ..cfg()
        });
        r.pass().await;
        host.listening.store(0, Ordering::Relaxed);
        let (mut now, mut passes) = (0, 0);
        while now < 480_000 && passes < 1_000 {
            let wait = r.quick_wait().expect("they are not given up");
            now += u64::try_from(wait.as_millis()).unwrap();
            host.now.store(now, Ordering::Relaxed);
            r.quick_pass().await;
            passes += 1;
        }
        assert!(passes <= 160, "one each three seconds: {passes}");
        let asked = ask_times(&host).len();
        assert!(
            asked <= 3 + 160,
            "one row each time stands for all: {asked}"
        );
        host.listening.store(1, Ordering::Relaxed);
        host.now.store(now + 3_000, Ordering::Relaxed);
        r.quick_pass().await;
        assert_eq!(ask_times(&host).len() - asked, 3, "all three at once");
    }

    /// Catches quick tries that go on while the node is quiet, as with the app in the
    /// background; when it is not any more, they come.
    #[tokio::test(start_paused = true)]
    async fn while_the_node_is_quiet_no_quick_try_is_made() {
        let (mut r, host, _store, _rows) = setup(&[b"one"]).await;
        r.cfg.tick_ms = 60_000;
        r.book = LateBook::new(LateReaderConfig {
            quick_ms: [30, 60],
            quick_rows: 1,
            ..cfg()
        });
        r.pass().await;
        host.now.store(1_000, Ordering::Relaxed);
        let (set_quiet, quiet) = watch::channel(true);
        let ((_links, links), (_stop, stop)) = (watch::channel(0), watch::channel(false));
        let task = tokio::spawn(run(r, Vec::new(), links, quiet, stop));
        tokio::time::sleep(Duration::from_secs(600)).await;
        assert_eq!(ask_times(&host).len(), 1, "only the one before");
        set_quiet.send(false).unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(ask_times(&host).len() > 1);
        task.abort();
    }

    struct Host {
        now: AtomicU64,
        /// Sessions that listen.
        listening: AtomicUsize,
        rewants: Mutex<Vec<Vec<StatementId>>>,
        fetches: Mutex<Vec<RowId>>,
        /// When a try was made (the token `TOKEN_REWANT_ROW`).
        asks: Mutex<Vec<u64>>,
        fetch_reach: AtomicU32,
        counts: Mutex<Vec<&'static str>>,
    }

    #[async_trait]
    impl LateHost for Host {
        fn rewant(&self, ids: Vec<StatementId>) -> usize {
            self.rewants.lock().unwrap().push(ids);
            self.listening.load(Ordering::Relaxed)
        }
        async fn fetch(&self, row: RowId) -> u32 {
            self.fetches.lock().unwrap().push(row);
            self.fetch_reach.load(Ordering::Relaxed)
        }
        fn count(&self, token: &'static str) {
            if token == TOKEN_REWANT_ROW {
                self.asks.lock().unwrap().push(self.now_ms());
            }
            self.counts.lock().unwrap().push(token);
        }
        fn now_ms(&self) -> u64 {
            self.now.load(Ordering::Relaxed)
        }
    }

    async fn setup(rows: &[&[u8]]) -> (LateReader, Arc<Host>, Arc<MemStore>, Vec<RowId>) {
        let store = Arc::new(MemStore::new(IdRule::Sha256));
        let mut ids = Vec::new();
        for r in rows {
            let (_, row) = store.ids_for(r).unwrap();
            store.put(Arc::from(*r), None).await.unwrap();
            store.want_disclosures(row);
            ids.push(row);
        }
        let host = Arc::new(Host {
            now: AtomicU64::new(0),
            listening: AtomicUsize::new(1),
            rewants: Mutex::new(Vec::new()),
            fetches: Mutex::new(Vec::new()),
            asks: Mutex::new(Vec::new()),
            fetch_reach: AtomicU32::new(0),
            counts: Mutex::new(Vec::new()),
        });
        let reader = LateReader::new(cfg(), store.clone(), host.clone());
        (reader, host, store, ids)
    }

    /// Would catch a late reader that does not ask, or asks the wrong ids: a
    /// row the store lists is asked of the peers again by its statements, a
    /// row that now holds its set is not listed, and the pass pages the list.
    #[tokio::test]
    async fn a_listed_row_is_asked_again_by_its_statements_and_a_held_one_is_not() {
        let (mut r, host, store, rows) = setup(&[b"one", b"two", b"three"]).await;
        r.pass().await;
        let asked = host.rewants.lock().unwrap().len();
        // Two pages of two statements: the three rows were all reached.
        assert_eq!(asked, 3, "{:?}", host.counts.lock().unwrap());
        let ids = store.ids_for(b"one").unwrap().0;
        assert!(host.rewants.lock().unwrap().iter().any(|v| v == &vec![ids]));
        // A row that holds its set is no longer listed.
        store.hold_disclosures(rows[0], vec![vec![1]]);
        host.now.store(1_000, Ordering::Relaxed);
        r.pass().await;
        let again: Vec<_> = host
            .rewants
            .lock()
            .unwrap()
            .iter()
            .skip(3)
            .cloned()
            .collect();
        assert!(!again.iter().any(|v| v == &vec![ids]), "{again:?}");
    }

    /// Would catch a fetch that reaches no one being the end of it: with no
    /// bulk link the fetch asks nobody, and the same attempt asks again by
    /// the ordinary want.
    #[tokio::test]
    async fn a_later_attempt_fetches_and_falls_back_to_a_re_want_when_no_link_is_up() {
        let (mut r, host, _store, rows) = setup(&[b"solo"]).await;
        r.pass().await;
        assert!(
            host.fetches.lock().unwrap().is_empty(),
            "the first only asks"
        );
        host.now.store(200, Ordering::Relaxed);
        r.pass().await;
        assert_eq!(*host.fetches.lock().unwrap(), vec![rows[0]]);
        assert_eq!(
            host.rewants.lock().unwrap().len(),
            2,
            "fetch reached no one"
        );
        // A fetch that reaches a peer does not also ask again.
        host.fetch_reach.store(1, Ordering::Relaxed);
        host.now.store(400, Ordering::Relaxed);
        r.pass().await;
        assert_eq!(host.fetches.lock().unwrap().len(), 2);
        assert_eq!(host.rewants.lock().unwrap().len(), 2);
        // Not yet: the gap after three tries is 400.
        host.now.store(600, Ordering::Relaxed);
        r.pass().await;
        assert_eq!(host.fetches.lock().unwrap().len(), 2);
        // Then again, counted as a retry.
        host.now.store(800, Ordering::Relaxed);
        r.pass().await;
        assert_eq!(host.fetches.lock().unwrap().len(), 3);
        let counts = host.counts.lock().unwrap();
        assert_eq!(
            counts.iter().filter(|t| **t == TOKEN_REWANT_RETRY).count(),
            3
        );
        assert_eq!(
            counts.iter().filter(|t| **t == TOKEN_REWANT_SLOW).count(),
            1,
            "the gap reached its ceiling at the fourth try"
        );
    }

    /// The times at which `row` was asked again (re-want or fetch), driving
    /// a pass every `step` ms up to `until` ms.
    async fn drive(r: &mut LateReader, host: &Host, from: u64, until: u64, step: u64) {
        let mut t = from;
        while t <= until {
            host.now.store(t, Ordering::Relaxed);
            r.pass().await;
            t += step;
        }
    }

    fn ask_times(host: &Host) -> Vec<u64> {
        host.asks.lock().unwrap().clone()
    }

    /// Would catch the invitee left unseated (#1076): every try reaches a
    /// session whose peer does not hold the row, so every try is spent, and
    /// the row is still asked again on the doubling schedule, then once per
    /// ceiling, for as long as it is listed (past the old 24 h cap's three
    /// tries), never faster.
    #[tokio::test]
    async fn a_row_whose_tries_reach_only_non_holders_is_asked_again_at_the_ceiling() {
        let (mut r, host, _store, _rows) = setup(&[b"invite"]).await;
        drive(&mut r, &host, 0, 20_000, 50).await;
        let at = ask_times(&host);
        assert_eq!(&at[..5], &[0, 100, 300, 700, 1_500], "{at:?}");
        for w in at.windows(2) {
            assert!(
                w[1] - w[0] >= 100,
                "never faster than the first gap: {at:?}"
            );
            assert!(w[1] - w[0] <= 800, "never left past the ceiling: {at:?}");
        }
        // From the ceiling on: one ask per 800 ms, to the end of the run.
        let tail: Vec<_> = at.windows(2).skip(4).map(|w| w[1] - w[0]).collect();
        assert!(tail.iter().all(|g| *g == 800), "{tail:?}");
        assert!(*at.last().unwrap() > 20_000 - 800, "{at:?}");
        assert!(at.len() > 3, "more than the old cap's three tries");
        assert_eq!(
            host.counts
                .lock()
                .unwrap()
                .iter()
                .filter(|t| **t == TOKEN_REWANT_SLOW)
                .count(),
            1
        );
    }

    /// Would catch a row asked after it arrived: once the store holds its
    /// set the store stops listing it, and no later pass asks for it.
    #[tokio::test]
    async fn a_row_that_arrives_stops_being_asked() {
        let (mut r, host, store, rows) = setup(&[b"arrives", b"never"]).await;
        drive(&mut r, &host, 0, 1_500, 50).await;
        // No fetch reaches anyone here, so every try ends in one re-want of
        // the row's statements.
        let asked = |host: &Host, bytes: &[u8]| {
            let ids = vec![store.ids_for(bytes).unwrap().0];
            host.rewants
                .lock()
                .unwrap()
                .iter()
                .filter(|v| **v == ids)
                .count()
        };
        let before = asked(&host, b"arrives");
        assert_eq!(before, 5, "0, 100, 300, 700, 1500");
        store.hold_disclosures(rows[0], vec![vec![1]]);
        drive(&mut r, &host, 1_550, 10_000, 50).await;
        assert_eq!(asked(&host, b"arrives"), before, "arrived: never asked");
        assert!(asked(&host, b"never") > before, "the other is still asked");
    }

    /// Would catch the ceiling costing memory: past `rows` rows the book
    /// forgets the least recently used, so every row listed is still asked
    /// and the book holds at most `rows`.
    #[tokio::test]
    async fn the_book_stays_bounded_while_rows_are_asked_at_the_ceiling() {
        let (mut r, host, _store, _rows) = setup(&[b"a", b"b", b"c", b"d", b"e"]).await;
        let mut big = cfg();
        big.pages_per_pass = 8;
        r.cfg = big.clone();
        r.book = LateBook::new(big);
        drive(&mut r, &host, 0, 5_000, 50).await;
        assert!(r.remembered() <= 3, "{}", r.remembered());
        assert!(!ask_times(&host).is_empty());
    }

    /// Would catch a store that cannot answer being read as an empty list: the
    /// pass says so by name and tries again on the next.
    #[tokio::test]
    async fn a_store_that_cannot_list_is_counted_not_read_as_empty() {
        struct NoList;
        #[async_trait]
        impl StorePort for NoList {}
        let host = Arc::new(Host {
            now: AtomicU64::new(0),
            listening: AtomicUsize::new(1),
            rewants: Mutex::new(Vec::new()),
            fetches: Mutex::new(Vec::new()),
            asks: Mutex::new(Vec::new()),
            fetch_reach: AtomicU32::new(0),
            counts: Mutex::new(Vec::new()),
        });
        let mut r = LateReader::new(cfg(), Arc::new(NoList), host.clone());
        r.pass().await;
        assert_eq!(*host.counts.lock().unwrap(), vec![TOKEN_LATE_UNAVAILABLE]);
        assert_eq!(r.cursor(), None);
    }
}
