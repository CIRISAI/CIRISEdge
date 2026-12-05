//! The late reader (CC 2.6.1.10): a row held bare whose disclosure set this
//! node may now read.
//!
//! A row arrives bare to a node that is not yet in its audience, or to one
//! whose audience read had not settled. Later the node may read it, and the
//! store lists the row ([`StorePort::disclosures_wanted_since`]). This task
//! pages that list after each store change (a binding, a roster row or a seat
//! landing is one), from the front, and for each row it asks again, bounded.
//! There is no timer that reads the store when nothing changed: the only
//! timer is the due time of a row whose later attempt is still owed:
//!
//! * the first attempt asks every session's peer for the row again; a peer
//!   that may present it sends it with its set, and the store keeps the set
//!   from the presenter ([`StorePort::apply`] names the peer);
//! * a later attempt also fetches the set on an unshaped link, which is the
//!   only way a set over 16 KiB moves ([`crate::mesh::wire::disclosure`]).
//!
//! At most [`LateReaderConfig::tries`] attempts per row per
//! [`LateReaderConfig::window_ms`], spaced at least
//! [`LateReaderConfig::gap_ms`] apart. The book holds at most
//! [`LateReaderConfig::rows`] rows and never forgets one that is still wanted:
//! when it is full, a new row is counted and left for later (it is taken in
//! when a scan shows a row no longer wanted, or its window ends). The cursor
//! is in memory: a restart rescans from the start.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::watch;

use crate::store_port::{RowId, StatementId, StorePort};

/// A row re-asked of the peers that may hold it, or fetched.
pub const TOKEN_REWANT_ROW: &str = "mesh_disclosure_rewant_row";
/// A row whose attempts for this window are spent.
pub const TOKEN_REWANT_CAPPED: &str = "mesh_disclosure_rewant_capped";
/// A page of the store's list that the store could not answer yet.
pub const TOKEN_LATE_UNAVAILABLE: &str = "mesh_disclosure_late_unavailable";
/// A row left alone because the book is full of rows still wanted.
pub const TOKEN_BOOK_FULL: &str = "mesh_disclosure_late_book_full";
/// A fetch the late reader asked for.
pub const TOKEN_LATE_FETCH: &str = "mesh_disclosure_late_fetch";

/// The late reader's limits.
#[derive(Debug, Clone)]
pub struct LateReaderConfig {
    /// Statements scanned per page.
    pub page: u32,
    /// Pages per pass, so a pass over a large store is bounded.
    pub pages_per_pass: u32,
    /// Attempts per row per window.
    pub tries: u32,
    /// The window, in milliseconds.
    pub window_ms: u64,
    /// The least time between two attempts at one row, in milliseconds.
    pub gap_ms: u64,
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
            tries: 3,
            window_ms: 24 * 60 * 60 * 1_000,
            gap_ms: 2 * 60 * 1_000,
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
    /// The book holds its limit of rows still wanted: this one waits.
    Full,
    /// The window's tries are spent.
    Capped,
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    tries: u32,
    window_start_ms: u64,
    last_ms: u64,
}

/// The bounded memory of attempts per row: a row leaves it only when a scan
/// shows the row is no longer wanted.
#[derive(Debug)]
pub struct LateBook {
    cfg: LateReaderConfig,
    rows: HashMap<RowId, Entry>,
}

impl LateBook {
    /// An empty book.
    #[must_use]
    pub fn new(cfg: LateReaderConfig) -> Self {
        Self {
            cfg,
            rows: HashMap::new(),
        }
    }

    /// Give back the try an attempt made when it reached no one.
    pub fn refund(&mut self, row: RowId) {
        if let Some(e) = self.rows.get_mut(&row) {
            e.tries = e.tries.saturating_sub(1);
            if e.tries == 0 {
                e.last_ms = 0;
            }
        }
    }

    /// Decide an attempt at `row` at `now_ms`, and count it if made.
    pub fn attempt(&mut self, row: RowId, now_ms: u64) -> Attempt {
        let fresh = Entry {
            tries: 0,
            window_start_ms: now_ms,
            last_ms: 0,
        };
        if !self.rows.contains_key(&row) && self.rows.len() >= self.cfg.rows {
            return Attempt::Full;
        }
        let mut e = self.rows.get(&row).copied().unwrap_or(fresh);
        if now_ms.saturating_sub(e.window_start_ms) >= self.cfg.window_ms {
            e = fresh;
        }
        if e.tries >= self.cfg.tries {
            self.put(row, e);
            return Attempt::Capped;
        }
        if e.tries > 0 && now_ms.saturating_sub(e.last_ms) < self.cfg.gap_ms {
            self.put(row, e);
            return Attempt::TooSoon;
        }
        let kind = if e.tries == 0 {
            Attempt::Rewant
        } else {
            Attempt::Fetch
        };
        e.tries += 1;
        e.last_ms = now_ms;
        self.put(row, e);
        kind
    }

    fn put(&mut self, row: RowId, e: Entry) {
        self.rows.insert(row, e);
    }

    /// Forget the rows a whole scan did not list: they are no longer wanted.
    pub fn retain_seen(&mut self, seen: &HashSet<RowId>) {
        self.rows.retain(|r, _| seen.contains(r));
    }

    /// When the next attempt, or the end of a spent window, falls due.
    #[must_use]
    pub fn next_due_ms(&self) -> Option<u64> {
        self.rows
            .values()
            .map(|e| {
                if e.tries >= self.cfg.tries {
                    e.window_start_ms.saturating_add(self.cfg.window_ms)
                } else if e.tries > 0 {
                    e.last_ms.saturating_add(self.cfg.gap_ms)
                } else {
                    u64::MAX
                }
            })
            .filter(|t| *t != u64::MAX)
            .min()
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
    /// How many statements the peers were asked for: none means nobody was asked.
    async fn rewant(&self, ids: Vec<StatementId>) -> usize;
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
    /// The rows this scan from the front has listed so far.
    seen: HashSet<RowId>,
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
            seen: HashSet::new(),
        }
    }

    /// One pass: page the store's list from the cursor, at most
    /// `pages_per_pass` pages, and act on each row listed. A pass that had
    /// reached the end starts again from the beginning: the list is in
    /// statement-id order, so a statement admitted since can sit anywhere
    /// before the cursor.
    pub async fn pass(&mut self) {
        if self.at_end {
            self.rescan();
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
                self.seen.insert(row);
                self.act(row).await;
            }
            if next == before {
                self.at_end = true;
                // A whole scan from the front: what it did not list is no
                // longer wanted.
                self.book.retain_seen(&self.seen);
                self.seen.clear();
                return;
            }
        }
    }

    /// Start the next pass from the front. A store change can make rows
    /// readable that sit BEHIND the cursor (the list is in statement-id
    /// order): a binding or a seat landing is such a change.
    pub fn rescan(&mut self) {
        self.cursor = None;
        self.at_end = false;
        self.seen.clear();
    }

    /// Whether a scan is part way: more pages are owed.
    #[must_use]
    pub fn scanning(&self) -> bool {
        !self.at_end
    }

    /// When the next owed attempt falls due, in the host's clock.
    #[must_use]
    pub fn next_due_ms(&self) -> Option<u64> {
        self.book.next_due_ms()
    }

    async fn act(&mut self, row: RowId) {
        let now = self.host.now_ms();
        let kind = self.book.attempt(row, now);
        match kind {
            Attempt::Capped => {
                self.host.count(TOKEN_REWANT_CAPPED);
                return;
            }
            Attempt::TooSoon => return,
            Attempt::Full => {
                self.host.count(TOKEN_BOOK_FULL);
                return;
            }
            Attempt::Rewant | Attempt::Fetch => {}
        }
        self.host.count(TOKEN_REWANT_ROW);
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
                    reached = u32::try_from(self.host.rewant(ids).await).unwrap_or(u32::MAX);
                }
            }
        }
        // An attempt that reached no one is not spent: no link was up.
        if reached == 0 {
            self.book.refund(row);
        }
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

/// Run the late reader until shutdown. A scan from the front runs at the
/// start and on each store change (changes close together share one); a scan
/// part way carries on after a short gap; and the only other wake is the due
/// time of a row whose next attempt is owed. Parked while the node is quiet.
pub async fn run(
    mut reader: LateReader,
    mut wakes: Vec<watch::Receiver<u64>>,
    quiet: watch::Receiver<bool>,
    mut shutdown: watch::Receiver<bool>,
) {
    let gap = Duration::from_millis(reader.cfg.pass_gap_ms);
    let mut last: Option<tokio::time::Instant> = None;
    reader.pass().await;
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
        let owed = if reader.scanning() {
            Some(gap)
        } else {
            reader
                .next_due_ms()
                .map(|due| Duration::from_millis(due.saturating_sub(reader.host.now_ms())))
        };
        let timer = async {
            match owed {
                Some(d) => crate::mesh::pressure::sleep_unless_quiet(d, &quiet).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            r = shutdown.changed() => {
                if r.is_err() || *shutdown.borrow() {
                    return;
                }
            }
            alive = wake => {
                if !alive {
                    wakes.clear();
                }
                // Changes close together share one pass.
                if let Some(at) = last {
                    tokio::time::sleep_until(at + gap).await;
                }
                for w in &mut wakes {
                    w.borrow_and_update();
                }
                // The store changed: what it made readable may sit behind
                // the cursor, so this scan starts from the front.
                reader.rescan();
                reader.pass().await;
                last = Some(tokio::time::Instant::now());
            }
            () = timer => {
                if !*quiet.borrow() {
                    if !reader.scanning() {
                        reader.rescan();
                    }
                    reader.pass().await;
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
    use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    use std::sync::Mutex;

    fn cfg() -> LateReaderConfig {
        LateReaderConfig {
            gap_ms: 100,
            window_ms: 10_000,
            rows: 3,
            page: 2,
            pages_per_pass: 2,
            ..LateReaderConfig::default()
        }
    }

    fn row(n: u8) -> RowId {
        RowId([n; 32])
    }

    /// Would catch a re-want with no bound: three tries per row per window,
    /// spaced apart, then capped; the window renews it; the first try asks the
    /// peers again and the later ones fetch.
    #[test]
    fn a_late_reader_re_want_is_bounded_per_row() {
        let mut b = LateBook::new(cfg());
        let r = row(1);
        assert_eq!(b.attempt(r, 0), Attempt::Rewant);
        assert_eq!(b.attempt(r, 50), Attempt::TooSoon);
        assert_eq!(b.attempt(r, 100), Attempt::Fetch);
        assert_eq!(b.attempt(r, 150), Attempt::TooSoon);
        assert_eq!(b.attempt(r, 300), Attempt::Fetch);
        assert_eq!(b.attempt(r, 5_000), Attempt::Capped);
        assert_eq!(b.attempt(r, 9_999), Attempt::Capped);
        assert_eq!(b.attempt(r, 10_000), Attempt::Rewant, "a new window");
    }

    /// Would catch a book that grows without bound: it holds at most its rows,
    /// the least recently used out first.
    #[test]
    fn an_attempt_that_reached_no_one_is_given_back() {
        let mut b = LateBook::new(cfg());
        let r = row(7);
        assert_eq!(b.attempt(r, 0), Attempt::Rewant);
        b.refund(r);
        assert_eq!(b.attempt(r, 1), Attempt::Rewant, "still the first try");
    }

    /// Would catch a book that forgets a row it has spent tries on: past its
    /// limit a new row waits (Full) and the spent ones keep their count.
    #[test]
    fn a_full_book_never_forgets_a_spent_row_and_new_rows_wait() {
        let mut b = LateBook::new(cfg());
        for n in 1..=3 {
            assert_eq!(b.attempt(row(n), 0), Attempt::Rewant);
        }
        assert_eq!(b.attempt(row(4), 1), Attempt::Full);
        assert_eq!(b.len(), 3);
        assert_eq!(b.attempt(row(1), 1), Attempt::TooSoon, "1 was kept");
        // Row 2 is no longer wanted: a whole scan that did not list it frees
        // its place for row 4.
        let seen: HashSet<RowId> = [row(1), row(3)].into_iter().collect();
        b.retain_seen(&seen);
        assert_eq!(b.attempt(row(4), 2), Attempt::Rewant);
    }

    /// Would catch a due time that is not tracked: only a row with an attempt
    /// owed (or a spent window to end) has one, and an idle book has none.
    #[test]
    fn the_book_reports_when_the_next_attempt_is_due() {
        let mut b = LateBook::new(cfg());
        assert_eq!(b.next_due_ms(), None);
        b.attempt(row(1), 1_000);
        assert_eq!(b.next_due_ms(), Some(1_100));
    }

    struct Host {
        now: AtomicU64,
        rewants: Mutex<Vec<Vec<StatementId>>>,
        fetches: Mutex<Vec<RowId>>,
        fetch_reach: AtomicU32,
        counts: Mutex<Vec<&'static str>>,
    }

    #[async_trait]
    impl LateHost for Host {
        async fn rewant(&self, ids: Vec<StatementId>) -> usize {
            self.rewants.lock().unwrap().push(ids);
            1
        }
        async fn fetch(&self, row: RowId) -> u32 {
            self.fetches.lock().unwrap().push(row);
            self.fetch_reach.load(Ordering::Relaxed)
        }
        fn count(&self, token: &'static str) {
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
            rewants: Mutex::new(Vec::new()),
            fetches: Mutex::new(Vec::new()),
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

    /// Would catch a cursor that only moves forward: a row that becomes
    /// wanted behind it (a binding landed) is never listed until `rescan`.
    #[tokio::test]
    async fn a_row_that_becomes_wanted_behind_the_cursor_is_found_after_a_rescan() {
        let store = Arc::new(MemStore::new(IdRule::Sha256));
        let mut ids = Vec::new();
        for r in [&b"one"[..], b"two", b"three"] {
            let (_, row) = store.ids_for(r).unwrap();
            store.put(Arc::from(r), None).await.unwrap();
            ids.push(row);
        }
        ids.sort_by_key(|r| r.0);
        store.want_disclosures(ids[1]);
        store.want_disclosures(ids[2]);
        let host = Arc::new(Host {
            now: AtomicU64::new(0),
            rewants: Mutex::new(Vec::new()),
            fetches: Mutex::new(Vec::new()),
            fetch_reach: AtomicU32::new(0),
            counts: Mutex::new(Vec::new()),
        });
        let one_page = LateReaderConfig {
            page: 1,
            pages_per_pass: 1,
            ..cfg()
        };
        let mut r = LateReader::new(one_page, store.clone(), host.clone());
        r.pass().await;
        assert_eq!(r.cursor(), Some(ids[1].0));
        // Now the smallest becomes readable: it is behind the cursor.
        store.want_disclosures(ids[0]);
        let first = store.statements_of(&ids[0]).await.unwrap();
        r.pass().await;
        assert!(!host.rewants.lock().unwrap().iter().any(|v| *v == first));
        r.rescan();
        r.pass().await;
        assert!(host.rewants.lock().unwrap().iter().any(|v| *v == first));
    }

    /// Would catch the bound failing when more rows are wanted than the book
    /// holds: with five wanted and room for three, the three keep their
    /// count, move on to a fetch and are capped; the other two are counted,
    /// never re-wanted from scratch each pass.
    #[tokio::test]
    async fn more_wanted_rows_than_the_book_holds_keep_the_bound_and_reach_the_fetch() {
        let (mut r, host, _store, _rows) = setup(&[b"a", b"b", b"c", b"d", b"e"]).await;
        let mut t = 0;
        for _ in 0..6 {
            r.pass().await;
            t += 200;
            host.now.store(t, Ordering::Relaxed);
        }
        let fetched = host.fetches.lock().unwrap().len();
        assert!(fetched >= 3, "the fetch is reached: {fetched}");
        let rewants_per_row: Vec<usize> = {
            let g = host.rewants.lock().unwrap();
            let mut counts: HashMap<Vec<StatementId>, usize> = HashMap::new();
            for v in g.iter() {
                *counts.entry(v.clone()).or_default() += 1;
            }
            counts.into_values().collect()
        };
        assert!(
            rewants_per_row.iter().all(|n| *n <= 3),
            "no row is asked more than its tries: {rewants_per_row:?}"
        );
        assert!(host.counts.lock().unwrap().contains(&TOKEN_BOOK_FULL));
    }

    /// Would catch a late reader that sweeps the store with nothing owed: an
    /// idle book has no due time, so `run` has no timer to wake it.
    #[tokio::test]
    async fn an_idle_reader_has_no_due_time() {
        let (mut r, host, store, rows) = setup(&[b"solo"]).await;
        r.pass().await;
        store.hold_disclosures(rows[0], vec![vec![1]]);
        host.now.store(1_000, Ordering::Relaxed);
        r.rescan();
        r.pass().await;
        // The row now holds its set: the whole scan did not list it.
        assert_eq!(r.remembered(), 0);
        assert_eq!(r.next_due_ms(), None);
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
        // Spent: capped, counted, nothing more.
        host.now.store(600, Ordering::Relaxed);
        r.pass().await;
        assert!(host.counts.lock().unwrap().contains(&TOKEN_REWANT_CAPPED));
        assert_eq!(host.fetches.lock().unwrap().len(), 2);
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
            rewants: Mutex::new(Vec::new()),
            fetches: Mutex::new(Vec::new()),
            fetch_reach: AtomicU32::new(0),
            counts: Mutex::new(Vec::new()),
        });
        let mut r = LateReader::new(cfg(), Arc::new(NoList), host.clone());
        r.pass().await;
        assert_eq!(*host.counts.lock().unwrap(), vec![TOKEN_LATE_UNAVAILABLE]);
        assert_eq!(r.cursor(), None);
    }
}
