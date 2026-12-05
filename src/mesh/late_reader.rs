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
//! At most [`LateReaderConfig::tries`] attempts per row per
//! [`LateReaderConfig::window_ms`], spaced at least
//! [`LateReaderConfig::gap_ms`] apart, in a bounded LRU of
//! [`LateReaderConfig::rows`] rows. The cursor is in memory: a restart
//! rescans from the start.

use std::collections::{HashMap, VecDeque};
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
            tick_ms: 60_000,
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
    /// The window's tries are spent.
    Capped,
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    tries: u32,
    window_start_ms: u64,
    last_ms: u64,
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

    /// Start the next pass from the front. A store change can make rows
    /// readable that sit BEHIND the cursor (the list is in statement-id
    /// order): a binding or a seat landing is such a change.
    pub fn rescan(&mut self) {
        self.cursor = None;
        self.at_end = false;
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
                    reached = u32::try_from(self.host.rewant(ids)).unwrap_or(u32::MAX);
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

/// Run the late reader: a pass on each wake and on the slow tick (parked
/// while the node is quiet), until shutdown.
pub async fn run(
    mut reader: LateReader,
    mut wakes: Vec<watch::Receiver<u64>>,
    quiet: watch::Receiver<bool>,
    mut shutdown: watch::Receiver<bool>,
) {
    let (tick_ms, cfg_gap_ms) = (reader.cfg.tick_ms, reader.cfg.pass_gap_ms);
    let mut tick = tokio::time::interval(Duration::from_millis(tick_ms.max(1)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    let gap = Duration::from_millis(cfg_gap_ms);
    let mut last: Option<tokio::time::Instant> = None;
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
                // the cursor, so this pass starts from the front.
                reader.rescan();
                reader.pass().await;
                last = Some(tokio::time::Instant::now());
            }
            () = crate::mesh::pressure::tick_unless_quiet(&mut tick, &quiet) => {
                reader.pass().await;
                last = Some(tokio::time::Instant::now());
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

    struct Host {
        now: AtomicU64,
        rewants: Mutex<Vec<Vec<StatementId>>>,
        fetches: Mutex<Vec<RowId>>,
        fetch_reach: AtomicU32,
        counts: Mutex<Vec<&'static str>>,
    }

    #[async_trait]
    impl LateHost for Host {
        fn rewant(&self, ids: Vec<StatementId>) -> usize {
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
