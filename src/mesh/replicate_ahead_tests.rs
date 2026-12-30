//! Witnesses of the second feed position: new rows go ahead of a walk that is
//! behind (CIRISEdge#1211), and nothing is lost, skipped or asked for ever.

use super::*;
use crate::store_port::{RefusalName, WaitKind};
use std::collections::HashMap;

/// What the store answers for a row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Says {
    Yes,
    No,
    Wait,
}

fn cursor(us: i64) -> Cursor {
    Cursor {
        admitted_us: us,
        statement_id: [0; 32],
    }
}

fn id(n: u32) -> StatementId {
    let mut b = [0u8; 32];
    b[..4].copy_from_slice(&n.to_be_bytes());
    StatementId(b)
}

fn row(n: u32, us: i64, class: u8) -> FeedItem {
    FeedItem {
        cursor: Cursor {
            admitted_us: us,
            statement_id: id(n).0,
        },
        statement_id: id(n),
        row_id: RowId(id(n).0),
        class,
        family: Arc::from("chat:message:v1"),
        size: 0,
        facts: None,
    }
}

/// A session over a feed held here, read as the persist adapter reads it (no
/// per-class feed), a page at a time and only when the test says so.
struct Sim {
    s: PeerSession,
    feed: Vec<FeedItem>,
    says: HashMap<StatementId, Says>,
    /// The walk's next page, asked for and not read.
    walk: Option<(Option<Cursor>, usize)>,
    now: u64,
    /// The store's clock when the session was last told of a change.
    told: i64,
    /// What the peer has heard of, with when.
    heard: HashMap<StatementId, u64>,
    asked: HashMap<StatementId, u32>,
    order: Vec<StatementId>,
    counts: HashMap<&'static str, u64>,
    next: u32,
    ahead: bool,
}

impl Sim {
    fn new(cfg: ReplicateConfig, ahead: bool) -> Self {
        Self {
            s: PeerSession::new(PeerRef::new("urn:peer"), cfg),
            feed: Vec::new(),
            says: HashMap::new(),
            walk: None,
            now: 1_000_000,
            told: 0,
            heard: HashMap::new(),
            asked: HashMap::new(),
            order: Vec::new(),
            counts: HashMap::new(),
            next: 0,
            ahead,
        }
    }

    fn us(&self) -> i64 {
        i64::try_from(self.now).unwrap() * 1_000
    }

    /// A row lands; the session is not told.
    fn lands(&mut self, class: u8, says: Says) -> StatementId {
        self.next += 1;
        let at = self
            .feed
            .last()
            .map_or(0, |i| i.cursor.admitted_us + 1)
            .max(self.us());
        let it = row(self.next, at, class);
        let sid = it.statement_id;
        self.says.insert(sid, says);
        self.feed.push(it);
        sid
    }

    fn answer(&self, id: &StatementId) -> MayReceive {
        match self.says[id] {
            Says::Yes => MayReceive::Yes,
            Says::No => MayReceive::No(RefusalName::new("not_in_audience")),
            Says::Wait => MayReceive::Waiting(WaitKind::Other(Arc::from("later"))),
        }
    }

    fn feed_event(&mut self, ev: Event<'_>) {
        let at = match ev {
            Event::LinkUp { .. } | Event::LaneChanged => Some(self.us() - 600_000_000),
            Event::StoreChanged => Some(self.told),
            _ => None,
        };
        if let Some(at) = at.filter(|_| self.ahead) {
            self.s.landed_since(cursor(at));
        }
        if matches!(ev, Event::StoreChanged | Event::LinkUp { .. }) {
            self.told = self.us();
        }
        let mut q: VecDeque<Action> = self.s.on(ev).into();
        while let Some(act) = q.pop_front() {
            match act {
                Action::ReadFeed { class: Some(_), .. } => {
                    q.extend(self.s.on(Event::ClassFeedUnavailable));
                }
                Action::ReadFeed {
                    class: None,
                    cursor,
                    limit,
                } => self.walk = Some((cursor, limit)),
                Action::AskMayReceiveMany { items, .. } => {
                    let answers = items
                        .iter()
                        .map(|(i, r)| {
                            *self.asked.entry(*i).or_default() += 1;
                            (*i, *r, self.answer(i))
                        })
                        .collect();
                    q.extend(self.s.on(Event::MayReceiveMany { answers }));
                }
                Action::AskMayReceive {
                    statement_id,
                    row_id,
                } => {
                    *self.asked.entry(statement_id).or_default() += 1;
                    let answer = self.answer(&statement_id);
                    q.extend(self.s.on(Event::MayReceive {
                        statement_id,
                        row_id,
                        answer,
                    }));
                }
                Action::SendClassed {
                    frame: Frame::Have { entries },
                    ..
                } => {
                    for e in entries {
                        let sid = StatementId(e.id.0);
                        // Heard once is heard, whatever a later copy meets.
                        self.heard.entry(sid).or_insert(self.now);
                        self.order.push(sid);
                    }
                }
                Action::CountBy { token, n } => *self.counts.entry(token).or_default() += n,
                Action::Count { token } => *self.counts.entry(token).or_default() += 1,
                _ => {}
            }
        }
    }

    fn page(&self, after: Option<Cursor>, limit: usize) -> (Vec<FeedItem>, bool) {
        let mut rest = self
            .feed
            .iter()
            .filter(|i| after.is_none_or(|c| i.cursor > c));
        let items: Vec<FeedItem> = rest.by_ref().take(limit).cloned().collect();
        (items, rest.next().is_some())
    }

    /// Read one page of the walk; false when none is wanted.
    fn walk_page(&mut self) -> bool {
        let Some((after, limit)) = self.walk.take() else {
            return false;
        };
        let (items, more) = self.page(after, limit);
        self.feed_event(Event::FeedPage { items, more });
        true
    }

    /// Read one page ahead of it; false when none is due.
    fn ahead_page(&mut self) -> bool {
        let Some((from, limit)) = self.s.ahead_due() else {
            return false;
        };
        let (items, more) = self.page(Some(from), limit);
        self.feed_event(Event::AheadPage { from, items, more });
        true
    }

    fn drain(&mut self) {
        for _ in 0..10_000 {
            let ahead = self.ahead_page();
            if !self.walk_page() && !ahead {
                return;
            }
        }
        panic!("the feed is read for ever");
    }

    fn link_up(&mut self) {
        let now_ms = self.now;
        self.feed_event(Event::LinkUp { now_ms });
    }

    /// The link breaks: what was sent in its last `lost_ms` never arrived.
    fn breaks(&mut self, lost_ms: u64) {
        self.feed_event(Event::LinkDown);
        self.walk = None;
        let from = self.now.saturating_sub(lost_ms);
        self.heard.retain(|_, at| *at < from);
    }

    fn passes(&mut self, ms: u64) {
        self.now += ms;
        let now_ms = self.now;
        self.feed_event(Event::Tick { now_ms });
    }

    fn unheard(&self) -> Vec<StatementId> {
        self.feed
            .iter()
            .map(|i| i.statement_id)
            .filter(|i| self.says[i] == Says::Yes && !self.heard.contains_key(i))
            .collect()
    }
}

/// No pass ever runs: what is offered is offered by the walk and what goes
/// ahead of it, and a row either forgets stays unheard.
fn no_passes() -> ReplicateConfig {
    ReplicateConfig {
        readvertise_ms: 1 << 40,
        readvertise_max_ms: 1 << 40,
        waiting_retry_ms: 500,
        min_retry_ms: 100,
        max_retry_ms: 1_000,
        ..ReplicateConfig::default()
    }
}

/// A store with `n` rows shared long ago.
fn old_store(n: u32, cfg: ReplicateConfig, ahead: bool) -> Sim {
    let mut m = Sim::new(cfg, ahead);
    for _ in 0..n {
        m.lands(2, Says::Yes);
    }
    m.now += 3_600_000;
    m
}

/// Would catch a new message offered after everything both ends hold: with
/// 500 rows in the store it was the 501st, eight pages of asking away.
#[test]
fn a_row_that_lands_while_the_first_walk_runs_is_offered_next() {
    for (ahead, before) in [(true, 64), (false, 500)] {
        let mut m = old_store(500, no_passes(), ahead);
        m.link_up();
        // Nothing landed lately: the page ahead is empty.
        assert_eq!(m.ahead_page(), ahead);
        assert!(m.walk_page());
        let new = m.lands(2, Says::Yes);
        m.feed_event(Event::StoreChanged);
        m.drain();
        let place = m.order.iter().position(|i| *i == new).unwrap();
        assert_eq!(place, before, "ahead {ahead}");
        assert!(m.unheard().is_empty());
        assert_eq!(m.order.len(), 501, "each once");
        assert!(m.asked.values().all(|n| *n == 1), "each asked about once");
        let n = |t: &str| m.counts.get(t).copied().unwrap_or(0);
        assert_eq!(n(TOKEN_ADVERTISE_IDS_AHEAD), u64::from(ahead));
        assert_eq!(
            n(TOKEN_ADVERTISE_IDS_FIRST_SYNC),
            501 - u64::from(ahead),
            "what went ahead is not the walk's"
        );
        assert!(m.s.ahead.is_none(), "gone once the walk is done");
    }
}

/// Would catch what was written while there was no link waiting for the walk.
#[test]
fn a_row_written_just_before_the_link_is_offered_first() {
    let mut m = old_store(500, no_passes(), true);
    let new = m.lands(2, Says::Yes);
    m.now += 5_000;
    m.link_up();
    m.drain();
    assert_eq!(m.order[0], new);
    assert_eq!(m.order.len(), 501);
}

/// Would catch new rows queued behind a flood that landed lately: this
/// position is then itself behind, and goes on from where the newest are.
#[test]
fn a_new_row_does_not_wait_behind_a_flood_that_landed_lately() {
    let mut m = old_store(100, no_passes(), true);
    for _ in 0..600 {
        m.now += 100;
        m.lands(2, Says::Yes);
    }
    m.now += 5_000;
    m.link_up();
    assert!(m.ahead_page(), "the first page of the flood");
    m.now += 1_000;
    let new = m.lands(2, Says::Yes);
    m.feed_event(Event::StoreChanged);
    assert!(m.ahead_page());
    assert_eq!(m.order.last(), Some(&new), "right after one page");
    m.drain();
    assert!(m.unheard().is_empty());
    assert!(
        m.asked.values().all(|n| *n <= 2),
        "at most the page it left is asked again"
    );
}

/// Would catch a message that waits for a repeating pass over the whole feed.
#[test]
fn a_row_that_lands_during_a_pass_is_offered_before_the_rest_of_it() {
    let mut m = old_store(1_000, fast(), true);
    m.link_up();
    m.drain();
    m.order.clear();
    m.passes(2_100);
    assert!(
        m.walk_page(),
        "a pass, or the repeat of a fresh page, began"
    );
    let new = m.lands(2, Says::Yes);
    m.feed_event(Event::StoreChanged);
    let had = m.order.len();
    assert!(m.ahead_page());
    assert_eq!(m.order.get(had), Some(&new));
    m.drain();
    assert!(m.unheard().is_empty());
}

fn fast() -> ReplicateConfig {
    ReplicateConfig {
        readvertise_ms: 2_000,
        readvertise_max_ms: 8_000,
        waiting_retry_ms: 500,
        min_retry_ms: 100,
        max_retry_ms: 1_000,
        ..ReplicateConfig::default()
    }
}

/// Would catch a row offered ahead on a link that broke and never again: the
/// walk had not reached it, so the next link starts below it.
#[test]
fn a_row_offered_ahead_on_a_link_that_broke_is_offered_again_on_the_next() {
    for pages_after in [0, 1, 9] {
        let mut m = old_store(500, no_passes(), true);
        m.link_up();
        m.walk_page();
        let new = m.lands(2, Says::Yes);
        m.feed_event(Event::StoreChanged);
        assert!(m.ahead_page());
        for _ in 0..pages_after {
            m.walk_page();
        }
        assert!(m.heard.contains_key(&new));
        m.breaks(1_000);
        assert!(!m.heard.contains_key(&new), "lost with the link");
        // The session is kept as the node keeps it.
        m.s = PeerSession::resume(
            std::mem::replace(
                &mut m.s,
                PeerSession::new(PeerRef::new("urn:x"), no_passes()),
            )
            .into_kept(),
            no_passes(),
        );
        m.now += 20_000;
        m.link_up();
        m.drain();
        assert!(m.unheard().is_empty(), "after {pages_after} more pages");
    }
}

/// Would catch a refused row passed by for good because it was read ahead: it
/// is asked again when the audience opens, like any other.
#[test]
fn a_row_refused_ahead_of_the_walk_is_asked_again_when_its_audience_opens() {
    let mut m = old_store(300, no_passes(), true);
    m.link_up();
    m.walk_page();
    let shut = m.lands(2, Says::No);
    let waits = m.lands(2, Says::Wait);
    m.feed_event(Event::StoreChanged);
    m.drain();
    assert!(!m.heard.contains_key(&shut) && !m.heard.contains_key(&waits));
    m.says.insert(shut, Says::Yes);
    m.says.insert(waits, Says::Yes);
    m.now += 5_000;
    m.feed_event(Event::StoreChanged);
    for _ in 0..5 {
        m.passes(1_000);
        m.drain();
    }
    assert!(m.unheard().is_empty(), "{:?}", m.unheard());
}

/// Would catch the skip hiding rows from a walk that went back for them: a
/// row dropped from a full retry set, and one pushed out of a full set of
/// refused ones.
#[test]
fn what_a_full_set_dropped_ahead_of_the_walk_is_read_again() {
    let mut cfg = no_passes();
    cfg.max_retry_set = 2;
    let mut m = old_store(300, cfg, true);
    m.link_up();
    m.walk_page();
    let many: Vec<StatementId> = (0..20).map(|_| m.lands(2, Says::Wait)).collect();
    m.feed_event(Event::StoreChanged);
    assert!(m.ahead_page());
    for i in &many {
        m.says.insert(*i, Says::Yes);
    }
    m.drain();
    for _ in 0..5 {
        m.passes(1_000);
        m.feed_event(Event::StoreChanged);
        m.drain();
    }
    assert!(m.unheard().is_empty(), "{:?}", m.unheard());

    let mut cfg = fast();
    cfg.max_withheld = 4;
    let mut m = old_store(300, cfg, true);
    m.link_up();
    m.walk_page();
    let many: Vec<StatementId> = (0..20).map(|_| m.lands(2, Says::No)).collect();
    m.feed_event(Event::StoreChanged);
    assert!(m.ahead_page());
    for i in &many {
        m.says.insert(*i, Says::Yes);
    }
    m.feed_event(Event::StoreChanged);
    for _ in 0..60 {
        m.passes(1_000);
        m.drain();
    }
    assert!(m.unheard().is_empty(), "{:?}", m.unheard());
}

/// Would catch rows a lane did not own when they were read ahead, and owns
/// now: the change of lane offers what landed lately first, and all of it.
#[test]
fn a_change_of_lane_offers_the_late_rows_first_and_everything_again() {
    let mut m = old_store(300, no_passes(), true);
    m.link_up();
    m.drain();
    let new = m.lands(2, Says::Yes);
    m.feed_event(Event::StoreChanged);
    m.drain();
    m.order.clear();
    m.now += 1_000;
    m.feed_event(Event::LaneChanged);
    m.drain();
    assert_eq!(m.order[0], new);
    assert_eq!(m.order.len(), 301);
}

/// splitmix64: the same runs every time.
fn roll(x: &mut u64) -> u64 {
    *x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Rows land, audiences open and close, lanes change, links break with their
/// last frames lost, and pages of both kinds are read in any order. Whatever
/// happened, every row the peer may have is offered in the end: with no pass
/// to repair a forgotten one, and with passes and sets so small that they
/// overflow.
#[test]
fn whatever_happens_every_row_the_peer_may_have_is_offered() {
    let mut small = fast();
    small.max_withheld = 5;
    small.max_retry_set = 3;
    small.feed_page_limit = 7;
    small.max_pending_asks = 9;
    let mut plain = no_passes();
    plain.feed_page_limit = 7;
    for (name, cfg) in [("no passes", plain), ("small sets", small)] {
        for seed in 0..400u64 {
            let mut x = seed;
            let mut m = Sim::new(cfg.clone(), true);
            for _ in 0..roll(&mut x) % 120 {
                m.lands(u8::try_from(roll(&mut x) % 3).unwrap(), Says::Yes);
            }
            m.now += roll(&mut x) % 1_200_000;
            m.link_up();
            for _ in 0..150 {
                match roll(&mut x) % 16 {
                    0..=3 => {
                        let says = match roll(&mut x) % 6 {
                            0 => Says::No,
                            1 => Says::Wait,
                            _ => Says::Yes,
                        };
                        for _ in 0..=roll(&mut x) % 12 {
                            m.lands(u8::try_from(roll(&mut x) % 3).unwrap(), says);
                        }
                        m.feed_event(Event::StoreChanged);
                    }
                    4..=7 => {
                        m.walk_page();
                    }
                    8..=10 => {
                        m.ahead_page();
                    }
                    11 | 12 => m.passes(roll(&mut x) % 3_000),
                    13 => {
                        // An audience opens.
                        let n = u32::try_from(roll(&mut x)).unwrap_or(7) % m.next.max(1) + 1;
                        if m.says.contains_key(&id(n)) {
                            m.says.insert(id(n), Says::Yes);
                        }
                        m.feed_event(Event::StoreChanged);
                    }
                    14 => m.feed_event(Event::LaneChanged),
                    _ => {
                        m.breaks(1_900);
                        m.now += roll(&mut x) % 30_000;
                        if roll(&mut x).is_multiple_of(2) {
                            m.lands(2, Says::Yes);
                        }
                        m.link_up();
                    }
                }
            }
            for s in m.says.values_mut() {
                *s = Says::Yes;
            }
            for _ in 0..70 {
                m.feed_event(Event::StoreChanged);
                m.drain();
                m.passes(1_000);
                m.drain();
            }
            assert!(
                m.unheard().is_empty(),
                "{name}, seed {seed}: {} of {} rows never offered",
                m.unheard().len(),
                m.feed.len()
            );
        }
    }
}

/// Would catch a row asked of a slow peer that another peer brought while it
/// waited for its turn (#1222), and a frame sent for each row where one does.
#[test]
fn a_row_that_waited_is_looked_up_again_before_it_is_asked_for() {
    let cfg = ReplicateConfig {
        max_in_flight: 4,
        ..no_passes()
    };
    let mut s = PeerSession::new(PeerRef::new("urn:peer"), cfg);
    let mut held: std::collections::HashSet<StatementId> = std::collections::HashSet::new();
    let mut lookups = 0;
    let mut wants: Vec<Vec<StatementId>> = Vec::new();
    let mut run =
        |s: &mut PeerSession, held: &std::collections::HashSet<StatementId>, first: Vec<Action>| {
            let mut q: VecDeque<Action> = first.into();
            while let Some(act) = q.pop_front() {
                match act {
                    Action::Has { statement_id } => {
                        lookups += 1;
                        let has = held.contains(&statement_id);
                        q.extend(s.on(Event::Held { statement_id, has }));
                    }
                    Action::SendClassed {
                        frame: Frame::Want { ids },
                        ..
                    } => wants.push(ids.iter().map(|i| StatementId(i.0)).collect()),
                    _ => {}
                }
            }
        };
    let a = s.on(Event::LinkUp { now_ms: 1_000 });
    run(&mut s, &held, a);
    let have = Frame::Have {
        entries: (1..=12)
            .map(|n| frame::HaveEntry {
                id: to_wire(id(n)),
                class: 2,
            })
            .collect(),
    };
    let a = s.on(Event::Frame {
        frame: &have,
        now_ms: 1_000,
    });
    run(&mut s, &held, a);
    // The peer takes its time over the first four, and rows 5 to 9 come from
    // elsewhere.
    held.extend((5..=9).map(id));
    for n in 1..=4 {
        let bytes: Arc<[u8]> = Arc::from(&[u8::try_from(n).unwrap()][..]);
        let row = Frame::Row {
            row_id: frame::RowId(id(n).0),
            statement_id: to_wire(id(n)),
            statement: bytes,
        };
        let a = s.on(Event::Frame {
            frame: &row,
            now_ms: 30_000,
        });
        run(&mut s, &held, a);
        let a = s.on(Event::Applied {
            statement_id: id(n),
            outcome: PutOutcome::Admitted,
        });
        run(&mut s, &held, a);
    }
    let asked: Vec<StatementId> = wants.iter().flatten().copied().collect();
    let expect: Vec<StatementId> = (1..=4).chain(10..=12).map(id).collect();
    assert_eq!(asked, expect, "what came meanwhile is not asked for");
    assert_eq!(
        lookups,
        12 + 8,
        "each once when named, and once at its turn"
    );
}
