//! Datagrams on the in-memory network.
//!
//! Unreliable, unordered and deterministic. Every decision (loss, delay,
//! duplicate, rate admit) is drawn at SEND time from a generator seeded per
//! direction, so no draw depends on task order. Delivery comes from a
//! per-node heap ordered by `(deliver_at, send_index)`, drained by one task
//! on tokio time; tests that start the clock paused get a run that is
//! identical for a seed. On Windows, in a test on real time, a thread drains
//! it instead: see [`run`]. Datagrams never enter the reliable queue: they can
//! overtake `Data` and each other, and `Data` order is unchanged.
//!
//! What it copies from leviculum, so tests see what the field shows: a
//! per-link `u32` sequence assigned at send, the 64-wide receive window with
//! serial arithmetic (a repeat is `replayed`, a number too far behind is
//! `late`), a node-wide datagram queue that sheds and counts when full, and
//! `TooLarge` over the path's limit.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::ops::RangeInclusive;
use std::sync::{Arc, Condvar, Mutex, Weak};

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tokio::sync::{mpsc, Notify};
use tokio::time::{Duration, Instant};

use super::super::{Datagram, DatagramError, LinkHandle};
use super::{lock, Dest, Key, Shared};

/// The default datagram payload limit: a base-MTU link's datagram MDU.
pub const BASE_DATAGRAM_MTU: usize = 427;

/// The receive window's width, as leviculum's.
const WINDOW: i32 = 64;

/// One direction's path model. The default is a clean path.
#[derive(Clone, Debug)]
pub struct DatagramModel {
    /// The largest datagram payload the path takes.
    pub mtu: usize,
    /// Delay, drawn independently per datagram, so reorder emerges.
    pub delay_ms: RangeInclusive<u64>,
    /// Loss in the good state, parts per million.
    pub loss_ppm: u32,
    /// Chance per datagram of entering a loss burst, parts per million.
    pub burst_enter_ppm: u32,
    /// Mean length of a loss burst in datagrams (every one is lost).
    pub burst_mean: u32,
    /// Chance a datagram is duplicated, parts per million.
    pub dup_ppm: u32,
    /// A capped uplink: bits per second. `None` is unlimited.
    pub rate_bps: Option<u64>,
    /// With a rate, a datagram that would wait longer than this is refused
    /// (`Congested`, not numbered).
    pub max_age_ms: u64,
    /// The queue is a router's: what would wait longer is taken, and lost.
    pub drops: bool,
    /// What each datagram costs on top of its bytes, with a rate.
    pub overhead: usize,
    /// The rate is the sender's uplink: all it sends to anybody goes one after the
    /// other through that.
    pub uplink: bool,
    /// The queue of an uplink holds so many datagrams, as a router's does: one more is
    /// taken, and lost.
    pub holds: Option<usize>,
    /// A link that runs through a third node: all of it goes over that one's uplink too,
    /// which knows nothing of it.
    pub through: Option<Dest>,
    /// The line stands still for the last `.1` ms of every `.0`. What was held up goes on
    /// after it, over an uplink one after the other as fast as that is, and else all at once.
    pub still: Option<(u64, u64)>,
    /// The receiving machine's timer wakes only every so many ms, as Windows' does
    /// every 15: a datagram is handed out at the first wake-up after it came. One
    /// that is due just after a wake-up then comes a whole wake-up behind one that
    /// was sent after it and was due just before. 0: when it came.
    pub wakes_ms: u64,
}

impl DatagramModel {
    /// When what would come `at` comes. Over an uplink it has waited there already.
    fn comes(&self, born: Instant, at: Instant) -> Instant {
        if self.uplink {
            at
        } else {
            self.goes(born, at)
        }
    }

    /// When the line that would do something `at` does it, counting from `born`.
    fn goes(&self, born: Instant, at: Instant) -> Instant {
        let Some((every, still)) = self.still else {
            return at;
        };
        let ran = u64::try_from((at - born).as_millis()).unwrap_or(0);
        if ran % every < every.saturating_sub(still) {
            return at;
        }
        // All at the same instant, and so in the order they were sent in.
        born + Duration::from_millis((ran / every + 1) * every)
    }

    /// When the receiving machine hands out what came `at`: at its next wake-up.
    fn wakes(&self, born: Instant, at: Instant) -> Instant {
        if self.wakes_ms == 0 {
            return at;
        }
        let came = u64::try_from((at - born).as_micros()).unwrap_or(0);
        let every = self.wakes_ms * 1_000;
        born + Duration::from_micros(came.div_ceil(every) * every)
    }
}

impl Default for DatagramModel {
    fn default() -> Self {
        Self {
            mtu: BASE_DATAGRAM_MTU,
            delay_ms: 0..=0,
            loss_ppm: 0,
            burst_enter_ppm: 0,
            burst_mean: 0,
            dup_ppm: 0,
            rate_bps: None,
            max_age_ms: 800,
            drops: false,
            overhead: 0,
            uplink: false,
            holds: None,
            through: None,
            still: None,
            wakes_ms: 0,
        }
    }
}

/// What a node saw of datagrams, for tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DatagramStats {
    /// Datagrams this node sent (numbered).
    pub sent: u64,
    /// Of those, lost on the path.
    pub lost: u64,
    /// Refused by the rate cap, not numbered.
    pub congested: u64,
    /// Delivered to this node's queue.
    pub delivered: u64,
    /// Arrived too far behind the window.
    pub late: u64,
    /// Arrived again.
    pub replayed: u64,
    /// Dropped because this node's datagram queue was full.
    pub shed: u64,
    /// Of those sent, handed over as sound
    /// ([`DatagramKind::Sound`](crate::mesh::link::DatagramKind)). This
    /// network orders nothing by it.
    pub sound: u64,
}

struct Pending {
    at: Instant,
    idx: u64,
    to: Key,
    seq: u32,
    bytes: Vec<u8>,
}

impl PartialEq for Pending {
    fn eq(&self, o: &Self) -> bool {
        (self.at, self.idx) == (o.at, o.idx)
    }
}
impl Eq for Pending {}
impl PartialOrd for Pending {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Pending {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        (self.at, self.idx).cmp(&(o.at, o.idx))
    }
}

/// One node's datagram side.
pub(super) struct DgNode {
    heap: Mutex<BinaryHeap<Reverse<Pending>>>,
    notify: Notify,
    /// As `notify`, for a thread ([`hand_out_from_a_thread`]).
    woken: Condvar,
    stats: Mutex<DatagramStats>,
    tx: mpsc::Sender<Datagram>,
}

impl DgNode {
    /// One more datagram this node sent was handed over as sound.
    pub(super) fn note_sound(&self) {
        lock(&self.stats).sound += 1;
    }

    pub(super) fn new(cap: usize) -> (Arc<Self>, mpsc::Receiver<Datagram>) {
        let (tx, rx) = mpsc::channel(cap.max(1));
        (
            Arc::new(Self {
                heap: Mutex::new(BinaryHeap::new()),
                notify: Notify::new(),
                woken: Condvar::new(),
                stats: Mutex::new(DatagramStats::default()),
                tx,
            }),
            rx,
        )
    }

    pub(super) fn stats(&self) -> DatagramStats {
        *lock(&self.stats)
    }

    /// There is one more datagram to hand out.
    fn wake(&self) {
        self.notify.notify_one();
        self.woken.notify_one();
    }

    /// When the next datagram is due, if there is any.
    fn next_at(&self) -> Option<Instant> {
        lock(&self.heap).peek().map(|r| r.0.at)
    }
}

struct Window {
    highest: u32,
    seen: u64,
    started: bool,
}

enum Verdict {
    Fresh,
    Late,
    Replayed,
}

impl Window {
    fn new() -> Self {
        Self {
            highest: 0,
            seen: 0,
            started: false,
        }
    }

    fn accept(&mut self, seq: u32) -> Verdict {
        if !self.started {
            *self = Self {
                highest: seq,
                seen: 1,
                started: true,
            };
            return Verdict::Fresh;
        }
        // RFC 1982 serial arithmetic.
        #[allow(clippy::cast_possible_wrap)]
        let diff = seq.wrapping_sub(self.highest) as i32;
        if diff > 0 {
            self.seen = if diff >= WINDOW { 0 } else { self.seen << diff };
            self.seen |= 1;
            self.highest = seq;
            return Verdict::Fresh;
        }
        let back = -i64::from(diff);
        if back >= i64::from(WINDOW) {
            return Verdict::Late;
        }
        let bit = 1u64 << back;
        if self.seen & bit != 0 {
            return Verdict::Replayed;
        }
        self.seen |= bit;
        Verdict::Fresh
    }
}

struct Dir {
    model: DatagramModel,
    rng: StdRng,
    bad_left: u32,
    lose_next: u64,
    tx_free: Option<Instant>,
}

/// The datagram state of a whole network.
pub(super) struct DgState {
    seed: u64,
    pub(super) queue_cap: usize,
    dirs: HashMap<(Dest, Dest), Dir>,
    next_seq: HashMap<Key, u32>,
    windows: HashMap<Key, Window>,
    send_index: u64,
    /// Each node's uplink ([`DatagramModel::uplink`]).
    uplinks: HashMap<Dest, Uplink>,
    /// What [`DatagramModel::still`] counts from.
    born: Instant,
}

/// One node's uplink: when it is free again, and when each datagram on it is through.
#[derive(Default)]
struct Uplink {
    free: Option<Instant>,
    on_it: VecDeque<Instant>,
}

impl Uplink {
    /// A datagram that takes `takes` comes at `at`: when it is through. `None`: the queue
    /// is full.
    fn queue(
        &mut self,
        at: Instant,
        takes: Duration,
        holds: Option<usize>,
        goes: impl Fn(Instant) -> Instant,
    ) -> Option<Instant> {
        while self.on_it.front().is_some_and(|t| *t <= at) {
            self.on_it.pop_front();
        }
        if holds.is_some_and(|n| self.on_it.len() >= n) {
            return None;
        }
        let done = goes(self.free.map_or(at, |f| f.max(at))) + takes;
        self.free = Some(done);
        self.on_it.push_back(done);
        Some(done)
    }
}

/// FNV-1a over the seed and both ends: a stable per-direction seed.
fn mix(seed: u64, from: &Dest, to: &Dest) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ seed;
    for b in from.iter().chain(to.iter()) {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

impl DgState {
    pub(super) fn new(seed: u64) -> Self {
        Self {
            seed,
            queue_cap: 1024,
            dirs: HashMap::new(),
            next_seq: HashMap::new(),
            windows: HashMap::new(),
            send_index: 0,
            uplinks: HashMap::new(),
            born: Instant::now(),
        }
    }

    /// A datagram of `from`'s that takes `takes`, over its uplink and then over that of
    /// the node it runs `through`: when it is through. `None`: a queue is full.
    fn over_uplinks(
        &mut self,
        from: Dest,
        m: &DatagramModel,
        now: Instant,
        takes: Duration,
    ) -> Option<Instant> {
        let born = self.born;
        let goes = |at| m.goes(born, at);
        let own = self.uplinks.entry(from).or_default();
        let at = own.queue(now, takes, m.holds, goes)?;
        let Some(over) = m.through else {
            return Some(at);
        };
        let other = self.uplinks.entry(over).or_default();
        other.queue(at, takes, m.holds, goes)
    }

    fn dir(&mut self, from: Dest, to: Dest) -> &mut Dir {
        let seed = self.seed;
        self.dirs.entry((from, to)).or_insert_with(|| Dir {
            model: DatagramModel::default(),
            rng: StdRng::seed_from_u64(mix(seed, &from, &to)),
            bad_left: 0,
            lose_next: 0,
            tx_free: None,
        })
    }

    pub(super) fn set_model(&mut self, from: Dest, to: Dest, m: DatagramModel) {
        self.dir(from, to).model = m;
    }

    /// How long a datagram handed to `node`'s uplink at `now` waits before it
    /// goes ([`DatagramModel::uplink`]). Nothing where the uplink is free.
    pub(super) fn uplink_wait(&self, node: Dest, now: Instant) -> Duration {
        self.uplinks
            .get(&node)
            .and_then(|u| u.free)
            .map_or(Duration::ZERO, |free| free.saturating_duration_since(now))
    }

    pub(super) fn lose_next(&mut self, from: Dest, to: Dest, n: u64) {
        self.dir(from, to).lose_next = n;
    }

    pub(super) fn mtu(&mut self, from: Dest, to: Dest) -> usize {
        self.dir(from, to).model.mtu
    }

    pub(super) fn forget(&mut self, k: &Key) {
        self.next_seq.remove(k);
        self.windows.remove(k);
    }
}

fn ppm(rng: &mut StdRng) -> u32 {
    rng.gen_range(0..1_000_000)
}

/// Send one datagram from endpoint `from_key` to `to_key`. Returns the
/// sequence.
pub(super) fn send(
    shared: &Shared,
    from_key: Key,
    to_key: Key,
    tx_node: &DgNode,
    rx_node: &DgNode,
    bytes: &[u8],
) -> Result<u32, DatagramError> {
    let now = Instant::now();
    let mut dg = lock(&shared.dg);
    let max = dg.mtu(from_key.0, to_key.0);
    if bytes.len() > max {
        return Err(DatagramError::TooLarge { max });
    }
    let idx = dg.send_index;
    // The rate cap: a queue-free time. A datagram that would wait too long
    // is refused before it is numbered.
    let mut base = now;
    let mut dropped = false;
    {
        let of_all = dg.uplinks.get(&from_key.0).and_then(|u| u.free);
        let d = dg.dir(from_key.0, to_key.0);
        if let Some(rate) = d.model.rate_bps.filter(|r| *r > 0) {
            let until = if d.model.uplink { of_all } else { d.tx_free };
            let free = until.map_or(now, |f| f.max(now));
            let wait = free.saturating_duration_since(now);
            dropped = wait > Duration::from_millis(d.model.max_age_ms);
            if dropped && !d.model.drops {
                drop(dg);
                lock(&tx_node.stats).congested += 1;
                return Err(DatagramError::Congested);
            }
            if !dropped {
                let bits = u64::try_from(bytes.len() + d.model.overhead)
                    .unwrap_or(u64::MAX)
                    .saturating_mul(8);
                let micros = bits.saturating_mul(1_000_000) / rate;
                let takes = Duration::from_micros(micros);
                if d.model.uplink {
                    let m = d.model.clone();
                    let done = dg.over_uplinks(from_key.0, &m, now, takes);
                    dropped = done.is_none();
                    base = done.unwrap_or(now);
                } else {
                    base = free + takes;
                    d.tx_free = Some(base);
                }
            }
        }
    }
    dg.send_index += 1;
    let seq = {
        let n = dg.next_seq.entry(from_key).or_insert(0);
        let s = *n;
        *n = n.wrapping_add(1);
        s
    };
    // Five draws, always, so a run does not depend on which branch is taken.
    let d = dg.dir(from_key.0, to_key.0);
    let m = d.model.clone();
    let enter = ppm(&mut d.rng) < m.burst_enter_ppm;
    let chance = ppm(&mut d.rng) < m.loss_ppm;
    let (lo, hi) = (
        *m.delay_ms.start(),
        *m.delay_ms.end().max(m.delay_ms.start()),
    );
    let delay = d.rng.gen_range(lo..=hi);
    let dup = ppm(&mut d.rng) < m.dup_ppm;
    let dup_delay = d.rng.gen_range(lo..=hi);
    let burst_len = d.rng.gen_range(1..=(2 * m.burst_mean).max(1));
    let lost = if d.lose_next > 0 {
        d.lose_next -= 1;
        true
    } else if d.bad_left > 0 {
        d.bad_left -= 1;
        true
    } else if enter && m.burst_mean > 0 {
        d.bad_left = burst_len.saturating_sub(1);
        true
    } else {
        chance
    } || dropped;
    let born = dg.born;
    drop(dg);
    let mut copies = Vec::new();
    if !lost {
        copies.push(delay);
        if dup {
            copies.push(dup_delay);
        }
    }
    {
        let mut h = lock(&rx_node.heap);
        for (i, ms) in copies.into_iter().enumerate() {
            h.push(Reverse(Pending {
                at: m.wakes(born, m.comes(born, base + Duration::from_millis(ms))),
                idx: idx * 2 + u64::try_from(i).unwrap_or(0),
                to: to_key,
                seq,
                bytes: bytes.to_vec(),
            }));
        }
    }
    let mut st = lock(&tx_node.stats);
    st.sent += 1;
    if lost {
        st.lost += 1;
    }
    drop(st);
    rx_node.wake();
    Ok(seq)
}

/// The delivery task of one node: wait for the earliest datagram, hand it to
/// the node's queue through the receive window.
///
/// On Windows tokio's timer wakes every 10 to 15 ms. A line that waits on it
/// hands out one datagram a whole wake-up behind another that was sent after
/// it, and that is the test's own lateness: a socket hands out what comes
/// when it comes. Seen as pictures and sounds that were asked for again
/// though they were on their way, until the share for repeats was used up
/// and one never came (14 and 31 of 600 runs of
/// `large_pictures_come_whole_over_a_line_that_loses`; none of 600 with the
/// line alone made precise). So there a thread waits, which wakes when it
/// should. Whoever wants a machine that is late sets
/// [`DatagramModel::wakes_ms`].
///
/// Only a runtime of several threads gets the thread: time can be paused in
/// a runtime of one alone, and a thread does not wait on paused time.
pub(super) async fn run(shared: Arc<Shared>, node: Arc<DgNode>) {
    let flavor = tokio::runtime::Handle::current().runtime_flavor();
    if cfg!(windows) && flavor == tokio::runtime::RuntimeFlavor::MultiThread {
        let (s, n) = (Arc::downgrade(&shared), Arc::downgrade(&node));
        std::thread::spawn(move || hand_out_from_a_thread(&s, &n));
        // The network lives as long as this task, on every system.
        std::future::pending::<()>().await;
    }
    loop {
        match node.next_at() {
            None => node.notify.notified().await,
            Some(at) => {
                tokio::select! {
                    () = tokio::time::sleep_until(at) => {}
                    () = node.notify.notified() => continue,
                }
            }
        }
        hand_out_due(&shared, &node);
    }
}

/// The longest a thread sleeps with a datagram to hand out: one that is due
/// sooner may come meanwhile.
const STEP: Duration = Duration::from_micros(500);
/// How often a thread with nothing to hand out looks whether its network is
/// still there.
const LOOKS: Duration = Duration::from_millis(100);

/// [`run`], on a thread of its own: until the node or its network is gone.
fn hand_out_from_a_thread(shared: &Weak<Shared>, node: &Weak<DgNode>) {
    while let (Some(s), Some(n)) = (shared.upgrade(), node.upgrade()) {
        hand_out_due(&s, &n);
        drop(s);
        if let Some(at) = n.next_at() {
            drop(n);
            let left = at.saturating_duration_since(Instant::now());
            std::thread::sleep(left.min(STEP));
        } else {
            let h = lock(&n.heap);
            if h.is_empty() {
                drop(n.woken.wait_timeout(h, LOOKS));
            }
        }
    }
}

/// Hand out all that is due.
fn hand_out_due(shared: &Shared, node: &DgNode) {
    let now = Instant::now();
    loop {
        let due = {
            let mut h = lock(&node.heap);
            match h.peek() {
                Some(r) if r.0.at <= now => h.pop().map(|r| r.0),
                _ => None,
            }
        };
        let Some(p) = due else { break };
        deliver(shared, node, p);
    }
}

fn deliver(shared: &Shared, node: &DgNode, p: Pending) {
    // The link may be gone.
    if !lock(&shared.state).links.contains_key(&p.to) {
        return;
    }
    let verdict = lock(&shared.dg)
        .windows
        .entry(p.to)
        .or_insert_with(Window::new)
        .accept(p.seq);
    let mut st = lock(&node.stats);
    match verdict {
        Verdict::Late => st.late += 1,
        Verdict::Replayed => st.replayed += 1,
        Verdict::Fresh => {
            let d = Datagram {
                link: LinkHandle(p.to.1),
                seq: p.seq,
                bytes: p.bytes,
            };
            if node.tx.try_send(d).is_ok() {
                st.delivered += 1;
            } else {
                st.shed += 1;
            }
        }
    }
}
