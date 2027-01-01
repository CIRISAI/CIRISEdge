//! Tests of the blob wire. Run with `-- mesh::wire::blob`.
//!
//! Two nodes, each with a real wire task, a real pacer (over the in-memory
//! egress) and the in-memory store, are joined by a pump that carries control
//! frames and the pacer's sent units from one to the other. Time is tokio's
//! paused clock.

mod hold_tests;
mod live_receipt_tests;
mod receipt_tests;
mod store_time_tests;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

use tokio::io::{AsyncReadExt, AsyncSeekExt};

use super::*;
use crate::mesh::pace::{MemEgress, PacerTask};
use crate::store_port::mem::{IdRule, MemStore};
use crate::store_port::Audience;

#[derive(Debug)]
struct TClock(Instant);

impl Clock for TClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn wall_ms(&self) -> i64 {
        i64::try_from(self.now_ms()).unwrap_or(i64::MAX)
    }
}

struct Hub {
    links: Mutex<HashMap<PeerRef, (LinkHandle, LinkFacts)>>,
    outs: Mutex<HashMap<LinkHandle, mpsc::Sender<Frame>>>,
}

impl BlobHub for Hub {
    fn link_to(&self, peer: &PeerRef) -> Option<(LinkHandle, LinkFacts)> {
        self.links.lock().unwrap().get(peer).copied()
    }
    fn out(&self, link: LinkHandle) -> Option<mpsc::Sender<Frame>> {
        self.outs.lock().unwrap().get(&link).cloned()
    }
    fn want_link(&self, _peer: &PeerRef, _room: Option<RoomRef>) {}
}

struct Node {
    peer: PeerRef,
    wire: Arc<BlobWire>,
    blobs: Blobs,
    store: Arc<MemStore>,
    hub: Arc<Hub>,
    egress: Arc<MemEgress>,
    gate: Arc<PieceGate>,
    counts: Arc<Mutex<Vec<&'static str>>>,
    /// The pacer's completion channel: a test reports a drop through it.
    done_tx: mpsc::Sender<crate::mesh::pace::PaceDone>,
    shutdown: watch::Sender<bool>,
    /// The wire's task: it ends when it is told to, and its store jobs with it.
    task: tokio::task::JoinHandle<()>,
}

impl Node {
    /// Stop the wire as a node that is stopped does: its task is told and
    /// waited for, and the store jobs it runs end with it. A test on real
    /// stores that returns without this leaves them to the end of its
    /// runtime, which cuts off whatever still asks the store.
    async fn stop(self) {
        let _ = self.shutdown.send(true);
        let _ = self.task.await;
    }

    fn count(&self, t: &str) -> usize {
        self.counts
            .lock()
            .unwrap()
            .iter()
            .filter(|x| **x == t)
            .count()
    }
}

fn peer(n: u8) -> PeerRef {
    PeerRef::new(&format!("urn:test:node:{n}"))
}

fn node(n: u8, cfg: BlobWireConfig) -> Node {
    let store = Arc::new(MemStore::new(IdRule::Sha256));
    node_over(n, cfg, store.clone(), store)
}

/// A node whose wire runs over `wire_store`. `store` is the in-memory store
/// the tests program; it is the one the wire reads unless a test passes
/// another (a real adapter) as `wire_store`, and then it is unused.
fn node_over(
    n: u8,
    cfg: BlobWireConfig,
    wire_store: Arc<dyn StorePort>,
    store: Arc<MemStore>,
) -> Node {
    node_over_quiet(n, cfg, wire_store, store, None, None)
}

/// [`node_over`] whose own name, to its wire and to the link layer, is `who`.
fn node_as(n: u8, cfg: BlobWireConfig, wire_store: Arc<dyn StorePort>, who: &PeerRef) -> Node {
    let dummy = Arc::new(MemStore::new(IdRule::Sha256));
    node_over_quiet(n, cfg, wire_store, dummy, None, Some(who))
}

/// [`node_over`] whose task parks its timer while `quiet` is true.
fn node_over_quiet(
    n: u8,
    cfg: BlobWireConfig,
    wire_store: Arc<dyn StorePort>,
    store: Arc<MemStore>,
    quiet: Option<watch::Receiver<bool>>,
    who: Option<&PeerRef>,
) -> Node {
    let egress = MemEgress::new();
    let gate = PieceGate::new();
    let (done_tx, done_rx) = mpsc::channel(256);
    let (pacer_task, pacer) = PacerTask::with_gate(
        egress.clone(),
        egress.clone(),
        Some(Arc::clone(&gate)),
        Some(done_tx.clone()),
    );
    tokio::spawn(pacer_task.run());
    let hub = Arc::new(Hub {
        links: Mutex::new(HashMap::new()),
        outs: Mutex::new(HashMap::new()),
    });
    let counts: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&counts);
    let count: CountFn = Arc::new(move |t| sink.lock().unwrap().push(t));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let me = who.cloned().unwrap_or_else(|| peer(n));
    let (wire, blobs, task) = BlobWire::new(
        cfg,
        hub.clone(),
        wire_store,
        Arc::new(TClock(Instant::now())),
        pacer,
        Arc::clone(&gate),
        done_rx,
        count,
        shutdown_rx,
        me.clone(),
    );
    let mut task = task;
    if let Some(q) = quiet {
        task.set_quiet(q);
    }
    let task = tokio::spawn(task.run());
    Node {
        peer: me,
        wire: Arc::new(wire),
        blobs,
        store,
        hub,
        egress,
        gate,
        counts,
        done_tx,
        shutdown: shutdown_tx,
        task,
    }
}

const FACTS: LinkFacts = LinkFacts {
    path_rank: 0,
    piece_max: 300,
    shaped: false,
};

struct World {
    a: Node,
    b: Node,
    stop: Arc<AtomicBool>,
    max_link_pieces: Arc<AtomicUsize>,
    max_node_pieces: Arc<AtomicUsize>,
}

struct Route {
    rx: mpsc::Receiver<Frame>,
    egress: Arc<MemEgress>,
    gate: Arc<PieceGate>,
    from_link: LinkHandle,
    to: Arc<BlobWire>,
    to_link: LinkHandle,
    from_peer: PeerRef,
    seen: usize,
    /// The piece streams of `from_peer` that `to` is reading, by want
    /// ([`arrive`]).
    open: HashMap<u32, StreamOpen>,
}

impl World {
    fn new(cfg_a: BlobWireConfig, cfg_b: BlobWireConfig) -> Self {
        Self::of(node(1, cfg_a), node(2, cfg_b))
    }

    /// Two nodes already built, joined by the pump.
    fn of(a: Node, b: Node) -> Self {
        let (la, lb) = (LinkHandle(1), LinkHandle(2));
        let (tx_a, rx_a) = mpsc::channel(256);
        let (tx_b, rx_b) = mpsc::channel(256);
        a.hub
            .links
            .lock()
            .unwrap()
            .insert(b.peer.clone(), (la, FACTS));
        b.hub
            .links
            .lock()
            .unwrap()
            .insert(a.peer.clone(), (lb, FACTS));
        a.hub.outs.lock().unwrap().insert(la, tx_a);
        b.hub.outs.lock().unwrap().insert(lb, tx_b);
        a.wire.link_up(la, b.peer.clone(), FACTS);
        b.wire.link_up(lb, a.peer.clone(), FACTS);
        let stop = Arc::new(AtomicBool::new(false));
        let max_link = Arc::new(AtomicUsize::new(0));
        let max_node = Arc::new(AtomicUsize::new(0));
        let mut routes = vec![
            Route {
                rx: rx_a,
                egress: a.egress.clone(),
                gate: a.gate.clone(),
                from_link: la,
                to: b.wire.clone(),
                to_link: lb,
                from_peer: a.peer.clone(),
                seen: 0,
                open: HashMap::new(),
            },
            Route {
                rx: rx_b,
                egress: b.egress.clone(),
                gate: b.gate.clone(),
                from_link: lb,
                to: a.wire.clone(),
                to_link: la,
                from_peer: b.peer.clone(),
                seen: 0,
                open: HashMap::new(),
            },
        ];
        let (s, ml, mn) = (stop.clone(), max_link.clone(), max_node.clone());
        tokio::spawn(async move {
            while !s.load(Ordering::Relaxed) {
                for r in &mut routes {
                    while let Ok(f) = r.rx.try_recv() {
                        if let Frame::Blob(bf) = f {
                            r.to.on_frame(r.to_link, Some(r.from_peer.clone()), bf);
                        }
                    }
                    let sent = r.egress.sent_since(r.seen);
                    for (_, q) in &sent {
                        if q.link == r.from_link {
                            if let Some(Frame::Blob(bf)) = unit_frame(q) {
                                r.to.on_frame(r.to_link, Some(r.from_peer.clone()), bf);
                            }
                        }
                    }
                    r.seen += sent.len();
                    r.egress.release_all();
                    ml.fetch_max(r.gate.outstanding_on(r.from_link), Ordering::Relaxed);
                    mn.fetch_max(r.gate.outstanding(), Ordering::Relaxed);
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });
        Self {
            a,
            b,
            stop,
            max_link_pieces: max_link,
            max_node_pieces: max_node,
        }
    }
}

impl Drop for World {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn data(n: usize, len: usize) -> Vec<Arc<[u8]>> {
    (0..n)
        .map(|i| {
            let mut v: Vec<u8> = (0..len)
                .map(|j| u8::try_from((j * 7 + i * 13) % 251).unwrap_or(0))
                .collect();
            for (k, b) in u32::try_from(i)
                .unwrap_or(0)
                .to_be_bytes()
                .iter()
                .enumerate()
            {
                v[k] = *b;
            }
            Arc::from(v)
        })
        .collect()
}

fn row(n: u8) -> RowId {
    RowId([n; 32])
}

async fn pass(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

/// Seed row `r` at both nodes: the holder A has the bytes, B has the plan and
/// names A as the holder.
fn seed(w: &World, r: RowId, chunks: &[Arc<[u8]>]) -> Vec<BlobId> {
    w.a.store.set_blob_row(r, chunks, Audience::Everyone, true);
    let ids = w.b.store.set_blob_row(r, chunks, Audience::Everyone, false);
    w.b.store
        .set_holders(r, Holders::Peers(vec![w.a.peer.clone()]));
    ids
}

async fn within<T>(secs: u64, f: impl Future<Output = T>) -> Option<T> {
    tokio::time::timeout(Duration::from_secs(secs), f)
        .await
        .ok()
}

/// The whole path, B pulls from A: the bytes land in B's store unchanged,
/// pieces ride the pacer as `Class::Blob` under the gate's bound, and the
/// gate is empty at the end. Catches a piece that bypasses the gate, a pacer
/// class mix-up, and a transfer that does not complete.
#[tokio::test(start_paused = true)]
async fn a_pull_between_two_nodes_lands_the_bytes_unchanged_through_the_pacer_as_blob_pieces() {
    let w = World::new(BlobWireConfig::default(), BlobWireConfig::default());
    let chunks = data(5, 1_000);
    let ids = seed(&w, row(1), &chunks);
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    let end = within(60, pull.done())
        .await
        .expect("the pull ended in time");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    let mut held = w.b.store.held_blobs();
    held.sort();
    let mut want = ids.clone();
    want.sort();
    assert_eq!(held, want);
    for (id, c) in ids.iter().zip(&chunks) {
        let got = w.b.store.get_blob(id).await.unwrap().unwrap();
        assert_eq!(&*got, &**c, "bytes unchanged");
    }
    let sent = w.a.egress.sent();
    assert!(!sent.is_empty());
    assert!(sent
        .iter()
        .all(|(_, q)| q.class == Class::Blob && q.ticket.is_some()));
    assert!(w.max_link_pieces.load(Ordering::Relaxed) <= 8, "8 per link");
    assert!(
        w.max_node_pieces.load(Ordering::Relaxed) <= 32,
        "32 per node"
    );
    pass(100).await;
    assert_eq!(w.a.gate.outstanding(), 0, "every ticket came back");
}

/// B.8, end to end: a holder that withdrew the row misses every want, and the
/// pull PARKS on "no holder"; it never ends. `OnlyOwnStoreEndsPull`.
#[tokio::test(start_paused = true)]
async fn a_withdrawn_row_is_missed_and_the_pull_parks_it_does_not_end() {
    let w = World::new(BlobWireConfig::default(), BlobWireConfig::default());
    let chunks = data(4, 800);
    seed(&w, row(1), &chunks);
    w.a.store.withdraw_blob_row(row(1));
    let mut pull = w.b.blobs.pull(row(1), None).await.expect("started");
    let mut events = pull.events().expect("events");
    let mut parked = false;
    for _ in 0..500 {
        if let Ok(ev) = tokio::time::timeout(Duration::from_millis(50), events.recv()).await {
            if matches!(
                ev,
                Some(PullEvent::Parked(crate::blob::pull::ParkCause::NoHolder))
            ) {
                parked = true;
                break;
            }
        }
    }
    assert!(parked, "the pull parked on no holder");
    assert!(
        within(300, pull.done()).await.is_none(),
        "five minutes later it is still waiting, not ended"
    );
}

/// The only end: this node's own store says No.
#[tokio::test(start_paused = true)]
async fn a_pull_ends_when_its_own_store_says_no() {
    let w = World::new(BlobWireConfig::default(), BlobWireConfig::default());
    let chunks = data(2, 500);
    seed(&w, row(1), &chunks);
    w.b.store
        .set_plan_hook(row(1), Some(PlanStep::No(RefusalName::new("withdrawn"))));
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    let end = within(30, pull.done()).await.expect("ended");
    assert_eq!(end, PullEnd::Refused(RefusalName::new("withdrawn")));
    assert!(w.a.egress.sent().is_empty(), "no byte moved");
}

/// The real adapter answers `Unavailable` to every blob verb today. The
/// handle reports a NAMED WAIT, not a failure, and the pull finishes when the
/// store answers again.
#[tokio::test(start_paused = true)]
async fn an_unavailable_store_is_a_named_wait_and_the_pull_finishes_when_it_answers() {
    let w = World::new(BlobWireConfig::default(), BlobWireConfig::default());
    let chunks = data(3, 700);
    seed(&w, row(1), &chunks);
    w.b.store.set_blob_unavailable(true);
    let mut pull = w.b.blobs.pull(row(1), None).await.expect("started");
    let mut events = pull.events().expect("events");
    let named = WaitKind::Other(Arc::from(STORE_UNAVAILABLE));
    let mut seen = false;
    for _ in 0..200 {
        if let Ok(Some(PullEvent::Parked(crate::blob::pull::ParkCause::Waiting(k)))) =
            tokio::time::timeout(Duration::from_millis(50), events.recv()).await
        {
            seen = k == named;
            break;
        }
    }
    assert!(seen, "the wait is named {STORE_UNAVAILABLE}");
    assert!(w.b.count(STORE_WAIT) >= 1);
    w.b.store.set_blob_unavailable(false);
    w.b.wire.store_changed();
    let end = within(60, pull.done()).await.expect("finished");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
}

/// A row the store says is owed is pulled with no host call: the scan on the
/// store's mark starts it.
#[tokio::test(start_paused = true)]
async fn a_row_the_store_lists_as_owed_is_pulled_with_no_host_call() {
    // The owed scan runs at most once per interval; the link-up's scan has
    // just run, so the interval is short here.
    let w = World::new(
        BlobWireConfig::default(),
        BlobWireConfig {
            owed_scan_every_ms: 100,
            ..BlobWireConfig::default()
        },
    );
    let chunks = data(3, 600);
    let ids = seed(&w, row(1), &chunks);
    w.b.store.set_owed(row(1), true);
    w.b.wire.store_changed();
    for _ in 0..400 {
        if w.b.store.held_blobs().len() == ids.len() {
            break;
        }
        pass(10).await;
    }
    assert_eq!(
        w.b.store.held_blobs().len(),
        ids.len(),
        "the owed row was pulled"
    );
}

/// The store's mark moves on every admitted row, replicated ones included. A
/// parked pull's holder question is asked a bounded number of times however
/// many rows come, and the last change is read too. Catches one store question
/// per row for every parked pull.
#[tokio::test(start_paused = true)]
async fn a_burst_of_store_changes_is_read_a_bounded_number_of_times() {
    let b = node(2, BlobWireConfig::default());
    b.store.set_holders_unavailable(true);
    b.store
        .set_blob_row(row(1), &data(1, 60_000), Audience::Everyone, false);
    let _pull = b.blobs.pull(row(1), None).await.expect("started");
    pass(1_000).await;
    let before = b.count(CANDIDATE_SCAN);
    assert!(before >= 1, "the pull asked who holds the file");
    for _ in 0..1_000 {
        b.wire.store_changed();
        pass(5).await;
    }
    let asked = b.count(CANDIDATE_SCAN) - before;
    assert!(
        (5..=15).contains(&asked),
        "{asked} asks for 1,000 rows in 5 s"
    );
}

/// 1,000 changes that matter to no file, then one row that does, then
/// silence: the file is fetched within the owed scan's interval and one gap.
/// Nothing else would start it. Catches a bound that drops the last change
/// instead of reading it late.
#[tokio::test(start_paused = true)]
async fn the_last_change_after_a_burst_is_acted_on_within_the_interval() {
    const EVERY: u64 = 2_000;
    let w = World::new(
        BlobWireConfig::default(),
        BlobWireConfig {
            owed_scan_every_ms: EVERY,
            ..BlobWireConfig::default()
        },
    );
    for _ in 0..1_000 {
        w.b.wire.store_changed();
        pass(5).await;
    }
    let ids = seed(&w, row(1), &data(3, 600));
    w.b.store.set_owed(row(1), true);
    w.b.wire.store_changed();
    let t0 = tokio::time::Instant::now();
    while w.b.store.held_blobs().len() < ids.len() {
        assert!(
            t0.elapsed() < Duration::from_millis(EVERY + 1_000),
            "{} of {} held {} ms after the last change",
            w.b.store.held_blobs().len(),
            ids.len(),
            t0.elapsed().as_millis()
        );
        pass(10).await;
    }
}

/// The canonical's case: a node that holds no file and is owed none admits
/// 200 rows a second for a minute. Its blob plane asks the store no more than
/// a fixed number of times, and nothing at all once the rows stop. Catches a
/// plane whose reads grow with the rows other people write.
#[tokio::test(start_paused = true)]
async fn a_node_with_no_files_reads_a_fixed_amount_however_many_rows_it_admits() {
    let n = node(9, BlobWireConfig::default());
    pass(60_000).await;
    let start = n.store.asks();
    for _ in 0..12_000 {
        n.wire.store_changed();
        pass(5).await;
    }
    let busy = n.store.asks() - start;
    assert!(
        (1..=10).contains(&busy),
        "{busy} store asks in a minute of 12,000 rows"
    );
    // The change still owed a read is read; after that, nothing is.
    pass(60_000).await;
    let idle = n.store.asks();
    pass(600_000).await;
    assert_eq!(n.store.asks() - idle, 0, "store asks with no change");
}

/// Frames on a shaped link carry no blobs; frames on an unattributed link are
/// dropped; both are counted, neither closes anything.
#[tokio::test(start_paused = true)]
async fn blob_frames_on_a_shaped_or_unattributed_link_are_dropped_and_counted() {
    let n = node(7, BlobWireConfig::default());
    let shaped = LinkFacts {
        shaped: true,
        ..FACTS
    };
    n.wire.link_up(LinkHandle(5), peer(9), shaped);
    pass(5).await;
    let f = BlobFrame::Cancel { tags: vec![1] };
    n.wire.on_frame(LinkHandle(5), Some(peer(9)), f.clone());
    n.wire.on_frame(LinkHandle(5), None, f.clone());
    n.wire.on_frame(LinkHandle(99), Some(peer(9)), f);
    pass(5).await;
    assert_eq!(n.count(ON_SHAPED_LINK), 1);
    assert_eq!(n.count(UNATTRIBUTED), 1);
    assert_eq!(n.count(LINK_UNKNOWN), 1);
}

/// A flood of frames sheds at the inbox and counts; it never blocks the
/// caller. Catches a demux that waits for the wire.
#[tokio::test(start_paused = true)]
async fn a_flood_of_frames_sheds_at_the_inbox_and_never_blocks_the_caller() {
    let cfg = BlobWireConfig {
        inbox: 4,
        ..BlobWireConfig::default()
    };
    let n = node(7, cfg);
    n.wire.link_up(LinkHandle(5), peer(9), FACTS);
    for i in 0..200u32 {
        n.wire.on_frame(
            LinkHandle(5),
            Some(peer(9)),
            BlobFrame::Cancel { tags: vec![i] },
        );
    }
    assert!(n.count(IN_SHED) > 0, "frames were shed");
    pass(50).await;
}

/// Pieces from streams take three quarters of the inbox and wait for a place
/// there; the rest stays for the frames that are shed when it is full. Would
/// catch: streams that fill the whole inbox, so that a want, a miss or a
/// cancel that comes meanwhile is shed, however many chunks are asked for at
/// once.
#[tokio::test(start_paused = true)]
async fn pieces_from_streams_leave_room_in_the_inbox_for_frames() {
    let cfg = BlobWireConfig {
        inbox: 8,
        ..BlobWireConfig::default()
    };
    // The wire with its task not run: nothing is taken out of the inbox.
    let egress = MemEgress::new();
    let gate = PieceGate::new();
    let (done_tx, done_rx) = mpsc::channel(4);
    let (_pacer_task, pacer) = PacerTask::with_gate(
        egress.clone(),
        egress,
        Some(Arc::clone(&gate)),
        Some(done_tx),
    );
    let hub = Arc::new(Hub {
        links: Mutex::new(HashMap::new()),
        outs: Mutex::new(HashMap::new()),
    });
    let counts: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&counts);
    let count: CountFn = Arc::new(move |t| sink.lock().unwrap().push(t));
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let (wire, _blobs, _task) = BlobWire::new(
        cfg,
        hub,
        Arc::new(MemStore::new(IdRule::Sha256)),
        Arc::new(TClock(Instant::now())),
        pacer,
        gate,
        done_rx,
        count,
        shutdown_rx,
        peer(7),
    );
    let shed = || {
        counts
            .lock()
            .unwrap()
            .iter()
            .filter(|t| **t == IN_SHED)
            .count()
    };
    let piece = |i: u32| wire.on_stream_piece(LinkHandle(5), peer(9), 1, i * 4, 400, vec![0; 4]);
    for i in 0..6 {
        assert!(piece(i).await, "six of the eight places are for pieces");
    }
    let seventh = tokio::time::timeout(Duration::from_secs(1), piece(6)).await;
    assert!(seventh.is_err(), "the seventh waits for a place");
    for i in 0..2 {
        wire.on_frame(
            LinkHandle(5),
            Some(peer(9)),
            BlobFrame::Cancel { tags: vec![i] },
        );
    }
    assert_eq!(shed(), 0, "two frames still fit");
    wire.on_frame(
        LinkHandle(5),
        Some(peer(9)),
        BlobFrame::Cancel { tags: vec![9] },
    );
    assert_eq!(shed(), 1, "and only then is one shed");
}

/// B-T7. A reader that yields the declared count publishes, holding one chunk
/// at a time; one that yields fewer or more publishes nothing by name and
/// leaves nothing stored.
#[tokio::test(start_paused = true)]
async fn a_reader_that_does_not_yield_its_declared_length_publishes_nothing_by_name() {
    let n = node(1, BlobWireConfig::default());
    let bytes: Vec<u8> = (0..600_000u32)
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    let p = n
        .blobs
        .publish(b"ctx".to_vec(), 600_000, &bytes[..])
        .await
        .expect("published");
    assert_eq!(p.plain_len, 600_000);
    assert_eq!(n.store.held_blobs().len(), 3, "256 KiB, 256 KiB, the rest");
    let held = n.store.held_blobs();
    // Fewer.
    let e = n
        .blobs
        .publish(b"ctx".to_vec(), 700_000, &bytes[..])
        .await
        .unwrap_err();
    assert!(matches!(
        e,
        PublishError::DeclaredLengthMismatch {
            declared: 700_000,
            read: 600_000
        }
    ));
    // More.
    let e = n
        .blobs
        .publish(b"ctx".to_vec(), 500_000, &bytes[..])
        .await
        .unwrap_err();
    assert!(matches!(
        e,
        PublishError::DeclaredLengthMismatch {
            declared: 500_000,
            read: 500_001
        }
    ));
    assert_eq!(n.store.open_writers(), 0, "every writer was aborted");
    assert_eq!(n.store.held_blobs(), held, "nothing more is stored");
}

/// Storage pressure DEFERS: publish waits it out and finishes; a pressure that
/// does not clear fails `Busy`, never `Refused`. An unavailable store is the
/// store's named error.
#[tokio::test(start_paused = true)]
async fn publish_waits_out_a_deferral_and_reports_busy_not_refused_when_it_never_clears() {
    let cfg = BlobWireConfig {
        publish_defer_ms: 3_000,
        ..BlobWireConfig::default()
    };
    let n = node(1, cfg);
    let bytes = vec![7u8; 1_000];
    n.store.set_blob_pressure(true);
    let blobs = n.blobs.clone();
    let b2 = bytes.clone();
    let h = tokio::spawn(async move { blobs.publish(b"c".to_vec(), 1_000, &b2[..]).await });
    pass(1_000).await;
    n.store.set_blob_pressure(false);
    let p = h
        .await
        .unwrap()
        .expect("published once the pressure cleared");
    assert_eq!(p.plain_len, 1_000);
    // Never clears.
    n.store.set_blob_pressure(true);
    let e = n
        .blobs
        .publish(b"c".to_vec(), 1_000, &bytes[..])
        .await
        .unwrap_err();
    assert!(matches!(e, PublishError::Busy), "{e:?}");
    n.store.set_blob_pressure(false);
    n.store.set_blob_unavailable(true);
    let e = n
        .blobs
        .publish(b"c".to_vec(), 1_000, &bytes[..])
        .await
        .unwrap_err();
    assert!(
        matches!(e, PublishError::Store(PortError::Unavailable(_))),
        "{e:?}"
    );
}

/// The reader: a whole read, a seek from the start, a seek from the end.
#[tokio::test(start_paused = true)]
async fn the_reader_reads_seeks_from_the_start_and_from_the_end() {
    let n = node(1, BlobWireConfig::default());
    let chunks = data(3, 1_000);
    n.store
        .set_blob_row(row(1), &chunks, Audience::Everyone, true);
    let all: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();
    let mut r = n.blobs.own_reader(row(1));
    let mut got = Vec::new();
    r.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, all);
    let at = r.seek(std::io::SeekFrom::Start(1_500)).await.unwrap();
    assert_eq!(at, 1_500);
    let mut ten = [0u8; 10];
    r.read_exact(&mut ten).await.unwrap();
    assert_eq!(&ten[..], &all[1_500..1_510]);
    let at = r.seek(std::io::SeekFrom::End(-5)).await.unwrap();
    assert_eq!(at, 2_995);
    let mut tail = Vec::new();
    r.read_to_end(&mut tail).await.unwrap();
    assert_eq!(tail, &all[2_995..]);
    assert!(r.seek(std::io::SeekFrom::Current(-10_000)).await.is_err());
}

/// B-T7. A range read of a file not pulled yet moves its chunks to the front,
/// waits on the pull, and returns exactly the bytes asked.
#[tokio::test(start_paused = true)]
async fn a_range_read_of_a_file_not_yet_pulled_starts_the_pull_and_returns_exactly_the_bytes_asked()
{
    let w = World::new(BlobWireConfig::default(), BlobWireConfig::default());
    let chunks = data(4, 1_000);
    seed(&w, row(1), &chunks);
    let all: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();
    let mut r = w.b.blobs.own_reader(row(1));
    r.seek(std::io::SeekFrom::Start(2_500)).await.unwrap();
    let mut buf = [0u8; 100];
    within(60, r.read_exact(&mut buf))
        .await
        .expect("the read finished")
        .unwrap();
    assert_eq!(&buf[..], &all[2_500..2_600]);
}

/// A pull of a row already pulling joins it: one pull, two handles, both end.
#[tokio::test(start_paused = true)]
async fn a_pull_of_a_row_already_pulling_joins_it() {
    let w = World::new(BlobWireConfig::default(), BlobWireConfig::default());
    let chunks = data(3, 900);
    seed(&w, row(1), &chunks);
    let p1 = w.b.blobs.pull(row(1), None).await.unwrap();
    let p2 = w.b.blobs.pull(row(1), None).await.unwrap();
    let e1 = within(60, p1.done()).await.unwrap();
    let e2 = within(60, p2.done()).await.unwrap();
    assert!(matches!(e1, PullEnd::Complete { .. }));
    assert_eq!(e1, e2);
}

/// Cancelling a pull ends its handle `Cancelled` and moves no more bytes.
#[tokio::test(start_paused = true)]
async fn a_cancelled_pull_ends_cancelled() {
    let w = World::new(BlobWireConfig::default(), BlobWireConfig::default());
    let chunks = data(2, 500);
    seed(&w, row(1), &chunks);
    // No link reaches the holder: the pull waits, and is cancelled.
    w.b.hub.links.lock().unwrap().clear();
    w.b.wire.link_down(LinkHandle(2), w.a.peer.clone());
    let pull = w.b.blobs.pull(row(1), None).await.unwrap();
    pass(50).await;
    let end = pull.end.clone();
    pull.cancel();
    pass(50).await;
    assert_eq!(*end.borrow(), Some(PullEnd::Cancelled));
}

// ---- a pull with no holder list from the store ---------------------------

/// Join `x` and `y` with an attributed link (handles `hx` at x, `hy` at y)
/// and pump their frames. Returns how many frames reached x and y.
#[allow(clippy::similar_names)] // x and y are the two ends
fn connect(
    x: &Node,
    y: &Node,
    handles: (u64, u64),
    stop: &Arc<AtomicBool>,
) -> (Arc<AtomicUsize>, Arc<AtomicUsize>) {
    connect_told(x, y, handles, stop, Arc::new(|_, _, _| true))
}

/// Is told each blob frame a pump carries (from whom, to whom, the frame) and
/// says whether it arrives.
type Told = Arc<dyn Fn(&PeerRef, &PeerRef, &BlobFrame) -> bool + Send + Sync>;

/// [`connect`] whose frames are told to `told` as they cross.
fn connect_told(
    x: &Node,
    y: &Node,
    handles: (u64, u64),
    stop: &Arc<AtomicBool>,
    told: Told,
) -> (Arc<AtomicUsize>, Arc<AtomicUsize>) {
    connect_how(x, y, handles, stop, told, false)
}

/// [`connect_told`] between two nodes that read streams: a piece is handed
/// over as a stream of the link hands it over, waiting for room at the
/// receiver, and the puller is told so. Every other frame crosses as before.
fn connect_streams_told(
    x: &Node,
    y: &Node,
    handles: (u64, u64),
    stop: &Arc<AtomicBool>,
    told: Told,
) -> (Arc<AtomicUsize>, Arc<AtomicUsize>) {
    connect_how(x, y, handles, stop, told, true)
}

/// A frame of the pump arrives: a piece on a stream when `streams`.
///
/// The far end is told what a node's reader tells it (`read_pieces`): the
/// stream of a want is open from its first piece until its last, or until a
/// piece is refused. Without that the puller takes every quiet want for one
/// whose answer is not on its way, and no test over this line sees what it
/// does with one that is.
///
/// One thing a node's reader hears and this line does not: a holder that
/// ends a stream half way with nothing lost on the line. Its want stays
/// open here until the line is gone; the puller leaves such a want alone for
/// two quiet waits and no longer.
async fn arrive(r: &mut Route, bf: BlobFrame, streams: bool) {
    match bf {
        BlobFrame::Piece {
            tag,
            offset,
            total,
            bytes,
        } if streams => {
            let (link, from) = (r.to_link, r.from_peer.clone());
            if !r.open.contains_key(&tag) {
                r.open.insert(tag, r.to.stream_open(&from, tag));
            }
            let end = u64::from(offset) + bytes.len() as u64;
            let took =
                r.to.on_stream_piece(link, from, tag, offset, total, bytes.to_vec())
                    .await;
            if !took || end >= u64::from(total) {
                r.open.remove(&tag);
            }
        }
        bf => r.to.on_frame(r.to_link, Some(r.from_peer.clone()), bf),
    }
}

/// A frame the line lost. A stream that loses a piece is cut there: its
/// reader hears the end, and what crosses of the want afterwards is a stream
/// of its own.
fn lost(r: &mut Route, bf: &BlobFrame, streams: bool) {
    if let (BlobFrame::Piece { tag, .. }, true) = (bf, streams) {
        r.open.remove(tag);
    }
}

fn connect_how(
    x: &Node,
    y: &Node,
    (hx, hy): (u64, u64),
    stop: &Arc<AtomicBool>,
    told: Told,
    streams: bool,
) -> (Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let (px, py) = (x.peer.clone(), y.peer.clone());
    let (lx, ly) = (LinkHandle(hx), LinkHandle(hy));
    let (tx_x, rx_x) = mpsc::channel(256);
    let (tx_y, rx_y) = mpsc::channel(256);
    x.hub
        .links
        .lock()
        .unwrap()
        .insert(y.peer.clone(), (lx, FACTS));
    y.hub
        .links
        .lock()
        .unwrap()
        .insert(x.peer.clone(), (ly, FACTS));
    x.hub.outs.lock().unwrap().insert(lx, tx_x);
    y.hub.outs.lock().unwrap().insert(ly, tx_y);
    x.wire.link_up(lx, y.peer.clone(), FACTS);
    y.wire.link_up(ly, x.peer.clone(), FACTS);
    let held_x = Arc::new(AtomicUsize::new(0));
    let held_y = Arc::new(AtomicUsize::new(0));
    let mut routes = vec![
        (
            Route {
                rx: rx_x,
                egress: x.egress.clone(),
                gate: x.gate.clone(),
                from_link: lx,
                to: y.wire.clone(),
                to_link: ly,
                from_peer: x.peer.clone(),
                seen: 0,
                open: HashMap::new(),
            },
            held_y.clone(),
        ),
        (
            Route {
                rx: rx_y,
                egress: y.egress.clone(),
                gate: y.gate.clone(),
                from_link: ly,
                to: x.wire.clone(),
                to_link: lx,
                from_peer: y.peer.clone(),
                seen: 0,
                open: HashMap::new(),
            },
            held_x.clone(),
        ),
    ];
    let s = stop.clone();
    tokio::spawn(async move {
        while !s.load(Ordering::Relaxed) {
            for (r, n) in &mut routes {
                while let Ok(f) = r.rx.try_recv() {
                    if let Frame::Blob(bf) = f {
                        n.fetch_add(1, Ordering::Relaxed);
                        let to = if r.from_peer == px { &py } else { &px };
                        if told(&r.from_peer, to, &bf) {
                            arrive(r, bf, streams).await;
                        } else {
                            lost(r, &bf, streams);
                        }
                    }
                }
                let sent = r.egress.sent_since(r.seen);
                for (_, q) in &sent {
                    if q.link == r.from_link {
                        if let Some(Frame::Blob(bf)) = unit_frame(q) {
                            n.fetch_add(1, Ordering::Relaxed);
                            let to = if r.from_peer == px { &py } else { &px };
                            if told(&r.from_peer, to, &bf) {
                                arrive(r, bf, streams).await;
                            } else {
                                lost(r, &bf, streams);
                            }
                        }
                    }
                }
                r.seen += sent.len();
                r.egress.release_all();
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    });
    (held_x, held_y)
}

/// Three nodes: the puller B (2), A (1) and C (3). B's store knows the row,
/// lists no holder (`holders_of` is `Unavailable`, as the real store's is),
/// and its audience for the row is `members`.
#[allow(clippy::type_complexity)] // a test fixture handing back its parts
fn trio(
    members: &[u8],
) -> (
    Node,
    Node,
    Node,
    Vec<Arc<[u8]>>,
    Vec<BlobId>,
    Arc<AtomicBool>,
) {
    let (a, b, c) = (
        node(1, BlobWireConfig::default()),
        node(2, BlobWireConfig::default()),
        node(3, BlobWireConfig::default()),
    );
    let chunks = data(3, 900);
    let aud = Audience::Keys(members.iter().map(|n| peer(*n)).collect());
    let ids = b.store.set_blob_row(row(1), &chunks, aud.clone(), false);
    a.store.set_blob_row(row(1), &chunks, aud.clone(), false);
    c.store.set_blob_row(row(1), &chunks, aud, false);
    b.store.set_holders_unavailable(true);
    (a, b, c, chunks, ids, Arc::new(AtomicBool::new(false)))
}

fn hold(n: &Node, chunks: &[Arc<[u8]>], members: &[u8]) {
    let aud = Audience::Keys(members.iter().map(|m| peer(*m)).collect());
    n.store.set_blob_row(row(1), chunks, aud, true);
}

/// The store lists no holder and answers `Unavailable`: B pulls over its
/// attributed link to A, the row's audience says A may have it, and a third
/// linked peer the store says No for is never sent a frame.
#[tokio::test(start_paused = true)]
async fn a_pull_with_no_holder_list_finds_the_linked_peer_the_audience_allows() {
    let (a, b, c, chunks, ids, stop) = trio(&[1, 2]);
    hold(&a, &chunks, &[1, 2]);
    let (_ba, to_a) = connect(&b, &a, (10, 20), &stop);
    let (_bc, to_c) = connect(&b, &c, (11, 30), &stop);
    let pull = b.blobs.pull(row(1), None).await.expect("started");
    let end = within(60, pull.done()).await.expect("ended in time");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    let mut held = b.store.held_blobs();
    held.sort();
    let mut want = ids.clone();
    want.sort();
    assert_eq!(held, want);
    assert!(to_a.load(Ordering::Relaxed) > 0, "A was asked");
    assert_eq!(
        to_c.load(Ordering::Relaxed),
        0,
        "a peer outside the row's audience was sent nothing"
    );
    assert!(b.count(CANDIDATE_SCAN) >= 1);
    stop.store(true, Ordering::Relaxed);
}

/// A candidate that does not hold the bytes answers a Miss and the pull moves
/// on: it parks, and finishes when a holder links up.
#[tokio::test(start_paused = true)]
async fn a_candidate_that_misses_is_passed_over_and_the_pull_moves_to_the_next() {
    let (a, b, c, chunks, ids, stop) = trio(&[1, 2, 3]);
    hold(&c, &chunks, &[1, 2, 3]);
    let (_ba, to_a) = connect(&b, &a, (10, 20), &stop);
    let mut pull = b.blobs.pull(row(1), None).await.expect("started");
    let mut events = pull.events().expect("events");
    let mut parked = false;
    let mut log = Vec::new();
    for _ in 0..400 {
        if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(50), events.recv()).await {
            log.push(format!("{ev:?}"));
            if matches!(
                ev,
                PullEvent::Parked(crate::blob::pull::ParkCause::NoHolder)
            ) {
                parked = true;
                break;
            }
        }
    }
    assert!(parked, "A missed and the pull parked on no holder: {log:?}");
    assert!(to_a.load(Ordering::Relaxed) > 0, "A was asked and missed");
    let (_bc, to_c) = connect(&b, &c, (11, 30), &stop);
    let end = within(120, pull.done()).await.expect("ended");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    assert!(to_c.load(Ordering::Relaxed) > 0);
    for (id, ch) in ids.iter().zip(&chunks) {
        assert_eq!(&*b.store.get_blob(id).await.unwrap().unwrap(), &**ch);
    }
    stop.store(true, Ordering::Relaxed);
}

/// No linked peer is in the audience: the pull waits by the named token, asks
/// the outsider nothing, and finishes when a holder links up.
#[tokio::test(start_paused = true)]
async fn a_pull_with_no_candidate_waits_by_the_named_token_until_a_holder_links_up() {
    let (a, b, c, chunks, _ids, stop) = trio(&[1, 2]);
    hold(&a, &chunks, &[1, 2]);
    let (_bc, to_c) = connect(&b, &c, (11, 30), &stop);
    let mut pull = b.blobs.pull(row(1), None).await.expect("started");
    let mut events = pull.events().expect("events");
    let named = WaitKind::Other(Arc::from(NO_CANDIDATE));
    let mut seen = false;
    for _ in 0..400 {
        if let Ok(Some(PullEvent::Parked(crate::blob::pull::ParkCause::Waiting(k)))) =
            tokio::time::timeout(Duration::from_millis(50), events.recv()).await
        {
            seen = k == named;
            break;
        }
    }
    assert!(seen, "the wait is named {NO_CANDIDATE}");
    pass(30_000).await;
    assert!(b.store.held_blobs().is_empty(), "it waits, nothing moved");
    assert_eq!(to_c.load(Ordering::Relaxed), 0, "the outsider is not asked");
    let (_ba, _to_a) = connect(&b, &a, (10, 20), &stop);
    let end = within(120, pull.done()).await.expect("ended");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    stop.store(true, Ordering::Relaxed);
}

/// The store lists the file's holders and lists nobody: that is its answer.
/// A, linked, in the row's audience and holding the bytes, has no receipt the
/// store reads, so it is not asked and no question of the audience is put to
/// the store, however often the store's mark moves. When the store lists A,
/// the pull is fetched from it. Catches a search for candidates on an empty
/// list: every node did one every two seconds for each file nobody holds.
#[tokio::test(start_paused = true)]
async fn a_store_that_lists_no_holder_is_believed() {
    let (a, b, _c, chunks, ids, stop) = trio(&[1, 2]);
    hold(&a, &chunks, &[1, 2]);
    b.store.set_holders_unavailable(false);
    b.store.set_holders(row(1), Holders::Peers(Vec::new()));
    let (_to_b, to_a) = connect(&b, &a, (10, 20), &stop);
    let mut pull = b.blobs.pull(row(1), None).await.expect("started");
    let mut events = pull.events().expect("events");
    for _ in 0..100 {
        b.wire.store_changed();
        pass(100).await;
    }
    let mut log = Vec::new();
    while let Ok(ev) = events.try_recv() {
        log.push(ev);
    }
    assert!(
        log.iter()
            .any(|e| matches!(e, PullEvent::Parked(crate::blob::pull::ParkCause::NoHolder))),
        "the pull waits for a holder: {log:?}"
    );
    assert!(
        b.count(HOLDERS_NONE) >= 1,
        "the store's empty list was read"
    );
    assert_eq!(b.count(CANDIDATE_SCAN), 0, "nobody was searched for");
    assert_eq!(to_a.load(Ordering::Relaxed), 0, "A was sent nothing");
    assert!(b.store.held_blobs().is_empty());
    // The store lists A: its receipt came.
    b.store.set_holders(row(1), Holders::Peers(vec![peer(1)]));
    b.wire.store_changed();
    let end = within(60, pull.done()).await.expect("ended in time");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    let mut held = b.store.held_blobs();
    held.sort();
    let mut want = ids.clone();
    want.sort();
    assert_eq!(held, want);
    assert_eq!(b.count(CANDIDATE_SCAN), 0, "the store's list ruled");
    stop.store(true, Ordering::Relaxed);
}

#[test]
fn only_the_peers_the_store_puts_in_the_audience_are_candidates() {
    let yes = MayServe::Yes { stored_len: 1 };
    let held_not = MayServe::Waiting(WaitKind::Other(Arc::from(MAY_SERVE_NOT_HELD)));
    let other_wait = MayServe::Waiting(WaitKind::Other(Arc::from("x")));
    let no = MayServe::No(RefusalName::new("n"));
    let got = holders_of_answers(&[
        (peer(1), yes),
        (peer(2), held_not),
        (peer(3), other_wait),
        (peer(4), no),
        (peer(5), MayServe::Defer { retry_after_ms: 5 }),
    ]);
    assert_eq!(got, Holders::Peers(vec![peer(1), peer(2)]));
    assert_eq!(
        holders_of_answers(&[]),
        Holders::Waiting(WaitKind::Other(Arc::from(NO_CANDIDATE)))
    );
}

// ---- the same, on two REAL persist adapters ------------------------------

/// Two real engines, A holding an inline public file row and its bytes, B
/// holding the row (replicated through the adapter's own `apply`) and not the
/// bytes. B's `holders_of` is the real adapter's: it lists nobody, for the one
/// holder is B's own key, which a list leaves out. B pulls over an attributed
/// in-memory link; its store ends up holding the bytes.
///
/// Both engines are opened on the SAME key (one member on two devices), so the
/// peer string each store is asked about is the member the room's audience
/// allows. The room founding and the file row reach B through `apply`.
#[tokio::test]
async fn a_pull_on_two_real_adapters_with_no_holder_list_lands_the_bytes() {
    use crate::store_port::persist::live_blobs::{adopt_bytes, file_row_in, room_fixture};
    use crate::store_port::persist::live_tests::open_composite_pub;
    let r = room_fixture(0xb9).await;
    // Over 16 KiB: a smaller file has no blob (its bytes ride in its row).
    let bytes: Vec<u8> = (0..20_000u32)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let (_st, frow) = file_row_in(&r, &bytes).await;
    adopt_bytes(&r.live.store, &frow, &bytes).await;
    let id = BlobId(<sha2::Sha256 as sha2::Digest>::digest(&bytes).into());
    // A holds the bytes, so it signs its own `here`; the receipt travels with
    // the rows, and B takes a blob only from a sender whose `here` it holds.
    let crate::store_port::OwnReceipt::Draft(draft) = r
        .live
        .store
        .own_blob_receipt(&frow, &id, crate::store_port::ReceiptState::Here)
        .await
        .expect("a draft")
    else {
        panic!("a public room's receipt is the node key's");
    };
    let receipt = r
        .live
        .store
        .sign_blob_receipt(&draft)
        .await
        .expect("signed");
    r.live.store.put(receipt, None).await.expect("put");

    // B: a second engine on the same key; A's statements reach it by `apply`.
    let (b_live, _) = open_composite_pub(0xb9).await;
    let me = PeerRef::new(&r.pen.iss);
    let mut pending = Vec::new();
    let mut cur = None;
    loop {
        let page = r.live.store.since(cur, 500).await.unwrap();
        for it in &page.items {
            let st = r.live.store.get(&it.statement_id).await.unwrap().unwrap();
            pending.push((it.row_id, st.bytes));
        }
        cur = page.items.last().map(|i| i.cursor);
        if !page.more {
            break;
        }
    }
    for _ in 0..3 {
        for (rid, st) in &pending {
            let _ = b_live.store.apply(&me, st.clone(), *rid).await;
        }
    }
    assert_eq!(
        b_live.store.has_blobs(&frow, &[id]).await.unwrap(),
        vec![false],
        "B does not hold the bytes"
    );
    // A and B are one key: the store lists no holder but this node itself,
    // which it leaves out. A peer linked under the node's own key is the one
    // candidate an empty list leaves, so the pull finds A.
    assert_eq!(
        b_live.store.holders_of(&frow).await.unwrap(),
        Holders::Peers(Vec::new()),
        "the real store lists no other holder"
    );

    let a_store: Arc<dyn StorePort> = Arc::new(r.live.store);
    let b_store: Arc<dyn StorePort> = Arc::new(b_live.store);
    // Each node, and the link layer for each end, names itself as the member
    // both stores know.
    let a = node_as(1, BlobWireConfig::default(), a_store, &me);
    let b = node_as(2, BlobWireConfig::default(), b_store.clone(), &me);
    let stop = Arc::new(AtomicBool::new(false));
    let (_to_a, to_b) = connect(&a, &b, (10, 20), &stop);
    let pull = b.blobs.pull(frow, None).await.expect("started");
    let end = within(60, pull.done()).await.expect("ended in time");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    assert_eq!(b_store.has_blobs(&frow, &[id]).await.unwrap(), vec![true]);
    assert_eq!(&*b_store.get_blob(&id).await.unwrap().unwrap(), &bytes[..]);
    assert!(to_b.load(Ordering::Relaxed) > 0);
    assert!(
        b.count(CANDIDATE_SCAN) >= 1,
        "its own key was the candidate"
    );
    stop.store(true, Ordering::Relaxed);
}

// ---- a file-tree manifest row on three REAL adapters (CIRISEdge#1128) ----

/// Run `body` in a child process of this test binary that runs the test
/// `name` alone, with Verify's test-anchor mode on in that child's
/// environment only. The tree world needs persist's fixture genesis, whose
/// custody evidence chains to the MOCK attestation root, which Verify trusts
/// only while `CIRIS_TESTING_MODE=true`. A lib test must not set that
/// variable: every test in this process reads it (CIRISPersist#738).
fn in_test_anchor_child<F, Fut>(name: &str, body: F)
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = ()>,
{
    in_test_anchor_child_of(module_path!(), name, body);
}

/// [`in_test_anchor_child`] for a test `name` of another `module`
/// (`module_path!()` there).
pub(crate) fn in_test_anchor_child_of<F, Fut>(module: &str, name: &str, body: F)
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = ()>,
{
    const CHILD: &str = "CIRIS_EDGE_TREE_WITNESS_CHILD";
    if std::env::var_os(CHILD).is_some() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(body());
        return;
    }
    let path = format!("{module}::{name}");
    let path = path
        .split_once("::")
        .map_or(path.as_str(), |(_, rest)| rest);
    let out = std::process::Command::new(std::env::current_exe().expect("the test binary"))
        .args([path, "--exact", "--include-ignored", "--nocapture"])
        .args(["--test-threads=1"])
        .env("CIRIS_TESTING_MODE", "true")
        .env(CHILD, "1")
        .output()
        .expect("the child runs");
    let stdout = String::from_utf8_lossy(&out.stdout);
    print!("{stdout}");
    eprint!("{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success(), "the witness failed in its child");
    assert!(
        stdout.contains("1 passed"),
        "the child ran the witness itself, not nothing"
    );
}

/// CIRISEdge#1128, the store's half: a file-tree manifest row on three REAL
/// persist adapters (persist 63). A signed the row and keeps its manifest
/// blob; B and C hold the row and not the blob. Every read the wire's
/// pull makes is answered: `holders_of` lists A, which signed that it holds the
/// blob when it stored it (persist 63.4; it listed nobody before), B's
/// `blob_plan` is `Ready` at the manifest digest (it answered `bytes_in_row`
/// for a manifest of at most 16 KiB before), and B's `may_serve_blob` puts
/// both linked peers in the row's audience. A node holding the row and not
/// the bytes answers `Waiting(blob_not_held)`, and again after its tree cache
/// is evicted.
#[test]
fn a_tree_manifest_row_is_planned_and_served_as_its_blob_on_real_adapters() {
    in_test_anchor_child(
        "a_tree_manifest_row_is_planned_and_served_as_its_blob_on_real_adapters",
        tree_row_store_witness,
    );
}

async fn tree_row_store_witness() {
    use crate::store_port::persist::live_tree::{evict_tree_cache, presented_as_file, tree_world};
    let w = Box::pin(tree_world(
        0x5a,
        &["bin/agent", "lib/agent.so", "share/agent.dat"],
    ))
    .await;
    let id = BlobId(w.hash);
    let size = u64::try_from(w.blob.len()).unwrap();
    assert!(
        size <= crate::store_port::plane::SHAPED_FILE_MAX,
        "a small manifest"
    );
    let (pa, pb, pc) = (
        PeerRef::new(&w.a.key),
        PeerRef::new(&w.b.key),
        PeerRef::new(&w.c.key),
    );
    let not_held = MayServe::Waiting(WaitKind::Other(Arc::from(MAY_SERVE_NOT_HELD)));
    let head = PlanStep::Ready(crate::store_port::PlanHead {
        root: id,
        chunks: 1,
        plain_len: size,
        stored_len: size,
    });
    for (n, s) in [("B", &w.b.store), ("C", &w.c.store)] {
        assert!(presented_as_file(s, &w.row).await, "{n}: a file row");
        assert_eq!(s.blob_plan(&w.row).await.unwrap(), head, "{n}'s plan");
        assert_eq!(
            s.holders_of(&w.row).await.unwrap(),
            Holders::Peers(vec![pa.clone()]),
            "{n}: the one that signed for the bytes"
        );
        assert_eq!(
            s.has_blobs(&w.row, &[id]).await.unwrap(),
            vec![false],
            "{n}"
        );
    }
    // The candidate scan's question, put to B's store: both linked peers are
    // in the row's audience (B holds no bytes, so the answer is the wait).
    assert_eq!(
        w.b.store.may_serve_blob(&pa, &w.row, &id).await.unwrap(),
        not_held
    );
    assert_eq!(
        w.b.store.may_serve_blob(&pc, &w.row, &id).await.unwrap(),
        not_held
    );
    // The holder's and the empty node's serve answers.
    assert_eq!(
        w.a.store.may_serve_blob(&pb, &w.row, &id).await.unwrap(),
        MayServe::Yes {
            stored_len: u32::try_from(size).unwrap()
        },
        "A holds the bytes"
    );
    assert_eq!(
        w.c.store.may_serve_blob(&pb, &w.row, &id).await.unwrap(),
        not_held,
        "C holds the row, not the bytes"
    );
    // B adopts the bytes through the port, then evicts its tree cache: the
    // row is still planned, and its serve answer is the wait again.
    let got =
        w.b.store
            .adopt_blobs(
                &w.row,
                &[AdoptItem {
                    id,
                    bytes: Arc::from(&w.blob[..]),
                    from: pa.clone(),
                }],
            )
            .await
            .unwrap();
    assert_eq!(got, vec![AdoptOutcome::Admitted]);
    assert_eq!(
        &*w.b.store.get_blob(&id).await.unwrap().unwrap(),
        &w.blob[..]
    );
    assert!(matches!(
        w.b.store.may_serve_blob(&pc, &w.row, &id).await.unwrap(),
        MayServe::Yes { .. }
    ));
    assert_eq!(evict_tree_cache(&w.b.store, 0).await, vec![w.hash]);
    assert_eq!(
        w.b.store.has_blobs(&w.row, &[id]).await.unwrap(),
        vec![false]
    );
    assert_eq!(
        w.b.store.may_serve_blob(&pc, &w.row, &id).await.unwrap(),
        not_held,
        "evicted: the row is held, the bytes are not"
    );
    assert_eq!(w.b.store.blob_plan(&w.row).await.unwrap(), head);
    // The author's own blob is kept by an evict.
    assert!(evict_tree_cache(&w.a.store, 0).await.is_empty());
    assert_eq!(
        w.a.store.has_blobs(&w.row, &[id]).await.unwrap(),
        vec![true]
    );
}

/// CIRISEdge#1128, the wire's half: B pulls the tree row. The holders its
/// store lists are the two that signed a `here` for it, A and C. C, linked
/// first and having evicted the bytes since, is asked and misses; the pull
/// parks; A links up and the bytes land in B's store.
///
/// Persist 63.1 reads a tree row as the file row it is planned as, in both
/// receipt gates and in `custody:ack`. Before it, B's `may_receive_blob` and
/// A's `may_offer_blob` both answered `bytes_in_row` and the pull was refused
/// before any want was sent. No blob moves without its sender's receipt
/// (CC 3.1.3.3), and a receipted holder is a listed one, so the linked-peer
/// candidate scan has nothing to add here: it is never reached.
#[test]
fn a_tree_manifest_row_is_pulled_from_its_receipted_holders_on_real_adapters() {
    in_test_anchor_child(
        "a_tree_manifest_row_is_pulled_from_its_receipted_holders_on_real_adapters",
        tree_row_pull_witness,
    );
}

/// C once held the tree row's bytes and said so, then evicted them: B holds
/// C's `here`, so the receipt gate lets B ask C, and C will miss. B's store
/// then lists the two that signed a `here`, A and C.
async fn c_receipted_then_evicted(w: &crate::store_port::persist::live_tree::TreeWorld) {
    use crate::store_port::persist::live_tree::{evict_tree_cache, hand, tree_here};
    let id = BlobId(w.hash);
    let (pa, pc) = (PeerRef::new(&w.a.key), PeerRef::new(&w.c.key));
    let got =
        w.c.store
            .adopt_blobs(
                &w.row,
                &[AdoptItem {
                    id,
                    bytes: Arc::from(&w.blob[..]),
                    from: pa.clone(),
                }],
            )
            .await
            .unwrap();
    assert_eq!(got, vec![AdoptOutcome::Admitted]);
    let c_here = tree_here(&w.c.store, &w.row, &id)
        .await
        .expect("C signs its own here for the tree row's blob");
    let handed = hand(&w.b.store, &c_here).await;
    let link = BlobLink {
        shaped: false,
        whole_size: u64::try_from(w.blob.len()).unwrap(),
    };
    assert_eq!(
        w.b.store
            .may_receive_blob(&pc, &w.row, &id, &link)
            .await
            .unwrap(),
        BlobVerdict::Go,
        "B holds C's `here` ({handed})"
    );
    assert_eq!(evict_tree_cache(&w.c.store, 0).await, vec![w.hash]);
    let Ok(Holders::Peers(mut listed)) = w.b.store.holders_of(&w.row).await else {
        panic!("B's store lists the tree row's holders");
    };
    listed.sort_unstable_by(|x, y| x.0.cmp(&y.0));
    let mut signed = vec![pa, pc];
    signed.sort_unstable_by(|x, y| x.0.cmp(&y.0));
    assert_eq!(listed, signed, "the two that signed a `here`");
}

async fn tree_row_pull_witness() {
    use crate::store_port::persist::live_tree::{hand, tree_here, tree_world};
    let w = Box::pin(tree_world(
        0x5b,
        &["bin/agent", "lib/agent.so", "share/agent.dat"],
    ))
    .await;
    let id = BlobId(w.hash);
    let (pa, pb, pc) = (
        PeerRef::new(&w.a.key),
        PeerRef::new(&w.b.key),
        PeerRef::new(&w.c.key),
    );
    // A's own `here`, held by B and C (the receipt gate's source).
    let here = tree_here(&w.a.store, &w.row, &id)
        .await
        .expect("A signs its own here for the tree row's blob");
    hand(&w.b.store, &here).await;
    hand(&w.c.store, &here).await;
    c_receipted_then_evicted(&w).await;

    let a_store: Arc<dyn StorePort> = Arc::new(w.a.store);
    let b_store: Arc<dyn StorePort> = Arc::new(w.b.store);
    let c_store: Arc<dyn StorePort> = Arc::new(w.c.store);
    let dummy = || Arc::new(MemStore::new(IdRule::Sha256));
    let node_a = rename(
        node_over(1, BlobWireConfig::default(), a_store, dummy()),
        &pa,
    );
    let node_b = rename(
        node_over(2, BlobWireConfig::default(), b_store.clone(), dummy()),
        &pb,
    );
    let node_c = rename(
        node_over(3, BlobWireConfig::default(), c_store, dummy()),
        &pc,
    );
    let stop = Arc::new(AtomicBool::new(false));
    let no_candidate = |l: &[PullEvent]| {
        l.iter().any(|e| {
            matches!(
                e,
                PullEvent::Parked(crate::blob::pull::ParkCause::Waiting(WaitKind::Other(t)))
                    if &**t == NO_CANDIDATE
            )
        })
    };
    // C first: asked, misses, and the pull parks on no holder.
    let (_from_c, to_c) = connect(&node_b, &node_c, (11, 30), &stop);
    let mut pull = node_b.blobs.pull(w.row, None).await.expect("started");
    let mut events = pull.events().expect("events");
    let mut log = Vec::new();
    for _ in 0..400 {
        if let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(50), events.recv()).await {
            let parked = matches!(
                ev,
                PullEvent::Parked(crate::blob::pull::ParkCause::NoHolder)
            );
            log.push(ev);
            if parked {
                break;
            }
        }
    }
    assert!(
        matches!(
            log.last(),
            Some(PullEvent::Parked(crate::blob::pull::ParkCause::NoHolder))
        ),
        "C missed and the pull parked on no holder: {log:?}"
    );
    assert!(to_c.load(Ordering::Relaxed) > 0, "C was asked");
    // A links up: the pull completes from A.
    let (_from_a, to_a) = connect(&node_b, &node_a, (10, 20), &stop);
    let end = within(60, pull.done()).await.expect("ended in time");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    while let Ok(ev) = events.try_recv() {
        log.push(ev);
    }
    assert!(to_a.load(Ordering::Relaxed) > 0, "A was asked");
    assert_eq!(b_store.has_blobs(&w.row, &[id]).await.unwrap(), vec![true]);
    assert_eq!(&*b_store.get_blob(&id).await.unwrap().unwrap(), &w.blob[..]);
    assert_eq!(
        node_b.count(CANDIDATE_SCAN),
        0,
        "the receipts named the holders"
    );
    assert!(!no_candidate(&log), "no scan found nobody: {log:?}");
    stop.store(true, Ordering::Relaxed);
}

/// The node's link-layer name, set to `who`.
fn rename(mut n: Node, who: &PeerRef) -> Node {
    n.peer = who.clone();
    n
}

// ---- the candidate scan keeps finding a peer that is there ----------------

/// A peer holds more than one link (identity, scoped, call). The newest one
/// closes while the older stays up: the peer is still linked, and the pull
/// finds it. Before: closing the newest dropped the peer from the driver's
/// table and from the pull book, though the older link carried frames.
#[tokio::test(start_paused = true)]
async fn closing_a_peers_newest_link_leaves_the_peer_linked_by_the_older_one() {
    let (a, b, _c, chunks, ids, stop) = trio(&[1, 2]);
    hold(&a, &chunks, &[1, 2]);
    let (_x1, to_a) = connect(&b, &a, (10, 20), &stop);
    let (_x2, _to_a2) = connect(&b, &a, (12, 22), &stop);
    b.wire.link_down(LinkHandle(12), a.peer.clone());
    a.wire.link_down(LinkHandle(22), b.peer.clone());
    pass(100).await;
    let pull = b.blobs.pull(row(1), None).await.expect("started");
    let end = within(120, pull.done()).await.expect("ended in time");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    let mut held = b.store.held_blobs();
    held.sort();
    let mut want = ids.clone();
    want.sort();
    assert_eq!(held, want);
    assert!(to_a.load(Ordering::Relaxed) > 0);
    stop.store(true, Ordering::Relaxed);
}

/// REGRESSION GUARD, not a reproduction of the live cause (which is unproven).
/// The duplicate-link race: the two ends close different links. A has already
/// dropped link 22 (its loser) while B still believes in it and sends its want
/// there; B hears of the close later. Nothing is lost silently: A names what it
/// could not do with the want, and once B learns, the pull moves to the
/// survivor and completes.
#[tokio::test(start_paused = true)]
async fn a_duplicate_link_closed_at_one_end_first_loses_nothing_silently() {
    let (a, b, _c, chunks, ids, stop) = trio(&[1, 2]);
    hold(&a, &chunks, &[1, 2]);
    let (_x1, _to_a) = connect(&b, &a, (10, 20), &stop);
    let (_x2, _to_a2) = connect(&b, &a, (12, 22), &stop);
    a.wire.link_down(LinkHandle(22), b.peer.clone());
    pass(100).await;
    let pull = b.blobs.pull(row(1), None).await.expect("started");
    pass(3_000).await;
    assert!(
        a.count(LINK_UNKNOWN) >= 1,
        "A said nothing about the want it could not serve"
    );
    // B hears of the close.
    b.wire.link_down(LinkHandle(12), a.peer.clone());
    let end = within(120, pull.done()).await.expect("ended in time");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    let mut held = b.store.held_blobs();
    held.sort();
    let mut want = ids.clone();
    want.sort();
    assert_eq!(held, want);
    stop.store(true, Ordering::Relaxed);
}

/// The fold class, new link wins: B's wants went out on link 10 and are in
/// flight (the holder never sees them: the frames on link 10 are lost, as
/// those on a closing link are); a newer link 12 to the same peer comes up and
/// takes over; the fold then closes link 10. Would catch the wants stranded on
/// the dead link until the silence rule (`piece_silence_ms`, 10 s): they are
/// released and asked again on link 12 when link 10 closes, so the pull ends
/// well inside one silence window, counted by name.
#[tokio::test(start_paused = true)]
async fn wants_in_flight_on_a_link_folded_away_are_asked_again_on_the_survivor_at_once() {
    let (a, b, _c, chunks, ids, stop) = trio(&[1, 2]);
    hold(&a, &chunks, &[1, 2]);
    // Link 10: B to A, but nothing B sends on it arrives.
    let old = LinkHandle(10);
    let (lost_tx, _lost_rx) = mpsc::channel(256);
    b.hub
        .links
        .lock()
        .unwrap()
        .insert(a.peer.clone(), (old, FACTS));
    b.hub.outs.lock().unwrap().insert(old, lost_tx);
    b.wire.link_up(old, a.peer.clone(), FACTS);
    pass(100).await;
    let pull = b.blobs.pull(row(1), None).await.expect("started");
    pass(500).await;
    assert!(b.store.held_blobs().is_empty(), "the wants are in flight");
    // Link 12 comes up and takes over; the fold closes link 10.
    let (_x, to_a) = connect(&b, &a, (12, 22), &stop);
    pass(10).await;
    b.wire.link_down(old, a.peer.clone());
    let end = within(3, pull.done())
        .await
        .expect("asked again at once, not after the silence rule");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    let mut held = b.store.held_blobs();
    held.sort();
    let mut want = ids.clone();
    want.sort();
    assert_eq!(held, want);
    assert!(to_a.load(Ordering::Relaxed) > 0);
    assert_eq!(b.count(REWANT_LINK_FOLDED), 1);
    stop.store(true, Ordering::Relaxed);
}

/// A piece the pacer did not send is counted by name, whatever the reason.
/// Before: a dropped piece was taken for a sent one with no count at all.
#[tokio::test(start_paused = true)]
async fn a_piece_the_pacer_drops_is_counted_by_name() {
    let a = node(1, BlobWireConfig::default());
    a.done_tx
        .send(crate::mesh::pace::PaceDone::Dropped {
            ticket: 77,
            why: crate::mesh::pace::PACE_STALE,
        })
        .await
        .expect("sent");
    pass(100).await;
    assert_eq!(a.count(PIECE_DROPPED), 1);
    a.done_tx
        .send(crate::mesh::pace::PaceDone::Sent { ticket: 78 })
        .await
        .expect("sent");
    pass(100).await;
    assert_eq!(a.count(PIECE_DROPPED), 1, "a sent piece is not a drop");
}

/// The first scan's answer for the peer is a wait that is not "in the
/// audience"; later the store's answer changes with no link and no store
/// wake. The pull's own retry finds the peer: the scan repeats at least every
/// `holder_rescan_max_ms`. Before: the wait between scans doubled to five
/// minutes.
#[tokio::test(start_paused = true)]
async fn a_scan_that_found_nobody_asks_again_on_the_pulls_own_tick() {
    let (a, b, _c, chunks, ids, stop) = trio(&[1, 2]);
    hold(&a, &chunks, &[1, 2]);
    b.store.set_serve_hook(
        row(1),
        Some(MayServe::Waiting(WaitKind::Other(Arc::from("not_yet")))),
    );
    let (_ba, _to_a) = connect(&b, &a, (10, 20), &stop);
    let pull = b.blobs.pull(row(1), None).await.expect("started");
    pass(100_000).await;
    assert!(b.store.held_blobs().is_empty(), "nobody is a candidate yet");
    b.store.set_serve_hook(row(1), None);
    let end = within(15, pull.done()).await;
    let end = end.expect("the next scan finds the peer within the rescan bound");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    assert_eq!(b.store.held_blobs().len(), ids.len());
    assert!(b.count(CANDIDATE_WAIT) >= 1, "the waits were counted");
    assert!(b.count(CANDIDATE_YES) >= 1, "and then the peer");
    stop.store(true, Ordering::Relaxed);
}

/// Two pulls in a row from the same peer, each with no holder list.
#[tokio::test(start_paused = true)]
async fn two_pulls_in_a_row_from_the_same_peer_both_complete() {
    let (a, b, _c, chunks, _ids, stop) = trio(&[1, 2]);
    hold(&a, &chunks, &[1, 2]);
    let more = data(2, 700);
    let aud = Audience::Keys([peer(1), peer(2)].into_iter().collect());
    a.store.set_blob_row(row(2), &more, aud.clone(), true);
    b.store.set_blob_row(row(2), &more, aud, false);
    let (_ba, _to_a) = connect(&b, &a, (10, 20), &stop);
    for r in [row(1), row(2)] {
        let pull = b.blobs.pull(r, None).await.expect("started");
        let end = within(120, pull.done()).await.expect("ended in time");
        assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    }
    assert_eq!(b.store.held_blobs().len(), 5);
    stop.store(true, Ordering::Relaxed);
}

/// The exact answer the real adapter gives for a peer in the audience when
/// the bytes are not held here.
#[test]
fn the_real_adapters_not_held_wait_is_a_candidate() {
    let real = MayServe::Waiting(WaitKind::Other(Arc::from("blob_not_held")));
    assert_eq!(
        holders_of_answers(&[(peer(1), real)]),
        Holders::Peers(vec![peer(1)])
    );
}

// ---------------------------------------------------------------- the receipt gates

use crate::store_port::{BlobVerdict, BlobWait, ReceiptState};

/// One blob over the in-row bound (16,385 bytes), so it is a blob.
const BIG: usize = 16_385;

/// Two nodes whose stores answer the gates as the Kernel's do and plan a file
/// of at most 16 KiB as `bytes_in_row`, as the real adapter does.
fn gated_world() -> World {
    let w = World::new(BlobWireConfig::default(), BlobWireConfig::default());
    for n in [&w.a, &w.b] {
        n.store.set_blob_gates(true);
        n.store.set_in_row_plans(true);
    }
    w
}

/// B holds A's `here` for `id`, as if the receipt row had reached it.
async fn b_holds_a_receipt(w: &World, id: &BlobId) {
    let st = MemStore::receipt_statement(id, ReceiptState::Here);
    let _ = w.b.store.apply(&w.a.peer, st, row(0xee)).await;
    assert!(w.b.store.sender_receipt_held(&w.a.peer, id));
}

/// The sender's gate waits on the node's own receipt: the node signs its own
/// `here`, the asker is told to come back, and the bytes move once the
/// receipt is held. Catches an offer that goes before the receipt, and a wait
/// that is read as a refusal.
#[tokio::test(start_paused = true)]
async fn an_offer_waits_for_the_nodes_own_receipt() {
    let w = gated_world();
    let chunks = data(1, BIG);
    let ids = seed(&w, row(1), &chunks);
    b_holds_a_receipt(&w, &ids[0]).await;
    assert!(
        !w.a.store.own_receipt_held(&ids[0]),
        "A has signed nothing yet"
    );
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    let end = within(120, pull.done()).await.expect("ended in time");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    assert!(
        w.a.count(GATE_WAITED) >= 1,
        "the first offer waited: {:?}",
        w.a.counts.lock().unwrap()
    );
    assert_eq!(
        w.a.store.receipts_signed(),
        vec![(ids[0], ReceiptState::Here)],
        "A signed its own here"
    );
    assert!(w.a.store.own_receipt_held(&ids[0]), "and put it");
    assert!(w.a.count(GATE_GO) >= 1, "then the offer went");
    assert_eq!(w.a.count(RECEIPT_HERE_SIGNED), 1);
    assert_eq!(w.b.store.held_blobs(), ids);
}

/// The receiver's gate: a sender whose `here` it does not hold is refused by
/// name, nothing is asked of it and nothing is held. Catches a pull that
/// sends a want to a holder with no receipt.
#[tokio::test(start_paused = true)]
async fn a_pull_from_a_sender_without_a_receipt_is_pending_then_expires_by_name() {
    let w = gated_world();
    let chunks = data(1, BIG);
    seed(&w, row(1), &chunks);
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    pass(500).await;
    assert_eq!(*pull.end.borrow(), None, "pending, not ended");
    assert_eq!(w.b.count(RECEIPT_PENDING), 1);
    assert!(w.b.store.held_blobs().is_empty(), "nothing is held");
    assert!(w.a.egress.sent().is_empty(), "no byte moved");
    // No store activity at all: the deadline's own timer ends it.
    pass(RECEIPT_PENDING_DEADLINE_MS + 1_000).await;
    let end = within(60, pull.done()).await.expect("ended");
    assert_eq!(end, PullEnd::Refused(RefusalName::new("sender_no_receipt")));
    assert_eq!(w.b.count(RECEIPT_EXPIRED), 1);
    assert_eq!(w.a.store.offer_asks(), 0, "no want was even sent");
}

/// A pull begun before the sender's receipt completes once it arrives; the
/// bytes were never asked for, so none were kept meanwhile.
#[tokio::test(start_paused = true)]
async fn a_pull_started_before_the_receipt_completes_when_it_arrives() {
    let w = gated_world();
    let chunks = data(1, BIG);
    let ids = seed(&w, row(1), &chunks);
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    pass(2_000).await;
    assert!(w.b.store.held_blobs().is_empty(), "no byte kept meanwhile");
    assert!(w.a.egress.sent().is_empty());
    b_holds_a_receipt(&w, &ids[0]).await;
    w.b.wire.store_changed();
    let end = within(120, pull.done()).await.expect("ended");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    assert!(w.b.count(RECEIPT_REASKED) >= 1);
    assert_eq!(w.b.count(RECEIPT_EXPIRED), 0);
}

/// The receipt lands while the receive gate's ask is still out: the answer
/// that comes back was computed before it landed, so it says pending, and the
/// store's mark moved while the ask was out. The mark is the event that wakes
/// a pending pull; it must not be lost to the ask in flight, and no timer
/// stands in for it.
#[tokio::test(start_paused = true)]
async fn a_receipt_that_lands_while_the_gate_ask_is_out_still_wakes_the_pull() {
    let w = gated_world();
    let chunks = data(1, BIG);
    let ids = seed(&w, row(1), &chunks);
    w.b.store.hold_receive_answers();
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    // The ask has been computed (no receipt yet: pending) and is held.
    pass(100).await;
    assert_eq!(w.b.store.receive_asks(), 1);
    // The receipt lands and the mark moves while the answer is out.
    b_holds_a_receipt(&w, &ids[0]).await;
    w.b.wire.store_changed();
    pass(100).await;
    w.b.store.release_receive_answers();
    // No further event follows. The answer that came back was stale, so the
    // want is asked again at once, not on some later wake.
    pass(100).await;
    assert!(
        w.b.store.receive_asks() >= 2,
        "the stale answer was not asked again: {} asks",
        w.b.store.receive_asks()
    );
    let end = within(30, pull.done()).await.expect("ended");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    assert_eq!(w.b.count(RECEIPT_EXPIRED), 0);
}

/// A blob nothing asked for is refused by name before the pull and again
/// when the bytes arrive; the second refusal holds nothing.
#[tokio::test(start_paused = true)]
async fn an_unsolicited_blob_is_refused_by_name() {
    // Before the pull.
    let w = gated_world();
    let chunks = data(1, BIG);
    let ids = seed(&w, row(1), &chunks);
    w.b.store.set_receive_script(
        ids[0],
        Some(vec![BlobVerdict::Refuse(RefusalName::new(
            "unsolicited_blob",
        ))]),
    );
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    let end = within(60, pull.done()).await.expect("ended");
    assert_eq!(end, PullEnd::Refused(RefusalName::new("unsolicited_blob")));
    assert!(w.a.egress.sent().is_empty());
    assert_eq!(w.b.count(REFUSED_UNSOLICITED), 1);

    // When the bytes arrive: the want went (go), the bytes came, the second
    // ask refuses, and the store was never handed them.
    let w = gated_world();
    let ids = seed(&w, row(1), &chunks);
    b_holds_a_receipt(&w, &ids[0]).await;
    w.a.store
        .set_offer_script(ids[0], Some(vec![BlobVerdict::Go]));
    w.b.store.set_receive_script(
        ids[0],
        Some(vec![
            BlobVerdict::Go,
            BlobVerdict::Refuse(RefusalName::new("unsolicited_blob")),
        ]),
    );
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    let end = within(60, pull.done()).await.expect("ended");
    assert_eq!(end, PullEnd::Refused(RefusalName::new("unsolicited_blob")));
    assert!(!w.a.egress.sent().is_empty(), "the bytes did come");
    assert!(
        w.b.store.receive_asks() >= 2,
        "asked before and when they arrived"
    );
    assert!(w.b.store.held_blobs().is_empty(), "and nothing was held");
    assert!(
        w.b.store.receipts_signed().is_empty(),
        "so no receipt either"
    );
}

/// After the bytes verify the node signs its own `here` and puts it; in a
/// private room the room key signs, which edge does not hold, so the host is
/// told. Catches a transfer that leaves the receiver unable to offer in turn.
#[tokio::test(start_paused = true)]
async fn a_received_blob_is_followed_by_a_signed_here_receipt() {
    let w = gated_world();
    let chunks = data(1, BIG);
    let ids = seed(&w, row(1), &chunks);
    b_holds_a_receipt(&w, &ids[0]).await;
    let puts_before = w.b.store.counters().puts;
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    let end = within(120, pull.done()).await.expect("ended");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    pass(200).await;
    assert_eq!(
        w.b.store.receipts_signed(),
        vec![(ids[0], ReceiptState::Here)]
    );
    assert!(w.b.store.own_receipt_held(&ids[0]), "the receipt was put");
    assert_eq!(w.b.store.counters().puts, puts_before + 1);
    assert_eq!(w.b.count(RECEIPT_HERE_SIGNED), 1);
    assert_eq!(w.b.count(RECEIPT_TO_HOST), 0);

    // A private room's file: the host is told and nothing is signed here.
    let w = gated_world();
    let ids = seed(&w, row(2), &chunks);
    w.b.store.set_private_file(row(2));
    b_holds_a_receipt(&w, &ids[0]).await;
    let mut events = w.b.blobs.events().expect("the host's events");
    let pull = w.b.blobs.pull(row(2), None).await.expect("started");
    let end = within(120, pull.done()).await.expect("ended");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    let ev = within(10, events.recv())
        .await
        .expect("an event")
        .expect("open");
    assert_eq!(
        ev,
        BlobEvent::ReceiptToSign {
            row: row(2),
            sha: ids[0],
            state: ReceiptState::Here
        }
    );
    assert!(w.b.store.receipts_signed().is_empty());
    assert_eq!(w.b.count(RECEIPT_TO_HOST), 1);
    assert_eq!(w.b.count(RECEIPT_HERE_SIGNED), 0);
}

/// A blob whose bytes are cut (a held withdrawal) or evicted is followed by
/// the node's `none`, so it stops offering what it no longer holds.
#[tokio::test(start_paused = true)]
async fn a_cut_blob_is_followed_by_a_none_receipt() {
    for evict in [false, true] {
        let w = gated_world();
        let chunks = data(1, BIG);
        let ids = seed(&w, row(1), &chunks);
        b_holds_a_receipt(&w, &ids[0]).await;
        let pull = w.b.blobs.pull(row(1), None).await.expect("started");
        let end = within(120, pull.done()).await.expect("ended");
        assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
        pass(500).await;
        assert!(w.b.store.own_receipt_held(&ids[0]));
        if evict {
            w.b.store.drop_blob(&ids[0]);
        } else {
            w.b.store.withdraw_blob_row(row(1));
        }
        w.b.wire.store_changed();
        pass(500).await;
        assert!(w.b.store.held_blobs().is_empty(), "the bytes are gone");
        assert_eq!(
            w.b.store.receipts_signed(),
            vec![(ids[0], ReceiptState::Here), (ids[0], ReceiptState::None)],
            "evict {evict}"
        );
        assert!(!w.b.store.own_receipt_held(&ids[0]), "the none was put");
        assert_eq!(w.b.count(RECEIPT_NONE_SIGNED), 1);
    }
}

/// A file of 16,384 bytes carries its bytes in its row: its plan answers
/// `bytes_in_row`, the pull ends by that name, and neither gate is asked.
#[tokio::test(start_paused = true)]
async fn a_file_of_16384_bytes_is_never_pulled_as_a_blob() {
    let w = gated_world();
    let chunks = data(1, 16_384);
    seed(&w, row(1), &chunks);
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    let end = within(60, pull.done()).await.expect("ended");
    assert_eq!(end, PullEnd::Refused(RefusalName::new("bytes_in_row")));
    assert_eq!(
        w.b.store.receive_asks(),
        0,
        "the receive gate was not asked"
    );
    assert_eq!(w.a.store.offer_asks(), 0, "nor the offer gate");
    assert!(w.a.egress.sent().is_empty(), "no frame moved");
    assert!(w.b.store.held_blobs().is_empty());
    assert_eq!(w.b.count(BYTES_IN_ROW), 1);

    // A serve ask for such a file is refused the same way, no gate asked.
    let st = w.a.store.clone();
    let id = BlobId(<sha2::Sha256 as sha2::Digest>::digest(&*chunks[0]).into());
    let shaped = false;
    let job = Job::Ask {
        ask: 1,
        peer: peer(2),
        row: row(1),
        id,
        shaped,
    };
    let count: CountFn = Arc::new(|_| {});
    let (host, _rx) = mpsc::channel(4);
    let out = run_job(st.clone(), job, &count, &host).await;
    assert!(
        matches!(&out, BlobIn::ServeAnswer { may: MayServe::No(n), .. } if &*n.0 == "bytes_in_row"),
        "{}",
        match out {
            BlobIn::ServeAnswer { may, .. } => format!("{may:?}"),
            _ => "other".into(),
        }
    );
    assert_eq!(st.offer_asks(), 0);
}

/// A's store, whose `blob_plan` answers what the test says while every other
/// blob verb is the in-memory store's: a store that could not read a file's
/// plan, or holds none for it, and whose placement question still says yes.
struct PlanSays {
    inner: Arc<MemStore>,
    plan: PlanOf,
}

/// What a test has [`PlanSays`] answer for a plan.
type PlanOf = fn() -> Result<PlanStep, PortError>;

#[async_trait::async_trait]
impl StorePort for PlanSays {
    async fn blob_plan(&self, _row: &RowId) -> Result<PlanStep, PortError> {
        (self.plan)()
    }
    async fn has_blobs(&self, row: &RowId, ids: &[BlobId]) -> Result<Vec<bool>, PortError> {
        self.inner.has_blobs(row, ids).await
    }
    async fn may_serve_blob(
        &self,
        peer: &PeerRef,
        row: &RowId,
        id: &BlobId,
    ) -> Result<MayServe, PortError> {
        self.inner.may_serve_blob(peer, row, id).await
    }
    async fn may_offer_blob(
        &self,
        peer: &PeerRef,
        row: &RowId,
        id: &BlobId,
        link: &BlobLink,
        bytes_held: bool,
    ) -> Result<BlobVerdict, PortError> {
        self.inner
            .may_offer_blob(peer, row, id, link, bytes_held)
            .await
    }
}

/// No byte moves that the Kernel's gate did not let go. The gate needs the
/// file's size, which comes from its plan; a serve ask for a row with no
/// plan went on to the store's placement question alone, and that says yes
/// for a held blob and a peer in the audience: no receipt was asked for, and
/// no takedown. Now a plan the store could not read is a wait, and a yes of
/// the placement question without a go of the gate is a wait.
#[tokio::test(start_paused = true)]
async fn a_blob_is_not_served_on_the_placement_answer_alone() {
    let w = World::new(BlobWireConfig::default(), BlobWireConfig::default());
    let chunks = data(1, BIG);
    let ids = seed(&w, row(1), &chunks);
    let mem = w.a.store.clone();
    assert!(
        matches!(
            mem.may_serve_blob(&peer(2), &row(1), &ids[0]).await,
            Ok(MayServe::Yes { .. })
        ),
        "the placement question alone says yes"
    );
    let ask = |store: Arc<dyn StorePort>| {
        let id = ids[0];
        async move {
            let seen: Arc<Mutex<Vec<&'static str>>> = Arc::default();
            let sink = seen.clone();
            let count: CountFn = Arc::new(move |t| sink.lock().unwrap().push(t));
            let (host, _rx) = mpsc::channel(4);
            let job = Job::Ask {
                ask: 1,
                peer: peer(2),
                row: row(1),
                id,
                shaped: false,
            };
            let BlobIn::ServeAnswer { may, .. } = run_job(store, job, &count, &host).await else {
                panic!("not a serve answer")
            };
            let seen = seen.lock().unwrap().clone();
            (may, seen)
        }
    };

    // With its plan the gate is asked, says go, and the blob is served.
    let (may, _) = ask(mem.clone()).await;
    assert!(matches!(may, MayServe::Yes { .. }), "{may:?}");
    assert_eq!(mem.offer_asks(), 1, "the gate was asked");

    let cases: [(&str, PlanOf, &str); 3] = [
        (
            "the store could not read the plan",
            || Err(PortError::Unavailable("down".to_owned())),
            STORE_WAIT,
        ),
        (
            "no manifest is held",
            || Ok(PlanStep::Fetch(Vec::new())),
            SERVE_UNGATED,
        ),
        (
            "a row is awaited",
            || Ok(PlanStep::Waiting(WaitKind::MissingRow(row(1)))),
            SERVE_UNGATED,
        ),
    ];
    for (name, plan, token) in cases {
        let store = Arc::new(PlanSays {
            inner: mem.clone(),
            plan,
        });
        let (may, seen) = ask(store).await;
        assert!(matches!(may, MayServe::Waiting(_)), "{name}: {may:?}");
        assert_eq!(mem.offer_asks(), 1, "{name}: the gate was not asked");
        assert_eq!(seen, vec![token], "{name}");
    }
}

/// A's store for a chunked file whose manifest is not held: its plan says to
/// fetch `first`, its row declares `size`, and its gate answers `gate`. What
/// the gate was asked is kept. Held bytes and the placement question are the
/// in-memory store's, which says yes.
struct NoPlan {
    inner: Arc<MemStore>,
    first: Vec<BlobId>,
    size: Result<Option<u64>, PortError>,
    gate: BlobVerdict,
    asked: Mutex<Vec<(RowId, BlobId, BlobLink, bool)>>,
}

#[async_trait::async_trait]
impl StorePort for NoPlan {
    async fn blob_plan(&self, _row: &RowId) -> Result<PlanStep, PortError> {
        Ok(PlanStep::Fetch(self.first.clone()))
    }
    async fn declared_size(&self, _row: &RowId) -> Result<Option<u64>, PortError> {
        self.size.clone()
    }
    async fn has_blobs(&self, row: &RowId, ids: &[BlobId]) -> Result<Vec<bool>, PortError> {
        self.inner.has_blobs(row, ids).await
    }
    async fn may_serve_blob(
        &self,
        peer: &PeerRef,
        row: &RowId,
        id: &BlobId,
    ) -> Result<MayServe, PortError> {
        self.inner.may_serve_blob(peer, row, id).await
    }
    async fn may_offer_blob(
        &self,
        _peer: &PeerRef,
        row: &RowId,
        id: &BlobId,
        link: &BlobLink,
        bytes_held: bool,
    ) -> Result<BlobVerdict, PortError> {
        let asked = (*row, *id, *link, bytes_held);
        self.asked.lock().unwrap().push(asked);
        Ok(self.gate.clone())
    }
}

/// A takedown that destroyed a chunked file took its plan. Its audience
/// still says yes, and a chunk that another file names too is still held, so
/// the placement question says yes. The gate was not asked without a plan,
/// and the asker was left waiting without end. Now a chunk of such a file is
/// asked about at the gate, for the row the peer named and with the size
/// that row declares, and the gate's word is the answer.
#[tokio::test(start_paused = true)]
async fn a_chunk_of_a_file_with_no_plan_is_asked_about_at_the_gate() {
    let w = World::new(BlobWireConfig::default(), BlobWireConfig::default());
    let chunks = data(1, BIG);
    let ids = seed(&w, row(1), &chunks);
    let mem = w.a.store.clone();
    let manifest = BlobId([0xad; 32]);
    let no_file_row = || BlobVerdict::Refuse(RefusalName::new("no_file_row"));
    let ask = |store: Arc<NoPlan>, id: BlobId| async move {
        let seen: Arc<Mutex<Vec<&'static str>>> = Arc::default();
        let sink = seen.clone();
        let count: CountFn = Arc::new(move |t| sink.lock().unwrap().push(t));
        let (host, _rx) = mpsc::channel(4);
        let job = Job::Ask {
            ask: 1,
            peer: peer(2),
            row: row(1),
            id,
            shaped: false,
        };
        let port: Arc<dyn StorePort> = store.clone();
        let BlobIn::ServeAnswer { may, .. } = run_job(port, job, &count, &host).await else {
            panic!("not a serve answer")
        };
        let seen = seen.lock().unwrap().clone();
        let asked = store.asked.lock().unwrap().clone();
        (may, seen, asked)
    };
    let store = |size, gate| {
        Arc::new(NoPlan {
            inner: mem.clone(),
            first: vec![manifest],
            size,
            gate,
            asked: Mutex::default(),
        })
    };

    // The gate says the file is gone: that ends the ask, and no wait is told.
    let (may, seen, asked) = ask(store(Ok(Some(70_000)), no_file_row()), ids[0]).await;
    assert!(
        matches!(&may, MayServe::No(n) if &*n.0 == "no_file_row"),
        "the gate's word is the answer: {may:?}"
    );
    let link = BlobLink {
        shaped: false,
        whole_size: 70_000,
    };
    assert_eq!(
        asked,
        vec![(row(1), ids[0], link, true)],
        "asked once, for the row the peer named, with the size it declares"
    );
    assert!(!seen.contains(&SERVE_UNGATED), "{seen:?}");

    // The gate waits on a row: that wait is told, by its own word.
    let wait = BlobVerdict::Wait(BlobWait::Row);
    let (may, _, asked) = ask(store(Ok(Some(70_000)), wait), ids[0]).await;
    assert!(
        matches!(&may, MayServe::Waiting(WaitKind::Other(w)) if &**w == BlobWait::Row.word()),
        "{may:?}"
    );
    assert_eq!(asked.len(), 1);

    // A go is a go: the placement question is next, and it says yes.
    let (may, seen, asked) = ask(store(Ok(Some(70_000)), BlobVerdict::Go), ids[0]).await;
    assert!(matches!(may, MayServe::Yes { .. }), "{may:?}");
    assert_eq!(asked.len(), 1);
    assert!(!seen.contains(&SERVE_UNGATED), "{seen:?}");

    // What is not asked about, and so not served on the placement answer:
    // the manifest itself, a row that declares no size, a size not read.
    let (may, seen, asked) = ask(store(Ok(Some(70_000)), BlobVerdict::Go), manifest).await;
    assert!(asked.is_empty(), "the manifest: {asked:?}");
    assert!(!matches!(may, MayServe::Yes { .. }), "{may:?}");
    assert!(!seen.contains(&CHUNK_SERVED), "{seen:?}");
    let (may, seen, asked) = ask(store(Ok(None), BlobVerdict::Go), ids[0]).await;
    assert!(asked.is_empty(), "no size: {asked:?}");
    assert!(matches!(may, MayServe::Waiting(_)), "{may:?}");
    assert_eq!(seen, vec![SERVE_UNGATED]);
    let down = Err(PortError::Unavailable("down".to_owned()));
    let (may, seen, asked) = ask(store(down, BlobVerdict::Go), ids[0]).await;
    assert!(asked.is_empty(), "the size was not read: {asked:?}");
    assert!(matches!(may, MayServe::Waiting(_)), "{may:?}");
    assert_eq!(seen, vec![STORE_WAIT]);
}

/// One byte over the bound is a blob: it is pulled on the unshaped (bulk)
/// link, and the shaped link beside it carries no frame.
#[tokio::test(start_paused = true)]
async fn a_file_of_16385_bytes_is_pulled_on_the_bulk_link() {
    let w = gated_world();
    let chunks = data(1, 16_385);
    let ids = seed(&w, row(1), &chunks);
    b_holds_a_receipt(&w, &ids[0]).await;
    // A shaped link to the same peer, up after the bulk one.
    let shaped = LinkFacts {
        shaped: true,
        ..FACTS
    };
    w.b.wire.link_up(LinkHandle(9), w.a.peer.clone(), shaped);
    pass(5).await;
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    let end = within(120, pull.done()).await.expect("ended");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    assert_eq!(w.b.store.held_blobs(), ids);
    assert_eq!(w.b.count(ON_SHAPED_LINK), 0, "nothing was offered to it");
    assert_eq!(w.b.count(SEND_FAILED), 0);
    assert_eq!(w.b.count(BYTES_IN_ROW), 0);
}

/// A gate that waits holds the want, and the store's mark asks again.
#[tokio::test(start_paused = true)]
async fn a_receive_gate_that_waits_is_asked_again_on_the_stores_mark() {
    let w = gated_world();
    let chunks = data(1, BIG);
    let ids = seed(&w, row(1), &chunks);
    b_holds_a_receipt(&w, &ids[0]).await;
    w.b.store.set_receive_script(
        ids[0],
        Some(vec![BlobVerdict::Wait(BlobWait::Row), BlobVerdict::Go]),
    );
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    pass(500).await;
    assert!(w.a.egress.sent().is_empty(), "no want went on a wait");
    assert_eq!(w.b.store.receive_asks(), 1);
    assert!(w.b.count(GATE_WAITED) >= 1);
    w.b.wire.store_changed();
    let end = within(120, pull.done()).await.expect("ended");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
}

// ---- chunked files (J6) ----------------------------------------------------

/// Three chunks of 6,000 bytes: 18,000 stored bytes, over the 16 KiB bound.
fn chunked_data() -> Vec<Arc<[u8]>> {
    data(3, 6_000)
}

/// Seed row `r` as a chunked file: A holds the manifest and every chunk; B
/// holds neither and names A as the holder. Returns the manifest id and the
/// chunk ids.
fn seed_chunked(w: &World, r: RowId, chunks: &[Arc<[u8]>]) -> (BlobId, Vec<BlobId>) {
    w.a.store
        .set_chunked_row(r, chunks, Audience::Everyone, true);
    let out =
        w.b.store
            .set_chunked_row(r, chunks, Audience::Everyone, false);
    w.b.store
        .set_holders(r, Holders::Peers(vec![w.a.peer.clone()]));
    out
}

/// B's plan for `r` skips the manifest, as if it were held (it is not).
fn plan_without_manifest(w: &World, r: RowId, ids: &[BlobId]) {
    w.b.store.set_plan_hook(
        r,
        Some(PlanStep::Ready(crate::store_port::PlanHead {
            root: ids[0],
            chunks: u32::try_from(ids.len()).unwrap_or(u32::MAX),
            plain_len: 18_000,
            stored_len: 18_000,
        })),
    );
}

/// The manifest is asked for first and kept before any chunk; each chunk is
/// then gated, kept and receipted; every frame rides the bulk link. Catches a
/// chunk that goes before the manifest, a chunk that is not gated, and a
/// chunked file that does not complete.
#[tokio::test(start_paused = true)]
async fn a_chunked_file_moves_manifest_first_then_chunks_over_the_bulk_link() {
    let w = gated_world();
    let chunks = chunked_data();
    let (mid, ids) = seed_chunked(&w, row(1), &chunks);
    for id in &ids {
        b_holds_a_receipt(&w, id).await;
    }
    let shaped = LinkFacts {
        shaped: true,
        ..FACTS
    };
    w.b.wire.link_up(LinkHandle(9), w.a.peer.clone(), shaped);
    pass(5).await;
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    let Some(end) = within(300, pull.done()).await else {
        panic!(
            "never ended: B {:?} A {:?} held {} offers {} signed {:?} mid {:?} own {} sent {}",
            w.b.counts.lock().unwrap(),
            w.a.counts.lock().unwrap(),
            w.b.store.held_blobs().len(),
            w.a.store.offer_asks(),
            w.a.store.receipts_signed(),
            mid,
            w.a.store.own_receipt_held(&mid),
            w.a.egress.sent().len()
        );
    };
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    let mut held = w.b.store.held_blobs();
    held.sort();
    let mut want: Vec<BlobId> = ids.clone();
    want.push(mid);
    want.sort();
    assert_eq!(held, want, "the manifest and every chunk");
    assert_eq!(w.b.count(CHUNK_MANIFEST_HELD), 1);
    assert_eq!(w.b.count(CHUNK_HELD), 3);
    assert_eq!(
        w.b.count(CHUNK_WAIT_MANIFEST),
        0,
        "no chunk went before the manifest"
    );
    assert!(
        w.a.count(CHUNK_SERVED) >= 3,
        "{:?}",
        w.a.counts.lock().unwrap()
    );
    // Each chunk and the manifest are the node's own `here`: the store reads
    // a file's holders by the receipts for its manifest.
    let mut signed = w.b.store.receipts_signed();
    signed.sort_by_key(|(i, _)| *i);
    let mut here: Vec<(BlobId, ReceiptState)> = ids
        .iter()
        .chain(std::iter::once(&mid))
        .map(|i| (*i, ReceiptState::Here))
        .collect();
    here.sort_by_key(|(i, _)| *i);
    assert_eq!(signed, here);
    assert_eq!(w.b.count(ON_SHAPED_LINK), 0, "nothing rode the shaped link");
    assert_eq!(w.b.count(SEND_FAILED), 0);
}

/// A chunk that reaches the store before the manifest it is checked against
/// is a wait, never a refusal: nothing is kept and the pull is not ended.
#[tokio::test(start_paused = true)]
async fn a_chunk_before_its_manifest_waits() {
    let w = World::new(BlobWireConfig::default(), BlobWireConfig::default());
    let chunks = chunked_data();
    let (_, ids) = seed_chunked(&w, row(1), &chunks);
    plan_without_manifest(&w, row(1), &ids);
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    pass(3_000).await;
    assert!(w.b.count(CHUNK_WAIT_MANIFEST) >= 1);
    assert!(w.b.store.held_blobs().is_empty(), "nothing kept");
    assert!(
        within(5, pull.done()).await.is_none(),
        "a wait does not end the pull"
    );
    assert_eq!(w.b.count(CHUNK_REFUSED_NOT_THE_CHUNK), 0);
}

/// A chunk the manifest does not name at its place is refused by the store's
/// name, counted, and kept nowhere.
#[tokio::test(start_paused = true)]
async fn a_chunk_that_is_not_the_manifests_is_refused_by_name() {
    let w = World::new(BlobWireConfig::default(), BlobWireConfig::default());
    let chunks = chunked_data();
    let (_, ids) = seed_chunked(&w, row(1), &chunks);
    plan_without_manifest(&w, row(1), &ids);
    w.b.store.queue_adopt_outcome(
        row(1),
        AdoptOutcome::Refused {
            name: RefusalName::new(crate::store_port::BLOB_CHUNK_NOT_THE_CHUNK),
            retryable: false,
        },
    );
    let _pull = w.b.blobs.pull(row(1), None).await.expect("started");
    pass(3_000).await;
    assert!(w.b.count(CHUNK_REFUSED_NOT_THE_CHUNK) >= 1);
    assert_eq!(w.b.count(CHUNK_HELD), 0);
    // The store's own model refuses an id the row does not cite, by the same
    // name.
    let stranger: Arc<[u8]> = Arc::from(vec![9u8; 6_000]);
    let out =
        w.b.store
            .adopt_blobs(
                &row(1),
                &[AdoptItem {
                    id: BlobId(<sha2::Sha256 as sha2::Digest>::digest(&stranger).into()),
                    bytes: stranger,
                    from: w.a.peer.clone(),
                }],
            )
            .await
            .unwrap();
    assert!(matches!(
        &out[0],
        AdoptOutcome::Refused { name, retryable: false }
            if &*name.0 == crate::store_port::BLOB_CHUNK_NOT_THE_CHUNK
    ));
}

/// A holder that withdrew the file serves none of its chunks, and a chunk the
/// store refuses as withdrawn is counted by name.
#[tokio::test(start_paused = true)]
async fn a_withdrawn_chunked_file_stops_serving_its_chunks() {
    let w = World::new(BlobWireConfig::default(), BlobWireConfig::default());
    let chunks = chunked_data();
    seed_chunked(&w, row(1), &chunks);
    w.a.store.withdraw_blob_row(row(1));
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    pass(3_000).await;
    assert!(w.b.store.held_blobs().is_empty(), "nothing was served");
    assert_eq!(w.b.count(CHUNK_MANIFEST_HELD), 0);
    assert!(within(5, pull.done()).await.is_none(), "it parks");
    // The same on the receiving side: the store's own refusal is a name.
    let w2 = World::new(BlobWireConfig::default(), BlobWireConfig::default());
    let (_, ids) = seed_chunked(&w2, row(1), &chunks);
    plan_without_manifest(&w2, row(1), &ids);
    w2.b.store.queue_adopt_outcome(
        row(1),
        AdoptOutcome::Refused {
            name: RefusalName::new(crate::store_port::BLOB_CHUNK_WITHDRAWN),
            retryable: false,
        },
    );
    let _p2 = w2.b.blobs.pull(row(1), None).await.expect("started");
    pass(3_000).await;
    assert!(w2.b.count(CHUNK_REFUSED_WITHDRAWN) >= 1);
}

/// A file that is taken down at this node: the store keeps no blob of it and
/// says so by name, not as a fault. That ends the pull, where a fault would
/// have the same bytes asked for again every few seconds.
#[tokio::test(start_paused = true)]
async fn a_blob_of_a_file_taken_down_here_ends_the_pull() {
    let w = World::new(BlobWireConfig::default(), BlobWireConfig::default());
    let chunks = chunked_data();
    let (_, ids) = seed_chunked(&w, row(1), &chunks);
    plan_without_manifest(&w, row(1), &ids);
    let down = RefusalName::new(crate::store_port::BLOB_TAKEN_DOWN);
    w.b.store.queue_adopt_outcome(
        row(1),
        AdoptOutcome::Refused {
            name: down.clone(),
            retryable: false,
        },
    );
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    let end = within(120, pull.done()).await.expect("it ends");
    assert_eq!(end, PullEnd::Refused(down));
    assert_eq!(w.b.count(TAKEN_DOWN), 1);
    // Nothing of it is asked for again.
    let sent = w.b.egress.sent().len();
    pass(60_000).await;
    assert_eq!(w.b.egress.sent().len(), sent, "asked again");
    assert_eq!(w.b.count(TAKEN_DOWN), 1);
}

/// A shaped link carries no chunk and no manifest want: the only link to the
/// holder is shaped, so nothing is sent and the refusal is counted.
#[tokio::test(start_paused = true)]
async fn no_chunk_frame_is_offered_to_a_shaped_link() {
    let b = node(2, BlobWireConfig::default());
    let a = peer(1);
    let shaped = LinkFacts {
        shaped: true,
        ..FACTS
    };
    b.hub
        .links
        .lock()
        .unwrap()
        .insert(a.clone(), (LinkHandle(5), shaped));
    b.wire.link_up(LinkHandle(5), a.clone(), shaped);
    let chunks = chunked_data();
    b.store
        .set_chunked_row(row(1), &chunks, Audience::Everyone, false);
    b.store.set_holders(row(1), Holders::Peers(vec![a]));
    let _pull = b.blobs.pull(row(1), None).await.expect("started");
    pass(3_000).await;
    assert!(b.egress.sent().is_empty(), "no frame left on a shaped link");
    assert!(b.count(ON_SHAPED_LINK) >= 1);
    assert_eq!(b.count(CHUNK_HELD), 0);
}

/// In a private room the host signs the receipts of a chunked file. Catches an
/// event that names the manifest by the address it was pulled by: the store
/// drafts a receipt for a digest and refuses the address.
#[tokio::test(start_paused = true)]
async fn the_host_is_told_the_manifests_digest_to_sign_for_not_its_address() {
    let w = gated_world();
    let chunks = chunked_data();
    let (mid, ids) = seed_chunked(&w, row(1), &chunks);
    w.b.store.set_private_file(row(1));
    b_holds_a_receipt(&w, &mid).await;
    for id in &ids {
        b_holds_a_receipt(&w, id).await;
    }
    let mut events = w.b.blobs.events().expect("the host's events");
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    let end = within(300, pull.done()).await.expect("ended");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    let mut told = Vec::new();
    for _ in 0..=ids.len() {
        let BlobEvent::ReceiptToSign { row: r, sha, state } = within(10, events.recv())
            .await
            .expect("an event for each blob")
            .expect("open");
        assert_eq!((r, state), (row(1), ReceiptState::Here));
        told.push(sha);
    }
    told.sort();
    let mut want = ids;
    want.push(MemStore::manifest_digest(&mid));
    want.sort();
    assert_eq!(told, want, "each chunk, and the manifest by its digest");
}

/// A puller that holds the manifest and a chunk asks only for the chunks it
/// still lacks, after its link dropped and came back.
#[tokio::test(start_paused = true)]
async fn a_puller_resumes_from_its_missing_chunks_after_a_link_drop() {
    let w = World::new(BlobWireConfig::default(), BlobWireConfig::default());
    let chunks = chunked_data();
    let (mid, ids) = seed_chunked(&w, row(1), &chunks);
    // What an earlier, interrupted pull kept: the manifest and chunk 0.
    let manifest = w.a.store.get_blob(&mid).await.unwrap().unwrap();
    let kept = [
        AdoptItem {
            id: mid,
            bytes: manifest,
            from: w.a.peer.clone(),
        },
        AdoptItem {
            id: ids[0],
            bytes: Arc::clone(&chunks[0]),
            from: w.a.peer.clone(),
        },
    ];
    let out = w.b.store.adopt_blobs(&row(1), &kept).await.unwrap();
    assert!(out.iter().all(|o| matches!(o, AdoptOutcome::Admitted)));
    // The link drops and comes back before the pull starts.
    w.b.wire.link_down(LinkHandle(2), w.a.peer.clone());
    w.a.wire.link_down(LinkHandle(1), w.b.peer.clone());
    pass(50).await;
    w.b.wire.link_up(LinkHandle(2), w.a.peer.clone(), FACTS);
    w.a.wire.link_up(LinkHandle(1), w.b.peer.clone(), FACTS);
    pass(5).await;
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    let end = within(300, pull.done()).await.expect("ended");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    assert_eq!(w.b.count(CHUNK_HELD), 2, "only the missing chunks came");
    assert_eq!(w.b.count(CHUNK_MANIFEST_HELD), 0, "the manifest stayed");
    assert_eq!(w.b.store.held_blobs().len(), 4);
}

/// The bytes arrive and the adopt gate says pending: they are dropped (nothing
/// held), the chunk is wanted again, and the holder is not struck.
#[tokio::test(start_paused = true)]
async fn bytes_that_arrive_while_the_receipt_is_pending_are_dropped_and_the_holder_not_struck() {
    let w = gated_world();
    let chunks = data(1, BIG);
    let ids = seed(&w, row(1), &chunks);
    b_holds_a_receipt(&w, &ids[0]).await;
    w.a.store
        .set_offer_script(ids[0], Some(vec![BlobVerdict::Go]));
    // The want gate goes; the second ask (at adopt) says pending once.
    w.b.store.set_receive_script(
        ids[0],
        Some(vec![
            BlobVerdict::Go,
            BlobVerdict::Refuse(RefusalName::new("sender_no_receipt")),
            BlobVerdict::Go,
        ]),
    );
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    let end = within(300, pull.done()).await.expect("ended");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    assert_eq!(w.b.store.held_blobs(), ids, "held once, after the receipt");
    assert!(w.b.count(REFUSED_SENDER_NO_RECEIPT) >= 1);
    assert_eq!(w.b.count(crate::blob::pull::PULL_STORE_MISMATCH), 0);
}

/// A suspended node arms no blob deadline wake: a pending pull does not
/// expire while the node is quiet, and ends by name once it resumes past the
/// deadline.
#[tokio::test(start_paused = true)]
async fn a_suspended_node_arms_no_blob_deadline_wake() {
    let (qtx, qrx) = watch::channel(false);
    let store = Arc::new(MemStore::new(IdRule::Sha256));
    let b = node_over_quiet(
        2,
        BlobWireConfig::default(),
        store.clone(),
        store,
        Some(qrx),
        None,
    );
    let a = peer(1);
    b.hub
        .links
        .lock()
        .unwrap()
        .insert(a.clone(), (LinkHandle(2), FACTS));
    b.wire.link_up(LinkHandle(2), a.clone(), FACTS);
    b.store.set_blob_gates(true);
    b.store.set_in_row_plans(true);
    let chunks = data(1, BIG);
    b.store
        .set_blob_row(row(1), &chunks, Audience::Everyone, false);
    b.store.set_holders(row(1), Holders::Peers(vec![a]));
    let pull = b.blobs.pull(row(1), None).await.expect("started");
    pass(500).await;
    assert_eq!(b.count(RECEIPT_PENDING), 1);
    qtx.send(true).unwrap();
    pass(10).await;
    pass(RECEIPT_PENDING_DEADLINE_MS * 3).await;
    assert_eq!(b.count(RECEIPT_EXPIRED), 0, "no deadline fired while quiet");
    assert_eq!(*pull.end.borrow(), None);
    qtx.send(false).unwrap();
    // Time asleep does not count: just after the resume it is still pending.
    pass(RECEIPT_PENDING_DEADLINE_MS / 2).await;
    assert_eq!(b.count(RECEIPT_EXPIRED), 0, "asleep time was not counted");
    assert_eq!(*pull.end.borrow(), None);
    // A full deadline of awake time ends it.
    pass(RECEIPT_PENDING_DEADLINE_MS).await;
    let end = within(60, pull.done()).await.expect("ended");
    assert_eq!(end, PullEnd::Refused(RefusalName::new("sender_no_receipt")));
    assert_eq!(b.count(RECEIPT_EXPIRED), 1);
}

// ---- chunked files on REAL persist stores (persist 62.2.0) ----------------

use crate::store_port::persist::live_blobs::{copy_rows, put_chunked_file, sign_here};
use crate::store_port::persist::live_call::found_room_of;
use crate::store_port::persist::live_files::{file_bytes, pen_of, stream_blob};
use crate::store_port::persist::live_tests::{real_node, RealNode};

/// Real nodes with distinct keys, each holding every other's key record, all
/// members of one room. Returns the nodes, the room's text and its founding.
async fn real_room(seeds: &[u8]) -> (Vec<RealNode>, String, [u8; 32]) {
    let mut nodes = Vec::new();
    for s in seeds {
        nodes.push(real_node(*s).await);
    }
    for from in &nodes {
        for to in &nodes {
            if from.key != to.key {
                to.store
                    .put(Arc::from(&from.record[..]), None)
                    .await
                    .unwrap();
            }
        }
    }
    let refs: Vec<&RealNode> = nodes.iter().collect();
    let (text, head) = found_room_of(&refs).await;
    (nodes, text, head.0)
}

/// A chunked file of `len` bytes that `a` produces in the room and signs its
/// `here` for (the manifest and every chunk); every row `a` holds is carried
/// to each of `to`. Returns the row, the manifest's wire address, the plan
/// and the bytes.
async fn produced_file(
    a: &RealNode,
    (text, head): (&str, &[u8; 32]),
    len: usize,
    tag: &[u8],
    to: &[&RealNode],
) -> (
    RowId,
    BlobId,
    ciris_persist::ask::chunks::PlannedFile,
    Vec<u8>,
) {
    let bytes = file_bytes(len, u32::from(tag[0]));
    let pen = pen_of(a).await;
    let (row, sid, plan) = put_chunked_file(&a.store, &pen, (text, head), &bytes, None, tag).await;
    let addr = stream_blob(&sid);
    assert!(matches!(
        a.store.blob_plan(&row).await.unwrap(),
        PlanStep::Ready(_)
    ));
    let mut all = vec![addr];
    all.extend(plan.leaves().into_iter().map(BlobId));
    sign_here(&a.store, &row, &all).await;
    for n in to {
        copy_rows(&a.store, &n.store, &PeerRef::new(&a.key)).await;
    }
    (row, addr, plan, bytes)
}

/// A node's counts, each token with how often it was counted.
fn tally(n: &Node) -> std::collections::BTreeMap<&'static str, usize> {
    let mut m = std::collections::BTreeMap::new();
    for t in n.counts.lock().unwrap().iter() {
        *m.entry(*t).or_insert(0) += 1;
    }
    m
}

/// The whole file as `n`'s store reads it for `viewer`.
async fn whole_file(n: &RealNode, row: &RowId, viewer: &PeerRef, len: usize) -> Vec<u8> {
    match n
        .store
        .read_plain(row, viewer, 0, u32::try_from(len).unwrap())
        .await
        .unwrap()
    {
        ReadAnswer::Bytes(b) => b,
        other => panic!("the whole file is not held: {other:?}"),
    }
}

/// Would catch a holder that refuses the chunks of a file it holds after a
/// restart, and a chunked file that does not move between two real stores:
/// A produces a 6 MiB file (13 chunks) and restarts (its wire runs on a new
/// adapter over the same engine); B, a member with another key, pulls it over
/// a plain link and holds every byte; its progress reports the plaintext
/// length; B owes nothing after.
#[tokio::test]
async fn a_chunked_file_of_several_mib_moves_between_two_real_stores_from_a_restarted_holder() {
    let (nodes, text, head) = real_room(&[0xc1, 0xc2]).await;
    let (a, b) = (&nodes[0], &nodes[1]);
    let len = 6 * 1024 * 1024 + 333;
    let (row, _addr, plan, bytes) =
        produced_file(a, (&text, &head), len, b"plain pair", &[b]).await;
    assert_eq!(plan.chunks.len(), 13);
    let (ka, kb) = (PeerRef::new(&a.key), PeerRef::new(&b.key));
    let a_store: Arc<dyn StorePort> = Arc::new(a.store.reopened());
    let b_store: Arc<dyn StorePort> = b.store.clone();
    let dummy = || Arc::new(MemStore::new(IdRule::Sha256));
    let an = rename(
        node_over(1, BlobWireConfig::default(), a_store, dummy()),
        &ka,
    );
    let bn = rename(
        node_over(2, BlobWireConfig::default(), b_store, dummy()),
        &kb,
    );
    let stop = Arc::new(AtomicBool::new(false));
    let (_to_a, to_b) = connect(&an, &bn, (10, 20), &stop);
    let pull = bn.blobs.pull(row, None).await.expect("started");
    let progress = pull.progress();
    let Some(end) = within(120, pull.done()).await else {
        let rates: Vec<Option<u64>> = an.egress.settings().iter().map(|s| s.rate_bps).collect();
        panic!(
            "never ended: progress {:?}\nB plan {:?}\nB holders {:?}\nA {:?}\nB {:?}\n\
             A egress: {} units sent, rate settings {} (last {:?})",
            *progress.borrow(),
            b.store.blob_plan(&row).await,
            b.store.holders_of(&row).await,
            tally(&an),
            tally(&bn),
            an.egress.sent().len(),
            rates.len(),
            &rates[rates.len().saturating_sub(12)..]
        );
    };
    assert_eq!(
        end,
        PullEnd::Complete {
            root: BlobId(plan.manifest_sha256)
        }
    );
    assert!(
        whole_file(b, &row, &kb, len).await == bytes,
        "B holds the file A made"
    );
    let p = *progress.borrow();
    assert_eq!(p.plain_len, len as u64);
    assert!(
        an.count(CHUNK_SERVED) > plan.chunks.len(),
        "the manifest and every chunk were served by the restarted holder"
    );
    assert!(to_b.load(Ordering::Relaxed) > 0);
    assert!(!b
        .store
        .owed_blobs(None, 64, None)
        .await
        .unwrap()
        .contains(&row));
    stop.store(true, Ordering::Relaxed);
}

/// Would catch a holder list that edge makes up, or a pull that takes one
/// holder only: A and C hold a 4 MiB file, B holds its manifest and both
/// holders' receipts. The store lists A and C (no candidate scan is made), and
/// B's pull takes chunks from both.
#[tokio::test]
async fn a_chunked_file_is_pulled_from_both_holders_the_store_lists() {
    let (nodes, text, head) = real_room(&[0xc4, 0xc5, 0xc6]).await;
    let (a, b, c) = (&nodes[0], &nodes[1], &nodes[2]);
    let len = 4 * 1024 * 1024 + 99;
    let (row, addr, plan, bytes) =
        produced_file(a, (&text, &head), len, b"two holders", &[b, c]).await;
    let (ka, kb, kc) = (
        PeerRef::new(&a.key),
        PeerRef::new(&b.key),
        PeerRef::new(&c.key),
    );
    // C holds the whole file too: A's manifest and chunks, its own receipts.
    let bundle = a.store.get_blob(&addr).await.unwrap().expect("the bundle");
    let item = |id: BlobId, bytes: Arc<[u8]>| AdoptItem {
        id,
        bytes,
        from: ka.clone(),
    };
    assert!(matches!(
        c.store.blob_plan(&row).await.unwrap(),
        PlanStep::Fetch(_)
    ));
    assert_eq!(
        c.store
            .adopt_blobs(&row, &[item(addr, bundle.clone())])
            .await
            .unwrap(),
        vec![AdoptOutcome::Admitted]
    );
    let chunk_ids: Vec<BlobId> = plan.leaves().into_iter().map(BlobId).collect();
    for part in chunk_ids
        .iter()
        .zip(&plan.chunks)
        .collect::<Vec<_>>()
        .chunks(16)
    {
        let items: Vec<AdoptItem> = part
            .iter()
            .map(|(id, c)| item(**id, Arc::from(&c[..])))
            .collect();
        assert!(c
            .store
            .adopt_blobs(&row, &items)
            .await
            .unwrap()
            .iter()
            .all(|o| *o == AdoptOutcome::Admitted));
    }
    let mut all = vec![addr];
    all.extend(&chunk_ids);
    sign_here(&c.store, &row, &all).await;
    // B kept the manifest earlier (a pull's first blob) and holds C's rows.
    assert!(matches!(
        b.store.blob_plan(&row).await.unwrap(),
        PlanStep::Fetch(_)
    ));
    assert_eq!(
        b.store
            .adopt_blobs(&row, &[item(addr, bundle)])
            .await
            .unwrap(),
        vec![AdoptOutcome::Admitted]
    );
    copy_rows(&c.store, &b.store, &kc).await;
    let mut both = vec![ka.clone(), kc.clone()];
    both.sort();
    assert_eq!(
        b.store.holders_of(&row).await.unwrap(),
        Holders::Peers(both)
    );

    let dummy = || Arc::new(MemStore::new(IdRule::Sha256));
    let spread = BlobWireConfig {
        pull: crate::blob::pull::PullConfig {
            per_holder: 2,
            ..crate::blob::pull::PullConfig::default()
        },
        ..BlobWireConfig::default()
    };
    let an = rename(
        node_over(1, BlobWireConfig::default(), a.store.clone(), dummy()),
        &ka,
    );
    let bn = rename(node_over(2, spread, b.store.clone(), dummy()), &kb);
    let cn = rename(
        node_over(3, BlobWireConfig::default(), c.store.clone(), dummy()),
        &kc,
    );
    let stop = Arc::new(AtomicBool::new(false));
    let _ab = connect(&an, &bn, (10, 20), &stop);
    let _cb = connect(&cn, &bn, (30, 21), &stop);
    let pull = bn.blobs.pull(row, None).await.expect("started");
    let end = within(120, pull.done()).await.expect("ended in time");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    assert!(
        whole_file(b, &row, &kb, len).await == bytes,
        "B holds the file"
    );
    assert!(an.count(CHUNK_SERVED) >= 1, "A served chunks");
    assert!(cn.count(CHUNK_SERVED) >= 1, "C served chunks");
    assert_eq!(bn.count(CANDIDATE_SCAN), 0, "the store's list ruled");
    stop.store(true, Ordering::Relaxed);
}

// ---- the owed scan's bound and pace ----------------------------------------

#[test]
fn the_owed_bound_is_the_hosts_or_the_device_classes() {
    use crate::mesh::shape::BudgetClass;
    for class in [BudgetClass::PhoneCellular, BudgetClass::PhoneWifi] {
        assert_eq!(OwedMax::ByClass.resolve(Some(class)), Some(PHONE_OWED_MAX));
    }
    for class in [None, Some(BudgetClass::Server), Some(BudgetClass::Home)] {
        assert_eq!(OwedMax::ByClass.resolve(class), None);
    }
    assert_eq!(OwedMax::Any.resolve(Some(BudgetClass::PhoneCellular)), None);
    assert_eq!(
        OwedMax::Bytes(9).resolve(Some(BudgetClass::Server)),
        Some(9)
    );
}

/// Would catch an owed scan made on every store change (persist's owed read
/// scans every file row): store changes inside the interval are one scan when
/// it is up, no change is no scan, and a newly linked peer is one scan at
/// once. A phone's scan asks with the phone's bound.
#[tokio::test(start_paused = true)]
async fn the_owed_scan_runs_once_per_interval_and_once_when_a_peer_links() {
    let cfg = BlobWireConfig {
        device_class: Some(crate::mesh::shape::BudgetClass::PhoneCellular),
        ..BlobWireConfig::default()
    };
    let a = node(1, cfg);
    pass(50).await;
    let asks = a.store.owed_asks();
    assert_eq!(asks.len(), 1, "the first scan, at start");
    assert_eq!(asks[0], (None, Some(PHONE_OWED_MAX)));
    for _ in 0..50 {
        a.wire.store_changed();
        pass(100).await;
    }
    assert_eq!(
        a.store.owed_asks().len(),
        1,
        "coalesced inside the interval"
    );
    pass(OWED_SCAN_EVERY_MS).await;
    assert_eq!(a.store.owed_asks().len(), 2, "one scan when it is up");
    pass(3 * OWED_SCAN_EVERY_MS).await;
    assert_eq!(a.store.owed_asks().len(), 2, "no change, no scan");
    let b = node(2, BlobWireConfig::default());
    let stop = Arc::new(AtomicBool::new(false));
    let _ = connect(&a, &b, (10, 20), &stop);
    pass(50).await;
    assert_eq!(a.store.owed_asks().len(), 3, "a new peer: one scan at once");
    a.wire.link_up(LinkHandle(11), b.peer.clone(), FACTS);
    pass(50).await;
    assert_eq!(a.store.owed_asks().len(), 3, "a second link to it is not");
    stop.store(true, Ordering::Relaxed);
}

/// Would catch an owed bound that is not passed to the store: with a host
/// bound of 5,000 bytes, a 2,700-byte owed file is pulled and a 6,000-byte one
/// is not listed, so never pulled.
#[tokio::test(start_paused = true)]
async fn an_owed_file_over_the_bound_is_not_pulled() {
    let w = World::new(
        BlobWireConfig::default(),
        BlobWireConfig {
            owed_max: OwedMax::Bytes(5_000),
            owed_scan_every_ms: 100,
            ..BlobWireConfig::default()
        },
    );
    let small = data(3, 900);
    let big = data(3, 2_000);
    let small_ids = seed(&w, row(1), &small);
    let big_ids = seed(&w, row(2), &big);
    w.b.store.set_owed(row(1), true);
    w.b.store.set_owed(row(2), true);
    w.b.wire.store_changed();
    for _ in 0..400 {
        if w.b.store.held_blobs().len() == small_ids.len() {
            break;
        }
        pass(10).await;
    }
    pass(1_000).await;
    let held = w.b.store.held_blobs();
    assert!(small_ids.iter().all(|i| held.contains(i)), "the small file");
    assert!(
        big_ids.iter().all(|i| !held.contains(i)),
        "not the large one"
    );
    assert!(w.b.store.owed_asks().iter().all(|(_, m)| *m == Some(5_000)));
}

// ---- a starved receiver reads what it already holds first (#1125) --------

/// B pulls one blob of `len` bytes from peer 1 over link 10, whose frames
/// out are captured (nothing reaches a holder); answers B's want's tag, the
/// blob's stored length and the receiver of B's frames out.
async fn starved_puller(len: usize) -> (Node, u32, u32, mpsc::Receiver<Frame>) {
    let b = node(2, BlobWireConfig::default());
    let chunk = data(1, len);
    b.store
        .set_blob_row(row(1), &chunk, Audience::Everyone, false);
    b.store.set_holders(row(1), Holders::Peers(vec![peer(1)]));
    let (tx, mut out) = mpsc::channel(4_096);
    let link = LinkHandle(10);
    b.hub.links.lock().unwrap().insert(peer(1), (link, FACTS));
    b.hub.outs.lock().unwrap().insert(link, tx);
    b.wire.link_up(link, peer(1), FACTS);
    pass(100).await;
    let _pull = b.blobs.pull(row(1), None).await.expect("started");
    let tag = within(10, async {
        loop {
            if let Some(Frame::Blob(BlobFrame::Want { wants, .. })) = out.recv().await {
                return wants[0].tag;
            }
        }
    })
    .await
    .expect("B wants the blob");
    (b, tag, u32::try_from(len).unwrap(), out)
}

/// Piece `i` (of `FACTS.piece_max` bytes) of tag `tag`, as A would send it.
fn piece_of(tag: u32, i: u32, total: u32) -> BlobFrame {
    let max = u32::try_from(FACTS.piece_max).unwrap();
    let offset = i * max;
    let len = max.min(total - offset);
    BlobFrame::Piece {
        tag,
        offset,
        total,
        bytes: Arc::from(vec![0u8; usize::try_from(len).unwrap()]),
    }
}

/// CIRISEdge#1125, the shed path. A whole stream lands on B while its task is
/// not scheduled: the first pieces fill its inbox and the rest, the last
/// included, are shed. B asks for the hole from where the pieces it received
/// end, not from the bytes its book had read before it drained the inbox.
/// Before: the hole was asked from the offset after the one piece the turn had
/// taken, so the holder re-sent what B already had queued, behind a full
/// inbox, and under contention the re-sent stream was shed again, round after
/// round (the 6 MiB chunked pull between two real stores never ended).
#[tokio::test(start_paused = true)]
async fn a_starved_receiver_asks_for_its_hole_from_the_pieces_it_already_received() {
    let (b, tag, total, mut out) = starved_puller(400_000).await;
    let max = u32::try_from(FACTS.piece_max).unwrap();
    let pieces = total.div_ceil(max);
    for i in 0..pieces {
        b.wire
            .on_frame(LinkHandle(10), Some(peer(1)), piece_of(tag, i, total));
    }
    let shed = u32::try_from(b.count(IN_SHED)).unwrap();
    assert!(shed > 0, "the stream overran the inbox");
    let hole = (pieces - shed) * max;
    let asked = within(10, async {
        loop {
            if let Some(Frame::Blob(BlobFrame::Want { wants, .. })) = out.recv().await {
                if let Some(w) = wants.iter().find(|w| w.tag == tag) {
                    return w.offset;
                }
            }
        }
    })
    .await
    .expect("B asks for its hole");
    assert_eq!(
        asked, hole,
        "the hole starts at the first piece shed ({shed} of {pieces} shed)"
    );
}

/// A's store, whose `may_serve_blob` answers only after `delay` (a store
/// slow to decide); every other blob verb is the in-memory store's.
struct SlowServe {
    inner: Arc<MemStore>,
    delay: Duration,
    asks: AtomicUsize,
}

#[async_trait::async_trait]
impl StorePort for SlowServe {
    async fn blob_plan(&self, row: &RowId) -> Result<PlanStep, PortError> {
        self.inner.blob_plan(row).await
    }
    async fn plan_chunks(
        &self,
        row: &RowId,
        from_seq: u32,
        limit: u32,
    ) -> Result<Vec<crate::store_port::ChunkEntry>, PortError> {
        self.inner.plan_chunks(row, from_seq, limit).await
    }
    async fn holders_of(&self, row: &RowId) -> Result<Holders, PortError> {
        self.inner.holders_of(row).await
    }
    async fn has_blobs(&self, row: &RowId, ids: &[BlobId]) -> Result<Vec<bool>, PortError> {
        self.inner.has_blobs(row, ids).await
    }
    async fn may_serve_blob(
        &self,
        peer: &PeerRef,
        row: &RowId,
        id: &BlobId,
    ) -> Result<MayServe, PortError> {
        self.asks.fetch_add(1, Ordering::Relaxed);
        tokio::time::sleep(self.delay).await;
        self.inner.may_serve_blob(peer, row, id).await
    }
    async fn get_blob(&self, id: &BlobId) -> Result<Option<Arc<[u8]>>, PortError> {
        self.inner.get_blob(id).await
    }
    async fn owed_blobs(
        &self,
        after: Option<RowId>,
        limit: usize,
        max_size: Option<u64>,
    ) -> Result<Vec<RowId>, PortError> {
        self.inner.owed_blobs(after, limit, max_size).await
    }
    async fn may_offer_blob(
        &self,
        peer: &PeerRef,
        row: &RowId,
        id: &BlobId,
        link: &BlobLink,
        bytes_held: bool,
    ) -> Result<BlobVerdict, PortError> {
        self.inner
            .may_offer_blob(peer, row, id, link, bytes_held)
            .await
    }
    async fn cut_blob_if_withdrawn(&self, row: &RowId) -> Result<bool, PortError> {
        self.inner.cut_blob_if_withdrawn(row).await
    }
}

/// CIRISEdge#1125, the holder's half. A's store takes 25 s to decide a serve:
/// longer than B's silence rule (10 s), shorter than its retirement (three
/// windows). B's silence re-want of the same tag reaches A while A's first
/// ask is still out; A keeps that ask, which no answer has been taken from
/// yet, and the file lands. Before: a repeat of a live tag dropped the ask in
/// flight and asked again, so its answer always came after B's next silence
/// rule or its retirement of A, and a store slower than one silence window
/// never served (the 6 MiB pull between two real stores under contention:
/// `blob_serve_replaced` and `blob_serve_stale` at A, `blob_pull_silent_retired`
/// at B, no chunk in 120 s).
#[tokio::test(start_paused = true)]
async fn a_holder_slow_to_decide_keeps_its_ask_through_the_pullers_silence_rewant() {
    let a_mem = Arc::new(MemStore::new(IdRule::Sha256));
    let slow = Arc::new(SlowServe {
        inner: a_mem.clone(),
        delay: Duration::from_secs(25),
        asks: AtomicUsize::new(0),
    });
    let a = node_over(1, BlobWireConfig::default(), slow.clone(), a_mem);
    let w = World::of(a, node(2, BlobWireConfig::default()));
    let chunks = data(1, 3_000);
    let ids = seed(&w, row(1), &chunks);
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    let Some(end) = within(300, pull.done()).await else {
        panic!(
            "never ended: B {:?} A {:?} asks {}",
            tally(&w.b),
            tally(&w.a),
            slow.asks.load(Ordering::Relaxed)
        );
    };
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    assert_eq!(
        &*w.b.store.get_blob(&ids[0]).await.unwrap().unwrap(),
        &*chunks[0]
    );
    assert!(
        w.b.count(crate::blob::pull::PULL_REWANT_SILENCE) >= 1,
        "B's silence rule did re-want while A was deciding"
    );
    assert_eq!(
        slow.asks.load(Ordering::Relaxed),
        1,
        "A asked its store once"
    );
}

/// The same holder, slow to decide, while a piece stream of its is being
/// read at B for each want: B's silence rule finds the wants quiet and asks
/// A for none of them again. Would catch the wire not telling the puller
/// which wants have a stream open (every duplicate piece on a starved
/// machine followed such a repeat).
#[tokio::test(start_paused = true)]
async fn a_want_whose_stream_is_being_read_is_not_asked_again_at_its_holder() {
    let a_mem = Arc::new(MemStore::new(IdRule::Sha256));
    let slow = Arc::new(SlowServe {
        inner: a_mem.clone(),
        delay: Duration::from_secs(25),
        asks: AtomicUsize::new(0),
    });
    let a = node_over(1, BlobWireConfig::default(), slow.clone(), a_mem);
    let w = World::of(a, node(2, BlobWireConfig::default()));
    let chunks = data(1, 3_000);
    let ids = seed(&w, row(1), &chunks);
    // A's streams for B's first wants are being read, whichever tag B gives.
    let reading: Vec<_> = (0..16)
        .map(|tag| w.b.wire.stream_open(&w.a.peer, tag))
        .collect();
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    let Some(end) = within(300, pull.done()).await else {
        panic!("never ended: B {:?} A {:?}", tally(&w.b), tally(&w.a));
    };
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    assert_eq!(
        &*w.b.store.get_blob(&ids[0]).await.unwrap().unwrap(),
        &*chunks[0]
    );
    assert!(
        w.b.count(crate::blob::pull::PULL_QUIET_IN_STREAM) >= 1,
        "B's silence rule found the want quiet: {:?}",
        tally(&w.b)
    );
    assert_eq!(
        w.b.count(crate::blob::pull::PULL_REWANT_SILENCE),
        0,
        "and did not ask again: {:?}",
        tally(&w.b)
    );
    assert_eq!(w.a.count(crate::blob::serve::SERVE_REPEAT_JOINED), 0);
    assert_eq!(w.a.count(crate::blob::serve::SERVE_REPLACED), 0);
    // A stream that is over is noted no longer.
    drop(reading);
    let again = w.b.wire.stream_open(&w.a.peer, 1);
    drop(again);
}

/// Would catch a livelock under shed at a slow receiver: B's inbox holds 64
/// frames, and each 30,000-byte blob is 100 pieces of 300 bytes, so the
/// holder's streams overrun it. The pieces past a hole are kept, each hole is
/// asked for once its stream ends (at once when its last piece was the one
/// shed), and the file lands whole, with every shed counted and bounded.
#[tokio::test(start_paused = true)]
async fn a_slow_receiver_that_sheds_still_completes_with_bounded_sheds() {
    let w = World::new(
        BlobWireConfig::default(),
        BlobWireConfig {
            inbox: 64,
            ..BlobWireConfig::default()
        },
    );
    let chunks = data(4, 30_000);
    let ids = seed(&w, row(1), &chunks);
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    let Some(end) = within(120, pull.done()).await else {
        panic!("never ended: B {:?} A {:?}", tally(&w.b), tally(&w.a));
    };
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    for (id, ch) in ids.iter().zip(&chunks) {
        assert_eq!(&*w.b.store.get_blob(id).await.unwrap().unwrap(), &**ch);
    }
    let sheds = w.b.count(IN_SHED);
    println!("slow receiver: {:?}", tally(&w.b));
    assert!(
        sheds <= 4 * 100,
        "sheds are bounded by the pieces of the file: {sheds}"
    );
}

/// File rows nobody owes this node, ten a second for a minute: one early scan
/// an interval, since the one before found nothing. Catches a scan per row.
#[tokio::test(start_paused = true)]
async fn file_rows_that_owe_nothing_take_one_early_scan_an_interval() {
    let n = node(9, BlobWireConfig::default());
    pass(60_000).await;
    assert_eq!(n.count(OWED_SCAN_EARLY), 0, "no file row, no early scan");
    for _ in 0..600 {
        n.wire.file_row_came();
        pass(100).await;
    }
    let early = n.count(OWED_SCAN_EARLY);
    assert!((1..=3).contains(&early), "{early} early scans in a minute");
}

/// Files that are owed, ten a second for a minute, none of which can be had:
/// the early scans have a share of each interval and no more.
#[tokio::test(start_paused = true)]
async fn file_rows_that_are_owed_take_a_bounded_share_of_early_scans() {
    let n = node(9, BlobWireConfig::default());
    n.store
        .set_blob_row(row(1), &data(2, 600), Audience::Everyone, false);
    n.store.set_owed(row(1), true);
    pass(60_000).await;
    for _ in 0..600 {
        n.wire.file_row_came();
        pass(100).await;
    }
    let early = n.count(OWED_SCAN_EARLY);
    assert!((3..=9).contains(&early), "{early} early scans in a minute");
}

/// A count function that records, and the record.
fn counting() -> (CountFn, Arc<Mutex<Vec<&'static str>>>) {
    let seen: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let s = Arc::clone(&seen);
    (Arc::new(move |t| s.lock().unwrap().push(t)), seen)
}

/// A store that is to hold `bytes` as the one blob of `row`, and the blob as
/// it arrives from `peer(1)`.
fn arriving(bytes: &Arc<[u8]>) -> (Arc<MemStore>, Arriving) {
    let store = Arc::new(MemStore::new(IdRule::Sha256));
    let ids = store.set_blob_row(
        row(1),
        std::slice::from_ref(bytes),
        Audience::Everyone,
        false,
    );
    let blob = Arriving {
        row: row(1),
        id: ids[0],
        total: u32::try_from(bytes.len()).unwrap(),
        from: peer(1),
        gate: None,
    };
    (store, blob)
}

/// A blob is written to the store as its bytes come and kept at its end.
/// Catches bytes written out of order or twice, and a blob kept before its
/// last byte.
#[tokio::test(start_paused = true)]
async fn an_arriving_blob_is_written_as_it_comes_and_kept_at_its_end() {
    let bytes = data(1, 5_000).remove(0);
    let (store, blob) = arriving(&bytes);
    let (count, _) = counting();
    let (q, pieces) = mpsc::unbounded_channel();
    for part in bytes.chunks(1_300) {
        q.send(Received::Bytes(Arc::from(part))).unwrap();
    }
    assert!(
        store.held_blobs().is_empty(),
        "nothing is kept before the end"
    );
    q.send(Received::All).unwrap();
    let o = receive_blob(&*store, &count, &blob, pieces, Duration::from_mins(1)).await;
    assert_eq!(o, Some(AdoptOutcome::Admitted));
    assert_eq!(store.held_blobs(), vec![blob.id]);
    let got = store.get_blob(&blob.id).await.unwrap().unwrap();
    assert_eq!(&*got, &*bytes, "bytes unchanged");
}

/// The receive gate is a reading of the store, and it was asked before the
/// want went out. Catches a receiver that asks it more than once for a blob,
/// and one that keeps a blob the gate no longer passes when its bytes are in.
#[tokio::test(start_paused = true)]
async fn an_arriving_blob_asks_its_gate_once_and_is_not_kept_past_a_no() {
    let bytes = data(1, 5_000).remove(0);
    let gated = |blob: &mut Arriving| {
        blob.gate = Some(ReceiveGate {
            chunked: false,
            link: BlobLink {
                shaped: false,
                whole_size: 5_000,
            },
        });
    };
    let run = |store: Arc<MemStore>, blob: Arriving| {
        let bytes = Arc::clone(&bytes);
        async move {
            let (count, _) = counting();
            let (q, pieces) = mpsc::unbounded_channel();
            for part in bytes.chunks(1_300) {
                q.send(Received::Bytes(Arc::from(part))).unwrap();
            }
            q.send(Received::All).unwrap();
            receive_blob(&*store, &count, &blob, pieces, Duration::from_mins(1)).await
        }
    };

    let (store, mut blob) = arriving(&bytes);
    gated(&mut blob);
    let id = blob.id;
    assert_eq!(
        run(Arc::clone(&store), blob).await,
        Some(AdoptOutcome::Admitted)
    );
    assert_eq!(store.receive_asks(), 1, "asked once for the blob");

    // The gate passed the want and says no when the bytes are in.
    let (store, mut blob) = arriving(&bytes);
    gated(&mut blob);
    let no = RefusalName::new("unsolicited_blob");
    store.set_receive_script(id, Some(vec![BlobVerdict::Refuse(no.clone())]));
    let o = run(Arc::clone(&store), blob).await;
    assert_eq!(
        o,
        Some(AdoptOutcome::Refused {
            name: no,
            retryable: false
        })
    );
    assert_eq!(store.receive_asks(), 1);
    assert!(store.held_blobs().is_empty(), "nothing is kept");
}

/// What ends a receiver without a blob kept: the wire gives it up (its queue
/// closes), no byte comes for the idle time, more bytes come than the blob's
/// stated length, or the bytes are not the blob's. Catches a receiver left
/// open, and other bytes kept.
#[tokio::test(start_paused = true)]
async fn a_receiver_that_is_given_up_idle_or_fed_other_bytes_keeps_nothing() {
    let bytes = data(1, 5_000).remove(0);
    let idle = Duration::from_mins(1);

    // Given up: no answer, nothing kept.
    let (store, blob) = arriving(&bytes);
    let (count, _) = counting();
    let (q, pieces) = mpsc::unbounded_channel();
    q.send(Received::Bytes(Arc::from(&bytes[..2_000]))).unwrap();
    drop(q);
    assert_eq!(
        receive_blob(&*store, &count, &blob, pieces, idle).await,
        None
    );
    assert!(store.held_blobs().is_empty());

    // Idle: a wait by name, nothing kept, and the task ends.
    let (store, blob) = arriving(&bytes);
    let (count, seen) = counting();
    let (q, pieces) = mpsc::unbounded_channel();
    q.send(Received::Bytes(Arc::from(&bytes[..2_000]))).unwrap();
    let t0 = Instant::now();
    let o = receive_blob(&*store, &count, &blob, pieces, idle).await;
    assert!(matches!(o, Some(AdoptOutcome::Defer { .. })), "{o:?}");
    assert!(t0.elapsed() >= idle);
    assert_eq!(*seen.lock().unwrap(), vec![RECEIVER_IDLE]);
    assert!(store.held_blobs().is_empty());
    drop(q);

    // More than the stated length: not the blob.
    let (store, blob) = arriving(&bytes);
    let (count, _) = counting();
    let (q, pieces) = mpsc::unbounded_channel();
    q.send(Received::Bytes(Arc::clone(&bytes))).unwrap();
    q.send(Received::Bytes(Arc::from(&bytes[..1]))).unwrap();
    q.send(Received::All).unwrap();
    let o = receive_blob(&*store, &count, &blob, pieces, idle).await;
    assert_eq!(o, Some(AdoptOutcome::Mismatch));
    assert!(store.held_blobs().is_empty());

    // Other bytes of the right length: the store's own check refuses them.
    let (store, blob) = arriving(&bytes);
    let (count, _) = counting();
    let (q, pieces) = mpsc::unbounded_channel();
    let mut other = bytes.to_vec();
    other[7] ^= 0xFF;
    q.send(Received::Bytes(Arc::from(other))).unwrap();
    q.send(Received::All).unwrap();
    let o = receive_blob(&*store, &count, &blob, pieces, idle).await;
    assert_eq!(o, Some(AdoptOutcome::Mismatch));
    assert!(store.held_blobs().is_empty());
}

/// The wire opens at most `receivers_max` receivers. Catches a file that
/// never arrives because a blob found no receiver: the blob waits by name and
/// is asked for again, and the whole file lands unchanged.
#[tokio::test(start_paused = true)]
async fn a_file_arrives_whole_with_one_receiver_at_a_time() {
    let cfg = BlobWireConfig {
        receivers_max: 1,
        ..BlobWireConfig::default()
    };
    let w = World::new(BlobWireConfig::default(), cfg);
    let chunks = data(6, 3_000);
    let ids = seed(&w, row(1), &chunks);
    let pull = w.b.blobs.pull(row(1), None).await.expect("started");
    let end = within(300, pull.done())
        .await
        .expect("the pull ended in time");
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    assert!(w.b.count(RECEIVERS_FULL) >= 1, "the bound was reached");
    for (id, c) in ids.iter().zip(&chunks) {
        let got = w.b.store.get_blob(id).await.unwrap().unwrap();
        assert_eq!(&*got, &**c, "bytes unchanged");
    }
    assert_eq!(w.b.count(crate::blob::pull::PULL_STORE_MISMATCH), 0);
}
