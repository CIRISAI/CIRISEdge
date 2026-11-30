//! Tests of the blob wire. Run with `-- mesh::wire::blob`.
//!
//! Two nodes, each with a real wire task, a real pacer (over the in-memory
//! egress) and the in-memory store, are joined by a pump that carries control
//! frames and the pacer's sent units from one to the other. Time is tokio's
//! paused clock.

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
    _shutdown: watch::Sender<bool>,
}

impl Node {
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
    let egress = MemEgress::new();
    let gate = PieceGate::new();
    let (done_tx, done_rx) = mpsc::channel(256);
    let (pacer_task, pacer) = PacerTask::with_gate(
        egress.clone(),
        egress.clone(),
        Some(Arc::clone(&gate)),
        Some(done_tx),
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
    let me = peer(n);
    let (wire, blobs, task) = BlobWire::new(
        cfg,
        hub.clone(),
        store.clone(),
        Arc::new(TClock(Instant::now())),
        pacer,
        Arc::clone(&gate),
        done_rx,
        count,
        shutdown_rx,
        me.clone(),
    );
    tokio::spawn(task.run());
    Node {
        peer: me,
        wire: Arc::new(wire),
        blobs,
        store,
        hub,
        egress,
        gate,
        counts,
        _shutdown: shutdown_tx,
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
}

impl World {
    fn new(cfg_a: BlobWireConfig, cfg_b: BlobWireConfig) -> Self {
        let a = node(1, cfg_a);
        let b = node(2, cfg_b);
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
                    let sent = r.egress.sent();
                    for (_, q) in sent.iter().skip(r.seen) {
                        if q.link == r.from_link {
                            if let Some(Frame::Blob(bf)) = unit_frame(q) {
                                r.to.on_frame(r.to_link, Some(r.from_peer.clone()), bf);
                            }
                        }
                    }
                    r.seen = sent.len();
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
    let w = World::new(BlobWireConfig::default(), BlobWireConfig::default());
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
