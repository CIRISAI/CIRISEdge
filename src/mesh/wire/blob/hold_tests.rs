//! The host's switch for the pulls nobody asked for ([`Blobs::hold_owed`],
//! CIRISEdge#1154).

use super::*;

/// The chunks B asked A for, in order.
type Wanted = Arc<Mutex<Vec<BlobId>>>;

/// A holder A and a puller B that scans its owed list every 100 ms.
struct Pair {
    a: Node,
    b: Node,
    wanted: Wanted,
    stop: Arc<AtomicBool>,
}

impl Drop for Pair {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl Pair {
    /// Linked, with the scans of the start and of the link behind them.
    async fn new() -> Self {
        let a = node(1, BlobWireConfig::default());
        let b = node(
            2,
            BlobWireConfig {
                owed_scan_every_ms: 100,
                owed_max: OwedMax::Any,
                ..BlobWireConfig::default()
            },
        );
        let stop = Arc::new(AtomicBool::new(false));
        let wanted: Wanted = Arc::default();
        let (noted, to_a) = (wanted.clone(), a.peer.clone());
        let told: Told = Arc::new(move |_, to, frame| {
            if let BlobFrame::Want { wants, .. } = frame {
                if *to == to_a {
                    noted
                        .lock()
                        .unwrap()
                        .extend(wants.iter().map(|w| w.blob_id));
                }
            }
            true
        });
        connect_told(&b, &a, (20, 10), &stop, told);
        pass(500).await;
        Self { a, b, wanted, stop }
    }

    /// A has a file of forty chunks that B's store lists as owed.
    fn owe(&self, r: RowId) -> Vec<BlobId> {
        let chunks = data(40, 2_000 + usize::from(r.0[0]));
        self.a
            .store
            .set_blob_row(r, &chunks, Audience::Everyone, true);
        let ids = self
            .b
            .store
            .set_blob_row(r, &chunks, Audience::Everyone, false);
        self.b
            .store
            .set_holders(r, Holders::Peers(vec![self.a.peer.clone()]));
        self.b.store.set_owed(r, true);
        self.b.wire.store_changed();
        ids
    }

    /// Wait until B has some of the file, and not all.
    async fn part_of(&self, ids: &[BlobId]) {
        for _ in 0..2_000 {
            let n = self.held_of(ids);
            assert!(n < ids.len(), "the pull was over before it was seen");
            if n > 0 {
                return;
            }
            pass(1).await;
        }
        panic!("the owed pull never stored a chunk");
    }

    /// Wait until B has the whole file.
    async fn whole(&self, ids: &[BlobId], what: &str) {
        for _ in 0..1_000 {
            if self.held_of(ids) == ids.len() {
                return;
            }
            pass(10).await;
        }
        panic!("{what}: {} of {} chunks", self.held_of(ids), ids.len());
    }

    fn held_of(&self, ids: &[BlobId]) -> usize {
        let held = self.b.store.held_blobs();
        ids.iter().filter(|i| held.contains(i)).count()
    }
}

/// Catches a hold that only stops new pulls, one that drops what was stored,
/// and a release that does not bring the file back.
#[tokio::test(start_paused = true)]
async fn a_running_owed_pull_ends_by_name_and_goes_on_from_its_stored_chunks() {
    let w = Pair::new().await;
    let ids = w.owe(row(1));
    w.part_of(&ids).await;
    assert!(!w.b.blobs.owed_held());
    w.b.blobs.hold_owed(true);
    assert!(w.b.blobs.owed_held());
    // What was on its way has arrived.
    pass(500).await;
    assert_eq!(w.b.count(OWED_HOLD_ON), 1);
    assert_eq!(w.b.count(OWED_PULL_HELD), 1);
    let stored = w.b.store.held_blobs();
    assert!(!stored.is_empty() && stored.len() < ids.len());
    w.wanted.lock().unwrap().clear();
    pass(60_000).await;
    assert_eq!(w.b.store.held_blobs().len(), stored.len(), "nothing came");
    assert!(w.wanted.lock().unwrap().is_empty(), "nothing was asked for");

    w.b.blobs.hold_owed(false);
    w.whole(&ids, "after the release").await;
    assert!(!w.b.blobs.owed_held());
    assert_eq!(w.b.count(OWED_HOLD_OFF), 1);
    let wanted = w.wanted.lock().unwrap();
    assert!(
        wanted.iter().all(|i| !stored.contains(i)),
        "a stored chunk was asked for again"
    );
}

/// A person opens one file and joins the pull of another. Catches a hold that
/// stops what the host asked for.
#[tokio::test(start_paused = true)]
async fn a_file_the_host_opens_or_joins_comes_while_owed_pulls_are_held() {
    let w = Pair::new().await;
    let joined = w.owe(row(1));
    w.part_of(&joined).await;
    let pull = w.b.blobs.pull(row(1), None).await.expect("joined");
    w.b.blobs.hold_owed(true);
    let end = within(60, pull.done()).await.expect("ended");
    assert!(matches!(end, PullEnd::Complete { .. }), "joined: {end:?}");
    assert_eq!(w.held_of(&joined), joined.len());
    assert_eq!(w.b.count(OWED_PULL_HELD), 0, "a host pull was ended");

    let opened = w.owe(row(2));
    let other = w.owe(row(3));
    pass(5_000).await;
    assert_eq!(w.held_of(&opened), 0, "nobody has opened it yet");
    let pull = w.b.blobs.pull(row(2), None).await.expect("started");
    let end = within(60, pull.done()).await.expect("ended");
    assert!(matches!(end, PullEnd::Complete { .. }), "opened: {end:?}");
    assert_eq!(w.held_of(&opened), opened.len());
    assert_eq!(w.held_of(&other), 0, "the one nobody opened stays away");
}

/// Catches a scan while held (a store change, a file row, a new link, the
/// timer), a release that scans twice or not at all, and a repeated call that counts.
#[tokio::test(start_paused = true)]
async fn no_scan_runs_while_held_and_one_runs_at_the_release() {
    let w = Pair::new().await;
    // A change inside the interval leaves a scan waiting for its turn.
    w.b.wire.store_changed();
    w.b.wire.file_row_came();
    pass(10).await;
    w.b.blobs.hold_owed(true);
    pass(1_000).await;
    let before = w.b.count(OWED_SCAN_RAN);
    let ids = w.owe(row(1));
    for _ in 0..50 {
        w.b.wire.file_row_came();
        pass(100).await;
    }
    w.b.blobs.hold_owed(true);
    let c = node(3, BlobWireConfig::default());
    let _ = connect(&w.b, &c, (21, 30), &w.stop);
    pass(60_000).await;
    assert_eq!(w.b.count(OWED_SCAN_RAN), before, "a scan ran while held");
    assert_eq!(w.held_of(&ids), 0);
    assert_eq!(
        w.b.count(OWED_HOLD_ON),
        1,
        "the second call changed nothing"
    );

    w.b.blobs.hold_owed(false);
    w.b.blobs.hold_owed(false);
    pass(50).await;
    assert_eq!(w.b.count(OWED_SCAN_RAN), before + 1, "one scan, at once");
    assert_eq!(w.b.count(OWED_HOLD_OFF), 1);
    w.whole(&ids, "the file that came while held").await;
}

/// More files are owed than one scan reads. Catches a release that goes on
/// from where the last scan stopped: the pulls the hold ended are behind it.
#[tokio::test(start_paused = true)]
async fn the_scan_after_a_release_reads_the_owed_list_from_its_start() {
    let w = Pair::new().await;
    let one_scan = OWED_PAGE * OWED_PAGES;
    for n in 0..one_scan + 10 {
        let mut id = [0x40; 32];
        id[1..3].copy_from_slice(&u16::try_from(n).unwrap().to_be_bytes());
        w.b.store.set_owed(RowId(id), true);
    }
    w.b.wire.store_changed();
    pass(1_000).await;
    w.b.blobs.hold_owed(true);
    pass(1_000).await;
    assert_eq!(w.b.count(OWED_PULL_HELD), one_scan);
    let asked = w.b.store.owed_asks().len();
    w.b.blobs.hold_owed(false);
    pass(50).await;
    let asks = w.b.store.owed_asks();
    assert_eq!(asks[asked].0, None, "read from its start");
}
