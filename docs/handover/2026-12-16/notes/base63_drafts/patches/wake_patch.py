# wake_patch.py test|fix : the node-level witness; the wake itself and its bound
import sys
W='~/edge-wt-1131/src/mesh/'
def patch(p,reps):
    s=open(W+p).read()
    for a,b in reps:
        assert s.count(a)==1,(p,s.count(a),a[:90]); s=s.replace(a,b)
    open(W+p,'w').write(s)
if sys.argv[1]=='test':
    s=open(W+'wire/blob/tests.rs').read().rstrip('\n')+"""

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
    assert!((5..=15).contains(&asked), "{asked} asks for 1,000 rows in 5 s");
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
"""
    open(W+'wire/blob/tests.rs','w').write(s)
    patch('../store_port/mem.rs',[
('''    many_calls: std::sync::atomic::AtomicU64,
''','''    many_calls: std::sync::atomic::AtomicU64,
    /// Every time the store's state was read or written, by any method.
    asks: std::sync::atomic::AtomicU64,
'''),
('''            many_calls: std::sync::atomic::AtomicU64::new(0),
''','''            many_calls: std::sync::atomic::AtomicU64::new(0),
            asks: std::sync::atomic::AtomicU64::new(0),
'''),
('''    fn lock(&self) -> MutexGuard<'_, Inner> {
''','''    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.asks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
'''),
('''    /// How many times `may_receive_many` was called (test helper).
''','''    /// How many times the store was asked anything at all, by any method
    /// (test helper): an upper bound on the questions a plane put to it.
    pub fn asks(&self) -> u64 {
        self.asks.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// How many times `may_receive_many` was called (test helper).
'''),
])
    patch('node/wire_witness_blob_direct.rs',[
('''async fn two_with_blobs(net: &MemNet) -> (Spec, Spec, MeshHandle, MeshHandle) {
''','''async fn two_with_blobs(net: &MemNet) -> (Spec, Spec, MeshHandle, MeshHandle) {
    two_with_blobs_as(net, BlobWireConfig::default()).await
}

/// [`two_with_blobs`], both planes set up as `cfg`.
async fn two_with_blobs_as(
    net: &MemNet,
    cfg: BlobWireConfig,
) -> (Spec, Spec, MeshHandle, MeshHandle) {
'''),
('''    ca.wire.blob = Some(BlobWireConfig::default());
    let mut cb = config(&b, b.layer.clone(), vec![]);
    cb.wire.blob = Some(BlobWireConfig::default());
''','''    ca.wire.blob = Some(cfg.clone());
    let mut cb = config(&b, b.layer.clone(), vec![]);
    cb.wire.blob = Some(cfg);
'''),
('''/// A node whose own store says No ends the pull;''','''/// A file nobody opens: its row comes to B by replication, B's host writes
/// nothing and calls nothing, and B fetches the bytes. Would catch a blob plane
/// that hears of the store's changes only from the host: it scans what it is
/// owed when a peer links and then never again (CIRISEdge#1153).
#[tokio::test]
async fn node_a_file_whose_row_comes_by_replication_is_fetched_without_a_host_call() {
    let net = MemNet::new(33);
    let cfg = BlobWireConfig {
        owed_scan_every_ms: 200,
        ..BlobWireConfig::default()
    };
    let (a, b, ma, mb) = two_with_blobs_as(&net, cfg).await;
    // The scans the start and the link asked for are over.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let chunks: Vec<Arc<[u8]>> = (0u8..3).map(|i| Arc::from(vec![i + 1; 4_000])).collect();
    let row = RowId([0x5C; 32]);
    let ids = a.store.set_blob_row(row, &chunks, Audience::Everyone, true);
    b.store
        .set_blob_row(row, &chunks, Audience::Everyone, false);
    b.store.set_holders(row, Holders::Peers(vec![a.me.clone()]));
    b.store.set_owed(row, true);
    put(&a, &ma, b"the file's row").await;
    eventually("B holds the row", || async {
        holds(&b, b"the file's row").await
    })
    .await;
    let t0 = tokio::time::Instant::now();
    while b.store.held_blobs().len() < ids.len() {
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "B holds {} of {}: {:?}",
            b.store.held_blobs().len(),
            ids.len(),
            mb.metrics_totals()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// A node whose own store says No ends the pull;'''),
])
else:
    patch('node.rs',[('''                            sh2.changed.bump();
                            // HOOKUP direct: standing may have changed.
                            if let Some(d) = &sh2.direct {
                                d.standing_changed(None);
                            }
''','''                            sh2.store_moved();
'''),
('''        self.sh.changed.bump();
        // HOOKUP direct: standing may have changed.
        if let Some(d) = &self.sh.direct {
            d.standing_changed(None);
        }
        // HOOKUP blob: parked pulls ask again, owed blobs are scanned.
        if let Some(b) = self.sh.blob.get() {
            b.store_changed();
        }
''','''        self.sh.store_moved();
'''),
('''    fn bump_links(&self) {
''','''    /// The store holds a row it did not hold before: the one place every plane
    /// hears of it, whoever wrote the row (CIRISEdge#1153). A new plane
    /// subscribes to `changed` or is called here, and bounds its own reads.
    ///
    /// | plane | hears by | reads |
    /// |---|---|---|
    /// | replication, media links waiting to open | `changed` | at once |
    /// | dial policy | `changed` | one per `HELD_RECHECK_MS` |
    /// | mailbox, rooms voice | `changed` | on their own tick |
    /// | MLS | `changed` | one per `MLS_READ_GAP_MS` |
    /// | late reader (disclosures) | `changed`, `admitted` | its own pace |
    /// | direct | called here | standing of the peers it has |
    /// | blob | called here | one per 500 ms; owed files one per 30 s |
    /// | onion | not told: reads its relays every 30 s | |
    /// | call roster | not told: the host hands it over | |
    fn store_moved(&self) {
        self.changed.bump();
        // HOOKUP direct: standing may have changed.
        if let Some(d) = &self.direct {
            d.standing_changed(None);
        }
        // HOOKUP blob: parked pulls ask again, owed blobs are scanned.
        if let Some(b) = self.blob.get() {
            b.store_changed();
        }
    }

    fn bump_links(&self) {
''')])
    patch('wire/blob.rs',[
('''    /// The store's change mark moved.
    pub fn store_changed(&self) {
        self.put(BlobIn::StoreChanged);
    }
''','''    /// The store's change mark moved. One mark waits in the inbox at a time:
    /// the store admits rows faster than this plane reads for them, and a row
    /// takes no place a frame could have.
    pub fn store_changed(&self) {
        if !self
            .mark_queued
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            self.put(BlobIn::StoreChanged);
        }
    }
'''),
('''    /// Pieces shed at the inbox, noted for the puller.
    shed: ShedNotes,
}
''','''    /// Pieces shed at the inbox, noted for the puller.
    shed: ShedNotes,
    /// True while a change mark waits in the inbox.
    mark_queued: Arc<std::sync::atomic::AtomicBool>,
}
'''),
('''        (Self { tx, count, shed }, blobs, task)
''','''        let wire = Self {
            tx,
            count,
            shed,
            mark_queued,
        };
        (wire, blobs, task)
'''),
('''        let task = BlobWireTask {
            shed: Arc::clone(&shed),
''','''        let mark_queued = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let task = BlobWireTask {
            shed: Arc::clone(&shed),
            mark_queued: Arc::clone(&mark_queued),
'''),
('''    pulls_held: Arc<std::sync::atomic::AtomicBool>,
    serve: ServeBook,
''','''    pulls_held: Arc<std::sync::atomic::AtomicBool>,
    /// A change mark waits in the inbox ([`BlobWire::store_changed`]).
    mark_queued: Arc<std::sync::atomic::AtomicBool>,
    serve: ServeBook,
'''),
("""/// The wire's settings.
#[derive(Debug, Clone)]
pub struct BlobWireConfig {""","""/// The least time between two reads of the store for its changes, in
/// milliseconds. The store's mark moves on every admitted row; each read asks
/// again for every parked pull and every held want, so the changes inside the
/// gap are one read when it is up.
const STORE_CHANGE_GAP_MS: u64 = 500;

/// The wire's settings.
#[derive(Debug, Clone)]
pub struct BlobWireConfig {"""),
("""            owed_last_ms: None,
""","""            owed_last_ms: None,
            changed_last_ms: None,
            changed_pending: false,
"""),
("""    owed_last_ms: Option<u64>,
""","""    owed_last_ms: Option<u64>,
    /// When the store's changes were last read, and whether it has changed
    /// since ([`STORE_CHANGE_GAP_MS`]).
    changed_last_ms: Option<u64>,
    changed_pending: bool,
"""),
("""                receipt_due,
                self.owed_due(),
""","""                receipt_due,
                self.owed_due(),
                self.changed_due(),
"""),
("""                    self.expire_pending();
                    self.reask_gated();
                    if self.owed_due()""","""                    self.expire_pending();
                    self.reask_gated();
                    if self.changed_due().is_some_and(|at| at <= self.clock.now_ms()) {
                        self.store_moved();
                    }
                    if self.owed_due()"""),
("""            BlobIn::StoreChanged => {
                let p = self.pull_in(PullIn::StoreChanged);
                self.run_pull(p);
                self.start_owed_scan(false);
                self.reask_gated();
                self.start_cut_scan();
            }
""","""            BlobIn::StoreChanged => {
                // Cleared before the read: a change after this is a new mark.
                self.mark_queued
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                self.store_moved();
            }
"""),
("""    /// When a coalesced owed scan is due, if one is.
""","""    /// The store's mark moved: the parked pulls, the held wants, the owed list
    /// and the cut files are read again, at once or when the gap is up.
    fn store_moved(&mut self) {
        let now = self.clock.now_ms();
        let early = self
            .changed_last_ms
            .is_some_and(|last| now.saturating_sub(last) < STORE_CHANGE_GAP_MS);
        self.changed_pending = early;
        if early {
            return;
        }
        self.changed_last_ms = Some(now);
        let p = self.pull_in(PullIn::StoreChanged);
        self.run_pull(p);
        self.start_owed_scan(false);
        self.reask_gated();
        self.start_cut_scan();
    }

    /// When the changes inside the gap are due to be read, if there are any.
    fn changed_due(&self) -> Option<u64> {
        let last = self.changed_last_ms.filter(|_| self.changed_pending)?;
        Some(last.saturating_add(STORE_CHANGE_GAP_MS))
    }

    /// When a coalesced owed scan is due, if one is.
"""),
])
