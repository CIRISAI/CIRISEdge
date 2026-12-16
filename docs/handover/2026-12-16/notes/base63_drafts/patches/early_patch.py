# early_patch.py : on top of wake_patch fix. A file row admitted asks for one early owed scan.
import sys
R=sys.argv[1]+'/src/'
def patch(p,reps):
    s=open(R+p).read()
    for a,b in reps:
        assert s.count(a)==1,(p,s.count(a),a[:90]); s=s.replace(a,b)
    open(R+p,'w').write(s)
patch('store_port.rs',[('''/// Whether a family header names a revocation.
''','''/// Whether a family header is a file row's (`file:{version}`): a row whose
/// bytes this node may be owed.
#[must_use]
pub fn is_file_family(family: &str) -> bool {
    family.starts_with("file:")
}

/// Whether a family header names a revocation.
''')])
patch('mesh/driver.rs',[
('''pub struct AdmittedWake {
    tx: watch::Sender<u64>,
}
''','''pub struct AdmittedWake {
    tx: watch::Sender<u64>,
    /// How many of the rows admitted were file rows.
    files: std::sync::atomic::AtomicU64,
}
'''),
('''            tx: watch::Sender::new(0),
        }
    }
''','''            tx: watch::Sender::new(0),
            files: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// A file row is among the rows the next [`Self::bump`] tells of. Called
    /// before it, so whoever wakes reads the count with the row in it.
    pub fn note_file(&self) {
        self.files.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// How many file rows were admitted.
    pub fn files(&self) -> u64 {
        self.files.load(std::sync::atomic::Ordering::SeqCst)
    }
'''),
('''                let mut again = Vec::new();
                if wanted && self.intake.is_some() {
                    let facts = s.row_facts(&bytes);
''','''                let mut again = Vec::new();
                // Read off the facts this rule decodes anyway. A seat has no
                // such rule and decodes nothing here, so it never tells of one.
                let mut file_row = false;
                if wanted && self.intake.is_some() {
                    let facts = s.row_facts(&bytes);
                    file_row = facts
                        .as_ref()
                        .is_some_and(|f| crate::store_port::is_file_family(&f.family));
'''),
('''                let mut admitted = matches!(outcome, PutOutcome::Admitted);
                let mut events = vec![Event::Applied {
''','''                let mut admitted = matches!(outcome, PutOutcome::Admitted);
                if admitted && file_row {
                    self.admitted.note_file();
                }
                let mut events = vec![Event::Applied {
'''),
])
patch('mesh/node.rs',[
('''            let mut rx = sh.admitted.subscribe();
            let mut sd = shutdown_rx.clone();
            sh.spawn(async move {
                loop {
''','''            let mut rx = sh.admitted.subscribe();
            let mut sd = shutdown_rx.clone();
            sh.spawn(async move {
                let mut files = 0;
                loop {
'''),
('''                            sh2.store_moved();
''','''                            let now = sh2.admitted.files();
                            if std::mem::replace(&mut files, now) != now {
                                if let Some(b) = sh2.blob.get() {
                                    b.file_row_came();
                                }
                            }
                            sh2.store_moved();
'''),
])
patch('mesh/wire/blob.rs',[
('''/// An owed scan was asked for while one ran''','''/// How long after a file row is admitted its early owed scan runs: the rows
/// that come with it (its room's keys, the sender's receipt) are in by then.
const OWED_EARLY_MS: u64 = 1_500;
/// How many early scans one interval takes. One that finds nothing owed ends
/// them until the interval is up.
///
/// Two waits of up to [`OWED_SCAN_EVERY_MS`] are left on purpose, since each
/// scan has the store read through its file rows: a file whose grant (the row
/// that lets this node have it) comes after its early scan, and a file that
/// comes once the interval's early scans are used up.
const OWED_EARLY_MAX: u8 = 3;
/// An owed scan ran before its interval was up, for a file row just admitted.
pub const OWED_SCAN_EARLY: &str = "blob_wire_owed_scan_early";
/// An owed scan was asked for while one ran'''),
('''    /// True while a change mark waits in the inbox.
    mark_queued: Arc<std::sync::atomic::AtomicBool>,
''','''    /// True while a change mark waits in the inbox.
    mark_queued: Arc<std::sync::atomic::AtomicBool>,
    /// A file row was admitted since the last change mark was read.
    file_came: Arc<std::sync::atomic::AtomicBool>,
'''),
('''    /// A change mark waits in the inbox ([`BlobWire::store_changed`]).
    mark_queued: Arc<std::sync::atomic::AtomicBool>,
''','''    /// A change mark waits in the inbox ([`BlobWire::store_changed`]).
    mark_queued: Arc<std::sync::atomic::AtomicBool>,
    file_came: Arc<std::sync::atomic::AtomicBool>,
    /// When the early owed scan is due, if a file row asked for one.
    early_at: Option<u64>,
    /// When the interval the early scans are counted in began, and how many
    /// it took.
    early_since: u64,
    early_taken: u8,
    /// The scan that runs now is an early one.
    early_runs: bool,
'''),
('''            mark_queued: Arc::clone(&mark_queued),
''','''            mark_queued: Arc::clone(&mark_queued),
            file_came: Arc::clone(&file_came),
            early_at: None,
            early_since: 0,
            early_taken: 0,
            early_runs: false,
'''),
('''        let mark_queued = Arc::new(std::sync::atomic::AtomicBool::new(false));
''','''        let mark_queued = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let file_came = Arc::new(std::sync::atomic::AtomicBool::new(false));
'''),
('''            mark_queued,
        };
''','''            mark_queued,
            file_came,
        };
'''),
('''    /// The store's change mark moved. One mark''','''    /// Replication admitted a file row: what this node is owed is read soon,
    /// not at the end of the interval. Called before [`Self::store_changed`].
    pub fn file_row_came(&self) {
        self.file_came
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.store_changed();
    }

    /// The store's change mark moved. One mark'''),
('''                    .store(false, std::sync::atomic::Ordering::SeqCst);
                self.store_moved();
''','''                    .store(false, std::sync::atomic::Ordering::SeqCst);
                if self
                    .file_came
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
                {
                    self.ask_early_scan();
                }
                self.store_moved();
'''),
('''            BlobIn::Owed { rows, next } => {
                self.scanning = false;
''','''            BlobIn::Owed { rows, next } => {
                self.scanning = false;
                if std::mem::take(&mut self.early_runs) && rows.is_empty() {
                    self.early_taken = OWED_EARLY_MAX;
                }
'''),
('''    /// When a coalesced owed scan is due, if one is.
    fn owed_due(&self) -> Option<u64> {
        if !self.owed_pending || self.scanning {
            return None;
        }
        Some(
            self.owed_last_ms
                .map_or(0, |l| l.saturating_add(self.owed_every_ms)),
        )
    }
''','''    /// A file row came: one early scan, unless this interval had its share.
    fn ask_early_scan(&mut self) {
        let now = self.clock.now_ms();
        if now.saturating_sub(self.early_since) >= self.owed_every_ms {
            self.early_since = now;
            self.early_taken = 0;
        }
        if self.early_at.is_none() && self.early_taken < OWED_EARLY_MAX {
            self.early_taken += 1;
            self.early_at = Some(now.saturating_add(OWED_EARLY_MS));
        }
    }

    /// When the next owed scan is due, if one is: a coalesced one at the end
    /// of the interval, or the early one a file row asked for.
    fn owed_due(&self) -> Option<u64> {
        if self.scanning {
            return None;
        }
        let regular = self.owed_pending.then(|| {
            self.owed_last_ms
                .map_or(0, |l| l.saturating_add(self.owed_every_ms))
        });
        regular.into_iter().chain(self.early_at).min()
    }
'''),
('''                        self.start_owed_scan(false);
                    }
''','''                        let early = self.early_due();
                        self.start_owed_scan(early);
                    }
'''),
('''        self.owed_last_ms = Some(at);
        self.count(OWED_SCAN_RAN);
''','''        self.owed_last_ms = Some(at);
        self.early_runs = self.early_due();
        if self.early_runs {
            self.early_at = None;
            self.count(OWED_SCAN_EARLY);
        }
        self.count(OWED_SCAN_RAN);
'''),
('''    /// A file row came: one early scan,''','''    /// Whether the early scan's time is up.
    fn early_due(&self) -> bool {
        self.early_at.is_some_and(|at| at <= self.clock.now_ms())
    }

    /// A file row came: one early scan,'''),
])
W=R+'mesh/wire/blob/tests.rs'
s=open(W).read().rstrip('\n')+'''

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
'''
open(W,'w').write(s)
patch('mesh/node/wire_witness_blob_direct.rs',[('''/// A node whose own store says No ends the pull;''','''/// The same with the interval a node runs with: a file that comes just after a
/// scan is fetched seconds later, not at the end of the interval.
#[tokio::test]
async fn node_a_file_that_comes_just_after_a_scan_does_not_wait_for_the_next() {
    let net = MemNet::new(34);
    let a = spec(&net, "we-a", 0xC3);
    let b = spec(&net, "we-b", 0xC4);
    learn(&a, &b);
    learn(&b, &a);
    // B reads the rule for what it takes in, as a node that is no seat does:
    // it decodes each row it wanted, and knows a file row by that.
    b.store.set_own_node(b.me.clone(), &[]);
    b.store.set_serve_seats(vec![PeerRef::new("urn:test:a-seat")]);
    let mut ca = config(&a, a.layer.clone(), vec![b.dest]);
    ca.wire.blob = Some(BlobWireConfig::default());
    let mut cb = config(&b, b.layer.clone(), vec![]);
    cb.wire.blob = Some(BlobWireConfig::default());
    let ma = Mesh::start(ca).await.unwrap();
    let mb = Mesh::start(cb).await.unwrap();
    eventually("a and b attributed", || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;
    // The scans the start and the link asked for are over.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let chunks: Vec<Arc<[u8]>> = (0u8..3).map(|i| Arc::from(vec![i + 1; 4_000])).collect();
    let row = RowId([0x5D; 32]);
    let ids = a.store.set_blob_row(row, &chunks, Audience::Everyone, true);
    b.store
        .set_blob_row(row, &chunks, Audience::Everyone, false);
    b.store.set_holders(row, Holders::Peers(vec![a.me.clone()]));
    b.store.set_owed(row, true);
    let facts = crate::store_port::RowFacts {
        everyone: false,
        revocation: false,
        signer: Arc::clone(&a.me.0),
        family: Arc::from("file:v1"),
        names: vec![],
    };
    let bytes = crate::store_port::mem::facts_bytes(&facts, b"the file's row");
    put(&a, &ma, &bytes).await;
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

/// A node whose own store says No ends the pull;''')])
