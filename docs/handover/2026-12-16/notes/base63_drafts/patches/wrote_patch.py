# wrote_patch.py <root> test|fix : on top of wake + early. The node's own writes and accord rows wake every plane.
import sys
R=sys.argv[1]+'/src/'
def patch(p,reps):
    s=open(R+p).read()
    for a,b in reps:
        assert s.count(a)==1,(p,s.count(a),a[:90]); s=s.replace(a,b)
    open(R+p,'w').write(s)
if sys.argv[2]=='fix':
    patch('mesh/node.rs',[
    ('''    fn store_moved(&self) {
        self.changed.bump();
''','''    ///
    /// Told of: a host's write, rows admitted by replication or from the accord
    /// set, the blob plane's own receipts, and the MLS rows the node places.
    /// Returns the count `changed` fired to, so a plane can tell its own fire.
    fn store_moved(&self) -> u64 {
        let at = self.changed.bump_get();
'''),
    ('''        if let Some(b) = self.blob.get() {
            b.store_changed();
        }
    }

    fn bump_links''','''        if let Some(b) = self.blob.get() {
            b.store_changed();
        }
        at
    }

    fn bump_links'''),
    ('''            own = Some((seen, sh.changed.bump_get()));
''','''            own = Some((seen, sh.store_moved()));
'''),
    ('''                task.set_quiet(sh.life.quiet.subscribe());
                sh.spawn(task.run());
                let _ = sh.blob.set''','''                task.set_quiet(sh.life.quiet.subscribe());
                let node = Arc::downgrade(&sh);
                task.set_on_write(Arc::new(move || {
                    if let Some(sh) = node.upgrade() {
                        sh.store_moved();
                    }
                }));
                sh.spawn(task.run());
                let _ = sh.blob.set'''),
    # accord
    ('''/// the next item lands.
#[allow(clippy::too_many_lines)] // one intake worker with its retry loop
''','''/// the next item lands. `wrote` is set when the store took a row it did not
/// hold.
#[allow(clippy::too_many_lines)] // one intake worker with its retry loop
'''),
    ('''    item: AccordItem,
    first: bool,
) -> bool {
''','''    item: AccordItem,
    first: bool,
    wrote: &mut bool,
) -> bool {
'''),
    ('''                waiting = tokens.contains(&"mesh_peer_apply_waiting");
''','''                waiting = tokens.contains(&"mesh_peer_apply_waiting");
                *wrote |= tokens.contains(&"mesh_peer_apply_admitted");
'''),
    ('''            Ok(out) => match accord_object_verdict(&out) {
                ObjectVerdict::Applied => {
''','''            Ok(out) => match accord_object_verdict(&out) {
                ObjectVerdict::Applied => {
                    *wrote |= matches!(out, PutOutcome::Admitted);
'''),
    ('''    let mut waiting: Vec<AccordItem> = Vec::new();
    let mut passes = 0u32;
    loop {
        // With items waiting the worker also wakes on a timer, so a bundle
        // that is the LAST item of the set is tried again without another
        // item having to arrive.
        let item = if waiting.is_empty() {
            match rx.recv().await {
                Some(i) => Some(i),
                None => return,
            }
        } else {
            tokio::select! {
                i = rx.recv() => match i {
                    Some(i) => Some(i),
                    None => return,
                },
                () = tokio::time::sleep(ACCORD_RETRY) => None,
            }
        };
''','''    let mut waiting: Vec<AccordItem> = Vec::new();
    let mut passes = 0u32;
    // When the planes are told of the rows taken since they last were: one
    // wake for the whole set, not one a row.
    let mut tell_at: Option<tokio::time::Instant> = None;
    loop {
        // With items waiting the worker also wakes on a timer, so a bundle
        // that is the LAST item of the set is tried again without another
        // item having to arrive.
        let item = tokio::select! {
            i = rx.recv() => match i {
                Some(i) => Some(i),
                None => {
                    if tell_at.is_some() {
                        sh.admitted.bump();
                    }
                    return;
                }
            },
            () = tokio::time::sleep(ACCORD_RETRY), if !waiting.is_empty() => None,
            () = async {
                match tell_at {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            } => {
                tell_at = None;
                sh.admitted.bump();
                continue;
            }
        };
        let mut wrote = false;
'''),
    ('''item.clone(), true).await {''','''item.clone(), true, &mut wrote).await {'''),
    ('''w.clone(), false).await {''','''w.clone(), false, &mut wrote).await {'''),
    ('''        if passes >= ACCORD_RETRY_PASSES && !waiting.is_empty() {
''','''        if wrote && tell_at.is_none() {
            tell_at = Some(tokio::time::Instant::now() + ACCORD_TELL);
        }
        if passes >= ACCORD_RETRY_PASSES && !waiting.is_empty() {
'''),
    ('''const ACCORD_RETRY: Duration = Duration::from_millis(500);
''','''const ACCORD_RETRY: Duration = Duration::from_millis(500);
/// How long after an accord row is taken the node's planes are told: the rest
/// of the set is in by then, and is told of with it.
const ACCORD_TELL: Duration = Duration::from_millis(250);
'''),
    ])
    patch('mesh/wire/blob.rs',[
    ('''    ReceiptDone {
        row: RowId,
        sha: BlobId,
        state: ReceiptState,
        done: bool,
    },
''','''    ReceiptDone {
        row: RowId,
        sha: BlobId,
        state: ReceiptState,
        made: Made,
    },
'''),
    ('''    CutScanned {
        gone: Vec<(RowId, BlobId)>,
    },
''','''    CutScanned {
        gone: Vec<(RowId, BlobId)>,
        /// A `none` was written to the store.
        wrote: bool,
    },
'''),
    ('''                state,
                done,
            } => self.receipt_done(row, sha, state, done),
            BlobIn::CutScanned { gone } => {
                self.cutting = false;
''','''                state,
                made,
            } => self.receipt_done(row, sha, state, made),
            BlobIn::CutScanned { gone, wrote } => {
                self.cutting = false;
                if wrote {
                    self.note_write();
                }
'''),
    ('''    fn receipt_done(&mut self, row: RowId, sha: BlobId, state: ReceiptState, done: bool) {
        let here = state == ReceiptState::Here;
        self.receipts_inflight.remove(&(sha, here));
        if !done {
            return;
        }
''','''    fn receipt_done(&mut self, row: RowId, sha: BlobId, state: ReceiptState, made: Made) {
        let here = state == ReceiptState::Here;
        self.receipts_inflight.remove(&(sha, here));
        match made {
            Made::NotYet => return,
            Made::Wrote => self.note_write(),
            Made::Elsewhere => {}
        }
'''),
    ('''    /// When the changes inside the gap are due''','''    /// The plane wrote a row of its own: the node is told when the gap is up,
    /// once for every row written until then.
    fn note_write(&mut self) {
        if self.tell_write_at.is_none() {
            self.tell_write_at = Some(self.clock.now_ms().saturating_add(STORE_CHANGE_GAP_MS));
        }
    }

    /// When the changes inside the gap are due'''),
    ('''                self.changed_due(),
''','''                self.changed_due(),
                self.tell_write_at,
'''),
    ('''                    if self.changed_due().is_some_and(''','''                    if self
                        .tell_write_at
                        .is_some_and(|at| at <= self.clock.now_ms())
                    {
                        self.tell_write_at = None;
                        (self.on_write)();
                    }
                    if self.changed_due().is_some_and('''),
    ('''    changed_pending: bool,
''','''    changed_pending: bool,
    /// When the node is told of the receipts this plane wrote, if it wrote any.
    tell_write_at: Option<u64>,
    /// Tells the node that its store holds a new row.
    on_write: Arc<dyn Fn() + Send + Sync>,
'''),
    ('''            changed_pending: false,
''','''            changed_pending: false,
            tell_write_at: None,
            on_write: Arc::new(|| {}),
'''),
    ('''    /// Run until shutdown.
    pub async fn run(mut self) {
''','''    /// `f` is called after this plane wrote rows of its own, at most once per
    /// [`STORE_CHANGE_GAP_MS`]: the node tells its other planes.
    pub fn set_on_write(&mut self, f: Arc<dyn Fn() + Send + Sync>) {
        self.on_write = f;
    }

    /// Run until shutdown.
    pub async fn run(mut self) {
'''),
    ('''/// Draft the node's own receipt, sign it and put it. `Ok(true)`: it is held
/// (or handed to the host); `Ok(false)`: the store could not yet.
''','''/// What became of an own receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Made {
    /// The store holds a row it did not hold before.
    Wrote,
    /// The store held it already, or the host signs it.
    Elsewhere,
    /// The store could not yet, or did not keep it.
    NotYet,
}

/// Draft the node's own receipt, sign it and put it.
'''),
    ('''    host: &mpsc::Sender<BlobEvent>,
) -> bool {
    let signed''','''    host: &mpsc::Sender<BlobEvent>,
) -> Made {
    let signed'''),
    ('''                count(BLOB_EVENT_LOST);
            }
            return true;
        }
        Err(_) => {
            count(RECEIPT_WAITING);
            return false;
        }
    };
    let Ok(statement) = store.sign_blob_receipt(&draft).await else {
        count(RECEIPT_WAITING);
        return false;
    };
    match store.put(statement, None).await {
        Ok(
            crate::store_port::PutOutcome::Admitted
            | crate::store_port::PutOutcome::AlreadyHeld
            | crate::store_port::PutOutcome::Held { .. },
        ) => {
            count(signed);
            true
        }
        Ok(crate::store_port::PutOutcome::Waiting { .. }) | Err(_) => {
            count(RECEIPT_WAITING);
            false
        }
        Ok(crate::store_port::PutOutcome::Refused { .. }) => {
            count(RECEIPT_NOT_KEPT);
            false
        }
''','''                count(BLOB_EVENT_LOST);
            }
            return Made::Elsewhere;
        }
        Err(_) => {
            count(RECEIPT_WAITING);
            return Made::NotYet;
        }
    };
    let Ok(statement) = store.sign_blob_receipt(&draft).await else {
        count(RECEIPT_WAITING);
        return Made::NotYet;
    };
    match store.put(statement, None).await {
        Ok(
            crate::store_port::PutOutcome::Admitted | crate::store_port::PutOutcome::Held { .. },
        ) => {
            count(signed);
            Made::Wrote
        }
        Ok(crate::store_port::PutOutcome::AlreadyHeld) => {
            count(signed);
            Made::Elsewhere
        }
        Ok(crate::store_port::PutOutcome::Waiting { .. }) | Err(_) => {
            count(RECEIPT_WAITING);
            Made::NotYet
        }
        Ok(crate::store_port::PutOutcome::Refused { .. }) => {
            count(RECEIPT_NOT_KEPT);
            Made::NotYet
        }
'''),
    ('''            let done = produce_receipt(&store, &row, &id, state, count, host).await;
            BlobIn::ReceiptDone {
                row,
                sha: id,
                state,
                done,
''','''            let made = produce_receipt(&store, &row, &id, state, count, host).await;
            BlobIn::ReceiptDone {
                row,
                sha: id,
                state,
                made,
'''),
    ('''            let mut gone = Vec::new();
            for (row, id) in items {
                // A held''','''            let mut gone = Vec::new();
            let mut wrote = false;
            for (row, id) in items {
                // A held'''),
    ('''                if !held
                    && produce_receipt(&store, &row, &id, ReceiptState::None, count, host).await
                {
                    gone.push((row, id));
                }
            }
            BlobIn::CutScanned { gone }
''','''                if held {
                    continue;
                }
                let none = ReceiptState::None;
                match produce_receipt(&store, &row, &id, none, count, host).await {
                    Made::NotYet => continue,
                    Made::Wrote => wrote = true,
                    Made::Elsewhere => {}
                }
                gone.push((row, id));
            }
            BlobIn::CutScanned { gone, wrote }
'''),
    ])
else:
    patch('mesh/node/wire_witness_blob_direct.rs',[('''/// A node whose own store says No ends the pull;''','''/// [`two_with_blobs`] with the replication timers a node runs with: nothing is
/// offered again for 30 s unless a change is told of. B holds the bytes of a
/// three-chunk file; A is owed it and cannot name a holder yet.
async fn two_and_an_owed_file(net: &MemNet) -> (Spec, Spec, MeshHandle, MeshHandle, Vec<crate::store_port::BlobId>) {
    let a = spec(net, "wr-a", 0xC5);
    let b = spec(net, "wr-b", 0xC6);
    learn(&a, &b);
    learn(&b, &a);
    let chunks: Vec<Arc<[u8]>> = (0u8..3).map(|i| Arc::from(vec![i + 1; 4_000])).collect();
    let row = RowId([0x5E; 32]);
    b.store.set_blob_row(row, &chunks, Audience::Everyone, true);
    let ids = a
        .store
        .set_blob_row(row, &chunks, Audience::Everyone, false);
    a.store
        .set_holders(row, Holders::Peers(vec![b.me.clone()]));
    a.store.set_holders_unavailable(true);
    a.store.set_owed(row, true);
    let slow = |s: &Spec, prefer| {
        let mut c = config(s, s.layer.clone(), prefer);
        c.wire.blob = Some(BlobWireConfig::default());
        c.driver.replicate.readvertise_ms = 30_000;
        c.driver.replicate.readvertise_max_ms = 600_000;
        c
    };
    let ma = Mesh::start(slow(&a, vec![b.dest])).await.unwrap();
    let mb = Mesh::start(slow(&b, vec![])).await.unwrap();
    eventually("a and b attributed", || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;
    (a, b, ma, mb, ids)
}

/// A signs its own receipts; B is offered them within seconds, with no host
/// call and no other change. Catches a plane that tells nobody of the rows it
/// writes: they wait for the next change, or 30 s and more.
#[tokio::test]
async fn node_a_receipt_the_node_signs_itself_reaches_the_peer_in_seconds() {
    let net = MemNet::new(35);
    let (a, b, ma, mb, ids) = two_and_an_owed_file(&net).await;
    // The sessions have said all they hold: what follows is news.
    tokio::time::sleep(Duration::from_secs(2)).await;
    a.store.set_holders_unavailable(false);
    eventually("A holds the bytes", || async {
        a.store.held_blobs().len() == ids.len()
    })
    .await;
    let t0 = tokio::time::Instant::now();
    for id in &ids {
        while !b.store.sender_receipt_held(&a.me, id) {
            assert!(
                t0.elapsed() < Duration::from_secs(5),
                "B holds no receipt of A's for {id:?}: {:?}",
                ma.metrics_totals()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// The receipts of one file wake the node a bounded number of times, and their
/// own wake leads to no other: the store is then left alone. Catches a plane
/// that writes because it was told of its own write.
#[tokio::test]
async fn node_a_files_own_receipts_wake_the_node_at_most_twice_and_then_never() {
    let net = MemNet::new(36);
    let (a, b, ma, mb, ids) = two_and_an_owed_file(&net).await;
    // Past anything the first contact itself still has to tell.
    tokio::time::sleep(Duration::from_secs(4)).await;
    let before = ma.change_count();
    a.store.set_holders_unavailable(false);
    eventually("A holds its own receipts", || async {
        ids.iter().all(|id| a.store.own_receipt_held(id))
    })
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let after = ma.change_count();
    assert!(
        (1..=2).contains(&(after - before)),
        "{} wakes for {} receipts",
        after - before,
        ids.len()
    );
    let signed = a.store.receipts_signed().len();
    let asks = a.store.owed_asks().len();
    // Past the owed scan the wake asked for, and well past it.
    tokio::time::sleep(Duration::from_secs(40)).await;
    assert_eq!(ma.change_count(), after, "no wake of its own making");
    assert_eq!(a.store.receipts_signed().len(), signed, "no new receipt");
    assert!(
        a.store.owed_asks().len() <= asks + 1,
        "{} owed scans after {asks}",
        a.store.owed_asks().len()
    );
    drop(b);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// A node whose own store says No ends the pull;''')])
    patch('mesh/node.rs',[('''    #[cfg(all(test, feature = "rooms-mls"))]
    pub(crate) fn change_count''','''    #[cfg(test)]
    pub(crate) fn change_count''')])
    patch('mesh/node/tests.rs',[('''/// Would catch a feed that guesses what a refusal is from a token's spelling:
''','''/// Forty accord rows from a stranger: the node's planes are told, so its other
/// links offer them on, and told of the set, not of each row. Then silence.
/// Catches an intake that tells nobody, and one that wakes every session for
/// every row a stranger sends.
#[tokio::test]
async fn node_an_accord_set_wakes_the_node_for_the_set_not_for_each_row() {
    let net = MemNet::new(53);
    let (a, b) = (spec(&net, "a", 0xa3), spec(&net, "b", 0xb4));
    learn(&a, &b);
    let rows: Vec<Vec<u8>> = (0..40)
        .map(|i| format!("accord:row-{i}").into_bytes())
        .collect();
    let items: Vec<(u8, &[u8])> = rows.iter().map(|r| (1, r.as_slice())).collect();
    a.store.set_accord_items(&items);
    let mb = start(&b, vec![]).await;
    let before = mb.change_count();
    let ma = start(&a, vec![b.dest]).await;
    for r in &rows {
        eventually("b holds the row", || async { holds(&b, r).await }).await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!mb.knows_peer(&a.me), "through the unattributed door");
    let after = mb.change_count();
    assert!(
        (1..=4).contains(&(after - before)),
        "{} wakes for 40 rows",
        after - before
    );
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(mb.change_count(), after, "silence");
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// Would catch a feed that guesses what a refusal is from a token's spelling:
''')])
