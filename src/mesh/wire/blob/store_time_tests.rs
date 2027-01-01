//! How long the store takes to answer the blob wire, call by call, for the
//! live receipt tests. Off unless `CIRIS_EDGE_STORE_TIMES` is set:
//!
//! ```text
//! CIRIS_EDGE_STORE_TIMES=1 cargo test --lib --features "transport-reticulum mesh-harness test-anchor" -- \
//!   --exact mesh::wire::blob::tests::live_receipt_tests::a_chunked_file_reaches_both_devices_of_a_reader_after_its_receipts \
//!   --nocapture
//! ```
//!
//! prints one line for each store call the wire made: how often, and the
//! shortest, mean and longest time in milliseconds. A time is the caller's:
//! it counts the wait for the store beside other calls. The same run before
//! and after a change of the store is the comparison this is for.
//!
//! For the gate's questions it prints a second kind of line, one for each kind
//! of answer: how often one store was asked a question it had answered before,
//! and how often the answer was the same as the last one. An answer that could
//! say "this holds until I change" would save at most the second number.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;

use crate::store_port::*;
use std::sync::Arc;

/// The environment variable that switches the times on.
pub(super) const STORE_TIMES: &str = "CIRIS_EDGE_STORE_TIMES";

/// Whether the times are asked for.
pub(super) fn asked() -> bool {
    std::env::var_os(STORE_TIMES).is_some()
}

/// Calls, total, shortest and longest time of one store call.
#[derive(Default, Clone, Copy)]
struct Told {
    calls: u64,
    total: Duration,
    least: Option<Duration>,
    most: Duration,
}

/// The times of every call, by the call's name, and for a question of the gate
/// how often it was asked again and answered as before.
#[derive(Default)]
pub(super) struct Times(Mutex<BTreeMap<&'static str, Told>>, Mutex<Again>);

/// By a question's name and the kind of its answer: how often it was asked
/// again, and how often answered as the last time.
type Again = BTreeMap<(&'static str, String), (u64, u64)>;

impl Times {
    /// `said` is the answer as text; its kind is what stands before the first
    /// brace, bracket or quote, so `Ok(Wait(`, and not what it waits for.
    fn again(&self, name: &'static str, said: &str, same: bool) {
        let kind = said.split(['{', '[', '"']).next().unwrap_or(said);
        let mut all = self.1.lock().unwrap();
        let (again, as_before) = all.entry((name, kind.to_owned())).or_default();
        *again += 1;
        *as_before += u64::from(same);
    }

    fn add(&self, name: &'static str, took: Duration) {
        let mut all = self.0.lock().unwrap();
        let t = all.entry(name).or_default();
        t.calls += 1;
        t.total += took;
        t.most = t.most.max(took);
        t.least = Some(t.least.map_or(took, |l| l.min(took)));
    }

    /// One line a call, the longest total first.
    pub(super) fn print(&self, run: &str) {
        let all = self.0.lock().unwrap();
        let mut rows: Vec<_> = all.iter().collect();
        rows.sort_by_key(|(_, t)| std::cmp::Reverse(t.total));
        let ms = |d: Duration| d.as_secs_f64() * 1_000.0;
        println!("{run}: store times: call, calls, shortest ms, mean ms, longest ms");
        for (name, t) in rows {
            let calls = u32::try_from(t.calls).unwrap_or(u32::MAX);
            println!(
                "{run}: store times: {name} {} {:.1} {:.1} {:.1}",
                t.calls,
                ms(t.least.unwrap_or_default()),
                ms(t.total) / f64::from(calls.max(1)),
                ms(t.most),
            );
        }
        println!("{run}: asked again: question, answer, asked before, answered as the last time");
        for ((name, kind), (again, as_before)) in self.1.lock().unwrap().iter() {
            println!("{run}: asked again: {name} {kind} {again} {as_before}");
        }
    }
}

/// Every port call the blob wire makes, by name: what [`Timed`] hands on.
/// A call that is not handed on would be answered by the port's default and
/// not by the store, so `the_timed_store_hands_on_every_call_the_wire_makes`
/// reads the wire's source for each of the port's names.
pub(super) const HANDED_ON: &[&str] = &[
    "abort_blob",
    "adopt_blobs",
    "begin_blob",
    "blob_part",
    "blob_plan",
    "cut_blob_if_withdrawn",
    "declared_size",
    "fetch_disclosures",
    "finish_blob",
    "get",
    "get_blob",
    "has_blobs",
    "holders_of",
    "may_offer_blob",
    "may_receive_blob",
    "may_serve_blob",
    "owed_blobs",
    "own_blob_receipt",
    "plan_chunks",
    "put",
    "put_disclosures",
    "read_plain",
    "receive_abort",
    "receive_begin",
    "receive_finish",
    "receive_write",
    "received_by",
    "sign_blob_receipt",
    "write_part",
];

/// `inner`, with each call of the blob wire timed into `times`.
pub(super) struct Timed {
    inner: Arc<dyn StorePort>,
    times: Arc<Times>,
    /// The last answer to each question of the gate, as text.
    said: Mutex<BTreeMap<(&'static str, String), String>>,
}

impl Timed {
    pub(super) fn new(inner: Arc<dyn StorePort>, times: Arc<Times>) -> Self {
        Self {
            inner,
            times,
            said: Mutex::default(),
        }
    }

    /// A question of the gate: timed, and its answer held against the last
    /// one this store gave to the same question.
    async fn asked<T: std::fmt::Debug>(
        &self,
        name: &'static str,
        question: String,
        call: impl Future<Output = T>,
    ) -> T {
        let answer = self.timed(name, call).await;
        let now = format!("{answer:?}");
        let before = self
            .said
            .lock()
            .unwrap()
            .insert((name, question), now.clone());
        if let Some(before) = before {
            self.times.again(name, &now, before == now);
        }
        answer
    }

    async fn timed<T>(&self, name: &'static str, call: impl Future<Output = T>) -> T {
        let t0 = std::time::Instant::now();
        let answer = call.await;
        self.times.add(name, t0.elapsed());
        answer
    }
}

#[async_trait::async_trait]
impl StorePort for Timed {
    async fn abort_blob(&self, w: BlobWriter) -> Result<(), PortError> {
        self.timed("abort_blob", self.inner.abort_blob(w)).await
    }

    async fn adopt_blobs(
        &self,
        row: &RowId,
        items: &[AdoptItem],
    ) -> Result<Vec<AdoptOutcome>, PortError> {
        self.timed("adopt_blobs", self.inner.adopt_blobs(row, items))
            .await
    }

    async fn begin_blob(
        &self,
        ctx: &[u8],
        declared_len: u64,
    ) -> Result<Result<BlobWriter, RefusalName>, PortError> {
        self.timed("begin_blob", self.inner.begin_blob(ctx, declared_len))
            .await
    }

    async fn blob_part(
        &self,
        id: &BlobId,
        from: u64,
        len: u32,
    ) -> Result<Option<BlobPart>, PortError> {
        self.timed("blob_part", self.inner.blob_part(id, from, len))
            .await
    }

    async fn blob_plan(&self, row: &RowId) -> Result<PlanStep, PortError> {
        self.timed("blob_plan", self.inner.blob_plan(row)).await
    }

    async fn declared_size(&self, row: &RowId) -> Result<Option<u64>, PortError> {
        self.timed("declared_size", self.inner.declared_size(row))
            .await
    }

    async fn cut_blob_if_withdrawn(&self, row: &RowId) -> Result<bool, PortError> {
        self.timed(
            "cut_blob_if_withdrawn",
            self.inner.cut_blob_if_withdrawn(row),
        )
        .await
    }

    async fn fetch_disclosures(
        &self,
        peer: &PeerRef,
        row: &RowId,
    ) -> Result<Option<Vec<Vec<u8>>>, PortError> {
        self.timed("fetch_disclosures", self.inner.fetch_disclosures(peer, row))
            .await
    }

    async fn finish_blob(
        &self,
        w: BlobWriter,
    ) -> Result<Result<Published, RefusalName>, PortError> {
        self.timed("finish_blob", self.inner.finish_blob(w)).await
    }

    async fn get(&self, id: &StatementId) -> Result<Option<Statement>, PortError> {
        self.timed("get", self.inner.get(id)).await
    }

    async fn get_blob(&self, id: &BlobId) -> Result<Option<Arc<[u8]>>, PortError> {
        self.timed("get_blob", self.inner.get_blob(id)).await
    }

    async fn has_blobs(&self, row: &RowId, ids: &[BlobId]) -> Result<Vec<bool>, PortError> {
        self.timed("has_blobs", self.inner.has_blobs(row, ids))
            .await
    }

    async fn holders_of(&self, row: &RowId) -> Result<Holders, PortError> {
        self.timed("holders_of", self.inner.holders_of(row)).await
    }

    async fn may_offer_blob(
        &self,
        peer: &PeerRef,
        row: &RowId,
        id: &BlobId,
        link: &BlobLink,
        bytes_held: bool,
    ) -> Result<BlobVerdict, PortError> {
        self.asked(
            "may_offer_blob",
            format!("{peer:?} {row:?} {id:?} {link:?} {bytes_held}"),
            self.inner.may_offer_blob(peer, row, id, link, bytes_held),
        )
        .await
    }

    async fn may_receive_blob(
        &self,
        from: &PeerRef,
        row: &RowId,
        id: &BlobId,
        link: &BlobLink,
    ) -> Result<BlobVerdict, PortError> {
        self.asked(
            "may_receive_blob",
            format!("{from:?} {row:?} {id:?} {link:?}"),
            self.inner.may_receive_blob(from, row, id, link),
        )
        .await
    }

    async fn may_serve_blob(
        &self,
        peer: &PeerRef,
        row: &RowId,
        id: &BlobId,
    ) -> Result<MayServe, PortError> {
        self.asked(
            "may_serve_blob",
            format!("{peer:?} {row:?} {id:?}"),
            self.inner.may_serve_blob(peer, row, id),
        )
        .await
    }

    async fn owed_blobs(
        &self,
        after: Option<RowId>,
        limit: usize,
        max_size: Option<u64>,
    ) -> Result<Vec<RowId>, PortError> {
        let question = format!("{after:?} {limit} {max_size:?}");
        let answer = self.inner.owed_blobs(after, limit, max_size);
        self.asked("owed_blobs", question, answer).await
    }

    async fn own_blob_receipt(
        &self,
        row: &RowId,
        id: &BlobId,
        state: ReceiptState,
    ) -> Result<OwnReceipt, PortError> {
        self.timed(
            "own_blob_receipt",
            self.inner.own_blob_receipt(row, id, state),
        )
        .await
    }

    async fn plan_chunks(
        &self,
        row: &RowId,
        from_seq: u32,
        limit: u32,
    ) -> Result<Vec<ChunkEntry>, PortError> {
        self.timed("plan_chunks", self.inner.plan_chunks(row, from_seq, limit))
            .await
    }

    async fn put(
        &self,
        statement: Arc<[u8]>,
        offered_row_id: Option<RowId>,
    ) -> Result<PutOutcome, PortError> {
        self.timed("put", self.inner.put(statement, offered_row_id))
            .await
    }

    async fn put_disclosures(
        &self,
        presenter: &PeerRef,
        row: &RowId,
        set: &[Vec<u8>],
    ) -> Result<SetKept, PortError> {
        self.timed(
            "put_disclosures",
            self.inner.put_disclosures(presenter, row, set),
        )
        .await
    }

    async fn read_plain(
        &self,
        row: &RowId,
        viewer: &PeerRef,
        offset: u64,
        len: u32,
    ) -> Result<ReadAnswer, PortError> {
        self.timed(
            "read_plain",
            self.inner.read_plain(row, viewer, offset, len),
        )
        .await
    }

    async fn receive_abort(&self, receiving: BlobReceiving) {
        self.timed("receive_abort", self.inner.receive_abort(receiving))
            .await;
    }

    async fn receive_begin(
        &self,
        row: &RowId,
        id: &BlobId,
        declared: u32,
        from: &PeerRef,
    ) -> Result<ReceiveBegun, PortError> {
        self.timed(
            "receive_begin",
            self.inner.receive_begin(row, id, declared, from),
        )
        .await
    }

    async fn receive_finish(&self, receiving: BlobReceiving) -> Result<AdoptOutcome, PortError> {
        self.timed("receive_finish", self.inner.receive_finish(receiving))
            .await
    }

    async fn receive_write(
        &self,
        receiving: &mut BlobReceiving,
        bytes: &[u8],
    ) -> Result<bool, PortError> {
        self.timed("receive_write", self.inner.receive_write(receiving, bytes))
            .await
    }

    async fn received_by(&self, row: &RowId) -> Result<Vec<PeerRef>, PortError> {
        self.timed("received_by", self.inner.received_by(row)).await
    }

    async fn sign_blob_receipt(&self, draft: &ReceiptDraft) -> Result<Arc<[u8]>, PortError> {
        self.timed("sign_blob_receipt", self.inner.sign_blob_receipt(draft))
            .await
    }

    async fn write_part(
        &self,
        w: BlobWriter,
        seq: u32,
        plaintext: &[u8],
    ) -> Result<WriteOutcome, PortError> {
        self.timed("write_part", self.inner.write_part(w, seq, plaintext))
            .await
    }
}

/// Catches a call the wire makes that [`Timed`] answers with the port's
/// default: every name of the port that the wire's source calls is in
/// [`HANDED_ON`].
#[test]
fn the_timed_store_hands_on_every_call_the_wire_makes() {
    let port = include_str!("../../../store_port.rs");
    let wire = include_str!("../blob.rs");
    let from = port.find("pub trait StorePort").expect("the port");
    let names = port[from..].lines().filter_map(|l| {
        let l = l.strip_prefix("    ")?;
        let l = l
            .strip_prefix("async fn ")
            .or_else(|| l.strip_prefix("fn "))?;
        l.split(['(', '<']).next()
    });
    let mut seen = 0;
    for name in names {
        seen += 1;
        if wire.contains(&format!(".{name}(")) {
            assert!(HANDED_ON.contains(&name), "`{name}` is not handed on");
        }
    }
    assert!(seen > 100, "the port's names were read ({seen})");
}
