//! A call's pictures on a link's sealed streams: the writer of one leg, the
//! reader of one picture, and how long a picture took.
//!
//! [`crate::call::picture`] says what a picture's stream holds and how it is
//! ranked. This file is what opens and reads them.
//!
//! **The writer** ([`PictureWriter`]) is one task for a leg. It takes chunks
//! without ever making the call wait, opens a stream with a picture's first
//! chunk, and gives each picture a task of its own: a picture waits for no
//! other. One leg is one child, so a slow child loses only its own pictures:
//!
//! - of one stream and layer at most [`PICTURES_WAITING`] are under way; a
//!   newer one pushes the oldest out;
//! - a picture that is not whole by its deadline is given up, here and by the
//!   link layer (`within`), which tells the far end;
//! - what follows of a picture that was given up is left out.
//!
//! The rank goes to the link layer with the stream and is changed there for
//! what has not left yet. Nothing of it is written into the stream.
//!
//! **The reader** ([`read_picture`]) hands each chunk to the call as it opens.
//! A chunk that names another picture than its stream's meta ends the reading.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{mpsc, watch, OwnedSemaphorePermit};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::call::api::{Call, Clock as CallClock};
use crate::call::fragment::MAX_FRAME_FRAGMENTS;
use crate::call::picture::{
    PictureEnd, PictureKey, PictureOut, PictureUnit, GIVEN_UP_LATE, GIVEN_UP_SLOW, GIVEN_UP_SOURCE,
    PICTURES_GROUP, PICTURES_OPEN, PICTURES_WAITING, REFUSED_OTHER,
};
use crate::call::port::LinkId as CallLinkId;
use crate::call::types::Layer;
use crate::mesh::link::StreamOptions;
use crate::mesh::streams::{SealedIn, SealedOut, StreamPort};

/// A picture's stream was opened.
pub const TOKEN_OUT_OPENED: &str = "call_picture_out_opened";
/// The far end has a picture whole.
pub const TOKEN_OUT_WHOLE: &str = "call_picture_out_whole";
/// A picture was given up on its way out, for any reason.
pub const TOKEN_OUT_GIVEN_UP: &str = "call_picture_out_given_up";
/// A newer picture of its stream and layer pushed it out: the child is slow.
pub const TOKEN_OUT_SLOW: &str = "call_picture_out_slow";
/// It was not whole by its deadline.
pub const TOKEN_OUT_LATE: &str = "call_picture_out_late";
/// Its source gave it up, or went away.
pub const TOKEN_OUT_SOURCE: &str = "call_picture_out_source";
/// Too many pictures are under way to this child.
pub const TOKEN_OUT_FULL: &str = "call_picture_out_full";
/// A chunk of a picture that was given up before: left out.
pub const TOKEN_OUT_AFTER_END: &str = "call_picture_chunk_after_end";
/// A picture arrived whole.
pub const TOKEN_IN_WHOLE: &str = "call_picture_in_whole";
/// A picture's stream ended before the picture was whole.
pub const TOKEN_IN_LOST: &str = "call_picture_in_lost";
/// A picture's stream was refused: the link reads as many as it may.
pub const TOKEN_IN_FULL: &str = "call_picture_in_full";
/// A stream was refused: its meta names no picture, or a chunk in it names
/// another.
pub const TOKEN_IN_OTHER: &str = "call_picture_in_other";
/// A picture's stream was refused: no call is running on its link.
pub const TOKEN_IN_NO_CALL: &str = "call_picture_in_no_call";

/// Chunks the writer may have waiting, over all pictures of a leg.
const CHUNKS_QUEUED: usize = 1_024;
/// Pictures given up of late whose later chunks are left out.
const ENDED_KEPT: usize = 256;
/// How many picture times are kept ([`PictureTimes`]).
const TIMES_KEPT: usize = 8_192;

/// Counts one token.
pub type Count = Arc<dyn Fn(&'static str) + Send + Sync>;
/// Told what became of a picture, and the bytes of it that were handed over.
pub type Ended = Arc<dyn Fn(PictureEnd, u64) + Send + Sync>;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

// ------------------------------------------------------------------ times

/// How long the pictures that arrived whole took, and how many did not.
///
/// A picture's time is from its capture, which its publisher signed, to the
/// moment its stream ended here whole. Both clocks are wall clocks: between
/// two machines the time holds their offset, on one machine it is the time.
/// Mean values hide what people see, so each time is kept (the newest
/// 8,192) and a reader takes the longest of a span.
#[derive(Debug, Default)]
pub struct PictureTimes {
    inner: Mutex<TimesInner>,
}

#[derive(Debug, Default)]
struct TimesInner {
    /// `(when it was whole, how long it took)`, ms.
    whole: VecDeque<(u64, u64)>,
    lost: VecDeque<u64>,
}

/// What [`PictureTimes::over`] read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PictureSpan {
    /// Pictures that arrived whole in the span.
    pub whole: usize,
    /// Pictures whose stream ended early in the span.
    pub lost: usize,
    /// The longest a picture took (ms).
    pub longest_ms: u64,
    /// The time half of them were within (ms).
    pub middle_ms: u64,
}

impl PictureTimes {
    fn whole(&self, now_ms: u64, took_ms: u64) {
        let mut g = lock(&self.inner);
        if g.whole.len() >= TIMES_KEPT {
            g.whole.pop_front();
        }
        g.whole.push_back((now_ms, took_ms));
    }

    fn lost(&self, now_ms: u64) {
        let mut g = lock(&self.inner);
        if g.lost.len() >= TIMES_KEPT {
            g.lost.pop_front();
        }
        g.lost.push_back(now_ms);
    }

    /// The pictures of the last `span_ms` before `now_ms`.
    #[must_use]
    pub fn over(&self, now_ms: u64, span_ms: u64) -> PictureSpan {
        let from = now_ms.saturating_sub(span_ms);
        let g = lock(&self.inner);
        let mut took: Vec<u64> = g
            .whole
            .iter()
            .filter(|(at, _)| *at >= from)
            .map(|(_, t)| *t)
            .collect();
        took.sort_unstable();
        PictureSpan {
            whole: took.len(),
            lost: g.lost.iter().filter(|at| **at >= from).count(),
            longest_ms: took.last().copied().unwrap_or(0),
            middle_ms: took.get(took.len() / 2).copied().unwrap_or(0),
        }
    }
}

// ----------------------------------------------------------------- writer

enum Msg {
    Unit(u64, PictureUnit),
    GiveUp(PictureKey),
}

/// What a picture's task is told while it writes.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Ctl {
    rank: u8,
    give_up: Option<u32>,
}

struct Open {
    chunks: mpsc::Sender<(Arc<[u8]>, bool)>,
    ctl: watch::Sender<Ctl>,
    /// Bytes of it handed over so far, as they cost the line.
    bytes: u64,
    given_up: bool,
}

/// One leg's way out for pictures as streams.
pub struct PictureWriter {
    port: StreamPort,
    tx: mpsc::Sender<Msg>,
    task: JoinHandle<()>,
}

impl PictureWriter {
    /// Start the writer of the leg `port` is of.
    pub fn start(port: StreamPort, ended: Ended, count: Count) -> Arc<Self> {
        let (tx, rx) = mpsc::channel(CHUNKS_QUEUED);
        let task = tokio::spawn(run_leg(port.clone(), rx, ended, count));
        Arc::new(Self { port, tx, task })
    }
}

impl Drop for PictureWriter {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl PictureOut for PictureWriter {
    fn ready(&self) -> bool {
        self.port.may_open()
    }

    fn offer(&self, now_ms: u64, unit: PictureUnit) -> bool {
        self.tx.try_send(Msg::Unit(now_ms, unit)).is_ok()
    }

    fn give_up(&self, key: &PictureKey) {
        let _ = self.tx.try_send(Msg::GiveUp(*key));
    }

    fn peer_reads(&self) {
        self.port.set_peer_reads();
    }
}

const fn is_base(layer: Layer) -> bool {
    layer.spatial == 0 && layer.temporal == 0 && layer.quality == 0
}

#[allow(clippy::too_many_lines)] // one loop over the leg's two inputs
async fn run_leg(port: StreamPort, mut rx: mpsc::Receiver<Msg>, ended: Ended, count: Count) {
    let (done_tx, mut done_rx) = mpsc::channel::<(PictureKey, Result<(), &'static str>)>(64);
    let mut open: HashMap<PictureKey, Open> = HashMap::new();
    // The pictures under way, the oldest first.
    let mut order: VecDeque<PictureKey> = VecDeque::new();
    let mut over: VecDeque<PictureKey> = VecDeque::new();
    loop {
        tokio::select! {
            msg = rx.recv() => {
                let Some(msg) = msg else { break };
                let (now_ms, u) = match msg {
                    Msg::Unit(now_ms, u) => (now_ms, u),
                    Msg::GiveUp(key) => {
                        if let Some(o) = open.get_mut(&key).filter(|o| !o.given_up) {
                            o.given_up = true;
                            o.ctl.send_modify(|c| c.give_up = Some(GIVEN_UP_SOURCE));
                        }
                        continue;
                    }
                };
                let cost = u64::try_from(u.wire_bytes).unwrap_or(u64::MAX);
                if over.contains(&u.key) {
                    count(TOKEN_OUT_AFTER_END);
                    ended(PictureEnd::GivenUp, cost);
                    continue;
                }
                let rank = u.mark.rank;
                if !open.contains_key(&u.key) {
                    let within = u.deadline_ms.saturating_sub(now_ms);
                    let full = open.len() >= PICTURES_OPEN;
                    if within == 0 || full {
                        count(if full { TOKEN_OUT_FULL } else { TOKEN_OUT_LATE });
                        count(TOKEN_OUT_GIVEN_UP);
                        remember(&mut over, u.key);
                        ended(PictureEnd::GivenUp, cost);
                        continue;
                    }
                    // A child that is slower than its pictures come loses the
                    // oldest that still waits, not the newest.
                    let same = |k: &PictureKey| {
                        k.stream == u.key.stream && k.codec == u.key.codec && k.layer == u.key.layer
                    };
                    let waiting: Vec<PictureKey> = order
                        .iter()
                        .filter(|k| same(k) && open.get(k).is_some_and(|o| !o.given_up))
                        .copied()
                        .collect();
                    let most = PICTURES_WAITING.saturating_sub(1);
                    for old in waiting.iter().take(waiting.len().saturating_sub(most)) {
                        if let Some(o) = open.get_mut(old) {
                            o.given_up = true;
                            o.ctl.send_modify(|c| c.give_up = Some(GIVEN_UP_SLOW));
                        }
                    }
                    let (chunks, items) = mpsc::channel(MAX_FRAME_FRAGMENTS);
                    let (ctl, ctl_rx) = watch::channel(Ctl { rank, give_up: None });
                    tokio::spawn(write_picture(
                        port.clone(),
                        u.key,
                        Duration::from_millis(within),
                        items,
                        ctl_rx,
                        done_tx.clone(),
                    ));
                    open.insert(u.key, Open { chunks, ctl, bytes: 0, given_up: false });
                    order.push_back(u.key);
                    count(TOKEN_OUT_OPENED);
                }
                // The viewer looks elsewhere: what still waits of this stream
                // moves with it.
                for (k, o) in &mut open {
                    let moves = k.stream == u.key.stream && is_base(k.layer) == is_base(u.key.layer);
                    if moves && o.ctl.borrow().rank != rank {
                        o.ctl.send_modify(|c| c.rank = rank);
                    }
                }
                let Some(o) = open.get_mut(&u.key) else { continue };
                o.bytes = o.bytes.saturating_add(cost);
                if !o.given_up && o.chunks.try_send((u.bytes, u.mark.last)).is_err() {
                    o.given_up = true;
                    o.ctl.send_modify(|c| c.give_up = Some(GIVEN_UP_SLOW));
                }
            }
            Some((key, end)) = done_rx.recv() => {
                let Some(o) = open.remove(&key) else { continue };
                order.retain(|k| *k != key);
                match end {
                    Ok(()) => {
                        count(TOKEN_OUT_WHOLE);
                        ended(PictureEnd::Whole, o.bytes);
                    }
                    Err(why) => {
                        count(why);
                        count(TOKEN_OUT_GIVEN_UP);
                        remember(&mut over, key);
                        ended(PictureEnd::GivenUp, o.bytes);
                    }
                }
            }
        }
    }
}

fn remember(over: &mut VecDeque<PictureKey>, key: PictureKey) {
    if over.len() >= ENDED_KEPT {
        over.pop_front();
    }
    over.push_back(key);
}

const fn given_up_token(code: u32) -> &'static str {
    match code {
        GIVEN_UP_SLOW => TOKEN_OUT_SLOW,
        GIVEN_UP_LATE => TOKEN_OUT_LATE,
        _ => TOKEN_OUT_SOURCE,
    }
}

async fn write_picture(
    port: StreamPort,
    key: PictureKey,
    within: Duration,
    items: mpsc::Receiver<(Arc<[u8]>, bool)>,
    ctl: watch::Receiver<Ctl>,
    done: mpsc::Sender<(PictureKey, Result<(), &'static str>)>,
) {
    let end = write(&port, &key, within, items, ctl).await;
    let _ = done.send((key, end)).await;
}

/// What a picture's task waits for while its stream is busy.
enum Told {
    /// The call gave the picture up, with this code.
    GiveUp(u32),
    /// Another rank, for what has not left yet.
    Rank(u8),
}

async fn told(ctl: &mut watch::Receiver<Ctl>, rank: &mut u8) -> Told {
    loop {
        if ctl.changed().await.is_err() {
            return Told::GiveUp(GIVEN_UP_SOURCE);
        }
        let c = *ctl.borrow_and_update();
        if let Some(code) = c.give_up {
            return Told::GiveUp(code);
        }
        if c.rank != *rank {
            *rank = c.rank;
            return Told::Rank(c.rank);
        }
    }
}

/// Write one picture as one stream, to its end or until it is given up.
async fn write(
    port: &StreamPort,
    key: &PictureKey,
    within: Duration,
    mut items: mpsc::Receiver<(Arc<[u8]>, bool)>,
    mut ctl: watch::Receiver<Ctl>,
) -> Result<(), &'static str> {
    let deadline = Instant::now() + within;
    let mut rank = ctl.borrow_and_update().rank;
    let options = StreamOptions {
        rank,
        group: Some(PICTURES_GROUP),
        within: Some(within),
    };
    let mut out: SealedOut = port
        .open(&key.meta(), options)
        .await
        .map_err(|e| e.token())?;
    let rank_of = out.rank();
    loop {
        // The next chunk, or a word of the call's, or the deadline. The link
        // layer gives a stream up by `within` when it cannot be in time; the
        // timer here is for a source that stops half way.
        let (bytes, last) = tokio::select! {
            biased;
            t = told(&mut ctl, &mut rank) => match t {
                Told::GiveUp(code) => {
                    out.give_up(code);
                    return Err(given_up_token(code));
                }
                Told::Rank(r) => {
                    rank_of.set(r);
                    continue;
                }
            },
            item = items.recv() => {
                let Some(item) = item else {
                    out.give_up(GIVEN_UP_SOURCE);
                    return Err(TOKEN_OUT_SOURCE);
                };
                item
            }
            () = tokio::time::sleep_until(deadline) => {
                out.give_up(GIVEN_UP_LATE);
                return Err(TOKEN_OUT_LATE);
            }
        };
        // A write waits while the path holds what it can use. Another rank
        // reaches what waits at once, beside the write; a give-up cuts it
        // off.
        let wrote = {
            let write = out.write(&bytes, last);
            tokio::pin!(write);
            loop {
                tokio::select! {
                    biased;
                    r = &mut write => break Ok(r),
                    t = told(&mut ctl, &mut rank) => match t {
                        Told::GiveUp(code) => break Err(code),
                        Told::Rank(r) => rank_of.set(r),
                    },
                }
            }
        };
        match wrote {
            Ok(r) => r.map_err(|e| e.token())?,
            Err(code) => {
                out.give_up(code);
                return Err(given_up_token(code));
            }
        }
        if last {
            // Whole once the far node has all of it. A picture given up
            // meanwhile is dropped unfinished, which gives its stream up.
            return tokio::select! {
                biased;
                r = out.finish() => r.map_err(|e| e.token()),
                code = async {
                    loop {
                        if let Told::GiveUp(code) = told(&mut ctl, &mut rank).await {
                            break code;
                        }
                    }
                } => Err(given_up_token(code)),
            };
        }
    }
}

// ----------------------------------------------------------------- reader

/// What the reader of a picture needs of the wire it belongs to.
pub struct ReadCtx {
    /// The call the link is bound to.
    pub call: Call,
    /// The link, as the call names it.
    pub link: CallLinkId,
    /// The wall clock the call's source times are on.
    pub clock: Arc<dyn CallClock>,
    /// How long pictures took.
    pub times: Arc<PictureTimes>,
    /// Counts one token.
    pub count: Count,
    /// Held while the picture is read: a link reads so many at once.
    pub permit: OwnedSemaphorePermit,
}

/// Read one picture's stream to its end, handing each chunk to the call as it
/// opens: a chunk is signed and is checked by itself, so the call uses it, and
/// passes it on, before the picture is whole.
pub async fn read_picture(mut stream: SealedIn, key: PictureKey, ctx: ReadCtx) {
    let base = is_base(key.layer);
    loop {
        match stream.next().await {
            Ok(Some(unit)) => {
                // The meta says what the stream is; a chunk of another
                // picture in it is not what was announced.
                if PictureKey::of_unit(&unit.bytes) != Some(key) {
                    stream.refuse(REFUSED_OTHER);
                    (ctx.count)(TOKEN_IN_OTHER);
                    break;
                }
                ctx.call.on_unit(ctx.link, unit.bytes, unit.last);
            }
            Ok(None) => {
                let now = ctx.clock.now_ms();
                ctx.times.whole(now, now.saturating_sub(key.source_ms));
                (ctx.count)(TOKEN_IN_WHOLE);
                drop(ctx.permit);
                return;
            }
            Err(e) => {
                (ctx.count)(e.token());
                break;
            }
        }
    }
    ctx.times.lost(ctx.clock.now_ms());
    (ctx.count)(TOKEN_IN_LOST);
    ctx.call.on_picture_lost(key.stream, base);
    drop(ctx.permit);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::call::picture::{chunk_for_tests, PictureMark, RANK_BASE, RANK_LOOKED_AT};
    use crate::mesh::streams::tests::{pair, Pair};
    use crate::mesh::streams::StreamRecvError;

    const UPPER: Layer = Layer {
        spatial: 1,
        temporal: 0,
        quality: 0,
    };
    const NOW: u64 = 1_000_000;

    /// What the writer was told and counted.
    #[derive(Default)]
    struct Seen {
        ended: Mutex<Vec<(PictureEnd, u64)>>,
        counts: Mutex<HashMap<&'static str, u64>>,
    }

    impl Seen {
        fn count(&self, token: &str) -> u64 {
            lock(&self.counts).get(token).copied().unwrap_or(0)
        }
        fn ended(&self) -> Vec<(PictureEnd, u64)> {
            lock(&self.ended).clone()
        }
    }

    fn writer(p: &Pair) -> (Arc<PictureWriter>, Arc<Seen>) {
        let seen = Arc::new(Seen::default());
        let (a, b) = (Arc::clone(&seen), Arc::clone(&seen));
        let w = PictureWriter::start(
            p.port.clone(),
            Arc::new(move |end, bytes| lock(&a.ended).push((end, bytes))),
            Arc::new(move |token| *lock(&b.counts).entry(token).or_insert(0) += 1),
        );
        (w, seen)
    }

    /// Chunk `seq` of the picture of `stream` at `layer` captured at `at`.
    fn chunk(stream: u8, layer: Layer, at: u64, seq: u64, last: bool, rank: u8) -> PictureUnit {
        let bytes = chunk_for_tests([stream; 32], layer, at, seq);
        PictureUnit {
            key: PictureKey::of_unit(&bytes).unwrap(),
            bytes: Arc::from(bytes),
            mark: PictureMark { last, rank },
            deadline_ms: NOW + 800,
            wire_bytes: 100,
        }
    }

    async fn soon<T>(what: &str, f: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), f)
            .await
            .unwrap_or_else(|_| panic!("{what}: nothing within 5 s"))
    }

    async fn eventually(what: &str, mut f: impl FnMut() -> bool) {
        for _ in 0..500 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{what}: not within 5 s");
    }

    /// Would catch a picture's chunks spread over several streams or joined
    /// into one record, a stream whose meta is not the picture's, a last chunk
    /// that is not marked, and a picture counted as whole before the far end
    /// has it. Three chunks of one picture go out; the far end gets one
    /// stream, named by the picture, with the three chunks as they were and
    /// the third marked; the call is told it is whole, with the bytes of all
    /// three, only after the far end read it.
    #[tokio::test]
    async fn a_picture_crosses_as_one_stream_named_by_it_with_its_last_chunk_marked() {
        let mut p = pair().await;
        let (w, seen) = writer(&p);
        assert!(!w.ready(), "nothing was said yet");
        w.peer_reads();
        assert!(w.ready());
        let sent: Vec<PictureUnit> = (0..3)
            .map(|i| chunk(7, Layer::BASE, 50, i, i == 2, RANK_BASE))
            .collect();
        for u in &sent {
            assert!(w.offer(NOW, u.clone()));
        }
        let mut s = soon("the stream", p.inbound.recv()).await.unwrap();
        assert_eq!(PictureKey::from_meta(s.meta()), Some(sent[0].key));
        for u in &sent {
            let got = soon("a chunk", s.next()).await.unwrap().unwrap();
            assert_eq!(got.bytes, u.bytes.to_vec());
            assert_eq!(got.last, u.mark.last);
        }
        assert!(
            seen.ended().is_empty(),
            "not whole before the far end read it"
        );
        assert!(soon("the end", s.next()).await.unwrap().is_none());
        eventually("the call is told", || !seen.ended().is_empty()).await;
        assert_eq!(seen.ended(), vec![(PictureEnd::Whole, 300)]);
        assert_eq!(seen.count(TOKEN_OUT_OPENED), 1);
        assert_eq!(seen.count(TOKEN_OUT_WHOLE), 1);
        assert_eq!(p.net.streams_opened(Pair::A), 1);
        assert!(
            soon("no second stream", async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                p.inbound.try_recv().is_err()
            })
            .await
        );
    }

    /// Would catch a picture that waits for the one before it, a picture
    /// given up by its source that still arrives or is opened again by a late
    /// chunk, and a give-up the far end is not told. A picture that lacks its
    /// last chunk is under way when a second one goes out: the second arrives
    /// whole. The first is then given up: its reader sees a stream cut short,
    /// the call is told it was not delivered, and a chunk of it that comes
    /// after that is left out.
    #[tokio::test]
    async fn a_picture_waits_for_no_other_and_one_given_up_stays_given_up() {
        let mut p = pair().await;
        let (w, seen) = writer(&p);
        w.peer_reads();
        let first = chunk(7, Layer::BASE, 50, 0, false, RANK_BASE);
        assert!(w.offer(NOW, first.clone()));
        let mut s1 = soon("the first stream", p.inbound.recv()).await.unwrap();
        assert!(soon("its chunk", s1.next()).await.unwrap().is_some());
        let second = chunk(7, Layer::BASE, 83, 1, true, RANK_BASE);
        assert!(w.offer(NOW, second.clone()));
        let mut s2 = soon("the second stream", p.inbound.recv()).await.unwrap();
        assert_eq!(PictureKey::from_meta(s2.meta()), Some(second.key));
        assert!(soon("its chunk", s2.next()).await.unwrap().unwrap().last);
        assert!(soon("its end", s2.next()).await.unwrap().is_none());
        eventually("the second is whole", || seen.count(TOKEN_OUT_WHOLE) == 1).await;

        w.give_up(&first.key);
        let cut = soon("the first ends", s1.next()).await;
        assert!(
            matches!(
                cut,
                Err(StreamRecvError::CutShort | StreamRecvError::Carrier(_))
            ),
            "{cut:?}"
        );
        eventually("the call is told", || seen.ended().len() == 2).await;
        assert!(seen.ended().contains(&(PictureEnd::GivenUp, 100)));
        assert_eq!(seen.count(TOKEN_OUT_SOURCE), 1);
        assert!(w.offer(NOW, chunk(7, Layer::BASE, 50, 2, true, RANK_BASE)));
        eventually("the late chunk is left out", || {
            seen.count(TOKEN_OUT_AFTER_END) == 1
        })
        .await;
        assert_eq!(p.net.streams_opened(Pair::A), 2, "and opens nothing");
    }

    /// Would catch a slow child whose pictures pile up without bound, one
    /// that loses its newest picture instead of its oldest, and a layer that
    /// pays for another's. Four pictures of one layer are begun and none is
    /// finished: the oldest is given up, as slow, and three stay under way.
    /// A picture of another layer of the same stream is not counted with
    /// them.
    #[tokio::test]
    async fn a_slow_child_loses_the_oldest_picture_of_a_layer_and_no_other() {
        let mut p = pair().await;
        let (w, seen) = writer(&p);
        w.peer_reads();
        let mut streams = Vec::new();
        for i in 0..3u64 {
            assert!(w.offer(NOW, chunk(7, Layer::BASE, 50 + i, i, false, RANK_BASE)));
            streams.push(soon("a stream", p.inbound.recv()).await.unwrap());
        }
        assert!(w.offer(NOW, chunk(7, UPPER, 50, 9, false, 2)));
        streams.push(soon("the other layer's", p.inbound.recv()).await.unwrap());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            seen.count(TOKEN_OUT_GIVEN_UP),
            0,
            "three and one more layer"
        );

        assert!(w.offer(NOW, chunk(7, Layer::BASE, 53, 3, false, RANK_BASE)));
        eventually("the oldest is given up", || seen.count(TOKEN_OUT_SLOW) == 1).await;
        let oldest = &mut streams[0];
        assert!(soon("its chunk", oldest.next()).await.unwrap().is_some());
        assert!(soon("its early end", oldest.next()).await.is_err());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(seen.count(TOKEN_OUT_GIVEN_UP), 1, "and no other");
        assert_eq!(seen.count(TOKEN_OUT_OPENED), 5);
    }

    /// Would catch a picture that stays open for ever when its source stops
    /// half way, and one opened although it is already too late. A picture
    /// whose last chunk never comes is given up at its deadline; a chunk that
    /// arrives past its deadline opens nothing.
    #[tokio::test]
    async fn a_picture_that_is_not_whole_by_its_deadline_is_given_up() {
        let mut p = pair().await;
        let (w, seen) = writer(&p);
        w.peer_reads();
        let mut half = chunk(7, Layer::BASE, 50, 0, false, RANK_BASE);
        half.deadline_ms = NOW + 150;
        assert!(w.offer(NOW, half));
        let mut s = soon("the stream", p.inbound.recv()).await.unwrap();
        assert!(soon("its chunk", s.next()).await.unwrap().is_some());
        eventually("it is given up as late", || seen.count(TOKEN_OUT_LATE) == 1).await;
        assert!(soon("its early end", s.next()).await.is_err());
        assert_eq!(seen.ended(), vec![(PictureEnd::GivenUp, 100)]);

        let mut late = chunk(7, Layer::BASE, 90, 1, true, RANK_BASE);
        late.deadline_ms = NOW;
        assert!(w.offer(NOW, late));
        eventually("the late one is counted", || {
            seen.count(TOKEN_OUT_LATE) == 2
        })
        .await;
        assert_eq!(p.net.streams_opened(Pair::A), 1, "and opens nothing");
    }

    /// Would catch a rank that is written into the stream or never reaches
    /// the link layer, and a look that moves only the pictures opened after
    /// it. A picture goes out at the rank its chunk names. When the next
    /// chunk of that stream names another, because the viewer now looks at
    /// it, the picture that is still under way moves with it, and so does
    /// what is opened next; a picture of another stream keeps its rank.
    #[tokio::test]
    async fn the_rank_goes_to_the_link_layer_and_moves_with_the_viewers_look() {
        let mut p = pair().await;
        let (w, seen) = writer(&p);
        w.peer_reads();
        assert!(w.offer(NOW, chunk(7, Layer::BASE, 50, 0, false, RANK_BASE)));
        assert!(w.offer(NOW, chunk(8, Layer::BASE, 50, 0, false, RANK_BASE)));
        let mut keep = Vec::new();
        for _ in 0..2 {
            keep.push(soon("a stream", p.inbound.recv()).await.unwrap());
        }
        assert_eq!(p.net.stream_ranks(Pair::A), vec![RANK_BASE, RANK_BASE]);
        // The viewer looks at stream 7 now: its next picture says so.
        assert!(w.offer(NOW, chunk(7, Layer::BASE, 83, 1, false, RANK_LOOKED_AT)));
        keep.push(soon("the next", p.inbound.recv()).await.unwrap());
        eventually("the open one moved", || {
            p.net.stream_ranks(Pair::A) == vec![RANK_LOOKED_AT, RANK_BASE, RANK_LOOKED_AT]
        })
        .await;
        // The meta names the picture and nothing of its rank.
        for s in &keep {
            assert_eq!(s.meta().len(), crate::call::picture::PICTURE_META_LEN);
        }
        assert_eq!(seen.count(TOKEN_OUT_GIVEN_UP), 0);
    }

    /// Would catch a rank that waits for the write it should overtake: a
    /// picture whose path is full is the one that most needs to move when the
    /// viewer looks at it. The far end reads nothing, so the writer of the
    /// first picture stands in a write that does not return. The viewer then
    /// looks at that stream, and the picture that waits has the new rank at
    /// the link layer all the same, with nothing read meanwhile.
    #[tokio::test]
    async fn the_rank_of_a_picture_moves_while_its_write_waits() {
        let mut p = pair().await;
        let (w, seen) = writer(&p);
        w.peer_reads();
        // More chunks than a stream holds unread: the writer waits.
        for seq in 0..16 {
            assert!(w.offer(NOW, chunk(7, Layer::BASE, 50, seq, false, RANK_BASE)));
        }
        let unread = soon("the stream", p.inbound.recv()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(p.net.stream_ranks(Pair::A), vec![RANK_BASE]);
        assert!(w.offer(NOW, chunk(7, Layer::BASE, 83, 0, false, RANK_LOOKED_AT)));
        eventually("the one that waits moved", || {
            p.net.stream_ranks(Pair::A) == vec![RANK_LOOKED_AT, RANK_LOOKED_AT]
        })
        .await;
        assert_eq!(seen.count(TOKEN_OUT_GIVEN_UP), 0);
        drop(unread);
    }

    /// Would catch a stream opened to an end that has not said it reads
    /// pictures so: a node of 47.10.0 takes it and reads nothing, and the
    /// picture would be lost without a word. The port a call gets says
    /// nothing until the far end's own word; a chunk handed over before that
    /// opens no stream and is counted as not delivered.
    #[tokio::test]
    async fn no_picture_is_opened_before_the_far_end_said_it_reads_them() {
        let p = pair().await;
        let (w, seen) = writer(&p);
        assert!(!w.ready());
        assert!(w.offer(NOW, chunk(7, Layer::BASE, 50, 0, true, RANK_BASE)));
        eventually("it is given up", || seen.count(TOKEN_OUT_GIVEN_UP) == 1).await;
        assert_eq!(seen.count("mesh_stream_not_said"), 1);
        assert_eq!(seen.ended(), vec![(PictureEnd::GivenUp, 100)]);
        assert_eq!(p.net.streams_opened(Pair::A), 0);
    }

    /// Would catch a reading that hides the slowest picture behind the mean,
    /// or that counts pictures from before the span.
    #[test]
    fn the_longest_of_a_span_is_read_not_the_mean() {
        let t = PictureTimes::default();
        t.whole(1_000, 900);
        for at in 0..100u64 {
            t.whole(70_000 + at * 10, 3);
        }
        t.whole(70_500, 48);
        t.lost(500);
        t.lost(70_600);
        let s = t.over(71_000, 60_000);
        assert_eq!(s.whole, 101);
        assert_eq!(s.lost, 1);
        assert_eq!(s.longest_ms, 48);
        assert_eq!(s.middle_ms, 3);
        assert_eq!(
            PictureTimes::default().over(5, 60_000),
            PictureSpan::default()
        );
    }
}
