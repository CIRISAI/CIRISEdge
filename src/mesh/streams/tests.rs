//! Tests of sealed streams. Run with `-- mesh::streams`.
//!
//! Each runs a first-contact link over the in-memory network: the keys come
//! from the real handshake driver, the streams cross `MemNet`.

use std::sync::Arc;
use std::time::Duration;

use rand::rngs::StdRng;
use rand::SeedableRng;

use super::*;
use crate::mesh::handshake::{
    InitiatorHandshake, InitiatorStep, LinkId, PromotionStep, ResponderHandshake, ResponderStep,
    Role, SessionKeys, SoftStatic, StaticDecap,
};
use crate::mesh::link::mem::{MemLink, MemNet};
use crate::mesh::link::{Destination, LinkEvent};
use crate::mesh::media::STREAM_PHASE0_KEPT;
use crate::mesh::seal::{LinkSeal, STREAM_META_OVERHEAD, STREAM_RECORD_OVERHEAD};

const A: [u8; 16] = [1; 16];
const B: [u8; 16] = [2; 16];

/// Both ends of one link: `a` is the initiator, `b` the responder.
struct Rig {
    net: MemNet,
    a: Arc<MemLink>,
    ea: mpsc::Receiver<LinkEvent>,
    eb: mpsc::Receiver<LinkEvent>,
    /// The carrier's streams arriving at each end, as the event loop gets
    /// them.
    sa: mpsc::Receiver<Box<dyn StreamIn>>,
    sb: mpsc::Receiver<Box<dyn StreamIn>>,
    la: LinkHandle,
    seal_a: SharedSeal,
    seal_b: SharedSeal,
    gate_a: MediaGate,
    gate_b: MediaGate,
    port_a: StreamPort,
    port_b: StreamPort,
    sink_a: StreamSink,
    sink_b: StreamSink,
    rx_a: mpsc::Receiver<SealedIn>,
    rx_b: mpsc::Receiver<SealedIn>,
    /// The promotion's keys, held back.
    ik1: SessionKeys,
    rk1: SessionKeys,
}

async fn rig_with(queue: usize) -> Rig {
    let net = MemNet::new(1);
    let a = net.node(A);
    let b = net.node(B);
    let mut ea = a.take_events().unwrap();
    let mut eb = b.take_events().unwrap();
    let sa = a.take_streams().unwrap();
    let sb = b.take_streams().unwrap();
    let la = a.dial(&Destination { hash: B }).await.unwrap();
    let LinkEvent::Up { link: lb, .. } = eb.recv().await.unwrap() else {
        panic!("Up at b");
    };
    ea.recv().await.unwrap();
    let link = LinkId([3; 16]);
    let resp: Arc<dyn StaticDecap> = Arc::new(SoftStatic::from_seed(&[1; 32]));
    let init = Arc::new(SoftStatic::from_seed(&[2; 32]));
    let init_pub = init.public();
    let mut rng = StdRng::seed_from_u64(11);
    let (mut ih, parts) =
        InitiatorHandshake::start(link, "i", "r", &resp.public(), Some(init), 402, &mut rng)
            .unwrap();
    let ResponderStep::Answer {
        parts_to_send,
        keys: rk0,
        state: mut rh,
        ..
    } = ResponderHandshake::accept(link, "r", &resp, |_, _| None, &parts, 402, &mut rng).unwrap()
    else {
        panic!("answer");
    };
    let (mut ik0, mut ctkc) = (None, vec![]);
    for p in &parts_to_send {
        if let InitiatorStep::Keyed {
            keys,
            confirm_frame_plaintext,
            ..
        } = ih.on_parts(p).unwrap()
        {
            ik0 = Some(keys);
            ctkc = confirm_frame_plaintext;
        }
    }
    rh.confirm(&ctkc).unwrap();
    let msg3 = rh.promote(&init_pub, &mut rng).unwrap();
    let rk1 = rh.keys().clone();
    let mut ik1 = None;
    for p in &msg3 {
        if let PromotionStep::Rekeyed { keys, .. } = ih.on_promotion(p).unwrap() {
            ik1 = Some(keys);
        }
    }
    let seal_a = SharedSeal::new(LinkSeal::new(&ik0.unwrap(), Role::Initiator, link));
    let seal_b = SharedSeal::new(LinkSeal::new(&rk0, Role::Responder, link));
    let layer_a: Arc<dyn LinkLayer> = a.clone();
    let layer_b: Arc<dyn LinkLayer> = b.clone();
    let (gate_a, gate_b) = (MediaGate::default(), MediaGate::default());
    let (port_a, sink_a, rx_a) =
        stream_endpoint(la, layer_a, seal_a.clone(), queue, gate_a.clone());
    let (port_b, sink_b, rx_b) =
        stream_endpoint(lb, layer_b, seal_b.clone(), queue, gate_b.clone());
    // Both ends have said they read streams (S2); one test takes it back.
    port_a.set_peer_reads();
    port_b.set_peer_reads();
    Rig {
        net,
        a,
        ea,
        eb,
        sa,
        sb,
        la,
        seal_a,
        seal_b,
        gate_a,
        gate_b,
        port_a,
        port_b,
        sink_a,
        sink_b,
        rx_a,
        rx_b,
        ik1: ik1.unwrap(),
        rk1,
    }
}

/// A rig with both gates open: the link is attributed at both ends.
async fn rig() -> Rig {
    let r = rig_with(STREAMS_IN_CAPACITY).await;
    r.gate_a.set(GateState::Open);
    r.gate_b.set(GateState::Open);
    r
}

impl Rig {
    /// What the event loop does at `b` with the next stream from `a`.
    async fn arrive_at_b(&mut self) -> StreamOutcome {
        let s = self.sb.recv().await.expect("a stream reaches b");
        self.sink_b.on_stream(s)
    }

    async fn arrive_at_a(&mut self) -> StreamOutcome {
        let s = self.sa.recv().await.expect("a stream reaches a");
        self.sink_a.on_stream(s)
    }

    /// A carrier stream from `a` with exactly these bytes as its meta, around
    /// the port: what a forger, or a test of the seal's edges, sends.
    async fn raw_from_a(&self, carrier_meta: &[u8]) -> Box<dyn StreamOut> {
        let layer: Arc<dyn LinkLayer> = self.a.clone();
        layer
            .open_stream(self.la, carrier_meta, StreamOptions::default())
            .await
            .unwrap()
    }
}

/// For the tests of what rides sealed streams: an attributed link whose `a`
/// end opens them, and each as it arrives, opened, at `b`. Neither end has
/// said yet that it reads any ([`StreamPort::apart`]).
pub(crate) struct Pair {
    /// The network, for what the carrier was asked.
    pub net: MemNet,
    /// Opens streams at `a`; nothing said on it yet.
    pub port: StreamPort,
    /// The streams as they arrive at `b`.
    pub inbound: mpsc::Receiver<SealedIn>,
    _a: Arc<MemLink>,
    _events: (mpsc::Receiver<LinkEvent>, mpsc::Receiver<LinkEvent>),
    _pump: tokio::task::JoinHandle<()>,
}

impl Pair {
    /// The destination of the end that opens.
    pub const A: [u8; 16] = A;
}

pub(crate) async fn pair() -> Pair {
    let r = rig().await;
    let Rig {
        net,
        a,
        ea,
        eb,
        mut sb,
        port_a,
        sink_b,
        rx_b,
        ..
    } = r;
    let pump = tokio::spawn(async move {
        while let Some(s) = sb.recv().await {
            let _ = sink_b.on_stream(s);
        }
    });
    Pair {
        net,
        port: port_a.apart(),
        inbound: rx_b,
        _a: a,
        _events: (ea, eb),
        _pump: pump,
    }
}

fn options() -> StreamOptions {
    StreamOptions {
        rank: 3,
        ..StreamOptions::default()
    }
}

async fn units(s: &mut SealedIn) -> Result<Vec<Vec<u8>>, StreamRecvError> {
    let mut all = Vec::new();
    while let Some(u) = s.next().await? {
        all.push(u.bytes);
    }
    Ok(all)
}

#[tokio::test]
async fn a_stream_crosses_whole_and_the_carrier_sees_only_sealed_bytes() {
    let mut r = rig().await;
    let meta = b"what this stream is".to_vec();
    let sent = vec![
        vec![7u8; 100],
        vec![8u8; STREAM_UNIT_MAX],
        Vec::new(),
        vec![9u8; 3],
    ];
    let mut out = r.port_a.open(&meta, options()).await.unwrap();
    for (i, u) in sent.iter().enumerate() {
        out.write(u, i + 1 == sent.len()).await.unwrap();
    }
    let finish = tokio::spawn(out.finish());

    // The carrier's view: a meta 26 bytes longer that holds none of ours.
    let mut carried = r.sb.recv().await.unwrap();
    assert_eq!(carried.meta().len(), meta.len() + STREAM_META_OVERHEAD);
    assert!(!carried
        .meta()
        .windows(meta.len())
        .any(|w| w == meta.as_slice()));
    let first = carried.next().await.unwrap().unwrap();
    assert_eq!(first.len(), 100 + STREAM_RECORD_OVERHEAD);
    assert!(!first.windows(8).any(|w| w == [7u8; 8]));
    drop(carried);

    // The same again, read through the seal.
    let mut out = r.port_a.open(&meta, options()).await.unwrap();
    for (i, u) in sent.iter().enumerate() {
        out.write(u, i + 1 == sent.len()).await.unwrap();
    }
    let done = tokio::spawn(out.finish());
    assert_eq!(r.arrive_at_b().await, StreamOutcome::Delivered);
    let mut s = r.rx_b.recv().await.unwrap();
    assert_eq!(s.meta(), meta.as_slice());
    assert_eq!(s.number(), 1, "the second stream a opened");
    assert_eq!(units(&mut s).await.unwrap(), sent);
    done.await.unwrap().unwrap();
    // The first was dropped unread: its writer is told, by the carrier.
    assert!(matches!(
        finish.await.unwrap(),
        Err(StreamSendError::Carrier(StreamError::GivenUp(_)))
    ));
    let c = r.port_a.counters();
    assert_eq!((c.opened, c.not_ready), (2, 0));
    assert_eq!(r.port_b.counters().accepted, 1);
}

#[tokio::test]
async fn both_directions_and_write_last() {
    let mut r = rig().await;
    let body: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
    let mut out = r.port_b.open(b"b to a", options()).await.unwrap();
    out.write_last(&body).await.unwrap();
    let done = tokio::spawn(out.finish());
    assert_eq!(r.arrive_at_a().await, StreamOutcome::Delivered);
    let s = r.rx_a.recv().await.unwrap();
    assert_eq!(s.meta(), b"b to a");
    assert_eq!(s.read_whole(1 << 20).await.unwrap(), body);
    done.await.unwrap().unwrap();

    // A stream of no bytes is whole too.
    let mut out = r.port_a.open(b"", options()).await.unwrap();
    out.write_last(&[]).await.unwrap();
    tokio::spawn(out.finish());
    assert_eq!(r.arrive_at_b().await, StreamOutcome::Delivered);
    let s = r.rx_b.recv().await.unwrap();
    assert!(s.meta().is_empty());
    assert_eq!(s.read_whole(0).await.unwrap(), Vec::<u8>::new());
}

/// S2: a port opens nothing before the peer has said it reads streams, and
/// nothing leaves the node. Would catch a stream written to a node that
/// accepts every stream and reads none.
#[tokio::test]
async fn no_stream_is_opened_to_a_peer_that_has_not_said_it_reads_them() {
    let mut r = rig().await;
    // A port of the same link that was told nothing.
    let layer: Arc<dyn LinkLayer> = r.a.clone();
    let (port, _sink, _rx) = stream_endpoint(r.la, layer, r.seal_a.clone(), 4, r.gate_a.clone());
    assert!(port.is_ready() && !port.peer_reads() && !port.may_open());
    assert_eq!(
        port.open(b"m", options()).await.unwrap_err(),
        StreamSendError::NotSaid
    );
    assert!(r.sb.try_recv().is_err(), "nothing left the node");
    // Told, it opens; and every clone of the port knows.
    let other = port.clone();
    port.set_peer_reads();
    assert!(other.may_open());
    let mut w = other.open(b"m", options()).await.unwrap();
    w.write_last(b"x").await.unwrap();
    assert!(matches!(r.arrive_at_b().await, StreamOutcome::Delivered));
}

#[tokio::test]
async fn no_stream_is_opened_or_read_on_a_link_whose_handshake_is_not_over() {
    let mut r = rig_with(STREAMS_IN_CAPACITY).await;
    // Neither end attributed.
    assert_eq!(
        r.port_a.open(b"m", options()).await.unwrap_err(),
        StreamSendError::NotReady
    );
    assert_eq!(r.port_a.counters().not_ready, 1);
    // A promotion in flight shuts it too.
    r.gate_a.set(GateState::Promoting);
    assert!(!r.port_a.is_ready());
    assert_eq!(
        r.port_a.open(b"m", options()).await.unwrap_err(),
        StreamSendError::NotReady
    );
    assert!(r.sb.try_recv().is_err(), "nothing left the node");

    // The far end is not attributed yet: it refuses unread, and the link
    // lives on.
    r.gate_a.set(GateState::Open);
    let mut out = r.port_a.open(b"m", options()).await.unwrap();
    assert_eq!(r.arrive_at_b().await, StreamOutcome::Dropped(IN_NOT_READY));
    assert!(r.rx_b.try_recv().is_err());
    assert_eq!(
        out.write(b"x", true).await.unwrap_err(),
        StreamSendError::Carrier(StreamError::GivenUp(REFUSED_NOT_READY))
    );
    assert_eq!(r.port_b.counters().refused, 1);
    assert!(r.eb.try_recv().is_err(), "the link is still up");

    // That stream spent its number; the next is read once b is attributed.
    r.gate_b.set(GateState::Open);
    let mut out = r.port_a.open(b"again", options()).await.unwrap();
    out.write_last(b"x").await.unwrap();
    assert_eq!(r.arrive_at_b().await, StreamOutcome::Delivered);
    let s = r.rx_b.recv().await.unwrap();
    assert_eq!((s.number(), s.meta()), (1, &b"again"[..]));
}

#[tokio::test]
async fn a_forged_meta_closes_the_link() {
    let mut r = rig().await;
    // Not a sealed meta at all.
    let _w = r.raw_from_a(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 5, 5]).await;
    assert_eq!(
        r.arrive_at_b().await,
        StreamOutcome::Close("seal_stream_meta_truncated")
    );
    // A real one with one bit changed.
    let (_, mut meta) = r.seal_a.open_stream(b"real").unwrap();
    *meta.last_mut().unwrap() ^= 1;
    let _w = r.raw_from_a(&meta).await;
    assert_eq!(
        r.arrive_at_b().await,
        StreamOutcome::Close("seal_stream_open_failed")
    );
    // Another version.
    let (_, mut meta) = r.seal_a.open_stream(b"real").unwrap();
    meta[0] = 2;
    let _w = r.raw_from_a(&meta).await;
    assert_eq!(
        r.arrive_at_b().await,
        StreamOutcome::Close("seal_stream_version_unsupported")
    );
    assert!(r.rx_b.try_recv().is_err());
}

#[tokio::test]
async fn a_stream_that_comes_twice_is_dropped_and_the_link_lives() {
    let mut r = rig().await;
    let (mut sealer, meta) = r.seal_a.open_stream(b"once").unwrap();
    let record = sealer.seal(b"body", true).unwrap();
    for _ in 0..2 {
        let mut w = r.raw_from_a(&meta).await;
        w.write(record.clone()).await.unwrap();
    }
    assert_eq!(r.arrive_at_b().await, StreamOutcome::Delivered);
    assert_eq!(
        r.arrive_at_b().await,
        StreamOutcome::Dropped("seal_stream_replayed")
    );
    let mut s = r.rx_b.recv().await.unwrap();
    assert_eq!(units(&mut s).await.unwrap(), vec![b"body".to_vec()]);
    assert!(r.rx_b.try_recv().is_err());
    assert_eq!(r.seal_b.with(|s| s.stream_replay_count()), 1);
}

#[tokio::test]
async fn a_stream_cut_short_is_not_whole_and_the_link_lives() {
    let mut r = rig().await;
    // The carrier says the stream ended, and its last record never came:
    // what someone who can cut the carrier's stream produces.
    let (mut sealer, meta) = r.seal_a.open_stream(b"cut").unwrap();
    let mut w = r.raw_from_a(&meta).await;
    w.write(sealer.seal(b"one", false).unwrap()).await.unwrap();
    let ended = tokio::spawn(async move { w.finish().await });
    assert_eq!(r.arrive_at_b().await, StreamOutcome::Delivered);
    let mut s = r.rx_b.recv().await.unwrap();
    assert_eq!(s.next().await.unwrap().unwrap().bytes, b"one");
    assert_eq!(s.next().await.unwrap_err(), StreamRecvError::CutShort);
    assert_eq!(s.next().await.unwrap_err(), StreamRecvError::CutShort);
    let _ = ended.await;

    // Ended inside a record: the part is never opened.
    let (mut sealer, meta) = r.seal_a.open_stream(b"cut").unwrap();
    let mut w = r.raw_from_a(&meta).await;
    let mut record = sealer.seal(&[4u8; 300], true).unwrap();
    record.truncate(200);
    w.write(record).await.unwrap();
    let ended = tokio::spawn(async move { w.finish().await });
    assert_eq!(r.arrive_at_b().await, StreamOutcome::Delivered);
    let s = r.rx_b.recv().await.unwrap();
    assert_eq!(
        s.read_whole(1 << 20).await.unwrap_err(),
        StreamRecvError::CutShort
    );
    let _ = ended.await;

    // Given up by its writer: the carrier's word, with its code.
    let mut out = r.port_a.open(b"gone", options()).await.unwrap();
    out.write(b"one", false).await.unwrap();
    out.give_up(77);
    assert_eq!(r.arrive_at_b().await, StreamOutcome::Delivered);
    let mut s = r.rx_b.recv().await.unwrap();
    let mut got = Vec::new();
    let end = loop {
        match s.next().await {
            Ok(Some(u)) => got.push(u.bytes),
            other => break other,
        }
    };
    assert_eq!(
        end.unwrap_err(),
        StreamRecvError::Carrier(StreamError::GivenUp(77))
    );
    assert!(got.len() <= 1);
    assert!(r.eb.try_recv().is_err(), "the link is still up");
}

#[tokio::test]
async fn a_forged_record_closes_the_link() {
    for case in ["changed", "after_last", "bad_length"] {
        let mut r = rig().await;
        let (mut sealer, meta) = r.seal_a.open_stream(b"forged").unwrap();
        let mut w = r.raw_from_a(&meta).await;
        let good = sealer.seal(b"good", false).unwrap();
        w.write(good.clone()).await.unwrap();
        let (bad, token) = match case {
            "changed" => {
                let mut rec = sealer.seal(b"second", false).unwrap();
                *rec.last_mut().unwrap() ^= 1;
                (rec, "seal_stream_open_failed")
            }
            "after_last" => {
                let mut rec = sealer.seal(b"last", true).unwrap();
                rec.push(0);
                (rec, "seal_stream_after_last")
            }
            _ => (vec![0, 0, 0, 15, 1, 2, 3], "seal_stream_record_length"),
        };
        w.write(bad).await.unwrap();
        assert_eq!(r.arrive_at_b().await, StreamOutcome::Delivered);
        let mut s = r.rx_b.recv().await.unwrap();
        let mut got = Vec::new();
        let end = loop {
            match s.next().await {
                Ok(Some(u)) => got.push(u.bytes),
                other => break other,
            }
        };
        let StreamRecvError::Seal(e) = end.unwrap_err() else {
            panic!("{case}: a seal refusal");
        };
        assert_eq!(e.token(), token, "{case}");
        assert!(e.closes_link());
        // The link is closed at both ends.
        let closed = |ev: Option<LinkEvent>| matches!(ev, Some(LinkEvent::Closed { .. }));
        assert!(
            closed(
                tokio::time::timeout(Duration::from_secs(1), r.eb.recv())
                    .await
                    .unwrap()
            ),
            "{case}: closed at b"
        );
        assert!(
            closed(
                tokio::time::timeout(Duration::from_secs(1), r.ea.recv())
                    .await
                    .unwrap()
            ),
            "{case}: closed at a"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn phase_zero_streams_are_read_for_one_handshake_budget_after_the_promotion() {
    let mut r = rig().await;
    // Opened before the promotion, still on its way.
    let (mut early_sealer, early) = r.seal_a.open_stream(b"early").unwrap();
    let (mut late_sealer, late) = r.seal_a.open_stream(b"late").unwrap();
    r.seal_a.rekey(&r.ik1, 1).unwrap();
    r.seal_b.rekey(&r.rk1, 1).unwrap();
    // The lanes retire phase 0 at once; that does not touch the streams.
    r.seal_b.with(LinkSeal::retire_previous);

    // A phase-1 stream arrives first.
    let mut out = r.port_a.open(b"after", options()).await.unwrap();
    out.write_last(b"1").await.unwrap();
    assert_eq!(r.arrive_at_b().await, StreamOutcome::Delivered);
    let s = r.rx_b.recv().await.unwrap();
    assert_eq!((s.number(), s.meta()), (2, &b"after"[..]));

    // The phase-0 stream it passed is still read.
    let mut w = r.raw_from_a(&early).await;
    w.write(early_sealer.seal(b"0", true).unwrap())
        .await
        .unwrap();
    drop(w);
    assert_eq!(r.arrive_at_b().await, StreamOutcome::Delivered);
    let mut s = r.rx_b.recv().await.unwrap();
    assert_eq!(s.meta(), b"early");
    assert_eq!(units(&mut s).await.unwrap(), vec![b"0".to_vec()]);

    // One handshake budget later a phase-0 stream is stale. The link lives.
    tokio::time::advance(STREAM_PHASE0_KEPT).await;
    let mut w = r.raw_from_a(&late).await;
    w.write(late_sealer.seal(b"0", true).unwrap())
        .await
        .unwrap();
    assert_eq!(
        r.arrive_at_b().await,
        StreamOutcome::Dropped("seal_stream_stale_phase")
    );
    assert_eq!(r.seal_b.with(|s| s.stream_stale_phase_count()), 1);
    // And a phase-1 stream is read as before.
    let mut out = r.port_a.open(b"still", options()).await.unwrap();
    out.write_last(b"1").await.unwrap();
    assert_eq!(r.arrive_at_b().await, StreamOutcome::Delivered);
}

#[tokio::test]
async fn a_full_queue_refuses_the_stream_and_a_long_one_is_not_read_whole() {
    let mut r = rig_with(1).await;
    r.gate_a.set(GateState::Open);
    r.gate_b.set(GateState::Open);
    let _one = r.port_a.open(b"1", options()).await.unwrap();
    let mut two = r.port_a.open(b"2", options()).await.unwrap();
    assert_eq!(r.arrive_at_b().await, StreamOutcome::Delivered);
    assert_eq!(r.arrive_at_b().await, StreamOutcome::Dropped(IN_SHED));
    assert_eq!(
        two.write(b"x", true).await.unwrap_err(),
        StreamSendError::Carrier(StreamError::GivenUp(REFUSED_BUSY))
    );
    drop(r.rx_b.recv().await.unwrap());

    let mut out = r.port_a.open(b"3", options()).await.unwrap();
    assert_eq!(r.arrive_at_b().await, StreamOutcome::Delivered);
    let s = r.rx_b.recv().await.unwrap();
    let reader = tokio::spawn(s.read_whole(1000));
    out.write(&[0u8; 600], false).await.unwrap();
    let _ = out.write(&[0u8; 600], true).await;
    assert_eq!(
        reader.await.unwrap().unwrap_err(),
        StreamRecvError::CutShort
    );
}

#[tokio::test(start_paused = true)]
async fn a_writer_that_never_ends_its_stream_is_not_waited_for_past_the_last_record() {
    let mut r = rig().await;
    let (mut sealer, meta) = r.seal_a.open_stream(b"held open").unwrap();
    let mut w = r.raw_from_a(&meta).await;
    w.write(sealer.seal(b"all of it", true).unwrap())
        .await
        .unwrap();
    assert_eq!(r.arrive_at_b().await, StreamOutcome::Delivered);
    let mut s = r.rx_b.recv().await.unwrap();
    let started = tokio::time::Instant::now();
    let unit = s.next().await.unwrap().unwrap();
    assert!(unit.last && unit.bytes == b"all of it");
    assert_eq!(
        started.elapsed(),
        Duration::ZERO,
        "the last unit does not wait"
    );
    // The carrier's end never comes: the reader gives the stream up.
    assert!(s.next().await.unwrap().is_none());
    assert_eq!(started.elapsed(), AFTER_LAST_WAIT);
    assert_eq!(
        w.write(vec![0]).await.unwrap_err(),
        StreamError::GivenUp(DONE_READING)
    );
    assert!(r.eb.try_recv().is_err(), "the link is still up");

    // What is used only when whole is given at the last record, and bytes
    // after it still close the link.
    let (mut sealer, meta) = r.seal_a.open_stream(b"tail").unwrap();
    let mut w = r.raw_from_a(&meta).await;
    w.write(sealer.seal(b"whole", true).unwrap()).await.unwrap();
    assert_eq!(r.arrive_at_b().await, StreamOutcome::Delivered);
    let s = r.rx_b.recv().await.unwrap();
    let started = tokio::time::Instant::now();
    assert_eq!(s.read_whole(100).await.unwrap(), b"whole");
    assert_eq!(started.elapsed(), Duration::ZERO);
    w.write(vec![9, 9, 9]).await.unwrap();
    assert!(
        matches!(
            tokio::time::timeout(Duration::from_secs(1), r.eb.recv()).await,
            Ok(Some(LinkEvent::Closed { .. }))
        ),
        "bytes after the last record close the link"
    );
}
