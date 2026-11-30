//! Tests of the media port. Run with `-- mesh::media`.
//!
//! Each runs a first-contact link over the in-memory network's datagram path:
//! the keys come from the real handshake driver, the datagrams cross
//! `MemNet`'s `DatagramModel`.

use std::sync::Arc;
use std::time::Duration;

use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};

use super::*;
use crate::mesh::handshake::{
    InitiatorHandshake, InitiatorStep, LinkId, PromotionStep, ResponderHandshake, ResponderStep,
    Role, SoftStatic, StaticDecap,
};
use crate::mesh::link::mem::{DatagramModel, MemLink, MemNet};
use crate::mesh::link::{Destination, LinkEvent};
use crate::mesh::seal::LinkSeal;

const A: [u8; 16] = [1; 16];
const B: [u8; 16] = [2; 16];

/// Both ends of one link: `a` is the initiator, `b` the responder.
struct Rig {
    net: MemNet,
    a: Arc<MemLink>,
    b: Arc<MemLink>,
    ea: mpsc::Receiver<LinkEvent>,
    eb: mpsc::Receiver<LinkEvent>,
    da: mpsc::Receiver<Datagram>,
    db: mpsc::Receiver<Datagram>,
    la: LinkHandle,
    lb: LinkHandle,
    seal_a: SharedSeal,
    seal_b: SharedSeal,
    port_a: MediaPort,
    port_b: MediaPort,
    sink_a: MediaSink,
    sink_b: MediaSink,
    rx_a: mpsc::Receiver<MediaIn>,
    rx_b: mpsc::Receiver<MediaIn>,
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
    let da = a.take_datagrams().unwrap();
    let db = b.take_datagrams().unwrap();
    let la = a.dial(&Destination { hash: B }).await.unwrap();
    let LinkEvent::Up { link: lb, .. } = eb.recv().await.unwrap() else {
        panic!("Up at b");
    };
    ea.recv().await.unwrap();
    // The keys: a first-contact handshake, then its promotion.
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
    let (port_a, sink_a, rx_a) = media_endpoint_with(la, layer_a, seal_a.clone(), queue);
    let (port_b, sink_b, rx_b) = media_endpoint_with(lb, layer_b, seal_b.clone(), queue);
    Rig {
        net,
        a,
        b,
        ea,
        eb,
        da,
        db,
        la,
        lb,
        seal_a,
        seal_b,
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

async fn rig() -> Rig {
    rig_with(MEDIA_IN_CAPACITY).await
}

impl Rig {
    fn open_both(&self) {
        self.port_a.gate().set(GateState::Open);
        self.port_b.gate().set(GateState::Open);
    }
}

fn drain_dg(rx: &mut mpsc::Receiver<Datagram>) -> Vec<Datagram> {
    let mut v = Vec::new();
    while let Ok(d) = rx.try_recv() {
        v.push(d);
    }
    v
}

fn drain_in(rx: &mut mpsc::Receiver<MediaIn>) -> Vec<MediaIn> {
    let mut v = Vec::new();
    while let Ok(d) = rx.try_recv() {
        v.push(d);
    }
    v
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(1)).await;
}

/// Catches a datagram that is resent, or a loss that breaks the next one: a
/// lost datagram leaves a gap in the sequence and the next opens.
#[tokio::test(start_paused = true)]
async fn a_lost_datagram_is_never_resent_and_the_next_one_opens() {
    let mut r = rig().await;
    r.open_both();
    r.net.lose_next_datagrams(A, B, 1);
    for i in 0..3u8 {
        r.port_a.try_send(&[i; 50]).unwrap();
    }
    settle().await;
    let got = drain_dg(&mut r.db);
    assert_eq!(got.iter().map(|d| d.seq).collect::<Vec<_>>(), vec![1, 2]);
    for d in &got {
        assert_eq!(r.sink_b.on_datagram(d), MediaOutcome::Delivered);
    }
    let got = drain_in(&mut r.rx_b);
    assert_eq!(got[0].bytes, vec![1; 50]);
    assert_eq!(got[1].bytes, vec![2; 50]);
    settle().await;
    assert!(drain_dg(&mut r.db).is_empty(), "nothing was resent");
}

/// Catches a window that drops a reordered datagram, or delivers one twice:
/// reorder from path jitter is delivered once each, and a repeat of any is
/// dropped as replayed by the seal.
#[tokio::test(start_paused = true)]
async fn a_reordered_datagram_inside_the_window_is_delivered_once_and_its_repeat_dropped() {
    let mut r = rig().await;
    r.open_both();
    r.net.set_datagram_model(
        A,
        B,
        DatagramModel {
            delay_ms: 0..=40,
            ..DatagramModel::default()
        },
    );
    for i in 0..30u8 {
        r.port_a.try_send(&[i; 20]).unwrap();
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let got = drain_dg(&mut r.db);
    assert_eq!(got.len(), 30);
    assert!(
        got.windows(2).any(|w| w[1].seq < w[0].seq),
        "the path really reordered"
    );
    for d in &got {
        assert_eq!(r.sink_b.on_datagram(d), MediaOutcome::Delivered);
    }
    let mut payloads: Vec<u8> = drain_in(&mut r.rx_b).iter().map(|m| m.bytes[0]).collect();
    payloads.sort_unstable();
    assert_eq!(payloads, (0..30u8).collect::<Vec<_>>());
    // A repeat of any is dropped by the seal's replay window.
    for d in got.iter().take(5) {
        assert_eq!(r.sink_b.on_datagram(d), MediaOutcome::Dropped(REPLAYED));
    }
    assert_eq!(r.port_b.counters().replayed, 5);
    assert!(drain_in(&mut r.rx_b).is_empty());
}

/// R3: a datagram before attribution or during a promotion is refused by name
/// at the sender (nothing leaves, nothing numbered) and dropped by name at the
/// receiver, and the link survives. R5: nothing moves onto the reliable
/// channel instead.
#[tokio::test(start_paused = true)]
async fn a_datagram_before_attribution_or_during_a_promotion_is_dropped_by_name_and_the_link_survives(
) {
    let mut r = rig().await;
    // Sender side, gate shut.
    assert_eq!(r.port_a.try_send(b"x"), Err(MediaSendError::NotReady));
    r.port_a.gate().set(GateState::Promoting);
    assert_eq!(r.port_a.try_send(b"x"), Err(MediaSendError::NotReady));
    let c = r.port_a.counters();
    assert_eq!((c.send_before_attributed, c.send_during_promotion), (1, 1));
    settle().await;
    assert!(drain_dg(&mut r.db).is_empty(), "nothing left the node");
    assert!(
        r.eb.try_recv().is_err(),
        "and nothing went by the reliable channel"
    );
    // Receiver side: a well-formed datagram sealed by a peer that skipped its
    // own gate.
    let frame = r.seal_a.with(|s| s.seal(Lane::Datagram, b"early")).unwrap();
    let d = Datagram {
        link: r.lb,
        seq: 0,
        bytes: frame,
    };
    assert_eq!(
        r.sink_b.on_datagram(&d),
        MediaOutcome::Dropped(BEFORE_ATTRIBUTED)
    );
    r.port_b.gate().set(GateState::Promoting);
    assert_eq!(
        r.sink_b.on_datagram(&d),
        MediaOutcome::Dropped(DURING_PROMOTION)
    );
    let c = r.port_b.counters();
    assert_eq!((c.before_attributed, c.during_promotion), (1, 1));
    // The link survives, and once open the same datagram is accepted: the
    // gate dropped it unopened, so the seal's window never saw it.
    r.port_b.gate().set(GateState::Open);
    assert_eq!(r.sink_b.on_datagram(&d), MediaOutcome::Delivered);
    assert!(r.a.datagram_mtu(r.la).is_some());
    assert!(
        r.ea.try_recv().is_err() && r.eb.try_recv().is_err(),
        "no Closed"
    );
}

/// R3: a responder's phase-one datagram never reaches an initiator before its
/// promotion. The responder re-keys right after sealing its promotion, so its
/// gate stays shut until the confirmation; a datagram forced out early is
/// dropped by name at the initiator, which has not re-keyed, and the link
/// survives instead of closing on `PhaseBeforePromotion`.
#[tokio::test(start_paused = true)]
async fn a_responders_phase_one_datagram_never_reaches_an_initiator_before_its_promotion() {
    let mut r = rig().await;
    // First contact: nobody is attributed yet, so both gates are shut. The
    // responder starts the promotion and re-keys.
    r.port_b.gate().set(GateState::Promoting);
    r.seal_b.rekey(&r.rk1, 1).unwrap();
    assert_eq!(r.port_b.try_send(b"early"), Err(MediaSendError::NotReady));
    // A responder that ignored its gate: a phase-one datagram on the wire.
    let frame = r.seal_b.with(|s| s.seal(Lane::Datagram, b"early")).unwrap();
    assert_eq!(frame[1], 1, "it is a phase-one frame");
    r.b.try_send_datagram(r.lb, &frame).unwrap();
    settle().await;
    let got = drain_dg(&mut r.da);
    assert_eq!(got.len(), 1);
    assert_eq!(
        r.sink_a.on_datagram(&got[0]),
        MediaOutcome::Dropped(BEFORE_ATTRIBUTED),
        "dropped by name, not opened"
    );
    assert!(r.rx_a.try_recv().is_err(), "it never reached the consumer");
    // The initiator's promotion: gate Promoting, re-key, confirmation sent;
    // the responder's confirmation check opens both gates.
    r.port_a.gate().set(GateState::Promoting);
    r.seal_a.rekey(&r.ik1, 1).unwrap();
    r.port_a.gate().set(GateState::Open);
    r.port_b.gate().set(GateState::Open);
    r.port_b.try_send(b"after").unwrap();
    settle().await;
    let got = drain_dg(&mut r.da);
    assert_eq!(r.sink_a.on_datagram(&got[0]), MediaOutcome::Delivered);
    assert_eq!(drain_in(&mut r.rx_a)[0].bytes, b"after");
    assert!(r.ea.try_recv().is_err(), "the link never closed");
}

/// R1: the seal counter and the layer's sequence advance together, under two
/// concurrent senders. Catches a seal and a send under separate locks: the
/// counters would interleave differently.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_seal_counter_and_the_layer_sequence_advance_together_under_two_senders() {
    let mut r = rig().await;
    r.open_both();
    let mut tasks = Vec::new();
    for t in 0..2u8 {
        let port = r.port_a.clone();
        tasks.push(tokio::spawn(async move {
            for _ in 0..400 {
                port.try_send(&[t; 64]).expect("send");
                tokio::task::yield_now().await;
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let mut got = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while got.len() < 800 {
        assert!(tokio::time::Instant::now() < deadline, "datagrams arrive");
        got.extend(drain_dg(&mut r.db));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(got.len(), 800);
    for d in &got {
        let counter = u64::from_be_bytes(d.bytes[2..10].try_into().unwrap());
        assert_eq!(counter, u64::from(d.seq), "counter and sequence agree");
    }
    let mut seqs: Vec<u32> = got.iter().map(|d| d.seq).collect();
    seqs.sort_unstable();
    assert_eq!(seqs, (0..800).collect::<Vec<u32>>());
}

/// R1/R2: when the layer refuses a datagram nothing left and no seal counter
/// was consumed, so counter and sequence still agree afterwards. Catches a
/// counter that moves on a refused send.
#[tokio::test(start_paused = true)]
async fn a_congested_layer_consumes_no_seal_counter() {
    let mut r = rig().await;
    r.open_both();
    r.net.set_datagram_model(
        A,
        B,
        DatagramModel {
            rate_bps: Some(80_000),
            max_age_ms: 100,
            ..DatagramModel::default()
        },
    );
    let mut congested = 0;
    for _ in 0..10 {
        if r.port_a.try_send(&[0; 400]) == Err(MediaSendError::Congested) {
            congested += 1;
        }
    }
    assert!(congested > 0, "the cap refused some");
    assert_eq!(r.port_a.counters().congested, congested);
    tokio::time::sleep(Duration::from_secs(2)).await;
    for _ in 0..3 {
        r.port_a.try_send(&[1; 100]).unwrap();
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let got = drain_dg(&mut r.db);
    assert!(got.len() >= 5);
    for d in &got {
        let counter = u64::from_be_bytes(d.bytes[2..10].try_into().unwrap());
        assert_eq!(counter, u64::from(d.seq), "no gap from a refused send");
        assert_eq!(r.sink_b.on_datagram(d), MediaOutcome::Delivered);
    }
}

/// R2: a full inbound media queue drops and counts and never closes the link.
#[tokio::test(start_paused = true)]
async fn a_full_media_queue_drops_and_never_closes_the_link() {
    let mut r = rig_with(4).await;
    r.open_both();
    for i in 0..20u8 {
        r.port_a.try_send(&[i; 30]).unwrap();
    }
    settle().await;
    let mut outcomes = Vec::new();
    for d in drain_dg(&mut r.db) {
        outcomes.push(r.sink_b.on_datagram(&d));
    }
    let delivered = outcomes
        .iter()
        .filter(|o| **o == MediaOutcome::Delivered)
        .count();
    assert_eq!(delivered, 4);
    assert_eq!(
        outcomes
            .iter()
            .filter(|o| **o == MediaOutcome::Dropped(IN_SHED))
            .count(),
        16
    );
    assert_eq!(r.port_b.counters().in_shed, 16);
    assert!(
        r.ea.try_recv().is_err() && r.eb.try_recv().is_err(),
        "no Closed"
    );
    // Drain the queue and it flows again.
    assert_eq!(drain_in(&mut r.rx_b).len(), 4);
    r.port_a.try_send(b"again").unwrap();
    settle().await;
    let d = drain_dg(&mut r.db);
    assert_eq!(r.sink_b.on_datagram(&d[0]), MediaOutcome::Delivered);
}

/// An injected garbage datagram is dropped and counted and the link survives.
/// A bad tag is `mesh_media_open_failed`; a frame that is not a sealed frame
/// at all is `mesh_media_malformed`. Neither closes the link, though the
/// upstream seal would on the reliable lane: a datagram is cheap to inject.
#[tokio::test(start_paused = true)]
async fn an_injected_garbage_datagram_is_dropped_and_counted_and_the_link_survives() {
    let mut r = rig().await;
    r.open_both();
    let good = r
        .seal_a
        .with(|s| s.seal(Lane::Datagram, b"genuine payload"))
        .unwrap();
    let dg = |bytes: Vec<u8>, seq: u32| Datagram {
        link: r.lb,
        seq,
        bytes,
    };
    // A flipped bit anywhere in a genuine frame: bad tag (or malformed).
    for i in 0..good.len() {
        let mut f = good.clone();
        f[i] ^= 0x40;
        let o = r.sink_b.on_datagram(&dg(f, 0));
        assert!(
            matches!(o, MediaOutcome::Dropped(OPEN_FAILED | MALFORMED)),
            "byte {i}: {o:?}"
        );
    }
    // Pure noise of many lengths, and nothing at all.
    let mut rng = StdRng::seed_from_u64(5);
    for len in [0usize, 1, 5, 25, 26, 27, 100, 427] {
        let mut noise = vec![0u8; len];
        rng.fill_bytes(&mut noise);
        let o = r.sink_b.on_datagram(&dg(noise, 1));
        assert!(
            matches!(o, MediaOutcome::Dropped(OPEN_FAILED | MALFORMED)),
            "len {len}: {o:?}"
        );
    }
    let c = r.port_b.counters();
    assert!(c.open_failed > 0 && c.malformed > 0, "{c:?}");
    assert_eq!(c.delivered, 0);
    assert!(r.rx_b.try_recv().is_err());
    // The link lives and the genuine datagram still opens afterwards.
    assert_eq!(r.sink_b.on_datagram(&dg(good, 0)), MediaOutcome::Delivered);
    assert!(
        r.ea.try_recv().is_err() && r.eb.try_recv().is_err(),
        "no Closed"
    );
    assert!(r.b.datagram_mtu(r.lb).is_some());
}

/// R4: the base budget is 401 bytes of plaintext; a link below it is refused
/// by name and never cut smaller; one above it sends 401.
#[tokio::test(start_paused = true)]
async fn the_base_budget_is_carried_and_a_smaller_link_is_refused_by_name() {
    let r = rig().await;
    r.open_both();
    assert_eq!(r.port_a.max_plaintext(), Some(BASE_PLAINTEXT));
    assert_eq!(r.port_a.check_base_budget(), Ok(()));
    assert!(r.port_a.try_send(&[0; BASE_PLAINTEXT]).is_ok());
    assert_eq!(
        r.port_a.try_send(&[0; BASE_PLAINTEXT + 1]),
        Err(MediaSendError::TooLarge {
            max: BASE_PLAINTEXT
        })
    );
    // A move onto a smaller path: the call cannot be carried here.
    r.net.move_path(
        A,
        B,
        DatagramModel {
            mtu: 300,
            ..DatagramModel::default()
        },
    );
    assert_eq!(r.port_a.max_plaintext(), Some(274));
    assert_eq!(
        r.port_a.check_base_budget(),
        Err(MediaSendError::TooLarge { max: 274 })
    );
    assert_eq!(
        r.port_a.try_send(&[0; BASE_PLAINTEXT]),
        Err(MediaSendError::TooLarge { max: 274 })
    );
    assert_eq!(MediaSendError::NotReady.token(), "mesh_media_not_ready");
    // A closed link has no budget.
    r.a.close(r.la).await;
    assert_eq!(r.port_a.check_base_budget(), Err(MediaSendError::Closed));
    assert_eq!(r.port_a.try_send(b"x"), Err(MediaSendError::Closed));
    let _ = (&r.ik1, &r.rk1);
}

/// The call side is told when the key phase changes, however the seal was
/// re-keyed, and re-reads the hop keys.
#[tokio::test(start_paused = true)]
async fn the_phase_watch_fires_when_the_seal_is_rekeyed_and_the_hop_keys_follow() {
    let r = rig().await;
    let mut watch = r.seal_a.phase_watch();
    assert_eq!(*watch.borrow_and_update(), 0);
    let before = r.seal_a.hop_keys();
    r.seal_a.rekey(&r.ik1, 1).unwrap();
    assert!(watch.has_changed().unwrap());
    assert_eq!(*watch.borrow_and_update(), 1);
    let after = r.seal_a.hop_keys();
    assert_eq!(after.phase, 1);
    assert_ne!(after.seal, before.seal);
    // A re-key made through `with` is announced too.
    let w2 = r.seal_b.phase_watch();
    r.seal_b.with(|s| s.rekey(&r.rk1, 1)).unwrap();
    assert!(w2.has_changed().unwrap());
    assert_eq!(r.seal_b.hop_keys().seal, after.open, "the two ends agree");
}
