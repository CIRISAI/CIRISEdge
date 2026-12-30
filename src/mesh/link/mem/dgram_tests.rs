//! Tests of datagrams on the in-memory network. All but the last run on paused
//! tokio time, so a run is identical for a seed.

use std::time::Duration;

use super::*;
use crate::mesh::link::PathKind;

const A: [u8; 16] = [1; 16];
const B: [u8; 16] = [2; 16];

struct World {
    net: MemNet,
    a: Arc<MemLink>,
    b: Arc<MemLink>,
    ea: mpsc::Receiver<LinkEvent>,
    eb: mpsc::Receiver<LinkEvent>,
    db: Option<mpsc::Receiver<Datagram>>,
    la: LinkHandle,
    lb: LinkHandle,
}

async fn world_with(seed: u64, queue: Option<usize>) -> World {
    let net = MemNet::new(seed);
    if let Some(q) = queue {
        net.set_datagram_queue(q);
    }
    let a = net.node(A);
    let b = net.node(B);
    let mut ea = a.take_events().unwrap();
    let mut eb = b.take_events().unwrap();
    let db = b.take_datagrams();
    let la = a.dial(&Destination { hash: B }).await.unwrap();
    let LinkEvent::Up { link: lb, .. } = eb.recv().await.unwrap() else {
        panic!("Up at b");
    };
    ea.recv().await.unwrap();
    World {
        net,
        a,
        b,
        ea,
        eb,
        db,
        la,
        lb,
    }
}

async fn world(seed: u64) -> World {
    world_with(seed, None).await
}

/// Let every due delivery run.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(1)).await;
}

fn drain(rx: &mut mpsc::Receiver<Datagram>) -> Vec<Datagram> {
    let mut v = Vec::new();
    while let Ok(d) = rx.try_recv() {
        v.push(d);
    }
    v
}

/// Catches a datagram that is queued behind a reliable message: with the
/// reliable path delayed, a datagram sent after a 2 MiB message arrives first.
#[tokio::test(start_paused = true)]
async fn a_datagram_never_waits_behind_a_reliable_message() {
    let mut w = world(1).await;
    w.net.delay_ms(500..=500);
    w.a.send(w.la, vec![7; MAX_MESSAGE]).await.unwrap();
    w.a.try_send_datagram(w.la, b"now").unwrap();
    settle().await;
    let got = drain(w.db.as_mut().unwrap());
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].bytes, b"now");
    assert_eq!(got[0].link, w.lb);
    assert!(
        w.eb.try_recv().is_err(),
        "the reliable message is still in flight"
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(matches!(w.eb.recv().await, Some(LinkEvent::Data { .. })));
}

/// Catches a full datagram queue that closes the link, blocks the sender, or
/// loses the count.
#[tokio::test(start_paused = true)]
async fn a_full_datagram_queue_sheds_and_counts_and_the_link_lives() {
    let mut w = world_with(1, Some(4)).await;
    for i in 0..10u8 {
        w.a.try_send_datagram(w.la, &[i]).unwrap();
    }
    settle().await;
    let s = w.net.datagram_stats(B);
    assert_eq!((s.delivered, s.shed), (4, 6));
    assert_eq!(w.net.datagram_stats(A).sent, 10);
    assert_eq!(drain(w.db.as_mut().unwrap()).len(), 4);
    // The link lives, and both lanes still work.
    w.a.try_send_datagram(w.la, b"again").unwrap();
    w.a.send(w.la, b"reliable".to_vec()).await.unwrap();
    assert!(matches!(w.eb.recv().await, Some(LinkEvent::Data { .. })));
    assert!(w.ea.try_recv().is_err(), "no Closed arrived");
}

async fn scenario(seed: u64) -> Vec<(u32, u64)> {
    let mut w = world(seed).await;
    w.net.set_datagram_model(
        A,
        B,
        DatagramModel {
            delay_ms: 0..=30,
            loss_ppm: 200_000,
            burst_enter_ppm: 50_000,
            burst_mean: 3,
            dup_ppm: 100_000,
            ..DatagramModel::default()
        },
    );
    let t0 = tokio::time::Instant::now();
    for i in 0..200u32 {
        w.a.try_send_datagram(w.la, &i.to_be_bytes()).unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Arrival time is not recorded by the channel, so record the order.
    let _ = t0;
    drain(w.db.as_mut().unwrap())
        .into_iter()
        .enumerate()
        .map(|(i, d)| (d.seq, u64::try_from(i).unwrap()))
        .collect()
}

/// Catches a run that depends on task order: the same seed gives the same
/// deliveries in the same order, another seed gives others.
#[tokio::test(start_paused = true)]
async fn the_same_seed_gives_the_same_deliveries() {
    let one = scenario(5).await;
    let again = scenario(5).await;
    let other = scenario(6).await;
    assert_eq!(one, again);
    assert_ne!(one, other);
    assert!(
        one.len() > 50 && one.len() < 200,
        "some lost, most kept: {}",
        one.len()
    );
    let out_of_order = one.windows(2).any(|p| p[1].0 < p[0].0);
    assert!(out_of_order, "delay jitter reorders");
}

/// Catches a size limit that is not by name or does not move with the path.
#[tokio::test(start_paused = true)]
async fn an_oversize_datagram_is_refused_by_name_with_the_limit() {
    let w = world(1).await;
    assert_eq!(w.a.datagram_mtu(w.la), Some(BASE_DATAGRAM_MTU));
    assert!(w.a.try_send_datagram(w.la, &[0; BASE_DATAGRAM_MTU]).is_ok());
    let e =
        w.a.try_send_datagram(w.la, &[0; BASE_DATAGRAM_MTU + 1])
            .unwrap_err();
    assert_eq!(e, DatagramError::TooLarge { max: 427 });
    assert_eq!(e.token(), "link_datagram_too_large");
    // A move onto a lower-MTU path lowers the limit.
    w.net.move_path(
        A,
        B,
        DatagramModel {
            mtu: 300,
            ..DatagramModel::default()
        },
    );
    assert_eq!(w.a.datagram_mtu(w.la), Some(300));
    assert_eq!(
        w.a.try_send_datagram(w.la, &[0; 301]).unwrap_err(),
        DatagramError::TooLarge { max: 300 }
    );
}

/// Catches a scripted loss that is not numbered: the receiver must see a gap.
#[tokio::test(start_paused = true)]
async fn scripted_loss_leaves_a_gap_in_the_sequence() {
    let mut w = world(1).await;
    w.net.lose_next_datagrams(A, B, 3);
    for i in 0..6u8 {
        w.a.try_send_datagram(w.la, &[i]).unwrap();
    }
    settle().await;
    let seqs: Vec<u32> = drain(w.db.as_mut().unwrap())
        .iter()
        .map(|d| d.seq)
        .collect();
    assert_eq!(seqs, vec![3, 4, 5]);
    assert_eq!(w.net.datagram_stats(A).lost, 3);
}

/// Catches a duplicate that is delivered twice: the second is `replayed`.
#[tokio::test(start_paused = true)]
async fn a_duplicate_is_dropped_by_the_window_as_replayed() {
    let mut w = world(1).await;
    w.net.set_datagram_model(
        A,
        B,
        DatagramModel {
            dup_ppm: 1_000_000,
            ..DatagramModel::default()
        },
    );
    for i in 0..10u8 {
        w.a.try_send_datagram(w.la, &[i]).unwrap();
    }
    settle().await;
    assert_eq!(drain(w.db.as_mut().unwrap()).len(), 10);
    let s = w.net.datagram_stats(B);
    assert_eq!((s.delivered, s.replayed), (10, 10));
}

/// Catches a path move that cancels what is in flight: datagrams sent on the
/// old, slow path still land, after the newer ones from the new path, and a
/// datagram further behind than the 64-wide window is `late`.
#[tokio::test(start_paused = true)]
async fn a_path_move_reorders_and_the_window_drops_what_is_too_far_behind() {
    let mut w = world(1).await;
    w.net.set_datagram_model(
        A,
        B,
        DatagramModel {
            delay_ms: 100..=100,
            ..DatagramModel::default()
        },
    );
    for i in 0..5u8 {
        w.a.try_send_datagram(w.la, &[i]).unwrap();
    }
    w.net.move_path(A, B, DatagramModel::default());
    for i in 5..10u8 {
        w.a.try_send_datagram(w.la, &[i]).unwrap();
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let seqs: Vec<u32> = drain(w.db.as_mut().unwrap())
        .iter()
        .map(|d| d.seq)
        .collect();
    assert_eq!(seqs, vec![5, 6, 7, 8, 9, 0, 1, 2, 3, 4]);
    // Deeper than the window: 100 on the new path overtake one on the old.
    w.net.set_datagram_model(
        A,
        B,
        DatagramModel {
            delay_ms: 100..=100,
            ..DatagramModel::default()
        },
    );
    w.a.try_send_datagram(w.la, b"slow").unwrap();
    w.net.move_path(A, B, DatagramModel::default());
    for _ in 0..100 {
        w.a.try_send_datagram(w.la, b"fast").unwrap();
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let got = drain(w.db.as_mut().unwrap());
    assert_eq!(got.len(), 100, "the slow one was late-dropped");
    assert_eq!(w.net.datagram_stats(B).late, 1);
}

/// Catches a rate cap that queues without bound or numbers a refused datagram.
#[tokio::test(start_paused = true)]
async fn a_capped_path_refuses_what_would_wait_too_long_without_numbering_it() {
    let mut w = world(1).await;
    // 80 kbit/s: a 400 byte datagram takes 40 ms. Refuse past 100 ms of wait.
    w.net.set_datagram_model(
        A,
        B,
        DatagramModel {
            rate_bps: Some(80_000),
            max_age_ms: 100,
            ..DatagramModel::default()
        },
    );
    let mut ok = 0;
    let mut congested = 0;
    for _ in 0..10 {
        match w.a.try_send_datagram(w.la, &[0; 400]) {
            Ok(_) => ok += 1,
            Err(DatagramError::Congested) => congested += 1,
            Err(e) => panic!("{e:?}"),
        }
    }
    assert!((3..=4).contains(&ok), "{ok}");
    assert_eq!(ok + congested, 10);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let seqs: Vec<u32> = drain(w.db.as_mut().unwrap())
        .iter()
        .map(|d| d.seq)
        .collect();
    let want: Vec<u32> = (0..u32::try_from(ok).unwrap()).collect();
    assert_eq!(seqs, want, "a refused datagram takes no sequence number");
    assert_eq!(w.net.datagram_stats(A).congested, congested);
    // Time passes, the queue drains, sending works again.
    assert!(w.a.try_send_datagram(w.la, &[0; 400]).is_ok());
}

/// Catches a datagram on a closed link that is accepted, and a layer's
/// defaults that claim a path.
#[tokio::test(start_paused = true)]
async fn a_closed_link_refuses_datagrams_and_the_path_is_unknown() {
    let w = world(1).await;
    assert_eq!(w.a.path_of(w.la, B), PathKind::Unknown);
    w.a.close(w.la).await;
    assert_eq!(
        w.a.try_send_datagram(w.la, b"x").unwrap_err(),
        DatagramError::Closed
    );
    assert_eq!(w.b.datagram_mtu(w.lb), None);
    assert!(w.a.take_datagrams().is_some());
    assert!(w.a.take_datagrams().is_none(), "taken once");
    assert_eq!(w.a.egress_age_ms(), None);
}

/// On real time a datagram is handed out when it is due, whatever timer the
/// machine has. Would catch: a line that waits on tokio's timer on Windows,
/// which wakes every 10 to 15 ms, for then what a call makes of a line's
/// losses is measured with the test's own lateness in it.
///
/// Three goes, and one is enough: a machine that is busy with other tests is
/// late now and then, a coarse timer every time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn on_real_time_a_datagram_is_handed_out_when_it_is_due() {
    const TAKES_MS: u64 = 3;
    let mut w = world(1).await;
    let model = DatagramModel {
        delay_ms: TAKES_MS..=TAKES_MS,
        ..DatagramModel::default()
    };
    w.net.set_datagram_model(A, B, model);
    let mut db = w.db.take().unwrap();
    let mut seen = Vec::new();
    for _ in 0..3 {
        let mut late = Vec::new();
        for _ in 0..41 {
            let sent = std::time::Instant::now();
            w.a.try_send_datagram(w.la, &[7; 100]).unwrap();
            db.recv().await.unwrap();
            let due = Duration::from_millis(TAKES_MS);
            late.push(sent.elapsed().saturating_sub(due));
        }
        late.sort_unstable();
        seen.push(late[late.len() / 2]);
        if seen.last().is_some_and(|ms| *ms < Duration::from_millis(4)) {
            return;
        }
    }
    panic!("handed out so late in the middle of 41, three times: {seen:?}");
}
