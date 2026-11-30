//! Loopback tests of the Reticulum link layer: two nodes in one process, joined
//! by a TCP interface on 127.0.0.1. Nothing sleeps to synchronise: each wait
//! polls a condition against a deadline.

use std::time::Duration;

use tokio::sync::mpsc::Receiver;

use super::*;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind an ephemeral port")
        .local_addr()
        .expect("local address")
        .port()
}

fn config(dir: &Path, listen: Option<u16>, connect: Option<u16>) -> RnsConfig {
    let mut c = RnsConfig::new(
        RnsIdentity::File {
            path: dir.join("identity"),
        },
        "ciris",
        &["edge", "mesh-test"],
    );
    if let Some(p) = listen {
        c.listen.push(SocketAddr::from(([127, 0, 0, 1], p)));
    }
    if let Some(p) = connect {
        c.bootstrap.push(SocketAddr::from(([127, 0, 0, 1], p)));
    }
    c
}

/// The next event matching `want`, others dropped, within the deadline.
async fn wait_for<T>(
    rx: &mut Receiver<LinkEvent>,
    what: &str,
    mut want: impl FnMut(LinkEvent) -> Option<T>,
) -> T {
    let deadline = Instant::now() + Duration::from_mins(1);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let ev = tokio::time::timeout(left, rx.recv())
            .await
            .unwrap_or_else(|_| panic!("deadline waiting for {what}"))
            .unwrap_or_else(|| panic!("event stream closed waiting for {what}"));
        if let Some(t) = want(ev) {
            return t;
        }
    }
}

struct Pair {
    a: RnsLink,
    b: RnsLink,
    ea: Receiver<LinkEvent>,
    eb: Receiver<LinkEvent>,
    // Kept so the identity directories outlive the nodes.
    _dirs: (tempfile::TempDir, tempfile::TempDir),
}

/// Two nodes: `b` listens, `a` connects to it. `a` has heard `b`'s announce.
async fn pair() -> Pair {
    pair_with_idle(None).await
}

/// [`pair`] with an idle timeout on both nodes.
async fn pair_with_idle(idle: Option<Duration>) -> Pair {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let port = free_port();
    let (mut cb, mut ca) = (
        config(db.path(), Some(port), None),
        config(da.path(), None, Some(port)),
    );
    if let Some(i) = idle {
        cb.idle_timeout = i;
        ca.idle_timeout = i;
    }
    let b = RnsLink::new(cb).await.unwrap();
    let a = RnsLink::new(ca).await.unwrap();
    let ea = a.take_events().unwrap();
    let eb = b.take_events().unwrap();
    // Announce until the dialler has heard it: the interface may still be
    // connecting.
    let deadline = Instant::now() + Duration::from_mins(1);
    while !a.knows(b.own_destination()) {
        assert!(Instant::now() < deadline, "the announce never arrived");
        b.announce(b"loopback".to_vec()).await.unwrap();
        let until = Instant::now() + Duration::from_millis(250);
        while !a.knows(b.own_destination()) && Instant::now() < until {
            tokio::task::yield_now().await;
        }
    }
    Pair {
        a,
        b,
        ea,
        eb,
        _dirs: (da, db),
    }
}

/// Dial, exchange 1 KiB and 300 KiB messages both ways (the 300 KiB ones
/// fragment), then close from one end and see `Closed` at both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_nodes_dial_exchange_messages_both_ways_and_close() {
    let mut p = pair().await;
    let dest = Destination {
        hash: p.b.own_destination(),
    };
    let la = p.a.dial(&dest).await.expect("dial");
    let (lb, init_b) = wait_for(&mut p.eb, "Up at b", |e| match e {
        LinkEvent::Up {
            link, initiator, ..
        } => Some((link, initiator)),
        _ => None,
    })
    .await;
    assert!(!init_b, "the dialled end is not the initiator");
    let (up_a, init_a, peer) = wait_for(&mut p.ea, "Up at a", |e| match e {
        LinkEvent::Up {
            link,
            initiator,
            peer_destination,
        } => Some((link, initiator, peer_destination)),
        _ => None,
    })
    .await;
    assert_eq!(up_a, la);
    assert!(init_a);
    assert_eq!(peer, Some(p.b.own_destination()));
    assert!(p.a.part_size(la) > 100, "a real channel MDU");

    let small: Vec<u8> = (0..1024u32)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let big: Vec<u8> = (0..300 * 1024u32)
        .map(|i| u8::try_from(i % 253).unwrap())
        .collect();

    for msg in [&small, &big] {
        p.a.send(la, msg.clone()).await.expect("send");
        let got = wait_for(&mut p.eb, "data", |e| match e {
            LinkEvent::Data { bytes, .. } => Some(bytes),
            _ => None,
        })
        .await;
        assert_eq!(got.len(), msg.len());
        assert!(got == *msg, "message corrupted in flight");
    }
    for msg in [&big, &small] {
        p.b.send(lb, msg.clone()).await.expect("reply");
        let got = wait_for(&mut p.ea, "reply", |e| match e {
            LinkEvent::Data { bytes, .. } => Some(bytes),
            _ => None,
        })
        .await;
        assert!(got == *msg, "reply corrupted in flight");
    }
    assert_eq!(
        p.a.send(la, vec![0; MAX_MESSAGE + 1]).await.unwrap_err(),
        LinkError::MessageTooLarge
    );

    p.a.close(la).await;
    wait_for(&mut p.ea, "Closed at a", |e| {
        matches!(e, LinkEvent::Closed { link } if link == la).then_some(())
    })
    .await;
    wait_for(&mut p.eb, "Closed at b", |e| {
        matches!(e, LinkEvent::Closed { link } if link == lb).then_some(())
    })
    .await;
    assert_eq!(p.a.send(la, vec![1]).await.unwrap_err(), LinkError::Closed);
}

/// A dial to a destination nobody announced is refused by name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dial_to_an_unknown_destination_is_unreachable() {
    let d = tempfile::tempdir().unwrap();
    let n = RnsLink::new(config(d.path(), None, None)).await.unwrap();
    let e = n.dial(&Destination { hash: [7; 16] }).await.unwrap_err();
    assert_eq!(e.token(), "link_unreachable");
}

/// A message that begins with the fragment magic is refused, not misread.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_with_a_reserved_prefix_is_refused() {
    let mut p = pair().await;
    let la =
        p.a.dial(&Destination {
            hash: p.b.own_destination(),
        })
        .await
        .unwrap();
    wait_for(&mut p.ea, "Up", |e| {
        matches!(e, LinkEvent::Up { .. }).then_some(())
    })
    .await;
    let e =
        p.a.send(la, b"CFRGxxxxxxxxxxxxxxxx".to_vec())
            .await
            .unwrap_err();
    assert_eq!(e.token(), "link_layer_failure");
}

/// An identity file is made once and read back: a node keeps its destination.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_keeps_its_destination_across_restarts() {
    let d = tempfile::tempdir().unwrap();
    let first = RnsLink::new(config(d.path(), None, None)).await.unwrap();
    let dest = first.own_destination();
    first.shutdown().await;
    drop(first);
    let second = RnsLink::new(config(d.path(), None, None)).await.unwrap();
    assert_eq!(second.own_destination(), dest);
}

/// Dial and wait for `Up` at both ends.
async fn linked(p: &mut Pair) -> (LinkHandle, LinkHandle) {
    let la =
        p.a.dial(&Destination {
            hash: p.b.own_destination(),
        })
        .await
        .expect("dial");
    let lb = wait_for(&mut p.eb, "Up at b", |e| match e {
        LinkEvent::Up { link, .. } => Some(link),
        _ => None,
    })
    .await;
    wait_for(&mut p.ea, "Up at a", |e| {
        matches!(e, LinkEvent::Up { .. }).then_some(())
    })
    .await;
    (la, lb)
}

/// K0: a datagram sent on one end reaches `take_datagrams` at the other with
/// its sequence, on the right link, and never as a reliable `Data` event.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_datagram_reaches_take_datagrams_with_its_sequence() {
    let mut p = pair().await;
    let (la, lb) = linked(&mut p).await;
    let mut rx = p.b.take_datagrams().expect("the datagram stream");
    assert!(p.b.take_datagrams().is_none(), "taken once");
    let mut sent = Vec::new();
    for i in 0..5u8 {
        sent.push(p.a.try_send_datagram(la, &[i; 40]).expect("send"));
    }
    assert!(sent.windows(2).all(|w| w[1] == w[0].wrapping_add(1)));
    let mut got = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    while got.len() < 5 {
        let left = deadline.saturating_duration_since(Instant::now());
        let d = tokio::time::timeout(left, rx.recv())
            .await
            .expect("datagrams within the deadline")
            .expect("stream open");
        got.push(d);
    }
    for (i, d) in got.iter().enumerate() {
        assert_eq!(d.link, lb);
        assert_eq!(d.bytes, vec![u8::try_from(i).unwrap(); 40]);
    }
    let seqs: Vec<u32> = got.iter().map(|d| d.seq).collect();
    assert_eq!(seqs, sent, "the sequence is the sender's");
    assert!(
        p.eb.try_recv().is_err(),
        "a datagram is not a reliable message"
    );
    assert_eq!(p.b.datagram_counters(), DatagramCounters::default());
}

/// K0: an oversize datagram is refused by name with the limit, and nothing is
/// sent; a datagram at the limit goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_oversize_datagram_is_refused_by_name_with_the_limit() {
    let mut p = pair().await;
    let (la, _lb) = linked(&mut p).await;
    let max = p.a.datagram_mtu(la).expect("a limit on a live link");
    assert!(max >= 400, "at least a base link's datagram: {max}");
    let e = p.a.try_send_datagram(la, &vec![0; max + 1]).unwrap_err();
    assert_eq!(e, DatagramError::TooLarge { max });
    assert_eq!(e.token(), "link_datagram_too_large");
    assert!(p.a.try_send_datagram(la, &vec![0; max]).is_ok());
    p.a.close(la).await;
    assert_eq!(p.a.datagram_mtu(la), None);
    assert_eq!(
        p.a.try_send_datagram(la, b"x").unwrap_err(),
        DatagramError::Closed
    );
}

/// K0 (replaces the old relay-leg reaper witness): a link that carries only
/// media is not reaped as idle, and one that goes quiet is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_carrying_only_media_is_not_reaped_as_idle() {
    let idle = Duration::from_secs(1);
    let mut p = pair_with_idle(Some(idle)).await;
    let (la, lb) = linked(&mut p).await;
    let mut rx = p.b.take_datagrams().unwrap();
    // Three idle periods of datagrams only, both ends see traffic.
    let until = Instant::now() + idle * 3;
    while Instant::now() < until {
        p.a.try_send_datagram(la, b"media").unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(rx.try_recv().is_ok(), "datagrams arrived");
    assert!(p.ea.try_recv().is_err(), "the link was not closed at a");
    assert!(p.eb.try_recv().is_err(), "the link was not closed at b");
    assert!(p.a.datagram_mtu(la).is_some());
    // Then it goes quiet and the reaper takes it, at both ends.
    wait_for(&mut p.ea, "Closed at a", |e| {
        matches!(e, LinkEvent::Closed { link } if link == la).then_some(())
    })
    .await;
    wait_for(&mut p.eb, "Closed at b", |e| {
        matches!(e, LinkEvent::Closed { link } if link == lb).then_some(())
    })
    .await;
}

/// K0: the egress hooks. Unpaced there is no reading; with a rate there is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_egress_hooks_set_a_rate_and_read_the_queue_age() {
    let d = tempfile::tempdir().unwrap();
    let n = RnsLink::new(config(d.path(), None, None)).await.unwrap();
    assert_eq!(n.egress_age_ms(), None, "unpaced");
    n.set_egress(Some(1_000_000), 4_000, 800);
    assert!(n.egress_age_ms().is_some(), "paced: the queue is read");
    n.set_egress(None, 4_000, 800);
    assert_eq!(n.egress_age_ms(), None, "unpaced again");
}

/// `path_of`: a dialled neighbour over a shared interface is not forwarded or
/// direct, and an unknown link or peer reads Unknown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn path_of_reads_a_neighbour_and_unknown_when_it_cannot_tell() {
    let mut p = pair().await;
    let (la, _lb) = linked(&mut p).await;
    let peer = p.b.own_destination();
    let kind = p.a.path_of(la, peer);
    assert!(
        matches!(kind, PathKind::Neighbour | PathKind::Unknown),
        "{kind:?}"
    );
    assert_eq!(p.a.path_of(LinkHandle(9_999), peer), PathKind::Unknown);
}

/// H16, test 27: the layer's own limits are set, never inherited. Keepalive is
/// 30 s and clamped to [5, 360]; the control capacity is the config's, else
/// the env var's, else leviculum's default, clamped to [16, 65,536]; the data
/// plane is 1,024 deep; the link table is bounded.
#[test]
fn the_limits_are_the_designed_ones_clamped_and_resolved_in_order() {
    let d = tempfile::tempdir().unwrap();
    let base = config(d.path(), None, None);
    let l = LayerLimits::resolve(&base, None);
    assert_eq!(
        l,
        LayerLimits {
            keepalive_secs: 30,
            control_capacity: None,
            data_capacity: 1_024,
            max_links: 64 + 1_024 + 512 + 64,
        }
    );
    assert_eq!(l.max_links, 1_664);
    let with = |f: &dyn Fn(&mut RnsConfig)| {
        let mut c = base.clone();
        f(&mut c);
        c
    };
    for (secs, want) in [(0u64, 5u64), (1, 5), (30, 30), (360, 360), (9_999, 360)] {
        let c = with(&|c| c.link_keepalive_secs = secs);
        assert_eq!(LayerLimits::resolve(&c, None).keepalive_secs, want);
    }
    for (cfg, env, want) in [
        (None, None, None),
        (Some(3usize), None, Some(16usize)),
        (Some(1_000_000), None, Some(65_536)),
        (Some(512), Some("999"), Some(512)),
        (None, Some(" 2048 "), Some(2_048)),
        (None, Some("1"), Some(16)),
        (None, Some("junk"), None),
        (None, Some(""), None),
    ] {
        let c = with(&|c| c.control_channel_capacity = cfg);
        assert_eq!(
            LayerLimits::resolve(&c, env).control_capacity,
            want,
            "{cfg:?} {env:?}"
        );
    }
    let c = with(&|c| c.data_channel_capacity = 0);
    assert_eq!(LayerLimits::resolve(&c, None).data_capacity, 16);
    let c = with(&|c| c.layer_max_links = 0);
    assert_eq!(LayerLimits::resolve(&c, None).max_links, 1);
}

/// H16 wiring: a node built with a link-table cap of one refuses a second
/// link by name, and reports the limits it was built with.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_built_with_a_link_cap_refuses_the_link_past_it() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let port = free_port();
    let b = RnsLink::new(config(db.path(), Some(port), None))
        .await
        .unwrap();
    let mut ca = config(da.path(), None, Some(port));
    ca.layer_max_links = 1;
    let a = RnsLink::new(ca).await.unwrap();
    assert_eq!(a.layer_limits().max_links, 1);
    assert_eq!(a.layer_limits().keepalive_secs, 30);
    assert_eq!(b.layer_limits().max_links, 1_664);
    let deadline = Instant::now() + Duration::from_mins(1);
    while !a.knows(b.own_destination()) {
        assert!(Instant::now() < deadline, "the announce never arrived");
        b.announce(b"cap".to_vec()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let dest = Destination {
        hash: b.own_destination(),
    };
    let first = a.dial(&dest).await.expect("the first link");
    let second = a.dial(&dest).await.unwrap_err();
    assert_eq!(second.token(), "link_layer_failure", "{second:?}");
    a.close(first).await;
}
