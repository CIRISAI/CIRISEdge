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
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let port = free_port();
    let b = RnsLink::new(config(db.path(), Some(port), None))
        .await
        .unwrap();
    let a = RnsLink::new(config(da.path(), None, Some(port)))
        .await
        .unwrap();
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
