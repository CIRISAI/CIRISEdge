//! Loopback tests of the Reticulum link layer: two nodes in one process, joined
//! by a TCP interface on 127.0.0.1. Nothing sleeps to synchronise: each wait
//! polls a condition against a deadline.

use std::time::Duration;

use tokio::sync::mpsc::Receiver;

use super::*;
use crate::mesh::link::{CloseReason, DirectAnswer, InterfaceError};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind an ephemeral port")
        .local_addr()
        .expect("local address")
        .port()
}

/// Start `cb` listening on a free port. Another test can take a port between
/// finding it and binding it, so a bind that fails is tried again on another.
async fn listener(mut cb: RnsConfig) -> (RnsLink, u16) {
    for _ in 0..20 {
        let port = free_port();
        cb.listen = vec![SocketAddr::from(([127, 0, 0, 1], port))];
        if let Ok(b) = RnsLink::new(cb.clone()).await {
            return (b, port);
        }
    }
    panic!("no free port to listen on");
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
    pair_with(|ca, cb| {
        if let Some(i) = idle {
            cb.idle_timeout = i;
            ca.idle_timeout = i;
        }
    })
    .await
}

/// [`pair`] with the two configs (`a`'s, `b`'s) adjusted first.
async fn pair_with(adjust: impl FnOnce(&mut RnsConfig, &mut RnsConfig)) -> Pair {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (mut cb, mut ca) = (config(db.path(), None, None), config(da.path(), None, None));
    adjust(&mut ca, &mut cb);
    let (b, port) = listener(cb).await;
    ca.bootstrap = vec![SocketAddr::from(([127, 0, 0, 1], port))];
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

/// Catches a node that cannot reach a peer it shares no interface with,
/// though it holds the peer's keys and address (a contact code by itself,
/// with no bootstrap in common). `b` listens and never announces; `a` is
/// built with no interface at all. The keyed dial finds no path. Once `a`
/// attaches an interface to `b`'s address the same dial comes up, and the
/// link is seen at `b`. Asking for the same address again attaches nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hint_interface_gives_a_keyed_dial_a_path_to_a_node_it_shares_nothing_with() {
    use crate::mesh::link::{HintAddr, HintPath, HintTransport};
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (b, port) = listener(config(db.path(), None, None)).await;
    let mut ca = config(da.path(), None, None);
    ca.dial_timeout_no_path = Duration::from_secs(2);
    let a = RnsLink::new(ca).await.unwrap();
    let mut eb = b.take_events().unwrap();
    let to = Destination {
        hash: b.own_destination(),
    };
    let keys = b.own_keys();
    let before = a.dial_with_identity(&to, &keys).await;
    assert!(
        matches!(before, Err(LinkError::DialTimeout | LinkError::Unreachable)),
        "no interface, no path: {before:?}"
    );
    let hint = HintAddr {
        transport: HintTransport::Tcp,
        host: "127.0.0.1".to_owned(),
        port,
    };
    assert_eq!(a.connect_hint(&hint).await, HintPath::Opened);
    assert_eq!(a.connect_hint(&hint).await, HintPath::Held);
    assert_eq!(a.counters().hint_attached, 1);
    let link = a
        .dial_with_identity(&to, &keys)
        .await
        .expect("the dial has a path now");
    let up = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Some(LinkEvent::Up { .. }) = eb.recv().await {
                return;
            }
        }
    })
    .await;
    assert!(up.is_ok(), "the link came up at the listener");
    a.close(link).await;
    // A name that does not resolve is answered by its own name.
    let nowhere = HintAddr {
        transport: HintTransport::Tcp,
        host: "no-such-host.invalid".to_owned(),
        port: 9,
    };
    assert_eq!(a.connect_hint(&nowhere).await, HintPath::Unresolved);
}

/// Alice and bob are both at a server, and she opens a line of her own to him by
/// his contact code. He passes on what he hears on it.
///
/// Would catch: a server whose route to alice leads through bob from then on
/// (CIRISEdge#1243). When he restarted and asked for the way to her, it had none
/// to tell him, and a first message waited until she had dialled him again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_line_by_a_contact_code_leaves_the_servers_route_direct() {
    use crate::mesh::link::{HintAddr, HintPath, HintTransport};
    let dirs = [(); 3].map(|()| tempfile::tempdir().unwrap());
    let forwards = |i: usize| {
        let mut c = config(dirs[i].path(), None, None);
        c.enable_transport = true;
        c
    };
    let (server, at_server) = listener(forwards(0)).await;
    let to_server = SocketAddr::from(([127, 0, 0, 1], at_server));
    let mut cb = forwards(1);
    cb.bootstrap = vec![to_server];
    let (_bob, port) = listener(cb).await;
    let mut ca = forwards(2);
    ca.bootstrap = vec![to_server];
    let alice = RnsLink::new(ca).await.unwrap();
    let hers = alice.own_destination();
    let deadline = Instant::now() + Duration::from_secs(30);
    while server.hops_to(hers) != Some(1) {
        assert!(Instant::now() < deadline, "her announce never arrived");
        alice.announce(b"hers".to_vec()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    // An announce tells its second: the next one is newer.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let hint = HintAddr {
        transport: HintTransport::Tcp,
        host: "127.0.0.1".to_owned(),
        port,
    };
    assert_eq!(alice.connect_hint(&hint).await, HintPath::Opened);
    // Bob's copy of what she said on it takes a moment to reach the server.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(server.hops_to(hers), Some(1), "to her, not by way of bob");
    assert_eq!(alice.counters().announce_repeated, 1);
}

/// Several dials to one address at once open one connection, and the rest are
/// told it is held. Catches the second opening its own and closing the first
/// under the link just opened over it: an add by code dials twice at once, and
/// its first contact took 13 s instead of 2.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dials_to_one_hint_at_once_open_one_connection() {
    use crate::mesh::link::{HintAddr, HintPath, HintTransport};
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (_b, port) = listener(config(db.path(), None, None)).await;
    let a = Arc::new(RnsLink::new(config(da.path(), None, None)).await.unwrap());
    let hint = HintAddr {
        transport: HintTransport::Tcp,
        host: "127.0.0.1".to_owned(),
        port,
    };
    let mut dials = tokio::task::JoinSet::new();
    for _ in 0..6 {
        let (a, hint) = (Arc::clone(&a), hint.clone());
        dials.spawn(async move { a.connect_hint(&hint).await });
    }
    let got = dials.join_all().await;
    let opened = got.iter().filter(|p| **p == HintPath::Opened).count();
    let held = got.iter().filter(|p| **p == HintPath::Held).count();
    assert_eq!((opened, held), (1, 5), "{got:?}");
    let c = a.counters();
    assert_eq!((c.hint_attached, c.hint_detached), (1, 0));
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
        matches!(e, LinkEvent::Closed { link, .. } if link == la).then_some(())
    })
    .await;
    wait_for(&mut p.eb, "Closed at b", |e| {
        matches!(e, LinkEvent::Closed { link, .. } if link == lb).then_some(())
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

fn is_closed(e: &LinkEvent) -> bool {
    matches!(e, LinkEvent::Closed { .. })
}

/// Whether any event waiting now matches `pred`. Drains them: other events (an
/// announce) are not what a test asserts on.
fn saw(rx: &mut Receiver<LinkEvent>, pred: impl Fn(&LinkEvent) -> bool) -> bool {
    let mut hit = false;
    while let Ok(e) = rx.try_recv() {
        hit |= pred(&e);
    }
    hit
}

/// Whether no `Up` arrives within `d`. Other events (an announce) are fine.
async fn no_up_within(rx: &mut Receiver<LinkEvent>, d: Duration) -> bool {
    let until = Instant::now() + d;
    loop {
        let left = until.saturating_duration_since(Instant::now());
        match tokio::time::timeout(left, rx.recv()).await {
            Err(_) | Ok(None) => return true,
            Ok(Some(LinkEvent::Up { .. })) => return false,
            Ok(Some(_)) => {}
        }
    }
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
        !saw(&mut p.eb, |e| matches!(e, LinkEvent::Data { .. })),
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
    assert!(!saw(&mut p.ea, is_closed), "the link was not closed at a");
    assert!(!saw(&mut p.eb, is_closed), "the link was not closed at b");
    assert!(p.a.datagram_mtu(la).is_some());
    // Then it goes quiet and the reaper takes it, at both ends.
    wait_for(&mut p.ea, "Closed at a", |e| {
        matches!(e, LinkEvent::Closed { link, .. } if link == la).then_some(())
    })
    .await;
    wait_for(&mut p.eb, "Closed at b", |e| {
        matches!(e, LinkEvent::Closed { link, .. } if link == lb).then_some(())
    })
    .await;
}

/// K0: the egress hooks. Unpaced there is no reading; with a rate there is.
/// Asked for none, the layer takes the rate away again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_egress_hooks_set_a_rate_and_read_the_queue_age() {
    let d = tempfile::tempdir().unwrap();
    let n = RnsLink::new(config(d.path(), None, None)).await.unwrap();
    assert_eq!(n.egress_age_ms(), None, "unpaced");
    n.set_egress(None, 4_000, 800);
    assert_eq!(n.inner.node.egress_rate(), None, "none before any");
    n.set_egress(Some(1_000_000), 4_000, 800);
    assert!(n.egress_age_ms().is_some(), "paced: the queue is read");
    n.set_egress(Some(2_000_000), 4_000, 800);
    assert_eq!(n.inner.node.egress_rate(), Some(2_000_000), "changed");
    n.set_egress(None, 4_000, 800);
    assert_eq!(n.inner.node.egress_rate(), None, "and taken away");
    assert_eq!(n.egress_age_ms(), None, "unpaced again");
}

/// Would catch a rule for link requests that is set too late, that counts
/// nothing, or that answers a source past its budget: the key work a stranger
/// can ask of this node would then be without a limit by where it comes from.
/// `b` answers two requests on one loopback connection in a window (loopback
/// counts by connection; the sources' own counting is tested on the rule).
/// Two dials come up; the third gets no answer and runs into its own
/// time-out, however often the dialler asks again, and `b` counts what it did
/// not answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_over_its_window_gets_no_answer_to_its_link_request() {
    let mut p = pair_with(|ca, cb| {
        cb.link_requests = Some(RequestLimits {
            // Longer than the test: a new window would answer again.
            window_ms: 3_600_000,
            per_source: 2,
            per_interface: 2,
            sources_tracked: 16,
        });
        ca.dial_timeout_with_path = Duration::from_secs(3);
    })
    .await;
    let to = Destination {
        hash: p.b.own_destination(),
    };
    for _ in 0..2 {
        p.a.dial(&to).await.expect("dial");
        wait_for(&mut p.eb, "Up at b", |e| {
            matches!(e, LinkEvent::Up { .. }).then_some(())
        })
        .await;
    }
    assert_eq!(p.b.request_counters().answered, 2);
    assert_eq!(p.b.request_counters().over_interface, 0);

    let third = p.a.dial(&to).await;
    assert!(
        third.is_err(),
        "the third request is not answered: {third:?}"
    );
    assert!(no_up_within(&mut p.eb, Duration::from_millis(500)).await);
    let c = p.b.request_counters();
    assert_eq!(c.answered, 2, "{c:?}");
    assert!(c.over_interface >= 1, "{c:?}");
    assert_eq!((c.over_source, c.table_emptied), (0, 0), "{c:?}");
    // The dialler's own rule let its two links in and was asked nothing.
    assert_eq!(p.a.request_counters(), RequestCounters::default());
}

/// Whether the far end closed `stream` within `wait`. Bytes that arrive are
/// read and dropped: a server that talks is one that kept the connection.
async fn closed_within(stream: &mut tokio::net::TcpStream, wait: Duration) -> bool {
    use tokio::io::AsyncReadExt as _;
    let until = Instant::now() + wait;
    let mut buf = [0u8; 512];
    loop {
        let left = until.saturating_duration_since(Instant::now());
        match tokio::time::timeout(left, stream.read(&mut buf)).await {
            Err(_) => return false,
            Ok(Ok(0) | Err(_)) => return true,
            Ok(Ok(_)) => {}
        }
    }
}

/// A node with one TCP server that holds `max_per_source` connections for a
/// source, and the port it listens on.
async fn tcp_server_with(dir: &Path, max_per_source: Option<usize>) -> (RnsLink, u16) {
    for _ in 0..20 {
        let port = free_port();
        let mut c = config(dir, None, None);
        c.interfaces = vec![InterfaceConfig::TcpServer {
            listen: lo(port),
            transit: None,
            ifac: None,
            max_per_source,
        }];
        if let Ok(n) = RnsLink::new(c).await {
            return (n, port);
        }
    }
    panic!("no free port to listen on");
}

/// Would catch a TCP server left at leviculum's sixteen connections for one
/// address, where an office behind one address is full at its sixteenth
/// device, and a limit in the config that never reaches the server. With no
/// number named the server keeps twenty connections from one address. Told
/// two, it closes the third and keeps the two.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tcp_server_keeps_more_than_sixteen_connections_from_one_address() {
    let d = tempfile::tempdir().unwrap();
    let (_node, port) = tcp_server_with(d.path(), None).await;
    let mut held = Vec::new();
    for _ in 0..20 {
        held.push(tokio::net::TcpStream::connect(lo(port)).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    for (i, s) in held.iter_mut().enumerate() {
        assert!(
            !closed_within(s, Duration::from_millis(50)).await,
            "connection {} of 20 was closed",
            i + 1
        );
    }

    let d = tempfile::tempdir().unwrap();
    let (_node, port) = tcp_server_with(d.path(), Some(2)).await;
    let mut first = tokio::net::TcpStream::connect(lo(port)).await.unwrap();
    let mut second = tokio::net::TcpStream::connect(lo(port)).await.unwrap();
    // The server can close the third so early that the reset comes back from
    // connect itself: that is the same refusal, a moment sooner. Nobody
    // listening would be another error, and is not taken for it.
    match tokio::net::TcpStream::connect(lo(port)).await {
        Ok(mut third) => assert!(
            closed_within(&mut third, Duration::from_secs(5)).await,
            "the third from one address is closed"
        ),
        Err(e) => assert!(
            matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ),
            "the third from one address: {e}"
        ),
    }
    assert!(!closed_within(&mut first, Duration::from_millis(50)).await);
    assert!(!closed_within(&mut second, Duration::from_millis(50)).await);
}

/// Would catch a sound mark that stops at this layer: leviculum sends what
/// is marked as sound ahead of what is not, so behind a rate that holds a
/// queue the sounds handed over last arrive before most of what was handed
/// over first. Each keeps the number it was given, so the far end still
/// knows the order they were sent in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_datagram_marked_as_sound_goes_ahead_of_those_that_are_not() {
    use crate::mesh::link::DatagramKind;
    let mut p = pair().await;
    let (la, _lb) = linked(&mut p).await;
    let mut rx = p.b.take_datagrams().expect("the datagram stream");
    // 100 kbit/s: thirty datagrams of 400 bytes are about a second of queue.
    p.a.set_egress(Some(100_000), 4_000, 5_000);
    let mut seqs = Vec::new();
    for i in 0..30u8 {
        seqs.push(p.a.try_send_datagram(la, &[i; 400]).expect("send"));
    }
    for i in 0..5u8 {
        let sent =
            p.a.try_send_datagram_as(la, &[0xA0 + i; 60], DatagramKind::Sound);
        seqs.push(sent.expect("send a sound"));
    }
    assert!(seqs.windows(2).all(|w| w[1] == w[0].wrapping_add(1)));
    let mut got = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    while got.len() < 35 {
        let left = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(left, rx.recv()).await {
            Ok(Some(d)) => got.push(d),
            _ => break,
        }
    }
    let sounds: Vec<usize> = (0..got.len())
        .filter(|&i| got[i].bytes.len() == 60)
        .collect();
    assert_eq!(sounds.len(), 5, "every sound arrived: {} of 35", got.len());
    let last_sound = *sounds.last().unwrap();
    let after = got.len() - 1 - last_sound;
    assert!(
        after >= 15,
        "{after} of 30 unmarked datagrams arrived after the last sound, of {} in all",
        got.len()
    );
    // The numbers are the sender's: the sounds are the last five given.
    for (k, &i) in sounds.iter().enumerate() {
        assert_eq!(got[i].seq, seqs[30 + k]);
        assert_eq!(got[i].bytes, vec![0xA0 + u8::try_from(k).unwrap(); 60]);
    }
}

/// The layer reports a live link's round trip from leviculum's own figures
/// (the smoothed RTT of delivery proofs, else the handshake's) and its queue
/// delay (the learned RTT less the path's floor); a link it does not hold
/// reads `None` for both. On loopback the round trip is milliseconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_link_layer_reports_the_leviculum_links_rtt() {
    let mut p = pair().await;
    let (la, lb) = linked(&mut p).await;
    // Traffic both ways, so delivery proofs have come back.
    p.a.send(la, vec![1; 64]).await.expect("send");
    p.b.send(lb, vec![2; 64]).await.expect("send");
    until("a round trip is read at both ends", || {
        p.a.rtt_ms(la).is_some() && p.b.rtt_ms(lb).is_some()
    })
    .await;
    for rtt in [p.a.rtt_ms(la).unwrap(), p.b.rtt_ms(lb).unwrap()] {
        assert!(rtt < 5_000, "a loopback round trip, in ms: {rtt}");
    }
    let q =
        p.a.queue_age_ms(la)
            .expect("a held link reads a queue delay");
    assert!(q < 5_000, "no standing queue on an idle loopback: {q}");
    let gone = LinkHandle(u64::MAX - 1);
    assert_eq!(p.a.rtt_ms(gone), None);
    assert_eq!(p.a.queue_age_ms(gone), None);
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
    let (b, port) = listener(config(db.path(), None, None)).await;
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

fn id_of(l: &RnsLink, h: LinkHandle) -> LinkId {
    lock(&l.inner.table).by_handle[&h.0].id
}

fn in_table(l: &RnsLink, h: LinkHandle) -> bool {
    lock(&l.inner.table).by_handle.contains_key(&h.0)
}

/// Poll until `cond` holds, or fail at the deadline.
async fn until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !cond() {
        assert!(Instant::now() < deadline, "deadline waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// H4, test 14, property `BothEndsRelease`: a quiet link is closed on the same
/// bound at both ends, and each end reports it closed (so each end's dialler
/// lets go). Catches a reaper that runs at the initiator only (or the
/// responder only), which left every inbound link alive in the field.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quiet_link_is_closed_at_both_ends_on_the_same_bound() {
    let mut p = pair_with_idle(Some(Duration::from_secs(1))).await;
    let (la, lb) = linked(&mut p).await;
    let ra = wait_for(&mut p.ea, "Closed at a", |e| match e {
        LinkEvent::Closed { link, reason } if link == la => Some(reason),
        _ => None,
    })
    .await;
    let rb = wait_for(&mut p.eb, "Closed at b", |e| match e {
        LinkEvent::Closed { link, reason } if link == lb => Some(reason),
        _ => None,
    })
    .await;
    // Whichever end's reaper saw it first says idle; the other may have been
    // told by its peer first, or reaped it too.
    assert!(
        [ra, rb].contains(&CloseReason::IdleReap),
        "{ra:?} {rb:?}: one end reaped it"
    );
    for r in [ra, rb] {
        assert!(
            matches!(r, CloseReason::IdleReap | CloseReason::PeerClosed),
            "{r:?}"
        );
    }
    assert!(!in_table(&p.a, la) && !in_table(&p.b, lb));
    let reaped = p.a.counters().idle_reaped + p.b.counters().idle_reaped;
    assert!(reaped >= 1, "at least one end reaped it itself");
}

/// H4, test 15, property `NoReapMidMessage` family: a link is reaped only on
/// the second idle observation, and a stamp that moved between the two resets
/// it. Catches a one-look reaper, which closed links with a message still
/// queued in the layer's data plane.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_is_reaped_only_on_the_second_idle_observation() {
    let mut p = pair().await;
    let (la, _lb) = linked(&mut p).await;
    let idle = Duration::from_secs(10);
    let base = Instant::now();
    let at = |s: u64| base + Duration::from_secs(s);
    let a = &p.a.inner;
    a.reap_pass(at(11), idle, VANISH_GRACE).await;
    assert!(in_table(&p.a, la), "the first look only notes the stamp");
    assert!(!saw(&mut p.ea, is_closed));
    // Traffic between the two looks moves the stamp: still not closed.
    p.a.try_send_datagram(la, b"alive").unwrap();
    a.reap_pass(at(12), idle, VANISH_GRACE).await;
    assert!(in_table(&p.a, la), "a moved stamp restarts the count");
    // Two looks at one unchanged stamp close it.
    a.reap_pass(at(13), idle, VANISH_GRACE).await;
    assert!(!in_table(&p.a, la));
    assert_eq!(p.a.counters().idle_reaped, 1);
    wait_for(&mut p.ea, "Closed", |e| {
        matches!(e, LinkEvent::Closed { link, .. } if link == la).then_some(())
    })
    .await;
}

/// H4, test 16, property `NoReapMidMessage`: a message whose fragments take
/// longer than the idle bound to send is not reaped part-way. Catches a stamp
/// taken once at the start of a send. The send is made slow by a seam (a
/// pause before each fragment) so it outlasts the bound by a wide margin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_whose_fragments_outlast_the_idle_bound_is_not_reaped_mid_send() {
    let idle = Duration::from_millis(250);
    let mut p = pair_with_idle(Some(idle)).await;
    let (la, lb) = linked(&mut p).await;
    p.a.inner.fragment_delay_ms.store(60, Ordering::Relaxed);
    let msg = vec![0x5au8; MAX_MESSAGE];
    let started = Instant::now();
    p.a.send(la, msg.clone())
        .await
        .expect("the long send lands");
    let took = started.elapsed();
    // The property is about the send, so it is read the moment the send is
    // over: a reap DURING the send counted, whatever the scheduler does with
    // this task afterwards (a starved test thread lets the link go idle for
    // real, and the reaper is right to close it then).
    let reaped = (p.a.counters().idle_reaped, p.b.counters().idle_reaped);
    assert_eq!(reaped, (0, 0), "a link was reaped during the send");
    assert!(
        in_table(&p.a, la) && in_table(&p.b, lb),
        "the link was in the table when the send ended"
    );
    let got = wait_for(&mut p.eb, "the long message", |e| match e {
        LinkEvent::Data { bytes, .. } => Some(bytes),
        LinkEvent::Closed { .. } => panic!("the link was reaped mid-message"),
        _ => None,
    })
    .await;
    assert_eq!(got.len(), msg.len());
    assert!(got.iter().eq(msg.iter()), "the message arrived whole");
    assert!(
        took > idle * 4,
        "the send outlasted the idle bound by a wide margin ({took:?})"
    );
}

/// Drop `h`'s link at the node while this layer swallows the close event, as a
/// full control plane would, and wait until the node no longer holds it.
async fn vanish(l: &RnsLink, h: LinkHandle) {
    let id = id_of(l, h);
    l.inner.swallow_closed.store(true, Ordering::Relaxed);
    l.inner.node.close_link(&id).await.unwrap();
    until("the node to drop the link", || {
        !l.inner.node.link_is_established(&id)
    })
    .await;
}

/// H4, test 17, property `NoGhostRecord`: a link the node dropped without an
/// event is kept for two seconds, then removed and reported closed, and
/// counted. Catches a record that only the idle bound could clear.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_the_node_dropped_without_an_event_is_removed_after_two_seconds() {
    let mut p = pair().await;
    let (la, _lb) = linked(&mut p).await;
    vanish(&p.a, la).await;
    let idle = Duration::from_mins(5);
    let base = Instant::now();
    let a = &p.a.inner;
    a.reap_pass(base, idle, VANISH_GRACE).await;
    a.reap_pass(base + Duration::from_secs(1), idle, VANISH_GRACE)
        .await;
    assert!(in_table(&p.a, la), "kept inside the grace");
    assert!(!saw(&mut p.ea, is_closed));
    a.reap_pass(base + VANISH_GRACE, idle, VANISH_GRACE).await;
    assert!(!in_table(&p.a, la));
    assert_eq!(p.a.counters().vanished, 1);
    let reason = wait_for(&mut p.ea, "Closed", |e| match e {
        LinkEvent::Closed { link, reason } if link == la => Some(reason),
        _ => None,
    })
    .await;
    assert_eq!(reason, CloseReason::Vanished);
}

/// H4, test 18: a control-plane overflow runs a reconciliation pass at once,
/// and is counted. Catches an overflow marker swallowed by a catch-all arm.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_control_plane_overflow_runs_a_reconciliation_pass_at_once() {
    let mut p = pair().await;
    let (la, _lb) = linked(&mut p).await;
    vanish(&p.a, la).await;
    assert!(lock(&p.a.inner.table).by_handle[&la.0].gone_since.is_none());
    p.a.inner
        .handle(NodeEvent::ControlPlaneOverflow { dropped_count: 7 })
        .await;
    assert!(
        lock(&p.a.inner.table).by_handle[&la.0].gone_since.is_some(),
        "the pass ran and saw the link gone"
    );
    assert_eq!(p.a.counters().control_overflow, 1);
}

/// An address that the node blocked by itself is counted. Would catch the event
/// swallowed by the catch-all arm: nobody would learn that a relay is flooded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_address_the_node_blocks_is_counted() {
    let p = pair().await;
    assert_eq!(p.a.counters().address_blocked, 0);
    let blocked = NodeEvent::PeerBlocked {
        address: std::net::Ipv4Addr::LOCALHOST.into(),
        reason: "flood",
        seconds: 600,
    };
    p.a.inner.handle(blocked).await;
    assert_eq!(p.a.counters().address_blocked, 1);
}

/// H12, test 19: a dial whose link-established event is lost still reports the
/// link up, as the initiator, with the dialled destination, exactly once.
/// Catches an `Up` that depends on an event a full control plane can drop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dial_whose_established_event_is_lost_still_reports_up_as_the_initiator() {
    let mut p = pair().await;
    p.a.inner.swallow_established.store(true, Ordering::Relaxed);
    let la =
        p.a.dial(&Destination {
            hash: p.b.own_destination(),
        })
        .await
        .expect("dial");
    let up = wait_for(&mut p.ea, "Up at a", |e| match e {
        LinkEvent::Up {
            link,
            initiator,
            peer_destination,
        } => Some((link, initiator, peer_destination)),
        _ => None,
    })
    .await;
    assert_eq!(up, (la, true, Some(p.b.own_destination())));
    assert!(
        no_up_within(&mut p.ea, Duration::from_millis(300)).await,
        "exactly one Up"
    );
}

/// H12 / F5, test 20: a dial whose establishment retried under a new wire id
/// gives exactly one handle and one `Up`. The table maps a link under either
/// id to its one record, in every order the events and the dial can meet.
#[test]
fn a_link_named_by_two_ids_is_one_record_in_every_order() {
    let (connect, wire) = (LinkId::new([1; 16]), LinkId::new([2; 16]));
    let dest = [9u8; 16];
    // An event under the connect id came first.
    let mut t = Table::default();
    let early = t.ensure(connect);
    let h = t.register_dialled(connect, wire, dest);
    assert_eq!(h, early);
    assert_eq!(t.by_handle.len(), 1);
    assert_eq!(t.by_id.get(&wire), Some(&h));
    assert_eq!(t.by_id.get(&connect), Some(&h));
    assert_eq!(t.by_handle[&h].initiator, Some(true));
    assert_eq!(t.by_handle[&h].peer_destination, Some(dest));
    // An event under the wire id came first.
    let mut t = Table::default();
    let early = t.ensure(wire);
    assert_eq!(t.register_dialled(connect, wire, dest), early);
    assert_eq!(t.by_handle.len(), 1);
    // Both ids already had records: one survives.
    let mut t = Table::default();
    let _old = t.ensure(connect);
    let new = t.ensure(wire);
    assert_eq!(t.register_dialled(connect, wire, dest), new);
    assert_eq!(t.by_handle.len(), 1);
    // The dial came first.
    let mut t = Table::default();
    let h = t.register_dialled(connect, wire, dest);
    assert_eq!(t.ensure(connect), h);
    assert_eq!(t.ensure(wire), h);
    // Removing by either id forgets both.
    assert_eq!(t.remove(&connect), Some(h));
    assert!(t.by_id.is_empty() && t.by_handle.is_empty());
}

/// H12 / F5, test 20, live: after a real dial, an established event under the
/// link's id is not a second `Up`, and there is one record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_established_event_after_a_dial_is_not_a_second_up() {
    let mut p = pair().await;
    let (la, _lb) = linked(&mut p).await;
    let id = id_of(&p.a, la);
    for _ in 0..2 {
        p.a.inner
            .handle(NodeEvent::LinkEstablished {
                link_id: id,
                is_initiator: true,
                destination_hash: DestinationHash::new(p.b.own_destination()),
            })
            .await;
    }
    assert!(
        no_up_within(&mut p.ea, Duration::from_millis(300)).await,
        "no second Up"
    );
    assert_eq!(lock(&p.a.inner.table).by_handle.len(), 1);
}

/// H12, test 26: a dial with a path held waits thirty seconds, and one with no
/// path seeks for three and then waits five; with no identity it is
/// unreachable at once. Catches a flat timeout (10 s everywhere).
#[test]
fn the_dial_waits_as_long_as_the_path_warrants() {
    let t = DialTimeouts {
        with_path: Duration::from_secs(30),
        no_path: Duration::from_secs(5),
        seek: Duration::from_secs(3),
    };
    assert_eq!(t.plan(false, true), DialPlan::Unreachable);
    assert_eq!(t.plan(false, false), DialPlan::Unreachable);
    assert_eq!(t.plan(true, true), DialPlan::Dial(Duration::from_secs(30)));
    assert_eq!(t.plan(true, false), DialPlan::SeekFirst);
    assert_eq!(t.after_seek(false), Duration::from_secs(5));
    assert_eq!(t.after_seek(true), Duration::from_secs(30));
    let c = RnsConfig::new(
        RnsIdentity::File {
            path: PathBuf::from("x"),
        },
        "a",
        &["b"],
    );
    assert_eq!(
        (
            c.dial_timeout_with_path,
            c.dial_timeout_no_path,
            c.path_seek_budget
        ),
        (t.with_path, t.no_path, t.seek)
    );
}

/// H12, test 26: one path request per destination per twenty seconds, the wait
/// behind an ask in flight is what is left of its budget, behind an old
/// unanswered ask none, and the memo is bounded.
#[test]
fn a_path_is_asked_for_once_per_twenty_seconds_and_the_memo_is_bounded() {
    let budget = Duration::from_secs(3);
    let d = [7u8; 16];
    let t0 = Instant::now();
    let mut m = PathSeeks::default();
    let first = m.claim(d, t0, budget);
    assert_eq!(
        first,
        SeekClaim {
            ask: true,
            wait: budget
        }
    );
    let behind = m.claim(d, t0 + Duration::from_secs(1), budget);
    assert_eq!(
        behind,
        SeekClaim {
            ask: false,
            wait: Duration::from_secs(2)
        }
    );
    let old = m.claim(d, t0 + Duration::from_secs(10), budget);
    assert_eq!(
        old,
        SeekClaim {
            ask: false,
            wait: Duration::ZERO
        }
    );
    let again = m.claim(d, t0 + Duration::from_secs(20), budget);
    assert!(again.ask, "twenty seconds on, it is asked again");
    // The limit is for an ask that nothing answers.
    m.answered(&d);
    let lost = m.claim(d, t0 + Duration::from_secs(21), budget);
    assert!(lost.ask, "a path that was found and is lost is asked for");
    // Bounded: a flood of destinations never grows the memo past its cap.
    let mut m = PathSeeks::default();
    for i in 0..(PATH_SEEK_TRACKED * 3) {
        let mut dest = [0u8; 16];
        dest[..8].copy_from_slice(&(i as u64).to_be_bytes());
        m.claim(dest, t0 + Duration::from_millis(i as u64), budget);
        assert!(m.len() <= PATH_SEEK_TRACKED);
    }
    assert!(!m.is_empty());
}

/// H12, test 26, live: with a path held, a dial to a peer that never answers
/// waits the WITH-PATH bound, not a flat one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dial_with_a_path_held_waits_the_with_path_bound() {
    let p = pair_with(|ca, _| {
        ca.dial_timeout_with_path = Duration::from_millis(1_500);
        ca.dial_timeout_no_path = Duration::from_millis(100);
    })
    .await;
    let dest = p.b.own_destination();
    assert!(p.a.inner.node.has_path(&DestinationHash::new(dest)));
    p.b.shutdown().await;
    let started = Instant::now();
    let e = p.a.dial(&Destination { hash: dest }).await.unwrap_err();
    let took = started.elapsed();
    assert_eq!(e, LinkError::DialTimeout);
    assert!(
        took >= Duration::from_millis(1_400),
        "waited the with-path bound, not the no-path one ({took:?})"
    );
    assert!(took < Duration::from_secs(10), "{took:?}");
}

/// H11, test 23, property `DeadLinkDetectedWithin`: a link that lands nothing
/// on three sends is closed (counted `link_stalled`, reported `Closed`), the
/// stalled sends return `SendStalled`, a send on it after is refused, and the
/// next dial opens a new link. The seam makes each send's window never open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_that_lands_nothing_on_three_sends_is_closed_and_the_next_dial_opens_a_new_one() {
    let mut p = pair().await;
    let (la, _lb) = linked(&mut p).await;
    p.a.inner.stall_seam.store(1, Ordering::Relaxed);
    for n in 1..=3 {
        let e = p.a.send(la, b"nobody hears".to_vec()).await.unwrap_err();
        assert_eq!(e, LinkError::SendStalled, "send {n}");
        if n < 3 {
            assert!(in_table(&p.a, la), "alive after {n} zero-landing sends");
        }
    }
    let reason = wait_for(&mut p.ea, "Closed at a", |e| match e {
        LinkEvent::Closed { link, reason } if link == la => Some(reason),
        _ => None,
    })
    .await;
    assert_eq!(reason, CloseReason::StallGuard);
    assert_eq!(p.a.counters().stalled, 1);
    assert_eq!(p.a.send(la, vec![1]).await.unwrap_err(), LinkError::Closed);
    // The next dial opens a fresh link, and it works.
    p.a.inner.stall_seam.store(0, Ordering::Relaxed);
    let again =
        p.a.dial(&Destination {
            hash: p.b.own_destination(),
        })
        .await
        .expect("a fresh dial");
    assert_ne!(again, la);
    p.a.send(again, b"hello again".to_vec()).await.unwrap();
}

/// H11, test 24, property `NoStallOnLandingLink`: a slow link that lands some
/// fragments of every send is never closed, however many sends are slow. Each
/// send returns `SendStalled` (the message is torn) but the link lives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_link_that_lands_some_fragments_of_every_send_is_never_closed() {
    let mut p = pair().await;
    let (la, _lb) = linked(&mut p).await;
    p.a.inner.stall_seam.store(2, Ordering::Relaxed);
    for _ in 0..6 {
        let e = p.a.send(la, vec![7; MAX_MESSAGE]).await.unwrap_err();
        assert_eq!(e, LinkError::SendStalled);
    }
    assert!(in_table(&p.a, la), "the link lives");
    assert_eq!(p.a.counters().stalled, 0);
    assert!(!saw(&mut p.ea, is_closed), "no Closed");
}

/// H11, test 25, properties `NoStallOnLandingLink` and `nopeeralive`: a
/// landed send resets the stall run (two zero sends, one landed, two more are
/// not dead), and a message from the peer within two seconds holds a run that
/// would be dead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_landed_send_resets_the_stall_run_and_a_message_from_the_peer_holds_it() {
    let mut p = pair().await;
    let (la, lb) = linked(&mut p).await;
    let id = id_of(&p.a, la);
    let zero = |a: &RnsLink| a.inner.stall.zero_sends(id.as_bytes());
    p.a.inner.stall_seam.store(1, Ordering::Relaxed);
    for _ in 0..2 {
        p.a.send(la, b"x".to_vec()).await.unwrap_err();
    }
    assert_eq!(zero(&p.a), 2);
    p.a.inner.stall_seam.store(0, Ordering::Relaxed);
    p.a.send(la, b"lands".to_vec()).await.unwrap();
    assert_eq!(zero(&p.a), 0, "a landed send ends the run");
    // The peer's delivery proof for that send must have arrived before the
    // next run begins: a proof landing later is progress, and restarts a run
    // (correctly), which would make this test race.
    until("the landed send to be acknowledged", || {
        p.a.inner
            .node
            .link_stats(&id)
            .is_some_and(|s| s.tx_ring_size() == 0)
    })
    .await;
    p.a.inner.stall_seam.store(1, Ordering::Relaxed);
    for _ in 0..2 {
        p.a.send(la, b"x".to_vec()).await.unwrap_err();
    }
    assert!(in_table(&p.a, la), "two more are not three in a run");
    // Now the peer speaks, then three zero sends inside two seconds: held.
    p.b.send(lb, b"i am here".to_vec()).await.unwrap();
    wait_for(&mut p.ea, "the peer's message", |e| {
        matches!(e, LinkEvent::Data { .. }).then_some(())
    })
    .await;
    p.a.send(la, b"x".to_vec()).await.unwrap_err();
    assert!(in_table(&p.a, la), "held: the peer was heard from just now");
    let c = p.a.counters();
    assert_eq!((c.stalled, c.stall_held), (0, 1));
    assert_eq!(zero(&p.a), 0, "the held run's count starts over");
}

/// D10 sizes: a punched link's Channel carries 1,321 bytes: link MTU 1,400
/// gives link MDU 1,327, less the 6-byte Channel envelope.
#[test]
fn the_direct_channel_part_size_is_1321() {
    assert_eq!(DIRECT_CHANNEL_MDU, 1_321);
    assert_eq!(UPGRADE_GUARD_BOUND, Duration::from_secs(54));
    let d = RnsDirectConfig::default();
    assert!(d.accept && d.facilitator.is_none() && d.serve_facilitator.is_none());
}

/// D6, test 16: a node built with direct settings (a facilitator, accepting)
/// has leviculum's background re-proposal off, and so has one built without
/// any. Edge's policy core owns every retry. This pins our wiring: the call is
/// made at build.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_built_with_direct_settings_has_leviculums_re_proposal_off() {
    let d = tempfile::tempdir().unwrap();
    let mut c = config(d.path(), None, None);
    c.direct = Some(RnsDirectConfig {
        facilitator: Some("127.0.0.1:9".to_owned()),
        facilitator2: None,
        serve_facilitator: None,
        serve_second_port: false,
        accept: true,
        ..RnsDirectConfig::default()
    });
    let n = RnsLink::new(c).await.expect("a node with direct settings");
    assert!(!n.direct_retry_enabled());
    let d2 = tempfile::tempdir().unwrap();
    let plain = RnsLink::new(config(d2.path(), None, None)).await.unwrap();
    assert!(!plain.direct_retry_enabled(), "off without settings too");
}

/// Gap 1: router port mapping is off unless the host turns it on, and a node
/// built without it reports it off. (No test turns it on against a real
/// node: that would ask the router of the machine running the tests.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn port_mapping_is_off_by_default_and_reported_off() {
    let d = tempfile::tempdir().unwrap();
    let c = config(d.path(), None, None);
    assert!(!c.port_mapping, "off unless the host turns it on");
    let n = RnsLink::new(c).await.unwrap();
    let g = n.port_mapping();
    assert!(!g.enabled);
    assert_eq!((g.ports, g.held), (0, 0));
    // The summary reads the host too (a global IPv6 address shows as
    // `global_ipv6` with mapping off), so only its vocabulary is pinned.
    assert!(["verified", "mapped", "global_ipv6", "unlikely"].contains(&g.reachability));
    assert_ne!(g.reachability, "mapped", "nothing is mapped while off");
}

/// A user's no needs no consent and changes nothing on a node that never asked;
/// a yes with no consent is refused and the router is not asked. (No test turns
/// it on for real: that would ask the router of the machine running the tests.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn port_mapping_cannot_be_turned_on_without_the_users_yes() {
    let d = tempfile::tempdir().unwrap();
    let n = RnsLink::new(config(d.path(), None, None)).await.unwrap();
    let no = LocalNetworkConsent::NotGiven;
    assert_eq!(
        n.set_port_mapping(true, no).await.unwrap_err(),
        LinkError::Interface(InterfaceError::NoLocalNetworkConsent {
            feature: "port_mapping"
        })
    );
    assert!(!n.port_mapping().enabled, "the listeners' ports");
    assert!(!n.direct_links().router.enabled, "the direct links' ports");
    n.set_port_mapping(false, no)
        .await
        .expect("a no always works");
    assert!(!n.port_mapping().enabled);
    assert_eq!(n.local_network(), LocalNetworkGauges::default());
    n.shutdown().await;
}

/// The gauges count states and methods and drop every address.
#[test]
fn port_mapping_gauges_count_states_and_hold_no_address() {
    use leviculum_std::port_mapping::{
        MappingMethod, MappingProtocol, MappingState, PortMappingStatus, ReachabilityReport,
    };
    let at = |state: MappingState, method: Option<MappingMethod>| PortMappingStatus {
        protocol: MappingProtocol::Tcp,
        internal_port: 4242,
        ipv6: false,
        method,
        external: Some("203.0.113.7:4242".parse().unwrap()),
        lease_secs: 7200,
        lease_expires: None,
        state,
    };
    let r = ReachabilityReport {
        enabled: true,
        mappings: vec![
            at(MappingState::Mapped, Some(MappingMethod::UpnpIgd)),
            at(MappingState::Mapped, Some(MappingMethod::Pcp)),
            at(MappingState::Pending, None),
            at(MappingState::NoGateway, None),
            at(MappingState::Removed, Some(MappingMethod::NatPmp)),
        ],
        external_ipv4: Some("203.0.113.7".parse().unwrap()),
        ..ReachabilityReport::default()
    };
    let g = PortMappingGauges::from_report(&r);
    assert!(g.enabled && !g.cgnat_detected);
    assert_eq!(g.reachability, "mapped");
    assert_eq!(
        (g.ports, g.held, g.held_upnp, g.held_pcp, g.held_nat_pmp),
        (5, 2, 1, 1, 0)
    );
    assert_eq!((g.pending, g.no_gateway, g.removed, g.failed), (1, 1, 1, 0));
    assert!(
        !format!("{g:?}").contains("203.0.113"),
        "no address in the gauges"
    );
}

/// The invariant is consent (CIRISAgent#1429): without consent, a config
/// that asks for port mapping, Auto, a broadcast UDP interface, or an
/// interface aimed at a LAN address does not build, names the feature, and
/// says how to fix it. With consent, the interfaces build and are counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_network_features_need_the_users_consent() {
    const BC: &str = "udp_broadcast";
    const LAN: &str = "lan_peer";
    let auto = || {
        InterfaceConfig::Auto(AutoConfig {
            multicast_loopback: Some(true),
            discovery_port: Some(udp_port()),
            data_port: Some(udp_port()),
            ..AutoConfig::default()
        })
    };
    let udp = |forward: &str| InterfaceConfig::Udp {
        listen: lo(udp_port()),
        forward: forward.parse().unwrap(),
    };
    let tcp = |target: &str| InterfaceConfig::TcpClient {
        target: target.parse().unwrap(),
        transit: None,
        ifac: None,
    };
    let cases = vec![
        ("auto", Some(auto())),
        (BC, Some(udp("255.255.255.255:4242"))),
        (BC, Some(udp("192.0.2.255:4242"))),
        (BC, Some(udp("224.0.0.251:4242"))),
        (BC, Some(udp("[ff02::1]:4242"))),
        (LAN, Some(tcp("192.168.1.20:4242"))),
        (LAN, Some(tcp("10.0.0.2:4242"))),
        (LAN, Some(udp("172.16.5.5:4242"))),
        (LAN, Some(udp("169.254.3.3:4242"))),
        (LAN, Some(tcp("[fe80::1]:4242"))),
        (LAN, Some(tcp("[fd00::7]:4242"))),
        ("port_mapping", None),
    ];
    for (feature, iface) in cases {
        let what = match feature {
            "auto" => "an AutoInterface (LAN discovery)",
            BC => "a UDP interface that broadcasts or multicasts",
            LAN => "an interface to a LAN address",
            _ => "port mapping",
        };
        let port_mapping = iface.is_none();
        let ifaces: Vec<InterfaceConfig> = iface.into_iter().collect();
        let d = tempfile::tempdir().unwrap();
        let mut c = config(d.path(), None, None).with_port_mapping(port_mapping);
        c.interfaces = ifaces.clone();
        let Err(e) = RnsLink::new(c).await else {
            panic!("{feature} built without consent: {ifaces:?}");
        };
        assert_eq!(
            e,
            LinkError::Interface(InterfaceError::NoLocalNetworkConsent { feature }),
            "{ifaces:?}"
        );
        assert_eq!(
            e.to_string(),
            format!(
                "link: {what} needs local-network consent: set RnsConfig::local_network \
                 from the user's answer (RnsConfig::with_local_network_consent; see \
                 docs/LOCAL_NETWORK.md)"
            )
        );
    }
}

/// With consent, the same local-network uses build and the gauges count
/// them, with the reason recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_network_uses_build_with_consent_and_are_counted() {
    let udp = |forward: &str| InterfaceConfig::Udp {
        listen: lo(udp_port()),
        forward: forward.parse().unwrap(),
    };
    // With consent. Port mapping is left out: built for real it would ask
    // this machine's router (leviculum's own tests drive it at a loopback
    // fake). Every address here is a documentation or unroutable one, so
    // nothing real is reached.
    let d = tempfile::tempdir().unwrap();
    let mut c = config(d.path(), None, None)
        .with_local_network_consent(ConsentReason::UserStartedDiscovery);
    c.interfaces = vec![
        InterfaceConfig::Auto(AutoConfig {
            multicast_loopback: Some(true),
            discovery_port: Some(udp_port()),
            data_port: Some(udp_port()),
            ..AutoConfig::default()
        }),
        udp("192.0.2.255:4242"),
        udp("127.0.0.1:4242"),
        InterfaceConfig::TcpClient {
            target: "[fd00::7]:9".parse().unwrap(),
            transit: None,
            ifac: None,
        },
    ];
    let n = RnsLink::new(c).await.expect("consent lets them build");
    assert_eq!(
        n.local_network(),
        LocalNetworkGauges {
            consent: LocalNetworkConsent::Given {
                reason: ConsentReason::UserStartedDiscovery
            },
            port_mapping: false,
            auto: 1,
            broadcast: 1,
            lan_peers: 1,
        }
    );
    n.shutdown().await;
}

/// Not gated: loopback, a public peer, and carrier-grade `100.64/10` (not a
/// LAN address). The default config builds with them and its gauges read
/// no consent and no local-network use; port mapping is off, so nothing is
/// asked of a router (no UDP 5351, no SSDP).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_default_config_uses_no_local_network() {
    let d = tempfile::tempdir().unwrap();
    let mut c = config(d.path(), None, None);
    assert_eq!(c.local_network, LocalNetworkConsent::NotGiven);
    assert!(!c.port_mapping);
    c.interfaces = vec![
        InterfaceConfig::Udp {
            listen: lo(udp_port()),
            forward: lo(udp_port()),
        },
        InterfaceConfig::TcpClient {
            target: "198.51.100.7:9".parse().unwrap(),
            transit: None,
            ifac: None,
        },
        InterfaceConfig::TcpClient {
            target: "100.64.0.9:9".parse().unwrap(),
            transit: None,
            ifac: None,
        },
    ];
    let n = RnsLink::new(c)
        .await
        .expect("no local-network use needs no consent");
    assert_eq!(n.local_network(), LocalNetworkGauges::default());
    let pm = n.port_mapping();
    assert!(!pm.enabled);
    assert_eq!(pm.ports, 0, "nothing is asked of a router");
    n.shutdown().await;
}

/// A proposal on a link with no facilitator is unsupported by name, an unknown
/// link is closed, and an answer with nothing asked is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_direct_calls_refuse_by_name_when_they_cannot_run() {
    let mut p = pair().await;
    let (la, _lb) = linked(&mut p).await;
    assert_eq!(
        p.a.propose_direct(la).await.unwrap_err(),
        LinkError::Unsupported,
        "no facilitator"
    );
    assert_eq!(
        p.a.propose_direct(LinkHandle(999)).await.unwrap_err(),
        LinkError::Closed
    );
    assert!(
        p.a.answer_direct(la, DirectAnswer::Accept).await.is_err(),
        "nothing asked"
    );
    assert!(p.a.retire_direct(la).await.is_err(), "not direct");
    p.a.set_escalation(la, false);
    p.a.set_upgrade_guard(la, true);
    p.a.set_upgrade_guard(la, false);
}

/// D10, test 17: a message cut while the upgrade guard is on uses fragments no
/// larger than the direct Channel part size. Catches a guard that is not
/// consulted: on loopback the real part size is far larger.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_cut_while_the_guard_is_on_uses_fragments_within_the_direct_part_size() {
    let mut p = pair().await;
    let (la, lb) = linked(&mut p).await;
    let msg = vec![0x42u8; 300 * 1024];
    p.a.send(la, msg.clone()).await.unwrap();
    let big = p.a.inner.largest_fragment.load(Ordering::Relaxed);
    assert!(
        big > DIRECT_CHANNEL_MDU,
        "unguarded, loopback cuts large: {big}"
    );
    p.a.inner.largest_fragment.store(0, Ordering::Relaxed);
    p.a.set_upgrade_guard(la, true);
    p.a.send(la, msg.clone()).await.unwrap();
    let small = p.a.inner.largest_fragment.load(Ordering::Relaxed);
    assert!(small > 0 && small <= DIRECT_CHANNEL_MDU, "guarded: {small}");
    // Both arrive whole.
    for _ in 0..2 {
        let got = wait_for(&mut p.eb, "the message", |e| match e {
            LinkEvent::Data { link, bytes } if link == lb => Some(bytes),
            _ => None,
        })
        .await;
        assert_eq!(got.len(), msg.len());
        assert!(got.iter().eq(msg.iter()));
    }
    // Off again, cut large again.
    p.a.set_upgrade_guard(la, false);
    p.a.inner.largest_fragment.store(0, Ordering::Relaxed);
    p.a.send(la, msg).await.unwrap();
    assert!(p.a.inner.largest_fragment.load(Ordering::Relaxed) > DIRECT_CHANNEL_MDU);
}

/// D10, test 18: a message whose part size falls between fragments returns
/// `PathChanged` and leaves the link open, and sending the whole message again
/// works. The seam makes the size read small from the second fragment on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_part_size_that_falls_between_fragments_returns_path_changed_and_the_link_lives() {
    let mut p = pair().await;
    let (la, lb) = linked(&mut p).await;
    p.a.inner.mdu_seam.store(500, Ordering::Relaxed);
    let msg = vec![0x17u8; MAX_MESSAGE];
    let e = p.a.send(la, msg.clone()).await.unwrap_err();
    assert_eq!(e, LinkError::PathChanged);
    assert_eq!(e.token(), "link_path_changed");
    assert!(in_table(&p.a, la), "the link is open");
    assert!(!saw(&mut p.ea, is_closed));
    // The path settled: the caller sends the message again, whole.
    p.a.inner.mdu_seam.store(0, Ordering::Relaxed);
    p.a.send(la, msg.clone()).await.unwrap();
    let got = wait_for(&mut p.eb, "the resent message", |e| match e {
        LinkEvent::Data { link, bytes } if link == lb => Some(bytes),
        _ => None,
    })
    .await;
    assert_eq!(got.len(), msg.len());
    assert!(got.iter().eq(msg.iter()), "arrived whole");
    assert_eq!(p.a.counters().stalled, 0, "a path change is not a stall");
}

/// Test 19, live: `path_of` reads a neighbour over a shared interface and a
/// forwarded link through a transport node. (Direct is scripted in the
/// in-memory network: a punch needs two NATs.) A is a client of T, and so is
/// B; A dials B through T.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn path_of_reads_forwarded_through_a_transport_node_and_neighbour_to_it() {
    let (dt, da, db) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let mut ct = config(dt.path(), None, None);
    ct.enable_transport = true;
    let (t, port) = listener(ct).await;
    let a = RnsLink::new(config(da.path(), None, Some(port)))
        .await
        .unwrap();
    let b = RnsLink::new(config(db.path(), None, Some(port)))
        .await
        .unwrap();
    let mut ea = a.take_events().unwrap();
    let _eb = b.take_events().unwrap();
    let _et = t.take_events().unwrap();
    let deadline = Instant::now() + Duration::from_mins(1);
    while !(a.knows(b.own_destination()) && a.knows(t.own_destination())) {
        assert!(Instant::now() < deadline, "the announces never crossed");
        t.announce(b"t".to_vec()).await.unwrap();
        b.announce(b"b".to_vec()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let to_t = a
        .dial(&Destination {
            hash: t.own_destination(),
        })
        .await
        .expect("dial T");
    assert_eq!(a.path_of(to_t, t.own_destination()), PathKind::Neighbour);
    let to_b = a
        .dial(&Destination {
            hash: b.own_destination(),
        })
        .await
        .expect("dial B through T");
    let kind = a.path_of(to_b, b.own_destination());
    assert!(
        matches!(kind, PathKind::Forwarded { hops } if hops >= 2),
        "{kind:?}"
    );
    let _ = saw(&mut ea, is_closed);
}

/// Would catch twenty seconds in which two people cannot reach each other
/// (CIRISEdge#1214, found by CIRISServer): A asked for the path to B as it
/// started and got it; the path went with their direct link; and A was not let
/// ask again, so its dials through the server led nowhere. Here the path is
/// taken away by hand, before each of three dials.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_path_that_was_found_and_lost_is_found_again_by_the_next_dial() {
    let (dt, da, db) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let mut ct = config(dt.path(), None, None);
    ct.enable_transport = true;
    let (t, port) = listener(ct).await;
    let a = RnsLink::new(config(da.path(), None, Some(port)))
        .await
        .unwrap();
    let b = RnsLink::new(config(db.path(), None, Some(port)))
        .await
        .unwrap();
    let mut ea = a.take_events().unwrap();
    let _eb = b.take_events().unwrap();
    let _et = t.take_events().unwrap();
    let to_b = Destination {
        hash: b.own_destination(),
    };
    let deadline = Instant::now() + Duration::from_mins(1);
    while !(a.knows(to_b.hash) && t.knows(to_b.hash)) {
        assert!(Instant::now() < deadline, "the announce never crossed");
        b.announce(b"b".to_vec()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    for round in 0..3 {
        a.inner.node.remove_path(&DestinationHash::new(to_b.hash));
        let link = a
            .dial(&to_b)
            .await
            .unwrap_or_else(|e| panic!("dial {round}: {e}"));
        a.close(link).await;
    }
    let _ = saw(&mut ea, is_closed);
}

/// The fact `network_changed` rests on, live: a link through a transport node
/// does not survive its connection. A's client connection is dropped and made
/// anew, nothing else; what A then sends on the old link never reaches B. Then
/// `network_changed`: the link is closed by name, the connection is back when
/// it returns, and the first dial comes up. Would catch links kept over a new
/// connection, where a call is silent until the stale close.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_does_not_survive_its_connection_and_network_changed_closes_and_redials() {
    let (dt, da, db) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let mut ct = config(dt.path(), None, None);
    ct.enable_transport = true;
    let (t, port) = listener(ct).await;
    let a = RnsLink::new(config(da.path(), None, Some(port)))
        .await
        .unwrap();
    let b = RnsLink::new(config(db.path(), None, Some(port)))
        .await
        .unwrap();
    let mut ea = a.take_events().unwrap();
    let mut eb = b.take_events().unwrap();
    let _et = t.take_events().unwrap();
    let deadline = Instant::now() + Duration::from_mins(1);
    while !a.knows(b.own_destination()) {
        assert!(Instant::now() < deadline, "the announce never crossed");
        b.announce(b"b".to_vec()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let to_b = Destination {
        hash: b.own_destination(),
    };
    let data = |want: &'static [u8]| {
        move |e: LinkEvent| {
            matches!(e, LinkEvent::Data { bytes, .. } if bytes == want).then_some(())
        }
    };
    let old = a.dial(&to_b).await.expect("dial B through T");
    a.send(old, b"before".to_vec()).await.unwrap();
    wait_for(&mut eb, "the first message", data(b"before")).await;

    assert_eq!(a.inner.node.reconnect_all_clients(), 1);
    tokio::time::sleep(Duration::from_millis(100)).await;
    interface_online(&a).await;
    let _ = a.send(old, b"lost".to_vec()).await;
    let heard = tokio::time::timeout(Duration::from_secs(3), async {
        wait_for(&mut eb, "nothing", data(b"lost")).await;
    })
    .await;
    assert!(heard.is_err(), "the old link carries nothing");

    let t0 = Instant::now();
    // The link's own retries may have run out by now: then it is closed already.
    let closed = a.network_changed().await;
    assert!(closed.is_empty() || closed == vec![old], "{closed:?}");
    let back = t0.elapsed();
    wait_for(&mut ea, "the close", |e| {
        matches!(e, LinkEvent::Closed { link, reason } if link == old
            && (closed.is_empty() || reason == CloseReason::LocalClose))
        .then_some(())
    })
    .await;
    let new = a.dial(&to_b).await.expect("the first dial comes up");
    a.send(new, b"after".to_vec()).await.unwrap();
    wait_for(&mut eb, "a message on the new link", data(b"after")).await;
    println!(
        "connections back after {} ms, a message across after {} ms",
        back.as_millis(),
        t0.elapsed().as_millis()
    );
    assert!(back < NETWORK_BACK_BOUND, "the connection came back");
}

// ---- interfaces beyond TCP -------------------------------------------------

fn udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .expect("bind an ephemeral udp port")
        .local_addr()
        .expect("local address")
        .port()
}

fn lo(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn line(path: &str) -> SerialLine {
    SerialLine::new(path)
}

fn rnode(path: &str) -> RNodeConfig {
    RNodeConfig {
        device_path: PathBuf::from(path),
        freq_mhz: 868.0,
        bw_khz: 125,
        sf: 8,
        cr: 5,
        txpower_dbm: 14,
        baud_rate: None,
        airtime_limit_short_pct: None,
        airtime_limit_long_pct: None,
    }
}

/// `listen` and `bootstrap` expand to plain TCP entries ahead of `interfaces`.
#[test]
fn listen_and_bootstrap_expand_to_tcp_entries_ahead_of_the_interface_list() {
    let d = tempfile::tempdir().unwrap();
    let mut c = config(d.path(), None, None);
    c.listen = vec![lo(1)];
    c.bootstrap = vec![lo(2)];
    c.interfaces = vec![InterfaceConfig::Udp {
        listen: lo(3),
        forward: lo(4),
    }];
    let all = c.all_interfaces();
    assert_eq!(
        all.iter().map(InterfaceConfig::kind).collect::<Vec<_>>(),
        vec!["tcp_server", "tcp_client", "udp"]
    );
    assert_eq!(
        all[0],
        InterfaceConfig::TcpServer {
            listen: lo(1),
            transit: None,
            ifac: None,
            max_per_source: None,
        }
    );
}

/// `listen_ws` and `bootstrap_ws` expand after the TCP entries, and both are
/// empty by default: no node accepts WebSocket peers unless its host says so.
#[test]
fn websocket_entries_are_off_by_default_and_expand_after_tcp() {
    let d = tempfile::tempdir().unwrap();
    let mut c = config(d.path(), None, None);
    assert!(c.all_interfaces().is_empty());
    c.listen = vec![lo(1)];
    c.listen_ws = vec![lo(2)];
    c.bootstrap_ws = vec!["wss://mesh.example.org/reticulum".to_owned()];
    assert_eq!(
        c.all_interfaces()
            .iter()
            .map(InterfaceConfig::kind)
            .collect::<Vec<_>>(),
        vec!["tcp_server", "websocket_server", "websocket_client"]
    );
}

fn ws(url: &str) -> InterfaceConfig {
    InterfaceConfig::WebSocketClient {
        url: url.to_owned(),
        transit: None,
        ifac: None,
    }
}

/// A WebSocket URL is checked before anything is built, and the error never
/// repeats it: an address does not reach a log that way.
#[test]
fn a_bad_websocket_url_is_a_named_error_that_does_not_repeat_it() {
    for good in [
        "ws://mesh.example.org",
        "wss://mesh.example.org:8443/reticulum",
        "ws://192.0.2.7:8765/",
        "wss://[2001:db8::7]:443/x?y=z",
        "  ws://mesh.example.org  ",
    ] {
        assert!(ws(good).validate().is_ok(), "{good}");
    }
    for bad in [
        "http://mesh.example.org",
        "mesh.example.org:80",
        "ws://",
        "ws:///path",
        "ws://user:secret@mesh.example.org",
        "ws://mesh.example.org:0",
        "ws://mesh.example.org:99999",
        "ws://2001:db8::7:80",
        "ws://[2001:db8::7",
        "ws://[mesh.example.org]:80",
    ] {
        let e = ws(bad).validate().expect_err(bad).to_string();
        assert!(
            !e.contains("example.org") && !e.contains("2001:db8") && !e.contains("secret"),
            "{e}"
        );
    }
}

/// A WebSocket client aimed at the local network needs the user's consent, as
/// a TCP one does; a public one, loopback and a listener do not.
#[test]
fn a_websocket_client_to_the_lan_needs_consent() {
    use super::LocalNetworkUse as U;
    for lan in [
        "ws://192.168.1.20:8765",
        "ws://10.0.0.5",
        "ws://[fe80::1]:80",
        "ws://[fd00::7]:80/x",
        "ws://printer.local/reticulum",
        "ws://Printer.LOCAL.:8765",
    ] {
        assert_eq!(ws(lan).local_network_use(), Some(U::LanPeer), "{lan}");
    }
    for open in [
        "wss://mesh.example.org/reticulum",
        "ws://127.0.0.1:8765",
        "ws://[::1]:8765",
        "ws://203.0.113.7",
        "ws://mesh.localhost.example.org",
    ] {
        assert_eq!(ws(open).local_network_use(), None, "{open}");
    }
    let server = InterfaceConfig::WebSocketServer {
        listen: lo(0),
        transit: None,
        ifac: None,
        max_per_source: Some(0),
    };
    assert_eq!(server.local_network_use(), None);
}

/// A device that every machine has, and that is no port.
const A_DEVICE: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

/// A device-backed interface whose device does not exist is a NAMED error, by
/// kind, before anything is built: the node never starts a retry loop on a
/// port that is not there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_device_is_a_named_error_for_every_device_backed_interface() {
    let missing = "/dev/ciris-no-such-port-0";
    let ifaces = [
        ("rnode", InterfaceConfig::RNode(rnode(missing))),
        ("serial", InterfaceConfig::Serial(line(missing))),
        (
            "kiss",
            InterfaceConfig::Kiss {
                line: line(missing),
                flow_control: false,
            },
        ),
        (
            "ax25_kiss",
            InterfaceConfig::Ax25Kiss {
                line: line(missing),
                callsign: "N0CALL".to_owned(),
                ssid: 1,
                flow_control: false,
            },
        ),
    ];
    for (kind, iface) in ifaces {
        let d = tempfile::tempdir().unwrap();
        let mut c = config(d.path(), None, None);
        c.interfaces = vec![iface];
        let e = RnsLink::new(c).await.unwrap_err();
        assert_eq!(e.token(), "link_interface_device_missing", "{kind}: {e}");
        assert_eq!(
            e,
            LinkError::Interface(InterfaceError::DeviceMissing {
                interface: kind,
                path: missing.to_owned()
            })
        );
    }
}

/// Parameters out of range are named, too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_parameter_out_of_range_is_a_named_error() {
    let mut bad_sf = rnode(A_DEVICE);
    bad_sf.sf = 13;
    let mut bad_cr = rnode(A_DEVICE);
    bad_cr.cr = 4;
    let mut bad_air = rnode(A_DEVICE);
    bad_air.airtime_limit_short_pct = Some(120.0);
    let mut parity = line(A_DEVICE);
    parity.parity = "X".to_owned();
    let cases = [
        InterfaceConfig::RNode(bad_sf),
        InterfaceConfig::RNode(bad_cr),
        InterfaceConfig::RNode(bad_air),
        InterfaceConfig::Serial(parity),
        InterfaceConfig::Ax25Kiss {
            line: line(A_DEVICE),
            callsign: "AB".to_owned(),
            ssid: 1,
            flow_control: false,
        },
        InterfaceConfig::Ax25Kiss {
            line: line(A_DEVICE),
            callsign: "N0CALL".to_owned(),
            ssid: 16,
            flow_control: false,
        },
        InterfaceConfig::Pipe {
            command: "  ".to_owned(),
            respawn_delay_secs: None,
        },
        InterfaceConfig::Local {
            is_server: true,
            instance_name: String::new(),
        },
    ];
    for iface in cases {
        let d = tempfile::tempdir().unwrap();
        let mut c = config(d.path(), None, None);
        c.interfaces = vec![iface.clone()];
        let e = RnsLink::new(c).await.unwrap_err();
        assert_eq!(e.token(), "link_interface_invalid", "{iface:?}: {e}");
    }
    // A node cannot serve and connect a local instance at once.
    let d = tempfile::tempdir().unwrap();
    let mut c = config(d.path(), None, None);
    c.interfaces = vec![
        InterfaceConfig::Local {
            is_server: true,
            instance_name: "ciris-conflict".to_owned(),
        },
        InterfaceConfig::Local {
            is_server: false,
            instance_name: "ciris-conflict".to_owned(),
        },
    ];
    let e = RnsLink::new(c).await.unwrap_err();
    assert_eq!(e.token(), "link_interface_conflict");
}

/// Every interface that needs no hardware builds from a config: UDP, auto
/// discovery, a local instance, a pipe to a program, I2P, and TCP with its
/// transit and IFAC options. Each builds in a node of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_interface_that_needs_no_hardware_builds() {
    let ifac = IfacConfig {
        networkname: Some("ciris-test".to_owned()),
        passphrase: "correct horse".to_owned(),
        ifac_size: 16,
    };
    let cases = vec![
        InterfaceConfig::Udp {
            listen: lo(udp_port()),
            forward: lo(udp_port()),
        },
        InterfaceConfig::Auto(AutoConfig {
            multicast_loopback: Some(true),
            discovery_port: Some(udp_port()),
            data_port: Some(udp_port()),
            ..AutoConfig::default()
        }),
        InterfaceConfig::Local {
            is_server: true,
            instance_name: format!("ciris-edge-test-{}", std::process::id()),
        },
        InterfaceConfig::Pipe {
            command: "cat".to_owned(),
            respawn_delay_secs: Some(60.0),
        },
        InterfaceConfig::I2p {
            peers: vec![],
            connectable: false,
        },
        InterfaceConfig::TcpServer {
            listen: lo(free_port()),
            transit: Some(false),
            ifac: None,
            max_per_source: None,
        },
        InterfaceConfig::TcpServer {
            listen: lo(free_port()),
            transit: None,
            ifac: Some(ifac.clone()),
            max_per_source: None,
        },
        InterfaceConfig::TcpServer {
            listen: lo(free_port()),
            transit: Some(false),
            ifac: Some(ifac.clone()),
            max_per_source: None,
        },
        InterfaceConfig::TcpClient {
            target: lo(free_port()),
            transit: Some(false),
            ifac: Some(ifac),
        },
    ];
    for iface in cases {
        let d = tempfile::tempdir().unwrap();
        let mut c = config(d.path(), None, None);
        c.interfaces = vec![iface.clone()];
        // Auto is a local-network use: it builds with the user's consent.
        if iface.local_network_use().is_some() {
            c = c.with_local_network_consent(ConsentReason::UserStartedDiscovery);
        }
        let n = RnsLink::new(c)
            .await
            .unwrap_or_else(|e| panic!("{iface:?} did not build: {e}"));
        n.shutdown().await;
    }
}

/// The device-backed interfaces build when their device exists. [`A_DEVICE`]
/// stands for a port: the node builds and the driver retries opening it in
/// the background, as it would for a modem that is unplugged. Would catch, on
/// Windows: a check that asks for a file's details, for a port has none and is
/// then called missing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_device_backed_interfaces_build_when_the_device_exists() {
    let cases = [
        InterfaceConfig::RNode(rnode(A_DEVICE)),
        InterfaceConfig::Serial(line(A_DEVICE)),
        InterfaceConfig::Kiss {
            line: line(A_DEVICE),
            flow_control: true,
        },
        InterfaceConfig::Ax25Kiss {
            line: line(A_DEVICE),
            callsign: "N0CALL".to_owned(),
            ssid: 1,
            flow_control: false,
        },
    ];
    for iface in cases {
        let d = tempfile::tempdir().unwrap();
        let mut c = config(d.path(), None, None);
        c.interfaces = vec![iface.clone()];
        let n = RnsLink::new(c)
            .await
            .unwrap_or_else(|e| panic!("{iface:?} did not build: {e}"));
        n.shutdown().await;
    }
}

/// Two nodes exchange a message over UDP on loopback, and the link says what
/// it rides on (a network interface: no bitrate, not half duplex).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_nodes_exchange_a_message_over_udp_on_loopback() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (pa, pb) = (udp_port(), udp_port());
    let mut ca = config(da.path(), None, None);
    ca.interfaces = vec![InterfaceConfig::Udp {
        listen: lo(pa),
        forward: lo(pb),
    }];
    let mut cb = config(db.path(), None, None);
    cb.interfaces = vec![InterfaceConfig::Udp {
        listen: lo(pb),
        forward: lo(pa),
    }];
    let a = RnsLink::new(ca).await.unwrap();
    let b = RnsLink::new(cb).await.unwrap();
    let mut ea = a.take_events().unwrap();
    let mut eb = b.take_events().unwrap();
    let deadline = Instant::now() + Duration::from_mins(1);
    while !a.knows(b.own_destination()) {
        assert!(Instant::now() < deadline, "the announce never crossed UDP");
        b.announce(b"udp".to_vec()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let la = a
        .dial(&Destination {
            hash: b.own_destination(),
        })
        .await
        .expect("dial over udp");
    let lb = wait_for(&mut eb, "Up at b", |e| match e {
        LinkEvent::Up { link, .. } => Some(link),
        _ => None,
    })
    .await;
    let msg: Vec<u8> = (0..4_000u32)
        .map(|i| u8::try_from(i % 241).unwrap())
        .collect();
    a.send(la, msg.clone()).await.unwrap();
    let got = wait_for(&mut eb, "the message", |e| match e {
        LinkEvent::Data { bytes, .. } => Some(bytes),
        _ => None,
    })
    .await;
    assert!(got.iter().eq(msg.iter()));
    b.send(lb, b"and back".to_vec()).await.unwrap();
    let back = wait_for(&mut ea, "the reply", |e| match e {
        LinkEvent::Data { bytes, .. } => Some(bytes),
        _ => None,
    })
    .await;
    assert_eq!(back, b"and back");
    let prof = a.link_profile(la);
    assert_eq!(prof.mtu, a.part_size(la));
    assert!(!prof.half_duplex);
    assert_eq!(prof.bitrate_bps, None);
}

/// Two nodes whose TCP ports share an IFAC (member access code) talk; a node
/// with another passphrase does not hear them. Catches an interface built
/// without its access code.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shared_ifac_lets_two_nodes_talk_and_another_passphrase_does_not() {
    let ifac = |pass: &str| {
        Some(IfacConfig {
            networkname: Some("ciris-ifac-test".to_owned()),
            passphrase: pass.to_owned(),
            ifac_size: 16,
        })
    };
    let (db, da, dc) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let mut port = 0;
    let mut b = None;
    for _ in 0..20 {
        port = free_port();
        let mut cb = config(db.path(), None, None);
        cb.interfaces = vec![InterfaceConfig::TcpServer {
            listen: lo(port),
            transit: None,
            ifac: ifac("right"),
            max_per_source: None,
        }];
        if let Ok(n) = RnsLink::new(cb).await {
            b = Some(n);
            break;
        }
    }
    let b = b.expect("a free port");
    let client = |dir: &Path, pass: &str| {
        let mut c = config(dir, None, None);
        c.interfaces = vec![InterfaceConfig::TcpClient {
            target: lo(port),
            transit: None,
            ifac: ifac(pass),
        }];
        c
    };
    let a = RnsLink::new(client(da.path(), "right")).await.unwrap();
    let c = RnsLink::new(client(dc.path(), "wrong")).await.unwrap();
    let deadline = Instant::now() + Duration::from_mins(1);
    while !a.knows(b.own_destination()) {
        assert!(
            Instant::now() < deadline,
            "the member never heard the announce"
        );
        b.announce(b"ifac".to_vec()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    // The member heard it; give the outsider the same time and more.
    for _ in 0..8 {
        b.announce(b"ifac".to_vec()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(
        !c.knows(b.own_destination()),
        "a node without the access code heard a member"
    );
}

// ---- auto discovery over multicast loopback --------------------------------

/// The first network interface this host can run IPv6 multicast on: up, not
/// loopback, multicast-capable, with a link-local IPv6 address, and on which a
/// datagram sent to a multicast group is received back on this host (the
/// probe). `None` with the reason when there is none.
fn multicast_loopback_interface() -> Result<String, String> {
    let inet6 = std::fs::read_to_string("/proc/net/if_inet6")
        .map_err(|e| format!("no /proc/net/if_inet6 ({e}): not Linux"))?;
    let mut why = String::from("no interface is up with a link-local IPv6 address");
    for line in inet6.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (Some(addr), Some(idx), Some(name)) = (f.first(), f.get(1), f.get(5)) else {
            continue;
        };
        // Leviculum adopts the same interfaces and no others: a link-local
        // address, and not a docker, veth or bridge device.
        if !addr.starts_with("fe80")
            || ["docker", "veth", "br-"]
                .iter()
                .any(|p| name.starts_with(p))
        {
            continue;
        }
        let flags = std::fs::read_to_string(format!("/sys/class/net/{name}/flags"))
            .ok()
            .and_then(|t| u32::from_str_radix(t.trim().trim_start_matches("0x"), 16).ok())
            .unwrap_or(0);
        // IFF_UP 0x1, IFF_LOOPBACK 0x8, IFF_MULTICAST 0x1000.
        if flags & 0x1 == 0 || flags & 0x8 != 0 || flags & 0x1000 == 0 {
            continue;
        }
        let Ok(index) = u32::from_str_radix(idx, 16) else {
            continue;
        };
        let group: std::net::Ipv6Addr = "ff12::c1:5ed9".parse().expect("a multicast group");
        let probe = || -> std::io::Result<bool> {
            let rx = std::net::UdpSocket::bind("[::]:0")?;
            let port = rx.local_addr()?.port();
            rx.join_multicast_v6(&group, index)?;
            rx.set_read_timeout(Some(Duration::from_millis(500)))?;
            let tx = std::net::UdpSocket::bind("[::]:0")?;
            tx.set_multicast_loop_v6(true)?;
            // The scope id picks the outgoing interface.
            let to = std::net::SocketAddrV6::new(group, port, 0, index);
            tx.send_to(b"probe", to)?;
            let mut buf = [0u8; 16];
            Ok(rx.recv_from(&mut buf).is_ok())
        };
        match probe() {
            Ok(true) => return Ok((*name).to_owned()),
            Ok(false) => why = format!("{name}: a multicast datagram was not looped back"),
            Err(e) => why = format!("{name}: the multicast probe failed ({e})"),
        }
    }
    Err(why)
}

/// Auto discovery: two nodes on one host find each other over IPv6 multicast
/// loopback, with no address configured, and a dial then works. Runs only
/// where multicast loopback is present; the probe says why when it is not, and
/// prints a named skip. If the probe passes and discovery does not happen the
/// test FAILS: that is a broken interface, not a missing capability.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_auto_nodes_discover_each_other_over_multicast_loopback() {
    let nic = match multicast_loopback_interface() {
        Ok(n) => n,
        Err(why) => {
            println!("SKIP two_auto_nodes_discover_each_other_over_multicast_loopback: {why}");
            return;
        }
    };
    // Two nodes on one host share the discovery port and the group, and each
    // needs its OWN data port: the discovery packet tells a peer where to send.
    // The interface also derives a unicast discovery port, `discovery + 1`.
    let discovery = (0..50)
        .map(|_| udp_port())
        .find(|p| *p < u16::MAX && std::net::UdpSocket::bind(("::", *p + 1)).is_ok())
        .expect("two consecutive free udp ports");
    let auto = |data: u16| {
        InterfaceConfig::Auto(AutoConfig {
            group_id: Some(format!("ciris-edge-test-{}", std::process::id())),
            discovery_port: Some(discovery),
            data_port: Some(data),
            devices: Some(nic.clone()),
            multicast_loopback: Some(true),
            ..AutoConfig::default()
        })
    };
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (mut ca, mut cb) = (config(da.path(), None, None), config(db.path(), None, None));
    ca.interfaces = vec![auto(udp_port())];
    cb.interfaces = vec![auto(udp_port())];
    let ca = ca.with_local_network_consent(ConsentReason::UserStartedDiscovery);
    let cb = cb.with_local_network_consent(ConsentReason::UserStartedDiscovery);
    let a = RnsLink::new(ca).await.unwrap();
    let b = RnsLink::new(cb).await.unwrap();
    let mut eb = b.take_events().unwrap();
    let deadline = Instant::now() + Duration::from_mins(1);
    while !a.knows(b.own_destination()) {
        assert!(
            Instant::now() < deadline,
            "multicast loopback works on {nic} (the probe passed) but the auto \
             interfaces never discovered each other"
        );
        b.announce(b"auto".to_vec()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let la = a
        .dial(&Destination {
            hash: b.own_destination(),
        })
        .await
        .expect("dial over the auto interface");
    wait_for(&mut eb, "Up at b", |e| {
        matches!(e, LinkEvent::Up { .. }).then_some(())
    })
    .await;
    a.send(la, b"found you".to_vec()).await.unwrap();
    let got = wait_for(&mut eb, "the message", |e| match e {
        LinkEvent::Data { bytes, .. } => Some(bytes),
        _ => None,
    })
    .await;
    assert_eq!(got, b"found you");
}

// ---- close reasons -----------------------------------------------------------

/// A close this node asks for is `LocalClose` at its end and `PeerClosed` at
/// the other. (The other reasons are asserted where they are provoked: idle in
/// `a_quiet_link_is_closed_at_both_ends_on_the_same_bound`, vanished in
/// `a_link_the_node_dropped_without_an_event_is_removed_after_two_seconds`,
/// the stall guard in the three-sends test.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_close_this_node_asks_for_is_local_here_and_peer_closed_there() {
    let mut p = pair().await;
    let (la, lb) = linked(&mut p).await;
    p.a.close(la).await;
    let ra = wait_for(&mut p.ea, "Closed at a", |e| match e {
        LinkEvent::Closed { link, reason } if link == la => Some(reason),
        _ => None,
    })
    .await;
    let rb = wait_for(&mut p.eb, "Closed at b", |e| match e {
        LinkEvent::Closed { link, reason } if link == lb => Some(reason),
        _ => None,
    })
    .await;
    assert_eq!(ra, CloseReason::LocalClose);
    assert_eq!(rb, CloseReason::PeerClosed);
    assert_eq!(ra.token(), "link_closed_local");
    assert_eq!(rb.token(), "link_closed_peer");
}

/// The tokens are fixed, prefixed and distinct.
#[test]
fn the_close_reason_tokens_are_fixed_and_distinct() {
    use CloseReason::*;
    let all = [
        PeerClosed, LocalClose, IdleReap, StallGuard, Vanished, Unknown,
    ];
    let set: std::collections::HashSet<_> = all.iter().map(CloseReason::token).collect();
    assert_eq!(set.len(), 6);
    assert!(set.iter().all(|t| t.starts_with("link_closed_")));
    assert_eq!(
        [
            PeerClosed.token(),
            LocalClose.token(),
            IdleReap.token(),
            StallGuard.token(),
            Vanished.token(),
            Unknown.token()
        ],
        [
            "link_closed_peer",
            "link_closed_local",
            "link_closed_idle",
            "link_closed_stall",
            "link_closed_vanished",
            "link_closed_unknown"
        ]
    );
}

// ---- dial with the keys from a route row -------------------------------------

/// Wait until `node` has an interface online (a client connected).
async fn interface_online(node: &RnsLink) {
    until("an interface to come online", || {
        node.inner.node.interface_stats().iter().any(|s| s.online)
    })
    .await;
}

/// A node that never announced is dialled with the keys from its route row,
/// and a plain dial to it says `Unreachable`: the keys, not an announce, give
/// the dialler the identity. B never announces here (the layer alone, no
/// Mesh), and A's interface is connected before either dial, so the contrast
/// is not a matter of timing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_never_announced_is_dialled_with_its_keys_and_a_plain_dial_is_unreachable() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (b, port) = listener(config(db.path(), None, None)).await;
    let a = RnsLink::new(config(da.path(), None, Some(port)))
        .await
        .unwrap();
    let mut eb = b.take_events().unwrap();
    interface_online(&a).await;
    let to = Destination {
        hash: b.own_destination(),
    };
    assert!(!a.knows(to.hash), "A has heard nothing from B");
    assert_eq!(a.dial(&to).await.unwrap_err(), LinkError::Unreachable);
    let la = a
        .dial_with_identity(&to, &b.own_keys())
        .await
        .expect("dialled with B's keys, no announce heard");
    let lb = wait_for(&mut eb, "Up at b", |e| match e {
        LinkEvent::Up { link, .. } => Some(link),
        _ => None,
    })
    .await;
    a.send(la, b"no announce needed".to_vec()).await.unwrap();
    let got = wait_for(&mut eb, "the message", |e| match e {
        LinkEvent::Data { link, bytes } if link == lb => Some(bytes),
        _ => None,
    })
    .await;
    assert_eq!(got, b"no announce needed");
}

/// Keys that do not make the destination are `IdentityMismatch` before
/// anything is sent: another node's keys, one flipped bit in either key, the
/// right keys for another destination hash. No link record, no link at the
/// node.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keys_that_do_not_make_the_destination_are_refused_before_anything_is_sent() {
    let (da, db, dc) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let (b, port) = listener(config(db.path(), None, None)).await;
    let a = RnsLink::new(config(da.path(), None, Some(port)))
        .await
        .unwrap();
    let c = RnsLink::new(config(dc.path(), None, None)).await.unwrap();
    interface_online(&a).await;
    let to = Destination {
        hash: b.own_destination(),
    };
    let good = b.own_keys();
    let mut flip_x = good;
    flip_x.reticulum_x25519[0] ^= 1;
    let mut flip_e = good;
    flip_e.reticulum_ed25519[31] ^= 1;
    for (what, keys, dest) in [
        ("another node's keys", c.own_keys(), to),
        ("a flipped x25519 bit", flip_x, to),
        ("a flipped ed25519 bit", flip_e, to),
        (
            "the right keys, another destination",
            good,
            Destination { hash: [7; 16] },
        ),
    ] {
        let e = a.dial_with_identity(&dest, &keys).await.unwrap_err();
        assert_eq!(e, LinkError::IdentityMismatch, "{what}");
        assert_eq!(e.token(), "link_identity_mismatch");
    }
    assert!(lock(&a.inner.table).by_handle.is_empty(), "no record");
    assert!(a.inner.node.link_list().is_empty(), "no link at the node");
}

// ---- announce on interface-up ------------------------------------------------

/// The default idle bound outlasts replication's longest re-advertise gap
/// (600 s), and a bound that does not is refused by the check.
#[test]
fn the_default_idle_timeout_covers_the_longest_readvertise_gap() {
    assert_eq!(DEFAULT_IDLE_TIMEOUT, Duration::from_mins(15));
    let d = tempfile::tempdir().unwrap();
    assert_eq!(
        config(d.path(), None, None).idle_timeout,
        DEFAULT_IDLE_TIMEOUT
    );
    assert!(idle_timeout_covers(DEFAULT_IDLE_TIMEOUT, 600_000));
    assert!(
        !idle_timeout_covers(Duration::from_mins(5), 600_000),
        "the old default"
    );
    assert!(
        !idle_timeout_covers(Duration::from_mins(10), 600_000),
        "no margin"
    );
    assert!(idle_timeout_covers(Duration::from_mins(11), 600_000));
}

/// A client whose announce was issued BEFORE its TCP interface connected is
/// heard by the server once it connects, with no periodic announce at all (the
/// layer alone, no Mesh). A regression witness of the transport's behaviour:
/// it fails if an early announce stops being heard.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_announce_issued_before_the_interface_connected_is_heard_after_it_connects() {
    for _ in 0..10 {
        let port = free_port();
        let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        // The client's target has no server yet.
        let a = RnsLink::new(config(da.path(), None, Some(port)))
            .await
            .unwrap();
        assert!(
            !a.inner.node.interface_stats().iter().any(|s| s.online),
            "nothing is listening, so the interface is not online"
        );
        a.announce(b"early".to_vec()).await.unwrap();
        let mut cb = config(db.path(), None, None);
        cb.listen = vec![lo(port)];
        let Ok(b) = RnsLink::new(cb).await else {
            continue;
        };
        let deadline = Instant::now() + Duration::from_mins(1);
        while !b.knows(a.own_destination()) {
            assert!(
                Instant::now() < deadline,
                "the server never heard the client's early announce"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        return;
    }
    panic!("no free port for the server");
}

/// Each answer that is not a yes travels under its own reason. Catches a
/// not-yet sent as a no, which the proposer backs off from.
#[test]
fn a_not_yet_and_a_no_are_told_apart_on_the_wire() {
    use leviculum_core::node::DirectLinkRefusal as R;
    assert_eq!(refusal_of(DirectAnswer::NotYet), R::NotYet);
    assert_eq!(refusal_of(DirectAnswer::Reject), R::Policy);
    assert_eq!(
        crate::mesh::link::REJECT_NOT_YET,
        leviculum_core::direct_link::wire::REJECT_NOT_YET
    );
}

/// Every node asks before an address goes out. Catches a node built without
/// the question, whose address goes on the yes from before the probe.
#[test]
fn a_node_with_direct_settings_confirms_every_address() {
    for accept in [false, true] {
        let d = RnsDirectConfig {
            accept,
            ..RnsDirectConfig::default()
        };
        assert!(direct_settings(&d, false).confirm_address);
    }
}

/// A direct link asks the router for a port exactly when the user let this
/// node use the router. Catches a direct link that opens a port with no yes,
/// and a yes that covers the listeners only, which leaves a phone with no
/// listener mapping nothing.
#[test]
fn a_direct_link_asks_the_router_only_on_the_users_yes() {
    let d = RnsDirectConfig::default();
    assert!(!direct_settings(&d, false).punch_port_mapping);
    assert!(direct_settings(&d, true).punch_port_mapping);
}

/// Every facilitator the host knows is handed on, another host before the
/// first one's second port, and the observers beside them. With none added the
/// two old settings stand as they did.
#[test]
fn every_facilitator_and_observer_is_handed_to_the_transport() {
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    let mut d = RnsDirectConfig {
        facilitator: Some("seat-a:4242".to_owned()),
        facilitator2: Some("seat-a:4243".to_owned()),
        ..RnsDirectConfig::default()
    };
    let st = direct_settings(&d, false);
    assert!(st.facilitators.is_empty() && st.observers.is_empty());
    assert_eq!(st.facilitator.as_deref(), Some("seat-a:4242"));
    assert_eq!(st.facilitator2.as_deref(), Some("seat-a:4243"));
    d.facilitators = s(&["seat-b:4242"]);
    d.observers = s(&["seat-c:4242"]);
    let st = direct_settings(&d, false);
    assert_eq!(
        st.facilitators,
        s(&["seat-a:4242", "seat-b:4242", "seat-a:4243"])
    );
    assert_eq!(st.observers, s(&["seat-c:4242"]));
}

/// `RetryIsEvidenceFunction`: a failed punch is worth another try when one end
/// draws ports at random, or when the router answered too late to be used, and
/// not when both ends are random or nothing was learned.
#[test]
fn a_failed_punch_is_a_miss_only_on_evidence() {
    // Non-exhaustive elsewhere: start from the default and set the fields.
    let punch = |sprayed: u32, sockets: u32| leviculum_core::direct_link::PunchCounts {
        sprayed_ports: sprayed,
        birthday_sockets: sockets,
        ..Default::default()
    };
    let f = DirectFailure::PunchFailed;
    let m = DirectFailure::PunchMissed;
    assert_eq!(
        missed_or_failed(f, punch(900, 0), false),
        m,
        "the peer draws"
    );
    assert_eq!(
        missed_or_failed(f, punch(0, 256), false),
        m,
        "this end draws"
    );
    assert_eq!(
        missed_or_failed(f, punch(900, 256), false),
        f,
        "both: hopeless"
    );
    assert_eq!(missed_or_failed(f, punch(0, 0), false), f, "nothing new");
    // Would catch the wait of over an hour a real pair was given: this end
    // knocked 1,824 times on ports the other end had predicted wrongly.
    let guessed = leviculum_core::direct_link::PunchCounts {
        knocks: 1_824,
        ..Default::default()
    };
    assert_eq!(missed_or_failed(f, guessed, false), m, "a wrong guess");
    let sprayed = leviculum_core::direct_link::PunchCounts {
        knocks: 900,
        ..punch(900, 256)
    };
    assert_eq!(missed_or_failed(f, sprayed, false), f, "both, all spray");
    assert_eq!(
        missed_or_failed(f, punch(0, 0), true),
        m,
        "the router was late"
    );
    // No other failure is turned into one.
    assert_eq!(
        missed_or_failed(DirectFailure::Timeout, punch(900, 0), true),
        DirectFailure::Timeout
    );
}

/// A WebSocket port that is taken leaves the listener out and the node starts:
/// a browser's way in is no reason to keep a node off the mesh.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_taken_websocket_port_does_not_stop_the_node() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let d = tempfile::tempdir().unwrap();
    let mut c = config(d.path(), None, None);
    c.listen_ws = vec![taken.local_addr().unwrap(), lo(0)];
    let n = RnsLink::new(c).await.expect("the node starts");
    let bound = n.websocket_listen_addrs();
    assert_eq!(
        bound.len(),
        1,
        "the free one is bound, the taken one left out"
    );
    assert_ne!(bound[0].port(), taken.local_addr().unwrap().port());
    n.shutdown().await;
}

/// A new node reports its direct links as nothing tried, and the router as not
/// asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_node_reports_no_direct_link_and_no_router_use() {
    let d = tempfile::tempdir().unwrap();
    let mut c = config(d.path(), None, None);
    c.direct = Some(RnsDirectConfig::default());
    let n = RnsLink::new(c).await.unwrap();
    let g = n.direct_links();
    assert_eq!(g, super::DirectLinkGauges::default());
    assert!(!g.router.enabled);
}

/// A route row may spell a destination's name with the dot inside the
/// application name. Both spellings name one destination, and neither is
/// refused: a seat pinned as `ciris.federation` + `serve` is dialled.
#[test]
fn a_dotted_application_name_and_its_split_form_name_one_destination() {
    let k = Identity::generate(&mut rand::rngs::OsRng).public_key_bytes();
    let (mut x, mut e) = ([0u8; 32], [0u8; 32]);
    x.copy_from_slice(&k[..32]);
    e.copy_from_slice(&k[32..]);
    let keys = PeerKeys {
        reticulum_x25519: x,
        reticulum_ed25519: e,
    };
    let dotted = derive_destination("ciris.federation", &["serve".to_owned()], &keys);
    let split = derive_destination(
        "ciris",
        &["federation".to_owned(), "serve".to_owned()],
        &keys,
    );
    assert!(dotted.is_some(), "a dotted application name is not refused");
    assert_eq!(dotted, split);
    let other = derive_destination("ciris", &["edge".to_owned()], &keys);
    assert_ne!(dotted, other, "another name is another destination");
    assert_eq!(
        split_name("ciris.federation", &["serve".to_owned()]),
        (
            "ciris".to_owned(),
            vec!["federation".to_owned(), "serve".to_owned()]
        )
    );
}

/// Would catch seat hints that never become interfaces: a store programmed with
/// two seats' TCP hints and one UDP hint adds a TCP client per TCP hint and a
/// UDP interface for the UDP one, beside the host's own bootstrap, which is
/// kept and not doubled; the kinds the layer cannot dial are only counted.
#[tokio::test]
async fn seat_hints_become_interfaces_beside_the_host_bootstrap() {
    use crate::store_port::{mem::MemStore, BootstrapHint, BootstrapHints, BootstrapKind, PeerRef};
    let d = tempfile::tempdir().unwrap();
    let mut c = config(d.path(), None, None);
    c.bootstrap = vec![lo(7001)];
    let hint = |seat: &str, kind, port| BootstrapHint {
        seat: PeerRef::new(seat),
        kind,
        host: "127.0.0.1".to_owned(),
        port,
    };
    let store = MemStore::new(crate::store_port::mem::IdRule::Sha256);
    store.set_bootstrap_hints(BootstrapHints {
        hints: vec![
            hint("seat-a", BootstrapKind::Tcp, 7001),
            hint("seat-b", BootstrapKind::Tcp, 7002),
            hint("seat-c", BootstrapKind::Tcp, 7003),
            hint("seat-c", BootstrapKind::Udp, 7004),
        ],
        skipped: std::iter::once(("ble", 1)).collect(),
    });
    let (c, got) = c.with_seat_bootstrap(&store).await;
    // 7001 is the host's already; 7002 and 7003 are added.
    assert_eq!((got.tcp, got.udp, got.unresolved), (2, 1, 0));
    assert_eq!(got.skipped.get("ble"), Some(&1));
    assert_eq!(c.bootstrap, vec![lo(7001), lo(7002), lo(7003)]);
    let all = c.all_interfaces();
    assert_eq!(
        all.iter().map(InterfaceConfig::kind).collect::<Vec<_>>(),
        vec!["tcp_client", "tcp_client", "tcp_client", "udp"]
    );
    assert!(all
        .iter()
        .any(|i| matches!(i, InterfaceConfig::Udp { forward, .. } if *forward == lo(7004))));
}

/// Would catch a node that cannot start before genesis: an empty answer, or a
/// store that cannot answer, adds no interface and leaves the host's own.
#[tokio::test]
async fn an_empty_seat_answer_adds_nothing_and_the_host_config_stands() {
    use crate::store_port::{mem::MemStore, PortError};
    let d = tempfile::tempdir().unwrap();
    let mut c = config(d.path(), None, None);
    c.bootstrap = vec![lo(7001)];
    let store = MemStore::new(crate::store_port::mem::IdRule::Sha256);
    let (c, got) = c.with_seat_bootstrap(&store).await;
    assert!(got.empty && !got.unavailable);
    assert_eq!((got.tcp, got.udp), (0, 0));
    assert_eq!(c.all_interfaces().len(), 1);
    store.set_bootstrap_hints_error(PortError::Unavailable("x".into()));
    let (c, got) = c.with_seat_bootstrap(&store).await;
    assert!(got.unavailable && !got.empty);
    assert_eq!(c.all_interfaces().len(), 1);
}

/// A facilitator serving its second port asks the router for it too (#1135):
/// UDP `port + 1`, beside the listeners and the first port leviculum maps on
/// its own. Without it a peer outside reaches the first port and never the
/// second, and cannot learn how its NAT maps.
#[test]
fn port_mapping_asks_for_the_facilitators_second_port_when_it_is_served() {
    use leviculum_std::port_mapping::MappingProtocol;
    let d = tempfile::tempdir().unwrap();
    let direct = |port: Option<u16>, second: bool| RnsDirectConfig {
        facilitator: None,
        facilitator2: None,
        serve_facilitator: port,
        serve_second_port: second,
        accept: true,
        ..RnsDirectConfig::default()
    };
    let mut c = config(d.path(), None, None).with_port_mapping(true);
    c.direct = Some(direct(Some(4242), true));
    let pm = port_mapping_settings(&c);
    assert!(pm.enabled && pm.map_listeners);
    assert_eq!(pm.extra_ports, vec![(MappingProtocol::Udp, 4243)]);
    // Not served, no facilitator, port zero, or no room above the port: none.
    for (port, second) in [
        (Some(4242), false),
        (None, true),
        (Some(0), true),
        (Some(u16::MAX), true),
    ] {
        c.direct = Some(direct(port, second));
        assert!(port_mapping_settings(&c).extra_ports.is_empty());
    }
    c.direct = None;
    assert!(port_mapping_settings(&c).extra_ports.is_empty());
    // Mapping off stays off, whatever is served.
    let mut off = config(d.path(), None, None);
    off.direct = Some(direct(Some(4242), true));
    assert!(!port_mapping_settings(&off).enabled);
}

/// How many pieces of a large frame survive the link layer, by how fast they are
/// let go. A measurement, run by name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement"]
async fn measure_a_large_frame_through_the_layer() {
    for (n, per_ms) in [
        (850u32, 8u32),
        (1_224, 8),
        (2_040, 8),
        (1_224, 4),
        (2_040, 4),
        (2_040, 2),
    ] {
        let mut p = pair().await;
        let (link, _) = linked(&mut p).await;
        let mut rx = p.b.take_datagrams().unwrap();
        let slow = std::env::var("SLOW_US")
            .ok()
            .and_then(|v| v.parse::<u64>().ok());
        let got = tokio::spawn(async move {
            let (mut got, mut last) = (0u32, Instant::now());
            while let Ok(Some(_)) = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await {
                got += 1;
                last = Instant::now();
                if let Some(us) = slow {
                    while last.elapsed() < Duration::from_micros(us) {}
                }
            }
            (got, last)
        });
        let t0 = Instant::now();
        let (mut refused, mut sent) = (0u32, 0u32);
        while sent < n {
            let due = (u32::try_from(t0.elapsed().as_millis()).unwrap() + 1) * per_ms;
            while sent < n.min(due) {
                refused += u32::from(p.a.try_send_datagram(link, &[7; 427]).is_err());
                sent += 1;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let out = t0.elapsed();
        let (got, last) = got.await.unwrap();
        println!(
            "{n} at {per_ms}/ms: refused {refused}, got {got}, sent in {out:?}, through in {:?}; b {:?} events lost {}; a {:?}",
            last - t0,
            p.b.datagram_counters(),
            p.b.inner.node.plane_stats().data_dropped_total,
            p.a.egress_lost(),
        );
    }
}

/// The pictures of the call, so that of those that wait the oldest goes first.
const PICTURES: u64 = 1;

/// One picture of one layer to one child, in time or not at all.
async fn send_picture(
    layer: &dyn LinkLayer,
    to: LinkHandle,
    meta: &[u8],
    rank: u8,
    units: Vec<Vec<u8>>,
    within: Duration,
) -> Result<(), StreamError> {
    let options = StreamOptions {
        rank,
        group: Some(PICTURES),
        within: Some(within),
    };
    let mut stream = layer
        .open_stream(to, options, crate::mesh::link::fixed_meta(meta))
        .await?;
    for unit in units {
        stream.write(unit).await?;
    }
    stream.finish().await
}

/// Streams: a picture of a call goes over leviculum as a stream of its own.
/// Three cross side by side and whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_picture_crosses_as_a_stream_of_its_own() {
    let mut p = pair().await;
    let (la, lb) = linked(&mut p).await;
    told(&p, la, lb, 7);
    let mut streams = p.b.take_streams().expect("the streams");
    assert!(p.b.take_streams().is_none(), "taken once");

    let unit = |n: u8| vec![n; 8_192];
    let within = Duration::from_secs(20);
    let send = |n: u8| {
        let a = &p.a;
        async move { send_picture(a, la, &[n], 1, vec![unit(n); 40], within).await }
    };
    let read = async {
        for _ in 0..3 {
            let mut s = streams.recv().await.expect("a stream");
            assert_eq!(s.link(), lb);
            let n = s.meta()[0];
            let mut bytes = Vec::new();
            while let Some(b) = s.next().await.expect("the next bytes") {
                bytes.extend_from_slice(&b);
            }
            assert_eq!(bytes, vec![n; 40 * 8_192]);
        }
    };
    let (one, two, three, ()) = tokio::join!(send(1), send(2), send(3), read);
    assert_eq!([one, two, three], [Ok(()); 3]);
}

/// A picture that is late is given up although its end was handed over, and
/// the far end is told. The link carries the next one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_picture_is_given_up_and_the_far_end_is_told() {
    let mut p = pair().await;
    let (la, lb) = linked(&mut p).await;
    told(&p, la, lb, 7);
    let mut streams = p.b.take_streams().expect("the streams");

    // Nobody reads it, and it is more than the far end holds for a reader.
    let within = Duration::from_secs(1);
    let sent = send_picture(&p.a, la, &[4], 1, vec![vec![4; 64 << 20]], within).await;
    assert_eq!(sent, Err(StreamError::Late));
    let mut s = streams.recv().await.expect("the late one");
    let end = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match s.next().await {
                Ok(Some(_)) => {}
                other => return other,
            }
        }
    });
    let end = end.await.expect("the far end is told");
    assert_eq!(end, Err(StreamError::Late));

    let within = Duration::from_secs(10);
    let next = send_picture(&p.a, la, &[5], 1, vec![vec![5; 8_192]], within);
    let read = async { streams.recv().await.expect("the next").next().await };
    let (sent, read) = tokio::join!(next, read);
    assert_eq!(sent, Ok(()));
    assert_eq!(read.map(|b| b.map(|b| b[0])), Ok(Some(5)));

    p.a.close(la).await;
    let refused =
        p.a.open_stream(
            la,
            StreamOptions::default(),
            crate::mesh::link::fixed_meta(&[6]),
        )
        .await
        .err();
    assert_eq!(refused, Some(StreamError::Closed));
}

/// The hosts' key for the streams of a link, as the session tells it at both
/// ends before a stream runs.
fn told(p: &Pair, la: LinkHandle, lb: LinkHandle, key: u8) {
    p.a.set_stream_key(la, &[key; 32]).expect("the key at a");
    p.b.set_stream_key(lb, &[key; 32]).expect("the key at b");
}

/// No stream runs on a link whose hosts told the node no key: nothing of a
/// stream is ever under Reticulum's own key alone. With the key at both ends
/// streams cross, and each has one number at both ends that no other stream
/// of the link has, whoever opened it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_carries_streams_only_under_its_hosts_key_and_numbers_them() {
    let mut p = pair().await;
    let (la, lb) = linked(&mut p).await;
    let mut at_b = p.b.take_streams().expect("the streams at b");
    let mut at_a = p.a.take_streams().expect("the streams at a");

    let first =
        p.a.open_stream(
            la,
            StreamOptions::default(),
            crate::mesh::link::fixed_meta(&[1]),
        )
        .await
        .err();
    assert_eq!(first, Some(StreamError::NoKey), "no key, no stream");
    assert_eq!(
        p.a.set_stream_key(LinkHandle(u64::MAX), &[7; 32]),
        Err(StreamError::Closed),
        "no such link"
    );
    told(&p, la, lb, 7);

    // The opener's meta is asked with the number the reader sees.
    let numbered = || -> crate::mesh::link::StreamMeta {
        Box::new(|number: u64| number.to_be_bytes().to_vec())
    };
    let mut numbers = Vec::new();
    for _ in 0..3 {
        let mut out =
            p.a.open_stream(la, StreamOptions::default(), numbered())
                .await
                .expect("a stream from a");
        out.write(vec![1; 100]).await.expect("write");
        let mut s = at_b.recv().await.expect("the stream at b");
        assert_eq!(s.meta(), s.number().to_be_bytes(), "one number, both ends");
        assert_eq!(s.next().await, Ok(Some(vec![1; 100])));
        numbers.push(s.number());
    }
    for _ in 0..3 {
        let mut out =
            p.b.open_stream(lb, StreamOptions::default(), numbered())
                .await
                .expect("a stream from b");
        out.write(vec![2; 100]).await.expect("write");
        let mut s = at_a.recv().await.expect("the stream at a");
        assert_eq!(s.meta(), s.number().to_be_bytes(), "one number, both ends");
        assert_eq!(s.next().await, Ok(Some(vec![2; 100])));
        numbers.push(s.number());
    }
    let distinct: std::collections::BTreeSet<u64> = numbers.iter().copied().collect();
    assert_eq!(
        distinct.len(),
        6,
        "no number twice on the link: {numbers:?}"
    );
}

/// The hosts' key changes while a stream runs, as at a promotion, and one end
/// is told three seconds after the other. The stream arrives whole: what the
/// far end could not open in between is sent again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_goes_on_when_one_end_is_told_the_next_key_late() {
    const UNITS: usize = 40;
    let mut p = pair().await;
    let (la, lb) = linked(&mut p).await;
    let mut at_b = p.b.take_streams().expect("the streams at b");
    told(&p, la, lb, 7);

    let unit = |n: usize| vec![u8::try_from(n).unwrap(); 8_192];
    let mut out =
        p.a.open_stream(
            la,
            StreamOptions::default(),
            crate::mesh::link::fixed_meta(&[9]),
        )
        .await
        .expect("the stream");
    let write = async {
        for n in 0..UNITS {
            out.write(unit(n)).await.expect("write");
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        out.finish().await
    };
    let read = async {
        let mut s = at_b.recv().await.expect("the stream at b");
        let mut bytes = Vec::new();
        while let Some(b) = s.next().await.expect("the next bytes") {
            bytes.extend_from_slice(&b);
        }
        bytes
    };
    let keys = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        p.a.set_stream_key(la, &[8; 32]).expect("the next key at a");
        tokio::time::sleep(Duration::from_secs(3)).await;
        p.b.set_stream_key(lb, &[8; 32]).expect("the next key at b");
    };
    let all = async { tokio::join!(write, read, keys) };
    let (sent, bytes, ()) = tokio::time::timeout(Duration::from_secs(90), all)
        .await
        .expect("the stream ends");
    assert_eq!(sent, Ok(()));
    let whole: Vec<u8> = (0..UNITS).flat_map(unit).collect();
    assert!(bytes == whole, "{} of {} bytes", bytes.len(), whole.len());

    // And a stream opened after both have the next key.
    let next = send_picture(
        &p.a,
        la,
        &[5],
        1,
        vec![vec![5; 8_192]],
        Duration::from_secs(20),
    );
    let read = async { at_b.recv().await.expect("the next").next().await };
    let (sent, read) = tokio::join!(next, read);
    assert_eq!(sent, Ok(()));
    assert_eq!(read.map(|b| b.map(|b| b[0])), Ok(Some(5)));
}
