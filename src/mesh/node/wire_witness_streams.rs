//! Node-level witnesses for sealed streams, through `Mesh::start` and
//! `MeshHandle` on `MemNet` and `MemStore`: the statement "I read streams",
//! and a file's pieces on streams.
//!
//! Declared inside `node/tests.rs`; it uses that module's helpers.

use super::*;
use crate::mesh::link::StreamOptions;
use crate::mesh::node::streams::{
    Streams, TOKEN_PEER_READS, TOKEN_PEER_READS_NONE, TOKEN_UNKNOWN_KIND,
};
use crate::mesh::streams::{StreamSendError, REFUSED_NO_READER};
use crate::mesh::wire::blob::{
    BlobWireConfig, PullEnd, PIECE_FRAMED, STREAM_OPENED, STREAM_PIECE_IN, STREAM_PIECE_OUT,
};
use crate::store_port::Holders;

fn total(m: &MeshHandle, token: &str) -> u64 {
    m.metrics_totals().get(token).copied().unwrap_or(0)
}

/// Two nodes with the blob plane on, attributed to each other. `b_streams`
/// false makes B a node before 47.11: it knows no streams statement.
async fn pair(net: &MemNet, b_streams: bool) -> (Spec, Spec, MeshHandle, MeshHandle) {
    let a = spec(net, "st-a", 0xD1);
    let b = spec(net, "st-b", 0xD2);
    learn(&a, &b);
    learn(&b, &a);
    let mut ca = config(&a, a.layer.clone(), vec![b.dest]);
    ca.wire.blob = Some(BlobWireConfig::default());
    // A node's own key id is the thumbprint its identity reference names, as
    // it is in production: the streams statement is addressed by it.
    ca.own_kid = crate::store_port::peer_thumbprint(&a.me).unwrap();
    let mut cb = config(&b, b.layer.clone(), vec![]);
    cb.wire.blob = Some(BlobWireConfig::default());
    cb.own_kid = crate::store_port::peer_thumbprint(&b.me).unwrap();
    if !b_streams {
        cb.wire.streams = Streams::Off;
    }
    let ma = Mesh::start(ca).await.unwrap();
    let mb = Mesh::start(cb).await.unwrap();
    eventually("a and b attributed", || async {
        ma.knows_peer(&b.me) && mb.knows_peer(&a.me)
    })
    .await;
    (a, b, ma, mb)
}

/// `from` publishes a file of three chunks and `to` pulls it to its end.
async fn move_a_file(from: (&Spec, &MeshHandle), to: (&Spec, &MeshHandle), tag: u8) {
    let bytes: Vec<u8> = (0..600_000u32)
        .map(|i| u8::try_from((i * 7 + i / 251 + u32::from(tag)) % 251).unwrap())
        .collect();
    from.1
        .blobs()
        .expect("the blob plane is on")
        .publish(b"streams".to_vec(), bytes.len() as u64, &bytes[..])
        .await
        .expect("it publishes");
    let chunks: Vec<Arc<[u8]>> = bytes.chunks(256 * 1024).map(Arc::from).collect();
    let row = RowId([tag; 32]);
    let ids = from
        .0
        .store
        .set_blob_row(row, &chunks, Audience::Everyone, false);
    to.0.store
        .set_blob_row(row, &chunks, Audience::Everyone, false);
    to.0.store
        .set_holders(row, Holders::Peers(vec![from.0.me.clone()]));
    to.1.store_changed();
    let pull =
        to.1.blobs()
            .unwrap()
            .pull(row, None)
            .await
            .expect("the pull starts");
    let end = tokio::time::timeout(Duration::from_secs(30), pull.done())
        .await
        .unwrap_or_else(|_| {
            panic!(
                "the pull did not end\n{:#?}\n{:#?}",
                from.1.metrics_totals(),
                to.1.metrics_totals()
            )
        });
    assert!(matches!(end, PullEnd::Complete { .. }), "{end:?}");
    for (id, c) in ids.iter().zip(&chunks) {
        let got = to.0.store.get_blob(id).await.unwrap().expect("it holds it");
        assert_eq!(&*got, &**c, "bytes equal");
    }
}

/// Two nodes that read streams say so to each other, and a file then crosses
/// on streams, in both directions, with no piece on the Channel. Would catch
/// a statement that is never exchanged, a port the blob wire cannot reach, a
/// reader that is not started, and pieces that change or go missing between
/// the stream and the puller.
#[tokio::test]
async fn node_a_file_crosses_on_streams_between_two_nodes_that_read_them() {
    let net = MemNet::new(41);
    let (a, b, ma, mb) = pair(&net, true).await;
    eventually("each knows the other reads streams", || async {
        ma.sh.streams.peer_reads(&b.me) && mb.sh.streams.peer_reads(&a.me)
    })
    .await;
    // Counted when a peer is first known to read streams, and again when
    // the link it said so on gave way to another.
    assert!(total(&ma, TOKEN_PEER_READS) >= 1);
    assert!(total(&mb, TOKEN_PEER_READS) >= 1);

    move_a_file((&a, &ma), (&b, &mb), 0x71).await;
    assert!(total(&ma, STREAM_OPENED) >= 3, "one stream for each chunk");
    assert_eq!(total(&ma, PIECE_FRAMED), 0, "no piece went on the Channel");
    assert!(total(&ma, STREAM_PIECE_OUT) >= 37);
    assert_eq!(total(&mb, STREAM_PIECE_IN), total(&ma, STREAM_PIECE_OUT));
    assert!(net.streams_opened(a.dest) >= 3);

    // And from the node that answered the dial.
    move_a_file((&b, &mb), (&a, &ma), 0x72).await;
    assert_eq!(total(&mb, PIECE_FRAMED), 0);
    assert_eq!(total(&ma, STREAM_PIECE_IN), total(&mb, STREAM_PIECE_OUT));
    for m in [&ma, &mb] {
        assert_eq!(refusals(m), 0, "{:?}", m.refusal_totals());
    }
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// A node before 47.11 accepts every stream and reads none, and the link
/// layer reports no error. So no stream is opened to a peer that has not
/// said it reads them: the file crosses as frames, as before. Would catch a
/// file that is written into streams nobody reads.
#[tokio::test]
async fn node_a_peer_that_reads_no_streams_is_sent_frames_and_no_stream() {
    let net = MemNet::new(42);
    let (a, b, ma, mb) = pair(&net, false).await;
    // Once for each link: the two dial each other, and one link gives way.
    eventually("a hears that b knows no streams statement", || async {
        total(&ma, TOKEN_PEER_READS_NONE) >= 1
    })
    .await;
    assert!(!ma.sh.streams.peer_reads(&b.me));

    move_a_file((&a, &ma), (&b, &mb), 0x73).await;
    assert_eq!(net.streams_opened(a.dest), 0, "a opened no stream");
    assert_eq!(total(&ma, STREAM_OPENED), 0);
    assert_eq!(total(&ma, STREAM_PIECE_OUT), 0);
    assert!(total(&ma, PIECE_FRAMED) >= 37);
    assert_eq!(total(&mb, STREAM_PIECE_IN), 0);
    // The older node asks nothing and opens nothing either.
    move_a_file((&b, &mb), (&a, &ma), 0x74).await;
    assert_eq!(net.streams_opened(b.dest), 0, "b opened no stream");
    assert_eq!(total(&ma, TOKEN_PEER_READS), 0);
    for m in [&ma, &mb] {
        assert_eq!(refusals(m), 0, "{:?}", m.refusal_totals());
    }
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

fn link_of(m: &MeshHandle, peer: &PeerRef) -> LinkHandle {
    let g = m.sh.lock();
    *g.links
        .iter()
        .find(|(_, i)| matches!(&i.state, LinkState::Attributed { peer: p } if p == peer))
        .expect("a link to the peer")
        .0
}

/// What a stream is, is read from its own meta. One that names nothing this
/// node reads is refused unread, its writer is told, and the link lives on.
#[tokio::test]
async fn node_a_stream_of_no_known_kind_is_refused_and_the_link_lives() {
    let net = MemNet::new(43);
    let (a, b, ma, mb) = pair(&net, true).await;
    eventually("a knows b reads streams", || async {
        ma.sh.streams.peer_reads(&b.me)
    })
    .await;
    let link = link_of(&ma, &b.me);
    let port = ma.sh.stream_port(link).expect("a may open a stream to b");
    let mut out = port
        .open(b"no such kind", StreamOptions::default())
        .await
        .unwrap();
    eventually("b refuses it by name", || async {
        mb.refusal_totals().get(TOKEN_UNKNOWN_KIND) == Some(&1)
    })
    .await;
    let told = loop {
        match out.write(b"x", false).await {
            Ok(()) => tokio::time::sleep(Duration::from_millis(5)).await,
            Err(e) => break e,
        }
    };
    assert_eq!(
        told,
        StreamSendError::Carrier(crate::mesh::link::StreamError::GivenUp(REFUSED_NO_READER))
    );
    // The link is up and carries a file.
    assert!(ma.knows_peer(&b.me) && mb.knows_peer(&a.me));
    move_a_file((&a, &ma), (&b, &mb), 0x75).await;
    assert_eq!(total(&ma, PIECE_FRAMED), 0);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// No port is given for a link whose peer has not said it reads streams, nor
/// for a link that is gone.
#[tokio::test]
async fn node_no_port_is_given_before_the_peer_says_it_reads_streams_or_after_the_link_closed() {
    let net = MemNet::new(44);
    let (a, b, ma, mb) = pair(&net, false).await;
    let link = link_of(&ma, &b.me);
    assert!(ma.sh.stream_port(link).is_none(), "b said nothing");
    assert!(ma.sh.stream_port(LinkHandle(u64::MAX)).is_none());
    drop((a, b));
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}
