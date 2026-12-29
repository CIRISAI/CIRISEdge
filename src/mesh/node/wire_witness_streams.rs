//! Node-level witnesses for sealed streams, through `Mesh::start` and
//! `MeshHandle` on `MemNet` and `MemStore`: the statement "I read streams",
//! a file's pieces on streams, and a link's bulk frames on one.
//!
//! Declared inside `node/tests.rs`; it uses that module's helpers.

use super::*;
use crate::mesh::link::StreamOptions;
use crate::mesh::node::streams::{
    Streams, TOKEN_FRAME_KIND, TOKEN_PEER_READS, TOKEN_PEER_READS_NONE, TOKEN_UNKNOWN_KIND,
};
use crate::mesh::streams::frames::{
    FRAME_STREAM_META, TOKEN_FRAMES_OPENED, TOKEN_FRAME_ALONE, TOKEN_FRAME_IN, TOKEN_FRAME_LENGTH,
    TOKEN_FRAME_OUT,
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
/// false makes B a node of 47.10.0 or older: it knows no streams statement.
async fn pair(net: &MemNet, b_streams: bool) -> (Spec, Spec, MeshHandle, MeshHandle) {
    pair_with(net, b_streams, BlobWireConfig::default()).await
}

/// [`pair`] with B's blob wire set as given.
async fn pair_with(
    net: &MemNet,
    b_streams: bool,
    b_blob: BlobWireConfig,
) -> (Spec, Spec, MeshHandle, MeshHandle) {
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
    cb.wire.blob = Some(b_blob);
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

/// The chunks of a file are asked for together from a holder whose pieces
/// come on streams, also where one chunk is more pieces than the inbox takes:
/// a stream waits for room, so nothing is shed. B's inbox takes 16, twelve of
/// them pieces, and a chunk here is sixteen pieces. Would catch: the window
/// for frames counted for such a holder, which holds a node to one chunk of a
/// file at a time (as it was up to 47.10 on every link with small pieces),
/// and streams that fill the inbox so that frames are shed.
#[tokio::test]
async fn node_the_chunks_of_a_file_are_asked_for_together_from_a_holder_that_writes_streams() {
    use crate::blob::pull::PULL_WINDOW_FULL;
    use crate::mesh::wire::blob::IN_SHED;
    let net = MemNet::new(43);
    let small = BlobWireConfig {
        inbox: 16,
        ..BlobWireConfig::default()
    };
    let (a, b, ma, mb) = pair_with(&net, true, small).await;
    eventually("each knows the other reads streams", || async {
        ma.sh.streams.peer_reads(&b.me) && mb.sh.streams.peer_reads(&a.me)
    })
    .await;
    // The first file shows how A's pieces come: until its first piece is
    // here, the window may hold its second chunk back.
    move_a_file((&a, &ma), (&b, &mb), 0x74).await;
    let held_back = total(&mb, PULL_WINDOW_FULL);
    move_a_file((&a, &ma), (&b, &mb), 0x75).await;
    assert_eq!(
        total(&mb, PULL_WINDOW_FULL),
        held_back,
        "no chunk of the second file waited for the window"
    );
    assert_eq!(total(&mb, IN_SHED), 0, "nothing was shed at B's inbox");
    assert_eq!(total(&ma, PIECE_FRAMED), 0, "no piece went on the Channel");
    assert_eq!(total(&mb, STREAM_PIECE_IN), total(&ma, STREAM_PIECE_OUT));
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// A node of 47.10.0 or older accepts every stream and reads none, and the link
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

/// A row of `n` bytes that no other test writes.
fn long_row(tag: u8, n: usize) -> Vec<u8> {
    let mut b = format!("row-{tag:02x}:").into_bytes();
    b.extend((0..n).map(|i| u8::try_from((i * 31 + usize::from(tag)) % 251).unwrap()));
    b
}

/// Rows are bulk: between two nodes that read streams they leave the Channel
/// for the link's stream of frames, short and long alike and in both
/// directions, a long one on a stream of its own, and each arrives as the
/// store's door takes it. Would catch a frame that stays on the Channel, one
/// that is lost or changed between the stream and the link's task, and a
/// row over one unit that is not put together again.
#[tokio::test]
async fn node_rows_cross_on_the_links_stream_of_frames_between_two_nodes_that_read_streams() {
    let net = MemNet::new(45);
    let (a, b, ma, mb) = pair(&net, true).await;
    eventually("each knows the other reads streams", || async {
        ma.sh.streams.peer_reads(&b.me) && mb.sh.streams.peer_reads(&a.me)
    })
    .await;
    let rows_before = total(&mb, TOKEN_LINK_ROW_IN);
    // A short row, one of three units, and one of eight. (B keeps a limit
    // on the rows of a node it did not dial, so the longest goes the other
    // way.)
    let rows = [long_row(1, 40), long_row(2, 40_000), long_row(3, 120_000)];
    for r in &rows {
        put(&a, &ma, r).await;
    }
    for r in &rows {
        eventually_dumping("b holds the row", &[&ma, &mb], &[&a, &b], || async {
            holds(&b, r).await
        })
        .await;
    }
    assert!(total(&ma, TOKEN_FRAMES_OPENED) >= 1, "a stream of frames");
    assert!(total(&ma, TOKEN_FRAME_OUT) >= 3);
    assert_eq!(
        total(&ma, TOKEN_FRAME_ALONE),
        1,
        "the row of eight units went on a stream of its own"
    );
    assert_eq!(
        total(&mb, TOKEN_FRAME_IN),
        total(&ma, TOKEN_FRAME_OUT),
        "every frame written was read"
    );
    assert!(
        total(&mb, TOKEN_LINK_ROW_IN) - rows_before >= 3,
        "they reached the link's task as rows"
    );
    // The other way, on the link the other end dialled: a row of a megabyte,
    // the longest there is but for a few bytes.
    let back = long_row(4, 1_000_000);
    put(&b, &mb, &back).await;
    eventually_dumping("a holds the row", &[&ma, &mb], &[&a, &b], || async {
        holds(&a, &back).await
    })
    .await;
    assert!(total(&mb, TOKEN_FRAME_OUT) >= 1);
    assert_eq!(total(&mb, TOKEN_FRAME_ALONE), 1);
    assert_eq!(total(&ma, TOKEN_FRAME_IN), total(&mb, TOKEN_FRAME_OUT));
    for m in [&ma, &mb] {
        assert_eq!(refusals(m), 0, "{:?}", m.refusal_totals());
    }
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// To a peer that has not said it reads streams a row goes on the Channel as
/// before, and no stream is opened. Would catch rows written into a stream
/// that a node of 47.10.0 or older accepts and never reads.
#[tokio::test]
async fn node_rows_to_a_peer_that_reads_no_streams_stay_on_the_channel() {
    let net = MemNet::new(46);
    let (a, b, ma, mb) = pair(&net, false).await;
    eventually("a hears that b knows no streams statement", || async {
        total(&ma, TOKEN_PEER_READS_NONE) >= 1
    })
    .await;
    let rows = [long_row(5, 40), long_row(6, 40_000)];
    for r in &rows {
        put(&a, &ma, r).await;
        eventually("b holds the row", || async { holds(&b, r).await }).await;
    }
    let back = long_row(7, 40_000);
    put(&b, &mb, &back).await;
    eventually("a holds the row", || async { holds(&a, &back).await }).await;
    for (m, s) in [(&ma, &a), (&mb, &b)] {
        assert_eq!(net.streams_opened(s.dest), 0, "no stream was opened");
        assert_eq!(total(m, TOKEN_FRAMES_OPENED), 0);
        assert_eq!(total(m, TOKEN_FRAME_OUT), 0);
        assert_eq!(total(m, TOKEN_FRAME_IN), 0);
        assert_eq!(refusals(m), 0, "{:?}", m.refusal_totals());
    }
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}

/// A stream of frames carries bulk frames and nothing else. A control frame
/// in one, a frame that does not decode and a length out of bounds each end
/// that stream by name; the link stays up and its next stream of frames is
/// read. Would catch a peer that moves control frames past the Channel's
/// order, and a bad stream that takes the link down.
#[tokio::test]
async fn node_a_stream_of_frames_with_anything_but_a_bulk_frame_is_refused_and_the_link_lives() {
    let net = MemNet::new(47);
    let (a, b, ma, mb) = pair(&net, true).await;
    eventually("a knows b reads streams", || async {
        ma.sh.streams.peer_reads(&b.me)
    })
    .await;
    let link = link_of(&ma, &b.me);
    let port = ma.sh.stream_port(link).expect("a may open a stream to b");
    let framed = |bytes: &[u8]| {
        let mut v = u32::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
        v.extend_from_slice(bytes);
        v
    };
    let want = Frame::Want {
        ids: vec![crate::mesh::frame::StatementId([9; 32])],
    }
    .encode()
    .unwrap();
    let cases: [(Vec<u8>, &str); 3] = [
        (framed(&want), TOKEN_FRAME_KIND),
        (framed(b"not a frame"), "mesh_frame_unknown_magic"),
        (0u32.to_be_bytes().to_vec(), TOKEN_FRAME_LENGTH),
    ];
    for (bytes, token) in cases {
        let mut out = port
            .open(&FRAME_STREAM_META, StreamOptions::default())
            .await
            .unwrap();
        out.write(&bytes, false).await.unwrap();
        eventually("b refuses the stream by name", || async {
            mb.refusal_totals().get(token) == Some(&1)
        })
        .await;
        drop(out);
    }
    // The link is up, and a row still crosses on a stream of frames.
    assert!(ma.knows_peer(&b.me) && mb.knows_peer(&a.me));
    let before = total(&mb, TOKEN_FRAME_IN);
    let row = long_row(8, 20_000);
    put(&a, &ma, &row).await;
    eventually("b holds the row", || async { holds(&b, &row).await }).await;
    assert!(total(&mb, TOKEN_FRAME_IN) > before);
    ma.shutdown(Duration::from_secs(2)).await;
    mb.shutdown(Duration::from_secs(2)).await;
}
