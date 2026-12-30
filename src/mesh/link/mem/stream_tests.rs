//! Tests of streams on the in-memory network.

use super::*;
use crate::mesh::link::{fixed_meta, StreamError, StreamIn, StreamOptions};

const A: [u8; 16] = [1; 16];
const B: [u8; 16] = [2; 16];

struct World {
    net: MemNet,
    a: Arc<MemLink>,
    b: Arc<MemLink>,
    sb: mpsc::Receiver<Box<dyn StreamIn>>,
    la: LinkHandle,
    lb: LinkHandle,
}

async fn world() -> World {
    let net = MemNet::new(7);
    let a = net.node(A);
    let b = net.node(B);
    let mut ea = a.take_events().unwrap();
    let mut eb = b.take_events().unwrap();
    let sb = b.take_streams().unwrap();
    let la = a.dial(&Destination { hash: B }).await.unwrap();
    let LinkEvent::Up { link: lb, .. } = eb.recv().await.unwrap() else {
        panic!("Up at b");
    };
    ea.recv().await.unwrap();
    // No stream runs before both ends were told the same key.
    a.set_stream_key(la, &[9; 32]).unwrap();
    b.set_stream_key(lb, &[9; 32]).unwrap();
    World {
        net,
        a,
        b,
        sb,
        la,
        lb,
    }
}

fn rank3() -> StreamOptions {
    StreamOptions {
        rank: 3,
        ..StreamOptions::default()
    }
}

/// A stream arrives whole, in order, on the far end's handle of the link,
/// with its meta; `finish` returns once the far end read all of it.
#[tokio::test]
async fn a_stream_arrives_whole_with_its_meta_on_the_far_ends_link() {
    let mut w = world().await;
    let mut out =
        w.a.open_stream(w.la, rank3(), fixed_meta(b"what it is"))
            .await
            .unwrap();
    let reader = tokio::spawn(async move {
        let mut s = w.sb.recv().await.unwrap();
        assert_eq!(s.link(), w.lb);
        assert_eq!(s.meta(), b"what it is");
        let mut all = Vec::new();
        while let Some(bytes) = s.next().await.unwrap() {
            all.extend_from_slice(&bytes);
        }
        all
    });
    // More writes than the stream holds unread: the writer waits, nothing
    // is lost.
    for i in 0..40u8 {
        out.write(vec![i; 1000]).await.unwrap();
    }
    out.finish().await.unwrap();
    let all = reader.await.unwrap();
    assert_eq!(all.len(), 40_000);
    for (i, part) in all.chunks(1000).enumerate() {
        assert!(part.iter().all(|b| usize::from(*b) == i));
    }
    assert_eq!(w.net.streams_opened(A), 1);
    assert_eq!(w.net.streams_opened(B), 0);
}

/// Two streams on one link do not wait for each other.
#[tokio::test]
async fn a_second_stream_passes_one_that_is_not_read() {
    let mut w = world().await;
    let mut slow =
        w.a.open_stream(w.la, rank3(), fixed_meta(b"slow"))
            .await
            .unwrap();
    let mut fast =
        w.a.open_stream(w.la, rank3(), fixed_meta(b"fast"))
            .await
            .unwrap();
    slow.write(vec![1; 10]).await.unwrap();
    let held = w.sb.recv().await.unwrap();
    assert_eq!(held.meta(), b"slow");
    let mut second = w.sb.recv().await.unwrap();
    let write = tokio::spawn(async move {
        fast.write(vec![2; 10]).await.unwrap();
        fast.finish().await
    });
    assert_eq!(second.next().await.unwrap(), Some(vec![2; 10]));
    assert_eq!(second.next().await.unwrap(), None);
    write.await.unwrap().unwrap();
    drop(held);
}

/// The writer gives a stream up: the reader gets what was written, then the
/// code, never a clean end.
#[tokio::test]
async fn a_stream_given_up_never_reads_as_whole() {
    let mut w = world().await;
    let mut out =
        w.a.open_stream(w.la, rank3(), fixed_meta(b""))
            .await
            .unwrap();
    out.write(vec![9; 5]).await.unwrap();
    out.give_up(41);
    let mut s = w.sb.recv().await.unwrap();
    assert_eq!(s.next().await.unwrap(), Some(vec![9; 5]));
    assert_eq!(s.next().await, Err(StreamError::GivenUp(41)));

    // Dropped unfinished is the same, with no code.
    let mut out =
        w.a.open_stream(w.la, rank3(), fixed_meta(b""))
            .await
            .unwrap();
    out.write(vec![9; 5]).await.unwrap();
    drop(out);
    let mut s = w.sb.recv().await.unwrap();
    assert_eq!(s.next().await.unwrap(), Some(vec![9; 5]));
    assert_eq!(s.next().await, Err(StreamError::GivenUp(0)));
}

/// The reader refuses a stream: the writer is told the code, at its next
/// write or at `finish`.
#[tokio::test]
async fn a_refused_stream_tells_its_writer_the_code() {
    let mut w = world().await;
    let mut out =
        w.a.open_stream(w.la, rank3(), fixed_meta(b""))
            .await
            .unwrap();
    w.sb.recv().await.unwrap().refuse(77);
    assert_eq!(out.write(vec![1]).await, Err(StreamError::GivenUp(77)));

    let mut out =
        w.a.open_stream(w.la, rank3(), fixed_meta(b""))
            .await
            .unwrap();
    out.write(vec![1]).await.unwrap();
    let s = w.sb.recv().await.unwrap();
    let finish = tokio::spawn(async move { out.finish().await });
    tokio::task::yield_now().await;
    s.refuse(78);
    assert_eq!(finish.await.unwrap(), Err(StreamError::GivenUp(78)));
}

/// No stream opens on a link that is closed, and a write after the close
/// fails by name. A meta over the real layer's bound is refused.
#[tokio::test]
async fn a_closed_link_carries_no_stream() {
    let w = world().await;
    let mut out =
        w.a.open_stream(w.la, rank3(), fixed_meta(b""))
            .await
            .unwrap();
    let too_long = vec![0; MAX_STREAM_META + 1];
    assert_eq!(
        w.a.open_stream(w.la, rank3(), fixed_meta(&too_long))
            .await
            .err(),
        Some(StreamError::Failed)
    );
    w.a.close(w.la).await;
    assert_eq!(out.write(vec![1]).await, Err(StreamError::Closed));
    assert_eq!(
        w.a.open_stream(w.la, rank3(), fixed_meta(b"")).await.err(),
        Some(StreamError::Closed)
    );
    assert_eq!(
        w.b.open_stream(w.lb, rank3(), fixed_meta(b"")).await.err(),
        Some(StreamError::Closed)
    );
}
