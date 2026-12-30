//! Streams between [`MemLink`](super::MemLink) nodes: reliable, in order,
//! each apart from the others, as the real layer's.
//!
//! As the real layer's: a stream has a number that no other stream of its
//! link has, the same at both ends, and its meta is made once the number is
//! known. No stream runs on a link whose two ends were not told the same
//! stream key ([`LinkLayer::set_stream_key`](crate::mesh::link::LinkLayer::set_stream_key)).
//!
//! Not modelled: rank, group and `within` change nothing here (every stream
//! runs at once), and no stream is ever late. A stream opened while the far
//! end has no key or another waits on the real layer until the far end is
//! told; here it is refused ([`StreamError::NoKey`]), so that a test sees an
//! end that opened its gate before its link was told the key.

use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot};

use super::{lock, Key, Shared};
use crate::mesh::link::{
    LinkHandle, StreamError, StreamIn, StreamMeta, StreamOptions, StreamOut, StreamRank,
};

/// Streams a node holds untaken, as the real layer's.
pub(super) const QUEUE: usize = 256;
/// Writes a stream holds unread before its writer waits.
const UNREAD: usize = 8;
/// The longest meta the real layer takes.
pub const MAX_STREAM_META: usize = 65_535;

const OPEN: u8 = 0;
/// The writer finished, or the reader read to the end.
const DONE: u8 = 1;
/// The writer gave it up, or the reader refused it.
const ENDED: u8 = 2;

/// One end's word on a stream: open, done, or ended early with a code.
#[derive(Default)]
struct Side {
    state: AtomicU8,
    code: AtomicU32,
}

impl Side {
    /// Move from open to `to`. The first word stands.
    fn say(&self, to: u8, code: u32) {
        if self
            .state
            .compare_exchange(OPEN, to, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.code.store(code, Ordering::Release);
        }
    }

    fn is(&self, state: u8) -> bool {
        self.state.load(Ordering::Acquire) == state
    }

    fn given_up(&self) -> StreamError {
        StreamError::GivenUp(self.code.load(Ordering::Acquire))
    }
}

/// What both ends of one stream share.
#[derive(Default)]
struct Ends {
    writer: Side,
    reader: Side,
    rank: Arc<AtomicU8>,
}

/// Ranks kept for [`MemNet::stream_ranks`](super::MemNet::stream_ranks).
const RANKS_KEPT: usize = 256;

struct Out {
    shared: Arc<Shared>,
    link: Key,
    ends: Arc<Ends>,
    tx: Option<mpsc::Sender<Vec<u8>>>,
    read: Option<oneshot::Receiver<()>>,
}

impl Out {
    fn link_is_up(&self) -> bool {
        lock(&self.shared.state).links.contains_key(&self.link)
    }
}

#[async_trait::async_trait]
impl StreamOut for Out {
    async fn write(&mut self, bytes: Vec<u8>) -> Result<(), StreamError> {
        if !self.link_is_up() {
            return Err(StreamError::Closed);
        }
        if self.ends.reader.is(ENDED) {
            return Err(self.ends.reader.given_up());
        }
        let Some(tx) = &self.tx else {
            return Err(StreamError::Failed);
        };
        if tx.send(bytes).await.is_err() {
            // The reader is gone: it refused, or dropped the stream unread.
            return Err(self.ends.reader.given_up());
        }
        Ok(())
    }

    async fn finish(&mut self) -> Result<(), StreamError> {
        self.ends.writer.say(DONE, 0);
        self.tx = None;
        let Some(read) = self.read.take() else {
            return Err(StreamError::Failed);
        };
        match read.await {
            Ok(()) => Ok(()),
            Err(_) if self.ends.reader.is(ENDED) => Err(self.ends.reader.given_up()),
            Err(_) => Err(StreamError::Closed),
        }
    }

    fn rank(&self) -> StreamRank {
        let rank = Arc::clone(&self.ends.rank);
        StreamRank::new(move |r| rank.store(r, Ordering::Release))
    }

    fn give_up(self: Box<Self>, code: u32) {
        self.ends.writer.say(ENDED, code);
    }
}

impl Drop for Out {
    fn drop(&mut self) {
        // Unfinished: given up with no code. After `finish` or `give_up`
        // this changes nothing.
        self.ends.writer.say(ENDED, 0);
    }
}

struct In {
    link: LinkHandle,
    number: u64,
    meta: Vec<u8>,
    ends: Arc<Ends>,
    rx: mpsc::Receiver<Vec<u8>>,
    read: Option<oneshot::Sender<()>>,
}

#[async_trait::async_trait]
impl StreamIn for In {
    fn link(&self) -> LinkHandle {
        self.link
    }

    fn number(&self) -> u64 {
        self.number
    }

    fn meta(&self) -> &[u8] {
        &self.meta
    }

    async fn next(&mut self) -> Result<Option<Vec<u8>>, StreamError> {
        if let Some(bytes) = self.rx.recv().await {
            return Ok(Some(bytes));
        }
        if self.ends.writer.is(DONE) {
            self.ends.reader.say(DONE, 0);
            if let Some(read) = self.read.take() {
                let _ = read.send(());
            }
            Ok(None)
        } else {
            Err(self.ends.writer.given_up())
        }
    }

    fn refuse(self: Box<Self>, code: u32) {
        self.ends.reader.say(ENDED, code);
    }
}

impl Drop for In {
    fn drop(&mut self) {
        // Unread to its end: refused with no code.
        self.ends.reader.say(ENDED, 0);
    }
}

/// Tell the end `mine` of a link its stream key.
pub(super) fn set_key(shared: &Shared, mine: Key, key: &[u8; 32]) -> Result<(), StreamError> {
    let mut st = lock(&shared.state);
    let end = st.links.get_mut(&mine).ok_or(StreamError::Closed)?;
    end.stream_key = Some(*key);
    Ok(())
}

/// Open a stream from `mine` to the far end of its link. `meta` is asked
/// with the stream's number, outside every lock, once the stream is sure to
/// be opened.
pub(super) async fn open(
    shared: &Arc<Shared>,
    mine: Key,
    options: StreamOptions,
    meta: StreamMeta,
) -> Result<Box<dyn StreamOut>, StreamError> {
    let ends = Arc::new(Ends::default());
    ends.rank.store(options.rank, Ordering::Release);
    let incoming = {
        let mut st = lock(&shared.state);
        if st.paused.contains(&mine.0) {
            return Err(StreamError::Closed);
        }
        let Some(end) = st.links.get_mut(&mine) else {
            return Err(StreamError::Closed);
        };
        let (peer, key) = (end.peer, end.stream_key);
        if key.is_none() {
            return Err(StreamError::NoKey);
        }
        // The opener's count, and one bit for which end it is: no number
        // comes twice on the link, whoever opens.
        let number = end.streams_opened << 1 | u64::from(mine.1 > peer.1);
        if st.links.get(&peer).map(|far| far.stream_key) != Some(key) {
            return Err(StreamError::NoKey);
        }
        if let Some(end) = st.links.get_mut(&mine) {
            end.streams_opened += 1;
        }
        let Some(node) = st.nodes.get(&peer.0) else {
            return Err(StreamError::Closed);
        };
        let incoming = node.streams.clone();
        *st.streams_opened.entry(mine.0).or_default() += 1;
        let ranks = st.stream_ranks.entry(mine.0).or_default();
        if ranks.len() >= RANKS_KEPT {
            ranks.pop_front();
        }
        ranks.push_back(Arc::clone(&ends.rank));
        (incoming, peer, number)
    };
    let (incoming, peer, number) = incoming;
    let meta = meta(number);
    if meta.len() > MAX_STREAM_META {
        return Err(StreamError::Failed);
    }
    let (tx, rx) = mpsc::channel(UNREAD);
    let (read_tx, read_rx) = oneshot::channel();
    let stream_in: Box<dyn StreamIn> = Box::new(In {
        link: LinkHandle(peer.1),
        number,
        meta,
        ends: Arc::clone(&ends),
        rx,
        read: Some(read_tx),
    });
    // A node that takes no streams lets them wait, as a node that reads none
    // does on the real layer. Past the queue the stream is refused.
    if incoming.try_send(stream_in).is_err() {
        return Err(StreamError::Unsupported);
    }
    Ok(Box::new(Out {
        shared: Arc::clone(shared),
        link: mine,
        ends,
        tx: Some(tx),
        read: Some(read_rx),
    }))
}
