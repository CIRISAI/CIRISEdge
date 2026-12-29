//! Streams over leviculum's bulk streams: what is too large for a datagram and
//! must arrive whole.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use leviculum_core::link::LinkId;
use leviculum_std::bulk::{BulkError, BulkOptions, BulkReader, BulkWriter};
use leviculum_std::driver::ReticulumNode;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::{lock, Inner};
use crate::mesh::link::{LinkHandle, StreamError, StreamIn, StreamOptions, StreamOut, StreamRank};

/// Streams that wait to be taken. One more waits in the node.
pub(super) const QUEUE: usize = 256;

fn why(e: BulkError) -> StreamError {
    match e {
        BulkError::NoLink | BulkError::LinkClosed | BulkError::NotRunning => StreamError::Closed,
        BulkError::Unsupported | BulkError::Refused => StreamError::Unsupported,
        BulkError::Reset(code) | BulkError::Stopped(code) => StreamError::GivenUp(code),
        BulkError::Late => StreamError::Late,
        _ => StreamError::Failed,
    }
}

struct Out(BulkWriter);

#[async_trait::async_trait]
impl StreamOut for Out {
    async fn write(&mut self, bytes: Vec<u8>) -> Result<(), StreamError> {
        self.0.write(bytes).await.map_err(why)
    }

    async fn finish(&mut self) -> Result<(), StreamError> {
        self.0.shutdown().await.map_err(|e| match e.get_ref() {
            Some(e) => e.downcast_ref().copied().map_or(StreamError::Failed, why),
            None => StreamError::Failed,
        })
    }

    fn rank(&self) -> StreamRank {
        let priority = self.0.priority_handle();
        StreamRank::new(move |rank| priority.set(rank))
    }

    fn give_up(self: Box<Self>, code: u32) {
        self.0.reset(code);
    }
}

pub(super) async fn open(
    node: &ReticulumNode,
    link: &LinkId,
    meta: &[u8],
    options: StreamOptions,
) -> Result<Box<dyn StreamOut>, StreamError> {
    let mut bulk = BulkOptions::new().priority(options.rank);
    if let Some(group) = options.group {
        bulk = bulk.group(group);
    }
    if let Some(within) = options.within {
        bulk = bulk.within(within);
    }
    let stream = node.open_bulk_with(link, meta, bulk).await;
    Ok(Box::new(Out(stream.map_err(why)?)))
}

struct In {
    link: LinkHandle,
    stream: BulkReader,
}

#[async_trait::async_trait]
impl StreamIn for In {
    fn link(&self) -> LinkHandle {
        self.link
    }

    fn meta(&self) -> &[u8] {
        self.stream.meta()
    }

    async fn next(&mut self) -> Result<Option<Vec<u8>>, StreamError> {
        let chunk = self.stream.chunk().await.map_err(why)?;
        Ok(chunk.map(|c| c.to_vec()))
    }

    fn refuse(self: Box<Self>, code: u32) {
        self.stream.stop(code);
    }
}

/// Take every stream that comes in, and name its link as the mesh does.
pub(super) async fn take(inner: Arc<Inner>, tx: mpsc::Sender<Box<dyn StreamIn>>) {
    let mut incoming = inner.node.bulk_incoming();
    while let Some(stream) = incoming.next().await {
        let link = {
            let mut t = lock(&inner.table);
            let h = t.by_id.get(&stream.link_id()).copied();
            if let Some(rec) = h.and_then(|h| t.by_handle.get_mut(&h)) {
                rec.last = Instant::now();
            }
            h.map(LinkHandle)
        };
        let Some(link) = link else {
            inner.dgram_unknown.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        if tx.send(Box::new(In { link, stream })).await.is_err() {
            return;
        }
    }
}
