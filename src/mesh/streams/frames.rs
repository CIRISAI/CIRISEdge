//! Frames on a stream.
//!
//! A row, a sealed envelope and an object are what the pacer calls bulk. To a
//! peer that reads no streams they ride the Channel, held by the pacer. To a
//! peer that reads streams they leave both: a link's bulk frames go, in the
//! order they were handed over, on one stream of rank 3 after another. The
//! link layer sends a Channel message ahead of everything, sound and
//! pictures too; a stream of rank 3 goes last.
//!
//! Control frames stay on the Channel: hello, have, want, miss, request,
//! response, the envelope's ack and recipients, and call control. So do the
//! frames of a link that is not attributed.
//!
//! And so does the accord set, on every link. The far end takes it only until
//! the first have, want or miss of the link, and these would pass it if it
//! went on a stream. So a row or an object goes on a stream only behind the
//! first of them.
//!
//! # On the wire
//!
//! The stream's own meta is [`FRAME_STREAM_META`]. Its bytes are frames, each
//! behind its length (`u32`, big-endian), cut into units wherever a unit is
//! full: a frame may begin in one unit and end in another.
//!
//! A link has one such stream for the run of its bulk frames, which keeps
//! them in order: an envelope after the one before it. The writer ends it
//! when it had no frame for [`FRAME_STREAM_IDLE`]; the next frame opens
//! another. A frame over [`FRAME_ALONE_MIN`] goes on a stream of its own, of
//! the same kind and with that one frame in it, so that nothing waits behind
//! it: the frames after it pass it, and long ones pass each other. Only rows
//! and objects are that long, and the store's door takes those in any order.
//! At most [`FRAMES_ALONE_AT_ONCE`] of them are on their way at once; the
//! next long frame, and the frames behind it, wait for one to arrive.
//!
//! # What the reader may use
//!
//! Each frame as soon as it is whole. A frame is checked by itself (a row and
//! an object by the store's door, an envelope by its recipient), and taking
//! one twice changes nothing. A stream that is cut short loses the frames
//! that had not arrived, as a link that closes does; the layer above asks
//! again.
//!
//! # What is lost at the sender
//!
//! At most [`FRAMES_QUEUED`] frames wait for the stream. One more is not
//! taken, counted by name, as the pacer's full queue drops one. A stream that
//! fails loses the frames it had been given and the next frame opens another.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};

use super::{SealedOut, StreamPort};
use crate::mesh::link::{StreamOptions, MAX_MESSAGE};
use crate::mesh::seal::STREAM_UNIT_MAX;

/// The own meta of a stream of frames, version 1.
pub const FRAME_STREAM_META: [u8; 5] = *b"CFRS\x01";
/// The rank of a stream of frames: the last.
pub const FRAME_STREAM_RANK: u8 = 3;
/// Frames that wait for a link's stream, as the pacer's bulk queue holds.
pub const FRAMES_QUEUED: usize = 64;
/// How long a stream of frames stays open with no frame.
pub const FRAME_STREAM_IDLE: Duration = Duration::from_secs(30);
/// The longest frame a stream carries: the longest message of a link.
pub const FRAME_MAX: usize = MAX_MESSAGE;
/// A frame longer than this goes on a stream of its own.
pub const FRAME_ALONE_MIN: usize = 4 * STREAM_UNIT_MAX;
/// Streams of one long frame that a link writes at once.
pub const FRAMES_ALONE_AT_ONCE: usize = 4;

/// Counted when a stream of frames is opened.
pub const TOKEN_FRAMES_OPENED: &str = "mesh_stream_frames_opened";
/// Counted when a stream of frames ends for lack of frames.
pub const TOKEN_FRAMES_IDLE_END: &str = "mesh_stream_frames_idle_end";
/// Counted for each frame handed to a stream.
pub const TOKEN_FRAME_OUT: &str = "mesh_stream_frame_out";
/// Counted for each frame that went on a stream of its own.
pub const TOKEN_FRAME_ALONE: &str = "mesh_stream_frame_alone";
/// Counted for each frame a failed stream had been given, or that found no
/// stream.
pub const TOKEN_FRAME_LOST: &str = "mesh_stream_frame_lost";
/// Refusal: a frame found the link's queue for its stream full.
pub const TOKEN_FRAMES_FULL: &str = "mesh_stream_frames_full";
/// Counted for each frame read from a stream.
pub const TOKEN_FRAME_IN: &str = "mesh_stream_frame_in";
/// Refusal: a stream of frames named a frame of no length or over
/// [`FRAME_MAX`]. The stream is refused; the link stays up.
pub const TOKEN_FRAME_LENGTH: &str = "mesh_stream_frame_length";

/// Counts one under a token.
pub type Count = Arc<dyn Fn(&'static str) + Send + Sync>;

/// Write the frames that come to `port`: the run on one stream after
/// another, each long one on its own. Ends when the sender is dropped.
pub async fn write_frames(port: StreamPort, mut frames: mpsc::Receiver<Vec<u8>>, count: Count) {
    let alone = Arc::new(Semaphore::new(FRAMES_ALONE_AT_ONCE));
    let mut open: Option<SealedOut> = None;
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let first = match tokio::time::timeout(FRAME_STREAM_IDLE, frames.recv()).await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(_) => {
                if let Some(out) = open.take() {
                    count(TOKEN_FRAMES_IDLE_END);
                    if let Err(e) = out.finish().await {
                        count(e.token());
                    }
                }
                continue;
            }
        };
        // This frame and what else waits, up to a unit of the run.
        let mut n = 0u64;
        let mut next = Some(first);
        while let Some(frame) = next.take() {
            if frame.len() > FRAME_ALONE_MIN {
                let Ok(slot) = Arc::clone(&alone).acquire_owned().await else {
                    return;
                };
                tokio::spawn(write_alone(port.clone(), frame, Arc::clone(&count), slot));
            } else {
                put(&mut buf, &frame);
                n += 1;
            }
            if buf.len() < STREAM_UNIT_MAX {
                next = frames.try_recv().ok();
            }
        }
        if n == 0 {
            continue;
        }
        if open.is_none() {
            match port.open(&FRAME_STREAM_META, options()).await {
                Ok(out) => {
                    count(TOKEN_FRAMES_OPENED);
                    open = Some(out);
                }
                Err(e) => count(e.token()),
            }
        }
        let mut failed = open.is_none();
        if let Some(out) = open.as_mut() {
            for unit in buf.chunks(STREAM_UNIT_MAX) {
                if let Err(e) = out.write(unit, false).await {
                    count(e.token());
                    failed = true;
                    break;
                }
            }
        }
        buf.clear();
        if failed {
            open = None;
        }
        for _ in 0..n {
            count(if failed {
                TOKEN_FRAME_LOST
            } else {
                TOKEN_FRAME_OUT
            });
        }
    }
    if let Some(out) = open {
        if let Err(e) = out.finish().await {
            count(e.token());
        }
    }
}

fn options() -> StreamOptions {
    StreamOptions {
        rank: FRAME_STREAM_RANK,
        ..StreamOptions::default()
    }
}

/// One long frame on a stream of its own. The slot is held until the far
/// node has all of it, by the link layer's word.
async fn write_alone(port: StreamPort, frame: Vec<u8>, count: Count, slot: OwnedSemaphorePermit) {
    let mut bytes = Vec::with_capacity(frame.len() + 4);
    put(&mut bytes, &frame);
    drop(frame);
    let sent = async {
        let mut out = port.open(&FRAME_STREAM_META, options()).await?;
        out.write_last(&bytes).await?;
        out.finish().await
    }
    .await;
    match sent {
        Ok(()) => {
            count(TOKEN_FRAME_ALONE);
            count(TOKEN_FRAME_OUT);
        }
        Err(e) => {
            count(e.token());
            count(TOKEN_FRAME_LOST);
        }
    }
    drop(slot);
}

fn put(buf: &mut Vec<u8>, frame: &[u8]) {
    // A frame is at most `MAX_MESSAGE`, which a `u32` holds.
    let len = u32::try_from(frame.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(frame);
}

/// A stream of frames named a frame of no length, or over [`FRAME_MAX`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("stream: a frame of no length or over the longest")]
pub struct FrameLength;

/// Puts the frames of a stream together again from its units.
#[derive(Debug, Default)]
pub struct FrameReader {
    buf: Vec<u8>,
}

impl FrameReader {
    /// Take one unit; give the frames that are whole now, in order.
    ///
    /// # Errors
    /// [`FrameLength`]: nothing more of this stream is to be read.
    pub fn push(&mut self, unit: &[u8]) -> Result<Vec<Vec<u8>>, FrameLength> {
        self.buf.extend_from_slice(unit);
        let mut frames = Vec::new();
        let mut at = 0usize;
        while let Some(head) = self.buf.get(at..at + 4) {
            let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
            if len == 0 || len > FRAME_MAX {
                return Err(FrameLength);
            }
            let Some(frame) = self.buf.get(at + 4..at + 4 + len) else {
                break;
            };
            frames.push(frame.to_vec());
            at += 4 + len;
        }
        self.buf.drain(..at);
        Ok(frames)
    }

    /// Bytes of a frame that is not whole yet.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.buf.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream_of(frames: &[&[u8]]) -> Vec<u8> {
        let mut b = Vec::new();
        for f in frames {
            put(&mut b, f);
        }
        b
    }

    /// Frames come out whole and in order wherever the units were cut, one
    /// byte at a time included.
    #[test]
    fn frames_come_whole_wherever_the_units_are_cut() {
        let big = vec![7u8; 40_000];
        let frames: [&[u8]; 4] = [b"a", &big, b"bc", &[9u8; 16_380]];
        let bytes = stream_of(&frames);
        for cut in [1usize, 3, 4, 5, 1_000, STREAM_UNIT_MAX] {
            let mut r = FrameReader::default();
            let mut got = Vec::new();
            for unit in bytes.chunks(cut) {
                got.extend(r.push(unit).expect("a good stream"));
            }
            assert_eq!(got.len(), 4, "cut {cut}");
            for (g, f) in got.iter().zip(frames) {
                assert_eq!(&g[..], f, "cut {cut}");
            }
            assert_eq!(r.pending(), 0);
        }
    }

    /// A frame of no length and one over the longest end the reading, before
    /// any of it is held.
    #[test]
    fn a_frame_of_no_length_or_over_the_longest_is_refused() {
        let mut r = FrameReader::default();
        assert_eq!(r.push(&0u32.to_be_bytes()), Err(FrameLength));
        let mut r = FrameReader::default();
        let over = u32::try_from(FRAME_MAX + 1).expect("fits");
        assert_eq!(r.push(&over.to_be_bytes()), Err(FrameLength));
        // The longest itself is waited for.
        let mut r = FrameReader::default();
        let most = u32::try_from(FRAME_MAX).expect("fits");
        assert_eq!(r.push(&most.to_be_bytes()), Ok(vec![]));
        assert_eq!(r.pending(), 4);
        // A good frame before a bad length is not given: the stream is bad.
        let mut r = FrameReader::default();
        let mut b = stream_of(&[b"ok"]);
        b.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(r.push(&b), Err(FrameLength));
    }
}
