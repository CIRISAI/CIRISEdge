//! The send pipeline: typed stages from a media frame to units in the pacer.
//!
//! ```text
//! MediaFrame
//!   -> cut at the FIXED base budget (245 bytes of media per chunk)   [R4]
//!   -> seal: inner AEAD once, trailer once; chunk_seq consumed here
//!   -> SealedUnit: header || inner ciphertext || trailer, shared
//!   -> fan out: one PaceUnit per child link, class, deadline, wire size
//!   -> PaceIntake::offer                                  (never waits)
//!   ... later, when the pacer lets it go:
//!   -> HopLink::send: the outer hop seal at that link's counter, then the link
//! ```
//!
//! Every piece is a pure core: the clock comes in as `now_ms`, every table is
//! bounded, and nothing waits.
//!
//! **R4.** Every chunk is cut at the fixed base budget, never at the current
//! link's size. A relay forwards a chunk unchanged onto any link, and a link can
//! only get smaller when a path moves, so a chunk cut for a large link could
//! never be forwarded.
//!
//! **A unit is never sent late.** Audio is good for 400 ms after its source time
//! and video for 800 ms. A frame already past it is dropped before sealing and
//! takes no chunk number; a unit that ages in the pacer is dropped at the hop.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use thiserror::Error;

use super::auth::{AuthError, ChunkSigner, Framing};
use super::fragment::{max_frame_len, split, MAX_FRAME_FRAGMENTS};
use super::inner::{seal_inner, SealError, StreamDek, MAX_CHUNKS_PER_KEY};
use super::port::wire_bytes;
#[cfg(test)]
use super::port::{Lane, LinkId, Offered, PaceIntake, PaceUnit};
#[cfg(test)]
use super::types::LayerPolicy;
use super::types::{Class, CodecClass, Layer, StreamId};
use super::wire::{write_header, ChunkHeader, BASE_FRAME_BUDGET, HEADER_LEN};

/// How long audio is good for after its source time, in milliseconds.
pub const AUDIO_DEADLINE_MS: u64 = 400;
/// How long video is good for after its source time, in milliseconds.
pub const VIDEO_DEADLINE_MS: u64 = 800;
/// The least time between two keyframe requests for one stream.
pub const KEYFRAME_WANTED_MIN_INTERVAL_MS: u64 = 1_000;
/// Streams one node publishes at once: three tracks and a share.
pub const MAX_OWN_STREAMS: usize = 4;
/// Counted classes and layers one stream numbers frames for.
pub const MAX_FRAME_SEQ_KEYS: usize = 16;

/// The class a chunk of this codec class is paced in.
pub const fn class_of(codec: CodecClass) -> Class {
    match codec {
        CodecClass::Opaque => Class::Audio,
        _ => Class::Video,
    }
}

/// The deadline of a chunk of this class, after its source time.
pub const fn deadline_after(class: Class) -> u64 {
    match class {
        Class::Audio | Class::Control => AUDIO_DEADLINE_MS,
        Class::Video | Class::Bulk => VIDEO_DEADLINE_MS,
    }
}

/// One encoded media unit from the host: an audio frame, or a video frame (or one
/// layer of one).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaFrame {
    /// The layer class.
    pub codec: CodecClass,
    /// The layer cell.
    pub layer: Layer,
    /// The encoded bytes.
    pub bytes: Vec<u8>,
    /// When it was captured, in milliseconds on the source clock.
    pub capture_ms: u64,
}

/// Why a frame could not be sent.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SendError {
    /// The frame is over what one stream's chunks can carry at the base budget.
    #[error("frame is over {max} bytes")]
    FrameTooLarge {
        /// The most bytes a frame of this kind may be.
        max: usize,
    },
    /// The key has sealed all the chunks it may. The caller asks the host for a
    /// new key. Nothing was sealed.
    #[error("the key is exhausted")]
    EpochExhausted,
    /// No such own stream.
    #[error("no such own stream")]
    NoSuchStream,
    /// The node already publishes as many streams as it may.
    #[error("too many own streams")]
    TooManyStreams,
    /// The layer is one the codec class may not carry.
    #[error("layer does not fit the codec class")]
    LayerInvalid,
    /// The chunk key refused to sign.
    #[error("signing failed: {0}")]
    Auth(AuthError),
    /// The inner seal failed.
    #[error("seal failed: {0}")]
    Seal(SealError),
}

impl SendError {
    /// A stable lowercase token for telemetry.
    pub fn token(&self) -> &'static str {
        match self {
            SendError::FrameTooLarge { .. } => "call_frame_too_large",
            SendError::EpochExhausted => "call_epoch_exhausted",
            SendError::NoSuchStream => "call_stream_unknown",
            SendError::TooManyStreams => "call_streams_full",
            SendError::LayerInvalid => "call_header_malformed",
            SendError::Auth(e) => e.token(),
            SendError::Seal(e) => e.token(),
        }
    }
}

/// One own stream's sending state for one epoch.
pub struct OwnStream {
    stream: StreamId,
    epoch: u64,
    signer: ChunkSigner,
    dek: StreamDek,
    framing: Framing,
    next_seq: u64,
    frame_seqs: HashMap<(CodecClass, Layer), u32>,
}

impl OwnStream {
    /// A stream at chunk 0 of `epoch`, signing with `signer` and sealing under
    /// `dek`.
    pub fn new(
        stream: StreamId,
        epoch: u64,
        signer: ChunkSigner,
        dek: StreamDek,
        framing: Framing,
    ) -> Self {
        Self {
            stream,
            epoch,
            signer,
            dek,
            framing,
            next_seq: 0,
            frame_seqs: HashMap::new(),
        }
    }

    /// The same stream, with the next chunk number set: for a witness of the
    /// chunk limit.
    #[must_use]
    #[cfg(test)]
    pub fn starting_at(mut self, seq: u64) -> Self {
        self.next_seq = seq;
        self
    }

    /// The number the next chunk takes.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// The stream's epoch.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
}

/// One chunk, sealed and signed, ready to fan out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedUnit {
    /// The chunk's number in its epoch.
    pub seq: u64,
    /// The codec class.
    pub codec: CodecClass,
    /// The layer cell.
    pub layer: Layer,
    /// Its pacing class.
    pub class: Class,
    /// Past this, on the source clock, it is never sent.
    pub deadline_ms: u64,
    /// `header || inner ciphertext || trailer`, shared by every child link.
    pub bytes: Arc<[u8]>,
}

impl SealedUnit {
    /// What the unit costs on the wire once sealed for a hop.
    pub fn wire_bytes(&self) -> usize {
        wire_bytes(self.bytes.len())
    }
}

/// What a fan-out did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FanOut {
    /// Units the pacer queued.
    pub queued: usize,
    /// Units dropped because the deadline had passed.
    pub stale: usize,
    /// Units the pacer dropped at once.
    pub dropped: usize,
    /// Child links the layer cap did not admit this chunk to.
    pub filtered: usize,
}

#[derive(Debug, Default, Clone, Copy)]
struct KeyframeOwed {
    owed: bool,
    fired_at: Option<u64>,
}

/// What one own stream sent. Kept after the stream ends until pruned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxStreamStat {
    /// Chunks sealed.
    pub chunks: u64,
    /// Media bytes of the frames handed in (before cutting and sealing).
    pub bytes: u64,
    /// Frames sealed.
    pub frames: u64,
    /// Frames dropped at the source because they were past their deadline.
    pub skipped: u64,
    /// Keyframe requests made to the encoder.
    pub keyframes_wanted: u64,
    /// The layer class of the last frame.
    pub codec: Option<CodecClass>,
    /// The highest layer cell sent.
    pub top_layer: Layer,
    /// The epoch of the last chunk.
    pub epoch: u64,
    /// The capture time of the first and of the last frame sealed.
    pub capture_ms: Option<(u64, u64)>,
    /// When the stream started, on the call clock.
    pub since_ms: u64,
    /// When it ended, on the call clock.
    pub ended_at_ms: Option<u64>,
}

impl TxStreamStat {
    /// One frame of `chunks` chunks sealed under `epoch`.
    fn note_sent(&mut self, epoch: u64, chunks: u64, frame: &MediaFrame) {
        self.chunks += chunks;
        self.bytes += u64::try_from(frame.bytes.len()).unwrap_or(u64::MAX);
        self.frames += 1;
        self.codec = Some(frame.codec);
        self.epoch = epoch;
        let rank = |l: &Layer| (l.spatial, l.temporal, l.quality);
        if rank(&frame.layer) > rank(&self.top_layer) {
            self.top_layer = frame.layer;
        }
        self.capture_ms = Some(match self.capture_ms {
            None => (frame.capture_ms, frame.capture_ms),
            Some((first, last)) => (first.min(frame.capture_ms), last.max(frame.capture_ms)),
        });
    }

    /// Frames per second times 100, read off capture time, once there are two
    /// frames.
    pub fn fps_x100(&self) -> u32 {
        let Some((first, last)) = self.capture_ms else {
            return 0;
        };
        let span = last.saturating_sub(first);
        if self.frames < 2 || span == 0 {
            return 0;
        }
        u32::try_from((self.frames - 1).saturating_mul(100_000) / span).unwrap_or(u32::MAX)
    }
}

/// The sending side of a call's own streams.
#[derive(Default)]
pub struct Sender {
    streams: HashMap<StreamId, OwnStream>,
    keyframes: HashMap<StreamId, KeyframeOwed>,
    counts: BTreeMap<&'static str, u64>,
    stats: HashMap<StreamId, TxStreamStat>,
}

impl Sender {
    /// No streams.
    pub fn new() -> Self {
        Self::default()
    }

    /// How many times a token was counted.
    pub fn count(&self, token: &str) -> u64 {
        self.counts.get(token).copied().unwrap_or(0)
    }

    fn bump(&mut self, token: &'static str) {
        *self.counts.entry(token).or_insert(0) += 1;
    }

    /// Every counter, by token.
    pub fn counts(&self) -> &BTreeMap<&'static str, u64> {
        &self.counts
    }

    /// Start publishing `own`, at `now_ms` on the call clock.
    pub fn add_stream(&mut self, own: OwnStream) -> Result<(), SendError> {
        if !self.streams.contains_key(&own.stream) && self.streams.len() >= MAX_OWN_STREAMS {
            return Err(SendError::TooManyStreams);
        }
        self.streams.insert(own.stream, own);
        Ok(())
    }

    /// Start counting what `stream` sends, from `now_ms`.
    pub fn start_stats(&mut self, stream: StreamId, epoch: u64, now_ms: u64) {
        if self.stats.len() < MAX_OWN_STREAMS * 8 {
            self.stats.insert(
                stream,
                TxStreamStat {
                    chunks: 0,
                    bytes: 0,
                    frames: 0,
                    skipped: 0,
                    keyframes_wanted: 0,
                    codec: None,
                    top_layer: Layer::BASE,
                    epoch,
                    capture_ms: None,
                    since_ms: now_ms,
                    ended_at_ms: None,
                },
            );
        }
    }

    /// `stream` ended at `now_ms`: its counters stay until pruned.
    pub fn note_ended(&mut self, stream: StreamId, now_ms: u64) {
        if let Some(st) = self.stats.get_mut(&stream) {
            st.ended_at_ms.get_or_insert(now_ms);
        }
    }

    /// A keyframe was asked of the encoder for `stream`.
    pub fn note_keyframe(&mut self, stream: StreamId) {
        if let Some(st) = self.stats.get_mut(&stream) {
            st.keyframes_wanted += 1;
        }
    }

    /// What each own stream sent.
    pub fn stream_stats(&self) -> impl Iterator<Item = (StreamId, &TxStreamStat)> {
        self.stats.iter().map(|(s, st)| (*s, st))
    }

    /// Forget the counters of streams that ended `keep_ms` or more before
    /// `now_ms`.
    pub fn prune_stats(&mut self, now_ms: u64, keep_ms: u64) {
        self.stats.retain(|_, st| {
            st.ended_at_ms
                .is_none_or(|at| now_ms.saturating_sub(at) < keep_ms)
        });
    }

    /// Stop publishing `stream`.
    pub fn remove_stream(&mut self, stream: StreamId) {
        self.streams.remove(&stream);
        self.keyframes.remove(&stream);
    }

    /// The stream's state, for a witness.
    pub fn stream(&self, stream: StreamId) -> Option<&OwnStream> {
        self.streams.get(&stream)
    }

    /// Roll `stream` to a new key: a new chunk key and stream key, a new epoch,
    /// chunk numbers back to 0. Frame numbers keep counting across the roll. The
    /// caller sends the new binding before the first chunk. Chunks already
    /// sealed under the old key stay valid for whoever still holds it.
    pub fn roll(
        &mut self,
        stream: StreamId,
        epoch: u64,
        signer: ChunkSigner,
        dek: StreamDek,
    ) -> Result<(), SendError> {
        let own = self
            .streams
            .get_mut(&stream)
            .ok_or(SendError::NoSuchStream)?;
        own.epoch = epoch;
        own.signer = signer;
        own.dek = dek;
        own.next_seq = 0;
        Ok(())
    }

    /// Cut, seal and sign one frame of `stream`. `last` marks its final chunk as
    /// the last of the epoch.
    ///
    /// A frame is refused before anything is sealed when it is too large, and
    /// when the key could not seal all of its chunks; either way no chunk number
    /// is used. A frame already past its deadline is dropped, counted, and also
    /// takes no number.
    #[allow(clippy::too_many_lines)] // cut, seal, sign, then move the state, in order
    pub fn push(
        &mut self,
        now_ms: u64,
        stream: StreamId,
        frame: &MediaFrame,
        last: bool,
    ) -> Result<Vec<SealedUnit>, SendError> {
        let framing = self
            .streams
            .get(&stream)
            .ok_or(SendError::NoSuchStream)?
            .framing;
        if !frame.codec.allows(frame.layer) {
            return Err(SendError::LayerInvalid);
        }
        let class = class_of(frame.codec);
        let framed = framing == Framing::Fragments && frame.codec != CodecClass::Opaque;
        if framed {
            if frame.bytes.len() > max_frame_len(BASE_FRAME_BUDGET) {
                return Err(SendError::FrameTooLarge {
                    max: max_frame_len(BASE_FRAME_BUDGET),
                });
            }
        } else if frame.bytes.len() > BASE_FRAME_BUDGET {
            return Err(SendError::FrameTooLarge {
                max: BASE_FRAME_BUDGET,
            });
        }
        let deadline_ms = frame.capture_ms.saturating_add(deadline_after(class));
        let stale = now_ms >= deadline_ms;
        if stale {
            self.bump("call_unit_stale");
            if let Some(st) = self.stats.get_mut(&stream) {
                st.skipped += 1;
            }
            return Ok(Vec::new());
        }
        let Some(own) = self.streams.get(&stream) else {
            return Err(SendError::NoSuchStream);
        };
        let frame_seq = own
            .frame_seqs
            .get(&(frame.codec, frame.layer))
            .copied()
            .unwrap_or(0);
        let pieces: Vec<Vec<u8>> = if framed {
            split(&frame.bytes, BASE_FRAME_BUDGET, frame_seq).ok_or(SendError::FrameTooLarge {
                max: max_frame_len(BASE_FRAME_BUDGET),
            })?
        } else {
            vec![frame.bytes.clone()]
        };
        let n = pieces.len() as u64;
        if own.next_seq.saturating_add(n) > MAX_CHUNKS_PER_KEY {
            return Err(SendError::EpochExhausted);
        }
        let mut units = Vec::with_capacity(pieces.len());
        let count = pieces.len();
        for (i, piece) in pieces.iter().enumerate() {
            let seq = own.next_seq + i as u64;
            let header = ChunkHeader {
                stream,
                epoch: own.epoch,
                seq,
                codec: frame.codec,
                layer: frame.layer,
            };
            let ct = seal_inner(
                &own.dek,
                stream,
                own.epoch,
                seq,
                last && i + 1 == count,
                piece,
            )
            .map_err(SendError::Seal)?;
            let trailer = own
                .signer
                .sign(&header, frame.capture_ms, &ct)
                .map_err(SendError::Auth)?;
            let mut head = [0u8; HEADER_LEN];
            write_header(&header, &mut head);
            let mut bytes = Vec::with_capacity(HEADER_LEN + ct.len() + trailer.len());
            bytes.extend_from_slice(&head);
            bytes.extend_from_slice(&ct);
            bytes.extend_from_slice(&trailer);
            units.push(SealedUnit {
                seq,
                codec: frame.codec,
                layer: frame.layer,
                class,
                deadline_ms,
                bytes: Arc::from(bytes),
            });
        }
        // Everything sealed: now the state moves.
        if let Some(st) = self.stats.get_mut(&stream) {
            st.note_sent(own.epoch, n, frame);
        }
        if let Some(own) = self.streams.get_mut(&stream) {
            own.next_seq += n;
            if framed
                && (own.frame_seqs.len() < MAX_FRAME_SEQ_KEYS
                    || own.frame_seqs.contains_key(&(frame.codec, frame.layer)))
            {
                own.frame_seqs
                    .insert((frame.codec, frame.layer), frame_seq.wrapping_add(1));
            }
        }
        Ok(units)
    }

    /// Offer `unit` to the pacer once per child link whose layer cap admits it.
    /// A unit past its deadline is dropped and counted, never offered.
    #[cfg(test)]
    pub fn fan_out(
        &mut self,
        now_ms: u64,
        unit: &SealedUnit,
        children: &[(LinkId, LayerPolicy)],
        intake: &dyn PaceIntake,
    ) -> FanOut {
        let mut out = FanOut::default();
        for (link, policy) in children {
            if !policy.admits_chunk(unit.codec, unit.layer) {
                out.filtered += 1;
                continue;
            }
            if now_ms >= unit.deadline_ms {
                out.stale += 1;
                self.bump("call_unit_stale");
                continue;
            }
            let pace = PaceUnit {
                class: unit.class,
                link: *link,
                bytes: Arc::clone(&unit.bytes),
                wire_bytes: unit.wire_bytes(),
                deadline_ms: Some(unit.deadline_ms),
                lane: Lane::Datagram,
            };
            match intake.offer(now_ms, pace) {
                Offered::Queued => out.queued += 1,
                Offered::Dropped(why) => {
                    out.dropped += 1;
                    self.bump(why);
                }
            }
        }
        out
    }

    /// KeyframeWanted's rule for one own frame of `stream` at `now_ms`: `video`
    /// is whether it is video, `sent` whether it goes out. A video frame that
    /// does not go out makes a keyframe owed; a frame that goes out while one is
    /// owed returns `true` (and clears the debt) unless a request fired within
    /// [`KEYFRAME_WANTED_MIN_INTERVAL_MS`], in which case it stays owed.
    pub fn keyframe_wanted(
        &mut self,
        stream: StreamId,
        video: bool,
        sent: bool,
        now_ms: u64,
    ) -> bool {
        if !video {
            return false;
        }
        let k = self.keyframes.entry(stream).or_default();
        if !sent {
            k.owed = true;
            return false;
        }
        let spaced = k
            .fired_at
            .is_none_or(|at| now_ms.saturating_sub(at) >= KEYFRAME_WANTED_MIN_INTERVAL_MS);
        if k.owed && spaced {
            k.owed = false;
            k.fired_at = Some(now_ms);
            return true;
        }
        false
    }
}

/// The most fragments one frame takes, for callers sizing a frame.
pub const MAX_FRAGMENTS: usize = MAX_FRAME_FRAGMENTS;

#[cfg(test)]
#[path = "send_tests.rs"]
mod tests;
