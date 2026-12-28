//! The send pipeline: typed stages from a media frame to units in the pacer.
//!
//! ```text
//! MediaFrame
//!   -> cut at the call's budget: 8 KB of media per chunk, or 245 bytes  [R4]
//!   -> seal, a slice at a time: inner AEAD once, trailer once; chunk_seq
//!      consumed here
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
//! **R4.** A chunk is never cut at the current link's size. A relay forwards it
//! unchanged onto any link, and a link can only get smaller when a path moves, so
//! a chunk cut for a large link could never be forwarded. Where all in the call
//! take divided media ([`super::parts`]) a chunk is large and each hop divides it;
//! with an older node among them every chunk fits the smallest link.
//!
//! **A large frame is sealed in slices** ([`Sender::seal_some`]). A keyframe of a
//! 4K picture takes long enough to seal that sound, and what others send, would
//! wait for it.
//!
//! **A unit is never sent late.** Audio is good for 400 ms after its source time
//! and video for 800 ms. A frame already past it is dropped before sealing and
//! takes no chunk number; a unit that ages in the pacer is dropped at the hop.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ops::Bound;
use std::sync::Arc;

use thiserror::Error;

use super::auth::{AuthError, ChunkSigner, Framing};
use super::fragment::{
    self, max_frame_len, FRAGMENT_MARKER_LEN, MAX_FRAME_BYTES, MAX_FRAME_FRAGMENTS,
};
use super::inner::{seal_inner, SealError, StreamDek, MAX_CHUNKS_PER_KEY};
use super::port::{wire_bytes, Lane, LinkId, Offered, PaceIntake, PaceUnit};
use super::types::{Class, CodecClass, Layer, LayerPolicy, StreamId};
use super::wire::{write_header, ChunkHeader, BASE_FRAME_BUDGET, HEADER_LEN};

/// How long audio is good for after its source time, in milliseconds.
pub const AUDIO_DEADLINE_MS: u64 = 400;
/// How long video is good for after its source time, in milliseconds.
pub const VIDEO_DEADLINE_MS: u64 = 800;
/// The least time between two keyframe requests for one stream. While they go on
/// it doubles each time, up to [`KEYFRAME_WANTED_MAX_INTERVAL_MS`]: on a line that
/// is full a keyframe each second would keep it so.
pub const KEYFRAME_WANTED_MIN_INTERVAL_MS: u64 = 1_000;
/// The longest that a request waits for the one before.
pub const KEYFRAME_WANTED_MAX_INTERVAL_MS: u64 = 4_000;
/// Streams one node publishes at once: three tracks and a share.
pub const MAX_OWN_STREAMS: usize = 4;
/// The media bytes that wait to be sealed, over all streams: past it a frame is
/// refused, for sealing is behind.
pub const MAX_WAITING_BYTES: usize = 2 * MAX_FRAME_BYTES;
/// The most chunks sealed in one go: under a millisecond of work.
pub const SLICE_CHUNKS: usize = 32;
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
    /// The frame is over what one stream's chunks can carry.
    #[error("frame is over {max} bytes")]
    FrameTooLarge {
        /// The most bytes a frame of this kind may be.
        max: usize,
    },
    /// The key has sealed all the chunks it may. The caller asks the host for a
    /// new key. Nothing was sealed.
    #[error("the key is exhausted")]
    EpochExhausted,
    /// Too much waits to be sealed.
    #[error("sealing is behind")]
    Behind,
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
            SendError::Behind => "call_sealing_behind",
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

/// A frame being sealed.
struct Sealing {
    frame: MediaFrame,
    framed: bool,
    budget: usize,
    last: bool,
    count: u16,
    next: u16,
    frame_seq: u32,
    deadline_ms: u64,
}

impl Sealing {
    fn chunks_left(&self) -> u64 {
        u64::from(self.count - self.next)
    }

    /// The media bytes still to seal.
    fn left(&self) -> usize {
        let done = usize::from(self.next) * self.budget.saturating_sub(FRAGMENT_MARKER_LEN);
        self.frame.bytes.len().saturating_sub(done)
    }
}

/// How far a slice brought its frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SliceEnd {
    /// More of the frame waits.
    More,
    /// The frame is sealed whole.
    Whole,
    /// The frame came past its deadline and is dropped.
    Late,
}

/// Some chunks of one frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slice {
    /// The chunks, in order.
    pub units: Vec<SealedUnit>,
    /// The frame is video.
    pub video: bool,
    /// How far this brought it.
    pub end: SliceEnd,
}

/// Every stream id after `s`.
fn after(s: StreamId) -> (Bound<StreamId>, Bound<StreamId>) {
    (Bound::Excluded(s), Bound::Unbounded)
}

/// One chunk, sealed and signed, ready to fan out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedUnit {
    /// The epoch it is sealed at.
    pub epoch: u64,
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
    /// It is the last chunk of its frame: of one picture of one layer, or of a
    /// sound.
    pub last: bool,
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
    /// How long after `fired_at` the next one may be made.
    gap_ms: u64,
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
    /// Frames being sealed, in the order they came, per stream.
    waiting: BTreeMap<StreamId, VecDeque<Sealing>>,
    /// The stream sealed for last.
    turn: Option<StreamId>,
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
        self.waiting.remove(&stream);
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

    /// Cut, seal and sign one frame of `stream` at the base size, whole.
    /// [`Self::begin`] and [`Self::seal_some`] in one, for a frame that is small.
    pub fn push(
        &mut self,
        now_ms: u64,
        stream: StreamId,
        frame: &MediaFrame,
        last: bool,
    ) -> Result<Vec<SealedUnit>, SendError> {
        let mut units = Vec::new();
        if self.begin(now_ms, stream, frame.clone(), last, BASE_FRAME_BUDGET)? {
            while let Some(s) = self.seal_some(now_ms, stream, usize::MAX)? {
                units.extend(s.units);
            }
        }
        Ok(units)
    }

    /// Take one frame of `stream` to seal, in chunks of up to `budget` media
    /// bytes. `last` marks its final chunk as the last of the epoch.
    ///
    /// A frame is refused here when it is too large, when the key could not seal
    /// all of its chunks, or when [`MAX_WAITING_BYTES`] wait already. One already
    /// past its deadline is dropped and counted: `false`. None of these takes a
    /// chunk number.
    pub fn begin(
        &mut self,
        now_ms: u64,
        stream: StreamId,
        frame: MediaFrame,
        last: bool,
        budget: usize,
    ) -> Result<bool, SendError> {
        let waiting: usize = self.waiting.values().flatten().map(Sealing::left).sum();
        let own = self.streams.get(&stream).ok_or(SendError::NoSuchStream)?;
        if !frame.codec.allows(frame.layer) {
            return Err(SendError::LayerInvalid);
        }
        let framed = own.framing == Framing::Fragments && frame.codec != CodecClass::Opaque;
        let max = if framed {
            max_frame_len(budget)
        } else {
            BASE_FRAME_BUDGET
        };
        if frame.bytes.len() > max {
            return Err(SendError::FrameTooLarge { max });
        }
        let count = if framed {
            let per = budget.saturating_sub(FRAGMENT_MARKER_LEN).max(1);
            frame.bytes.len().div_ceil(per).max(1)
        } else {
            1
        };
        let count = u16::try_from(count).map_err(|_| SendError::FrameTooLarge { max })?;
        let deadline_ms = frame
            .capture_ms
            .saturating_add(deadline_after(class_of(frame.codec)));
        if now_ms >= deadline_ms {
            self.skip(stream);
            return Ok(false);
        }
        let mine = self.waiting.get(&stream);
        let ahead: u64 = mine.into_iter().flatten().map(Sealing::chunks_left).sum();
        if own.next_seq + ahead + u64::from(count) > MAX_CHUNKS_PER_KEY {
            return Err(SendError::EpochExhausted);
        }
        if waiting > 0 && waiting + frame.bytes.len() > MAX_WAITING_BYTES {
            return Err(SendError::Behind);
        }
        self.waiting.entry(stream).or_default().push_back(Sealing {
            frame,
            framed,
            budget,
            last,
            count,
            next: 0,
            frame_seq: 0,
            deadline_ms,
        });
        Ok(true)
    }

    /// A frame of `stream` was too late to send.
    fn skip(&mut self, stream: StreamId) {
        self.bump("call_unit_stale");
        if let Some(st) = self.stats.get_mut(&stream) {
            st.skipped += 1;
        }
    }

    /// The stream whose turn it is to have its next chunks sealed, if any waits.
    /// They take turns.
    pub fn next_waiting(&mut self) -> Option<StreamId> {
        let next = self
            .turn
            .and_then(|t| self.waiting.range(after(t)).next())
            .or_else(|| self.waiting.iter().next())
            .map(|(s, _)| *s);
        self.turn = next;
        next
    }

    /// Whether a frame waits to be sealed.
    pub fn is_waiting(&self) -> bool {
        !self.waiting.is_empty()
    }

    /// Whether a frame of `stream` does.
    pub fn has_waiting(&self, stream: StreamId) -> bool {
        self.waiting.contains_key(&stream)
    }

    /// Drop what waits of `stream`. Whether anything did.
    pub fn drop_waiting(&mut self, stream: StreamId) -> bool {
        self.waiting.remove(&stream).is_some()
    }

    /// Seal and sign the next chunks of `stream`'s first waiting frame, at most
    /// `most` media bytes of them and at least one chunk. `None` when none waits.
    ///
    /// A frame that comes past its deadline half way is dropped there: whoever has
    /// the chunks before it would show it too late.
    pub fn seal_some(
        &mut self,
        now_ms: u64,
        stream: StreamId,
        most: usize,
    ) -> Result<Option<Slice>, SendError> {
        let Some(mut s) = self.waiting.get_mut(&stream).and_then(VecDeque::pop_front) else {
            self.waiting.remove(&stream);
            return Ok(None);
        };
        let video = class_of(s.frame.codec) == Class::Video;
        let slice = |units, end| Slice { units, video, end };
        if now_ms >= s.deadline_ms {
            self.settle(stream);
            self.skip(stream);
            return Ok(Some(slice(Vec::new(), SliceEnd::Late)));
        }
        let units = match self.seal_next(stream, &mut s, most) {
            Ok(units) => units,
            Err(e) => {
                self.settle(stream);
                return Err(e);
            }
        };
        let end = if s.next < s.count {
            if let Some(q) = self.waiting.get_mut(&stream) {
                q.push_front(s);
            }
            SliceEnd::More
        } else {
            self.settle(stream);
            if let Some(st) = self.stats.get_mut(&stream) {
                st.note_sent(
                    units.last().map_or(0, |u| u.epoch),
                    u64::from(s.count),
                    &s.frame,
                );
            }
            SliceEnd::Whole
        };
        Ok(Some(slice(units, end)))
    }

    /// Forget `stream`'s queue once it is empty.
    fn settle(&mut self, stream: StreamId) {
        if self.waiting.get(&stream).is_some_and(VecDeque::is_empty) {
            self.waiting.remove(&stream);
        }
    }

    fn seal_next(
        &mut self,
        stream: StreamId,
        s: &mut Sealing,
        most: usize,
    ) -> Result<Vec<SealedUnit>, SendError> {
        let own = self
            .streams
            .get_mut(&stream)
            .ok_or(SendError::NoSuchStream)?;
        if s.next == 0 && s.framed {
            // The frame's number is taken as its first chunk is.
            let key = (s.frame.codec, s.frame.layer);
            s.frame_seq = own.frame_seqs.get(&key).copied().unwrap_or(0);
            if own.frame_seqs.len() < MAX_FRAME_SEQ_KEYS || own.frame_seqs.contains_key(&key) {
                own.frame_seqs.insert(key, s.frame_seq.wrapping_add(1));
            }
        }
        let class = class_of(s.frame.codec);
        let (mut units, mut bytes) = (Vec::new(), 0);
        while s.next < s.count && (units.is_empty() || (bytes < most && units.len() < SLICE_CHUNKS))
        {
            let cut;
            let piece = if s.framed {
                cut = fragment::piece(&s.frame.bytes, s.budget, s.frame_seq, s.next, s.count)
                    .ok_or(SendError::FrameTooLarge {
                        max: MAX_FRAME_BYTES,
                    })?;
                &cut
            } else {
                &s.frame.bytes
            };
            let seq = own.next_seq;
            let header = ChunkHeader {
                stream,
                epoch: own.epoch,
                seq,
                codec: s.frame.codec,
                layer: s.frame.layer,
            };
            let last = s.last && s.next + 1 == s.count;
            let ct = seal_inner(&own.dek, stream, own.epoch, seq, last, piece)
                .map_err(SendError::Seal)?;
            let trailer = own
                .signer
                .sign(&header, s.frame.capture_ms, &ct)
                .map_err(SendError::Auth)?;
            let mut head = [0u8; HEADER_LEN];
            write_header(&header, &mut head);
            let mut whole = Vec::with_capacity(HEADER_LEN + ct.len() + trailer.len());
            whole.extend_from_slice(&head);
            whole.extend_from_slice(&ct);
            whole.extend_from_slice(&trailer);
            own.next_seq += 1;
            s.next += 1;
            bytes += piece.len();
            units.push(SealedUnit {
                epoch: own.epoch,
                seq,
                codec: s.frame.codec,
                layer: s.frame.layer,
                class,
                deadline_ms: s.deadline_ms,
                bytes: Arc::from(whole),
                last: s.next == s.count,
            });
        }
        Ok(units)
    }

    /// Offer `unit` to the pacer once per child link whose layer cap admits it.
    /// A unit past its deadline is dropped and counted, never offered.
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
                picture: None,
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
        let since = k.fired_at.map(|at| now_ms.saturating_sub(at));
        if k.owed && since.is_none_or(|s| s >= k.gap_ms) {
            k.owed = false;
            k.fired_at = Some(now_ms);
            // Two in a row are close together: it goes on.
            k.gap_ms = match since {
                Some(s) if s < 2 * KEYFRAME_WANTED_MAX_INTERVAL_MS => {
                    (2 * k.gap_ms).min(KEYFRAME_WANTED_MAX_INTERVAL_MS)
                }
                _ => KEYFRAME_WANTED_MIN_INTERVAL_MS,
            };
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
