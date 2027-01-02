//! The receive pipeline: typed stages from a datagram to media for the host, and
//! forwarding for a relay.
//!
//! ```text
//! stage 1  link seq order filter, then the hop seal opened      -> inner || trailer
//! stage 2  parse_chunk                                          -> ChunkRef
//! stage 3  the bound key of (stream, epoch), in memory          -> Bound
//!          who may send it: the publisher, or the parent we chose
//! stage 4  the trailer verified under the bound chunk key       -> Authentic
//!          -- relay branch: forward `header || inner || trailer` to the
//!             children, re-sealed per hop by the caller; never decrypted
//! stage 5  the inner seal opened with the publisher's key       -> media
//!          reorder window, then frame reassembly                -> Deliver
//! ```
//!
//! **Nothing here waits.** Every stage is synchronous and bounded, every table
//! has a bound and every drop has a name (`Receive.LoopNeverBlocks`). A chunk
//! whose binding has not arrived is dropped and counted `av_chunk_unbound`; it is
//! not held, because the publisher re-announces its binding and the chunks behind
//! it are already coming. A chunk whose key is not held is a wait, not a refusal:
//! dropped and counted `call_key_not_held`.
//!
//! **A relay never holds a stream key.** It verifies the trailer with the bound
//! chunk key, forwards the same inner bytes and trailer, and the caller re-seals
//! only the hop layer. Nothing unverified is forwarded
//! (`EnvelopeCost.NoUnverifiedForward`), and nothing stale is forwarded either
//! (`AgeFloor.NeverForwardStale`).
//!
//! **Revocation.** A member the roster drops loses its bindings at once
//! ([`Bindings::drop_member`]), so its chunks are unbound from then on
//! (`Receive.NoDeliveryPastRevocation`).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;

use super::auth::{Bindings, Framing};
use super::fragment::{FrameRefusal, Reassemblers};
use super::inner::{open_hop, open_hop_at, HopGap, HopKey, LINK_ID_LEN};
use super::keys::{open_chunk, CallKeys};
use super::parts::{self, Datagram, Heard};
use super::port::LinkId;
use super::send::{class_of, deadline_after};
use super::types::{Class, CodecClass, LayerPolicy, MemberIx, ReceivedFrame, StreamId};
use super::wire::{parse_chunk, ChunkHeader, WireError, HEADER_LEN};
use crate::store_port::PeerRef;

/// Links a call receives on.
pub const MAX_LINKS: usize = 64;
/// Streams a call routes: every stream it may hold a binding of.
pub const MAX_ROUTES: usize = super::auth::MAX_STREAMS;
/// Children one stream forwards to: at most every link.
pub const MAX_CHILDREN: usize = MAX_LINKS;
/// Member names the call can resolve.
pub const MAX_PEERS: usize = 256;
/// Frames waiting for the host. When the host is behind the oldest is dropped.
pub const FRAMES_OUT: usize = 512;
/// Chunks one stream's reorder window holds: what comes at 8 a millisecond while
/// one that was lost is asked for and comes again.
pub const MAX_BUFFER_PER_STREAM: usize = 2_048;
/// Media bytes the windows of all streams hold.
pub const MAX_BUFFER_BYTES: usize = 32 << 20;
/// Windows held: one for each kind of each stream.
pub const MAX_STREAM_WINDOWS: usize = 2 * MAX_ROUTES;
/// Age floors held, one per `(stream, epoch)`.
pub const MAX_FLOORS: usize = 2 * MAX_ROUTES;
/// An age floor is the least delay of the last one to two of these. A clock
/// that runs off, or a line that has become slower, is in it soon.
pub const FLOOR_WINDOW_MS: u64 = 10_000;
/// Where more than half of what came of a stream in this time was late, its line
/// has become slower, and the floor goes up to where they are.
pub const FLOOR_LATE_MS: u64 = 1_000;
/// Where more than one in so many chunks of [`FLOOR_LATE_MS`] is late, it is the line and
/// not the chunk.
pub const FLOOR_LATE_SHARE: u32 = 5;
/// How long all chunks are quicker than the floor before it goes down to them.
pub const FLOOR_QUICK_MS: u64 = 200;
/// Count: a stream's floor went up, for its line has become slower.
pub const TOKEN_FLOOR_RAISED: &str = "call_age_floor_raised";
/// Count: a datagram that was lost came again after it was asked for.
pub const TOKEN_REPAIRED: &str = "call_datagram_repaired";
/// The reorder window's floor, in milliseconds.
pub const REORDER_WINDOW_MIN_MS: u64 = 40;
/// The reorder window's ceiling, in milliseconds.
pub const REORDER_WINDOW_MAX_MS: u64 = 400;
/// How long a sound waits for one before it that was lost, in milliseconds: three of
/// them.
pub const SOUND_WAITS_MS: u64 = 60;
/// The relay-versus-direct gap the window assumes before it has measured one.
pub const REORDER_GAP_PRIOR_MS: u64 = 50;

/// The round trip of a link before one is measured.
const RTT_PRIOR_MS: u64 = 30;

const DATAGRAM_SERIAL_HALF: u32 = 0x8000_0000;

// ------------------------------------------------------------ reorder window

/// What the reorder window counted.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ReorderCounts {
    /// Chunks released in order.
    pub released: u64,
    /// Chunks skipped: still missing at their deadline. Counted where all of a stream
    /// is put in one order, which is with an older node.
    pub skipped: u64,
    /// Second copies dropped.
    pub duplicates: u64,
    /// Copies that arrived after their slot was released or skipped.
    pub late: u64,
}

struct StreamWindow {
    next: Option<(u64, u64)>,
    /// Nothing released yet: a gap before the first release is the prefix this
    /// node joined after, waited for like any gap and not counted as a skip.
    started: bool,
    buf: BTreeMap<(u64, u64), (u64, ReceivedFrame, bool)>,
    released_at: VecDeque<((u64, u64), u64)>,
    gap_ewma_ms: u64,
    /// A chunk came twice: on two legs, and the slower one may still bring what is
    /// missing.
    two_legs: bool,
    /// The link the stream was last heard on, and what can still come on it.
    link: LinkId,
    due: Due,
    /// Never wait longer than this for what is lost.
    most_ms: u64,
}

/// Whose order a window keeps.
///
/// Sound and picture of one stream share its numbers, and at the sender the sound goes
/// ahead of the picture. In one order each sound would wait for the pictures it has
/// overtaken, and for those that were thrown away as too old: 320 ms, on every line
/// that was full for a moment (CIRISServer#1130). Within its own kind nothing
/// overtakes anything, so each kind is put in order by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    /// All of the stream: its link says nothing of what can still come, and a number
    /// that is missing here may be the other kind's.
    All,
    /// The sound.
    Sound,
    /// The rest.
    Picture,
}

/// What may still come of a stream's missing chunks on the link it is heard on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Due {
    /// The link says nothing of it: an older node's.
    #[default]
    Unsaid,
    /// Every datagram of the link has come. What is missing of the chunk's own kind
    /// was numbered and never sent, and waiting does not bring it.
    Nothing,
    /// Datagrams are missing, and may take this long to come again (ms).
    Within(u64),
}

impl StreamWindow {
    fn new(kind: Kind) -> Self {
        Self {
            most_ms: match kind {
                Kind::Sound => SOUND_WAITS_MS,
                Kind::All | Kind::Picture => REORDER_WINDOW_MAX_MS,
            },
            next: None,
            started: false,
            buf: BTreeMap::new(),
            released_at: VecDeque::new(),
            gap_ewma_ms: REORDER_GAP_PRIOR_MS,
            two_legs: false,
            link: LinkId(0),
            due: Due::default(),
        }
    }

    fn window(&self) -> u64 {
        let legs = (self.gap_ewma_ms * 2).clamp(REORDER_WINDOW_MIN_MS, REORDER_WINDOW_MAX_MS);
        match (self.due, self.two_legs) {
            (Due::Unsaid, _) | (Due::Nothing, true) => legs,
            (Due::Nothing, false) => 0,
            (Due::Within(ms), true) => ms.min(self.most_ms).max(legs),
            (Due::Within(ms), false) => ms.min(self.most_ms).max(REORDER_WINDOW_MIN_MS),
        }
    }

    /// Fast attack, slow decay, as a jitter buffer: a slower second leg widens
    /// the window before its next copies come due.
    fn observe_gap(&mut self, gap: u64) {
        self.two_legs = true;
        self.gap_ewma_ms = if gap > self.gap_ewma_ms {
            (self.gap_ewma_ms + gap * 3) / 4
        } else {
            (self.gap_ewma_ms * 3 + gap) / 4
        };
    }
}

/// A frame released by the window, with whether its stream is framed.
pub type Released = (ReceivedFrame, bool);

/// The per-stream reorder window over the two-leg dedupe.
///
/// Each stream releases in `(epoch, chunk_seq)` order. A copy of a chunk already
/// buffered or released is a duplicate (the two-leg overlap) and feeds the
/// measured gap between a chunk's copies; the window is twice that gap, clamped
/// to 40..=400 ms. When the next chunk is missing the window waits for it until
/// the earliest buffered chunk is a window old, then skips it and counts the
/// skip: it never waits out loss. Memory is bounded by what arrives inside one
/// window, and by [`MAX_BUFFER_PER_STREAM`] and [`MAX_STREAM_WINDOWS`].
#[derive(Default)]
pub struct ReorderWindow {
    streams: HashMap<(StreamId, Kind), StreamWindow>,
    /// Media bytes held, over all streams.
    bytes: usize,
    counts: ReorderCounts,
    /// The same counters, per stream, kept after the stream's window is
    /// forgotten so a short stream is still read (the caller prunes).
    per_stream: HashMap<StreamId, ReorderCounts>,
}

/// Streams whose reorder counters are kept.
pub const MAX_STREAM_COUNTS: usize = 128;

/// Count one thing for the whole call and for `stream`.
fn tally(
    all: &mut ReorderCounts,
    per: &mut HashMap<StreamId, ReorderCounts>,
    stream: StreamId,
    f: impl Fn(&mut ReorderCounts),
) {
    f(all);
    if per.contains_key(&stream) || per.len() < MAX_STREAM_COUNTS {
        f(per.entry(stream).or_default());
    }
}

impl ReorderWindow {
    /// An empty window.
    pub fn new() -> Self {
        Self::default()
    }

    /// The counters so far.
    pub fn counts(&self) -> ReorderCounts {
        self.counts
    }

    /// What the window counted for `stream`.
    pub fn stream_counts(&self, stream: StreamId) -> ReorderCounts {
        self.per_stream.get(&stream).copied().unwrap_or_default()
    }

    /// Forget the counters kept for `stream`.
    pub fn drop_counts(&mut self, stream: StreamId) {
        self.per_stream.remove(&stream);
    }

    /// `stream`'s current window, in milliseconds.
    pub fn window_for(&self, stream: StreamId) -> u64 {
        let kinds = [Kind::All, Kind::Sound, Kind::Picture];
        let of = kinds.iter().filter_map(|k| self.streams.get(&(stream, *k)));
        of.map(StreamWindow::window)
            .max()
            .unwrap_or(REORDER_GAP_PRIOR_MS * 2)
    }

    /// Streams held.
    pub fn streams(&self) -> usize {
        self.streams.len()
    }

    /// Take one opened frame that arrived at `now_ms`. Returns what is now
    /// releasable, in order, and a named drop if the frame itself was dropped.
    pub fn push(
        &mut self,
        frame: ReceivedFrame,
        framed: bool,
        (link, due): (LinkId, Due),
        now_ms: u64,
    ) -> (Vec<Released>, Option<&'static str>) {
        let key = (frame.epoch, frame.chunk_seq);
        let stream = frame.stream;
        let kind = match (due, frame.codec) {
            (Due::Unsaid, _) => Kind::All,
            (_, CodecClass::Opaque) => Kind::Sound,
            _ => Kind::Picture,
        };
        let of = (stream, kind);
        if !self.streams.contains_key(&of) && self.streams.len() >= MAX_STREAM_WINDOWS {
            return (Vec::new(), Some("call_reorder_streams_full"));
        }
        let w = self
            .streams
            .entry(of)
            .or_insert_with(|| StreamWindow::new(kind));
        // A stream starts at chunk 0 of the epoch it is first heard in: chunk
        // numbers are epoch-local, so a first copy at `k > 0` waits a window for
        // `0..k` (still on a slower leg), then skips past them.
        (w.link, w.due) = (link, due);
        let next = *w.next.get_or_insert((key.0, 0));
        if key < next {
            match w.released_at.iter().find(|(k, _)| *k == key) {
                Some((_, first)) => {
                    let gap = now_ms.saturating_sub(*first);
                    w.observe_gap(gap);
                    tally(&mut self.counts, &mut self.per_stream, stream, |c| {
                        c.duplicates += 1;
                    });
                }
                None => tally(&mut self.counts, &mut self.per_stream, stream, |c| {
                    c.late += 1;
                }),
            }
            return (Vec::new(), None);
        }
        if let Some((first, _, _)) = w.buf.get(&key) {
            let gap = now_ms.saturating_sub(*first);
            w.observe_gap(gap);
            tally(&mut self.counts, &mut self.per_stream, stream, |c| {
                c.duplicates += 1;
            });
            return (Vec::new(), None);
        }
        let full = w.buf.len() >= MAX_BUFFER_PER_STREAM
            || self.bytes + frame.bytes.len() > MAX_BUFFER_BYTES;
        // The one the window waits for is let in: it empties it.
        if full && key != next {
            return (Vec::new(), Some("call_reorder_overflow"));
        }
        self.bytes += frame.bytes.len();
        w.buf.insert(key, (now_ms, frame, framed));
        (self.drain(of, now_ms), None)
    }

    /// Release what is in order for `stream`, and skip a missing chunk whose
    /// deadline passed.
    fn drain(&mut self, of: (StreamId, Kind), now_ms: u64) -> Vec<Released> {
        let mut out = Vec::new();
        let (stream, kind) = of;
        let Some(w) = self.streams.get_mut(&of) else {
            return out;
        };
        while let Some(next) = w.next {
            let Some((&head, &(first_seen, _, _))) = w.buf.iter().next() else {
                break;
            };
            if head != next {
                // The next chunk is missing: wait for it, up to the window.
                if now_ms.saturating_sub(first_seen) < w.window() {
                    break;
                }
                let skipped = if head.0 == next.0 {
                    head.1.saturating_sub(next.1)
                } else {
                    1
                };
                // Of one kind alone the numbers between are the other's too.
                if w.started && kind == Kind::All {
                    tally(&mut self.counts, &mut self.per_stream, stream, |c| {
                        c.skipped += skipped;
                    });
                }
                w.next = Some(head);
                continue;
            }
            if let Some((seen, frame, framed)) = w.buf.remove(&head) {
                self.bytes = self.bytes.saturating_sub(frame.bytes.len());
                w.started = true;
                w.released_at.push_back((head, seen));
                if w.released_at.len() > 512 {
                    w.released_at.pop_front();
                }
                tally(&mut self.counts, &mut self.per_stream, stream, |c| {
                    c.released += 1;
                });
                out.push((frame, framed));
            }
            w.next = Some((head.0, head.1 + 1));
        }
        out
    }

    /// Ask again what can still come of each stream, on the link it is heard on.
    pub fn ask_due(&mut self, due: impl Fn(LinkId) -> Due) {
        for w in self.streams.values_mut() {
            w.due = due(w.link);
        }
    }

    /// Release everything whose deadline passed by `now_ms`, every stream.
    pub fn tick(&mut self, now_ms: u64) -> Vec<Released> {
        let streams: Vec<(StreamId, Kind)> = self.streams.keys().copied().collect();
        let mut out = Vec::new();
        for s in streams {
            out.extend(self.drain(s, now_ms));
        }
        out
    }

    /// The earliest time a buffered gap times out, if any.
    pub fn next_deadline(&self) -> Option<u64> {
        self.streams
            .values()
            .filter_map(|w| {
                let (&head, &(first_seen, _, _)) = w.buf.iter().next()?;
                (Some(head) != w.next).then(|| first_seen + w.window())
            })
            .min()
    }

    /// Forget `stream`.
    pub fn forget(&mut self, stream: StreamId) {
        for kind in [Kind::All, Kind::Sound, Kind::Picture] {
            if let Some(w) = self.streams.remove(&(stream, kind)) {
                let held: usize = w.buf.values().map(|(_, f, _)| f.bytes.len()).sum();
                self.bytes = self.bytes.saturating_sub(held);
            }
        }
    }
}

// ----------------------------------------------------------- the host's queue

/// The frames waiting for the host, bounded. When the host is behind the oldest
/// is dropped and counted; the call never waits for it.
#[derive(Default)]
pub struct FrameQueue {
    q: VecDeque<ReceivedFrame>,
    dropped: u64,
}

impl FrameQueue {
    /// An empty queue.
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue `frame`. Returns whether the oldest was dropped to make room.
    pub fn push(&mut self, frame: ReceivedFrame) -> bool {
        let full = self.q.len() >= FRAMES_OUT;
        if full {
            self.q.pop_front();
            self.dropped += 1;
        }
        self.q.push_back(frame);
        full
    }

    /// The oldest waiting frame.
    pub fn pop(&mut self) -> Option<ReceivedFrame> {
        self.q.pop_front()
    }

    /// Frames waiting.
    pub fn len(&self) -> usize {
        self.q.len()
    }

    /// Whether none wait.
    pub fn is_empty(&self) -> bool {
        self.q.is_empty()
    }

    /// Frames dropped because the host was behind.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

// ------------------------------------------------------------ the stage

/// What the stage hands to its caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecvOut {
    /// A verified chunk to send on to children: `header || inner || trailer`,
    /// still sealed under the stream key. The caller re-seals the hop layer per
    /// link and paces it.
    Forward {
        /// The child links whose layer cap admits it.
        to: Vec<LinkId>,
        /// The unit's bytes, shared.
        bytes: Arc<[u8]>,
        /// Its pacing class.
        class: Class,
        /// Past this, on the source clock, it is never sent.
        deadline_ms: u64,
    },
    /// A frame for the host.
    Deliver(ReceivedFrame),
    /// A chunk whose trailer verified, handed to the caller that decides where
    /// it goes on (the relay tree). Emitted only when
    /// [`ReceiveStage::set_emit_verified`] is on, before the age check.
    Verified {
        /// The link's attributed member that carried it.
        from: MemberIx,
        /// The stream.
        stream: StreamId,
        /// Its epoch.
        epoch: u64,
        /// Its number.
        seq: u64,
        /// Its layer class.
        codec: CodecClass,
        /// Its layer.
        layer: super::types::Layer,
        /// The publisher's signed source time.
        source_ms: u64,
        /// `header || inner || trailer`, shared.
        bytes: Arc<[u8]>,
        /// Its pacing class.
        class: Class,
        /// Past this, on the source clock, it is never sent.
        deadline_ms: u64,
        /// Datagrams the link lost just before it.
        hop_lost: u64,
        /// It came as a chunk of a picture's stream ([`super::picture`]): whether
        /// it is the picture's last. `None`: it came as a datagram.
        picture: Option<bool>,
    },
    /// A picture of this stream is missing that others are made from: only a
    /// keyframe helps.
    PictureMissing {
        /// The stream.
        stream: StreamId,
    },
    /// Datagrams that did not come on `link`: ask its far end with `bytes`.
    Ask {
        /// The link.
        link: LinkId,
        /// The datagram to send.
        bytes: Vec<u8>,
    },
    /// Say to the far end of `link` what came, with `bytes`.
    Report {
        /// The link.
        link: LinkId,
        /// The datagram to send.
        bytes: Vec<u8>,
    },
    /// The far end of `link` says what came of what this node sent.
    Reported {
        /// The link.
        link: LinkId,
        /// What it says.
        report: parts::Report,
    },
    /// The far end of `link` asks for these datagrams of this node's again.
    Asked {
        /// The link.
        link: LinkId,
        /// Their numbers.
        seqs: Vec<u32>,
    },
}

/// Streams whose arrival baseline one link keeps for its jitter.
const JITTER_BASELINES: usize = 8;

/// What one receiving link counted. Read once a second, never per chunk.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct LinkRxStats {
    /// Datagrams whose hop seal opened.
    pub opened: u64,
    /// Plaintext payload bytes of those datagrams (the chunk, before the hop
    /// seal's tag).
    pub bytes: u64,
    /// Datagrams the link lost: gaps in its sequence numbers.
    pub lost: u64,
    /// Datagrams at or behind the newest, refused as replays.
    pub replayed: u64,
    /// RFC 3550 interarrival jitter against the publishers' signed source
    /// time, in milliseconds, once two chunks of one stream arrived.
    pub jitter_ms: Option<f64>,
    /// The reorder window of the stream last heard on it, in milliseconds.
    pub reorder_window_ms: u64,
    /// The layer class byte of the chunk last heard on it.
    pub codec: Option<u8>,
    /// The stream last heard on it.
    pub stream: Option<StreamId>,
}

/// One link this call receives on.
pub struct LinkRx {
    /// The link's attributed peer.
    pub peer: MemberIx,
    stats: Box<LinkRxStats>,
    /// `(stream, arrival_ms, source_ms)` of the last chunk of each stream, for
    /// the jitter.
    baselines: Vec<(StreamId, u64, u64)>,
    hop: HopKey,
    link_id: [u8; LINK_ID_LEN],
    next_seq: u64,
    gap: HopGap,
    highest: Option<u32>,
    /// The key of the phase before a promotion, tried when the current one does
    /// not open a datagram (chunks in flight across the promotion).
    previous: Option<HopKey>,
    /// Divided media, and what of it did not come.
    heard: Box<Heard>,
    /// The far end sends divided media, so it can be asked for what was lost.
    divided: bool,
    rtt_ms: u64,
    /// Lost for good and not yet said with a chunk.
    lost_unsaid: u64,
}

impl LinkRx {
    /// A receiving link with its hop key for the open direction.
    pub fn new(peer: MemberIx, hop: HopKey, link_id: [u8; LINK_ID_LEN]) -> Self {
        Self {
            peer,
            stats: Box::default(),
            baselines: Vec::new(),
            hop,
            link_id,
            next_seq: 0,
            gap: HopGap::default(),
            highest: None,
            previous: None,
            heard: Box::default(),
            divided: false,
            rtt_ms: RTT_PRIOR_MS,
            lost_unsaid: 0,
        }
    }

    /// What can still come on this link.
    fn due(&self) -> Due {
        if !self.divided {
            Due::Unsaid
        } else if self.heard.any_missing() {
            Due::Within(self.heard.repair_ms(self.rtt_ms))
        } else {
            Due::Nothing
        }
    }

    /// The same link, also trying `previous` when the current key fails.
    #[must_use]
    pub fn with_previous(mut self, previous: Option<HopKey>) -> Self {
        self.previous = previous;
        self
    }

    /// The counter the next datagram is expected at.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// What this link counted.
    pub fn stats(&self) -> &LinkRxStats {
        &self.stats
    }

    /// RFC 3550 section 6.4.1 on one verified chunk: `D` is the change in
    /// arrival spacing against the change in the publisher's source spacing,
    /// and the jitter moves 1/16 of the way to `|D|`. A stream's first chunk
    /// only sets its baseline.
    #[allow(clippy::cast_precision_loss)]
    fn note_arrival(&mut self, stream: StreamId, arrival_ms: u64, source_ms: u64) {
        let Some(base) = self.baselines.iter_mut().find(|b| b.0 == stream) else {
            if self.baselines.len() >= JITTER_BASELINES {
                self.baselines.remove(0);
            }
            self.baselines.push((stream, arrival_ms, source_ms));
            return;
        };
        let arrive = arrival_ms as f64 - base.1 as f64;
        let source = source_ms as f64 - base.2 as f64;
        let d = (arrive - source).abs();
        let j = self.stats.jitter_ms.unwrap_or(0.0);
        self.stats.jitter_ms = Some(j + (d - j) / 16.0);
        base.1 = arrival_ms;
        base.2 = source_ms;
    }

    /// The link's key phase changed.
    pub fn rekey(&mut self, hop: HopKey, next_seq: u64) {
        self.hop = hop;
        self.next_seq = next_seq;
        self.gap.resolved();
    }
}

/// A child a stream is forwarded to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Child {
    /// The link.
    pub link: LinkId,
    /// What the child asked for.
    pub policy: LayerPolicy,
}

/// What this node does with one stream.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Route {
    /// The parents this node subscribed to (the primary and the warm standby):
    /// the peers other than the publisher that may send the stream's chunks.
    pub parents: Vec<MemberIx>,
    /// Open the chunks and hand them to the host.
    pub deliver: bool,
    /// Children to forward to.
    pub children: Vec<Child>,
}

/// The least delay a stream had of late: arrival less capture, so a clock that
/// is off between two hosts is in it, and not in a chunk's age.
#[derive(Debug, Clone, Copy)]
struct AgeFloor {
    /// The least of this window and of the one before.
    now: i64,
    before: i64,
    since_ms: u64,
    /// The last chunk's delay.
    last: i64,
    /// Since a late chunk came: how the chunks were after it.
    late: Option<Late>,
    /// Since when every chunk has been quicker than the floor, and the most delay among
    /// them.
    quick: Option<(u64, i64)>,
}

#[derive(Debug, Clone, Copy)]
struct Late {
    since_ms: u64,
    /// The least delay of a late one.
    least: i64,
    /// How many were late, of how many.
    count: u32,
    of: u32,
}

impl AgeFloor {
    const fn new(raw: i64, now_ms: u64) -> Self {
        Self {
            now: raw,
            before: raw,
            since_ms: now_ms,
            last: raw,
            late: None,
            quick: None,
        }
    }

    /// Note a chunk's delay. Its age over the floor, and whether the floor went
    /// up for it: a line that is slower from one moment on made most chunks
    /// late, and the call was silent for as long as it stayed so
    /// (CIRISEdge#1244). It goes up where more than one in [`FLOOR_LATE_SHARE`] of
    /// a second's chunks was late, and not only where all were: over two full lines
    /// now and then one came in time, the floor stayed, and 6 of 150 were heard
    /// (#1271). Where it took more than half, up to half of a voice was thrown away
    /// for as long as the line stayed so.
    ///
    /// It goes down where all were quicker for a while. One chunk among others
    /// moves nothing, late or quick, nor does one whose stamp is ahead (R27,
    /// `AgeFloor.tla`).
    fn note(&mut self, raw: i64, now_ms: u64, budget: i64) -> (i64, bool) {
        let seen = raw.max(std::mem::replace(&mut self.last, raw));
        let windows = now_ms.saturating_sub(self.since_ms) / FLOOR_WINDOW_MS;
        if windows > 0 {
            // A new window starts no lower than the floor is: what is quicker has to show
            // that it stays so, here as anywhere.
            let first = seen.max(self.now.min(self.before));
            self.before = if windows == 1 { self.now } else { first };
            self.now = first;
            self.since_ms = now_ms;
        }
        if raw < self.now.min(self.before) {
            let (since, most) = self.quick.unwrap_or((now_ms, raw));
            let most = most.max(raw);
            self.quick = Some((since, most));
            if now_ms.saturating_sub(since) >= FLOOR_QUICK_MS {
                self.now = most;
                self.quick = None;
            }
        } else {
            self.now = self.now.min(seen);
            self.quick = None;
        }
        let age = raw.saturating_sub(self.now.min(self.before)).max(0);
        if age > budget && self.late.is_none() {
            self.late = Some(Late {
                since_ms: now_ms,
                least: raw,
                count: 0,
                of: 0,
            });
        }
        let Some(l) = &mut self.late else {
            return (age, false);
        };
        l.of += 1;
        if age > budget {
            l.count += 1;
            l.least = l.least.min(raw);
        }
        if now_ms.saturating_sub(l.since_ms) < FLOOR_LATE_MS {
            return (age, false);
        }
        let (least, many_late) = (l.least, l.count * FLOOR_LATE_SHARE > l.of);
        self.late = None;
        if !many_late {
            return (age, false);
        }
        *self = Self::new(least, now_ms);
        (raw.saturating_sub(least).max(0), true)
    }
}

/// The receiving side of one call.
pub struct ReceiveStage {
    links: HashMap<LinkId, LinkRx>,
    routes: HashMap<StreamId, Route>,
    peers: HashMap<MemberIx, PeerRef>,
    floors: HashMap<(StreamId, u64), AgeFloor>,
    floor_order: VecDeque<(StreamId, u64)>,
    reorder: ReorderWindow,
    reassemblers: Reassemblers,
    counts: BTreeMap<&'static str, u64>,
    emit_verified: bool,
    rx_streams: HashMap<StreamId, RxStreamStat>,
}

/// What the call heard of one received stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RxStreamStat {
    /// Chunks opened and handed to the reorder window.
    pub chunks: u64,
    /// Media payload bytes of those chunks.
    pub bytes: u64,
    /// Frames the reassembly delivered.
    pub frames: u64,
    /// Frames dropped whole because a fragment never came.
    pub frames_incomplete: u64,
    /// The layer class of the last chunk.
    pub codec: CodecClass,
    /// The highest layer cell heard.
    pub top_layer: super::types::Layer,
    /// The epoch of the last chunk.
    pub epoch: u64,
    /// The link the last chunk arrived on.
    pub link: LinkId,
    /// When the first chunk arrived, on the call clock.
    pub since_ms: u64,
    /// The publisher's source time of the first and the last delivered frame.
    pub frame_source_ms: Option<(u64, u64)>,
    /// When the stream ended, on the call clock.
    pub ended_at_ms: Option<u64>,
    /// The signed end left chunks that never all arrived.
    pub truncated: bool,
    /// The number the next picture of the base layer has.
    next_base: Option<u32>,
}

impl RxStreamStat {
    fn note_frame(&mut self, source_ms: u64) {
        self.frames += 1;
        self.frame_source_ms = Some(match self.frame_source_ms {
            None => (source_ms, source_ms),
            Some((first, last)) => (first.min(source_ms), last.max(source_ms)),
        });
    }

    /// Frames per second times 100, read off the publisher's source time and
    /// never off arrival, once there are two frames.
    pub fn fps_x100(&self) -> u32 {
        let Some((first, last)) = self.frame_source_ms else {
            return 0;
        };
        let span = last.saturating_sub(first);
        if self.frames < 2 || span == 0 {
            return 0;
        }
        let v = (self.frames - 1).saturating_mul(100_000) / span;
        u32::try_from(v).unwrap_or(u32::MAX)
    }
}

/// Everything a datagram needs that the stage does not own.
pub struct Ctx<'a> {
    /// The call's bound-key table.
    pub bindings: &'a mut Bindings,
    /// The call group's keys.
    pub keys: &'a dyn CallKeys,
}

impl Default for ReceiveStage {
    fn default() -> Self {
        Self::new()
    }
}

impl ReceiveStage {
    /// An empty stage.
    pub fn new() -> Self {
        Self {
            links: HashMap::new(),
            routes: HashMap::new(),
            peers: HashMap::new(),
            floors: HashMap::new(),
            floor_order: VecDeque::new(),
            reorder: ReorderWindow::new(),
            reassemblers: Reassemblers::new(),
            counts: BTreeMap::new(),
            emit_verified: false,
            rx_streams: HashMap::new(),
        }
    }

    /// Hand every verified chunk to the caller as [`RecvOut::Verified`].
    pub fn set_emit_verified(&mut self, on: bool) {
        self.emit_verified = on;
    }

    /// The link's key phase changed: a new key for what it opens, the old one
    /// kept for datagrams in flight across the change.
    pub fn rekey_link(&mut self, link: LinkId, hop: HopKey, previous: Option<HopKey>) {
        if let Some(rx) = self.links.get_mut(&link) {
            let next = rx.next_seq;
            rx.rekey(hop, next);
            rx.previous = previous;
        }
    }

    /// Forget everything about member `ix`: its name and its place in routes.
    pub fn forget_member(&mut self, ix: MemberIx) {
        self.peers.remove(&ix);
        for r in self.routes.values_mut() {
            r.parents.retain(|p| *p != ix);
        }
    }

    /// Member indexes moved: links follow their member, a link whose member is
    /// gone is dropped, and the names and parents are forgotten to be set again.
    pub fn remap_members(&mut self, map: &HashMap<MemberIx, MemberIx>) {
        self.links.retain(|_, rx| match map.get(&rx.peer) {
            Some(n) => {
                rx.peer = *n;
                true
            }
            None => false,
        });
        self.peers.clear();
        for r in self.routes.values_mut() {
            r.parents.clear();
        }
    }

    /// How many times a token was counted.
    pub fn count(&self, token: &str) -> u64 {
        self.counts.get(token).copied().unwrap_or(0)
    }

    /// Every counter.
    pub fn counts(&self) -> &BTreeMap<&'static str, u64> {
        &self.counts
    }

    fn bump(&mut self, token: &'static str) {
        *self.counts.entry(token).or_insert(0) += 1;
    }

    /// The reorder window's counters.
    pub fn reorder_counts(&self) -> ReorderCounts {
        self.reorder.counts()
    }

    #[allow(clippy::too_many_arguments)] // one chunk's facts, read once
    fn note_chunk(
        &mut self,
        link: LinkId,
        stream: StreamId,
        codec: CodecClass,
        layer: super::types::Layer,
        epoch: u64,
        now_ms: u64,
        payload: usize,
    ) {
        if !self.rx_streams.contains_key(&stream) && self.rx_streams.len() >= MAX_STREAM_COUNTS {
            self.bump("call_stream_stats_overflow");
            return;
        }
        let st = self.rx_streams.entry(stream).or_insert(RxStreamStat {
            chunks: 0,
            bytes: 0,
            frames: 0,
            frames_incomplete: 0,
            codec,
            top_layer: layer,
            epoch,
            link,
            since_ms: now_ms,
            frame_source_ms: None,
            ended_at_ms: None,
            truncated: false,
            next_base: None,
        });
        st.chunks += 1;
        st.bytes += u64::try_from(payload).unwrap_or(u64::MAX);
        st.codec = codec;
        st.epoch = epoch;
        st.link = link;
        let rank = |l: &super::types::Layer| (l.spatial, l.temporal, l.quality);
        if rank(&layer) > rank(&st.top_layer) {
            st.top_layer = layer;
        }
    }

    /// What was heard of each received stream, kept after it ended until
    /// [`Self::prune_streams`] lets it go.
    pub fn stream_stats(&self) -> impl Iterator<Item = (StreamId, &RxStreamStat)> {
        self.rx_streams.iter().map(|(s, st)| (*s, st))
    }

    /// The reorder counters of `stream`.
    pub fn stream_reorder(&self, stream: StreamId) -> ReorderCounts {
        self.reorder.stream_counts(stream)
    }

    /// `stream` ended at `now_ms`: its counters stay readable until pruned.
    pub fn note_end(&mut self, stream: StreamId, now_ms: u64, truncated: bool) {
        if let Some(st) = self.rx_streams.get_mut(&stream) {
            st.ended_at_ms.get_or_insert(now_ms);
            st.truncated |= truncated;
        }
    }

    /// Forget the counters of streams that ended `keep_ms` or more before
    /// `now_ms`.
    pub fn prune_streams(&mut self, now_ms: u64, keep_ms: u64) {
        let gone: Vec<StreamId> = self
            .rx_streams
            .iter()
            .filter(|(_, st)| {
                st.ended_at_ms
                    .is_some_and(|at| now_ms.saturating_sub(at) >= keep_ms)
            })
            .map(|(s, _)| *s)
            .collect();
        for s in gone {
            self.rx_streams.remove(&s);
            self.reorder.drop_counts(s);
        }
    }

    /// Add a receiving link. Refused (false) when the table is full.
    pub fn add_link(&mut self, link: LinkId, rx: LinkRx) -> bool {
        if !self.links.contains_key(&link) && self.links.len() >= MAX_LINKS {
            return false;
        }
        self.links.insert(link, rx);
        true
    }

    /// Forget a link.
    pub fn remove_link(&mut self, link: LinkId) {
        self.links.remove(&link);
        for r in self.routes.values_mut() {
            r.children.retain(|c| c.link != link);
        }
    }

    /// The link's state, for a witness.
    pub fn link(&self, link: LinkId) -> Option<&LinkRx> {
        self.links.get(&link)
    }

    /// Set what this node does with `stream`. Refused (false) when the table is
    /// full or the route has more children than allowed.
    pub fn set_route(&mut self, stream: StreamId, route: Route) -> bool {
        if route.children.len() > MAX_CHILDREN
            || (!self.routes.contains_key(&stream) && self.routes.len() >= MAX_ROUTES)
        {
            return false;
        }
        self.routes.insert(stream, route);
        true
    }

    /// Forget a stream: its route, its window and its open frames.
    pub fn remove_route(&mut self, stream: StreamId) {
        self.routes.remove(&stream);
        self.reorder.forget(stream);
        for r in self.reassemblers.forget(stream) {
            self.bump(r.token());
        }
    }

    /// Name member `ix`, so a publisher's key can be found by name.
    pub fn set_peer(&mut self, ix: MemberIx, peer: PeerRef) -> bool {
        if !self.peers.contains_key(&ix) && self.peers.len() >= MAX_PEERS {
            return false;
        }
        self.peers.insert(ix, peer);
        true
    }

    /// Frames open in reassembly.
    pub fn open_frames(&self) -> usize {
        self.reassemblers.open()
    }

    /// The round trip of `link` is `ms`.
    pub fn set_rtt(&mut self, link: LinkId, ms: u64) {
        if let Some(rx) = self.links.get_mut(&link) {
            rx.rtt_ms = ms;
        }
    }

    /// The earliest time the reorder window, or a datagram that is missing, needs
    /// a tick.
    pub fn next_deadline(&self) -> Option<u64> {
        let links = self.links.values();
        let due = links.filter_map(|rx| rx.heard.next_due(rx.rtt_ms));
        due.chain(self.reorder.next_deadline()).min()
    }

    /// Ask for what is missing, where it is time to.
    fn ask(&mut self, now_ms: u64, out: &mut Vec<RecvOut>) {
        for (link, rx) in &mut self.links {
            if let Some(bytes) = rx.heard.report(now_ms) {
                out.push(RecvOut::Report { link: *link, bytes });
            }
            if rx.heard.any_missing() {
                let asks = rx.heard.due(now_ms, rx.rtt_ms);
                out.extend(
                    asks.into_iter()
                        .map(|bytes| RecvOut::Ask { link: *link, bytes }),
                );
            }
        }
    }

    /// Release what the reorder window's deadlines now allow, and ask for what is
    /// missing.
    pub fn tick(&mut self, now_ms: u64, out: &mut Vec<RecvOut>) {
        self.ask(now_ms, out);
        let links = &self.links;
        self.reorder
            .ask_due(|l| links.get(&l).map(LinkRx::due).unwrap_or_default());
        let released = self.reorder.tick(now_ms);
        self.finish(released, out);
    }

    fn finish(&mut self, released: Vec<Released>, out: &mut Vec<RecvOut>) {
        for (frame, framed) in released {
            let stream = frame.stream;
            // What lies on the base is made from the pictures of the base.
            let base = framed && frame.layer == super::types::Layer::BASE;
            let done = self.reassemblers.push(frame, framed);
            let mut missing = base && done.refused.contains(&FrameRefusal::Incomplete);
            for r in done.refused {
                if r == FrameRefusal::Incomplete {
                    if let Some(st) = self.rx_streams.get_mut(&stream) {
                        st.frames_incomplete += 1;
                    }
                }
                self.bump(r.token());
            }
            if let (true, Some(f)) = (base, &done.frame) {
                // One of which nothing came at all is a gap in the numbers; and
                // whoever comes in late begins without a keyframe.
                if let Some(st) = self.rx_streams.get_mut(&stream) {
                    let next = st.next_base.unwrap_or(0);
                    missing |= f.frame_seq.is_some_and(|n| n != next);
                    st.next_base = f.frame_seq.map(|n| n.wrapping_add(1));
                }
            }
            if missing {
                out.push(RecvOut::PictureMissing { stream });
            }
            if let Some(f) = done.frame {
                self.bump("call_frames_delivered");
                if let Some(st) = self.rx_streams.get_mut(&f.stream) {
                    st.note_frame(f.source_ms);
                }
                out.push(RecvOut::Deliver(f));
            }
        }
    }

    /// The stage-1 order filter: a datagram at or behind the newest is behind,
    /// its hop counter already spent; a gap before it is frames the consumer
    /// will never see.
    ///
    /// The first datagram this stage hears on a link need not be the link's
    /// first: another call may have used the link before, or the datagrams
    /// before it were lost. The link numbers its datagrams from 0 and each one
    /// spends one hop counter, so its number is how far the counter is ahead.
    /// Those datagrams are no loss of this call and are not counted as one.
    fn order(rx: &mut LinkRx, seq: u32) -> Option<u64> {
        let lost = match rx.highest {
            None => {
                rx.gap.report(u64::from(seq));
                0
            }
            Some(highest) => {
                let ahead = seq.wrapping_sub(highest);
                if ahead == 0 || ahead >= DATAGRAM_SERIAL_HALF {
                    rx.stats.replayed += 1;
                    return None;
                }
                u64::from(ahead - 1)
            }
        };
        rx.highest = Some(seq);
        rx.stats.lost += lost;
        Some(lost)
    }

    /// Take one datagram that arrived on `link` with the link layer's sequence
    /// number `link_seq`. Never waits, never panics, and refuses by name.
    #[allow(clippy::too_many_lines)] // the stages, in order, in one place
    pub fn on_datagram(
        &mut self,
        now_ms: u64,
        link: LinkId,
        link_seq: u32,
        bytes: &[u8],
        ctx: &mut Ctx<'_>,
        out: &mut Vec<RecvOut>,
    ) {
        // Stage 1: the order filter and the hop seal.
        let Some(rx) = self.links.get_mut(&link) else {
            self.bump("call_link_unknown");
            return;
        };
        let peer = rx.peer;
        let whole;
        let (bytes, lost, unit) = if parts::is_ours(bytes) {
            let Some((unit, w)) = self.on_part(now_ms, link, link_seq, bytes, out) else {
                return;
            };
            whole = w;
            let rx = self.links.get_mut(&link);
            let lost = rx.map_or(0, |rx| std::mem::take(&mut rx.lost_unsaid));
            (whole.as_slice(), lost, Some(unit))
        } else {
            let Some(lost) = Self::order(rx, link_seq) else {
                self.bump("av_hop_behind");
                return;
            };
            (bytes, lost, None)
        };
        // Stage 2: the header.
        let chunk = match parse_chunk(bytes) {
            Ok(c) => c,
            Err(e) => {
                self.bump(e.token());
                return;
            }
        };
        let Some(rx) = self.links.get_mut(&link) else {
            return;
        };
        let report = if unit.is_none() {
            rx.gap.report(lost)
        } else {
            0
        };
        let (id, next) = (&rx.link_id, rx.next_seq);
        let open = |key: &HopKey| match unit {
            // Divided media says its counter.
            Some(at) => open_hop_at(key, id, at, chunk.sealed).map(|o| (at, o)),
            None => open_hop(key, id, next, report, chunk.sealed),
        };
        let first = open(&rx.hop);
        let second = match (&first, &rx.previous) {
            (None, Some(p)) => open(p),
            _ => None,
        };
        let Some((at, opened)) = first.or(second) else {
            self.bump("av_hop_open_failed");
            return;
        };
        rx.next_seq = rx.next_seq.max(at.saturating_add(1));
        rx.gap.resolved();
        rx.stats.opened += 1;
        // The chunk as the sender handed it to its hop: header, inner, trailer.
        rx.stats.bytes += u64::try_from(HEADER_LEN + opened.len()).unwrap_or(u64::MAX);
        let (h, header_bytes) = (chunk.header, *chunk.header_bytes);
        self.opened(
            now_ms,
            link,
            peer,
            &h,
            &header_bytes,
            &opened,
            lost,
            None,
            ctx,
            out,
        );
    }

    /// Take one chunk of a picture that came as a stream of `link`
    /// ([`super::picture`]): `header || inner ciphertext || trailer`, as the
    /// hop seal of a datagram would have given it. The stream's seal stood in
    /// for that one, and a stream has neither gaps nor an order to keep, so
    /// this starts at the header. `last`: the stream marked it as its last.
    pub fn on_unit(
        &mut self,
        now_ms: u64,
        link: LinkId,
        unit: &[u8],
        last: bool,
        ctx: &mut Ctx<'_>,
        out: &mut Vec<RecvOut>,
    ) {
        let Some(rx) = self.links.get_mut(&link) else {
            self.bump("call_link_unknown");
            return;
        };
        let peer = rx.peer;
        let chunk = match parse_chunk(unit) {
            Ok(c) => c,
            Err(e) => {
                self.bump(e.token());
                return;
            }
        };
        if chunk.sealed.len() < super::wire::MIN_OPENED_LEN {
            self.bump(WireError::ChunkTooShort.token());
            return;
        }
        rx.stats.opened += 1;
        rx.stats.bytes += u64::try_from(unit.len()).unwrap_or(u64::MAX);
        let (h, header_bytes) = (chunk.header, *chunk.header_bytes);
        self.opened(
            now_ms,
            link,
            peer,
            &h,
            &header_bytes,
            chunk.sealed,
            0,
            Some(last),
            ctx,
            out,
        );
    }

    /// A chunk whose way here was opened: by the hop seal of its datagram, or
    /// by the seal of its picture's stream.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)] // the stages, in order, in one place
    fn opened(
        &mut self,
        now_ms: u64,
        link: LinkId,
        peer: MemberIx,
        h: &ChunkHeader,
        header_bytes: &[u8; HEADER_LEN],
        opened: &[u8],
        lost: u64,
        picture: Option<bool>,
        ctx: &mut Ctx<'_>,
        out: &mut Vec<RecvOut>,
    ) {
        // Stage 3: the bound key, and who may send this chunk.
        let Some(bound) = ctx.bindings.bound(h.stream, h.epoch) else {
            self.bump("av_chunk_unbound");
            return;
        };
        let route = self.routes.get(&h.stream);
        let from_parent = route.is_some_and(|r| r.parents.contains(&peer));
        if peer != bound.publisher && !from_parent {
            self.bump("call_chunk_unsolicited");
            return;
        }
        // Stage 4: the trailer.
        let verdict = match ctx.bindings.check(h, opened) {
            Ok(v) => v,
            Err(e) => {
                self.bump(e.token());
                return;
            }
        };
        let class = class_of(h.codec);
        let budget = deadline_after(class);
        if let Some(rx) = self.links.get_mut(&link) {
            rx.note_arrival(h.stream, now_ms, verdict.source_ms);
            rx.stats.codec = Some(h.codec.byte());
            rx.stats.stream = Some(h.stream);
        }
        // Age: the least delay this stream and epoch had of late is the floor, so
        // a clock offset between hosts is in the floor and not in the delay.
        let raw = i64::try_from(now_ms)
            .unwrap_or(i64::MAX)
            .saturating_sub(i64::try_from(verdict.source_ms).unwrap_or(i64::MAX));
        let most = i64::try_from(budget).unwrap_or(i64::MAX);
        let age = self.age_of(h.stream, h.epoch, raw, now_ms, most);
        // Until when it is worth passing on, on this node's clock.
        let until = now_ms.saturating_add(u64::try_from(most - age).unwrap_or(0).min(budget));
        if self.emit_verified {
            let mut unit = Vec::with_capacity(HEADER_LEN + opened.len());
            unit.extend_from_slice(header_bytes);
            unit.extend_from_slice(opened);
            out.push(RecvOut::Verified {
                from: peer,
                stream: h.stream,
                epoch: h.epoch,
                seq: h.seq,
                codec: h.codec,
                layer: h.layer,
                source_ms: verdict.source_ms,
                bytes: Arc::from(unit),
                class,
                deadline_ms: until,
                hop_lost: lost,
                picture,
            });
        }
        if age > most {
            self.bump("call_chunk_stale");
            return;
        }
        let Some(route) = self.routes.get(&h.stream) else {
            // No one asked for this stream here.
            self.bump("call_chunk_no_route");
            return;
        };
        // The relay branch: forward what was verified, unchanged.
        let to: Vec<LinkId> = route
            .children
            .iter()
            .filter(|c| c.link != link && c.policy.admits_chunk(h.codec, h.layer))
            .map(|c| c.link)
            .collect();
        let deliver = route.deliver;
        if !to.is_empty() {
            let mut unit = Vec::with_capacity(HEADER_LEN + opened.len());
            unit.extend_from_slice(header_bytes);
            unit.extend_from_slice(opened);
            self.bump("call_chunk_forwarded");
            out.push(RecvOut::Forward {
                to,
                bytes: Arc::from(unit),
                class,
                deadline_ms: until,
            });
        }
        if !deliver {
            return;
        }
        // Stage 5: the stream key, the inner seal, the window, the frames.
        let Some(publisher) = self.peers.get(&verdict.publisher).cloned() else {
            self.bump("call_publisher_unnamed");
            return;
        };
        let Some((ct, _)) = super::wire::split_opened(opened) else {
            return;
        };
        let opened_inner = match open_chunk(ctx.keys, h.stream, h.epoch, h.seq, ct) {
            Ok(o) => o,
            Err(e) => {
                self.bump(e.token());
                return;
            }
        };
        let framed = verdict.framing == Framing::Fragments && h.codec != CodecClass::Opaque;
        let frame = ReceivedFrame {
            publisher,
            stream: h.stream,
            epoch: h.epoch,
            chunk_seq: h.seq,
            codec: h.codec,
            layer: h.layer,
            source_ms: verdict.source_ms,
            frame_seq: None,
            last: opened_inner.last,
            bytes: opened_inner.plaintext,
        };
        self.note_chunk(
            link,
            h.stream,
            h.codec,
            h.layer,
            h.epoch,
            now_ms,
            frame.bytes.len(),
        );
        let due = self.links.get(&link).map(LinkRx::due).unwrap_or_default();
        let (released, dropped) = self.reorder.push(frame, framed, (link, due), now_ms);
        if let Some(why) = dropped {
            self.bump(why);
        }
        if let Some(rx) = self.links.get_mut(&link) {
            rx.stats.reorder_window_ms = self.reorder.window_for(h.stream);
        }
        self.finish(released, out);
    }

    /// Take a datagram of divided media. The whole and its hop counter, once all
    /// its parts are there.
    fn on_part(
        &mut self,
        now_ms: u64,
        link: LinkId,
        link_seq: u32,
        bytes: &[u8],
        out: &mut Vec<RecvOut>,
    ) -> Option<(u64, Vec<u8>)> {
        let rx = self.links.get_mut(&link)?;
        rx.divided = true;
        // The older form's numbers stay in step, for a datagram of it that is late.
        rx.highest = Some(match rx.highest {
            Some(h) if link_seq.wrapping_sub(h) >= DATAGRAM_SERIAL_HALF => h,
            _ => link_seq,
        });
        rx.heard.number(now_ms, link_seq, bytes.len());
        let done = match parts::parse(bytes) {
            Some(Datagram::Report(report)) => {
                out.push(RecvOut::Reported { link, report });
                None
            }
            Some(Datagram::Ask(seqs)) => {
                out.push(RecvOut::Asked { link, seqs });
                None
            }
            Some(Datagram::Part {
                again,
                unit,
                index,
                count,
                bytes,
            }) => rx
                .heard
                .part(now_ms, again, unit, index, count, bytes)
                .map(|w| (unit, w)),
            None => {
                self.bump("av_part_malformed");
                return None;
            }
        };
        let (lost, repaired) = (rx.heard.take_lost(), rx.heard.take_repaired());
        rx.lost_unsaid += lost;
        rx.stats.lost += lost;
        for _ in 0..repaired {
            self.bump(TOKEN_REPAIRED);
        }
        done
    }

    /// The age of a chunk whose delay is `raw`, over its stream's floor.
    fn age_of(&mut self, stream: StreamId, epoch: u64, raw: i64, now_ms: u64, budget: i64) -> i64 {
        let key = (stream, epoch);
        if let Some(f) = self.floors.get_mut(&key) {
            let (age, raised) = f.note(raw, now_ms, budget);
            if raised {
                self.bump(TOKEN_FLOOR_RAISED);
            }
            return age;
        }
        if self.floors.len() >= MAX_FLOORS {
            if let Some(old) = self.floor_order.pop_front() {
                self.floors.remove(&old);
            }
        }
        self.floors.insert(key, AgeFloor::new(raw, now_ms));
        self.floor_order.push_back(key);
        0
    }

    /// Whether the refusal tokens of fragmentation are among the counters.
    pub fn frame_refusals(&self) -> u64 {
        FrameRefusal::ALL
            .iter()
            .map(|r| self.count(r.token()))
            .sum()
    }
}

#[cfg(test)]
#[path = "recv_tests.rs"]
mod tests;
