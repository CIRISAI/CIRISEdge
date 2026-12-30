//! One hop's framing for media: a piece of any size in as many datagrams as the
//! link needs, and the datagrams that were lost asked for again.
//!
//! The older form carries one chunk in one datagram, so every chunk had to fit
//! the smallest link there is: 245 bytes of media, each signed. A 4K picture is
//! 15,000 of those a second. Here a chunk may be [`MAX_PIECE_LEN`] long. It is
//! sealed for the hop whole, and each end of a link divides it for that link, so
//! nobody has to know another's path and a relay forwards it unchanged.
//!
//! ```text
//! off  len  field
//! 0    4    MAGIC
//! 4    1    kind      1 a part, 2 a part again, 3 an ask, 4 a report
//!           a part again: the number of the datagram it repeats, u32
//!           a part:       unit u64, index u8, count u8, then its bytes
//!           an ask:       (first u32, more u8) for each run that is missing
//!           a report:     the newest part's number u32, when it came u32, how
//!                         many datagrams came u32, how many are missing u32,
//!                         how many bytes came, as they cost the line, u32
//! ```
//!
//! `unit` is the hop counter the whole was sealed at: said, and no longer guessed
//! from what was lost. A part again is the same bytes under a new number of the
//! link's, so no nonce is ever used twice.
//!
//! **How full the line is** only the far end can say. What is handed to a socket is
//! out of this node's sight, in the kernel's buffer and in every router on the way,
//! and the sound stands there behind the picture (CIRISServer#1130). So the
//! receiver reports when it got what, a few times a second, and the sender, who
//! knows when it sent it, reads the queue off the delay: how much longer it takes
//! than at best ([`Sent::line`]). The two clocks need not agree.
//!
//! **How much is on the way** is bounded ([`Sent::room`]): so much as the far end
//! has confirmed within a round trip and a tenth of a second, and at the start a
//! little, twice as much with each round trip that finds no queue. The report stands
//! behind the far end's own pictures, and TCP takes megabytes before it says a word;
//! a sender that only waits to be told hears of a full line when seconds of pictures
//! are on it, and can take none of them back. Sound does not wait for pictures. It has a
//! bound of its own, for where a line does not even carry the sound: what goes over is
//! left out, from each speaker as much ([`super::thin`]), and does not pile up for seconds
//! ([`Sent::room_for_sound`]).
//!
//! **Only between two that both know it.** Each end says so in its [`Carries`]
//! message, which an older one drops unread, and nothing here is sent to an end
//! that has not said it. The older form starts with a stream id, a hash, so the two
//! are told apart by [`MAGIC`]; a publisher draws again if its own id begins so.
//!
//! [`Carries`]: super::wire::Carries

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::port::WIRE_FIXED_OVERHEAD;
use super::recv::SOUND_WAITS_MS;
use crate::mesh::budget::{LineReading, LINE_LOSES_FULL, LINE_ROOM_MS};

/// The first bytes of every datagram in this form.
pub const MAGIC: [u8; 4] = [0xC1, 0x51, 0x8B, 0x7E];
const KIND_PART: u8 = 1;
const KIND_AGAIN: u8 = 2;
const KIND_ASK: u8 = 3;
const KIND_REPORT: u8 = 4;
/// What a repeated part has before its bytes; the first sending has 4 fewer.
pub const PART_OVERHEAD: usize = 4 + 1 + 4 + 8 + 1 + 1;
/// The longest whole: a chunk as [`super::wire::MAX_CHUNK_LEN`] allows it.
pub const MAX_PIECE_LEN: usize = super::wire::MAX_CHUNK_LEN;
/// The most parts of one whole.
pub const MAX_PARTS: usize = 64;

/// Wholes open at once on one link.
const MAX_OPEN: usize = 128;
/// How long a whole may stay open.
const OPEN_MS: u64 = 500;
/// Counters behind the newest that are still told apart from repeats.
const DONE_SPAN: u64 = 4_096;
/// How many before the first that came are asked for.
const BEFORE_THE_FIRST: u32 = 64;
/// Datagrams missing at once on one link: past it the oldest are given up.
const MAX_MISSING: usize = 2_048;
/// How long a datagram may be behind the ones after it before it is asked for:
/// on a line that hands them out in order, and on every line when it may be a
/// sound.
pub const ASK_AFTER_MS: u64 = 5;
/// The longest a part of a picture is waited for before it is asked for,
/// however late others came by themselves: what is lost is not to wait for the
/// latest straggler of the last seconds.
pub const ASK_AFTER_MOST_MS: u64 = 25;
/// How long it counts that a datagram came late by itself.
const LATE_KEEP_MS: u64 = 4_000;
/// A whole of more datagrams than this is no sound. Opus's largest frame is
/// 1,275 bytes; with what a chunk adds, that is four datagrams on the
/// smallest line a call is carried over ([`super::wire::BASE_CHUNK_PLAINTEXT`]).
const SOUND_PARTS_MOST: u8 = 4;
/// Of how many parts that came as they were first sent the link's numbers
/// are kept: the parts of a few large wholes.
const FIRSTS_KEPT: usize = 512;
/// The least time between two asks for one datagram.
const ASK_AGAIN_MIN_MS: u64 = 20;
/// How often one datagram is asked for.
const ASK_AT_MOST: u8 = 8;
/// For so many datagrams that come one ask may go out, whatever it names: with all that
/// carries it, it costs a third of a sound, and on a line that is full because of it
/// asking is what keeps it so.
const ASK_SHARE: u32 = 5;
/// So many asks may go out at once.
const ASKS_AT_ONCE: u32 = 16;
/// After this long a missing datagram is given up: the frame it belongs to has
/// been too.
const MISSING_MS: u64 = 400;
/// The most runs one ask names.
const RUNS_PER_ASK: usize = 64;
/// A report follows the one before after this long, where a picture is coming,
const REPORT_BUSY_MS: u64 = 10;
/// of which this many datagrams are the sign, or bytes,
const REPORT_BUSY: u32 = 32;
const REPORT_BUSY_BYTES: usize = 24 << 10;
/// after this long where a small one is,
const REPORT_SOME_MS: u64 = 50;
const REPORT_SOME: u32 = 8;
const REPORT_SOME_BYTES: usize = 6 << 10;
/// and else after this long: a call of sound alone has little room for it.
const REPORT_MS: u64 = 250;
/// A report that told of a picture coming ([`REPORT_SOME_BYTES`] or more) is
/// said again after each of these, where less than a small picture has come
/// since: see `Heard::again`.
const REPORT_AGAIN_MS: [u64; 2] = [10, 30];

/// How long the sender keeps what it sent.
const KEEP_MS: u64 = 1_000;
/// How many bytes of it, for one link.
const KEEP_BYTES: usize = 6 << 20;
/// Of what is sent, this part may be sent again: a line that loses more is full,
/// and more would make it worse.
const AGAIN_SHARE: usize = 5;
/// What may be sent again at once: half of what went out in the last second, at least
/// and at most so much. A call of sound alone sends 17 KB a second, and what is little
/// beside a picture is seconds of a line that carries no more than that.
const AGAIN_LEAST: usize = 8 << 10;
const AGAIN_BURST: usize = 256 << 10;
/// How long the time of a datagram is kept to read its report by.
const TIMES_MS: u64 = 8_000;
/// The least delay is that of the last one to two of these: a line that has become
/// longer is not a full one for long.
const LEAST_WINDOW_MS: u64 = 30_000;
/// The queue is what stands for this long: a picture that is larger than others
/// fills the line for a moment, and so does a packet that TCP sends again.
const STANDS_MS: u64 = 300;
/// Loss is counted over this long, and from this many datagrams on.
const LOSS_MS: u64 = 1_000;
const LOSS_OF: u32 = 50;
/// What gets through is counted over this long, and at least over so long.
const RATE_MS: u64 = 500;
const RATE_LEAST_MS: u64 = 100;
/// Without a report of what went out this long ago, on top of what one takes at best,
/// nothing comes through, there or back: the line is as full as can be, or gone, and
/// more helps neither.
const SILENT_MS: u64 = 600;
/// How much may be on the way at first (bytes),
const WAY_FIRST: usize = 64 << 10;
/// at least,
const WAY_LEAST: usize = 16 << 10;
/// and at most.
const WAY_MOST: usize = 8 << 20;
/// Where there is a queue, what is on the way is cut to where it is this long (ms),
const WAY_QUEUE_MS: u64 = 100;
/// and grows no further for so long (ms).
const WAY_KNOWN_MS: u64 = 2_000;
/// It may grow while the queue is shorter than this,
const WAY_ROOM_MS: u64 = 40;
/// the least of so long (ms): Wi-Fi and a busy machine hold a datagram back for
/// longer than that now and then, and the next ones come at once. A queue does not.
const WAY_SEEN_MS: u64 = 80;
/// Of sound so much may be on the way, whatever a full line carries,
const WAY_SOUND_LEAST: usize = 4 << 10;
/// so much while none is known to be full,
const WAY_SOUND_MOST: usize = 64 << 10;
/// and what one that is carries in this time, on top of a round trip (ms): half of what
/// a sound is good for.
const WAY_SOUND_MS: u64 = 200;
/// So often a piece goes out however much is on the way (ms): with nothing sent there
/// is no report, and without one never room.
const WAY_ANYWAY_MS: u64 = 200;
/// Datagrams remembered as on the way.
const WAY_COUNT: usize = 1 << 14;

/// One datagram of this form, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Datagram<'a> {
    /// A part of a whole.
    Part {
        /// The number of the datagram it repeats, if it is one again.
        again: Option<u32>,
        /// The hop counter the whole is sealed at.
        unit: u64,
        /// Which part.
        index: u8,
        /// Of how many.
        count: u8,
        /// Its bytes.
        bytes: &'a [u8],
    },
    /// These are missing here.
    Ask(Vec<u32>),
    /// What came on the link so far.
    Report(Report),
}

/// What one end of a link says of what the other sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    /// The newest datagram that was no repeat.
    pub seq: u32,
    /// When it came, on the clock of whoever reports.
    pub at_ms: u32,
    /// How many datagrams have come.
    pub got: u32,
    /// How many are missing.
    pub lost: u32,
    /// How many bytes have come, with all that carries them.
    pub bytes: u32,
}

/// Whether `bytes` are in this form.
#[must_use]
pub fn is_ours(bytes: &[u8]) -> bool {
    bytes.starts_with(&MAGIC)
}

/// Parse a datagram of this form. `None` when it is malformed.
#[must_use]
pub fn parse(bytes: &[u8]) -> Option<Datagram<'_>> {
    let rest = bytes.strip_prefix(&MAGIC)?;
    let (kind, rest) = rest.split_first()?;
    match *kind {
        KIND_PART => part(None, rest),
        KIND_AGAIN => {
            let (again, rest) = rest.split_first_chunk::<4>()?;
            part(Some(u32::from_be_bytes(*again)), rest)
        }
        KIND_ASK if !rest.is_empty() && rest.len() % 5 == 0 && rest.len() <= RUNS_PER_ASK * 5 => {
            let mut seqs = Vec::new();
            for run in rest.chunks_exact(5) {
                let (first, more) = run.split_first_chunk::<4>()?;
                let first = u32::from_be_bytes(*first);
                seqs.extend((0..=u32::from(*more.first()?)).map(|k| first.wrapping_add(k)));
            }
            Some(Datagram::Ask(seqs))
        }
        KIND_REPORT if rest.len() == 20 => {
            let mut four = rest
                .chunks_exact(4)
                .filter_map(|c| Some(u32::from_be_bytes(c.try_into().ok()?)));
            Some(Datagram::Report(Report {
                seq: four.next()?,
                at_ms: four.next()?,
                got: four.next()?,
                lost: four.next()?,
                bytes: four.next()?,
            }))
        }
        _ => None,
    }
}

fn part(again: Option<u32>, rest: &[u8]) -> Option<Datagram<'_>> {
    let (unit, rest) = rest.split_first_chunk::<8>()?;
    let ([index, count], bytes) = rest.split_first_chunk::<2>()?;
    let ok = index < count && usize::from(*count) <= MAX_PARTS && !bytes.is_empty();
    ok.then_some(Datagram::Part {
        again,
        unit: u64::from_be_bytes(*unit),
        index: *index,
        count: *count,
        bytes,
    })
}

/// Divide `whole`, sealed at hop counter `unit`, into datagrams a link of `mtu`
/// carries, with room to send each again. `None` when it can't be done.
#[must_use]
pub fn divide(unit: u64, whole: &[u8], mtu: usize) -> Option<Vec<Vec<u8>>> {
    let per = mtu.checked_sub(PART_OVERHEAD).filter(|p| *p > 0)?;
    let count = whole.len().div_ceil(per);
    if whole.is_empty() || whole.len() > MAX_PIECE_LEN || count > MAX_PARTS {
        return None;
    }
    let count8 = u8::try_from(count).ok()?;
    let parts = whole.chunks(per).zip(0u8..).map(|(bytes, index)| {
        let mut d = Vec::with_capacity(PART_OVERHEAD + bytes.len());
        d.extend_from_slice(&MAGIC);
        d.push(KIND_PART);
        d.extend_from_slice(&unit.to_be_bytes());
        d.extend_from_slice(&[index, count8]);
        d.extend_from_slice(bytes);
        d
    });
    Some(parts.collect())
}

/// `sent` again, as what repeats the datagram `seq`.
fn again(seq: u32, sent: &[u8]) -> Vec<u8> {
    let mut d = Vec::with_capacity(sent.len() + 4);
    d.extend_from_slice(&MAGIC);
    d.push(KIND_AGAIN);
    d.extend_from_slice(&seq.to_be_bytes());
    d.extend_from_slice(sent.get(MAGIC.len() + 1..).unwrap_or(&[]));
    d
}

/// The asks that name `seqs`, which rise.
fn asks(seqs: &[u32]) -> Vec<Vec<u8>> {
    let mut runs: Vec<(u32, u8)> = Vec::new();
    for &s in seqs {
        match runs.last_mut() {
            Some((first, more))
                if *more < u8::MAX && s == first.wrapping_add(u32::from(*more) + 1) =>
            {
                *more += 1;
            }
            _ => runs.push((s, 0)),
        }
    }
    runs.chunks(RUNS_PER_ASK)
        .map(|runs| {
            let mut d = MAGIC.to_vec();
            d.push(KIND_ASK);
            for (first, more) in runs {
                d.extend_from_slice(&first.to_be_bytes());
                d.push(*more);
            }
            d
        })
        .collect()
}

// ------------------------------------------------------------- the sending end

struct Kept {
    seq: u32,
    /// Sound is waited for [`SOUND_WAITS_MS`] and no longer.
    sound: bool,
    /// When it was last sent again.
    again_ms: Option<u64>,
    at_ms: u64,
    deadline_ms: u64,
    bytes: Vec<u8>,
}

/// A datagram on the way.
struct Flying {
    seq: u32,
    sound: bool,
    at_ms: u64,
    cost: usize,
}

/// What the reports say of the line.
#[derive(Default)]
struct Line {
    /// What went out and is not confirmed, the oldest first, and how many bytes.
    flying: VecDeque<Flying>,
    flying_bytes: usize,
    /// And how many of them are sound.
    flying_sound: usize,
    /// How much may be on the way; [`WAY_FIRST`] until something is known.
    most: Option<usize>,
    /// Whether a piece was held for want of room since the last report.
    held: bool,
    /// The least time from a datagram to its report, of this window and the one
    /// before.
    answer: Option<(u64, u64)>,
    /// The first datagram of each millisecond, and when it went out.
    times: VecDeque<(u32, u64)>,
    /// The least delay of this window and of the one before, clocks and all.
    least: Option<(i64, i64)>,
    since_ms: u64,
    /// The delays of late, each with when that was by the far end's clock: reports come
    /// in bunches where they have stood in a queue themselves, and all of a bunch at
    /// once would say of a line that fills up that it was empty a moment ago.
    late: VecDeque<(u32, i64)>,
    /// The reports of late, each with when it came.
    reports: VecDeque<(u64, Report)>,
    /// Since which report there is a queue without a break, by the far end's clock.
    stands: Option<u32>,
    /// What got through when there last was one for a while, and when that was.
    full: Option<(u64, f64)>,
}

impl Line {
    fn note(&mut self, now_ms: u64, seq: u32, sound: bool, cost: usize) {
        // After a pause the last of before says nothing: its report may be lost.
        let last = self.times.back().map_or(0, |(_, at)| *at);
        if now_ms.saturating_sub(last) > LOSS_MS || self.flying.len() >= WAY_COUNT {
            self.flying.clear();
            self.flying_bytes = 0;
            self.flying_sound = 0;
        }
        self.flying_bytes += cost;
        self.flying_sound += if sound { cost } else { 0 };
        self.flying.push_back(Flying {
            seq,
            sound,
            at_ms: now_ms,
            cost,
        });
        if self.times.back().is_none_or(|(_, at)| *at != now_ms) {
            self.times.push_back((seq, now_ms));
        }
        while self
            .times
            .front()
            .is_some_and(|(_, at)| now_ms.saturating_sub(*at) > TIMES_MS)
        {
            self.times.pop_front();
        }
    }

    /// The first entry after `seq`.
    fn after(&self, seq: u32) -> usize {
        let first = self.times.front().map_or(0, |t| t.0);
        let at = seq.wrapping_sub(first);
        if at >= 1 << 31 {
            return 0;
        }
        self.times
            .partition_point(|(s, _)| s.wrapping_sub(first) <= at)
    }

    /// Whether a piece of a picture may go out now.
    fn room(&mut self, now_ms: u64) -> bool {
        let last = self.times.back().map_or(0, |(_, at)| *at);
        let room = self.flying_bytes < self.most.unwrap_or(WAY_FIRST)
            || now_ms.saturating_sub(last) >= WAY_ANYWAY_MS;
        self.held |= !room;
        room
    }

    /// Whether a sound may go out now, or so much is on the way that the line does not
    /// even carry the sound.
    fn room_for_sound(&self, now_ms: u64) -> bool {
        let most = self.fits(now_ms, WAY_SOUND_MS).unwrap_or(WAY_SOUND_MOST);
        let last = self.times.back().map_or(0, |(_, at)| *at);
        self.flying_sound < most.clamp(WAY_SOUND_LEAST, WAY_SOUND_MOST)
            || now_ms.saturating_sub(last) >= WAY_ANYWAY_MS
    }

    /// What the line carries (bits/s), where it was seen to be full of late.
    fn known_full(&self, now_ms: u64) -> Option<f64> {
        let (at, bps) = self.full?;
        (now_ms.saturating_sub(at) < WAY_KNOWN_MS).then_some(bps)
    }

    /// How much is on a line that was full of late when its queue is `queue_ms` long.
    /// `None` where none was seen to be.
    fn fits(&self, now_ms: u64, queue_ms: u64) -> Option<usize> {
        self.known_full(now_ms).map(|bps| {
            let ms = self.answer_ms() + queue_ms;
            #[allow(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                clippy::cast_precision_loss
            )] // a rate of bits, and a second at most
            let fits = (bps / 8_000.0 * ms as f64) as usize;
            fits
        })
    }

    /// What a report takes at best (ms).
    fn answer_ms(&self) -> u64 {
        self.answer.map_or(0, |(now, before)| now.min(before))
    }

    /// The far end has everything up to `seq`, or never will. How many bytes that was.
    fn confirmed(&mut self, now_ms: u64, seq: u32, new_window: bool) -> usize {
        let mut came = 0;
        let mut sent = None;
        while let Some(f) = self.flying.front() {
            if seq.wrapping_sub(f.seq) >= 1 << 31 {
                break;
            }
            came += f.cost;
            self.flying_sound -= if f.sound { f.cost } else { 0 };
            sent = Some(f.at_ms);
            self.flying.pop_front();
        }
        self.flying_bytes -= came;
        if let Some(at) = sent {
            let took = now_ms.saturating_sub(at);
            let (now, before) = self.answer.unwrap_or((took, took));
            self.answer = Some(if new_window {
                (took, now)
            } else {
                (now.min(took), before)
            });
        }
        came
    }

    /// The least queue over the last `ms` that is known of.
    fn least_over(&self, ms: u64) -> u64 {
        let least = self.least.map_or(0, |(now, before)| now.min(before));
        let newest = self.late.back().map_or(0, |(at, _)| *at);
        let of = |at: u32| u64::from(newest.wrapping_sub(at)) <= ms;
        let lately = self.late.iter().filter(|(at, _)| of(*at));
        let queue = lately.map(|(_, d)| *d - least).min().unwrap_or(0);
        u64::try_from(queue).unwrap_or(0)
    }

    /// Fit how much may be on the way to what the last report says of the queue.
    fn fit(&mut self, now_ms: u64, came: usize) {
        let Some(read) = self.read(now_ms) else {
            return;
        };
        let stood = self
            .stands
            .zip(self.late.back())
            .is_some_and(|(from, (at, _))| u64::from(at.wrapping_sub(from)) >= RATE_LEAST_MS);
        let full = stood || read.lost > LINE_LOSES_FULL;
        if let (true, Some(bps)) = (full, read.through_bps) {
            self.full = Some((now_ms, bps));
        }
        // What the line was seen to carry holds for a while: each time a good deal goes
        // out at once the line is empty at first, and that is no room for more.
        let fits = self.fits(now_ms, WAY_QUEUE_MS).unwrap_or(WAY_MOST);
        let fits = fits.clamp(WAY_LEAST, WAY_MOST);
        let most = self.most.unwrap_or(WAY_FIRST);
        if full {
            self.most = Some(most.min(fits));
        } else if self.held && self.least_over(WAY_SEEN_MS) < WAY_ROOM_MS {
            self.most = Some(most.max((most + came).min(fits)));
        }
        self.held = false;
    }

    fn reported(&mut self, now_ms: u64, r: &Report) {
        let new_window = now_ms.saturating_sub(self.since_ms) > LEAST_WINDOW_MS;
        let came = self.confirmed(now_ms, r.seq, new_window);
        self.delayed(now_ms, r);
        self.fit(now_ms, came);
    }

    fn delayed(&mut self, now_ms: u64, r: &Report) {
        let Some((_, sent)) = self
            .after(r.seq)
            .checked_sub(1)
            .and_then(|i| self.times.get(i).copied())
        else {
            return;
        };
        #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
        // The clocks differ by any amount: only differences of this are read.
        let delay = i64::from(r.at_ms.wrapping_sub(sent as u32) as i32);
        let (now, before) = self.least.unwrap_or((delay, delay));
        self.least = Some(if now_ms.saturating_sub(self.since_ms) > LEAST_WINDOW_MS {
            self.since_ms = now_ms;
            (delay, now)
        } else {
            (now.min(delay), before)
        });
        self.late.push_back((r.at_ms, delay));
        let least = self.least.map_or(delay, |(now, before)| now.min(before));
        self.stands = if delay - least >= LINE_ROOM_MS.cast_signed() {
            self.stands.or(Some(r.at_ms))
        } else {
            None
        };
        self.reports.push_back((now_ms, *r));
        // The last one from before stays: it says how the line was when the time began. After
        // a pause the first report stands alone in it, and one delay is none that stays.
        while self
            .late
            .get(1)
            .is_some_and(|(at, _)| u64::from(r.at_ms.wrapping_sub(*at)) > STANDS_MS)
        {
            self.late.pop_front();
        }
        while self.reports.len() > 1
            && self
                .reports
                .front()
                .is_some_and(|(at, _)| now_ms.saturating_sub(*at) > LOSS_MS)
        {
            self.reports.pop_front();
        }
    }

    fn reading(&self, now_ms: u64) -> Option<LineReading> {
        let (_, sent) = self.times.back()?;
        if now_ms.saturating_sub(*sent) > LOSS_MS {
            return None;
        }
        // Reports that come one after the other may still all be old: they stand
        // behind what the far end sends. What counts is what they speak of.
        let oldest = self.flying.front().map_or(now_ms, |f| f.at_ms);
        let silent = now_ms
            .saturating_sub(oldest)
            .saturating_sub(self.answer_ms());
        if silent > SILENT_MS {
            return Some(LineReading {
                queue_ms: silent,
                now_ms: silent,
                lost: 0,
                through_bps: self.through_bps(now_ms),
                silent: true,
                limited: false,
            });
        }
        self.read(now_ms)
    }

    /// What the last reports say.
    fn read(&self, now_ms: u64) -> Option<LineReading> {
        let (now, before) = self.least?;
        let over = |d: i64| u64::try_from(d - now.min(before)).unwrap_or(0);
        let late = self.late.iter().map(|(_, d)| *d).min()?;
        let lost = match (self.reports.front(), self.reports.back()) {
            (Some((_, a)), Some((_, b))) => {
                let (got, gone) = (b.got.wrapping_sub(a.got), b.lost.saturating_sub(a.lost));
                match got.saturating_add(gone) {
                    all if all < LOSS_OF => 0,
                    all => gone.saturating_mul(1_000) / all,
                }
            }
            _ => 0,
        };
        Some(LineReading {
            queue_ms: over(late),
            now_ms: self.late.back().map_or(0, |(_, d)| over(*d)),
            lost,
            through_bps: self.through_bps(now_ms),
            silent: false,
            limited: false,
        })
    }

    /// What gets through (bits/s), from the reports of late.
    fn through_bps(&self, now_ms: u64) -> Option<f64> {
        let (at, last) = self.reports.back()?;
        if now_ms.saturating_sub(*at) > RATE_MS {
            return None;
        }
        let since = |r: &Report| last.at_ms.wrapping_sub(r.at_ms);
        // What came before the queue came over a line that had room, and is no measure
        // of one that has become narrow.
        let stood = self.stands.map(|at| u64::from(last.at_ms.wrapping_sub(at)));
        let most = stood.filter(|ms| *ms >= RATE_LEAST_MS).unwrap_or(RATE_MS);
        let first = self.reports.iter().map(|(_, r)| r);
        let first = first
            .into_iter()
            .find(|r| u64::from(since(r)) <= most.min(RATE_MS))
            .filter(|r| u64::from(since(r)) >= RATE_LEAST_MS)?;
        let bytes = last.bytes.wrapping_sub(first.bytes);
        Some(f64::from(bytes) * 8_000.0 / f64::from(since(first)))
    }
}

/// What one link sent of late, to send it again when it is asked for.
#[derive(Default)]
pub struct Sent {
    line: Line,
    kept: VecDeque<Kept>,
    bytes: usize,
    /// How many bytes may still be sent again, times [`AGAIN_SHARE`].
    room: Option<usize>,
}

impl Sent {
    /// `bytes` went out as the link's datagram `seq`. Worth nothing after
    /// `deadline_ms`.
    pub fn note(&mut self, now_ms: u64, seq: u32, sound: bool, deadline_ms: u64, bytes: Vec<u8>) {
        self.line
            .note(now_ms, seq, sound, bytes.len() + WIRE_FIXED_OVERHEAD);
        self.bytes += bytes.len();
        let most = (self.bytes / 2).clamp(AGAIN_LEAST, AGAIN_BURST) * AGAIN_SHARE;
        self.room = Some((self.room.unwrap_or(most) + bytes.len()).min(most));
        self.kept.push_back(Kept {
            seq,
            sound,
            again_ms: None,
            at_ms: now_ms,
            deadline_ms,
            bytes,
        });
        while let Some(old) = self.kept.front() {
            if self.bytes <= KEEP_BYTES && now_ms.saturating_sub(old.at_ms) < KEEP_MS {
                break;
            }
            self.bytes -= old.bytes.len();
            self.kept.pop_front();
        }
    }

    /// How long the queue on the line was by the last report (ms).
    #[must_use]
    pub fn queue_ms(&self) -> u64 {
        let least = self.line.least.map(|(now, before)| now.min(before));
        let newest = self.line.late.back().map(|(_, d)| *d);
        least
            .zip(newest)
            .map_or(0, |(least, d)| u64::try_from(d - least).unwrap_or(0))
    }

    /// Whether a piece of a picture may go out now, or too much is on the way.
    pub fn room(&mut self, now_ms: u64) -> bool {
        self.line.room(now_ms)
    }

    /// Whether a sound may go out now, or the line does not even carry the sound.
    #[must_use]
    pub fn room_for_sound(&self, now_ms: u64) -> bool {
        self.line.room_for_sound(now_ms)
    }

    /// The far end reports what came.
    pub fn reported(&mut self, now_ms: u64, r: &Report) {
        self.line.reported(now_ms, r);
    }

    /// When the far end was last heard of.
    #[must_use]
    pub fn heard_ms(&self) -> Option<u64> {
        self.line.reports.back().map(|(at, _)| *at)
    }

    /// What the reports say of the line. `None` where nothing was sent of late or
    /// nobody reports.
    #[must_use]
    pub fn line(&self, now_ms: u64) -> Option<LineReading> {
        self.line.reading(now_ms)
    }

    /// What to send again for an ask of `seqs`, and how many more were still held
    /// and good, but over what may be sent again.
    pub fn again(&mut self, now_ms: u64, seqs: &[u32]) -> (Vec<Vec<u8>>, usize) {
        let mut out = Vec::new();
        let mut over = 0;
        // On a full line: how long it takes until one sent now is there and the far end
        // has said so. On one that only loses every ask is answered.
        let takes = self.line.known_full(now_ms).map(|_| {
            // With the queue that stands, not one a busy machine makes for a moment.
            self.line.answer_ms() + self.line.least_over(WAY_SEEN_MS)
        });
        let Some(first) = self.kept.front().map(|k| k.seq) else {
            return (out, over);
        };
        for &seq in seqs {
            // Numbers rise from the first one kept, and wrap.
            let at = seq.wrapping_sub(first);
            let Ok(i) = self
                .kept
                .binary_search_by_key(&at, |k| k.seq.wrapping_sub(first))
            else {
                continue;
            };
            let Some(k) = self.kept.get_mut(i).filter(|k| now_ms < k.deadline_ms) else {
                continue;
            };
            // The far end asks until it is there, and the last one may be on its way in
            // a queue: a copy for each ask is what keeps that queue full.
            let sent = k.again_ms.map(|at| now_ms.saturating_sub(at));
            if sent.zip(takes).is_some_and(|(ms, takes)| ms < takes) {
                continue;
            }
            if k.sound && takes.is_some_and(|ms| ms > SOUND_WAITS_MS) {
                over += 1;
                continue;
            }
            let room = self.room.unwrap_or(0);
            if room < k.bytes.len() * AGAIN_SHARE {
                over += 1;
                continue;
            }
            self.room = Some(room - k.bytes.len() * AGAIN_SHARE);
            k.again_ms = Some(now_ms);
            out.push(again(seq, &k.bytes));
        }
        (out, over)
    }
}

// ----------------------------------------------------------- the receiving end

struct Open {
    parts: Vec<Option<Vec<u8>>>,
    left: usize,
    since_ms: u64,
}

struct Missing {
    since_ms: u64,
    asked_ms: Option<u64>,
    asks: u8,
    /// Whether it was this call's is not known: it is asked for, and counts as no
    /// loss.
    maybe: bool,
    /// It is surely no sound ([`Heard::between`]), so it may be given the
    /// time a late one takes ([`Heard::ask_after`]). Every other may be a
    /// sound, which waits [`SOUND_WAITS_MS`] and no longer, and is asked for
    /// after [`ASK_AFTER_MS`].
    within: bool,
}

/// A part that came as it was first sent: its whole, its place there, and of
/// how many.
#[derive(Clone, Copy)]
struct First {
    unit: u64,
    index: u8,
    count: u8,
}

impl First {
    /// Too many datagrams for a sound.
    fn many(self) -> bool {
        self.count > SOUND_PARTS_MOST
    }
}

/// The receiving end of one link: wholes being put together, and the datagrams
/// that did not come.
#[derive(Default)]
pub struct Heard {
    open: BTreeMap<u64, Open>,
    done: BTreeSet<u64>,
    newest_unit: u64,
    /// The newest number heard, counted on past the wrap.
    newest: Option<u64>,
    missing: BTreeMap<u64, Missing>,
    /// Given up since the last [`Heard::take_lost`].
    lost: u64,
    repaired: u64,
    /// Datagrams, and the wholes they made, of late: a loss is told in wholes.
    parts_seen: u64,
    wholes_seen: u64,
    /// How long an ask took to be answered, over the first asks.
    answer_ms: Option<u64>,
    /// How late a datagram came by itself that was noted missing, the latest of
    /// late, and when: a line that hands datagrams out of order has not lost
    /// them, and what is asked for there is sent twice.
    late_ms: u64,
    late_at_ms: u64,
    /// The parts that came as they were first sent, by the link's number:
    /// the newest [`FIRSTS_KEPT`].
    firsts: BTreeMap<u64, First>,
    /// The number of the datagram in hand, counted on past the wrap.
    hand: Option<u64>,
    /// The number of the datagram in hand.
    current: u32,
    /// The newest that was no repeat, and when it came.
    newest_part: Option<(u32, u64)>,
    got: u32,
    gaps: u32,
    bytes: u32,
    /// When it was last reported, and how many parts came since: a report is not
    /// one, or two ends would tell each other of their reports for ever.
    /// How many asks may still go out, times [`ASK_SHARE`].
    may_ask: Option<u32>,
    reported_ms: u64,
    unreported: u32,
    unreported_bytes: usize,
    /// How many times the last report of a picture is still said again
    /// ([`REPORT_AGAIN_MS`]), even where next to nothing has come since. A
    /// sender whose whole window that report covers sends no more of the
    /// picture until it hears it; if the report is lost, nothing but its
    /// sound comes from then on, and the next report would be a quarter
    /// second away. Each report tells all that came, so the one after says
    /// the lost one again. Twice, because once leaves the line that loses
    /// both: the far end's own picture is on the way back at that moment,
    /// and a line that loses for 20 ms loses the report and the one after.
    again: usize,
}

impl Heard {
    /// The link's datagram `seq` of `len` bytes came: what is missing before it is
    /// noted.
    pub fn number(&mut self, now_ms: u64, seq: u32, len: usize) {
        self.current = seq;
        self.got = self.got.wrapping_add(1);
        let cost = u32::try_from(len + WIRE_FIXED_OVERHEAD).unwrap_or(u32::MAX);
        self.bytes = self.bytes.wrapping_add(cost);
        let missing = |maybe| Missing {
            since_ms: now_ms,
            asked_ms: None,
            asks: 0,
            maybe,
            within: false,
        };
        self.hand = None;
        let Some(newest) = self.newest else {
            // The first to come is seldom the first that went out: a picture starts
            // with fifty at once, and one of those before may be lost. Or an earlier
            // call used the link, and nobody has them.
            let at = u64::from(seq) + (1 << 32);
            let from = at - u64::from(seq.min(BEFORE_THE_FIRST));
            self.missing.extend((from..at).map(|k| (k, missing(true))));
            self.newest = Some(at);
            self.hand = Some(at);
            return;
        };
        let at = Self::unwrap(newest, seq);
        self.hand = Some(at);
        if at <= newest {
            if let Some(m) = self.missing.remove(&at) {
                if !m.maybe {
                    self.gaps = self.gaps.saturating_sub(1);
                }
                // It was behind, not lost.
                let late = now_ms.saturating_sub(m.since_ms);
                if late >= self.late_ms || now_ms.saturating_sub(self.late_at_ms) >= LATE_KEEP_MS {
                    self.late_ms = late;
                    self.late_at_ms = now_ms;
                }
            }
            return;
        }
        let gap = u32::try_from(at - newest - 1).unwrap_or(u32::MAX);
        self.gaps = self.gaps.saturating_add(gap);
        let from = (newest + 1).max(at.saturating_sub(MAX_MISSING as u64));
        self.lost += from - (newest + 1);
        self.missing.extend((from..at).map(|k| (k, missing(false))));
        while self.missing.len() > MAX_MISSING {
            let gone = self.missing.pop_first();
            self.lost += u64::from(gone.is_some_and(|(_, m)| !m.maybe));
        }
        self.newest = Some(at);
    }

    /// Note a part that came as it was first sent, at the link's number
    /// `at`, and what that says of the datagrams missing next to it.
    fn first(&mut self, at: u64, here: First) {
        let before = self.firsts.range(..at).next_back().map(|(k, f)| (*k, *f));
        let after = self.firsts.range(at + 1..).next().map(|(k, f)| (*k, *f));
        if let Some(before) = before {
            self.between(before, (at, here));
        }
        if let Some(after) = after {
            self.between((at, here), after);
        }
        self.firsts.insert(at, here);
        while self.firsts.len() > FIRSTS_KEPT {
            self.firsts.pop_first();
        }
    }

    /// Which of the datagrams missing between two parts are surely no sound.
    /// `a` and `b` came as they were first sent, and none such came between
    /// them.
    ///
    /// A whole's parts are handed to the link one after the other, in their
    /// order, and no other whole is sealed meanwhile. So in the link's
    /// numbers a whole's parts lie together, and the wholes in the order
    /// they were sealed; only what is sent again, an ask or a report can lie
    /// among them. From that:
    ///
    /// - between two parts of one whole lie that whole's parts;
    /// - between a part of one whole and a part of the next lie the rest of
    ///   the one and the start of the other;
    /// - right before part `j` of a whole lie its `j` parts before, whatever
    ///   was sealed before it.
    ///
    /// A whole of more than [`SOUND_PARTS_MOST`] datagrams is no sound, and
    /// nothing sent again, no ask and no report is waited for as a sound is
    /// (what is sent again is asked for by the number it had first). This
    /// counts nothing, so a whole that was cut short, because the line
    /// refused its later parts, does not mislead it. Of what is missing
    /// between wholes further apart nothing is known but the third: a sound
    /// may be among it.
    fn between(&mut self, (a, fa): (u64, First), (b, fb): (u64, First)) {
        let head = fb.many().then(|| b.saturating_sub(u64::from(fb.index)));
        let from = if fa.unit == fb.unit {
            (fa.index < fb.index && fb.many()).then_some(a + 1)
        } else if fa.unit.checked_add(1) == Some(fb.unit) {
            let rest = fa.index.saturating_add(1) < fa.count;
            if (!rest || fa.many()) && (fb.index == 0 || fb.many()) {
                Some(a + 1)
            } else {
                head
            }
        } else if fa.unit < fb.unit {
            head
        } else {
            None
        };
        let Some(from) = from.map(|k| k.max(a + 1)).filter(|k| *k < b) else {
            return;
        };
        for (_, m) in self.missing.range_mut(from..b) {
            m.within = true;
        }
    }

    /// `seq` near `newest`, counted on past the wrap.
    fn unwrap(newest: u64, seq: u32) -> u64 {
        #[allow(clippy::cast_possible_truncation)] // the low half is meant
        let ahead = seq.wrapping_sub(newest as u32);
        if ahead < 1 << 31 {
            newest + u64::from(ahead)
        } else {
            newest.saturating_sub(u64::from(ahead.wrapping_neg()))
        }
    }

    /// Take a part. The whole's bytes, once it is there.
    pub fn part(
        &mut self,
        now_ms: u64,
        again: Option<u32>,
        unit: u64,
        index: u8,
        count: u8,
        bytes: &[u8],
    ) -> Option<Vec<u8>> {
        if let (Some(at), None) = (self.hand.take(), again) {
            let here = First { unit, index, count };
            self.first(at, here);
        }
        if let (Some(seq), Some(newest)) = (again, self.newest) {
            if let Some(m) = self.missing.remove(&Self::unwrap(newest, seq)) {
                self.repaired += 1;
                // Asked twice, nobody knows which of the two this answers.
                if let (Some(at), 1) = (m.asked_ms, m.asks) {
                    let took = now_ms.saturating_sub(at);
                    self.answer_ms = Some(self.answer_ms.map_or(took, |a| (3 * a + took) / 4));
                }
            }
        }
        if again.is_none() {
            self.newest_part = Some((self.current, now_ms));
        }
        self.unreported = self.unreported.saturating_add(1);
        let most = ASKS_AT_ONCE * ASK_SHARE;
        self.may_ask = Some((self.may_ask.unwrap_or(most) + 1).min(most));
        self.unreported_bytes += bytes.len();
        self.parts_seen += 1;
        if self.done.contains(&unit) || unit.saturating_add(DONE_SPAN) < self.newest_unit {
            return None;
        }
        if count == 1 {
            self.finish(unit);
            return Some(bytes.to_vec());
        }
        if !self.open.contains_key(&unit) {
            self.open
                .retain(|_, o| now_ms.saturating_sub(o.since_ms) < OPEN_MS);
            if self.open.len() >= MAX_OPEN {
                self.open.pop_first();
            }
        }
        let n = usize::from(count);
        let o = self.open.entry(unit).or_insert_with(|| Open {
            parts: vec![None; n],
            left: n,
            since_ms: now_ms,
        });
        if o.parts.len() != n {
            return None;
        }
        let slot = o.parts.get_mut(usize::from(index))?;
        if slot.is_some() {
            return None;
        }
        *slot = Some(bytes.to_vec());
        o.left -= 1;
        if o.left > 0 {
            return None;
        }
        let o = self.open.remove(&unit)?;
        self.finish(unit);
        let whole = o.parts.into_iter().flatten().flatten().collect::<Vec<u8>>();
        (whole.len() <= MAX_PIECE_LEN).then_some(whole)
    }

    fn finish(&mut self, unit: u64) {
        self.wholes_seen += 1;
        if self.wholes_seen >= 1_024 {
            self.wholes_seen /= 2;
            self.parts_seen /= 2;
        }
        self.newest_unit = self.newest_unit.max(unit);
        self.done.insert(unit);
        while let Some(old) = self.done.first().copied() {
            if old.saturating_add(DONE_SPAN) >= self.newest_unit {
                break;
            }
            self.done.pop_first();
        }
    }

    /// How long after an ask it is asked again: half as long again as an answer
    /// takes, or, before there was one, as the round trip `rtt_ms`.
    fn again_after(&self, rtt_ms: u64) -> u64 {
        (self.answer_ms.unwrap_or(rtt_ms) * 3 / 2).max(ASK_AGAIN_MIN_MS)
    }

    /// How long a part of a whole of many may be behind the ones after it
    /// before it is asked for: [`ASK_AFTER_MS`] more than the latest datagram
    /// that came by itself of late, and [`ASK_AFTER_MOST_MS`] at the most.
    /// What may be a sound is asked for after [`ASK_AFTER_MS`] whatever the
    /// line does.
    #[must_use]
    pub fn ask_after(&self) -> u64 {
        (self.late_ms + ASK_AFTER_MS).min(ASK_AFTER_MOST_MS)
    }

    /// How long what was lost may take to come: all but the last ask, answered.
    #[must_use]
    pub fn repair_ms(&self, rtt_ms: u64) -> u64 {
        self.ask_after() + u64::from(ASK_AT_MOST - 1) * self.again_after(rtt_ms)
    }

    /// The asks due now, and what is given up.
    pub fn due(&mut self, now_ms: u64, rtt_ms: u64) -> Vec<Vec<u8>> {
        if now_ms.saturating_sub(self.late_at_ms) >= LATE_KEEP_MS {
            self.late_ms = 0;
        }
        let (again, late) = (self.again_after(rtt_ms), self.ask_after());
        let lost = &mut self.lost;
        self.missing.retain(|_, m| {
            let keep = now_ms.saturating_sub(m.since_ms) < MISSING_MS;
            *lost += u64::from(!keep && !m.maybe);
            keep
        });
        let mut seqs = Vec::new();
        for (seq, m) in &mut self.missing {
            let due = match m.asked_ms {
                None => m.since_ms + if m.within { late } else { ASK_AFTER_MS },
                Some(at) if m.asks < ASK_AT_MOST => at + again,
                Some(_) => continue,
            };
            if now_ms >= due {
                m.asked_ms = Some(now_ms);
                m.asks += 1;
                #[allow(clippy::cast_possible_truncation)] // the low half is the number
                seqs.push(*seq as u32);
            }
        }
        // What does not go out counts as asked all the same: it comes up again.
        let mut out = asks(&seqs);
        let may = self.may_ask.unwrap_or(ASKS_AT_ONCE * ASK_SHARE);
        out.truncate(usize::try_from(may / ASK_SHARE).unwrap_or(0));
        let cost = u32::try_from(out.len()).unwrap_or(u32::MAX) * ASK_SHARE;
        self.may_ask = Some(may - cost);
        out
    }

    /// The report due now, if one is.
    pub fn report(&mut self, now_ms: u64) -> Option<Vec<u8>> {
        if self.report_at().is_none_or(|at| now_ms < at) {
            return None;
        }
        let (seq, at) = self.newest_part?;
        // By bytes alone: eight sounds are no picture, and a call of sound
        // has no room for a second report. Any other report is one more
        // telling of the last picture.
        self.again = if self.unreported_bytes >= REPORT_SOME_BYTES {
            REPORT_AGAIN_MS.len()
        } else {
            self.again.saturating_sub(1)
        };
        self.reported_ms = now_ms;
        self.unreported = 0;
        self.unreported_bytes = 0;
        let mut d = MAGIC.to_vec();
        d.push(KIND_REPORT);
        #[allow(clippy::cast_possible_truncation)] // read by differences only
        for n in [seq, at as u32, self.got, self.gaps, self.bytes] {
            d.extend_from_slice(&n.to_be_bytes());
        }
        Some(d)
    }

    fn report_at(&self) -> Option<u64> {
        self.newest_part?;
        let little = self.unreported < REPORT_SOME && self.unreported_bytes < REPORT_SOME_BYTES;
        let after = match (self.unreported, self.unreported_bytes) {
            _ if self.again > 0 && little => REPORT_AGAIN_MS[REPORT_AGAIN_MS.len() - self.again],
            (0, _) => return None,
            (n, b) if n >= REPORT_BUSY || b >= REPORT_BUSY_BYTES => REPORT_BUSY_MS,
            (n, b) if n >= REPORT_SOME || b >= REPORT_SOME_BYTES => REPORT_SOME_MS,
            _ => REPORT_MS,
        };
        Some(self.reported_ms + after)
    }

    /// When [`Heard::due`] or [`Heard::report`] has something to do next.
    #[must_use]
    pub fn next_due(&self, rtt_ms: u64) -> Option<u64> {
        let (again, late) = (self.again_after(rtt_ms), self.ask_after());
        let report = self.report_at();
        self.missing
            .values()
            .map(|m| match m.asked_ms {
                None => m.since_ms + if m.within { late } else { ASK_AFTER_MS },
                Some(at) if m.asks < ASK_AT_MOST => (at + again).min(m.since_ms + MISSING_MS),
                Some(_) => m.since_ms + MISSING_MS,
            })
            .chain(report)
            .min()
    }

    /// Whether anything is missing.
    #[must_use]
    pub fn any_missing(&self) -> bool {
        !self.missing.is_empty()
    }

    /// What was given up since the last call, in wholes: a datagram is one of
    /// several of a large one. What is less than one stays for later.
    pub fn take_lost(&mut self) -> u64 {
        let each = (self.parts_seen / self.wholes_seen.max(1)).max(1);
        let wholes = self.lost / each;
        self.lost -= wholes * each;
        wholes
    }

    /// Datagrams that came after they were asked for, since the last call.
    pub fn take_repaired(&mut self) -> u64 {
        std::mem::take(&mut self.repaired)
    }
}

#[cfg(test)]
#[path = "parts_tests.rs"]
mod tests;
