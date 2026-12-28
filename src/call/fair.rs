//! How large a picture may be where one line carries several: a fair share for each
//! copy, this node's own and those it passes on for others.
//!
//! A publisher sees its own line. Where another passes its picture on to more than it can
//! carry, only that one knows. It says so ([`super::wire::PictureRoom`]), and the picture
//! is made as large as the narrowest line on its way takes, where before what was too much
//! was lost there: of pictures that build on each other, a quarter lost is most of them.

use std::collections::BTreeMap;

use super::types::{MemberIx, StreamId};
use crate::mesh::budget::{LineReading, LINE_FULL_MS};

/// What goes out is counted over at least this long (ms).
pub const COUNTED_OVER_MS: u64 = 1_000;
/// It is said again this often (ms) while it holds.
pub const SAID_EVERY_MS: u64 = 2_000;
/// What was heard holds this long (ms): one message may be lost, or the one who said it
/// gone.
pub const HEARD_FOR_MS: u64 = 5_000;
/// Nobody is told to make a picture smaller than this (bit/s). What does not fit then is
/// for the tree to leave out.
pub const LEAST_BPS: u64 = 50_000;
/// Said where it moved this far down or up. The fall is small: an encoder that is a
/// little over the line for seconds fills it, and half a second of pictures is lost for
/// it in the end.
const FALL: f64 = 0.03;
const RISE: f64 = 0.10;
/// A higher target is told after there was room this long (ms): a camera that is switched
/// on at every short rise is off again at the next fall.
pub const RISES_AFTER_MS: u64 = 5_000;
/// What it was before a fall, when that stood: back to it this soon (ms), if the fall was
/// no longer ago than [`BACK_FOR_MS`]. Somebody else's try on the same line is over then.
const BACK_AFTER_MS: u64 = 2_000;
const BACK_FOR_MS: u64 = 20_000;
/// A fall this soon after the line was silent is for that (ms): it is silent for a moment
/// alone where it stands still for little longer than it may.
const STILL_LATELY_MS: u64 = 1_000;
/// A camera that is off is told again that there is no limit, where there was none before,
/// once there was none for this long (ms).
const OFF_FREE_MS: u64 = 30_000;
/// A target that stands this long (ms) is one the line bears.
const STANDS_MS: u64 = 4_000;
/// One that the line did not bear is not tried again for this long (ms); until then the
/// middle between it and what stands is.
const BAD_FOR_MS: u64 = 30_000;
/// The first rise is by this much, for it may be too much; one after a rise that stood is
/// by [`RISES_ON`], and one beyond what the line did not bear a while ago by
/// [`RISES_PAST`]. "No limit" is a rise like any other: how much the line bears that
/// carried a small picture, nobody knows.
const RISES_BY: f64 = 1.5;
const RISES_ON: f64 = 2.0;
const RISES_PAST: f64 = 1.25;
/// Who gave way does not again before the others said what became of them (ms).
const GIVES_EVERY_MS: u64 = 3_000;
/// A camera that makes less than this share of what it may is as large as it wants to be,
const FILLS: f64 = 0.7;
/// if it does for this long (ms). Then its limit goes.
const CONTENT_AFTER_MS: u64 = 10_000;
/// The least target with a picture in it, sound and picture together (bit/s).
pub const LEAST_TARGET_BPS: u64 = 100_000;
/// What is told where not even that fits: the voice alone.
pub const VOICE_ALONE_BPS: u64 = 50_000;
/// So far the target climbs for a camera that is off (bit/s): it sends nothing, and would
/// never show that it could do with more. An app that had to switch it off has it come
/// back only with some air above the least target, or it would be off again at once.
pub const RETURNS_BPS: u64 = 150_000;
/// The voice alone is told once there was no more room for this long (ms). A small picture
/// that comes with gaps for some seconds is better than none for a quarter of a minute, and
/// after a rise that was too much the line often has no room for that long.
pub const ALONE_AFTER_MS: u64 = 12_000;
/// Where that was told less than [`ALONE_AGAIN_MS`] ago the line is known, and it is told
/// again after this long (ms).
const ALONE_AFTER_AGAIN_MS: u64 = 3_000;
const ALONE_AGAIN_MS: u64 = 60_000;
/// A stream that sends this much less than it may is as large as it wants to be.
const CONTENT: f64 = 0.8;

/// One stream that is passed on.
#[derive(Debug, Default)]
struct Passed {
    bits: u64,
    bps: f64,
    copies: usize,
    /// What its publisher was told last, and when.
    said: Option<(u64, u64)>,
    /// What those it is passed on to said.
    heard: BTreeMap<MemberIx, (u64, u64)>,
}

/// What this node sends for a call, and what it may tell whom.
#[derive(Debug, Default)]
pub struct Shares {
    since_ms: u64,
    streams: BTreeMap<StreamId, Passed>,
    sound_bits: u64,
    sound_bps: f64,
    /// The own sound as the app made it, once.
    own_sound_bits: u64,
    own_sound_bps: f64,
    /// The own picture likewise.
    own_picture_bits: u64,
    own_picture_bps: f64,
}

/// To tell the source of a stream: no larger than this; `u64::MAX` lifts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Say {
    pub stream: StreamId,
    pub bps: u64,
}

impl Shares {
    /// A piece of a picture of somebody's was passed on to `copies`.
    pub fn picture(&mut self, stream: StreamId, bits: u64, copies: usize) {
        let s = self.streams.entry(stream).or_default();
        s.bits += bits;
        s.copies = copies;
    }

    /// Sound went out, own or passed on: `bits` for all its copies.
    pub fn sound(&mut self, bits: u64) {
        self.sound_bits += bits;
    }

    /// The app made `bits` of sound.
    pub fn own_sound(&mut self, bits: u64) {
        self.own_sound_bits += bits;
    }

    /// The app made `bits` of picture.
    pub fn own_picture(&mut self, bits: u64) {
        self.own_picture_bits += bits;
    }

    /// The own picture (bit/s), as the app makes it.
    pub fn own_picture_bps(&self) -> f64 {
        self.own_picture_bps
    }

    /// The own sound (bit/s), as the app makes it.
    pub fn own_sound_bps(&self) -> f64 {
        self.own_sound_bps
    }

    /// One it is passed on to has no room for more than `bps`.
    pub fn heard(&mut self, now_ms: u64, stream: StreamId, from: MemberIx, bps: u64) {
        if let Some(s) = self.streams.get_mut(&stream) {
            s.heard.insert(from, (bps, now_ms));
        }
    }

    /// Everybody has a new number, or none.
    pub fn renumber(&mut self, to: &impl Fn(MemberIx) -> Option<MemberIx>) {
        for s in self.streams.values_mut() {
            let old = std::mem::take(&mut s.heard);
            s.heard = old
                .into_iter()
                .filter_map(|(m, v)| to(m).map(|m| (m, v)))
                .collect();
        }
    }

    /// Close the count, once it ran long enough.
    #[allow(clippy::cast_precision_loss)] // bits of a second or two
    pub fn roll(&mut self, now_ms: u64) {
        let ms = now_ms.saturating_sub(self.since_ms);
        if ms < COUNTED_OVER_MS {
            return;
        }
        let per_s = |bits: u64| bits as f64 * 1_000.0 / ms as f64;
        self.since_ms = now_ms;
        self.sound_bps = per_s(std::mem::take(&mut self.sound_bits));
        self.own_sound_bps = per_s(std::mem::take(&mut self.own_sound_bits));
        self.own_picture_bps = per_s(std::mem::take(&mut self.own_picture_bits));
        for s in self.streams.values_mut() {
            s.bps = per_s(std::mem::take(&mut s.bits));
            s.heard
                .retain(|_, (_, at)| now_ms.saturating_sub(*at) < HEARD_FOR_MS);
        }
        // One that stopped is forgotten, unless its publisher still goes by what it heard.
        self.streams
            .retain(|_, s| s.bps > 0.0 || s.said.is_some_and(|(b, _)| b != u64::MAX));
    }

    /// What is passed on for others, pictures only (bit/s, all copies).
    #[allow(clippy::cast_precision_loss)]
    pub fn passed_bps(&self) -> f64 {
        self.streams.values().map(|s| s.bps * s.copies as f64).sum()
    }

    /// The largest rate each copy may have on a line that leaves media `media_bps`, with
    /// `own` copies of an own picture on it. Who wants less leaves the rest to the others.
    #[allow(clippy::cast_precision_loss)]
    pub fn fair_bps(&self, media_bps: f64, own: usize) -> f64 {
        let mut left = (media_bps - self.sound_bps).max(0.0);
        let mut copies = own as f64;
        // What a stream wants: all it can get where it goes by what it was told.
        let mut wants: Vec<(f64, f64)> = Vec::new();
        for s in self.streams.values().filter(|s| s.bps > 0.0) {
            copies += s.copies as f64;
            let held = s
                .said
                .is_some_and(|(b, _)| b != u64::MAX && s.bps >= b as f64 * CONTENT);
            wants.push((if held { f64::INFINITY } else { s.bps }, s.copies as f64));
        }
        wants.sort_by(|a, b| a.0.total_cmp(&b.0));
        for (want, n) in wants {
            if copies <= 0.0 || want >= left / copies {
                break;
            }
            left -= want * n;
            copies -= n;
        }
        if copies > 0.0 {
            left / copies
        } else {
            f64::INFINITY
        }
    }

    /// What is to be said now, where each copy may have `fair` bit/s on the wire, of which
    /// `media_share` is picture; `None`: this line has no limit.
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    pub fn to_say(&mut self, now_ms: u64, fair: Option<f64>, media_share: f64) -> Vec<Say> {
        let mut out = Vec::new();
        for (stream, s) in &mut self.streams {
            let fresh = |at: u64| now_ms.saturating_sub(at) < HEARD_FOR_MS;
            let below = s.heard.values().filter(|(_, at)| fresh(*at));
            let below = below.map(|(b, _)| *b).min().unwrap_or(u64::MAX);
            let told = s.said.map(|(b, _)| b).filter(|b| *b != u64::MAX);
            // Its own line binds a stream that wants more than its share, or that is as
            // small as it is because it was told to be.
            let binds =
                fair.filter(|f| s.bps > *f || told.is_some_and(|b| s.bps >= b as f64 * CONTENT));
            let here = binds.map_or(u64::MAX, |f| ((f * media_share) as u64).max(LEAST_BPS));
            let bps = here.min(below);
            let due = match s.said {
                None | Some((u64::MAX, _)) => bps != u64::MAX,
                Some(_) if bps == u64::MAX => true,
                Some((last, at)) => {
                    let (now, last) = (bps as f64, last as f64);
                    now < last * (1.0 - FALL)
                        || now > last * (1.0 + RISE)
                        || now_ms.saturating_sub(at) >= SAID_EVERY_MS
                }
            };
            if due {
                s.said = Some((bps, now_ms));
                out.push(Say {
                    stream: *stream,
                    bps,
                });
            }
        }
        out
    }
}

/// What a publisher was told by those who pass its streams on.
#[derive(Debug, Default)]
pub struct Told(BTreeMap<(StreamId, MemberIx), (u64, u64)>);

impl Told {
    /// `from` has no room for more than `bps` of `stream`.
    pub fn heard(&mut self, now_ms: u64, stream: StreamId, from: MemberIx, bps: u64) {
        if bps == u64::MAX {
            self.0.remove(&(stream, from));
        } else {
            self.0.insert((stream, from), (bps.max(LEAST_BPS), now_ms));
        }
    }

    /// The narrowest of them now.
    pub fn least(&mut self, now_ms: u64) -> Option<u64> {
        self.0
            .retain(|_, (_, at)| now_ms.saturating_sub(*at) < HEARD_FOR_MS);
        self.0.values().map(|(b, _)| *b).min()
    }

    /// Everybody has a new number, or none.
    pub fn renumber(&mut self, to: &impl Fn(MemberIx) -> Option<MemberIx>) {
        let old = std::mem::take(&mut self.0);
        self.0 = old
            .into_iter()
            .filter_map(|((s, m), v)| to(m).map(|m| ((s, m), v)))
            .collect();
    }
}

/// What the others that are held to a limit were told. Links that run through a third
/// one's node share its line, and it has only its own in view. Each finds its size there by
/// itself, and grows and shrinks in proportion, so that who is large stays large and the
/// others are left with nothing. So whoever has such a link says what it is held to, and
/// where there is no room who has more than the mean goes down to it.
#[derive(Debug, Default)]
pub struct Others {
    held: BTreeMap<MemberIx, (u64, u64)>,
    gave: Option<u64>,
    said: Option<u64>,
}

impl Others {
    /// `from` is held to `bps`.
    pub fn heard(&mut self, now_ms: u64, from: MemberIx, bps: u64) {
        self.held.insert(from, (bps, now_ms));
    }

    /// Everybody has a new number, or none.
    pub fn renumber(&mut self, to: &impl Fn(MemberIx) -> Option<MemberIx>) {
        let old = std::mem::take(&mut self.held);
        self.held = old
            .into_iter()
            .filter_map(|(m, v)| to(m).map(|m| (m, v)))
            .collect();
    }

    /// Whether it is time to tell the others again what this node is held to.
    pub fn says(&mut self, now_ms: u64) -> bool {
        let due = self
            .said
            .is_none_or(|at| now_ms.saturating_sub(at) >= SAID_EVERY_MS);
        if due {
            self.said = Some(now_ms);
        }
        due
    }

    /// The own line has no room. Where this node, held to `told`, has more than its part of
    /// it: the mean of all that are held.
    pub fn gives_way(&mut self, now_ms: u64, told: u64) -> Option<u64> {
        self.held
            .retain(|_, (_, at)| now_ms.saturating_sub(*at) < HEARD_FOR_MS);
        let waits = |at| now_ms.saturating_sub(at) < GIVES_EVERY_MS;
        if self.gave.is_some_and(waits) {
            return None;
        }
        let all = self.held.values().map(|(b, _)| *b).sum::<u64>() + told;
        let mean = all / (self.held.len() as u64 + 1);
        if told <= mean + mean / 5 {
            return None;
        }
        self.gave = Some(now_ms);
        Some(mean)
    }
}

/// What the encoder is told: a lower target at once, a higher one after there was room for
/// it, step by step, and where no picture fits for a while that there is room for the
/// voice alone. It finds what the line bears by what stood and what did not.
#[derive(Debug, Default)]
pub struct Steady {
    told: Option<u64>,
    /// Since when.
    since_ms: u64,
    /// Since when there is no room for a picture.
    short: Option<u64>,
    /// When the voice alone was told last.
    alone: Option<u64>,
    /// Since when it could be higher, and the least it was since.
    rising: Option<(u64, u64)>,
    /// What it rose from, until it stands.
    rose: Option<u64>,
    /// The last rise stood.
    stood: bool,
    /// What stood before a fall, and when that was.
    back: Option<(u64, u64)>,
    /// What the line did not bear, and when.
    bad: Option<(u64, u64)>,
    /// Since when there is no limit.
    free: Option<u64>,
    /// When the own line was last silent.
    silent_ms: Option<u64>,
    /// It fell from no limit at all, on a line that stood still.
    still: bool,
    /// It fell from no limit at all, whatever for.
    unbound: bool,
    /// When the camera last made what it may.
    filled_ms: u64,
}

impl Steady {
    /// What was told last; `None`: no limit.
    pub fn told(&self) -> Option<u64> {
        self.told
    }

    /// The camera is as small as it is because it was told to be.
    pub fn holds(&self, now_ms: u64) -> bool {
        self.told.is_some() && now_ms.saturating_sub(self.filled_ms) < CONTENT_AFTER_MS
    }

    fn tell(&mut self, now_ms: u64, bps: u64) -> u64 {
        self.told = Some(bps).filter(|b| *b != u64::MAX);
        (self.rising, self.since_ms, self.filled_ms) = (None, now_ms, now_ms);
        bps
    }

    /// What is heard of the own line. Where it is silent and there was no limit, what falls
    /// falls for that alone, and goes back at once when the line is as it was (#1273). One
    /// with a queue did not only stand still.
    pub fn line(&mut self, now_ms: u64, line: &LineReading) {
        if line.silent {
            self.silent_ms = Some(now_ms);
        } else if line.queue_ms > LINE_FULL_MS {
            (self.silent_ms, self.still) = (None, false);
        }
    }

    /// Down to `bps`, for others have less on the same line. What to tell.
    pub fn give_way(&mut self, now_ms: u64, bps: u64) -> Option<u64> {
        let last = self.told.filter(|l| *l > bps)?;
        (self.rose, self.stood, self.back) = (None, false, None);
        self.bad = Some((last, now_ms));
        Some(self.tell(now_ms, bps))
    }

    /// Where to from `last` with room for more, and after how long; `None`: not yet.
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )] // rates far below 2^52
    fn aim(&self, now_ms: u64, last: u64) -> Option<(u64, u64)> {
        let times = |by: f64| (last as f64 * by) as u64;
        let ago = |at: u64| now_ms.saturating_sub(at);
        if last < LEAST_TARGET_BPS {
            return Some((LEAST_TARGET_BPS, RISES_AFTER_MS));
        }
        if let Some((b, _)) = self.back.filter(|(_, at)| ago(*at) < BACK_FOR_MS) {
            if b > times(1.0 + RISE) {
                return Some((b, BACK_AFTER_MS));
            }
        }
        match self.bad {
            Some((b, at)) if b > last && ago(at) < BAD_FOR_MS => {
                let middle = last + (b - last) / 2;
                (middle > times(1.0 + RISE)).then_some((middle, RISES_AFTER_MS))
            }
            Some(_) => Some((times(RISES_PAST), RISES_AFTER_MS)),
            None if self.stood => Some((times(RISES_ON), RISES_AFTER_MS)),
            None => Some((times(RISES_BY), RISES_AFTER_MS)),
        }
    }

    /// There is room for `room` bit/s of sound and picture now (`None`: no limit), and the
    /// app makes `made`, of which nothing is picture where the camera is not `on`. What to
    /// tell, if anything: `u64::MAX` lifts it. Where it `may_rise` no longer for a moment, a
    /// rise that is due waits for that.
    #[allow(clippy::cast_precision_loss)] // rates far below 2^52
    pub fn next(
        &mut self,
        now_ms: u64,
        room: Option<u64>,
        made: u64,
        on: bool,
        may_rise: bool,
    ) -> Option<u64> {
        let target = match room {
            Some(bps) if bps < LEAST_TARGET_BPS => {
                let since = *self.short.get_or_insert(now_ms);
                // A camera that is off stays off at a short rise.
                let off = self.told == Some(VOICE_ALONE_BPS);
                let known = |at| now_ms.saturating_sub(at) < ALONE_AGAIN_MS;
                let after = if self.alone.is_some_and(known) {
                    ALONE_AFTER_AGAIN_MS
                } else {
                    ALONE_AFTER_MS
                };
                if off || now_ms.saturating_sub(since) >= after {
                    self.alone = Some(now_ms);
                    VOICE_ALONE_BPS
                } else {
                    LEAST_TARGET_BPS
                }
            }
            _ => {
                self.short = None;
                room.unwrap_or(u64::MAX)
            }
        };
        let Some(last) = self.told else {
            self.still = self
                .silent_ms
                .is_some_and(|at| at + STILL_LATELY_MS > now_ms);
            self.unbound = true;
            return (target != u64::MAX).then(|| self.tell(now_ms, target));
        };
        self.free = room.is_none().then(|| self.free.unwrap_or(now_ms));
        if self.still && may_rise && self.free.is_some_and(|at| at + BACK_AFTER_MS <= now_ms) {
            *self = Self::default();
            return Some(self.tell(now_ms, u64::MAX));
        }
        // An app that waits for more than the little it is told while its camera is off would
        // wait for good.
        let gone = |ms| self.free.is_some_and(|at| at + ms <= now_ms);
        if !on && self.unbound && may_rise && last >= RETURNS_BPS && gone(OFF_FREE_MS) {
            *self = Self::default();
            return Some(self.tell(now_ms, u64::MAX));
        }
        // One that is off makes nothing, and that says nothing of what it wants.
        let returns = !on && last < RETURNS_BPS;
        let stands = now_ms.saturating_sub(self.since_ms) >= STANDS_MS;
        if stands && self.rose.take().is_some() {
            (self.stood, self.back) = (true, None);
            // It bears what it did not a while ago.
            self.bad = self.bad.filter(|(_, at)| *at != 0);
        }
        if returns || made as f64 >= last as f64 * FILLS {
            self.filled_ms = now_ms;
        }
        let (t, l) = (target as f64, last as f64);
        if t < l * (1.0 - FALL) {
            if let Some(from) = self.rose.take() {
                self.bad = Some((last, now_ms));
                self.back = Some((from, now_ms));
            } else if stands {
                self.back = Some((last, now_ms));
            }
            self.stood = false;
            return Some(self.tell(now_ms, target));
        }
        if t <= l * (1.0 + RISE) {
            self.rising = None;
            return None;
        }
        let (since, lowest) = self.rising.get_or_insert((now_ms, target));
        *lowest = (*lowest).min(target);
        let (since, lowest) = (*since, *lowest);
        if (made as f64) < l * FILLS && !returns {
            // It does not take what it may already. One that is off is not told that there
            // is no limit: nobody knows what it will want.
            let free = |at| now_ms.saturating_sub(at) >= RISES_AFTER_MS;
            if !on || self.holds(now_ms) || !self.free.is_some_and(free) {
                return None;
            }
            *self = Self::default();
            return Some(self.tell(now_ms, u64::MAX));
        }
        let (aim, after) = if returns && last >= LEAST_TARGET_BPS {
            (RETURNS_BPS, RISES_AFTER_MS)
        } else {
            self.aim(now_ms, last)?
        };
        if !may_rise || now_ms.saturating_sub(since) < after {
            return None;
        }
        self.rose = Some(last);
        if self.bad.is_some_and(|(b, _)| lowest.min(aim) >= b) {
            self.bad = Some((lowest.min(aim), 0));
        }
        Some(self.tell(now_ms, lowest.min(aim)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: StreamId = StreamId([1; 32]);
    const B: StreamId = StreamId([2; 32]);

    /// A second in which each of `streams` sent `bps` to `copies`.
    fn second(s: &mut Shares, now: &mut u64, streams: &[(StreamId, u64, usize)], sound: u64) {
        for (id, bps, copies) in streams {
            s.picture(*id, *bps, *copies);
        }
        s.sound(sound);
        *now += 1_000;
        s.roll(*now);
    }

    /// Three streams to two each and an own one to three, on a line for five megabits with
    /// 1.4 of sound: each of the nine copies may have 400 kbit/s.
    #[test]
    fn each_copy_has_a_fair_share() {
        let (mut s, mut now) = (Shares::default(), 0);
        let c = StreamId([3; 32]);
        let large = [(A, 600_000, 2), (B, 600_000, 2), (c, 600_000, 2)];
        second(&mut s, &mut now, &large, 1_400_000);
        let fair = s.fair_bps(5_000_000.0, 3);
        assert!((fair - 400_000.0).abs() < 1.0, "{fair}");
        // One that wants less leaves it to the others.
        let one_small = [(A, 100_000, 2), (B, 600_000, 2), (c, 600_000, 2)];
        second(&mut s, &mut now, &one_small, 1_400_000);
        let fair = s.fair_bps(5_000_000.0, 3);
        assert!((fair - 3_400_000.0 / 7.0).abs() < 1.0, "{fair}");
        // Where all have what they want and there is no own one, nothing binds.
        let small = [(A, 100_000, 2), (B, 100_000, 2)];
        second(&mut s, &mut now, &small, 0);
        second(&mut s, &mut now, &small, 0);
        assert!(s.fair_bps(5_000_000.0, 0).is_infinite());
    }

    /// A publisher is told when its picture is too large, again while that holds, and
    /// when it no longer does. One that fits hears nothing.
    ///
    /// Would catch: a limit that is lifted because the picture became as small as it was
    /// told to be, after which it grows and is told again, for ever.
    #[test]
    fn a_publisher_is_told_while_it_holds_and_when_it_no_longer_does() {
        let (mut s, mut now) = (Shares::default(), 0);
        second(&mut s, &mut now, &[(A, 900_000, 2), (B, 100_000, 2)], 0);
        let fair = s.fair_bps(1_200_000.0, 0);
        assert!((fair - 500_000.0).abs() < 1.0);
        let say = |stream, bps| Say { stream, bps };
        assert_eq!(s.to_say(now, Some(fair), 0.8), vec![say(A, 400_000)]);
        assert_eq!(s.to_say(now, Some(fair), 0.8), vec![], "said a moment ago");
        // It obeys, and is held to it.
        for _ in 0..10 {
            second(&mut s, &mut now, &[(A, 480_000, 2), (B, 100_000, 2)], 0);
            let fair = s.fair_bps(1_200_000.0, 0);
            assert!((fair - 500_000.0).abs() < 1.0, "{fair}");
            let said = s.to_say(now, Some(fair), 0.8);
            assert!(said.iter().all(|x| *x == say(A, 400_000)), "{said:?}");
        }
        // More room, at once; and none needed any more.
        let fair = s.fair_bps(3_000_000.0, 0);
        assert_eq!(s.to_say(now, Some(fair), 0.8), vec![say(A, 1_120_000)]);
        assert_eq!(s.to_say(now, None, 0.8), vec![say(A, u64::MAX)]);
        assert_eq!(s.to_say(now, None, 0.8), vec![]);
    }

    /// A camera that makes all it may.
    const ALL: u64 = u64::MAX;

    /// A lower target is told at once. A higher one is told after it held for five
    /// seconds, the least it was in them: half as much again, and twice as much once that
    /// stood.
    ///
    /// Would catch: a camera that comes and goes with every short rise.
    #[test]
    fn a_target_falls_at_once_and_rises_when_it_held() {
        let mut s = Steady::default();
        assert_eq!(
            s.next(0, None, ALL, true, true),
            None,
            "never limited: nothing to say"
        );
        assert_eq!(s.next(100, Some(300_000), ALL, true, true), Some(300_000));
        assert_eq!(s.next(200, Some(295_000), ALL, true, true), None);
        assert_eq!(s.next(300, Some(100_000), ALL, true, true), Some(100_000));
        // Up and down again within the time: nothing is told.
        for at in (400..20_000).step_by(100) {
            let up = at / 1_000 % 3 != 0;
            let told = s.next(
                at,
                Some(if up { 400_000 } else { 100_000 }),
                ALL,
                true,
                true,
            );
            assert_eq!(told, None, "at {at}");
        }
        assert_eq!(s.next(20_000, Some(100_000), ALL, true, true), None);
        // It holds: in three steps.
        let mut told = Vec::new();
        for at in (30_000..50_000).step_by(100) {
            let bps = if at == 31_000 { 120_000 } else { 400_000 };
            told.extend(s.next(at, Some(bps), ALL, true, true).map(|b| (at, b)));
        }
        let steps = [(35_000, 120_000), (40_100, 240_000), (45_200, 400_000)];
        assert_eq!(told, steps);
    }

    /// "No limit" is a rise like any other, up to where the camera makes less than it may:
    /// then its limit goes.
    ///
    /// Would catch: a camera that jumps from a tenth of its size to all of it because the
    /// line had room for the tenth, fills it, and is told again, for ever.
    #[test]
    fn a_limit_goes_step_by_step() {
        let (mut s, mut told) = (Steady::default(), Vec::new());
        assert_eq!(s.next(0, Some(100_000), ALL, true, true), Some(100_000));
        for at in (1_000..40_000).step_by(100) {
            // It would like 400 kbit/s.
            let made = s.told().unwrap_or(u64::MAX).min(400_000);
            told.extend(s.next(at, None, made, true, true).map(|b| (at, b)));
        }
        let steps = [
            (6_000, 150_000),
            (11_100, 300_000),
            (16_200, 600_000),
            (26_200, u64::MAX),
        ];
        assert_eq!(told, steps);
        assert_eq!(s.told(), None);
        assert_eq!(
            s.next(70_000, Some(50_000), ALL, true, true),
            Some(LEAST_TARGET_BPS),
            "and it is told again at once"
        );
    }

    /// A line that bears 240 kbit/s, and says a second after a rise that it was too much:
    /// the target finds that by halves, stays there, and tries for more every half minute.
    ///
    /// Would catch: the same rise tried every five seconds, each time at the cost of a
    /// second of pictures; and a camera that starts from the bottom after each.
    #[test]
    fn it_finds_what_a_line_bears() {
        let (mut s, mut told) = (Steady::default(), Vec::new());
        let (mut is, mut since) = (100_000, 0);
        assert_eq!(s.next(0, Some(is), ALL, true, true), Some(is));
        for at in (100..90_000u64).step_by(100) {
            let too_much = is > 240_000 && at - since >= 1_000;
            let room = if too_much { 180_000 } else { 500_000 };
            if let Some(b) = s.next(at, Some(room), ALL, true, true) {
                told.push((at / 1_000, b / 1_000));
                (is, since) = (b, at);
            }
        }
        let want = [
            (5, 150),
            (10, 300),
            (11, 180),
            (16, 240),
            (21, 270),
            (22, 180),
            (24, 240),
            (52, 300),
            (53, 180),
            (55, 240),
            (60, 270),
            (61, 180),
            (63, 240),
        ];
        assert_eq!(told, want);
    }

    /// Somebody else's try on the same line costs this one a moment, not its size.
    #[test]
    fn after_a_short_fall_it_goes_back_to_what_stood() {
        let (mut s, mut told) = (Steady::default(), Vec::new());
        assert_eq!(s.next(0, Some(400_000), ALL, true, true), Some(400_000));
        for at in (100..20_000u64).step_by(100) {
            let room = if (10_000..11_000).contains(&at) {
                150_000
            } else {
                800_000
            };
            // Nothing beyond what it was: that is for the other tests.
            let made = if at < 10_000 { 0 } else { ALL };
            let on = true;
            told.extend(s.next(at, Some(room), made, on, true).map(|b| (at, b)));
        }
        assert_eq!(told[..2], [(10_000, 150_000), (13_000, 400_000)]);
    }

    /// The line stands still for a second. Would catch: a target that climbs back in steps
    /// of five seconds from what an app that sends little was held to (#1273); and one that
    /// goes back at once on a line that turned out to be full.
    #[test]
    fn a_line_that_stood_still_takes_the_limit_with_it() {
        for full in [false, true] {
            let (mut s, mut told) = (Steady::default(), Vec::new());
            for at in (0..12_000).step_by(100) {
                let still = (5_000..5_500).contains(&at);
                let line = LineReading {
                    silent: at == 5_000,
                    queue_ms: if full && at == 5_500 { 400 } else { 0 },
                    ..LineReading::default()
                };
                s.line(at, &line);
                let room = still.then_some(60_000);
                let made = s.told().unwrap_or(200_000).min(200_000);
                told.extend(s.next(at, room, made, true, !still).map(|b| (at, b)));
            }
            let first = (5_000, LEAST_TARGET_BPS);
            let then = if full {
                (10_500, 150_000)
            } else {
                (7_500, u64::MAX)
            };
            assert_eq!(told, [first, then], "full: {full}");
        }
    }

    /// Where no picture fits the camera is told so after twelve seconds, to come back once
    /// one fitted for a while, and the next time after three.
    ///
    /// Would catch: a picture sent into a line that can't carry it, for as long as the
    /// call lasts; a camera switched off because the line had no room for some seconds.
    #[test]
    fn where_no_picture_fits_the_voice_alone_is_told() {
        let mut s = Steady::default();
        assert_eq!(s.next(0, Some(200_000), ALL, true, true), Some(200_000));
        let mut told = Vec::new();
        for at in (1_000..70_000).step_by(100) {
            let room = match at {
                // A dip of two seconds, one that stays but for a moment, and one more.
                27_000..28_000 => 300_000,
                1_000..3_000 | 10_000..30_000 | 60_000.. => 40_000,
                0..10_000 => 200_000,
                _ => 300_000,
            };
            // One that is off makes the sound alone.
            let on = s.told() != Some(VOICE_ALONE_BPS);
            let made = s.told().filter(|_| on).unwrap_or(32_000);
            told.extend(s.next(at, Some(room), made, on, true).map(|b| (at, b)));
        }
        let want = [
            (1_000, LEAST_TARGET_BPS),
            (8_000, 150_000),
            (10_000, LEAST_TARGET_BPS),
            (22_000, VOICE_ALONE_BPS),
            (35_000, LEAST_TARGET_BPS),
            (40_100, 125_000),
            (45_200, 156_250),
            (50_300, 300_000),
            (60_000, LEAST_TARGET_BPS),
            (63_000, VOICE_ALONE_BPS),
        ];
        assert_eq!(told, want);
    }

    /// An app that switches its camera off when it is told the voice alone, and on again
    /// only when there was room for 130 kbit/s for ten seconds.
    ///
    /// Would catch: a target that stays at the least because a camera that is off does not
    /// take even that, and so a camera that never comes back (17 times of 17 in the
    /// server's calls on 5 Mbit/s).
    #[test]
    fn a_camera_that_is_off_is_told_when_it_may_come_back() {
        let (mut s, mut told) = (Steady::default(), Vec::new());
        assert_eq!(s.next(0, Some(100_000), ALL, true, true), Some(100_000));
        for at in (100..90_000u64).step_by(100) {
            let room = match at {
                0..20_000 => Some(40_000),
                20_000..40_000 => Some(400_000),
                _ => None,
            };
            // On again after a minute.
            let on = !(12_000..60_000).contains(&at);
            let made = if on { s.told().unwrap() } else { 32_000 };
            told.extend(s.next(at, room, made, on, true).map(|b| (at, b)));
        }
        let off = [
            (12_100, VOICE_ALONE_BPS),
            (25_000, LEAST_TARGET_BPS),
            (30_100, RETURNS_BPS),
        ];
        assert_eq!(told[..3], off);
        // It stays there while it is off, and goes on from there.
        assert!(
            told[3].0 >= 60_000 && told[3].1 <= 2 * RETURNS_BPS,
            "{told:?}"
        );
    }

    /// Another member had no room for a moment, and the app switched its camera off for it.
    /// Would catch: an app that waits for more than the 150 kbit/s it is told then, for the
    /// rest of the call: the target stood there for seven minutes on a free line.
    #[test]
    fn a_camera_that_is_off_hears_again_that_there_is_no_limit() {
        let (mut s, mut told) = (Steady::default(), Vec::new());
        for at in (0..60_000).step_by(100) {
            let room = (5_000..7_000).contains(&at).then_some(100_000);
            let on = at < 5_100;
            let made = if on { 400_000 } else { 32_000 };
            told.extend(s.next(at, room, made, on, true).map(|b| (at, b)));
        }
        let want = [
            (5_000, LEAST_TARGET_BPS),
            (12_000, RETURNS_BPS),
            (37_000, u64::MAX),
        ];
        assert_eq!(told, want);
    }

    /// Four on one line without room, of whom one is large: it comes down to the mean, and
    /// again, until all are about alike. One who hears of nobody that is held gives nothing.
    ///
    /// Would catch: one that keeps half of a line while three can't show a picture.
    #[test]
    fn who_has_more_gives_way() {
        let (mut o, mut mine) = (Others::default(), 500_000);
        for m in 1..4 {
            o.heard(0, m, 100_000);
        }
        assert_eq!(o.gives_way(5_000, mine), None, "nobody was heard of late");
        let mut told = Vec::new();
        for at in (8_000..20_000).step_by(100) {
            for m in 1..4 {
                o.heard(at, m, 100_000);
            }
            if let Some(b) = o.gives_way(at, mine) {
                told.push((at, b));
                mine = b;
            }
        }
        assert_eq!(told, [(8_000, 200_000), (11_000, 125_000)]);
        assert_eq!(
            o.gives_way(30_000, 100_000),
            None,
            "the smallest never does"
        );
    }

    /// What somebody further down has no room for is passed up, the smallest of all.
    #[test]
    fn the_narrowest_line_on_the_way_counts() {
        let (mut s, mut now) = (Shares::default(), 0);
        second(&mut s, &mut now, &[(A, 900_000, 2)], 0);
        s.heard(now, A, 7, 300_000);
        s.heard(now, A, 8, 200_000);
        let say = |bps| Say { stream: A, bps };
        assert_eq!(s.to_say(now, None, 0.8), vec![say(200_000)]);
        s.heard(now, A, 8, 200_000);
        s.renumber(&|m| (m != 8).then_some(m));
        assert_eq!(s.to_say(now, None, 0.8), vec![say(300_000)]);
        let mut told = Told::default();
        told.heard(0, A, 1, 300_000);
        told.heard(0, B, 2, 10);
        assert_eq!(told.least(1), Some(LEAST_BPS));
        told.heard(4_000, A, 1, 300_000);
        assert_eq!(
            told.least(HEARD_FOR_MS),
            Some(300_000),
            "the other is stale"
        );
        told.heard(5_000, A, 1, u64::MAX);
        assert_eq!(told.least(5_000), None);
    }
}
