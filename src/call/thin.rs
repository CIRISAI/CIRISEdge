//! Where a line does not carry every voice: who goes without (#1271).
//!
//! What goes over is left out, and does not pile up ([`super::parts`]). Left out was
//! whichever sound came when there was no room, and every speaker sends one each 20 ms: the
//! same speaker's always met the full line. A listener had one voice at 55 % for half a
//! minute and the others whole.
//!
//! **The speaker of whom the most went lately goes without next.** If the sound that finds no
//! room is of one of whom less went, it goes, and the next one of whoever had the most stays
//! behind for it. As many are left out as before, and at most one for each speaker goes over.
//! What went is counted and not what was left out here: a voice that comes over another full
//! line arrives with gaps, and takes no second loss as large as that of a whole one.
//!
//! **What is sent in reserve goes first.** A listener has a second source for each speaker,
//! which sends the sound as well. Where a sound was left out of late that one sends a sign of
//! life now and then, and all of it again once there was room for a while.
//!
//! **A sign of life is half a second old** ([`Signs`]). The source in reserve is often the
//! quicker one: the other's sounds stand in the queues of two full lines. A sound that comes
//! ahead of those makes them late: the listener counts a sound's age from the quickest one it
//! had, and puts out in order. One got the signs of life so, five a second, and nothing of
//! what came behind them. (From 47.11.0 on a listener's measure goes by the most of what
//! comes, `recv::AgeFloor`, and that alone would do; the others still need this.)

use std::collections::{BTreeMap, VecDeque};

use super::port::{LinkId, PaceUnit};
use super::types::StreamId;

/// One who sent nothing for so long (ms) has nothing to give up.
const SPEAKS_MS: u64 = 200;
/// A sound was left out this lately (ms): in reserve goes a sign of life alone,
const SHORT_MS: u64 = 30_000;
/// so often (ms),
const ALIVE_MS: u64 = 200;
/// each as long after the others as what comes over full lines at the most (ms).
const SIGN_LATE_MS: u64 = 500;

/// What becomes of a sound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Goes {
    /// It goes out.
    Out,
    /// There is no room, and it is this speaker's turn.
    Over,
    /// It is a second copy, where first ones do not all fit.
    Spare,
    /// The same, and it is kept for a sign of life ([`Signs`]).
    Sign,
}

/// Signs of life of the voices sent in reserve, until they go.
#[derive(Default)]
pub struct Signs {
    waiting: BTreeMap<(LinkId, StreamId), VecDeque<(u64, PaceUnit)>>,
}

impl Signs {
    /// What becomes of a second copy of `of` that `goes` so. Answers what is to go now.
    pub fn next(
        &mut self,
        now_ms: u64,
        of: StreamId,
        unit: &PaceUnit,
        goes: Goes,
    ) -> Vec<PaceUnit> {
        let at = (unit.link, of);
        if goes == Goes::Out {
            // All of it goes again.
            self.waiting.remove(&at);
            return Vec::new();
        }
        if goes == Goes::Sign {
            // Of a voice that ended, or a link that closed, nothing is kept for long.
            self.waiting.retain(|_, q| {
                let last = q.back().map_or(0, |(at, _)| *at);
                now_ms.saturating_sub(last) < 2 * SIGN_LATE_MS
            });
            let q = self.waiting.entry(at).or_default();
            q.push_back((now_ms, unit.clone()));
        }
        let mut due = Vec::new();
        while let Some(q) = self.waiting.get_mut(&at) {
            if q.front()
                .is_none_or(|(at, _)| now_ms.saturating_sub(*at) < SIGN_LATE_MS)
            {
                break;
            }
            due.extend(q.pop_front().map(|(_, unit)| PaceUnit {
                deadline_ms: Some(now_ms + ALIVE_MS),
                ..unit
            }));
        }
        due
    }
}

/// What went lately is counted in so many stretches
const STRETCHES: usize = 10;
/// of this length (ms).
const STRETCH_MS: u64 = 200;

#[derive(Clone, Default)]
struct Voice {
    /// How many sounds went in each of the last stretches, and which the newest is.
    went: [u32; STRETCHES],
    newest: u64,
    /// Its next one stays behind, for another's that went.
    owes: bool,
    at_ms: u64,
}

impl Voice {
    fn roll(&mut self, now_ms: u64) {
        let now = now_ms / STRETCH_MS;
        for past in (self.newest + 1..=now).rev().take(STRETCHES) {
            self.count_of(past, |n| *n = 0);
        }
        self.newest = self.newest.max(now);
    }

    fn count_of(&mut self, stretch: u64, f: impl FnOnce(&mut u32)) {
        let at = usize::try_from(stretch % STRETCHES as u64).unwrap_or(0);
        if let Some(n) = self.went.get_mut(at) {
            f(n);
        }
    }

    fn goes(&mut self) {
        self.count_of(self.newest, |n| *n += 1);
    }

    fn lately(&self) -> u32 {
        self.went.iter().sum()
    }
}

/// The voices on one link.
#[derive(Default)]
pub struct Thin {
    voices: BTreeMap<StreamId, Voice>,
    /// When a second copy last went, by speaker.
    spare: BTreeMap<StreamId, u64>,
    /// When a sound was last left out.
    short: Option<u64>,
}

impl Thin {
    /// A sound of `of` is to go out, a second copy if `spare`, and there is `room` or not.
    pub fn next(&mut self, now_ms: u64, of: StreamId, spare: bool, room: bool) -> Goes {
        if !room {
            self.short = Some(now_ms);
        }
        if spare {
            return self.spare(now_ms, of, room);
        }
        self.voices
            .retain(|s, v| *s == of || now_ms.saturating_sub(v.at_ms) < SPEAKS_MS);
        // Who begins has nothing to make up for, and nothing to be made up to it.
        let least = self.voices.values().min_by_key(|v| v.lately()).cloned();
        self.voices.entry(of).or_insert_with(|| Voice {
            owes: false,
            ..least.unwrap_or_default()
        });
        for v in self.voices.values_mut() {
            v.roll(now_ms);
        }
        let Some(me) = self.voices.get_mut(&of) else {
            return Goes::Out;
        };
        me.at_ms = now_ms;
        if std::mem::take(&mut me.owes) {
            return Goes::Over;
        }
        let mine = me.lately();
        if !room {
            let most = self
                .voices
                .values_mut()
                .filter(|v| !v.owes && v.lately() > mine)
                .max_by_key(|v| v.lately());
            match most {
                Some(v) => v.owes = true,
                None => return Goes::Over,
            }
        }
        if let Some(me) = self.voices.get_mut(&of) {
            me.goes();
        }
        Goes::Out
    }

    fn spare(&mut self, now_ms: u64, of: StreamId, room: bool) -> Goes {
        let short = |at| now_ms.saturating_sub(at) < SHORT_MS;
        self.spare
            .retain(|_, at| now_ms.saturating_sub(*at) < ALIVE_MS);
        let short = self.short.is_some_and(short);
        if !room || (short && self.spare.contains_key(&of)) {
            return Goes::Spare;
        }
        self.spare.insert(of, now_ms);
        if short {
            Goes::Sign
        } else {
            Goes::Out
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn voice(n: u8) -> StreamId {
        StreamId([n; 32])
    }

    /// Three who speak in the same beat over a line that takes `fits` of a hundred sounds:
    /// how many of each hundred go, by speaker and stretch of two seconds, and all together.
    fn three(fits: u32) -> (Vec<[u32; 3]>, u32) {
        // One that goes where there is no room makes that much less room for the next.
        let (mut t, mut credit, mut all) = (Thin::default(), 0i64, 0);
        let mut out = Vec::new();
        for _ in 0..10 {
            let mut went = [0; 3];
            for beat in 0..100u64 {
                let now = (out.len() as u64 * 100 + beat) * 20;
                // What one beat leaves over is there for the next one's first.
                credit = (credit + 3 * i64::from(fits)).min(400);
                for n in 0..3u8 {
                    let room = credit >= 100;
                    if t.next(now, voice(n), false, room) == Goes::Out {
                        credit -= 100;
                        went[usize::from(n)] += 1;
                        all += 1;
                    }
                }
            }
            out.push(went);
        }
        (out, all)
    }

    /// Would catch: the loss of a full line on the speaker who comes last in the beat, at 55
    /// of a hundred for half a minute, beside two that are whole; and a rule that shares it
    /// and leaves out more.
    #[test]
    fn a_line_that_is_full_takes_as_much_from_each() {
        for fits in [50, 70, 80, 93] {
            let (went, all) = three(fits);
            for (i, w) in went.iter().enumerate() {
                let (most, least) = (w.iter().max().unwrap(), w.iter().min().unwrap());
                assert!(most - least <= 3, "{fits}: {w:?} in stretch {i}");
            }
            let could = 30 * fits;
            assert!(all.abs_diff(could) <= 40, "{fits}: {all} of {could} went");
        }
        assert_eq!(three(100).1, 3_000, "with room all of it goes");
    }

    /// A voice that came over another full line has every second sound only. This line takes
    /// seven of ten of what three whole ones are.
    ///
    /// Would catch: one that takes as many from it as from the whole ones. At the third
    /// listener a voice came at a quarter so, and the others at eight of ten.
    #[test]
    fn a_voice_that_arrives_with_gaps_loses_no_more() {
        let (mut t, mut credit) = (Thin::default(), 0i64);
        let mut went = [0u32; 3];
        for beat in 0..1_000u64 {
            credit = (credit + 210).min(400);
            for n in 0..3u8 {
                if n == 1 && beat % 2 == 1 {
                    continue;
                }
                if t.next(beat * 20, voice(n), false, credit >= 100) == Goes::Out {
                    credit -= 100;
                    went[usize::from(n)] += 1;
                }
            }
        }
        assert!(went[1] >= 480, "all of its 500: {went:?}");
        assert!(went[0].abs_diff(went[2]) <= 10, "{went:?}");
        assert!(went.iter().sum::<u32>() >= 2_050, "{went:?}");
    }

    /// One who has stopped speaking gives nothing up for the others, and one who begins is
    /// not made to lose what the others have lost before.
    #[test]
    fn who_is_silent_or_begins_has_no_debts() {
        let mut t = Thin::default();
        assert_eq!(t.next(0, voice(1), false, true), Goes::Out);
        assert_eq!(t.next(0, voice(2), false, false), Goes::Over);
        // The first is silent from here on: there is nobody else to take it from.
        for at in (SPEAKS_MS..2_000).step_by(20) {
            assert_eq!(t.next(at, voice(2), false, false), Goes::Over);
        }
        // Whoever begins now takes turns with it at once.
        let mut lost = [0; 2];
        for at in (2_000..4_000).step_by(20) {
            for n in [2, 3] {
                let went = t.next(at, voice(n), false, false) == Goes::Out;
                lost[usize::from(n) - 2] += usize::from(!went);
            }
        }
        assert!(lost[0].abs_diff(lost[1]) <= 2, "{lost:?}");
    }

    /// Would catch: second copies on a line that has no room for the first ones; a source in
    /// reserve that falls silent, and is taken for dead; and one that stays thin for good.
    #[test]
    fn a_second_copy_gives_way_and_comes_back() {
        let mut t = Thin::default();
        let mut sent = |from: u64, to: u64, room: bool, as_: Goes| {
            let beats = (from..to).step_by(20);
            beats
                .filter(|at| t.next(*at, voice(1), true, room) == as_)
                .count()
        };
        assert_eq!(sent(0, 2_000, true, Goes::Out), 100, "room: all of it");
        assert_eq!(sent(2_000, 2_020, false, Goes::Spare), 1);
        let signs = sent(2_020, 32_000, true, Goes::Sign);
        assert_eq!(signs, 150, "a sign of life, five a second");
        assert_eq!(
            sent(32_000, 34_000, true, Goes::Out),
            100,
            "all of it again"
        );
    }

    /// Would catch: a sign of life that is the newest sound. It came ahead of all that stood
    /// in the queues of the other source, and made it late: 16 of 150 sounds were heard.
    #[test]
    fn a_sign_of_life_is_no_newer_than_what_comes_over_full_lines() {
        let (mut t, mut signs) = (Thin::default(), Signs::default());
        let unit = |at: u64| PaceUnit {
            class: super::super::types::Class::Audio,
            link: LinkId(7),
            bytes: std::sync::Arc::from(at.to_be_bytes().as_slice()),
            wire_bytes: 100,
            deadline_ms: Some(at + 400),
            lane: super::super::port::Lane::Datagram,
            picture: None,
        };
        let mut went = Vec::new();
        for at in (0..4_000u64).step_by(20) {
            let goes = t.next(at, voice(1), true, at != 0);
            assert_ne!(goes, Goes::Out, "at {at}: it was short lately");
            for u in signs.next(at, voice(1), &unit(at), goes) {
                let made = u64::from_be_bytes(u.bytes[..].try_into().unwrap());
                assert!(u.deadline_ms.is_some_and(|d| d > at), "it still goes");
                went.push((at, at - made));
            }
        }
        assert!(went.iter().all(|(_, age)| *age >= SIGN_LATE_MS), "{went:?}");
        let gaps = went.windows(2).map(|w| w[1].0 - w[0].0);
        assert!(gaps.clone().all(|ms| ms <= 2 * ALIVE_MS), "{went:?}");
        assert!(went.len() >= 16, "{went:?}");
    }
}
