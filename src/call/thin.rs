//! Where a line does not carry every voice: who goes without (#1271).
//!
//! What goes over is left out, and does not pile up ([`super::parts`]). Left out was
//! whichever sound came when there was no room, and every speaker sends one each 20 ms: the
//! same speaker's always met the full line. A listener had one voice at 55 % for half a
//! minute and the others whole.
//!
//! **The speaker who lost the least goes without next.** If the sound that finds no room is
//! of one who lost more, it goes, and the next one of whoever lost the least stays behind for
//! it. As many are left out as before, and at most one for each speaker goes over.
//!
//! **What is sent in reserve goes first.** A listener has a second source for each speaker,
//! which sends the sound as well. Where a sound was left out of late that one sends a sign of
//! life now and then, and all of it again once there was room for a while.

use std::collections::BTreeMap;

use super::types::StreamId;

/// One who sent nothing for so long (ms) has nothing to give up.
const SPEAKS_MS: u64 = 200;
/// A sound was left out this lately (ms): in reserve goes a sign of life alone,
const SHORT_MS: u64 = 10_000;
/// so often (ms).
const ALIVE_MS: u64 = 200;

/// What becomes of a sound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Goes {
    /// It goes out.
    Out,
    /// There is no room, and it is this speaker's turn.
    Over,
    /// It is a second copy, where first ones do not all fit.
    Spare,
}

struct Voice {
    /// How many more than the one who lost the least.
    lost: u32,
    /// Its next one stays behind, for another's that went.
    owes: bool,
    at_ms: u64,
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
        // Who begins has nothing to make up for.
        let most = self.voices.values().map(|v| v.lost).max().unwrap_or(0);
        let me = self.voices.entry(of).or_insert(Voice {
            lost: most,
            owes: false,
            at_ms: now_ms,
        });
        me.at_ms = now_ms;
        if std::mem::take(&mut me.owes) {
            return Goes::Over;
        }
        if room {
            return Goes::Out;
        }
        let mine = me.lost;
        let least = self
            .voices
            .values_mut()
            .filter(|v| !v.owes && v.lost < mine)
            .min_by_key(|v| v.lost);
        let goes = if let Some(v) = least {
            v.lost += 1;
            v.owes = true;
            Goes::Out
        } else {
            if let Some(me) = self.voices.get_mut(&of) {
                me.lost += 1;
            }
            Goes::Over
        };
        let least = self.voices.values().map(|v| v.lost).min().unwrap_or(0);
        for v in self.voices.values_mut() {
            v.lost -= least;
        }
        goes
    }

    fn spare(&mut self, now_ms: u64, of: StreamId, room: bool) -> Goes {
        let short = |at| now_ms.saturating_sub(at) < SHORT_MS;
        self.spare
            .retain(|_, at| now_ms.saturating_sub(*at) < ALIVE_MS);
        if !room || (self.short.is_some_and(short) && self.spare.contains_key(&of)) {
            return Goes::Spare;
        }
        self.spare.insert(of, now_ms);
        Goes::Out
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
        let mut sent = |from: u64, to: u64, room: bool| {
            let beats = (from..to).step_by(20);
            beats
                .filter(|at| t.next(*at, voice(1), true, room) == Goes::Out)
                .count()
        };
        assert_eq!(sent(0, 2_000, true), 100, "there is room: all of it");
        assert_eq!(sent(2_000, 2_020, false), 0);
        assert_eq!(
            sent(2_020, 12_000, true),
            50,
            "a sign of life, five a second"
        );
        assert_eq!(sent(12_000, 14_000, true), 100, "and all of it again");
    }
}
