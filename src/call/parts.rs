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
//! 4    1    kind      1 a part, 2 a part again, 3 an ask
//!           a part again: the number of the datagram it repeats, u32
//!           a part:       unit u64, index u8, count u8, then its bytes
//!           an ask:       (first u32, more u8) for each run that is missing
//! ```
//!
//! `unit` is the hop counter the whole was sealed at: said, and no longer guessed
//! from what was lost. A part again is the same bytes under a new number of the
//! link's, so no nonce is ever used twice.
//!
//! **Only between two that both know it.** Each end says so in its [`Carries`]
//! message, which an older one drops unread, and nothing here is sent to an end
//! that has not said it. The older form starts with a stream id, a hash, so the two
//! are told apart by [`MAGIC`]; a publisher draws again if its own id begins so.
//!
//! [`Carries`]: super::wire::Carries

use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// The first bytes of every datagram in this form.
pub const MAGIC: [u8; 4] = [0xC1, 0x51, 0x8B, 0x7E];
const KIND_PART: u8 = 1;
const KIND_AGAIN: u8 = 2;
const KIND_ASK: u8 = 3;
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
/// Datagrams missing at once on one link: past it the oldest are given up.
const MAX_MISSING: usize = 2_048;
/// How long a datagram may be behind the ones after it before it is asked for.
pub const ASK_AFTER_MS: u64 = 5;
/// The least time between two asks for one datagram.
const ASK_AGAIN_MIN_MS: u64 = 20;
/// How often one datagram is asked for.
const ASK_AT_MOST: u8 = 8;
/// After this long a missing datagram is given up: the frame it belongs to has
/// been too.
const MISSING_MS: u64 = 400;
/// The most runs one ask names.
const RUNS_PER_ASK: usize = 64;

/// How long the sender keeps what it sent.
const KEEP_MS: u64 = 1_000;
/// How many bytes of it, for one link.
const KEEP_BYTES: usize = 6 << 20;
/// Of what is sent, this part may be sent again: a line that loses more is full,
/// and more would make it worse.
const AGAIN_SHARE: usize = 5;
/// What may be sent again at once.
const AGAIN_BURST: usize = 256 << 10;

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
    at_ms: u64,
    deadline_ms: u64,
    bytes: Vec<u8>,
}

/// What one link sent of late, to send it again when it is asked for.
#[derive(Default)]
pub struct Sent {
    kept: VecDeque<Kept>,
    bytes: usize,
    /// How many bytes may still be sent again, times [`AGAIN_SHARE`].
    room: Option<usize>,
}

impl Sent {
    /// `bytes` went out as the link's datagram `seq`. Worth nothing after
    /// `deadline_ms`.
    pub fn note(&mut self, now_ms: u64, seq: u32, deadline_ms: u64, bytes: Vec<u8>) {
        let room = self.room.unwrap_or(AGAIN_BURST * AGAIN_SHARE);
        self.room = Some((room + bytes.len()).min(AGAIN_BURST * AGAIN_SHARE));
        self.bytes += bytes.len();
        self.kept.push_back(Kept {
            seq,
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

    /// What to send again for an ask of `seqs`, and how many more were still held
    /// and good, but over what may be sent again.
    pub fn again(&mut self, now_ms: u64, seqs: &[u32]) -> (Vec<Vec<u8>>, usize) {
        let mut out = Vec::new();
        let mut over = 0;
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
            let Some(k) = self.kept.get(i).filter(|k| now_ms < k.deadline_ms) else {
                continue;
            };
            let room = self.room.unwrap_or(0);
            if room < k.bytes.len() * AGAIN_SHARE {
                over += 1;
                continue;
            }
            self.room = Some(room - k.bytes.len() * AGAIN_SHARE);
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
}

impl Heard {
    /// The link's datagram `seq` came: what is missing before it is noted.
    pub fn number(&mut self, now_ms: u64, seq: u32) {
        let Some(newest) = self.newest else {
            // An earlier call may have used the link: nothing before is ours.
            self.newest = Some(u64::from(seq) + (1 << 32));
            return;
        };
        let at = Self::unwrap(newest, seq);
        if at <= newest {
            self.missing.remove(&at);
            return;
        }
        let from = (newest + 1).max(at.saturating_sub(MAX_MISSING as u64));
        self.lost += from - (newest + 1);
        for k in from..at {
            self.missing.insert(
                k,
                Missing {
                    since_ms: now_ms,
                    asked_ms: None,
                    asks: 0,
                },
            );
        }
        while self.missing.len() > MAX_MISSING {
            self.missing.pop_first();
            self.lost += 1;
        }
        self.newest = Some(at);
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

    /// How long what was lost may take to come: all but the last ask, answered.
    #[must_use]
    pub fn repair_ms(&self, rtt_ms: u64) -> u64 {
        ASK_AFTER_MS + u64::from(ASK_AT_MOST - 1) * self.again_after(rtt_ms)
    }

    /// The asks due now, and what is given up.
    pub fn due(&mut self, now_ms: u64, rtt_ms: u64) -> Vec<Vec<u8>> {
        let again = self.again_after(rtt_ms);
        let before = self.missing.len();
        self.missing
            .retain(|_, m| now_ms.saturating_sub(m.since_ms) < MISSING_MS);
        self.lost += (before - self.missing.len()) as u64;
        let mut seqs = Vec::new();
        for (seq, m) in &mut self.missing {
            let due = match m.asked_ms {
                None => m.since_ms + ASK_AFTER_MS,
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
        asks(&seqs)
    }

    /// When [`Heard::due`] has something to do next.
    #[must_use]
    pub fn next_due(&self, rtt_ms: u64) -> Option<u64> {
        let again = self.again_after(rtt_ms);
        self.missing
            .values()
            .map(|m| match m.asked_ms {
                None => m.since_ms + ASK_AFTER_MS,
                Some(at) if m.asks < ASK_AT_MOST => (at + again).min(m.since_ms + MISSING_MS),
                Some(_) => m.since_ms + MISSING_MS,
            })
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
