//! v45.1 — RECV, the cumulative receiver report on a datagram media link
//! (`docs/design/45.1-admission-uplink.md` §2.1, §2.5, on the media-path
//! branch; registry `45.1-wire-registry.md` §1: C3 kind 0x09, CAPS bit 7).
//! The pure parts, clocked by the caller: what a receiver tallies per
//! inbound link ([`LinkTally`]) and how a sender folds a report into what
//! its uplink delivered ([`LegFold`]).
//!
//! **Why.** A datagram carries no delivery proof, so on a datagram leg the
//! sender used to count what it accepted as delivered, and its uplink meter
//! could neither learn nor lower a ceiling from loss past it (CIRISEdge#975).
//! A receiver now says, once a second, what it opened; the sender folds the
//! deltas, never past what it sent.
//!
//! **Counters are cumulative** from the link's start, so a lost report costs
//! nothing: the next one carries the same totals.

use std::collections::VecDeque;

use crate::transport::realtime_av_alm::controller::wire::RecvReport;

/// Most `(counter, cumulative bytes)` entries a sender keeps per leg.
pub const RECV_RING_MAX: usize = 4_096;

/// What a receiver opened on one inbound link, cumulative, and whether
/// anything arrived since its last report.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinkTally {
    next_hop: u64,
    opened: u64,
    opened_bytes: u64,
    lag_skipped: u32,
    fresh: bool,
}

impl LinkTally {
    /// A chunk's outer hop seal opened at counter `hop`; its wire was
    /// `bytes` long. Counted before the source check: this measures the
    /// transport, not the chunk's authenticity.
    pub fn on_opened(&mut self, hop: u64, bytes: u64) {
        self.next_hop = self.next_hop.max(hop.saturating_add(1));
        self.opened = self.opened.saturating_add(1);
        self.opened_bytes = self.opened_bytes.saturating_add(bytes);
        self.fresh = true;
    }

    /// This node dropped a chunk by age before opening it (its own lag).
    pub fn on_lag_skipped(&mut self) {
        self.lag_skipped = self.lag_skipped.saturating_add(1);
        self.fresh = true;
    }

    /// The report for `link` when anything arrived since the last one (a
    /// link that carried nothing sends nothing).
    pub fn take_report(&mut self, link: [u8; 16]) -> Option<RecvReport> {
        if !self.fresh {
            return None;
        }
        self.fresh = false;
        let mut link_tag = [0u8; 8];
        link_tag.copy_from_slice(&link[..8]);
        Some(RecvReport {
            link_tag,
            next_hop: self.next_hop,
            opened: self.opened,
            opened_bytes: self.opened_bytes,
            lag_skipped: self.lag_skipped,
        })
    }
}

/// What one report came to at its sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fold {
    /// Folded: chunks whose fate the receiver now knows, how many of them
    /// it lost, and the bytes it opened (never past what this node sent
    /// there; `clamped` when the report claimed more).
    Folded {
        /// Δ`next_hop`.
        judged: u64,
        /// `judged` − the chunks it opened among them.
        lost: u64,
        /// min(Δ`opened_bytes`, bytes sent in that range).
        delivered: u64,
        /// The report claimed more bytes than were sent.
        clamped: bool,
    },
    /// For another link (the leg was re-dialled): ignored.
    OtherLink,
    /// Names a counter this node never sent: ignored.
    Ahead,
    /// Counts that cannot be (more opened than judged, more bytes than any
    /// chunk could carry): ignored.
    Inconsistent,
    /// A counter went backwards, or the last report is older than what this
    /// node remembers: the report is the new baseline, nothing folded.
    Rebased,
}

impl Fold {
    /// The stable counter label for an outcome other than `Folded`.
    #[must_use]
    pub const fn label(self) -> Option<&'static str> {
        match self {
            Self::Folded { clamped: true, .. } => Some(crate::observability::ALM_RECV_CLAMPED),
            Self::Folded { .. } => None,
            Self::OtherLink => Some(crate::observability::ALM_RECV_OTHER_LINK),
            Self::Ahead => Some(crate::observability::ALM_RECV_AHEAD),
            Self::Inconsistent => Some(crate::observability::ALM_RECV_INCONSISTENT),
            Self::Rebased => Some(crate::observability::ALM_RECV_REBASED),
        }
    }
}

/// A sender's fold for one datagram leg whose peer reports.
#[derive(Debug, Clone)]
pub struct LegFold {
    link: [u8; 16],
    /// The largest chunk the leg can carry (bytes), for the consistency
    /// check.
    max_chunk: u64,
    last: RecvReport,
    /// `(counter, cumulative bytes sent after it)`, counters ascending.
    ring: VecDeque<(u64, u64)>,
    /// The ring dropped its oldest entry at least once.
    pruned: bool,
    sent: u64,
    /// When the last report was folded (ms) and what it delivered: the
    /// leg's reported delivery rate.
    last_at: Option<u64>,
    delivered_bps: Option<u64>,
}

impl LegFold {
    /// A fold for the leg on `link`, carrying chunks of at most `max_chunk`
    /// bytes.
    #[must_use]
    pub fn new(link: [u8; 16], max_chunk: u64) -> Self {
        let mut link_tag = [0u8; 8];
        link_tag.copy_from_slice(&link[..8]);
        Self {
            link,
            max_chunk: max_chunk.max(1),
            last: RecvReport {
                link_tag,
                next_hop: 0,
                opened: 0,
                opened_bytes: 0,
                lag_skipped: 0,
            },
            ring: VecDeque::new(),
            pruned: false,
            sent: 0,
            last_at: None,
            delivered_bps: None,
        }
    }

    /// The leg's link.
    #[must_use]
    pub const fn link(&self) -> [u8; 16] {
        self.link
    }

    /// A chunk of `bytes` went out at `counter`.
    pub fn on_sent(&mut self, counter: u64, bytes: u64) {
        self.sent = self.sent.saturating_add(bytes);
        if self.ring.len() >= RECV_RING_MAX {
            self.ring.pop_front();
            self.pruned = true;
        }
        self.ring.push_back((counter, self.sent));
    }

    /// Bytes sent at counters below `hop` (`None` when the ring no longer
    /// reaches back that far).
    fn sent_below(&self, hop: u64) -> Option<u64> {
        let idx = self.ring.partition_point(|(c, _)| *c < hop);
        if idx > 0 {
            // The last send below `hop` carries the total of every one
            // before it, pruned ones included.
            return Some(self.ring[idx - 1].1);
        }
        // Every send the ring holds is at or past `hop`: none below it
        // unless the ring dropped some.
        (!self.pruned).then_some(0)
    }

    /// The report `r` arrived at `now`; `next_counter` is the leg's next hop
    /// counter (nothing at or past it was ever sent).
    pub fn on_report(&mut self, now_ms: u64, r: &RecvReport, next_counter: u64) -> Fold {
        if r.link_tag[..] != self.link[..8] {
            return Fold::OtherLink;
        }
        if r.next_hop > next_counter {
            return Fold::Ahead;
        }
        if r.opened > r.next_hop || r.opened_bytes > r.opened.saturating_mul(self.max_chunk) {
            return Fold::Inconsistent;
        }
        let l = self.last;
        if r.next_hop < l.next_hop || r.opened < l.opened || r.opened_bytes < l.opened_bytes {
            self.rebase(r);
            return Fold::Rebased;
        }
        let (Some(from), Some(to)) = (self.sent_below(l.next_hop), self.sent_below(r.next_hop))
        else {
            self.rebase(r);
            return Fold::Rebased;
        };
        let judged = r.next_hop - l.next_hop;
        let opened = (r.opened - l.opened).min(judged);
        let sent = to.saturating_sub(from);
        let claimed = r.opened_bytes - l.opened_bytes;
        let delivered = claimed.min(sent);
        self.delivered_bps = self
            .last_at
            .filter(|t| now_ms > *t)
            .map(|t| delivered.saturating_mul(8_000) / (now_ms - t));
        self.last = *r;
        self.last_at = Some(now_ms);
        Fold::Folded {
            judged,
            lost: judged - opened,
            delivered,
            clamped: claimed > sent,
        }
    }

    fn rebase(&mut self, r: &RecvReport) {
        self.last = *r;
        self.last_at = None;
        self.delivered_bps = None;
    }

    /// The leg's reported delivery over the last report interval (bits/s):
    /// `None` until two reports were folded.
    #[must_use]
    pub const fn delivered_bps(&self) -> Option<u64> {
        self.delivered_bps
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const L: [u8; 16] = [7; 16];
    const OTHER: [u8; 16] = [8; 16];

    fn report(t: &LinkTally) -> RecvReport {
        let mut t = *t;
        t.fresh = true;
        t.take_report(L).expect("a report")
    }

    /// A receiver's tally: cumulative, and a link that carried nothing
    /// since its last report sends nothing.
    #[test]
    fn a_tally_reports_only_after_something_arrived() {
        let mut t = LinkTally::default();
        assert_eq!(t.take_report(L), None, "nothing arrived");
        t.on_opened(0, 400);
        t.on_opened(2, 400);
        t.on_lag_skipped();
        let r = t.take_report(L).expect("a report");
        assert_eq!(
            (
                r.link_tag,
                r.next_hop,
                r.opened,
                r.opened_bytes,
                r.lag_skipped
            ),
            ([7; 8], 3, 2, 800, 1)
        );
        assert_eq!(t.take_report(L), None, "once per arrival");
        t.on_opened(1, 400);
        let r = t.take_report(L).expect("again");
        assert_eq!(
            (r.next_hop, r.opened),
            (3, 3),
            "an old counter never lowers next_hop"
        );
    }

    fn sender(n: u64) -> LegFold {
        let mut f = LegFold::new(L, 500);
        for c in 0..n {
            f.on_sent(c, 400);
        }
        f
    }

    /// The deltas: judged, lost and delivered, against the last report.
    #[test]
    fn a_report_folds_its_deltas() {
        let mut f = sender(100);
        let mut t = LinkTally::default();
        for c in (0..50).filter(|c| c % 10 != 0) {
            t.on_opened(c, 400);
        }
        let r = report(&t);
        assert_eq!(
            f.on_report(1_000, &r, 100),
            Fold::Folded {
                judged: 50,
                lost: 5,
                delivered: 45 * 400,
                clamped: false
            }
        );
        assert_eq!(f.delivered_bps(), None, "one report is no rate");
        for c in 50..100 {
            t.on_opened(c, 400);
        }
        assert_eq!(
            f.on_report(2_000, &report(&t), 100),
            Fold::Folded {
                judged: 50,
                lost: 0,
                delivered: 50 * 400,
                clamped: false
            }
        );
        assert_eq!(f.delivered_bps(), Some(50 * 400 * 8));
    }

    /// **A lost report costs nothing**: drop 2 of every 3 reports, and the
    /// folded totals equal the receiver's truth after the next one.
    #[test]
    fn a_lost_report_costs_nothing() {
        let mut f = LegFold::new(L, 500);
        let mut t = LinkTally::default();
        let (mut judged, mut lost, mut delivered) = (0, 0, 0);
        for c in 0..900u64 {
            f.on_sent(c, 300);
            if c % 7 != 3 {
                t.on_opened(c, 300);
            }
            if c % 30 == 29 && (c / 30) % 3 == 2 {
                if let Fold::Folded {
                    judged: j,
                    lost: l,
                    delivered: d,
                    ..
                } = f.on_report(c, &report(&t), c + 1)
                {
                    judged += j;
                    lost += l;
                    delivered += d;
                }
            }
        }
        let r = report(&t);
        assert_eq!(judged, r.next_hop);
        assert_eq!(judged - lost, r.opened);
        assert_eq!(delivered, r.opened_bytes);
    }

    /// **A forged RECV is clamped** (and the mutations of it are refused):
    /// never more delivered than sent in the range, never a counter not
    /// sent, never more opened than judged, a rewind rebases.
    #[test]
    fn a_forged_recv_is_clamped() {
        let mut f = sender(10);
        let mut r = RecvReport {
            link_tag: [7; 8],
            next_hop: 10,
            opened: 10,
            opened_bytes: 10 * 4_000,
            lag_skipped: 0,
        };
        assert_eq!(f.on_report(0, &r, 10), Fold::Inconsistent, "past any chunk");
        r.opened_bytes = 10 * 500;
        assert_eq!(
            f.on_report(0, &r, 10),
            Fold::Folded {
                judged: 10,
                lost: 0,
                delivered: 10 * 400,
                clamped: true
            },
            "clamped to what was sent"
        );
        let mut ahead = r;
        ahead.next_hop = 11;
        assert_eq!(f.on_report(0, &ahead, 10), Fold::Ahead);
        let mut odd = r;
        odd.opened = 11;
        odd.next_hop = 10;
        assert_eq!(f.on_report(0, &odd, 10), Fold::Inconsistent);
        let mut back = r;
        back.next_hop = 5;
        back.opened = 5;
        back.opened_bytes = 2_000;
        assert_eq!(f.on_report(0, &back, 10), Fold::Rebased);
        let mut other = r;
        other.link_tag = [8; 8];
        assert_eq!(f.on_report(0, &other, 10), Fold::OtherLink);
        assert_eq!(LegFold::new(OTHER, 500).link(), OTHER);
    }

    /// A report older than the ring's reach rebases instead of guessing.
    #[test]
    fn a_report_past_the_ring_rebases() {
        let n = u64::try_from(RECV_RING_MAX).unwrap() + 10;
        let mut f = sender(n);
        let r = RecvReport {
            link_tag: [7; 8],
            next_hop: n,
            opened: n,
            opened_bytes: n * 400,
            lag_skipped: 0,
        };
        assert_eq!(f.on_report(0, &r, n), Fold::Rebased, "the last (0) is gone");
        f.on_sent(n, 400);
        let mut r2 = r;
        r2.next_hop = n + 1;
        r2.opened = n + 1;
        r2.opened_bytes = (n + 1) * 400;
        assert_eq!(
            f.on_report(1_000, &r2, n + 1),
            Fold::Folded {
                judged: 1,
                lost: 0,
                delivered: 400,
                clamped: false
            }
        );
    }
}
