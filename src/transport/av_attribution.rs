//! 46.0 — **the A/V plane's attribution verdicts, kept off the event loop.**
//!
//! Written to the model `Receive.tla` (branch `model/45.3-rules`, the `fixed`
//! variant): `LoopNeverBlocks`, `NoDeliveryPastRevocation`, `InOrder`,
//! `HoldBounded`, `NoWaitWithoutFailure`, `NoCheckStarvation`. The as-built
//! code (v45.3.1) fails `LoopNeverBlocks`: a cache miss awaited the store
//! inside the loop's turn.
//!
//! Every A/V frame is attributed through the same `Rooted ∧ owns_key` +
//! hybrid transport-binding gate a replication frame passes (CIRISEdge#393).
//! That gate reads the peers map (a lock the announce worker also takes) and,
//! once per cache window, the rooting directory. On v45.3.1 it ran inside
//! the Reticulum event loop's turn for every A/V frame, so a slow directory
//! read (0.3–2 s on the iOS receiver) stood the whole loop still: leviculum
//! stopped proofing the sender's Channel messages, the sender's leg died
//! `ChannelExhausted`, and the frames queued behind the read arrived stale.
//!
//! # The shape: stale-while-revalidate, per link
//!
//! [`AvVerdicts`] holds one verdict per A/V link: the peer the link is
//! attributed to (or the refusal) and WHEN the read that produced it began.
//! The event loop only ever reads it ([`AvVerdicts::lookup`]); the gate runs
//! in a spawned task and its result comes back to the loop
//! ([`AvVerdicts::land`]), which applies it.
//!
//! - **Fresh** (younger than [`AV_VERDICT_REFRESH_AFTER`]): served.
//! - **Stale but within [`AV_VERDICT_SERVE_MAX`]**: served, and one refresh
//!   starts off the loop.
//! - **Older than [`AV_VERDICT_SERVE_MAX`], or none yet** (the link's first
//!   frame): NOT served. A Channel frame waits in the link's bounded queue
//!   ([`AV_PENDING_FRAMES_MAX`], [`AV_PENDING_BYTES_MAX`]) and is replayed in
//!   order when the check lands; a datagram (live media) is dropped and
//!   counted on the hop. Nothing is delivered before a check has passed.
//!
//! # The security bound
//!
//! A verdict's age runs from the START of the read that produced it, so a
//! binding revoked in this node's store at time `R` stops delivery on every
//! link it attributed by `R +` [`AV_VERDICT_SERVE_MAX`] (3 s), whatever the
//! read latency: any read that began before `R` is served at most until
//! `start + 3 s ≤ R + 3 s`, and any read that began after `R` sees the
//! revocation. A refresh that lands a refusal on a link that was attributed
//! closes the link. The bound is additive to the directory's own propagation
//! (a revocation replicated to this node later is seen later) and equal to
//! the v45.3.1 cache window, which was measured from the read's END.
//!
//! The table's lock is a `std::sync::Mutex`, taken and released inside one
//! synchronous call: no guard exists across an `.await` (CIRISEdge#217).

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use leviculum_core::link::LinkId;
use tokio::sync::mpsc;

use crate::transport::SourceKeyId;

/// A verdict younger than this is served with no refresh. Past it the next
/// frame starts one refresh off the loop, so a read of up to
/// `AV_VERDICT_SERVE_MAX - AV_VERDICT_REFRESH_AFTER` (2 s) lands before the
/// verdict stops being served and media never waits on it.
pub const AV_VERDICT_REFRESH_AFTER: Duration = Duration::from_secs(1);

/// A verdict older than this (from its read's start) is not served: the
/// revocation bound. Equal to the v45.3.1 binding-cache window.
pub const AV_VERDICT_SERVE_MAX: Duration = Duration::from_secs(3);

/// A check that has not landed after this is presumed lost and the next
/// frame may start another (the model's `RetryAfterFail`). It must not exceed
/// `AV_VERDICT_SERVE_MAX - AV_VERDICT_REFRESH_AFTER`: at 5 s one lost refresh
/// left a healthy link waiting at least 3 s (`NoCheckStarvation`). A read
/// slower than this (about 2 s was seen on a phone with no reader pool) is
/// not lost: its result still lands ([`AvVerdicts::land`]).
pub const AV_VERDICT_CHECK_LOST: Duration = Duration::from_secs(1);

/// Frames one link may hold while its check runs: about two seconds of
/// framed video (30 frames/s, a few fragments each) plus a leg's setup
/// (hello and binding parts).
pub const AV_PENDING_FRAMES_MAX: usize = 256;

/// Bytes one link may hold while its check runs.
pub const AV_PENDING_BYTES_MAX: usize = 512 * 1024;

/// Links the table tracks: leviculum's own link cap, so it can never
/// outgrow the links that could be sending.
pub const AV_VERDICT_LINKS_MAX: usize = crate::transport::av_sink::AV_PENDING_ARRIVAL_LINKS_MAX;

/// A check to run off the loop for one link ([`AvVerdicts::lookup`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CheckTicket {
    /// The key the link is attributed to, which the gate checks.
    pub key_id: String,
}

/// One check's result, sent from its task back to the event loop.
#[derive(Debug)]
pub(crate) struct AvVerdictLanded {
    /// The link checked.
    pub link_id: LinkId,
    /// The key checked.
    pub key_id: String,
    /// When the check's read began.
    pub read_at: Instant,
    /// `Some` attributed, `None` refused.
    pub verdict: Option<SourceKeyId>,
}

/// What [`AvVerdicts::lookup`] says to do with one frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Lookup {
    /// Deliver it as `peer`. `stale` when the verdict is past the refresh
    /// point (a refresh runs or was just started).
    Serve {
        /// The attributed peer.
        peer: SourceKeyId,
        /// Served past [`AV_VERDICT_REFRESH_AFTER`].
        stale: bool,
        /// A refresh to start now.
        check: Option<CheckTicket>,
    },
    /// The last check refused the link's peer: drop it.
    Refused {
        /// A refresh to start now.
        check: Option<CheckTicket>,
    },
    /// No verdict that may be served: hold (Channel) or drop (datagram)
    /// until the check lands.
    Wait {
        /// A check to start now.
        check: Option<CheckTicket>,
    },
}

/// What [`AvVerdicts::land`] did with one check's result.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Landed {
    /// Not applied: the link closed, its key changed, or a verdict from a
    /// later read is already held.
    Ignored,
    /// The link is attributed: replay these, oldest first (`None` is the
    /// keyed-link hand-off).
    Attributed(Vec<Option<Vec<u8>>>),
    /// The link's peer was refused. `held` frames waited and are dropped;
    /// `revoked` when the link had been attributed before (it must close).
    Refused {
        /// Frames that waited for this check, now dropped.
        held: usize,
        /// The link had been attributed and no longer is.
        revoked: bool,
    },
}

/// One link's verdict state.
#[derive(Debug, Default)]
struct Entry {
    /// The key the verdict is for.
    key_id: String,
    /// `(peer or refusal, read started at)`.
    verdict: Option<(Option<SourceKeyId>, Instant)>,
    /// Whether the link was ever attributed (a later refusal revokes it).
    ever_attributed: bool,
    /// When the newest check started, until a read that began at or after
    /// it lands.
    check: Option<Instant>,
    /// Frames waiting for the check, oldest first.
    pending: VecDeque<Option<Vec<u8>>>,
    pending_bytes: usize,
}

/// The per-link verdict table. See the module docs.
#[derive(Debug)]
pub struct AvVerdicts {
    inner: Mutex<Inner>,
    landed_tx: mpsc::UnboundedSender<AvVerdictLanded>,
    /// The event loop's end: held (locked) for one listener run, as the
    /// keying outcomes are. Unbounded: a link starts at most one check per
    /// [`AV_VERDICT_CHECK_LOST`] and links are capped.
    landed_rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<AvVerdictLanded>>,
}

impl Default for AvVerdicts {
    fn default() -> Self {
        let (landed_tx, landed_rx) = mpsc::unbounded_channel();
        Self {
            inner: Mutex::new(Inner::default()),
            landed_tx,
            landed_rx: tokio::sync::Mutex::new(landed_rx),
        }
    }
}

#[derive(Debug, Default)]
struct Inner {
    links: HashMap<LinkId, Entry>,
}

impl Inner {
    fn start_check(&mut self, link_id: LinkId, now: Instant) -> Option<CheckTicket> {
        let e = self.links.get_mut(&link_id)?;
        if e.check
            .is_some_and(|at| now.saturating_duration_since(at) < AV_VERDICT_CHECK_LOST)
        {
            return None;
        }
        e.check = Some(now);
        Some(CheckTicket {
            key_id: e.key_id.clone(),
        })
    }
}

impl AvVerdicts {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Where a check's task sends its result.
    pub(crate) fn sender(&self) -> mpsc::UnboundedSender<AvVerdictLanded> {
        self.landed_tx.clone()
    }

    /// The event loop's receiver of landed checks, for one listener run.
    pub(crate) async fn receiver(
        &self,
    ) -> tokio::sync::MutexGuard<'_, mpsc::UnboundedReceiver<AvVerdictLanded>> {
        self.landed_rx.lock().await
    }

    /// The key `link_id`'s verdict is for, if it has one: the attribution the
    /// link's first frame resolved (so later frames resolve nothing again).
    pub(crate) fn key_of(&self, link_id: LinkId) -> Option<String> {
        self.lock().links.get(&link_id).map(|e| e.key_id.clone())
    }

    /// What to do with a frame on `link_id`, attributed to `key_id`, at
    /// `now`. Never awaits. A key other than the one the link's verdict is
    /// for (the link was re-attributed) starts over.
    pub(crate) fn lookup(&self, link_id: LinkId, key_id: &str, now: Instant) -> Lookup {
        let mut inner = self.lock();
        let tracked = inner.links.len();
        match inner.links.get_mut(&link_id) {
            Some(e) if e.key_id == key_id => {}
            Some(e) => {
                key_id.clone_into(&mut e.key_id);
                e.verdict = None;
                e.ever_attributed = false;
                e.check = None;
            }
            None if tracked < AV_VERDICT_LINKS_MAX => {
                inner.links.insert(
                    link_id,
                    Entry {
                        key_id: key_id.to_owned(),
                        ..Entry::default()
                    },
                );
            }
            // Past the cap: nothing is tracked and nothing is delivered.
            None => return Lookup::Wait { check: None },
        }
        let (verdict, pending) = {
            let e = &inner.links[&link_id];
            (e.verdict.clone(), !e.pending.is_empty())
        };
        match verdict {
            Some((v, read_at)) if !pending => {
                let age = now.saturating_duration_since(read_at);
                if age >= AV_VERDICT_SERVE_MAX {
                    return Lookup::Wait {
                        check: inner.start_check(link_id, now),
                    };
                }
                let stale = age >= AV_VERDICT_REFRESH_AFTER;
                let check = if stale {
                    inner.start_check(link_id, now)
                } else {
                    None
                };
                match v {
                    Some(peer) => Lookup::Serve { peer, stale, check },
                    None => Lookup::Refused { check },
                }
            }
            _ => Lookup::Wait {
                check: inner.start_check(link_id, now),
            },
        }
    }

    /// Hold one frame (`None`: the keyed-link hand-off) on `link_id` until
    /// its check lands. `false` when it does not fit the bound (the caller
    /// drops it by name).
    pub(crate) fn hold(&self, link_id: LinkId, frame: Option<Vec<u8>>) -> bool {
        let mut inner = self.lock();
        let Some(e) = inner.links.get_mut(&link_id) else {
            return false;
        };
        let len = frame.as_ref().map_or(0, Vec::len);
        if e.pending.len() >= AV_PENDING_FRAMES_MAX || e.pending_bytes + len > AV_PENDING_BYTES_MAX
        {
            return false;
        }
        e.pending_bytes += len;
        e.pending.push_back(frame);
        true
    }

    /// Apply a check of `key_id` on `link_id` whose read began at `read_at`,
    /// with `verdict` (`Some` attributed).
    ///
    /// Any check for the link's current key applies unless a verdict from a
    /// LATER read is already held. It is not "only the newest check started":
    /// with [`AV_VERDICT_CHECK_LOST`] under the longest read, that rule lets
    /// every slow check be superseded before it lands and the link starves.
    /// The revocation bound is unchanged, since a verdict's age runs from its
    /// own read's start whichever check produced it.
    pub(crate) fn land(
        &self,
        link_id: LinkId,
        key_id: &str,
        read_at: Instant,
        verdict: Option<SourceKeyId>,
    ) -> Landed {
        let mut inner = self.lock();
        let Some(e) = inner.links.get_mut(&link_id) else {
            return Landed::Ignored;
        };
        if e.key_id != key_id {
            return Landed::Ignored;
        }
        // The check this read answers (or a later one) is no longer awaited.
        if e.check.is_some_and(|started| started <= read_at) {
            e.check = None;
        }
        if e.verdict.as_ref().is_some_and(|(_, at)| *at > read_at) {
            return Landed::Ignored;
        }
        let attributed = verdict.is_some();
        e.verdict = Some((verdict, read_at));
        let held: Vec<Option<Vec<u8>>> = e.pending.drain(..).collect();
        e.pending_bytes = 0;
        if attributed {
            e.ever_attributed = true;
            Landed::Attributed(held)
        } else {
            let revoked = std::mem::take(&mut e.ever_attributed);
            Landed::Refused {
                held: held.iter().filter(|f| f.is_some()).count(),
                revoked,
            }
        }
    }

    /// The link was re-attributed (its key changed outside a frame): its
    /// verdict no longer applies. Waiting frames stay, judged by the next
    /// check.
    pub(crate) fn reset(&self, link_id: LinkId) {
        if let Some(e) = self.lock().links.get_mut(&link_id) {
            e.verdict = None;
            e.ever_attributed = false;
            e.check = None;
            e.key_id.clear();
        }
    }

    /// Forget a closed link.
    pub(crate) fn forget(&self, link_id: &LinkId) {
        self.lock().links.remove(link_id);
    }

    /// Links tracked (tests + diagnostics).
    #[must_use]
    pub fn link_count(&self) -> usize {
        self.lock().links.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(n: u8) -> LinkId {
        LinkId::new([n; 16])
    }

    fn peer(k: &str) -> SourceKeyId {
        SourceKeyId::transport_authenticated(k)
    }

    #[test]
    fn a_first_frame_waits_for_one_check_and_nothing_is_served_before_it() {
        let v = AvVerdicts::default();
        let t0 = Instant::now();
        let Lookup::Wait { check: Some(_) } = v.lookup(link(1), "k", t0) else {
            panic!("the first frame waits and starts a check");
        };
        assert!(v.hold(link(1), Some(vec![1])));
        // A second frame before the check lands: waits, starts no second check.
        assert_eq!(v.lookup(link(1), "k", t0), Lookup::Wait { check: None });
        assert!(v.hold(link(1), Some(vec![2])));
        assert_eq!(
            v.land(link(1), "k", t0, Some(peer("k"))),
            Landed::Attributed(vec![Some(vec![1]), Some(vec![2])])
        );
        assert!(matches!(
            v.lookup(link(1), "k", t0 + Duration::from_millis(10)),
            Lookup::Serve {
                stale: false,
                check: None,
                ..
            }
        ));
    }

    #[test]
    fn a_stale_verdict_is_served_while_one_refresh_runs_then_stops_at_the_bound() {
        let v = AvVerdicts::default();
        let t0 = Instant::now();
        let Lookup::Wait { check: Some(_) } = v.lookup(link(1), "k", t0) else {
            panic!("first check");
        };
        v.land(link(1), "k", t0, Some(peer("k")));
        let t1 = t0 + AV_VERDICT_REFRESH_AFTER;
        let Lookup::Serve {
            stale: true,
            check: Some(_),
            ..
        } = v.lookup(link(1), "k", t1)
        else {
            panic!("past the refresh point: served, one refresh started");
        };
        assert!(matches!(
            v.lookup(link(1), "k", t1),
            Lookup::Serve {
                stale: true,
                check: None,
                ..
            }
        ));
        // The refresh has not landed: at the bound nothing more is served
        // (`NoDeliveryPastRevocation`), and the refresh, past the lost-check
        // bound, is retried.
        let t2 = t0 + AV_VERDICT_SERVE_MAX;
        assert!(matches!(
            v.lookup(link(1), "k", t2),
            Lookup::Wait { check: Some(_) }
        ));
        // The first refresh lands late, its read begun at t1: served again,
        // already past the refresh point, the retry still awaited.
        v.land(link(1), "k", t1, Some(peer("k")));
        assert_eq!(
            v.lookup(link(1), "k", t2),
            Lookup::Serve {
                peer: peer("k"),
                stale: true,
                check: None
            }
        );
    }

    #[test]
    fn a_refusal_after_an_attribution_is_a_revocation() {
        let v = AvVerdicts::default();
        let t0 = Instant::now();
        let Lookup::Wait { check: Some(_) } = v.lookup(link(1), "k", t0) else {
            panic!("first check");
        };
        v.land(link(1), "k", t0, Some(peer("k")));
        let t1 = t0 + AV_VERDICT_REFRESH_AFTER;
        let Lookup::Serve { check: Some(_), .. } = v.lookup(link(1), "k", t1) else {
            panic!("refresh");
        };
        assert_eq!(
            v.land(link(1), "k", t1, None),
            Landed::Refused {
                held: 0,
                revoked: true
            }
        );
        assert_eq!(v.lookup(link(1), "k", t1), Lookup::Refused { check: None });
    }

    #[test]
    fn a_first_refusal_drops_what_waited_and_is_no_revocation() {
        let v = AvVerdicts::default();
        let t0 = Instant::now();
        let Lookup::Wait { check: Some(_) } = v.lookup(link(1), "k", t0) else {
            panic!("first check");
        };
        assert!(v.hold(link(1), None));
        assert!(v.hold(link(1), Some(vec![1])));
        assert_eq!(
            v.land(link(1), "k", t0, None),
            Landed::Refused {
                held: 1,
                revoked: false
            }
        );
    }

    /// `NoCheckStarvation`: a check slower than the lost-check bound is
    /// superseded by a retry and still lands; a result from an earlier read
    /// never replaces one from a later read.
    #[test]
    fn a_slow_check_still_lands_and_an_older_read_never_replaces_a_newer_one() {
        let v = AvVerdicts::default();
        let t0 = Instant::now();
        let Lookup::Wait { check: Some(_) } = v.lookup(link(1), "k", t0) else {
            panic!("first check");
        };
        // Within the lost-check bound no second check starts.
        assert_eq!(
            v.lookup(link(1), "k", t0 + AV_VERDICT_CHECK_LOST / 2),
            Lookup::Wait { check: None }
        );
        // Past it a retry starts, while the first is still reading.
        let t1 = t0 + AV_VERDICT_CHECK_LOST;
        let Lookup::Wait { check: Some(_) } = v.lookup(link(1), "k", t1) else {
            panic!("a retry");
        };
        // The slow first check lands: applied (the link does not starve), and
        // the retry is still awaited, so no third check starts yet.
        assert!(matches!(
            v.land(link(1), "k", t0, Some(peer("k"))),
            Landed::Attributed(_)
        ));
        assert!(matches!(
            v.lookup(link(1), "k", t1),
            Lookup::Serve { check: None, .. }
        ));
        // The retry lands a refusal from its later read: it replaces the
        // older attribution, and revokes.
        assert_eq!(
            v.land(link(1), "k", t1, None),
            Landed::Refused {
                held: 0,
                revoked: true
            }
        );
        // A straggler from before it is ignored.
        assert_eq!(v.land(link(1), "k", t0, Some(peer("k"))), Landed::Ignored);
        assert_eq!(v.lookup(link(1), "k", t1), Lookup::Refused { check: None });
        // Re-attributed to another key: the old key's verdict is gone.
        assert!(matches!(
            v.lookup(link(1), "j", t1),
            Lookup::Wait { check: Some(_) }
        ));
        assert_eq!(v.key_of(link(1)).as_deref(), Some("j"));
    }

    #[test]
    fn the_hold_is_bounded_and_a_closed_link_is_forgotten() {
        let v = AvVerdicts::default();
        let t0 = Instant::now();
        let _ = v.lookup(link(1), "k", t0);
        for _ in 0..AV_PENDING_FRAMES_MAX {
            assert!(v.hold(link(1), Some(vec![0])));
        }
        assert!(!v.hold(link(1), Some(vec![0])), "frames bound");
        let _ = v.lookup(link(2), "k", t0);
        assert!(
            !v.hold(link(2), Some(vec![0; AV_PENDING_BYTES_MAX + 1])),
            "bytes bound"
        );
        v.forget(&link(1));
        assert!(
            !v.hold(link(1), Some(vec![0])),
            "an untracked link holds nothing"
        );
        assert_eq!(v.link_count(), 1);
    }
}
