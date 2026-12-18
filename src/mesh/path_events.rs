//! The host's timeline of path and egress transitions.
//!
//! Counters say how often; this says when and for whom. [`PathEvent`]s ride a
//! bounded feed that never blocks the runtime (a full feed drops the new event
//! and counts [`TOKEN_PATH_EVENTS_DROPPED`], as the refusal feed does). Every
//! event carries the node's clock and, where it concerns a link, the link and
//! the attributed peer. No event ever carries an address or a port.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use tokio::sync::mpsc;

use super::link::{LinkHandle, PathKind};
use crate::load_ladder::TierChange;
use crate::store_port::PeerRef;

/// Depth of the [`PathFeed`].
pub const PATH_FEED_DEPTH: usize = 256;

/// Counted when the path feed was full and an event was dropped.
pub const TOKEN_PATH_EVENTS_DROPPED: &str = "mesh_path_events_dropped";
/// The pacer engaged a budget (none before).
pub const TOKEN_BUDGET_ENGAGED: &str = "mesh_budget_engaged";
/// The pacer cut the rate in force.
pub const TOKEN_BUDGET_CUT: &str = "mesh_budget_cut";
/// The pacer lifted the budget (none after).
pub const TOKEN_BUDGET_LIFTED: &str = "mesh_budget_lifted";
/// A link went onto a punched path (peer scope).
pub const TOKEN_DIRECT_UP: &str = "direct_up";
/// A punched path went down (peer scope).
pub const TOKEN_DIRECT_DOWN: &str = "direct_down";
/// This node proposed a direct upgrade (peer scope).
pub const TOKEN_DIRECT_PROPOSED: &str = "direct_proposed";
/// This node accepted a peer's proposal (peer scope).
pub const TOKEN_DIRECT_ACCEPTED: &str = "direct_accepted";

/// What happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathEventKind {
    /// This end's probe found what its NAT is: the class and the evidence,
    /// never an address.
    NatProbed {
        /// `NatClass::as_str`.
        class: &'static str,
        /// `EdmEvidence::as_str`.
        evidence: &'static str,
        /// Ports predicted toward the peer.
        predicted: u8,
        /// The probe holds the NAT random.
        birthday: bool,
    },
    /// An upgrade began: this node proposed it, or accepted the peer's.
    DirectProposed {
        /// True when this node proposed.
        proposed_by_us: bool,
        /// Which try this is for the peer (1 is the first).
        attempt: u32,
    },
    /// The link is on a punched path.
    DirectUp {
        /// True when this node proposed.
        proposed_by_us: bool,
        /// From the proposal (or the accept) to the move, in milliseconds.
        took_ms: u64,
        /// Knocks this end sent.
        knocks: u32,
        /// Random ports this end sprayed.
        sprayed_ports: u32,
        /// Birthday sockets this end opened.
        birthday_sockets: u32,
    },
    /// An upgrade ended without a direct path.
    DirectFailed {
        /// The failure token (`direct_failed_*`).
        failure: &'static str,
        /// The reject reason byte, when the peer rejected.
        reject_reason: Option<u8>,
        /// True when this node proposed.
        proposed_by_us: bool,
        /// How many failures count against the peer now.
        attempt: u32,
        /// When the core will try again, from now, if it will.
        retry_in_ms: Option<u64>,
        /// Knocks this end sent.
        knocks: u32,
        /// Random ports this end sprayed.
        sprayed_ports: u32,
        /// Birthday sockets this end opened.
        birthday_sockets: u32,
    },
    /// A punched path went down.
    DirectDown {
        /// How long the path was up, in milliseconds.
        up_for_ms: u64,
        /// The path the link is on now.
        back_on: PathKind,
        /// `lost`, `retired_stalled`, `retired_no_standing` or `link_closed`.
        cause: &'static str,
    },
    /// A link's path changed.
    PathChanged {
        /// Before.
        from: PathKind,
        /// After.
        to: PathKind,
    },
    /// The pacer engaged a budget.
    BudgetEngaged {
        /// The rate now in force (bits/s).
        rate_bps: u64,
        /// The egress backlog read (ms), if any.
        backlog_ms: Option<u64>,
    },
    /// The pacer cut the rate.
    BudgetCut {
        /// Before (bits/s).
        from_bps: u64,
        /// After (bits/s).
        to_bps: u64,
        /// The egress backlog read (ms), if any.
        backlog_ms: Option<u64>,
        /// What the uplink delivered over the last reading (bits/s), if known.
        delivered_bps: Option<u64>,
    },
    /// The pacer lifted the budget.
    BudgetLifted {
        /// How long it was in force, in milliseconds.
        after_ms: u64,
    },
    /// The load ladder changed tier.
    TierChanged(TierChange),
}

/// One event on the path feed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathEvent {
    /// When, on the node's clock (ms).
    pub at_ms: u64,
    /// The attributed peer the event concerns, if it concerns one.
    pub peer: Option<PeerRef>,
    /// The link it concerns; `None` for node-wide events (budget, tier).
    pub link: Option<LinkHandle>,
    /// What happened.
    pub kind: PathEventKind,
}

/// A bounded feed of [`PathEvent`]s: [`Self::push`] never blocks and never
/// waits on the reader.
#[derive(Debug)]
pub struct PathFeed {
    tx: mpsc::Sender<PathEvent>,
    rx: Mutex<Option<mpsc::Receiver<PathEvent>>>,
    dropped: AtomicU64,
}

impl Default for PathFeed {
    fn default() -> Self {
        Self::with_depth(PATH_FEED_DEPTH)
    }
}

impl PathFeed {
    /// A feed of [`PATH_FEED_DEPTH`] events.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A feed of `depth` events.
    #[must_use]
    pub fn with_depth(depth: usize) -> Self {
        let (tx, rx) = mpsc::channel(depth);
        Self {
            tx,
            rx: Mutex::new(Some(rx)),
            dropped: AtomicU64::new(0),
        }
    }

    /// Offer an event; false when it was dropped (full, or the reader gone),
    /// and the drop is counted.
    pub fn push(&self, event: PathEvent) -> bool {
        if self.tx.try_send(event).is_ok() {
            true
        } else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    /// Events dropped so far.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// The reading end, once.
    pub fn take_receiver(&self) -> Option<mpsc::Receiver<PathEvent>> {
        self.rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh::driver::ManualClock;
    use crate::mesh::metrics::Recorder;
    use std::sync::Arc;

    /// The feed holds 256 and never blocks: the 257th and after are dropped
    /// and counted, the reader still gets the first 256 in order, and nothing
    /// is awaited anywhere (this test is not async).
    #[test]
    fn path_event_feed_full_drops_and_counts_never_blocks() {
        let clock = Arc::new(ManualClock::new(0));
        let rec = Recorder::new(clock.clone());
        let mut rx = rec.take_path_events().expect("the reading end, once");
        assert!(rec.take_path_events().is_none(), "taken once");
        let kind = |n: u64| PathEventKind::DirectDown {
            up_for_ms: n,
            back_on: PathKind::Unknown,
            cause: "lost",
        };
        for n in 0..300u64 {
            clock.advance(1);
            let took = rec.path_event(Some(LinkHandle(1)), None, kind(n));
            assert_eq!(took, n < PATH_FEED_DEPTH as u64, "event {n}");
        }
        assert_eq!(
            rec.totals().get(TOKEN_PATH_EVENTS_DROPPED).copied(),
            Some(300 - PATH_FEED_DEPTH as u64)
        );
        let mut got = Vec::new();
        while let Ok(e) = rx.try_recv() {
            got.push(e);
        }
        assert_eq!(got.len(), PATH_FEED_DEPTH);
        assert_eq!(got[0].kind, kind(0));
        assert_eq!(got[0].at_ms, 1, "stamped with the node's clock");
        assert_eq!(got[255].kind, kind(255));
        // Room again: the next one is taken.
        assert!(rec.path_event(None, None, kind(999)));
    }
}
