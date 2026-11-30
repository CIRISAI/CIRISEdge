//! The runtime's glue to the typed telemetry in [`super::gauge`].
//!
//! [`super::gauge`] holds the tables: [`Counters`] (bounded, scoped),
//! [`RefusalFeed`] (bounded, never blocks) and [`GateTable`]. This module
//! adds only what the runtime needs around them: one lock, the node's clock,
//! the rule for which tokens are refusals, and the link life cycle (a link's
//! counts move under its peer when it is attributed, and fold into the node
//! 60 s after it closes).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::mpsc;

use super::driver::Clock;
use super::gauge::{
    record_refusal, Counters, GateError, GateTable, GateVerdict, RefusalFeed, Scope,
    TelemetryEvent, TOKEN_EVENTS_DROPPED,
};
use super::link::LinkHandle;
use crate::store_port::PeerRef;

/// Substrings that make a token a refusal, and so an event on the feed.
const REFUSAL_MARKERS: &[&str] = &[
    "refus",
    "mismatch",
    "bad_proof",
    "rate_",
    "unexpected",
    "unattributed_frame",
    "malformed",
    "timeout",
    "plain_after_keyed",
    "second_hello",
    "replayed",
    "open_failed",
    "no_route",
    "backlog",
    "not_a_request",
    "duplicate_id",
    "pending_full",
    "link_hs_",
    "link_seal_",
    "not_yet_attributed",
    "hello_at_dialled_end",
    "stale",
    "mesh_admit_",
    "mesh_gate_",
];

/// Whether a token names a refusal, and so is streamed as an event.
#[must_use]
pub fn is_refusal(token: &str) -> bool {
    REFUSAL_MARKERS.iter().any(|m| token.contains(m))
}

/// The counter table, the refusal feed and the host's gate table, behind the
/// runtime's clock.
pub struct Recorder {
    counters: Mutex<Counters>,
    gates: Mutex<GateTable>,
    feed: RefusalFeed,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for Recorder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recorder").finish_non_exhaustive()
    }
}

impl Recorder {
    /// An empty recorder reading time from `clock`.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            counters: Mutex::new(Counters::new()),
            gates: Mutex::new(GateTable::new()),
            feed: RefusalFeed::new(),
            clock,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Counters> {
        self.counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Count `token` in `scope`, and put it on the feed when it is a refusal.
    pub fn count(&self, token: &'static str, scope: Scope) {
        let now = self.clock.now_ms();
        let mut c = self.lock();
        if is_refusal(token) {
            record_refusal(&mut c, &self.feed, token, scope, now);
        } else {
            c.add(token, scope);
        }
    }

    /// A link was attributed to `peer`: its counts move under the peer.
    pub fn attributed(&self, link: LinkHandle, peer: &PeerRef) {
        self.lock().fold_link(link, Some(peer.clone()));
    }

    /// A link closed: its counts fold into the node after the grace.
    pub fn link_closed(&self, link: LinkHandle) {
        let now = self.clock.now_ms();
        self.lock().link_closed(link, now);
    }

    /// Fold the counts of links that closed long enough ago.
    pub fn sweep(&self) {
        let now = self.clock.now_ms();
        self.lock().tick(now);
    }

    /// Every counter, by token and scope.
    #[must_use]
    pub fn snapshot(&self) -> BTreeMap<(&'static str, Scope), u64> {
        self.sweep();
        let mut m: BTreeMap<(&'static str, Scope), u64> = self
            .lock()
            .snapshot()
            .into_iter()
            .map(|(t, s, n)| ((t, s), n))
            .collect();
        let dropped = self.feed.dropped();
        if dropped > 0 {
            m.insert((TOKEN_EVENTS_DROPPED, Scope::Node), dropped);
        }
        m
    }

    /// Every counter summed over its scopes.
    #[must_use]
    pub fn totals(&self) -> BTreeMap<&'static str, u64> {
        let mut m: BTreeMap<&'static str, u64> = BTreeMap::new();
        for ((tok, _), n) in self.snapshot() {
            let e = m.entry(tok).or_insert(0);
            *e = e.saturating_add(n);
        }
        m
    }

    /// How many entries the counter table holds.
    #[must_use]
    pub fn entries(&self) -> usize {
        self.lock().len()
    }

    /// The refusal feed's reading end. It can be taken once.
    #[must_use]
    pub fn take_events(&self) -> Option<mpsc::Receiver<TelemetryEvent>> {
        self.feed.take_receiver()
    }

    /// The host pushes a verdict for `scope` until `expires_at_ms` on the
    /// runtime's clock.
    ///
    /// # Errors
    /// [`GateError::Full`].
    pub fn set_gate(
        &self,
        scope: Scope,
        verdict: GateVerdict,
        expires_at_ms: u64,
    ) -> Result<(), GateError> {
        self.gates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .set(scope, verdict, expires_at_ms)
    }

    /// Remove the host's verdict for `scope`.
    pub fn clear_gate(&self, scope: &Scope) {
        self.gates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear(scope);
    }

    /// The verdict the doors read for a request on `link`.
    #[must_use]
    pub fn verdict_for(
        &self,
        link: LinkHandle,
        peer: Option<&PeerRef>,
        attributed: bool,
    ) -> GateVerdict {
        let now = self.clock.now_ms();
        self.gates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .verdict_for(link, peer, attributed, now)
    }
}
