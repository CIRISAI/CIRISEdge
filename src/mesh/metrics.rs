//! The runtime's glue to the typed telemetry in [`super::gauge`].
//!
//! [`super::gauge`] holds the tables: [`Counters`] (bounded, scoped),
//! [`RefusalFeed`] (bounded, never blocks) and [`GateTable`]. This module
//! adds only what the runtime needs around them: one lock, the node's clock,
//! and the link life cycle (a link's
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
use super::path_events::{PathEvent, PathEventKind, PathFeed, TOKEN_PATH_EVENTS_DROPPED};
use crate::store_port::PeerRef;

/// The counter table, the refusal feed and the host's gate table, behind the
/// runtime's clock.
pub struct Recorder {
    counters: Mutex<Counters>,
    gates: Mutex<GateTable>,
    /// Refusals by token, summed over scopes. Tokens are static names, so
    /// this is bounded by the number of refusal kinds, not by traffic.
    refusals: Mutex<BTreeMap<&'static str, u64>>,
    /// Levels: values read now, not counted up (sessions kept, bytes held).
    /// Set by token, replaced each time, reported under the node's scope.
    levels: Mutex<BTreeMap<&'static str, u64>>,
    feed: RefusalFeed,
    path_feed: PathFeed,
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
            refusals: Mutex::new(BTreeMap::new()),
            levels: Mutex::new(BTreeMap::new()),
            feed: RefusalFeed::new(),
            path_feed: PathFeed::new(),
            clock,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Counters> {
        self.counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Count `token` in `scope`. Nothing is put on the feed: a count is not a
    /// refusal.
    pub fn count(&self, token: &'static str, scope: Scope) {
        self.lock().add(token, scope);
    }

    /// Count `n` of `token` in `scope` in one step (bytes, ids). Not a refusal.
    pub fn count_by(&self, token: &'static str, scope: Scope, n: u64) {
        self.lock().add_by(token, scope, n);
    }

    /// Set the level `token` to `value` now. It is reported with the counters
    /// (under [`Scope::Node`]), replacing what it was: a reader takes it as
    /// the value now, not as a total.
    pub fn set_level(&self, token: &'static str, value: u64) {
        self.levels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(token, value);
    }

    /// Count a refusal in `scope` and offer it to the refusal feed. The
    /// caller is the core that refused something: this is called exactly
    /// where a refusal happened and nowhere else.
    pub fn refused(&self, token: &'static str, scope: Scope) {
        let now = self.clock.now_ms();
        record_refusal(&mut self.lock(), &self.feed, token, scope, now);
        let mut r = self
            .refusals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let n = r.entry(token).or_insert(0);
        *n = n.saturating_add(1);
    }

    /// Every refusal counted so far, by token.
    #[must_use]
    pub fn refusal_totals(&self) -> BTreeMap<&'static str, u64> {
        self.refusals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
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
        let dropped = self.path_feed.dropped();
        if dropped > 0 {
            m.insert((TOKEN_PATH_EVENTS_DROPPED, Scope::Node), dropped);
        }
        for (token, value) in self
            .levels
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
        {
            m.insert((*token, Scope::Node), *value);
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

    /// Put a path event on the feed, stamped now. Never blocks; a full feed
    /// drops it and counts `mesh_path_events_dropped`.
    pub fn path_event(
        &self,
        link: Option<LinkHandle>,
        peer: Option<PeerRef>,
        kind: PathEventKind,
    ) -> bool {
        self.path_feed.push(PathEvent {
            at_ms: self.clock.now_ms(),
            peer,
            link,
            kind,
        })
    }

    /// The path feed's reading end. It can be taken once.
    #[must_use]
    pub fn take_path_events(&self) -> Option<mpsc::Receiver<PathEvent>> {
        self.path_feed.take_receiver()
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
