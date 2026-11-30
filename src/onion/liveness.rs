//! CC 5.4.6 item 4 (steward, 2026-10-22) — **the liveness fold**: the
//! per-node, counts-only answer to "is the tier available NOW", beside the
//! fold-determined deal that answers "who is in each layer this period".
//!
//! The deal ([`super::layers::deal_layers`]) reads slow fold facts; a relay
//! that went to sleep ten minutes ago still satisfies every one of them.
//! Availability therefore needs a second input, measured by this node about
//! the relays the deal gave it: for each dealt relay, the time of the newest
//! *verified* evidence that it answers (a completed shaped link to it, a
//! route answer, a forwarded onion packet acknowledged by the next hop, a
//! self-addressed probe that came back). Numbers only leave this module,
//! never an identity.
//!
//! `available = the deal's floor ∧ ≥ MIN_ANSWERING relays per layer with
//! evidence younger than the window`. The deal is identical on every node;
//! this answer is this node's own and MAY differ between nodes.
//!
//! Ported from the 44-line tree's `transport/onion_liveness.rs` with two
//! changes the 47 rules ask for: the time is passed in (unix milliseconds,
//! never read here), and the ledger is bounded ([`MAX_LIVENESS_ENTRIES`]; a
//! full ledger drops expired entries first and then refuses new ones by name,
//! [`tokens::LIVENESS_TABLE_FULL`]).

use std::collections::HashMap;

use super::layers::{LayerDeal, LAYERS, LAYER_FLOOR};
use super::tokens;
use crate::store_port::PeerRef;

/// How many relays per layer must have answered within the window for the
/// tier to be available on this node (CC 5.4.6 item 4, "≥ 3 answering").
pub const MIN_ANSWERING: usize = LAYER_FLOOR;
/// Default evidence window: one rendezvous period, in milliseconds.
pub const DEFAULT_LIVENESS_WINDOW_MS: u64 = super::PERIOD_SECONDS * 1_000;
/// Most relays the ledger holds evidence for.
pub const MAX_LIVENESS_ENTRIES: usize = 4_096;

/// What proved a relay answers. Each is an event this node observes on its
/// own links; none is a wire-supplied claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LivenessEvidence {
    /// A shaped link to the relay completed its handshake and shaping offer.
    ShapedLinkUp,
    /// The relay answered a route request.
    RouteAnswered,
    /// A packet this node sent through the relay was acknowledged by the hop after it.
    ForwardAcknowledged,
    /// A self-addressed probe through the relay came back.
    ProbeReturned,
}

/// One layer's liveness, counts only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LayerLiveness {
    /// Relays the deal put in this layer.
    pub dealt: usize,
    /// Of those, relays with evidence younger than the window.
    pub answering: usize,
    /// Age in milliseconds of the newest evidence among the layer's relays, if any.
    pub newest_evidence_age_ms: Option<u64>,
}

/// The availability answer for one period on one node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Availability {
    /// The period the deal was computed for.
    pub period: u64,
    /// The deal's own floor (fold-determined, identical on every node).
    pub floor_holds: bool,
    /// Per layer, dealt and answering (this node's own measurement).
    pub layers: [LayerLiveness; LAYERS],
    /// `floor_holds ∧ every layer has ≥ MIN_ANSWERING answering`.
    pub available: bool,
    /// Why not, by name, when unavailable.
    pub reason: Option<&'static str>,
}

/// The liveness ledger: per relay, the newest evidence and its time.
/// Identities live only inside this map as keys; nothing returns them.
#[derive(Debug, Default)]
pub struct LivenessFold {
    newest: HashMap<PeerRef, (LivenessEvidence, u64)>,
}

impl LivenessFold {
    /// An empty ledger.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record evidence about `relay` at `at_ms` (the newest wins). A full
    /// ledger first drops entries older than `window_ms`.
    ///
    /// # Errors
    /// [`tokens::LIVENESS_TABLE_FULL`] when the ledger is full of live
    /// entries and `relay` is not one of them; nothing held is evicted.
    pub fn observe(
        &mut self,
        relay: &PeerRef,
        kind: LivenessEvidence,
        at_ms: u64,
        window_ms: u64,
    ) -> Result<(), &'static str> {
        if let Some((_, prev)) = self.newest.get(relay) {
            if *prev >= at_ms {
                return Ok(());
            }
        } else if self.newest.len() >= MAX_LIVENESS_ENTRIES {
            self.prune(at_ms, window_ms);
            if self.newest.len() >= MAX_LIVENESS_ENTRIES {
                return Err(tokens::LIVENESS_TABLE_FULL);
            }
        }
        self.newest.insert(relay.clone(), (kind, at_ms));
        Ok(())
    }

    /// Drop evidence older than `window_ms` at `now_ms`.
    pub fn prune(&mut self, now_ms: u64, window_ms: u64) {
        self.newest
            .retain(|_, (_, at)| now_ms.saturating_sub(*at) <= window_ms);
    }

    /// Relays with any evidence.
    #[must_use]
    pub fn len(&self) -> usize {
        self.newest.len()
    }

    /// Whether the ledger is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.newest.is_empty()
    }

    /// Whether `relay` has evidence younger than `window_ms` at `now_ms`.
    #[must_use]
    pub fn answering(&self, relay: &PeerRef, now_ms: u64, window_ms: u64) -> bool {
        self.newest
            .get(relay)
            .is_some_and(|(_, at)| now_ms.saturating_sub(*at) <= window_ms)
    }

    /// The availability answer at `now_ms` for `deal`, with evidence younger
    /// than `window_ms` counting as answering.
    #[must_use]
    pub fn availability_at(&self, deal: &LayerDeal, now_ms: u64, window_ms: u64) -> Availability {
        let mut layers = [LayerLiveness::default(); LAYERS];
        for (l, members) in deal.layers.iter().enumerate() {
            let mut answering = 0usize;
            let mut newest: Option<u64> = None;
            for key in members {
                if let Some((_, at)) = self.newest.get(key) {
                    let age = now_ms.saturating_sub(*at);
                    if age <= window_ms {
                        answering += 1;
                    }
                    newest = Some(newest.map_or(age, |n| n.min(age)));
                }
            }
            layers[l] = LayerLiveness {
                dealt: members.len(),
                answering,
                newest_evidence_age_ms: newest,
            };
        }
        let answering_ok = layers.iter().all(|l| l.answering >= MIN_ANSWERING);
        let available = deal.available && answering_ok;
        let reason = if available {
            None
        } else if !deal.available {
            Some(tokens::UNAVAILABLE_FLOOR)
        } else {
            Some(tokens::UNAVAILABLE_LIVENESS)
        };
        Availability {
            period: deal.period,
            floor_holds: deal.available,
            layers,
            available,
            reason,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::layers::{deal_layers, RelayCandidate};
    use super::*;

    const MIN: u64 = 60_000;

    fn node(id: &str, seat: bool) -> RelayCandidate {
        RelayCandidate {
            key_id: PeerRef::new(id),
            is_seat: seat,
            relay_standing: false,
            row_live: true,
            announced: true,
            hop_key_valid: true,
            opted_out: false,
            owner_bound_under_bundle_root: true,
            owner_aged: true,
        }
    }

    fn nine() -> Vec<RelayCandidate> {
        let mut v: Vec<_> = (0..3).map(|i| node(&format!("seat{i}"), true)).collect();
        v.extend((0..6).map(|i| node(&format!("n{i}"), false)));
        v
    }

    /// Availability is the floor AND three answering per layer; the floor
    /// alone is not enough, and a layer with two answering names liveness.
    #[test]
    fn available_needs_the_floor_and_three_answering_per_layer() {
        let deal = deal_layers(&nine(), 3, 2);
        assert!(deal.available);
        let now = 10_000_000u64;
        let mut fold = LivenessFold::new();
        let a = fold.availability_at(&deal, now, 10 * MIN);
        assert!(!a.available);
        assert_eq!(a.reason, Some(tokens::UNAVAILABLE_LIVENESS));
        assert!(a.floor_holds);
        for l in deal.layers.iter().flatten() {
            fold.observe(l, LivenessEvidence::ShapedLinkUp, now, 10 * MIN)
                .unwrap();
        }
        let a = fold.availability_at(&deal, now, 10 * MIN);
        assert!(a.available, "{a:?}");
        assert!(a.layers.iter().all(|l| l.dealt == 3 && l.answering == 3));
        // One relay in layer 0 goes quiet past the window: liveness fails there.
        let quiet = deal.layers[0][0].clone();
        let mut fold2 = LivenessFold::new();
        for l in deal.layers.iter().flatten() {
            let at = if *l == quiet { now - 700_000 } else { now };
            fold2
                .observe(l, LivenessEvidence::ShapedLinkUp, at, 10 * MIN)
                .unwrap();
        }
        let a = fold2.availability_at(&deal, now, 10 * MIN);
        assert!(!a.available);
        assert_eq!(a.layers[0].answering, 2);
        assert_eq!(a.reason, Some(tokens::UNAVAILABLE_LIVENESS));
    }

    /// The floor's name wins when the deal itself is thin.
    #[test]
    fn a_thin_deal_names_the_floor() {
        let deal = deal_layers(&nine()[..4], 3, 2);
        assert!(!deal.available);
        let now = 5_000_000u64;
        let mut fold = LivenessFold::new();
        for l in deal.layers.iter().flatten() {
            fold.observe(l, LivenessEvidence::RouteAnswered, now, 10 * MIN)
                .unwrap();
        }
        let a = fold.availability_at(&deal, now, 10 * MIN);
        assert!(!a.available);
        assert_eq!(a.reason, Some(tokens::UNAVAILABLE_FLOOR));
    }

    /// The property split: two nodes with the same rows deal the same layers
    /// and may still answer availability differently, each from its own
    /// evidence; the ledger prunes and never returns an identity.
    #[test]
    fn same_deal_different_liveness_is_allowed_and_counts_only() {
        let rows = nine();
        let mut shuffled = rows.clone();
        shuffled.reverse();
        let d1 = deal_layers(&rows, 9, 2);
        let d2 = deal_layers(&shuffled, 9, 2);
        assert_eq!(d1, d2);
        let now = 7_000_000u64;
        let mut fold_a = LivenessFold::new();
        let fold_b = LivenessFold::new();
        for l in d1.layers.iter().flatten() {
            fold_a
                .observe(l, LivenessEvidence::ForwardAcknowledged, now, MIN)
                .unwrap();
        }
        assert!(fold_a.availability_at(&d1, now, MIN).available);
        assert!(!fold_b.availability_at(&d2, now, MIN).available);
        fold_a.prune(now + 2 * MIN, MIN);
        assert!(fold_a.is_empty());
        let dbg = format!("{:?}", fold_b.availability_at(&d2, now, MIN));
        assert!(
            !dbg.contains("seat0") && !dbg.contains("n0"),
            "counts only: {dbg}"
        );
    }

    /// The ledger is bounded: full of live entries it refuses a new relay by
    /// name and evicts nothing; once entries expire, room comes back.
    #[test]
    fn a_full_ledger_refuses_a_new_relay_by_name_and_evicts_nothing_live() {
        let mut fold = LivenessFold::new();
        let now = 1_000_000u64;
        for i in 0..MAX_LIVENESS_ENTRIES {
            fold.observe(
                &PeerRef::new(&format!("r{i}")),
                LivenessEvidence::ProbeReturned,
                now,
                MIN,
            )
            .unwrap();
        }
        let fresh = PeerRef::new("fresh");
        assert_eq!(
            fold.observe(&fresh, LivenessEvidence::ProbeReturned, now, MIN),
            Err(tokens::LIVENESS_TABLE_FULL)
        );
        assert_eq!(fold.len(), MAX_LIVENESS_ENTRIES);
        // A held relay still refreshes while full.
        fold.observe(
            &PeerRef::new("r0"),
            LivenessEvidence::ShapedLinkUp,
            now + 1,
            MIN,
        )
        .unwrap();
        // Past the window the expired entries go and the new relay fits.
        fold.observe(&fresh, LivenessEvidence::ProbeReturned, now + 2 * MIN, MIN)
            .unwrap();
        assert!(fold.answering(&fresh, now + 2 * MIN, MIN));
        assert!(fold.len() <= 2);
    }
}
