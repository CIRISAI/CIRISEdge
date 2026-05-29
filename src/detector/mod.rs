//! Edge-side detectors that emit typed `edge_detection_event` rows for
//! downstream lens-core joint correlation (CIRISEdge#39).
//!
//! Per RATCHET's `Counter-RII detection / Per-layer signal spec / Edge
//! layer`:
//!
//! > Edge observes inbound probe-pattern signatures at the transport
//! > layer — message-shape clustering, rate anomalies, timing
//! > distributions. Emits typed `edge_detection_event` rows tagged
//! > with `signing_key_id` + observation window for downstream joint
//! > correlation.
//!
//! # Modules
//!
//! - [`probe_pattern_observer`] — per-signing-key-id rolling-window
//!   counters that detect probe-shaped traffic patterns.
//!
//! # Consent-role gating (load-bearing)
//!
//! Per RATCHET's `formal/RATCHET/Core/ConsentGate.lean` F-CR-3 invariant,
//! no edge detector ever emits for the following consent roles:
//!
//! - `SelfConscience` — the agent's own internal probes
//! - `AuthorizedReview` — review-mode traffic
//! - `AuthorizedResearch` — research-mode traffic
//! - `Peer` — peer-to-peer ordinary federation traffic
//!
//! Detection emission gates ONLY for `UnconsentedExternal`. Unknown /
//! unrecognized signing-keys default to `UnconsentedExternal`
//! (fail-closed for the federation, fail-open for the privacy
//! posture — the operator opt-in below covers the latter).
//!
//! # Configuration discipline
//!
//! The whole module is **opt-in per deployment** via
//! [`crate::EdgeConfig::probe_pattern_observer_enabled`]
//! (default `false`). When disabled, `Edge::detector` is `None` and the
//! `dispatch_inbound` hook is a single Option-is-None branch.
//!
//! # Persistence
//!
//! The verdict struct mirrors persist's `EdgeDetectionEvent` row shape
//! (CIRISPersist V020 / `cirislens.edge_detection_events`). The write-
//! side admission API (`put_edge_detection_event`) is NOT yet exposed
//! on `DerivedSchema` in persist (only the read accessor
//! `get_edge_detection_events` lives there as of v3.0.0) — see
//! [`probe_pattern_observer`] module docs for the stub-shape
//! documenting the gap. Verdicts emit via `tracing::warn!` at the
//! `edge::detector::verdict` target until persist exposes the write
//! API.

pub mod probe_pattern_observer;

pub use probe_pattern_observer::{
    ConsentRole, DetectionVerdict, ProbePatternConfig, ProbePatternObserver, ProbePatternState,
};
