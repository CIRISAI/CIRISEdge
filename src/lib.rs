//! `ciris-edge` — the clean-mesh transport crate (47.0, being rebuilt).
//!
//! This tree was cut to the pieces that need neither the storage engine nor the
//! older wire. See `FSD/EDGE_47_CLEAN_MESH.md`.

#![deny(unsafe_code)]
#![deny(rust_2018_idioms)]

// Kept for the clean mesh; its callers are not wired yet.
#[allow(dead_code)]
pub mod decision_rows;
pub mod envelope_kind;
pub mod link_census;
pub mod load_ladder;
pub mod load_levers;
pub mod log_throttle;
pub mod observability;
pub mod rate_limit;
// Kept for the clean mesh; its callers are not wired yet.
#[allow(dead_code)]
pub mod reachability;
pub mod runtime_budget;
pub mod telemetry;
pub mod transport;
pub mod version;
pub mod wire_bytes;
pub use load_ladder::{LoadPressure, ServiceTier};
pub use load_levers::{LeverStatus, ShedLever};
pub use reachability::{AttemptOutcome, PeerMediumReachability, ReachabilityTracker};
