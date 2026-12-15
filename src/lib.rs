//! `ciris-edge` — the CIRIS federation transport: the mesh over Reticulum (Leviculum),
//! calls, rooms, the blob plane and the onion tier, with the store behind one port
//! (`store_port`).

#![deny(unsafe_code)]
#![deny(rust_2018_idioms)]

pub mod blob;
/// Real-time calls on the clean mesh.
pub mod call;
pub mod load_ladder;
pub mod load_levers;
/// The clean mesh: frames, the link handshake and seal, the request door.
pub mod mesh;
/// The Anonymous Tier: `outfox-xwing-v1` onion packets, layer dealing, liveness and carriage.
pub mod onion;
pub mod rate_limit;
// Kept for the clean mesh; its callers are not wired yet.
#[allow(dead_code)]
pub mod reachability;
pub mod rooms;
pub mod runtime_budget;
/// The one port to the store, and an in-memory store behind it.
pub mod store_port;
pub mod transport;
pub mod version;
pub mod wire_bytes;
pub use load_ladder::{LoadPressure, ServiceTier};
pub use load_levers::{LeverStatus, ShedLever};
pub use reachability::{AttemptOutcome, PeerMediumReachability, ReachabilityTracker};
