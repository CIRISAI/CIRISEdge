//! The clean mesh: hop-local binary frames two nodes exchange on a sealed link.
//!
//! The link already authenticates and encrypts every frame, so a frame here
//! carries no signature of its own. A statement is a signed row held as
//! opaque bytes; nothing in this module looks inside one.

pub mod admit;
pub mod dialer;
pub mod driver;
pub mod frame;
pub mod gauge;
pub mod handshake;
pub mod join_proof;
pub mod keys;
pub mod link;
pub mod media;
pub mod metrics;
pub mod node;
pub mod peer;
pub mod replicate;
pub mod request;
#[cfg(feature = "transport-reticulum")]
pub mod rns;
pub mod seal;
pub mod stall;

pub use gauge::{GateVerdict, Scope, TelemetryEvent};
pub use node::{Mesh, MeshConfig, MeshHandle};
