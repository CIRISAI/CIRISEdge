//! The clean mesh: hop-local binary frames two nodes exchange on a sealed link.
//!
//! The link already authenticates and encrypts every frame, so a frame here
//! carries no signature of its own. A statement is a signed row held as
//! opaque bytes; nothing in this module looks inside one.

pub mod accord;
pub mod admit;
pub mod anchor;
pub mod awake;
pub mod budget;
pub mod bulk;
pub mod device_list;
pub mod dialer;
pub mod direct;
pub mod driver;
pub mod frame;
pub mod gauge;
pub mod handshake;
pub mod hidden;
pub mod join_proof;
pub mod kept;
pub mod keys;
pub mod late_reader;
pub mod link;
pub mod mailbox;
pub mod media;
pub mod metrics;
pub mod node;
pub mod onion_status;
pub mod owner_rows;
pub mod pace;
pub mod pairing_code;
mod pairing_wordlist;
pub mod path_events;
pub mod peer;
pub mod person_rows;
pub mod planes;
pub mod pressure;
pub mod replicate;
pub mod request;
pub mod required;
#[cfg(feature = "transport-reticulum")]
pub mod rns;
#[cfg(all(test, feature = "transport-reticulum"))]
mod rns_witness;
pub mod seal;
pub mod shape;
pub mod stall;
pub mod strangers;
pub mod streams;
pub mod wire;

pub use gauge::{GateVerdict, Scope, TelemetryEvent};
pub use node::{Mesh, MeshConfig, MeshHandle};
