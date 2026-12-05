//! The runtime's hookups: one file per core, each with a `RUNTIME HOOKUP` block
//! naming exactly what `Mesh::start` and the link events must call. Present
//! and compiled; connecting them to the runtime is the runtime owner's.

pub mod accord_budget;
pub mod anchor;
pub mod blob;
pub mod call;
pub mod direct;
pub mod disclosure;
pub mod hidden;
pub mod mailbox;
#[cfg(feature = "rooms-mls")]
pub mod mls;
pub mod onion;
pub mod pacer;
pub mod pairing;
pub mod replication_counters;
pub mod rooms;
pub mod shaper;
