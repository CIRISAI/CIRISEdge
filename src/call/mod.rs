//! Real-time calls on the clean mesh.
//!
//! A call is a client of [`crate::mesh`]. This module imports the mesh and the
//! mesh never imports it. Every piece is a pure core: events in, actions out,
//! the clock passed in, every table bounded.
//!
//! - `types`: ids, names, layers and the small wire enums.
//! - `inner`: the inner and outer seals and the hop key.
//! - `group`: the call's MLS group as the call reads it.
//! - `keys`: the keys of a call's streams, by epoch.
//! - `api`: the host-facing handle, a thin async driver over the core.
//! - [`core`]: the call core, one pure core for a call.
//! - [`cut`]: who links to whom in a call too large for every pair to be linked.
//! - `auth`: source authentication of a stream's chunks.
//! - `fragment`: frame fragmentation and reassembly.
//! - `port`: the two small ports (`MediaOut`, `PaceIntake`) and the hop sender.
//! - `send`: the send pipeline, a frame to units in the pacer.
//! - `recv`: the receive pipeline, a datagram to media and forwarding.
//! - `tree`: the room's relay tree, a pure controller.
//! - `wire`: the chunk layout and the reliable control messages.

pub mod api;
pub mod auth;
pub mod core;
pub mod cut;
pub mod fair;
pub mod fragment;
pub mod group;
pub mod inner;
pub mod keeper;
pub mod kept;
pub mod keys;
pub mod parts;
pub mod picture;
pub mod port;
pub mod recv;
pub mod replay;
pub mod send;
#[cfg(test)]
mod testkit;
pub mod thin;
#[allow(dead_code)] // wired by the call core
pub mod tree;
pub mod types;
pub mod wire;
