//! Real-time calls on the clean mesh.
//!
//! A call is a client of [`crate::mesh`]. This module imports the mesh and the
//! mesh never imports it. Every piece is a pure core: events in, actions out,
//! the clock passed in, every table bounded.
//!
//! - [`types`]: ids, names, layers and the small wire enums.
//! - [`inner`]: the inner and outer seals and the hop key.
//! - [`keys`]: the room keys as the call reads them.
//! - [`keys`]: the room keys as the call reads them.
//! - [`auth`]: source authentication of a stream's chunks.
//! - [`wire`]: the chunk layout and the reliable control messages.

pub mod auth;
pub mod inner;
pub mod keys;
pub mod types;
pub mod wire;
