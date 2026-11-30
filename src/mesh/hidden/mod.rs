//! Hidden groups: a room's members reach each other at addresses outsiders
//! cannot see, derive or link to the room (EDGE_47_FILES_DESIGN 2A).
//!
//! - [`derive`]: the one address derivation and its label.
//! - [`table`]: which addresses this node answers at, per room and per key,
//!   and the admission of an inbound scoped link against them (a pure core).

pub mod derive;
pub mod table;
