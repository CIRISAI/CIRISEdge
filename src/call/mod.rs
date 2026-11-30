//! Calls on the link layer: a client of `mesh`, never imported by it.
//!
//! `tree` is the room's relay tree: the pure controller (which member
//! relays whose media to whom, how a capped publisher sheds children, how
//! children move, failover, relay hold).

pub mod tree;
