//! The blob plane: large files as chunks, pulled from every holder the store
//! names, beside the row plane on the same attributed links.
//!
//! This module holds the pure cores and the frame codec. Nothing here is wired
//! into the runtime, the pacer or the peer driver.

pub mod wire;
