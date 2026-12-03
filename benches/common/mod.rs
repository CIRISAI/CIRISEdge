//! Shared bench fixtures (docs/BENCHMARKS.md).
//!
//! Edge 47 builds no row payloads: a persist producer makes the draft and the
//! store's own signer signs it, so the fixtures here are persist's, not edge's.
//!
//! - [`rig`]: two real persist engines on temporary SQLite files. `A` is the
//!   producer (it founds a public room and signs file rows); `B` is the
//!   admitting store (it holds the room, and every bench applies `A`'s fresh
//!   statements to it through the store port).
//! - [`sealed`]: both ends of one keyed link from a real handshake, so a
//!   bench opens real sealed frames.

#![allow(
    clippy::pedantic,
    clippy::needless_pass_by_value,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::cast_possible_truncation,
    clippy::cast_lossless,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::items_after_statements,
    clippy::used_underscore_binding,
    clippy::field_reassign_with_default,
    clippy::needless_raw_string_hashes
)]
#![allow(dead_code)] // not every bench uses every helper
#![allow(unused_imports)]

pub mod rig;
pub mod sealed;

pub use rig::Rig;
pub use sealed::sealed_pair;
