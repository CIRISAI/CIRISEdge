//! CC 5.4.6 — **the Anonymous Tier**: `outfox-xwing-v1` onion packets carried
//! as `"CONP" ‖ packet` inside shaped cells, over three relays dealt to three
//! layers per period. The normative forms are the ruling of 2026-11-30 §2;
//! the wire layout is `docs/onion_packet_wire.md`.
//!
//! In 47.0 the tier's code is present and tested. A node relays when it holds
//! a valid hop key and has not opted out; it SENDS through the tier only in
//! anonymous mode, which is refused while the tier is below its floor
//! (`crate::mesh::wire::onion`). With one canonical seat the floor does not
//! hold, so no node sends through the tier yet.
//!
//! Every module is a pure core: bytes and facts in, actions or fixed tokens
//! out, the time passed in, every table bounded, nothing logged. The thin
//! runtime glue is `crate::mesh::wire::onion`.
//!
//! - [`packet`](crate::onion::packet) — the packet: build, peel, the suite and labels, both known
//!   answers;
//! - [`hop_key`](crate::onion::hop_key) — the hop key's shape, its use-time check, and this node's
//!   own hop key in custody beside the transit key;
//! - [`relay`](crate::onion::relay) — the relay step: shaped links only, period, replay bound,
//!   hold bound, and the `CONP` framing;
//! - [`layers`](crate::onion::layers) — the per-period deal of relays to three layers, a pure
//!   function of the fold facts it is given, and the floor;
//! - [`liveness`](crate::onion::liveness) — this node's own count of answering relays per layer;
//! - [`sender`](crate::onion::sender) — route choice over the deal and liveness, the publication
//!   and the delivery onto a receiver's route;
//! - [`carriage`](crate::onion::carriage) — `"CONP" ‖ packet` in shaped cells, the exact byte
//!   budget, and what the tier may carry;
//! - [`tokens`](crate::onion::tokens) — every token the tier emits.

pub mod carriage;
pub mod hop_key;
pub mod layers;
pub mod liveness;
pub mod packet;
pub mod relay;
pub mod sender;
pub mod tokens;

/// The rendezvous period length in seconds: `floor(unix_seconds / 3600)` on
/// the global clock (CC 3.1.4).
pub const PERIOD_SECONDS: u64 = 3_600;

/// The rendezvous period of a time in unix milliseconds.
#[must_use]
pub const fn period_of_ms(unix_ms: u64) -> u64 {
    unix_ms / 1_000 / PERIOD_SECONDS
}
