//! The blob plane: large files as chunks, pulled from every holder the store
//! names, beside the row plane on the same attributed links.
//!
//! This module holds the pure cores and the frame codec. Nothing here is wired
//! into the runtime, the pacer or the peer driver.

pub mod serve;
pub mod wire;

/// What the node knows about a link the blob plane rides, as the driver reads
/// it from the hub when the link comes up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkFacts {
    /// How good the path is for a holder: direct 0, roster relay 1, other 2,
    /// seat only 3. Lower is better.
    pub path_rank: u8,
    /// The longest piece a sealed frame on this link carries
    /// ([`wire::piece_max`] of the link's part size).
    pub piece_max: usize,
    /// True on a shaped link, which carries no blob frames.
    pub shaped: bool,
}
pub mod pull;

/// Which room a pull is for, so the hub can choose the identity or scoped
/// carrier for a link to a holder. Opaque here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RoomRef(pub [u8; 32]);
