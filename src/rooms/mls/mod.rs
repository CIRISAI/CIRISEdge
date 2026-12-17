//! The MLS half of the room cryptography (CC 5.1): a room's chat group and
//! one group per call, over RFC 9420 under suite 0x004D. The leaf signer is a
//! member's own fresh key per device and room, never the node's; group ids are
//! Verify's (`ids`); a leaf's credential is a presented vouch (`leaf`); the
//! Welcome is sealed as CC 5.4.4 states (`welcome_wrap`). KeyPackages, Commits
//! and Welcomes ride `mls:*` rows; the runtime that drives them is
//! `mesh::wire::mls`. Nothing in `rooms::{keys, seal, store}` imports this
//! module, and MLS never keys a chat body (CC 5.1).
//!
//! Nothing here talks to the storage engine or to a transport: state at rest
//! goes through the `RoomStateStore` trait, and every outbound action is a
//! returned value.

use openmls::prelude::Ciphersuite;

pub mod archive_mode;
#[cfg(test)]
mod cc_formal;
pub(crate) mod crypto_panic;
pub mod group;
pub mod ids;
pub mod leaf;
pub mod rows;
pub mod state;
pub mod store_door;
pub mod stream_key;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tree_keys;
pub mod welcome_wrap;

/// The MLS ciphersuite EVERY room group is pinned to: `0x004D` -- X-Wing
/// (ML-KEM-768 + X25519) | ChaCha20-Poly1305 | SHA-256 | Ed25519.
///
/// Single authority for the pin: a second plane whose pin slipped to a
/// classical suite would negotiate without ML-KEM cover and nothing would
/// fail loudly.
pub const CIPHERSUITE_ID: u16 = 0x004D;

/// The openmls enum value [`CIPHERSUITE_ID`] maps to.
pub(crate) const CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519;

pub use archive_mode::{ArchiveMode, ArchiveModeError, DEFAULT_ROTATE_FORWARD_WINDOW_DAYS};
pub use group::{
    key_material_from_bytes, key_material_to_bytes, key_package_from_bytes, key_package_to_bytes,
    leaf_signer_from_bytes, leaf_signer_to_bytes, mint_key_package, mint_leaf_signer,
    mint_room_key_material, Artifact, CommitApplyOutcome, CommitRowFacts, ForkOutcome,
    GroupCreation, LineTree, MarkPlaced, MemStanding, RoomCommit, RoomGroup, RoomGroupError,
    RoomGroups, RoomKeyMaterial, RoomSecret, RowId, SiblingLines, Standing, StandingAnswer,
    MLS_FORK_TABLE_MAX,
};
pub use ids::GroupRef;
pub use leaf::{LeafDoorPort, LeafPresentation, LeafWho};
pub use state::RoomState;
pub use stream_key::{stream_dek, StreamDek};
pub use welcome_wrap::{unwrap_welcome, wrap_welcome, WelcomeError};
