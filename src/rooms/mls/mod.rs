//! Not on the day-one path. Before this is enabled: the leaf signer becomes a parameter (a member's own key, never the node's), and group ids come from the crypto library's room module.
//!
//! The MLS half of the room cryptography (not on the day-one path: MLS commits,
//! Welcomes and KeyPackages have no wire form at this pin). Nothing in
//! `rooms::{keys, seal, store}` imports this module.
//!
//! Lifted from the pre-cut tree (`src/mls/*`, 138f5afa). Nothing here talks to
//! the storage engine or to a transport: state at rest goes through the
//! [`RoomStateStore`](RoomStateStore) trait, and every outbound action
//! is a returned value.

use openmls::prelude::Ciphersuite;

pub mod archive_mode;
pub(crate) mod crypto_panic;
pub mod group;
pub mod state;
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
    mint_room_key_material, Artifact, ClaimedApplyOutcome, CommitApplyOutcome, CommitClaim,
    MarkPlaced, RoomCommit, RoomGroup, RoomGroupError, RoomGroups, RoomKeyMaterial, RoomSecret,
};
pub use state::RoomState;
pub use welcome_wrap::{
    unwrap_welcome, wrap_welcome, FederationDirectoryEntry, WelcomeWrapError, WrappedWelcome,
};
