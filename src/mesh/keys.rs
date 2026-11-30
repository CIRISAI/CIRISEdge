//! Where a node's static link keys come from.
//!
//! A node has a transit key (the X-Wing key its signed binding publishes, used
//! by the link handshake) and may have an onion hop key. [`StaticKeySource`]
//! says who holds the secret, and [`StaticKeySource::resolve`] turns it into
//! the [`StaticDecap`] the handshake driver uses.
//!
//! [`check_pinned`] compares what a node loaded with what its stored route row
//! says, so a node never runs on keys its own row does not name.

use std::fmt;
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

use rand::RngCore;
use zeroize::Zeroizing;

use super::handshake::{SoftStatic, StaticDecap, STATIC_PUBLIC_LEN};

/// The static keys of one node.
#[derive(Debug)]
pub struct NodeLinkKeys {
    /// The transit key the link handshake uses.
    pub transit: StaticKeySource,
    /// The onion hop key, for a node that relays onion traffic.
    pub onion_hop: Option<StaticKeySource>,
    /// Whether the node publishes its own route row or runs on a pinned one.
    pub own_route: OwnRoute,
}

/// Whether a node's own route row is published by this node or pinned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnRoute {
    /// The node publishes its own row.
    Publish,
    /// The row is fixed. The loaded keys must match it ([`check_pinned`]).
    Pinned {
        /// The id of the row the bundle cites.
        row_id: [u8; 32],
    },
}

/// Who holds a static key's secret.
pub enum StaticKeySource {
    /// This library's own custody: a 32-byte X-Wing seed in a file beside the
    /// node's identity, minted on first use.
    EdgeCustody {
        /// The seed file.
        path: PathBuf,
    },
    /// The host supplies the 32-byte X-Wing seed. Never written to disk here.
    Seed(Zeroizing<[u8; 32]>),
    /// The host keeps the secret and decapsulates.
    Custody(Arc<dyn StaticDecap>),
}

// Printed by hand so no seed byte can reach a log.
impl fmt::Debug for StaticKeySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EdgeCustody { .. } => "StaticKeySource::EdgeCustody",
            Self::Seed(_) => "StaticKeySource::Seed",
            Self::Custody(_) => "StaticKeySource::Custody",
        })
    }
}

/// Why a key source could not be resolved.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// The seed file is not exactly 32 bytes. It is left untouched.
    #[error("link keys: seed file is not 32 bytes")]
    SeedWrongLength,
    /// The seed file has group or other permission bits. It is left untouched.
    #[error("link keys: seed file permissions are too open")]
    SeedPermissions,
    /// The OS RNG failed.
    #[error("link keys: RNG failed")]
    RngFailed,
    /// A file operation failed.
    #[error("link keys: i/o error: {0}")]
    Io(String),
}

impl KeyError {
    /// The stable telemetry token.
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self {
            Self::SeedWrongLength => "link_keys_seed_wrong_length",
            Self::SeedPermissions => "link_keys_seed_permissions",
            Self::RngFailed => "link_keys_rng_failed",
            Self::Io(_) => "link_keys_io",
        }
    }
}

fn io(e: &std::io::Error) -> KeyError {
    KeyError::Io(e.kind().to_string())
}

impl StaticKeySource {
    /// Turn the source into a decapsulator.
    ///
    /// For `EdgeCustody` a missing file is minted once (32 bytes from the OS
    /// RNG, mode 0600, created exclusively, synced). A file of any other
    /// length, or with group or other permission bits on unix, is a hard
    /// error and is NEVER regenerated: regenerating would silently rotate the
    /// key every peer holds.
    ///
    /// # Errors
    /// [`KeyError`].
    pub fn resolve(self) -> Result<Arc<dyn StaticDecap>, KeyError> {
        match self {
            Self::Custody(c) => Ok(c),
            Self::Seed(s) => Ok(Arc::new(SoftStatic::from_seed(&s))),
            Self::EdgeCustody { path } => {
                let seed = read_or_mint(&path)?;
                Ok(Arc::new(SoftStatic::from_seed(&seed)))
            }
        }
    }
}

fn read_or_mint(path: &std::path::Path) -> Result<Zeroizing<[u8; 32]>, KeyError> {
    if let Some(seed) = read_seed(path)? {
        return Ok(seed);
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng
        .try_fill_bytes(&mut seed[..])
        .map_err(|_| KeyError::RngFailed)?;
    match create_exclusive(path, &seed) {
        Ok(()) => Ok(seed),
        // Someone minted it between our read and our create: use theirs.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            read_seed(path)?.ok_or_else(|| KeyError::Io("not found".to_owned()))
        }
        Err(e) => Err(io(&e)),
    }
}

fn create_exclusive(path: &std::path::Path, seed: &[u8; 32]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    let written = f.write_all(seed).and_then(|()| f.sync_all());
    if let Err(e) = written {
        // A half-written seed would read as the wrong length forever. The file
        // is the one this call just created.
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    #[cfg(unix)]
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        // Best effort: make the new directory entry durable.
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

/// Read the seed. `Ok(None)` means the file does not exist.
fn read_seed(path: &std::path::Path) -> Result<Option<Zeroizing<[u8; 32]>>, KeyError> {
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io(&e)),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = f.metadata().map_err(|e| io(&e))?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(KeyError::SeedPermissions);
        }
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(33));
    // One byte past the seed is enough to tell the length is wrong.
    f.take(33).read_to_end(&mut buf).map_err(|e| io(&e))?;
    let arr: [u8; 32] = buf
        .as_slice()
        .try_into()
        .map_err(|_| KeyError::SeedWrongLength)?;
    Ok(Some(Zeroizing::new(arr)))
}

/// The keys and address a route row names, for [`check_pinned`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedView {
    /// The Reticulum Ed25519 public key.
    pub reticulum_ed25519: [u8; 32],
    /// The Reticulum X25519 public key.
    pub reticulum_x25519: [u8; 32],
    /// The destination hash.
    pub destination_hash: [u8; 16],
    /// The transit X-Wing public key.
    pub transit_xwing: Box<[u8; STATIC_PUBLIC_LEN]>,
    /// The onion hop X-Wing public key, if any.
    pub onion_hop_xwing: Option<Box<[u8; STATIC_PUBLIC_LEN]>>,
}

/// A member of [`PinnedView`], in comparison order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinnedMember {
    /// The row id, compared before any key.
    RowId,
    /// `reticulum_ed25519`.
    ReticulumEd25519,
    /// `reticulum_x25519`.
    ReticulumX25519,
    /// `destination_hash`.
    DestinationHash,
    /// `transit_xwing`.
    TransitXwing,
    /// `onion_hop_xwing`, including present on one side only.
    OnionHopXwing,
}

/// The first member that differs between what the node loaded and its row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("own route row does not match the loaded keys: {member:?}")]
pub struct PinnedMismatch {
    /// The first differing member.
    pub member: PinnedMember,
}

impl PinnedMismatch {
    /// The stable token, `own_route_pinned_mismatch_<member>`.
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self.member {
            PinnedMember::RowId => "own_route_pinned_mismatch_row_id",
            PinnedMember::ReticulumEd25519 => "own_route_pinned_mismatch_reticulum_ed25519",
            PinnedMember::ReticulumX25519 => "own_route_pinned_mismatch_reticulum_x25519",
            PinnedMember::DestinationHash => "own_route_pinned_mismatch_destination_hash",
            PinnedMember::TransitXwing => "own_route_pinned_mismatch_transit_xwing",
            PinnedMember::OnionHopXwing => "own_route_pinned_mismatch_onion_hop_xwing",
        }
    }
}

/// Compare the row ids first, then the loaded view with the stored row, member
/// by member in the order of [`PinnedMember`], and name the first that differs.
/// `stored_row_id` is the id of the row held in the store and `pinned_row_id`
/// the one the bundle cites ([`OwnRoute::Pinned`]). A hop key present on
/// one side only is a mismatch.
///
/// These are public keys and addresses, so the comparison is not constant
/// time and need not be.
///
/// # Errors
/// [`PinnedMismatch`].
pub fn check_pinned(
    own: &PinnedView,
    row: &PinnedView,
    stored_row_id: &[u8; 32],
    pinned_row_id: &[u8; 32],
) -> Result<(), PinnedMismatch> {
    let member = if stored_row_id != pinned_row_id {
        PinnedMember::RowId
    } else if own.reticulum_ed25519 != row.reticulum_ed25519 {
        PinnedMember::ReticulumEd25519
    } else if own.reticulum_x25519 != row.reticulum_x25519 {
        PinnedMember::ReticulumX25519
    } else if own.destination_hash != row.destination_hash {
        PinnedMember::DestinationHash
    } else if own.transit_xwing != row.transit_xwing {
        PinnedMember::TransitXwing
    } else if own.onion_hop_xwing != row.onion_hop_xwing {
        PinnedMember::OnionHopXwing
    } else {
        return Ok(());
    };
    Err(PinnedMismatch { member })
}

#[cfg(test)]
#[path = "keys/tests.rs"]
mod tests;
