//! persist v62 — **the genesis in force's serve seats, as this process last
//! read them.**
//!
//! persist v62 has no compiled-in production bundle: v62.0 is PRE-GENESIS and
//! fails closed (no seats, no canonical, no dials) until a
//! `ceg-genesis-bundle/2` is held, and v62.1 bakes the ceremony bundle into the
//! store. The bundle is therefore a DIRECTORY read
//! ([`genesis_in_force`](ciris_persist::federation::edition2::genesis::genesis_in_force)),
//! and it is async. Edge's earlier readers (`baked_canonical_genesis_ids`,
//! `baked_canonical_ip_dials`, the reticulum bootstrap seat set, the peer
//! obligation roster) are synchronous, so they read a SNAPSHOT that
//! [`refresh_genesis_seats`] loads from the directory (at startup and on every
//! refresh), never blocking a sync caller on I/O.
//!
//! Absent or empty genesis ⇒ an empty snapshot, never a panic: the mesh keeps
//! running on pairing and cohort routes with no root held (Eric 11-20,
//! "rootless is a state we are supposed to be able to support").
//!
//! Dials: each seat's SIGNED `dial_hints` (CC 3.3.6.1, Verify 23.4.0
//! `PlacedSeat.dial_hints`), tcp hints whose host is an IP literal (CC 2.6.8:
//! IPv6 without brackets or zone). A DNS-name host is skipped here (a sync
//! reader cannot resolve), and so is every non-tcp hint kind: a dialler skips
//! a known-but-unsupported kind as a failed dial.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock, RwLock};

use ciris_persist::federation::FederationDirectory;
use ciris_verify_core::edition2::fedcode::Hint;

/// One serve seat of the bundle in force.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisSeat {
    /// The seat's identity-ref (`urn:ietf:params:oauth:ckt:sha-256:…`), the
    /// key id every reader names it by.
    pub identity_ref: String,
    /// The seat's signed tcp dial hints with an IP-literal host, in the
    /// signed order (most preferred first).
    pub ip_dials: Vec<SocketAddr>,
}

/// What [`refresh_genesis_seats`] last read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GenesisSeatsSnapshot {
    /// A Valid genesis bundle is held.
    pub held: bool,
    /// The seats every tip of the bundle in force lists alike. Empty when no
    /// bundle is held (pre-genesis) or on a fork of the genesis.
    pub seats: Vec<GenesisSeat>,
}

impl GenesisSeatsSnapshot {
    /// The seats' identity-refs.
    #[must_use]
    pub fn seat_ids(&self) -> Vec<String> {
        self.seats.iter().map(|s| s.identity_ref.clone()).collect()
    }

    /// Every `(seat identity-ref, socket address)` dial, seats in bundle
    /// order, each seat's hints in signed order.
    #[must_use]
    pub fn ip_dials(&self) -> Vec<(String, SocketAddr)> {
        self.seats
            .iter()
            .flat_map(|s| s.ip_dials.iter().map(|a| (s.identity_ref.clone(), *a)))
            .collect()
    }
}

fn cell() -> &'static RwLock<Arc<GenesisSeatsSnapshot>> {
    static CELL: OnceLock<RwLock<Arc<GenesisSeatsSnapshot>>> = OnceLock::new();
    CELL.get_or_init(|| RwLock::new(Arc::new(GenesisSeatsSnapshot::default())))
}

/// The last snapshot read. Empty until the first [`refresh_genesis_seats`].
#[must_use]
pub fn genesis_seats() -> Arc<GenesisSeatsSnapshot> {
    Arc::clone(
        &cell()
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

/// The tcp hints of `hints` whose host is an IP literal, as socket addresses.
#[must_use]
pub fn ip_dials_of(identity_ref: &str, hints: &[Hint]) -> Vec<SocketAddr> {
    hints
        .iter()
        .filter_map(|h| match h {
            Hint::Tcp { host, port } => match host.parse::<IpAddr>() {
                Ok(ip) => Some(SocketAddr::new(ip, *port)),
                Err(_) => {
                    tracing::debug!(
                        seat = %identity_ref,
                        host = %host,
                        "genesis seat tcp hint names a DNS host; a synchronous reader does not \
                         resolve it, skipped"
                    );
                    None
                }
            },
            _ => None,
        })
        .collect()
}

/// Read the genesis in force from `dir` and replace the snapshot.
///
/// # Errors
///
/// A directory read failure; the previous snapshot is kept.
pub async fn refresh_genesis_seats<F>(
    dir: &F,
) -> Result<Arc<GenesisSeatsSnapshot>, ciris_persist::federation::Error>
where
    F: FederationDirectory + ?Sized,
{
    let in_force = ciris_persist::federation::edition2::genesis::genesis_in_force(dir).await?;
    let snapshot = Arc::new(GenesisSeatsSnapshot {
        held: in_force.is_held(),
        seats: in_force
            .seats()
            .iter()
            .map(|s| GenesisSeat {
                identity_ref: s.identity_ref.clone(),
                ip_dials: ip_dials_of(&s.identity_ref, &s.dial_hints),
            })
            .collect(),
    });
    *cell()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::clone(&snapshot);
    Ok(snapshot)
}
