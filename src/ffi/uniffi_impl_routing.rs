// `needless_pass_by_value` — every UDL-exported function MUST match
// the generated signature (which always passes records by value).
#![allow(clippy::needless_pass_by_value)]

//! UniFFI Routing-table bindings — v0.15.0 (CIRISEdge#33).
//!
//! Exposes Reticulum's routing-tier internals — paths, blackhole
//! (operator deny-list), rate limits, tunnels, in-flight announces,
//! and the reverse routing table — to the Network screen + the
//! federation-maintainer diagnostics surface.
//!
//! # Async posture
//!
//! Sync free functions on the UniFFI side. Reads that need to consult
//! the underlying `ReticulumTransport` (whose state machine is
//! tokio-async) block on the host's tokio runtime via the
//! v0.13.0 `block_on_runtime` pattern (mirrored from
//! `uniffi_impl_links.rs`).
//!
//! v0.16.1 (CIRISPersist#120 flip): blackhole CRUD also goes through
//! `block_on` since the persist-backed `routing_blackhole_*` methods
//! are now async (each call is a DB round-trip via
//! `Arc<dyn BlackholeRules>`). The v0.15.0 in-memory `Arc<RwLock<...>>`
//! is gone; durability is the v0.15.0 acceptance criterion this cut
//! closes.
//!
//! # Edge transport plumbing
//!
//! The routing surface needs the concrete
//! `Arc<ReticulumTransport>` (routing-table state is Reticulum-
//! specific). Reuses the `EdgeBuilder::reticulum_transport` typed-
//! handle path the v0.14.0 Links FFI already wired in; `None` →
//! `Unsupported`.
//!
//! # Upstream Leviculum gaps
//!
//! v0.15.0 shipped 8 read methods as documented Vec::new() stubs
//! because the underlying accessors were `pub(crate)` in
//! reticulum-std. v1.1.0 (CIRISEdge#44) closes 5 of them — the
//! CIRISAI/leviculum fork now exposes `path_table_entries`,
//! `rate_table_entries`, `get_path_clone`, `remove_path`, and
//! `drop_all_paths_via` publicly on `ReticulumNode`. The remaining
//! 3 (`routing_tunnels`, `routing_announce_table`,
//! `routing_reverse_table`) stay Vec::new() — those backing data
//! structures either don't exist as collections in this Leviculum
//! fork or have a wire-shape mismatch with Edge's pinned schema.
//! See per-method docs on `ReticulumTransport::routing_*` for the
//! detailed status.

#[cfg(feature = "_reticulum-module")]
use crate::transport::TransportError;

#[allow(unused_imports)]
use crate::ffi::uniffi_impl::install_edge_handle;

// ─── Edge / transport resolution helpers ────────────────────────────

#[cfg(feature = "_reticulum-module")]
fn current_reticulum(
) -> Result<std::sync::Arc<crate::transport::reticulum::ReticulumTransport>, crate::EdgeBindingsError>
{
    let edge = crate::ffi::uniffi_impl::current_edge()?;
    edge.reticulum_transport()
        .ok_or(crate::EdgeBindingsError::Unsupported)
}

// ─── #33 Paths ──────────────────────────────────────────────────────

pub fn routing_path_table(
    max_hops: Option<u32>,
) -> Result<Vec<crate::EdgeRoutingPathEntry>, crate::EdgeBindingsError> {
    #[cfg(feature = "_reticulum-module")]
    {
        let transport = current_reticulum()?;
        block_on(async move { Ok(transport.routing_path_table(max_hops).await) })
    }
    #[cfg(not(feature = "_reticulum-module"))]
    {
        let _ = max_hops;
        Err(crate::EdgeBindingsError::Unsupported)
    }
}

pub fn routing_path_to(
    destination_hash: Vec<u8>,
) -> Result<Option<crate::EdgeRoutingPathEntry>, crate::EdgeBindingsError> {
    #[cfg(feature = "_reticulum-module")]
    {
        let transport = current_reticulum()?;
        block_on(async move { Ok(transport.routing_path_to(&destination_hash).await) })
    }
    #[cfg(not(feature = "_reticulum-module"))]
    {
        let _ = destination_hash;
        Err(crate::EdgeBindingsError::Unsupported)
    }
}

pub fn routing_path_request(
    destination_hash: Vec<u8>,
    on_interface: Option<String>,
) -> Result<(), crate::EdgeBindingsError> {
    #[cfg(feature = "_reticulum-module")]
    {
        let transport = current_reticulum()?;
        block_on(async move {
            transport
                .routing_path_request(&destination_hash, on_interface.as_deref())
                .await
                .map_err(map_transport_err)
        })
    }
    #[cfg(not(feature = "_reticulum-module"))]
    {
        let _ = (destination_hash, on_interface);
        Err(crate::EdgeBindingsError::Unsupported)
    }
}

pub fn routing_path_drop(destination_hash: Vec<u8>) -> Result<(), crate::EdgeBindingsError> {
    #[cfg(feature = "_reticulum-module")]
    {
        let transport = current_reticulum()?;
        block_on(async move {
            transport
                .routing_path_drop(&destination_hash)
                .await
                .map_err(map_transport_err)
        })
    }
    #[cfg(not(feature = "_reticulum-module"))]
    {
        let _ = destination_hash;
        Err(crate::EdgeBindingsError::Unsupported)
    }
}

pub fn routing_path_drop_via(
    transport_identity_hash: Vec<u8>,
) -> Result<(), crate::EdgeBindingsError> {
    #[cfg(feature = "_reticulum-module")]
    {
        let transport = current_reticulum()?;
        block_on(async move {
            transport
                .routing_path_drop_via(&transport_identity_hash)
                .await
                .map_err(map_transport_err)
        })
    }
    #[cfg(not(feature = "_reticulum-module"))]
    {
        let _ = transport_identity_hash;
        Err(crate::EdgeBindingsError::Unsupported)
    }
}

// ─── #33 Blackhole ──────────────────────────────────────────────────

pub fn routing_blackhole_list() -> Result<Vec<crate::EdgeBlackholeEntry>, crate::EdgeBindingsError>
{
    #[cfg(feature = "_reticulum-module")]
    {
        let transport = current_reticulum()?;
        block_on(async move {
            transport
                .routing_blackhole_list()
                .await
                .map_err(map_transport_err)
        })
    }
    #[cfg(not(feature = "_reticulum-module"))]
    {
        Err(crate::EdgeBindingsError::Unsupported)
    }
}

pub fn routing_blackhole_add(
    identity_hash: Vec<u8>,
    until: Option<String>,
    reason: Option<String>,
) -> Result<(), crate::EdgeBindingsError> {
    #[cfg(feature = "_reticulum-module")]
    {
        let transport = current_reticulum()?;
        block_on(async move {
            transport
                .routing_blackhole_add(&identity_hash, until.as_deref(), reason.as_deref())
                .await
                .map_err(map_transport_err)
        })
    }
    #[cfg(not(feature = "_reticulum-module"))]
    {
        let _ = (identity_hash, until, reason);
        Err(crate::EdgeBindingsError::Unsupported)
    }
}

pub fn routing_blackhole_remove(identity_hash: Vec<u8>) -> Result<(), crate::EdgeBindingsError> {
    #[cfg(feature = "_reticulum-module")]
    {
        let transport = current_reticulum()?;
        block_on(async move {
            transport
                .routing_blackhole_remove(&identity_hash)
                .await
                .map_err(map_transport_err)
        })
    }
    #[cfg(not(feature = "_reticulum-module"))]
    {
        let _ = identity_hash;
        Err(crate::EdgeBindingsError::Unsupported)
    }
}

/// v0.16.1 — operator-driven prune of expired blackhole rules.
/// Returns the number of rows dropped (rules whose `until` is in the
/// past relative to wall-clock `now`). Permanent rules (`until IS
/// NULL`) are NEVER pruned — operators must call
/// `routing_blackhole_remove` to drop them.
///
/// Expired-rule reclamation runs on three complementary paths:
///
/// 1. OPPORTUNISTIC — the transport's send-path deny-list consult
///    removes an expired rule the moment it is consulted (amortized,
///    no background task; `consult_and_prune_blackhole` in
///    `transport::reticulum`). An expired rule on a hot dial path can
///    no longer accrete unboundedly.
/// 2. BACKGROUND — `Edge::run` spawns a pruner loop at
///    `EdgeConfig::blackhole_prune_interval_seconds` cadence (v0.18.0;
///    0 disables, and the spawn is skipped when no
///    `Arc<dyn BlackholeRules>` backend is wired). Sweeps rules for
///    identities that are never dialed.
/// 3. MANUAL — this FFI call, for hosts whose runtime shape does not
///    drive `Edge::run`'s task graph, or for on-demand cleanup right
///    after editing the deny-list.
pub fn routing_blackhole_prune_expired() -> Result<u64, crate::EdgeBindingsError> {
    #[cfg(feature = "_reticulum-module")]
    {
        let transport = current_reticulum()?;
        block_on(async move {
            transport
                .routing_blackhole_prune_expired(chrono::Utc::now())
                .await
                .map_err(map_transport_err)
        })
    }
    #[cfg(not(feature = "_reticulum-module"))]
    {
        Err(crate::EdgeBindingsError::Unsupported)
    }
}

// ─── #33 Rate-limit observation ─────────────────────────────────────

pub fn routing_rate_table() -> Result<Vec<crate::EdgeRateEntry>, crate::EdgeBindingsError> {
    #[cfg(feature = "_reticulum-module")]
    {
        let transport = current_reticulum()?;
        block_on(async move { Ok(transport.routing_rate_table().await) })
    }
    #[cfg(not(feature = "_reticulum-module"))]
    {
        Err(crate::EdgeBindingsError::Unsupported)
    }
}

// ─── #33 Transport state ────────────────────────────────────────────

pub fn routing_transport_uptime() -> Result<u64, crate::EdgeBindingsError> {
    #[cfg(feature = "_reticulum-module")]
    {
        let transport = current_reticulum()?;
        Ok(transport.routing_transport_uptime())
    }
    #[cfg(not(feature = "_reticulum-module"))]
    {
        Err(crate::EdgeBindingsError::Unsupported)
    }
}

pub fn routing_transport_id() -> Result<Vec<u8>, crate::EdgeBindingsError> {
    #[cfg(feature = "_reticulum-module")]
    {
        let transport = current_reticulum()?;
        Ok(transport.routing_transport_id())
    }
    #[cfg(not(feature = "_reticulum-module"))]
    {
        Err(crate::EdgeBindingsError::Unsupported)
    }
}

pub fn routing_tunnels() -> Result<Vec<crate::EdgeTunnelInfo>, crate::EdgeBindingsError> {
    #[cfg(feature = "_reticulum-module")]
    {
        let transport = current_reticulum()?;
        block_on(async move { Ok(transport.routing_tunnels().await) })
    }
    #[cfg(not(feature = "_reticulum-module"))]
    {
        Err(crate::EdgeBindingsError::Unsupported)
    }
}

pub fn routing_announce_table() -> Result<Vec<crate::EdgeInFlightAnnounce>, crate::EdgeBindingsError>
{
    #[cfg(feature = "_reticulum-module")]
    {
        let transport = current_reticulum()?;
        block_on(async move { Ok(transport.routing_announce_table().await) })
    }
    #[cfg(not(feature = "_reticulum-module"))]
    {
        Err(crate::EdgeBindingsError::Unsupported)
    }
}

pub fn routing_reverse_table() -> Result<Vec<crate::EdgeReverseEntry>, crate::EdgeBindingsError> {
    #[cfg(feature = "_reticulum-module")]
    {
        let transport = current_reticulum()?;
        block_on(async move { Ok(transport.routing_reverse_table().await) })
    }
    #[cfg(not(feature = "_reticulum-module"))]
    {
        Err(crate::EdgeBindingsError::Unsupported)
    }
}

// ─── Helpers ────────────────────────────────────────────────────────

#[cfg(feature = "_reticulum-module")]
fn map_transport_err(e: TransportError) -> crate::EdgeBindingsError {
    match e {
        TransportError::Unreachable(_) | TransportError::NoDialCandidate { .. } => {
            crate::EdgeBindingsError::NotFound
        }
        TransportError::Config(_) => crate::EdgeBindingsError::InvalidArgument,
        // PeerBlackholed collapses into the typed Transport class on
        // the FFI side; the calling language differentiates via the
        // structured error message body (the operator already knows
        // the rule's identity_hash + reason from blackhole_list).
        _ => crate::EdgeBindingsError::Transport,
    }
}

#[cfg(feature = "_reticulum-module")]
fn block_on<F, T>(fut: F) -> Result<T, crate::EdgeBindingsError>
where
    F: std::future::Future<Output = Result<T, crate::EdgeBindingsError>> + Send,
    T: Send,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        tokio::task::block_in_place(|| handle.block_on(fut))
    } else {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| crate::EdgeBindingsError::Internal)?;
        rt.block_on(fut)
    }
}

// ─── 45.3 peer reach ────────────────────────────────────────────────

/// 45.3 — this node's view of whether it can reach `node_key_id` now
/// (`ReticulumTransport::peer_reach`). Read-only.
pub fn routing_peer_reach(
    node_key_id: String,
) -> Result<crate::EdgePeerReach, crate::EdgeBindingsError> {
    #[cfg(feature = "_reticulum-module")]
    {
        use crate::transport::reticulum::ReachState;
        let transport = current_reticulum()?;
        let r = block_on(async move { Ok(transport.peer_reach(&node_key_id).await) })?;
        Ok(crate::EdgePeerReach {
            state: match r.state {
                ReachState::Live => crate::EdgeReachState::Live,
                ReachState::Dialable => crate::EdgeReachState::Dialable,
                ReachState::Unreachable => crate::EdgeReachState::Unreachable,
                ReachState::Unknown => crate::EdgeReachState::Unknown,
            },
            live_link: r.live_link,
            last_inbound_ms_ago: r.last_inbound_ms_ago,
            has_path: r.has_path,
            path_hops: r.path_hops,
            transit_pair: r.transit_pair,
            direct: r.direct,
        })
    }
    #[cfg(not(feature = "_reticulum-module"))]
    {
        let _ = node_key_id;
        Err(crate::EdgeBindingsError::Unsupported)
    }
}
