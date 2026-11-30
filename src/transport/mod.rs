//! Transport abstraction.
//!
//! Mission: carry signed bytes between sovereign peers across the
//! network media that exist in the world. M-1 says "diverse sentient
//! beings may pursue their own flourishing" — diverse includes
//! off-grid, low-bandwidth, unreliable-uplink, adversary-controlled.
//!
//! Reticulum (Leviculum) is the carrier; the link layer is
//! [`crate::mesh`]. This module holds the pieces under it: addressing,
//! fragmenting, the egress budget, the stall guard, suspend and resume.
//!
//! See [`MISSION.md`](../../MISSION.md) §2 (`transport/`).

pub mod av_backpressure;
pub mod egress_budget;
pub mod frame_fragment;
// Kept for the lifted transport layer, which is not wired yet.
#[allow(dead_code)]
pub mod lifecycle;
pub use lifecycle::SuspendReport;
pub mod link_stall;

/// Identifier for a transport instance. Used in metrics tags and
/// structured logs ("which transport carried this message").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransportId(pub &'static str);

impl TransportId {
    pub const RETICULUM_RS: Self = Self("reticulum-rs");
    pub const LEVICULUM: Self = Self("leviculum");
}

/// Errors a transport may surface.
#[derive(thiserror::Error, Debug)]
pub enum TransportError {
    #[error("destination unreachable: {0}")]
    Unreachable(String),
    #[error("transport timeout after {0:?}")]
    Timeout(std::time::Duration),
    #[error("transport configuration error: {0}")]
    Config(String),
    #[error("transport-level i/o error: {0}")]
    Io(String),
    /// v0.15.0 (CIRISEdge#33) — peer identity is on the operator-
    /// configured deny-list. The transport refused to dial. `until` is
    /// the optional ban expiry (RFC-3339 UTC); `reason` is the optional
    /// operator-supplied note. The `identity_hash` is the 16-byte
    /// Reticulum identity hash of the blocked peer.
    #[error("peer blackholed: identity_hash={identity_hash:?} reason={reason:?} until={until:?}")]
    PeerBlackholed {
        identity_hash: Vec<u8>,
        reason: Option<String>,
        until: Option<String>,
    },
    /// CIRISEdge#336 — the LINK_REQUEST target has **no route**: the link
    /// request was aimed at a destination the node has no path-table entry
    /// for, and it did not establish within the no-path window (a no-path
    /// dest is broadcast-only and answerable solely by a *directly-attached*
    /// neighbor in a single round-trip — a relay-reachable peer would have a
    /// path; see `NO_PATH_ESTABLISH_TIMEOUT`). This is the transport-routing
    /// sibling of the federation-vs-transport identity split: it fires when a
    /// peer is addressed on its **explicit-hash** dest (`sha256(fed_pubkey)`,
    /// which is un-announceable and therefore un-routable) while it is only
    /// reachable on its **named** dest. The message names every operand needed
    /// to see the mismatch at a glance — the target dest, the peer key_id, and
    /// the paths the node *does* hold — so this failure is never again a
    /// multi-day forensic. Unlike [`Self::Timeout`], this is an
    /// addressing/rooting fault, not a slow link.
    #[error(
        "no route to peer: key_id={key_id} target_dest={target_dest} \
         has_path={has_path} known_paths=[{paths}] (CIRISEdge#336)"
    )]
    NoRouteToPeer {
        /// The federation key_id the send was routed to.
        key_id: String,
        /// The 16-byte Reticulum destination hash the link request targeted,
        /// lowercase hex — the un-routable dest.
        target_dest: String,
        /// Whether the node held a path-table entry for `target_dest` at send
        /// time (always `false` when this error is raised — surfaced so the
        /// log line is self-contained).
        has_path: bool,
        /// A compact snapshot of the node's path table at failure — each
        /// `dest via next_hop hops=N`. The routable **named** dest for this
        /// very peer typically appears here, making the explicit-vs-named
        /// mismatch obvious.
        paths: String,
    },
    /// The dialled destination answered the link request, but its proof did
    /// not verify against the key this node dialled with (leviculum closed
    /// the link `InvalidProof`). The binding for `key_id` names a key that is
    /// not the destination's: a fault in what this node holds for the peer,
    /// not a slow or dead link, so it is named rather than reported as a
    /// [`Self::Timeout`]. Counted as `peer_binding_link_proof_refused`.
    #[error(
        "link proof refused: key_id={key_id} target_dest={target_dest} — the destination's \
         proof does not verify against the key this node holds for the peer"
    )]
    LinkProofRefused {
        /// The federation key_id the dial was for.
        key_id: String,
        /// The destination dialled, lowercase hex.
        target_dest: String,
    },
    /// The transport is suspended (the host is in the background — see
    /// [`lifecycle`]). Nothing was sent and nothing about the peer was
    /// learned: callers skip quietly and retry after resume, with no backoff
    /// and no failure recorded against the peer.
    #[error("transport suspended (host in background); retry after resume")]
    Suspended,
}
