//! The link layer's interface.
//!
//! A link layer gives the mesh reliable, ordered messages between two nodes
//! and a stream of events. It keys nothing, seals nothing and knows no
//! identities: a raw link is `Up` and nothing on it is keyed until the
//! handshake ([`super::handshake`]) has run. [`mem`] is an in-process layer
//! for tests; the real one rides Reticulum.

use tokio::sync::mpsc;

pub mod mem;

/// The largest single message a link carries, in bytes (2 MiB).
pub const MAX_MESSAGE: usize = 2 * 1024 * 1024;

/// A link, as the link layer names it. Opaque to everything above it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LinkHandle(pub u64);

/// What a node dials: a destination hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Destination {
    /// The 16-byte destination hash.
    pub hash: [u8; 16],
}

/// One thing the link layer tells the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkEvent {
    /// A raw link exists. Nothing on it is keyed.
    Up {
        /// The link.
        link: LinkHandle,
        /// True at the end that dialled.
        initiator: bool,
        /// The peer's destination, if the layer knows it.
        peer_destination: Option<[u8; 16]>,
    },
    /// One whole message, as it was sent.
    Data {
        /// The link.
        link: LinkHandle,
        /// The message.
        bytes: Vec<u8>,
    },
    /// The link is gone. No more events arrive for it.
    Closed {
        /// The link.
        link: LinkHandle,
    },
    /// A destination announced itself.
    Announce {
        /// The announcing destination.
        destination: [u8; 16],
        /// What it announced.
        app_data: Vec<u8>,
    },
}

/// Every refusal of a link layer. [`Self::token`] is the telemetry name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LinkError {
    /// No such destination is known.
    #[error("link: destination unreachable")]
    Unreachable,
    /// The route to the destination is partitioned.
    #[error("link: partitioned")]
    Partitioned,
    /// The dial did not complete in time.
    #[error("link: dial timed out")]
    DialTimeout,
    /// The link is closed or never existed.
    #[error("link: closed")]
    Closed,
    /// A message over [`MAX_MESSAGE`].
    #[error("link: message too large")]
    MessageTooLarge,
    /// The link stopped taking a fragment for too long.
    #[error("link: send stalled")]
    SendStalled,
    /// The layer failed underneath: the text is for logs, not for matching.
    #[error("link: layer failure: {0}")]
    Layer(String),
}

impl LinkError {
    /// The stable telemetry token, prefixed `link_`.
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self {
            Self::Unreachable => "link_unreachable",
            Self::Partitioned => "link_partitioned",
            Self::DialTimeout => "link_dial_timeout",
            Self::Closed => "link_closed",
            Self::MessageTooLarge => "link_message_too_large",
            Self::SendStalled => "link_send_stalled",
            Self::Layer(_) => "link_layer_failure",
        }
    }
}

/// One datagram that arrived. `seq` is the layer's per-link sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    /// The link it arrived on.
    pub link: LinkHandle,
    /// The sender's per-link sequence number, wrapping after `u32::MAX`. A
    /// gap is a loss, and a smaller number than the last is a late one.
    pub seq: u32,
    /// The payload.
    pub bytes: Vec<u8>,
}

/// Why a datagram was not sent. [`Self::token`] is the telemetry name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DatagramError {
    /// The interface or action queue has no room now. Nothing was numbered.
    /// Drop the unit.
    #[error("link_datagram_congested")]
    Congested,
    /// Over [`LinkLayer::datagram_mtu`]. `max` is the limit now.
    #[error("link_datagram_too_large")]
    TooLarge {
        /// The current limit.
        max: usize,
    },
    /// The link is closed or never existed.
    #[error("link_datagram_closed")]
    Closed,
    /// The layer carries no datagrams.
    #[error("link_datagram_unsupported")]
    Unsupported,
}

impl DatagramError {
    /// The stable telemetry token, prefixed `link_datagram_`.
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self {
            Self::Congested => "link_datagram_congested",
            Self::TooLarge { .. } => "link_datagram_too_large",
            Self::Closed => "link_datagram_closed",
            Self::Unsupported => "link_datagram_unsupported",
        }
    }
}

/// Where a link's packets travel, as the layer sees it now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    /// One hop over a shared interface (TCP client or server, LAN).
    Neighbour,
    /// Through at least one transport node.
    Forwarded {
        /// Hops to the peer.
        hops: u8,
    },
    /// Moved onto a punched point-to-point UDP interface.
    Direct,
    /// The layer cannot tell (no path entry, or the in-memory layer).
    Unknown,
}

/// A link layer: dial, send, close, announce, and one event stream.
#[async_trait::async_trait]
pub trait LinkLayer: Send + Sync + 'static {
    /// Open a link to a destination and wait for it. The event stream also
    /// carries the matching [`LinkEvent::Up`].
    ///
    /// # Errors
    /// [`LinkError::Unreachable`], [`LinkError::Partitioned`],
    /// [`LinkError::DialTimeout`].
    async fn dial(&self, to: &Destination) -> Result<LinkHandle, LinkError>;

    /// Send one message. Reliable and ordered per link; one call is one
    /// message at the far end, whatever its size up to [`MAX_MESSAGE`].
    ///
    /// # Errors
    /// [`LinkError::MessageTooLarge`], [`LinkError::Closed`].
    async fn send(&self, link: LinkHandle, bytes: Vec<u8>) -> Result<(), LinkError>;

    /// Close a link. Both ends get [`LinkEvent::Closed`].
    async fn close(&self, link: LinkHandle);

    /// The largest single part the link carries without fragmenting: the
    /// handshake's part size.
    fn part_size(&self, link: LinkHandle) -> usize;

    /// Announce this node's destination with app data.
    ///
    /// # Errors
    /// [`LinkError::Layer`].
    async fn announce(&self, app_data: Vec<u8>) -> Result<(), LinkError>;

    /// This node's destination hash.
    fn own_destination(&self) -> [u8; 16];

    /// The single event stream. Taken once; `None` after that.
    fn take_events(&self) -> Option<mpsc::Receiver<LinkEvent>>;

    /// The largest payload [`Self::try_send_datagram`] takes on `link` now.
    /// It only falls over a link's life (a move onto a punched path). `None`
    /// once the link is closed or when the layer has no datagrams.
    fn datagram_mtu(&self, _link: LinkHandle) -> Option<usize> {
        None
    }

    /// Send one unordered, unreliable datagram. NEVER waits, and is
    /// synchronous so a media hot path holds no await. A datagram does not
    /// queue behind reliable messages. Returns the layer's sequence number.
    ///
    /// # Errors
    /// [`DatagramError`].
    fn try_send_datagram(&self, _link: LinkHandle, _bytes: &[u8]) -> Result<u32, DatagramError> {
        Err(DatagramError::Unsupported)
    }

    /// The datagram stream, apart from [`Self::take_events`], so media never
    /// waits behind reliable messages or backpressures them. Taken once;
    /// `None` after that, and `None` at once for a layer with no datagrams.
    fn take_datagrams(&self) -> Option<mpsc::Receiver<Datagram>> {
        None
    }

    /// The age of the oldest own unit queued at the layer's egress
    /// scheduler, node-wide, in milliseconds. `None` while no rate is set
    /// (unpaced, nothing queues) or when the layer has no scheduler.
    fn egress_age_ms(&self) -> Option<u64> {
        None
    }

    /// The pacer's levers into the layer's egress scheduler: the rate
    /// (`None` is unpaced), the minimum bits per second the bulk floor
    /// accrues, and the age past which a queued media datagram is dropped.
    fn set_egress(&self, _rate_bps: Option<u64>, _floor_bps: u64, _media_age_bound_ms: u64) {}

    /// The path `link` travels now. `peer` is the destination the link
    /// reaches.
    fn path_of(&self, _link: LinkHandle, _peer: [u8; 16]) -> PathKind {
        PathKind::Unknown
    }
}
