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
}
