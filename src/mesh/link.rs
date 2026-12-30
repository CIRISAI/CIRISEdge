//! The link layer's interface.
//!
//! A link layer gives the mesh reliable, ordered messages between two nodes
//! and a stream of events. It keys nothing, seals nothing and knows no
//! identities: a raw link is `Up` and nothing on it is keyed until the
//! handshake ([`super::handshake`]) has run. [`mem`] is an in-process layer
//! for tests; the real one rides Reticulum.

use tokio::sync::mpsc;

#[cfg(any(test, feature = "mesh-harness"))]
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
    /// A connection of this node to another, not a link, had been lost and is
    /// back: what could not be reached meanwhile may be now.
    CarrierBack,
    /// The link is gone. No more events arrive for it.
    Closed {
        /// The link.
        link: LinkHandle,
        /// Why, as far as the layer knows.
        reason: CloseReason,
    },
    /// A destination announced itself.
    Announce {
        /// The announcing destination.
        destination: [u8; 16],
        /// What it announced.
        app_data: Vec<u8>,
    },
    /// The peer asked to take this link direct. Answer with
    /// [`LinkLayer::answer_direct`] within 5 seconds or the layer refuses it.
    DirectRequested {
        /// The link.
        link: LinkHandle,
    },
    /// The link moved onto a punched path.
    DirectUp {
        /// The link.
        link: LinkHandle,
        /// Whether this end proposed the upgrade.
        proposed: bool,
        /// The link's new (lower) part size.
        part_size: usize,
        /// What this end's punch sent (zero on the in-memory layer).
        punch: PunchStats,
    },
    /// An upgrade ended without a direct path. The link is untouched.
    DirectFailed {
        /// The link.
        link: LinkHandle,
        /// Why.
        failure: DirectFailure,
        /// Whether this end proposed it.
        proposed: bool,
        /// What this end's punch sent before it failed (zero when it failed
        /// before punching).
        punch: PunchStats,
    },
    /// This end's probe for a direct upgrade found what its NAT is. Classes
    /// and counts only, never an address or a port.
    DirectProbed {
        /// The link.
        link: LinkHandle,
        /// The NAT's mapping class (`NatClass::as_str`).
        class: &'static str,
        /// On what evidence the NAT is held random (`EdmEvidence::as_str`).
        evidence: &'static str,
        /// How many ports this end predicted its NAT maps toward the peer.
        predicted: u8,
        /// The probe holds this NAT random: the punch may open birthday sockets.
        birthday: bool,
    },
    /// This node's address is about to go to the far end of an upgrade, from
    /// whichever end proposed. Nothing is sent until
    /// [`LinkLayer::show_address`]; [`LinkLayer::end_direct`], or no answer
    /// within two seconds, ends the attempt instead.
    DirectAddressDue {
        /// The link.
        link: LinkHandle,
    },
    /// The punched path went down. The link is back on its relayed path.
    DirectDown {
        /// The link.
        link: LinkHandle,
    },
}

/// What one end's punch sent, as the layer counts it: counts only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PunchStats {
    /// Knocks sent.
    pub knocks: u32,
    /// Random ports sprayed on the peer's address.
    pub sprayed_ports: u32,
    /// Birthday sockets opened toward the peer.
    pub birthday_sockets: u32,
}

/// How a node answers a [`LinkEvent::DirectRequested`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectAnswer {
    /// Take the link direct.
    Accept,
    /// Refuse. The proposer reads it as a no and backs off.
    Reject,
    /// Not yet: the answer waits on something this node does not hold (the
    /// store has not said). The proposer reads it as a wait, never as a
    /// refusal: it fails with `DirectFailure::Rejected(`[`REJECT_NOT_YET`]`)`
    /// and is not backed off as a no. A layer that cannot carry it says so
    /// ([`LinkError::Unsupported`]) and changes nothing; it never sends a
    /// plain reject in its place.
    NotYet,
}

/// The reject reason byte a not-yet answer travels as: the proposer's
/// [`DirectFailure::Rejected`] carries it. Equal to the direct core's own
/// constant, which a test pins.
pub const REJECT_NOT_YET: u8 = 0x13;

/// The reject reason byte leviculum sends when it holds the link for a
/// transfer it will not interrupt (the reason before [`REJECT_NOT_YET`]).
pub const REJECT_HOLDING: u8 = 0x12;

/// The reject reason byte leviculum sends for "not now": an upgrade already
/// running on the link, or the link's proposal cooldown
/// ([`PEER_PROPOSAL_COOLDOWN_MS`]) not yet over. It is not a refusal.
pub const REJECT_BUSY: u8 = 0x02;

/// leviculum's `PROPOSAL_COOLDOWN_MS`: after a node proposes on a link it
/// refuses the peer's proposals on that link as busy for this long.
pub const PEER_PROPOSAL_COOLDOWN_MS: u64 = 60_000;

/// Why an upgrade to a direct path ended without one (leviculum's failure,
/// mapped 1:1). [`Self::token`] is the telemetry name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectFailure {
    /// The peer refused, with this reason byte.
    Rejected(u8),
    /// The facilitator did not answer this node's probe.
    ProbeFailed,
    /// The peer stopped answering partway through.
    Timeout,
    /// No punch frame got through (symmetric NAT or a firewall), and nothing
    /// says another try would go otherwise.
    PunchFailed,
    /// No punch frame got through, and another try may: one end's NAT picks
    /// its ports at random, so each try is a fresh draw, or this node's router
    /// answered only after the try had gone on without it.
    PunchMissed,
    /// Both ends proposed at once and the other's proposal won.
    Glare,
    /// The punched interface went down before the link moved onto it.
    InterfaceLost,
    /// The link waited on a transfer too long to move.
    HeldTooLong,
    /// The peer left the direct path while this end waited.
    PeerFellBack,
    /// This node ended the attempt itself ([`LinkLayer::end_direct`]), for the
    /// reason the peer was told, if it knew of the attempt.
    Ended(u8),
}

impl DirectFailure {
    /// The stable telemetry token, prefixed `direct_failed_`.
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self {
            Self::Rejected(REJECT_NOT_YET) => "direct_failed_rejected_not_yet",
            Self::Rejected(REJECT_HOLDING) => "direct_failed_rejected_holding",
            Self::Rejected(REJECT_BUSY) => "direct_failed_rejected_busy",
            Self::Rejected(_) => "direct_failed_rejected_other",
            Self::ProbeFailed => "direct_failed_probe_failed",
            Self::Timeout => "direct_failed_timeout",
            Self::PunchFailed => "direct_failed_punch_failed",
            Self::PunchMissed => "direct_failed_punch_missed",
            Self::Glare => "direct_failed_glare",
            Self::InterfaceLost => "direct_failed_interface_lost",
            Self::HeldTooLong => "direct_failed_held_too_long",
            Self::PeerFellBack => "direct_failed_peer_fell_back",
            Self::Ended(REJECT_NOT_YET) => "direct_failed_ended_not_yet",
            Self::Ended(_) => "direct_failed_ended",
        }
    }
}

/// Why an interface could not be set up. [`Self::token`] is the telemetry name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InterfaceError {
    /// A device the interface opens (a serial port, an RNode) does not exist.
    #[error("interface {interface}: device {path} does not exist")]
    DeviceMissing {
        /// Which kind of interface.
        interface: &'static str,
        /// The path that was not found.
        path: String,
    },
    /// A parameter is out of range.
    #[error("interface {interface}: {what}")]
    Invalid {
        /// Which kind of interface.
        interface: &'static str,
        /// What is wrong.
        what: String,
    },
    /// Two interfaces cannot run on one node.
    #[error("interface conflict: {0}")]
    Conflict(&'static str),
    /// A local-network feature was asked for without the user's consent
    /// (`RnsConfig::local_network` is `NotGiven`). The node is not built, so
    /// a host never believes a feature is on that is not. `feature` is
    /// `"port_mapping"`, `"auto"`, `"udp_broadcast"` or `"lan_peer"`.
    ///
    /// To fix it, ask the user. On a yes, call
    /// `RnsConfig::with_local_network_consent(reason)`; on a no, take the
    /// feature out of the config. See docs/LOCAL_NETWORK.md.
    #[error(
        "{what} needs local-network consent: set RnsConfig::local_network from the \
         user's answer (RnsConfig::with_local_network_consent; see docs/LOCAL_NETWORK.md)",
        what = consent_feature_phrase(.feature)
    )]
    NoLocalNetworkConsent {
        /// Which feature: `"port_mapping"`, `"auto"`, `"udp_broadcast"` or
        /// `"lan_peer"` (`LocalNetworkUse::as_str`).
        feature: &'static str,
    },
}

/// What a refused local-network feature is called in the error text.
fn consent_feature_phrase(feature: &str) -> &str {
    match feature {
        "port_mapping" => "port mapping",
        "auto" => "an AutoInterface (LAN discovery)",
        "udp_broadcast" => "a UDP interface that broadcasts or multicasts",
        "lan_peer" => "an interface to a LAN address",
        other => other,
    }
}

impl InterfaceError {
    /// The stable telemetry token, prefixed `link_interface_`.
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self {
            Self::DeviceMissing { .. } => "link_interface_device_missing",
            Self::Invalid { .. } => "link_interface_invalid",
            Self::Conflict(_) => "link_interface_conflict",
            Self::NoLocalNetworkConsent { .. } => "link_interface_no_local_network_consent",
        }
    }
}

/// What a link rides on, for the pacer and the shaper.
///
/// # The contract of an unknown rate
///
/// `bitrate_bps` is `Some(n)` when the layer was TOLD the carrier's rate (a
/// radio, a serial line, an interface configured with a bitrate), and `None`
/// when it makes no claim. `None` is never read as unlimited and never as
/// zero: a consumer with no rate to go on falls back to its own measurement
/// (the budget's estimate from the egress queue) or to its default, exactly as
/// it does when no budget is in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkProfile {
    /// The carrier's bitrate in bits per second, where the layer knows it
    /// (a radio, a serial line). `None` is no claim: see the type's contract.
    pub bitrate_bps: Option<u64>,
    /// The largest message part the link carries without fragmenting.
    pub mtu: usize,
    /// Whether the carrier is half duplex (a radio): it cannot send and
    /// receive at once, so a quiet moment is worth keeping.
    pub half_duplex: bool,
}

/// A peer's Reticulum public keys, as its signed route row carries them.
/// Together they fix its identity, and with the application name and aspects
/// its destination hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerKeys {
    /// The X25519 public key.
    pub reticulum_x25519: [u8; 32],
    /// The Ed25519 public key.
    pub reticulum_ed25519: [u8; 32],
}

/// Why a link closed, as the layer knows it. [`Self::token`] is the telemetry
/// name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    /// The peer closed it.
    PeerClosed,
    /// This node closed it (a call to [`LinkLayer::close`]).
    LocalClose,
    /// The layer's reaper closed it: no traffic for the idle bound.
    IdleReap,
    /// The stall guard closed it: its Channel landed nothing.
    StallGuard,
    /// The node no longer held the link and the layer let the record go.
    Vanished,
    /// The connection it ran over was lost and is back: the far end of that
    /// connection does not know the link any longer.
    CarrierLost,
    /// The layer cannot say: a timeout, a failed proof, a removed interface,
    /// or a close forced from outside.
    Unknown,
}

impl CloseReason {
    /// The stable telemetry token, prefixed `link_closed_`.
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self {
            Self::PeerClosed => "link_closed_peer",
            Self::LocalClose => "link_closed_local",
            Self::IdleReap => "link_closed_idle",
            Self::StallGuard => "link_closed_stall",
            Self::Vanished => "link_closed_vanished",
            Self::CarrierLost => "link_closed_carrier",
            Self::Unknown => "link_closed_unknown",
        }
    }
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
    /// The keys given for a destination do not make that destination.
    #[error("link: the keys do not hash to the destination")]
    IdentityMismatch,
    /// An interface could not be set up.
    #[error("link: {0}")]
    Interface(InterfaceError),
    /// The layer does not do this (direct links, in the in-memory layer by
    /// default).
    #[error("link: unsupported")]
    Unsupported,
    /// The link's part size fell while a message was being cut. Nothing was
    /// delivered whole. Send the message again: the link is open.
    #[error("link: path changed")]
    PathChanged,
    /// The link stopped taking a fragment for too long.
    #[error("link: send stalled")]
    SendStalled,
    /// The layer failed underneath: the text is for logs, not for matching.
    #[error("link: layer failure: {0}")]
    Layer(String),
    /// The node is suspended (the host is in the background): nothing is
    /// sent, dialled or announced until `resume`. A wait, not a failure of
    /// the peer or the path.
    #[error("link: suspended")]
    Suspended,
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
            Self::IdentityMismatch => "link_identity_mismatch",
            Self::Interface(e) => e.token(),
            Self::Unsupported => "link_unsupported",
            Self::PathChanged => "link_path_changed",
            Self::SendStalled => "link_send_stalled",
            Self::Layer(_) => "link_layer_failure",
            Self::Suspended => "link_suspended",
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

/// What a datagram carries, for the order the link layer sends in.
///
/// The layer's queue sends sound ahead of everything but control. The numbers
/// a link gives its datagrams rise in the order they are handed over, and the
/// far end refuses one that arrives far behind the newest, so a link marks
/// its sound only while nothing else of its own goes as datagrams: a call's
/// pictures to an end that reads them as streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DatagramKind {
    /// In the order it was handed over, with every other datagram not marked.
    #[default]
    Plain,
    /// Sound: ahead of what is not.
    Sound,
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

/// The plain transport a contact code's dial hint names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HintTransport {
    /// A TCP listener.
    Tcp,
    /// A UDP interface.
    Udp,
}

/// One address a contact code named, as the store checked it: a transport, a
/// DNS name or IP literal, and a port. Never logged.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct HintAddr {
    /// TCP or UDP.
    pub transport: HintTransport,
    /// A DNS name or an IP literal.
    pub host: String,
    /// The port, not 0.
    pub port: u16,
}

impl std::fmt::Debug for HintAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The address is a person's reachability: never printed.
        f.debug_struct("HintAddr")
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

/// What [`LinkLayer::connect_hint`] did with an address. [`Self::token`] is
/// the telemetry name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HintPath {
    /// An interface to the address was attached and is up.
    Opened,
    /// An interface to the address was already attached.
    Held,
    /// The name did not resolve.
    Unresolved,
    /// The interface was attached and did not come up in time; it is detached.
    NotUp,
    /// No room for another hint interface.
    Full,
    /// The node is suspended.
    Suspended,
    /// The layer has no interfaces to attach (the in-memory layer).
    Unsupported,
}

impl HintPath {
    /// The fixed token for this outcome.
    #[must_use]
    pub fn token(self) -> &'static str {
        match self {
            Self::Opened => "mesh_code_hint_opened",
            Self::Held => "mesh_code_hint_held",
            Self::Unresolved => "mesh_code_hint_unresolved",
            Self::NotUp => "mesh_code_hint_not_up",
            Self::Full => "mesh_code_hint_full",
            Self::Suspended => "mesh_code_hint_suspended",
            Self::Unsupported => "mesh_code_hint_unsupported",
        }
    }
}

/// Packets of this node that the link layer took and did not send, or refused,
/// or that came and were not handed on, since it started. A queue was full, or a
/// media packet grew too old in one (CIRISServer#1122: 80% of a large keyframe
/// went this way and no counter said so).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EgressLost {
    /// Refused, of the class audio.
    pub refused_audio: u64,
    /// Refused, of the class video.
    pub refused_video: u64,
    /// Refused, of any other class. It is sent again.
    pub refused_other: u64,
    /// Audio and video dropped for their age.
    pub aged_media: u64,
    /// Datagrams that came and found this layer's queue full.
    pub shed_in: u64,
    /// Datagrams that came on a link nobody holds.
    pub unknown_in: u64,
    /// Data that came and found the transport's own queue full.
    pub events_in: u64,
    /// Link requests that came and were not answered: their source had had
    /// its answers for the window.
    pub requests_over_source: u64,
    /// Link requests without an address that came and were not answered:
    /// their interface had had its answers for the window.
    pub requests_over_interface: u64,
}

/// Why a stream ended early, or was not opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StreamError {
    /// The link is closed or never existed.
    #[error("link_stream_closed")]
    Closed,
    /// The layer or the far end carries no streams: use datagrams.
    #[error("link_stream_unsupported")]
    Unsupported,
    /// The far end gave the stream up, with its code.
    #[error("link_stream_given_up")]
    GivenUp(u32),
    /// It had not arrived in the time it was given ([`StreamOptions::within`]).
    #[error("link_stream_late")]
    Late,
    /// The link was told no stream key ([`LinkLayer::set_stream_key`]), and
    /// the layer carries no stream without one. Nothing left the node.
    #[error("link_stream_no_key")]
    NoKey,
    /// The layer's own reason.
    #[error("link_stream_failed")]
    Failed,
}

/// How a stream goes among others.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StreamOptions {
    /// 0 goes first, 3 last: on its link, and beside what the node's other
    /// links carry.
    pub rank: u8,
    /// Of the streams in one group the one opened first goes first. Without
    /// one, those of a rank share the path.
    pub group: Option<u64>,
    /// Given up if the far node does not have all of it by then.
    pub within: Option<std::time::Duration>,
}

/// Changes the rank of one stream from beside it ([`StreamOut::rank`]), also
/// while a write to that stream waits. It keeps nothing of the stream alive:
/// once the stream is over it does nothing.
#[derive(Clone)]
pub struct StreamRank(std::sync::Arc<dyn Fn(u8) + Send + Sync>);

impl StreamRank {
    /// A handle that sets the rank with `set`.
    pub fn new(set: impl Fn(u8) + Send + Sync + 'static) -> Self {
        Self(std::sync::Arc::new(set))
    }

    /// Another rank, for what of the stream has not left yet.
    pub fn set(&self, rank: u8) {
        (self.0)(rank);
    }
}

impl std::fmt::Debug for StreamRank {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StreamRank")
    }
}

/// What a stream begins with, made once the layer has numbered the stream:
/// it is asked once, with the stream's number ([`StreamIn::number`] at the
/// far end), and what it gives goes ahead of the stream's bytes. A seal that
/// binds a stream's key to its number makes the meta here.
pub type StreamMeta = Box<dyn FnOnce(u64) -> Vec<u8> + Send>;

/// For tests: a meta that is `bytes` whatever the stream's number.
#[cfg(test)]
pub(crate) fn fixed_meta(bytes: &[u8]) -> StreamMeta {
    let bytes = bytes.to_vec();
    Box::new(move |_| bytes)
}

/// Something large on its way out: one picture of a call, one file.
/// Reliable, in order, and waiting for no other stream.
#[async_trait::async_trait]
pub trait StreamOut: Send {
    /// Append `bytes`. Waits while the path holds as much as it can use.
    ///
    /// # Errors
    /// [`StreamError`]: the stream is over.
    async fn write(&mut self, bytes: Vec<u8>) -> Result<(), StreamError>;
    /// Nothing more comes. Returns once the far node has all of it.
    ///
    /// # Errors
    /// [`StreamError`]: not all of it arrived.
    async fn finish(&mut self) -> Result<(), StreamError>;
    /// The handle for its rank, to keep apart from it: a write borrows the
    /// stream for as long as it waits, and the rank is to move meanwhile.
    fn rank(&self) -> StreamRank;
    /// Give it up, finished or not: what has not been sent is not sent, and
    /// the far end is told `code`. Dropping it unfinished does the same.
    fn give_up(self: Box<Self>, code: u32);
}

/// A stream the far end opened.
#[async_trait::async_trait]
pub trait StreamIn: Send {
    /// The link it came on.
    fn link(&self) -> LinkHandle;
    /// The layer's number of the stream: the one its opener's
    /// [`StreamMeta`] was asked with. No other stream of the link has it,
    /// whoever opened it and for as long as the link is there.
    fn number(&self) -> u64;
    /// What the far end said it is.
    fn meta(&self) -> &[u8];
    /// The next bytes, `None` at the end.
    ///
    /// # Errors
    /// [`StreamError::GivenUp`] when the far end gave it up.
    async fn next(&mut self) -> Result<Option<Vec<u8>>, StreamError>;
    /// Read no more of it, and tell the far end `code`: it sends no more of
    /// this stream. Dropping it unread to its end does the same with the
    /// layer's own code.
    fn refuse(self: Box<Self>, code: u32);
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

    /// Open a link to a destination whose public keys the caller already holds
    /// (from its signed route row), so no announce need have been heard. The
    /// keys are checked against the destination first: keys that do not make
    /// it are [`LinkError::IdentityMismatch`] and nothing is sent. The default
    /// is a plain [`Self::dial`], for a layer that has no use for the keys.
    ///
    /// # Errors
    /// [`LinkError::IdentityMismatch`], and those of [`Self::dial`].
    async fn dial_with_identity(
        &self,
        to: &Destination,
        _keys: &PeerKeys,
    ) -> Result<LinkHandle, LinkError> {
        self.dial(to).await
    }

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

    /// [`Self::try_send_datagram`], said to be of `kind` for the layer's own
    /// queue. A layer that orders nothing sends it as any other.
    ///
    /// # Errors
    /// [`DatagramError`].
    fn try_send_datagram_as(
        &self,
        link: LinkHandle,
        bytes: &[u8],
        kind: DatagramKind,
    ) -> Result<u32, DatagramError> {
        let _ = kind;
        self.try_send_datagram(link, bytes)
    }

    /// The datagram stream, apart from [`Self::take_events`], so media never
    /// waits behind reliable messages or backpressures them. Taken once;
    /// `None` after that, and `None` at once for a layer with no datagrams.
    fn take_datagrams(&self) -> Option<mpsc::Receiver<Datagram>> {
        None
    }

    /// Open a stream to the far end of `link` and tell it what `meta`
    /// makes, once the layer has numbered the stream. `meta` is asked at
    /// most once, and not at all when the stream is not opened.
    ///
    /// # Errors
    /// [`StreamError`].
    async fn open_stream(
        &self,
        _link: LinkHandle,
        _options: StreamOptions,
        _meta: StreamMeta,
    ) -> Result<Box<dyn StreamOut>, StreamError> {
        Err(StreamError::Unsupported)
    }

    /// Put `key` under every packet of `link`'s streams, from now on and in
    /// both directions: a key the two hosts agreed on themselves, beside the
    /// layer's own. Both ends are told the same key, each before it opens or
    /// reads a stream; told again, the new key takes the old one's place.
    /// Then what the layer says about a stream (its number, how much of it
    /// came, at which rank, that it was given up and the code) is sealed
    /// under that key too, and a relay sees only that there are stream
    /// packets and how long they are.
    ///
    /// A layer that carries streams carries none on a link it was told no
    /// key for. A layer with no streams does nothing here.
    ///
    /// # Errors
    /// [`StreamError::Closed`]: there is no such link.
    fn set_stream_key(&self, _link: LinkHandle, _key: &[u8; 32]) -> Result<(), StreamError> {
        Ok(())
    }

    /// The streams far ends open. Taken once; `None` after that, and at once
    /// for a layer with no streams.
    fn take_streams(&self) -> Option<mpsc::Receiver<Box<dyn StreamIn>>> {
        None
    }

    /// The age of the oldest own unit queued at the layer's egress
    /// scheduler, node-wide, in milliseconds. `None` while no rate is set
    /// (unpaced, nothing queues) or when the layer has no scheduler.
    fn egress_age_ms(&self) -> Option<u64> {
        None
    }

    /// What the layer lost of this node's own packets so far, in all.
    fn egress_lost(&self) -> EgressLost {
        EgressLost::default()
    }

    /// The link's round-trip time in milliseconds: the smoothed RTT of the
    /// layer's first-try delivery proofs (the path's floor), else the
    /// handshake's. `None` until the layer has measured one, or for a layer
    /// that does not measure.
    fn rtt_ms(&self, _link: LinkHandle) -> Option<u32> {
        None
    }

    /// How long a message waits on this link before it is acknowledged,
    /// beyond the path's floor, in milliseconds: the layer's queue-aware
    /// RTT less its minimum (the figure a per-leg gauge wants). `Some(0)` on
    /// a link with nothing learned yet; `None` for a link the layer does
    /// not hold or a layer that does not measure.
    fn queue_age_ms(&self, _link: LinkHandle) -> Option<u32> {
        None
    }

    /// The pacer's levers into the layer's egress scheduler: the rate
    /// (`None` is unpaced), the minimum bits per second the bulk floor
    /// accrues, and the age past which a queued media datagram is dropped.
    fn set_egress(&self, _rate_bps: Option<u64>, _floor_bps: u64, _media_age_bound_ms: u64) {}

    /// Start an upgrade of `link` to a direct path. The outcome arrives as an
    /// event. Refused, by the layer, when the link is already upgrading, is
    /// cooling down from a proposal, or no facilitator is set.
    ///
    /// # Errors
    /// [`LinkError::Unsupported`], or [`LinkError::Layer`] with the reason.
    async fn propose_direct(&self, _link: LinkHandle) -> Result<(), LinkError> {
        Err(LinkError::Unsupported)
    }

    /// Answer a [`LinkEvent::DirectRequested`]. [`DirectAnswer::NotYet`] makes
    /// the proposer fail with `Rejected(`[`REJECT_NOT_YET`]`)`, which it reads
    /// as a wait, not a no.
    ///
    /// # Errors
    /// [`LinkError::Unsupported`] (also for a `NotYet` the layer cannot carry:
    /// the request stays pending and nothing is sent), or [`LinkError::Layer`]
    /// when nothing waits for an answer.
    async fn answer_direct(
        &self,
        _link: LinkHandle,
        _answer: DirectAnswer,
    ) -> Result<(), LinkError> {
        Err(LinkError::Unsupported)
    }

    /// The yes to a [`LinkEvent::DirectAddressDue`]: this node's address goes
    /// to the far end and the attempt goes on.
    ///
    /// # Errors
    /// [`LinkError::Unsupported`], or [`LinkError::Layer`] when no address
    /// waits (the attempt ended, or the answer came too late); nothing is sent.
    async fn show_address(&self, _link: LinkHandle) -> Result<(), LinkError> {
        Err(LinkError::Unsupported)
    }

    /// End the attempt running on `link` now, the probe and an address not yet
    /// sent included. The far end is told `answer` where it knows of the
    /// attempt. A link already direct is moved back by [`Self::retire_direct`].
    ///
    /// # Errors
    /// [`LinkError::Unsupported`], or [`LinkError::Layer`] when nothing runs.
    async fn end_direct(&self, _link: LinkHandle, _answer: DirectAnswer) -> Result<(), LinkError> {
        Err(LinkError::Unsupported)
    }

    /// Move a direct link back onto its relayed path now.
    ///
    /// # Errors
    /// [`LinkError::Unsupported`], or [`LinkError::Layer`] when the link is
    /// not direct.
    async fn retire_direct(&self, _link: LinkHandle) -> Result<(), LinkError> {
        Err(LinkError::Unsupported)
    }

    /// Whether a punch on `link` may escalate (port prediction, spray). The
    /// host's decision per link, taken before proposing or answering.
    fn set_escalation(&self, _link: LinkHandle, _allowed: bool) {}

    /// While on, new messages on `link` are cut at the direct part size, so a
    /// message cut before an upgrade moves never outgrows the moved link.
    fn set_upgrade_guard(&self, _link: LinkHandle, _on: bool) {}

    /// What `link` rides on: its carrier's bitrate where known, its part
    /// size, and whether it is half duplex. The default knows nothing of the
    /// carrier.
    ///
    /// # When a profile can change
    ///
    /// A link's carrier is fixed when it comes up and moves only when its
    /// direct path is gained or lost, so a consumer (the pacer) re-reads the
    /// profile at exactly these events and at no other:
    ///
    /// * [`LinkEvent::Up`]: the link's first profile.
    /// * [`LinkEvent::DirectUp`]: the link moved onto the punched path; its
    ///   part size is the event's `part_size` and the carrier may differ.
    /// * [`LinkEvent::DirectDown`]: the link is back on its relayed path.
    ///
    /// [`LinkEvent::DirectFailed`] and [`LinkEvent::DirectRequested`] leave
    /// the link untouched, and a link whose interface goes down is closed
    /// ([`LinkEvent::Closed`]) rather than moved, so neither changes a
    /// profile. There is no separate path-changed event: none is missing,
    /// because the layer emits one of the three events above at each move.
    fn link_profile(&self, link: LinkHandle) -> LinkProfile {
        LinkProfile {
            bitrate_bps: None,
            mtu: self.part_size(link),
            half_duplex: false,
        }
    }

    /// Attach an interface to an address a contact code named, so a dial to
    /// the code's node has a path where the two nodes share no interface. The
    /// caller passes only addresses the store checked for the code it dials.
    /// An interface already attached to the address is [`HintPath::Held`]. A
    /// hint interface that carries no link is detached by the layer. The
    /// default has no interfaces ([`HintPath::Unsupported`]).
    async fn connect_hint(&self, _hint: &HintAddr) -> HintPath {
        HintPath::Unsupported
    }

    /// The directory the layer's transport identity lives in, where it has one.
    /// The node keeps small files of its own there. The default has none.
    fn state_dir(&self) -> Option<std::path::PathBuf> {
        None
    }

    /// The destination the layer derives from a peer's Reticulum keys (with its
    /// own application name and aspects), if it can say. A host that holds a
    /// contact code's keys but no announce uses this to name what to dial with
    /// [`Self::dial_with_identity`]. The default cannot.
    fn destination_for(&self, _keys: &PeerKeys) -> Option<Destination> {
        None
    }

    /// How many hops away `destination` is, as the layer last heard it
    /// announce: 1 for a neighbour heard on a shared interface, more when the
    /// announce came through a transport node, `None` when the layer holds no
    /// path. A layer with no transport nodes hears only neighbours (the
    /// default).
    fn hops_to(&self, _destination: [u8; 16]) -> Option<u8> {
        Some(1)
    }

    /// The path `link` travels now. `peer` is the destination the link
    /// reaches.
    fn path_of(&self, _link: LinkHandle, _peer: [u8; 16]) -> PathKind {
        PathKind::Unknown
    }

    /// Whether a link dialled to `destination` now would travel the punched
    /// path another link to it was moved onto. The default has no such paths.
    fn dials_direct(&self, _destination: [u8; 16]) -> bool {
        false
    }

    /// Stop the transport for the host's background: no socket, interface or
    /// listener stays open and nothing is received. The node closes every
    /// link first (while the interfaces can still carry the closes), then
    /// calls this. The default does nothing: a layer with no sockets of its
    /// own has nothing to stop.
    async fn suspend_transport(&self) {}

    /// Reopen what [`Self::suspend_transport`] stopped, keeping the layer's
    /// identity, destinations and announce policy.
    async fn resume_transport(&self) {}

    /// This device is on another network now. Every connection this layer
    /// opened is dropped and opened again at once, without its backoff, and
    /// every link that ran over one, or over a punched path, is closed (each
    /// with its `Closed` event): a link is bound to the connection it was made
    /// on at both ends and at the transport node between them, so none
    /// survives it. A link over a connection the far end opened stays, and
    /// ends with that connection. Returns the links it closed, when the
    /// connections are back or after [`NETWORK_BACK_BOUND`].
    async fn network_changed(&self) -> Vec<LinkHandle> {
        Vec::new()
    }
}

/// How long [`LinkLayer::network_changed`] waits for connections to come back.
pub const NETWORK_BACK_BOUND: std::time::Duration = std::time::Duration::from_secs(3);
