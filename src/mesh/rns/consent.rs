//! Local-network consent: one host switch for every way a node reaches the
//! local network (CIRISAgent#1429; docs/LOCAL_NETWORK.md).
//!
//! The invariant is consent. A node touches the LAN (the router, multicast,
//! a broadcast, a device next to it) only because the user chose it. The
//! host records that choice in [`super::RnsConfig::local_network`], and the
//! node builder refuses every local-network feature without it, naming the
//! feature, so a host can never believe a feature is on when it is not.

use std::net::IpAddr;

use super::{InterfaceConfig, RnsConfig};
use crate::mesh::link::InterfaceError;

/// Why the user said yes to local-network use. It is recorded so a reader of
/// the host's code, and the gauges, show whose choice it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConsentReason {
    /// The user opted in to router port mapping ("let others reach this
    /// device directly").
    PortMappingOptIn,
    /// The user started a discovery on the local network themselves (for
    /// example, scanning for a local service).
    UserStartedDiscovery,
    /// The operator who installed this node as a server chose it: a server is
    /// there to be reached, and its operator can turn it off. Never for a
    /// node on a person's own device, which asks that person.
    ServerInstall,
}

impl ConsentReason {
    /// A stable name for logs and telemetry.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PortMappingOptIn => "port_mapping_opt_in",
            Self::UserStartedDiscovery => "user_started_discovery",
            Self::ServerInstall => "server_install",
        }
    }
}

/// Whether the user consented to this node using the local network.
///
/// **Default [`NotGiven`](Self::NotGiven).** Set it only from the user's own
/// answer, best with
/// [`RnsConfig::with_local_network_consent`](super::RnsConfig::with_local_network_consent).
///
/// # What it gates
///
/// Without consent, [`RnsLink::new`](super::RnsLink::new) refuses to build
/// a node that asks for any of these. The error is
/// [`InterfaceError::NoLocalNetworkConsent`], whose `feature` is the
/// [`LocalNetworkUse::as_str`] name:
///
/// - router port mapping ([`RnsConfig::port_mapping`](super::RnsConfig::port_mapping)): `"port_mapping"`;
/// - an [`InterfaceConfig::Auto`] (IPv6 multicast discovery): `"auto"`;
/// - a UDP interface whose `forward` is a broadcast or multicast address:
///   `"udp_broadcast"`;
/// - a TCP client or UDP interface aimed at a LAN address: private
///   (RFC 1918), link-local (`169.254/16`, `fe80::/10`) or unique-local
///   (`fc00::/7`): `"lan_peer"`.
///
/// To fix the error, ask the user. On a yes, set consent with the reason;
/// on a no, remove the feature from the config.
///
/// # What it never gates
///
/// - Loopback, and public addresses (carrier-grade `100.64/10` is not a LAN
///   address).
/// - Server sockets, serial lines, radios, pipes, I2P, a local instance.
/// - Direct links between accepted contacts, even when the punch lands on a
///   same-router LAN address: accepting the contact was the consent.
///
/// # Example
///
/// The typical host flow: the user says yes, the host records the consent,
/// turns port mapping on, and later reads the gauges.
///
/// ```
/// use ciris_edge::mesh::rns::{ConsentReason, LocalNetworkConsent, RnsConfig, RnsIdentity, RnsLink};
///
/// fn config(user_said_yes: bool) -> RnsConfig {
///     let identity = RnsIdentity::File { path: "node.identity".into() };
///     let config = RnsConfig::new(identity, "ciris", &["node"]);
///     if user_said_yes {
///         config
///             .with_local_network_consent(ConsentReason::PortMappingOptIn)
///             .with_port_mapping(true)
///     } else {
///         config // consent NotGiven, port mapping off: the defaults
///     }
/// }
///
/// let yes = config(true);
/// assert_eq!(yes.local_network.reason(), Some(ConsentReason::PortMappingOptIn));
/// assert!(yes.port_mapping);
/// let no = config(false);
/// assert_eq!(no.local_network, LocalNetworkConsent::NotGiven);
/// assert!(!no.port_mapping);
///
/// // Later, read back what the running node does on the local network.
/// async fn show(link: &RnsLink) {
///     let lan = link.local_network();
///     let router = link.port_mapping();
///     println!(
///         "consent {:?}, port mapping {}, {} held, reachability {}",
///         lan.consent.reason().map(ConsentReason::as_str),
///         lan.port_mapping,
///         router.held,
///         router.reachability,
///     );
/// }
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum LocalNetworkConsent {
    /// The user has not consented (the default). Every local-network
    /// feature is refused at build.
    #[default]
    NotGiven,
    /// The user consented, for this reason.
    Given {
        /// Why the user said yes.
        reason: ConsentReason,
    },
}

impl LocalNetworkConsent {
    /// The user consented.
    #[must_use]
    pub const fn is_given(self) -> bool {
        matches!(self, Self::Given { .. })
    }

    /// Why the user consented, if they did.
    #[must_use]
    pub const fn reason(self) -> Option<ConsentReason> {
        match self {
            Self::Given { reason } => Some(reason),
            Self::NotGiven => None,
        }
    }
}

/// One way a node can reach the local network. Each needs
/// [`LocalNetworkConsent::Given`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LocalNetworkUse {
    /// Router port mapping (PCP, NAT-PMP, UPnP-IGD): talks to the gateway
    /// and SSDP multicast.
    PortMapping,
    /// An AutoInterface: IPv6 multicast discovery on the LAN.
    Auto,
    /// A UDP interface sending to a broadcast or multicast address.
    UdpBroadcast,
    /// A TCP client or UDP interface aimed at a private, link-local or
    /// unique-local address.
    LanPeer,
}

impl LocalNetworkUse {
    /// The feature name carried by
    /// [`InterfaceError::NoLocalNetworkConsent`]: `"port_mapping"`,
    /// `"auto"`, `"udp_broadcast"` or `"lan_peer"`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PortMapping => "port_mapping",
            Self::Auto => "auto",
            Self::UdpBroadcast => "udp_broadcast",
            Self::LanPeer => "lan_peer",
        }
    }
}

/// What a running node does on the local network, and on whose consent, as
/// [`RnsLink::local_network`](super::RnsLink::local_network) reports it.
/// Booleans and counts only: never an address. All zero and
/// [`NotGiven`](LocalNetworkConsent::NotGiven) for the default config.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LocalNetworkGauges {
    /// The consent the host recorded at build, with its reason.
    pub consent: LocalNetworkConsent,
    /// Router port mapping is on for the running node. Its detail is
    /// [`RnsLink::port_mapping`](super::RnsLink::port_mapping).
    pub port_mapping: bool,
    /// AutoInterfaces (IPv6 multicast discovery) the node runs.
    pub auto: u32,
    /// UDP interfaces that send to a broadcast or multicast address.
    pub broadcast: u32,
    /// Configured interfaces (TCP clients, UDP) aimed at a LAN address.
    /// Direct links between contacts are not counted: they are not
    /// configured interfaces and need no further consent.
    pub lan_peers: u32,
}

/// The local-network side of the config, kept for the gauges.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Built {
    consent: LocalNetworkConsent,
    auto: u32,
    broadcast: u32,
    lan_peers: u32,
}

impl Built {
    pub(super) fn of(config: &RnsConfig) -> Self {
        let mut b = Self {
            consent: config.local_network,
            ..Self::default()
        };
        for i in config.all_interfaces() {
            match i.local_network_use() {
                Some(LocalNetworkUse::Auto) => b.auto += 1,
                Some(LocalNetworkUse::UdpBroadcast) => b.broadcast += 1,
                Some(LocalNetworkUse::LanPeer) => b.lan_peers += 1,
                Some(LocalNetworkUse::PortMapping) | None => {}
            }
        }
        b
    }

    /// The user said yes while the node runs. A no takes nothing back here: it
    /// turns the one feature off, and the consent may be for another.
    pub(super) fn record(&mut self, consent: LocalNetworkConsent) {
        if consent.is_given() {
            self.consent = consent;
        }
    }

    pub(super) const fn consent(self) -> LocalNetworkConsent {
        self.consent
    }

    pub(super) fn gauges(self, port_mapping: bool) -> LocalNetworkGauges {
        LocalNetworkGauges {
            consent: self.consent,
            port_mapping,
            auto: self.auto,
            broadcast: self.broadcast,
            lan_peers: self.lan_peers,
        }
    }
}

/// Refuse, by name, the first local-network use a config asks for without
/// the user's consent.
pub(super) fn check(config: &RnsConfig, all: &[InterfaceConfig]) -> Result<(), InterfaceError> {
    if config.local_network.is_given() {
        return Ok(());
    }
    let first = config
        .port_mapping
        .then_some(LocalNetworkUse::PortMapping)
        .or_else(|| all.iter().find_map(InterfaceConfig::local_network_use));
    match first {
        Some(u) => Err(InterfaceError::NoLocalNetworkConsent {
            feature: u.as_str(),
        }),
        None => Ok(()),
    }
}

/// An address that reaches every device on a LAN: the limited broadcast, a
/// multicast group, or (IPv4) an address ending in `.255`, read as a
/// subnet-directed broadcast. The netmask is not known here, so `.255` is
/// the conservative reading: a unicast peer at `.255` in a wider subnet
/// needs consent like a broadcast.
pub(super) fn sends_to_many(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_broadcast() || v4.is_multicast() || v4.octets()[3] == 255,
        IpAddr::V6(v6) => v6.is_multicast(),
    }
}

/// A LAN address: private (RFC 1918), link-local (`169.254/16`,
/// `fe80::/10`) or unique-local (`fc00::/7`), including an IPv4 one written
/// IPv6-mapped. Loopback and carrier-grade `100.64/10` are not.
pub(super) fn is_lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_lan(IpAddr::V4(v4));
            }
            let s = v6.segments()[0];
            (s & 0xffc0) == 0xfe80 || (s & 0xfe00) == 0xfc00
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_addresses_are_private_link_local_and_unique_local_only() {
        let lan = |s: &str| is_lan(s.parse().unwrap());
        for yes in [
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.20",
            "169.254.7.7",
            "fe80::1",
            "febf::1",
            "fc00::1",
            "fd12:3456::1",
            "::ffff:192.168.1.20",
        ] {
            assert!(lan(yes), "{yes} is a LAN address");
        }
        for no in [
            "127.0.0.1",
            "::1",
            "100.64.0.1",
            "100.127.255.254",
            "172.32.0.1",
            "198.51.100.7",
            "2001:db8::1",
            "fec0::1",
            "::ffff:203.0.113.7",
        ] {
            assert!(!lan(no), "{no} is not a LAN address");
        }
    }

    #[test]
    fn broadcast_and_multicast_send_to_many() {
        let many = |s: &str| sends_to_many(s.parse().unwrap());
        for yes in ["255.255.255.255", "192.0.2.255", "224.0.0.251", "ff02::1"] {
            assert!(many(yes), "{yes}");
        }
        for no in ["192.0.2.7", "127.0.0.1", "2001:db8::1"] {
            assert!(!many(no), "{no}");
        }
    }

    #[test]
    fn consent_reads_back_its_reason() {
        assert!(!LocalNetworkConsent::default().is_given());
        let c = LocalNetworkConsent::Given {
            reason: ConsentReason::UserStartedDiscovery,
        };
        assert!(c.is_given());
        assert_eq!(
            c.reason().map(ConsentReason::as_str),
            Some("user_started_discovery")
        );
    }
}
