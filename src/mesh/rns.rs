//! The real link layer, over leviculum (Reticulum).
//!
//! [`RnsLink`] implements [`LinkLayer`]: it builds a leviculum node from a
//! config, registers this node's destination, announces, dials a destination
//! hash, accepts inbound links, sends one whole message at a time on a link's
//! Channel (fragmenting above one Channel message), reassembles inbound
//! messages, reaps idle links, and turns leviculum's events into
//! [`LinkEvent`]s.
//!
//! It keys nothing, seals nothing and attributes nothing. Every link it
//! reports is a raw one: the handshake ([`super::handshake`]) and the seal
//! ([`super::seal`]) ride on top.
//!
//! # Lifted from the old driver
//!
//! The thin layer of the deleted `transport/reticulum.rs`, rewritten small:
//! transport identity load/adopt/generate (file or keystore: the same entry,
//! so a node keeps its Reticulum identity), the builder and its TCP
//! interfaces, the named destination, the dial through
//! `connect_awaited` and the wire-id rekey, the Channel MDU rule, fragmenting
//! through [`crate::transport::frame_fragment`], and the event loop's link and
//! announce arms.
//!
//! # Left out
//!
//! Key exchange, seals, attribution, envelopes, A/V, route fetch, shaping, pools, direct links and NAT, storage, announce policy.
//!
//! # Datagrams
//!
//! Unordered, unreliable datagrams ride leviculum's `try_send_unordered` on a
//! stream apart from the events, so media never waits behind reliable
//! messages. A datagram is never fragmented and never enters the reassembler.
//! It refreshes the link's idle stamp in both directions, so a link carrying
//! only media is not reaped. A full stream drops and counts
//! ([`DatagramCounters`]). Sealing is the peer layer's job.
//!
//! # Wire note
//!
//! A message that fits one Channel message goes whole, unwrapped. A larger one
//! is cut into `CFRG` fragments. A message that itself begins with the `CFRG`
//! or `CNAK` magic would be read as a fragment, so [`RnsLink::send`] refuses
//! one. Handshake parts (`CTKX`) and sealed frames (`0x02`) never do.

mod consent;
mod iface;
mod strangers;
mod streams;

pub use consent::{ConsentReason, LocalNetworkConsent, LocalNetworkGauges, LocalNetworkUse};
pub use iface::{
    AutoConfig, IfacConfig, InterfaceConfig, RNodeConfig, SerialLine, SERVER_MAX_PER_SOURCE,
};
pub use strangers::{RequestCounters, RequestGate, RequestLimits, Verdict as RequestVerdict};

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use leviculum_core::link::LinkId;
use leviculum_core::{
    Destination as RnsDestination, DestinationHash, DestinationType, Direction, Identity,
};
use leviculum_std::driver::{LinkHandle as NodeLink, ReticulumNode, ReticulumNodeBuilder};
use leviculum_std::NodeEvent;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::link::{
    CloseReason, Datagram, DatagramError, DatagramKind, Destination, DirectAnswer, DirectFailure,
    EgressLost, HintAddr, HintPath, HintTransport, LinkError, LinkEvent, LinkHandle, LinkLayer,
    LinkProfile, PathKind, PeerKeys, StreamError, StreamIn, StreamMeta, StreamOptions, StreamOut,
    MAX_MESSAGE, NETWORK_BACK_BOUND,
};
use super::stall::{ChannelLanding, LinkStallGuard, StallVerdict, PEER_ALIVE_FOR_STALL};
use crate::transport::frame_fragment::{fragment, Reassembler, FRAGMENT_MAGIC, NAK_MAGIC};

/// How long one fragment may wait for the Channel before the send stalls.
const FRAGMENT_SEND_TIMEOUT: Duration = Duration::from_secs(3);

/// How often the connections are looked at while they come back after a change
/// of network. The first look is this long after they were told to drop.
const NETWORK_BACK_POLL: Duration = Duration::from_millis(50);

/// Capacity of the event stream.
const EVENT_CAPACITY: usize = 1024;

/// Capacity of the node-wide datagram stream. A datagram that finds it full
/// is dropped and counted: media never waits for a consumer.
pub const RNS_DATAGRAM_QUEUE: usize = 1024;

/// Where the node's Reticulum identity lives.
#[derive(Clone)]
pub enum RnsIdentity {
    /// A 64-byte file (`x25519 | ed25519` private keys), mode 0600, made on
    /// first use.
    File {
        /// The identity file.
        path: PathBuf,
    },
    /// A keystore entry. A file at `path` is adopted into the keystore once
    /// and archived, so the destination hash is kept.
    Keystore {
        /// The legacy identity file, adopted if the keystore has no entry.
        path: PathBuf,
        /// The keystore entry.
        key_id: String,
        /// The keystore.
        keystore: Arc<dyn ciris_keyring::TransportIdentityKeystore>,
    },
}

impl std::fmt::Debug for RnsIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::File { .. } => "RnsIdentity::File",
            Self::Keystore { .. } => "RnsIdentity::Keystore",
        })
    }
}

/// What a Reticulum link layer is built from.
#[derive(Debug, Clone)]
pub struct RnsConfig {
    /// The transport identity.
    pub identity: RnsIdentity,
    /// The destination's application name.
    pub app_name: String,
    /// The destination's aspects.
    pub aspects: Vec<String>,
    /// TCP server interfaces to listen on.
    pub listen: Vec<SocketAddr>,
    /// TCP client interfaces to connect out on.
    pub bootstrap: Vec<SocketAddr>,
    /// WebSocket servers to listen on, so browser and WASM nodes can reach this
    /// one. **Empty by default**: a node accepts WebSocket peers only where its
    /// host says. Plain `ws://`; for `wss://` see
    /// [`InterfaceConfig::WebSocketServer`], which also takes the per-source
    /// limit a listener behind a proxy needs.
    pub listen_ws: Vec<SocketAddr>,
    /// WebSocket servers to dial, as `ws://` or `wss://` URLs. Empty by
    /// default. One aimed at the local network needs the user's consent
    /// ([`Self::local_network`]), as a TCP one does.
    pub bootstrap_ws: Vec<String>,
    /// Every other interface: UDP, auto-discovery, a local instance, RNode,
    /// serial, KISS, AX.25 KISS, a pipe, I2P, and TCP with its transit and
    /// IFAC options. `listen`, `bootstrap`, `listen_ws` and `bootstrap_ws`
    /// are conveniences that expand to plain entries ahead of these.
    pub interfaces: Vec<InterfaceConfig>,
    /// A link with no traffic for this long is closed. Default 900 s.
    ///
    /// Invariant: this must exceed the longest application keepalive
    /// interval (replication's re-advertise maximum, 600 s), with margin for
    /// the reaper's second observation; [`idle_timeout_covers`] checks it. The
    /// transport's own keepalives are NOT traffic here, so an alive but unused
    /// link is still reaped.
    pub idle_timeout: Duration,
    /// How long a dial waits for the link when a path to the peer is held.
    pub dial_timeout_with_path: Duration,
    /// How long a dial waits when no path is held, after the path seek: a
    /// link request with no path is a broadcast, so only a one-hop neighbour
    /// can answer.
    pub dial_timeout_no_path: Duration,
    /// How long a dial with no path waits for a path request to be answered.
    pub path_seek_budget: Duration,
    /// Whether this node forwards for others.
    pub enable_transport: bool,
    /// Link keepalive, seconds, clamped to [5, 360]. Default 30: leviculum's
    /// own RTT-derived value is 5 s on fast TCP, which reaps a bring-up link
    /// before its first exchange is done (CIRISEdge#363).
    pub link_keepalive_secs: u64,
    /// Leviculum's control-plane event capacity. `None` reads the
    /// [`CONTROL_CHANNEL_CAPACITY_ENV`] variable, else leviculum's 256.
    /// Clamped to [16, 65,536].
    pub control_channel_capacity: Option<usize>,
    /// Leviculum's data-plane event capacity. Default 1,024, clamped like the
    /// control capacity.
    pub data_channel_capacity: usize,
    /// Direct-link (hole punch) settings. `None` is leviculum's off default:
    /// no facilitator, every request refused.
    pub direct: Option<RnsDirectConfig>,
    /// Leviculum's link-table cap, a backstop that the dialler's own caps
    /// reach first. Default 1,664 (64 + 1,024 + 512 + 64).
    pub layer_max_links: usize,
    /// Router port mapping (leviculum#101, NAT gap 1). **OFF by default**.
    /// When on, leviculum asks the router (PCP, then NAT-PMP, then UPnP-IGD)
    /// to forward this node's TCP and WebSocket server ports and the
    /// direct-link facilitator's UDP port, renews them, and deletes them on a
    /// clean stop. With [`Self::direct`] set it also asks for a port for each
    /// direct link, for as long as that link lives: a peer can then dial in
    /// where a punch alone fails and the link would stay on the relay.
    /// It opens ports on the user's router, so the host turns it on only
    /// after the user said yes (docs/PORT_MAPPING.md). Edge always passes it
    /// to the builder, so a leviculum config file cannot turn it on behind
    /// the host's back.
    ///
    /// It needs [`Self::local_network`]: on without consent, the node does
    /// not build ([`InterfaceError::NoLocalNetworkConsent`] with feature
    /// `"port_mapping"`). Set both from the same answer with
    /// [`Self::with_local_network_consent`] and [`Self::with_port_mapping`].
    ///
    /// [`InterfaceError::NoLocalNetworkConsent`]: super::link::InterfaceError::NoLocalNetworkConsent
    pub port_mapping: bool,
    /// Whether the user consented to this node using the local network.
    /// **Default [`LocalNetworkConsent::NotGiven`].** Set it only from the
    /// user's own answer, best with [`Self::with_local_network_consent`].
    ///
    /// It gates, at build: [`Self::port_mapping`], an
    /// [`InterfaceConfig::Auto`], a UDP interface that sends to a broadcast
    /// or multicast address, and any interface aimed at a LAN address
    /// (private, link-local or unique-local). It never gates loopback, a
    /// public peer, or a direct link between accepted contacts (accepting
    /// the contact was the consent, even when the punch lands on a
    /// same-router LAN address). See [`LocalNetworkConsent`] and
    /// docs/LOCAL_NETWORK.md.
    pub local_network: LocalNetworkConsent,
    /// How many link requests are answered, by where they come from, before
    /// any key is made for them (the module `strangers`). `None` answers
    /// every one, as a node of 47.10.0 does. The default is
    /// [`RequestLimits::default`].
    pub link_requests: Option<RequestLimits>,
}

/// Router port mapping, as [`RnsLink::port_mapping`] reports it: a
/// snapshot of leviculum's `ReachabilityReport`, reduced to states and
/// counts. It holds no address and no port, so a host may export it as is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PortMappingGauges {
    /// Port mapping is on for the running node.
    pub enabled: bool,
    /// The honest summary: `"verified"`, `"mapped"`, `"global_ipv6"` or
    /// `"unlikely"` (leviculum's `Reachability`). It reads the host's global
    /// IPv6 addresses too, so it can be `"global_ipv6"` with mapping off.
    pub reachability: &'static str,
    /// The router's external address is private or carrier-grade: a
    /// mapping there opens nothing.
    pub cgnat_detected: bool,
    /// Ports the node asks for (one entry per port and family).
    pub ports: u32,
    /// Entries the router holds now (`Mapped` or `Renewing`).
    pub held: u32,
    /// Held entries granted over PCP.
    pub held_pcp: u32,
    /// Held entries granted over NAT-PMP.
    pub held_nat_pmp: u32,
    /// Held entries granted over UPnP-IGD.
    pub held_upnp: u32,
    /// Held entries whose renewal is failing (still inside the lease).
    pub renewing: u32,
    /// Entries still being asked for.
    pub pending: u32,
    /// Entries the router refused, or that lapsed.
    pub failed: u32,
    /// Entries no gateway answered for.
    pub no_gateway: u32,
    /// Entries deleted because the router is behind another NAT.
    pub cgnat: u32,
    /// Entries deleted on stop or switch-off.
    pub removed: u32,
    /// Entries whose delete failed (the lease lapses on its own).
    pub remove_failed: u32,
}

impl PortMappingGauges {
    /// Reduce leviculum's report: the addresses it carries are dropped here.
    #[must_use]
    pub fn from_report(r: &leviculum_std::port_mapping::ReachabilityReport) -> Self {
        use leviculum_std::port_mapping::{MappingMethod, MappingState, Reachability};
        let mut g = Self {
            enabled: r.enabled,
            reachability: match r.is_directly_reachable() {
                Reachability::Verified => "verified",
                Reachability::Mapped => "mapped",
                Reachability::GlobalIpv6 => "global_ipv6",
                Reachability::Unlikely => "unlikely",
            },
            cgnat_detected: r.cgnat_detected,
            ..Self::default()
        };
        for m in &r.mappings {
            g.ports += 1;
            match &m.state {
                MappingState::Pending => g.pending += 1,
                MappingState::Mapped | MappingState::Renewing { .. } => {
                    g.held += 1;
                    if matches!(m.state, MappingState::Renewing { .. }) {
                        g.renewing += 1;
                    }
                    match m.method {
                        Some(MappingMethod::Pcp) => g.held_pcp += 1,
                        Some(MappingMethod::NatPmp) => g.held_nat_pmp += 1,
                        Some(MappingMethod::UpnpIgd) => g.held_upnp += 1,
                        None => {}
                    }
                }
                MappingState::Failed { .. } => g.failed += 1,
                MappingState::CgnatDetected { .. } => g.cgnat += 1,
                MappingState::NoGateway => g.no_gateway += 1,
                MappingState::Removed => g.removed += 1,
                MappingState::RemoveFailed { .. } => g.remove_failed += 1,
            }
        }
        g
    }
}

/// How this node's direct-link attempts ended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DirectOutcomeCounts {
    /// The link moved onto the direct path.
    pub established: u64,
    /// No punch got through on either side: the link stayed on the relay.
    pub punch_failed: u64,
    /// The peer went quiet partway.
    pub timed_out: u64,
    /// The peer refused.
    pub refused: u64,
    /// The facilitator never answered this node's probe.
    pub probe_failed: u64,
    /// The punch went through and the link still fell back to the relay.
    pub fell_back: u64,
    /// The peer's crossing proposal ran instead.
    pub superseded: u64,
    /// A direct path that worked was later lost.
    pub lost: u64,
}

impl From<leviculum_core::direct_link::OutcomeCounts> for DirectOutcomeCounts {
    fn from(c: leviculum_core::direct_link::OutcomeCounts) -> Self {
        Self {
            established: c.established,
            punch_failed: c.punch_failed,
            timed_out: c.timed_out,
            refused: c.refused,
            probe_failed: c.probe_failed,
            fell_back: c.fell_back,
            superseded: c.superseded,
            lost: c.lost,
        }
    }
}

/// The router's part in this node's direct links. All zero while
/// [`RnsConfig::port_mapping`] is off, except the peer's side.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DirectRouterCounts {
    /// This node asks its router for a port per direct link.
    pub enabled: bool,
    /// Direct links it asked for.
    pub attempts: u64,
    /// Ports granted, by any method.
    pub mapped: u64,
    /// No router answered.
    pub no_gateway: u64,
    /// The router said no.
    pub refused: u64,
    /// The router is itself behind another NAT, so a port there opens nothing.
    pub cgnat: u64,
    /// The router answered after the attempt had moved on.
    pub late: u64,
    /// Ports held now (a gauge).
    pub held: u64,
    /// Attempts whose peer could be dialled straight in.
    pub peer_reachable: u64,
    /// Direct paths that settled on a peer's dialled-in address.
    pub path_on_reachable: u64,
}

/// Direct links as [`RnsLink::direct_links`] reports them: classes and counts,
/// never an address. What a host reads to see which networks keep links on the
/// relay.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirectLinkGauges {
    /// This node's NAT as its newest probe saw it (leviculum's class names:
    /// `"no-nat"`, `"endpoint-independent"`, `"endpoint-dependent"`, or
    /// `"unknown-..."` with the reason). `None` before a probe.
    pub nat: Option<&'static str>,
    /// Every attempt since the node was built.
    pub total: DirectOutcomeCounts,
    /// The same by this node's NAT class at the attempt; `"unprobed"` for one
    /// that ended before its probe reported.
    pub by_nat: std::collections::BTreeMap<&'static str, DirectOutcomeCounts>,
    /// The router's part.
    pub router: DirectRouterCounts,
}

/// Direct-link settings handed to leviculum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RnsDirectConfig {
    /// The facilitator this node probes when it proposes, `host:port`.
    /// Answering a proposal needs one too, so it is set even on a node that
    /// does not propose.
    pub facilitator: Option<String>,
    /// A second observer (`host:port`) to classify this node's NAT.
    pub facilitator2: Option<String>,
    /// More facilitators (`host:port`), asked in turn when the ones before them
    /// are silent. With a second seat here a direct link no longer hangs on one
    /// host answering, and the one after the first that answers also says what
    /// this node's NAT looks like from another address. leviculum asks at most
    /// four in all.
    pub facilitators: Vec<String>,
    /// Observers (`host:port`) asked beside the facilitator, only to classify
    /// this node's NAT. Best at IPs of their own: two ports of one host cannot
    /// see a NAT that maps by address. Each sees this node's address, so name
    /// only nodes whose owner delegation carries `infra:serve` (#1113).
    pub observers: Vec<String>,
    /// Serve a facilitator on this UDP port (a seat does).
    pub serve_facilitator: Option<u16>,
    /// Also answer probes on the next port.
    pub serve_second_port: bool,
    /// Ask the host about each request (`true`: [`LinkEvent::DirectRequested`])
    /// or refuse every request (`false`).
    pub accept: bool,
}

impl Default for RnsDirectConfig {
    fn default() -> Self {
        Self {
            facilitator: None,
            facilitator2: None,
            facilitators: Vec::new(),
            observers: Vec::new(),
            serve_facilitator: None,
            serve_second_port: false,
            accept: true,
        }
    }
}

/// The part of a punched link's MTU that leviculum fixes at the move: 1,400.
const DIRECT_LINK_MTU: usize = 1_400;

/// The link MDU of a link whose MTU is `mtu`: `floor((mtu - IFAC 1 - header 19
/// - token 48) / 16) * 16 - 1` (leviculum `link/mod.rs`).
const fn link_mdu_of(mtu: usize) -> usize {
    (mtu - 1 - 19 - 48) / 16 * 16 - 1
}

/// The most plaintext one Channel message carries on a punched link (1,321):
/// a message cut at this size outlives the move.
pub const DIRECT_CHANNEL_MDU: usize = link_mdu_of(DIRECT_LINK_MTU) - 6;

/// From a proposal or an answer until the outcome, at most this long: the sum
/// of leviculum's phase deadlines (10 + 10 + 10 + 12 + 12 s).
pub const UPGRADE_GUARD_BOUND: Duration = Duration::from_secs(54);

/// The env var that sets the control-plane capacity when the config does not.
pub const CONTROL_CHANNEL_CAPACITY_ENV: &str = "CIRIS_EDGE_RETICULUM_CONTROL_CHANNEL_CAPACITY";

/// Smallest and largest event capacity accepted.
const CHANNEL_CAPACITY_MIN: usize = 16;
const CHANNEL_CAPACITY_MAX: usize = 65_536;

/// Keepalive bounds, seconds.
const KEEPALIVE_MIN_SECS: u64 = 5;
const KEEPALIVE_MAX_SECS: u64 = 360;

/// What the layer's own limits are set to: never leviculum's defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayerLimits {
    /// Link keepalive, seconds, after clamping.
    pub keepalive_secs: u64,
    /// Control-plane capacity, `None` for leviculum's default.
    pub control_capacity: Option<usize>,
    /// Data-plane capacity.
    pub data_capacity: usize,
    /// Link-table cap.
    pub max_links: usize,
}

impl LayerLimits {
    /// Resolve the limits from a config. `env_control` is the control
    /// capacity variable's value, passed in so this stays pure. A config value
    /// wins over the variable; one that does not parse is ignored.
    #[must_use]
    pub fn resolve(cfg: &RnsConfig, env_control: Option<&str>) -> Self {
        let clamp = |c: usize| c.clamp(CHANNEL_CAPACITY_MIN, CHANNEL_CAPACITY_MAX);
        let control_capacity = cfg.control_channel_capacity.map(clamp).or_else(|| {
            env_control
                .and_then(|raw| raw.trim().parse::<usize>().ok())
                .map(clamp)
        });
        Self {
            keepalive_secs: cfg
                .link_keepalive_secs
                .clamp(KEEPALIVE_MIN_SECS, KEEPALIVE_MAX_SECS),
            control_capacity,
            data_capacity: clamp(cfg.data_channel_capacity),
            max_links: cfg.layer_max_links.max(1),
        }
    }
}

/// Default of [`RnsConfig::layer_max_links`]: the dialler's `max_links` (64),
/// raw links (1,024), unattributed links (512) and a margin of 64.
pub const DEFAULT_LAYER_MAX_LINKS: usize = 64 + 1_024 + 512 + 64;

/// What [`RnsConfig::with_seat_bootstrap`] did. Counts only: no address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeatBootstrap {
    /// TCP client interfaces added.
    pub tcp: usize,
    /// UDP interfaces added.
    pub udp: usize,
    /// Hints whose host did not resolve.
    pub unresolved: usize,
    /// Hints of other kinds, skipped, by kind name.
    pub skipped: std::collections::BTreeMap<&'static str, u32>,
    /// The store answered with no hints (before genesis): counted once here.
    pub empty: bool,
    /// The store could not answer.
    pub unavailable: bool,
}

impl RnsConfig {
    /// Every interface the node runs, in order: the `listen` servers, the
    /// `bootstrap` clients, the same two over WebSocket, then `interfaces`.
    #[must_use]
    pub fn all_interfaces(&self) -> Vec<InterfaceConfig> {
        let mut v: Vec<InterfaceConfig> = self
            .listen
            .iter()
            .map(|a| InterfaceConfig::TcpServer {
                listen: *a,
                transit: None,
                ifac: None,
                max_per_source: None,
            })
            .collect();
        v.extend(self.bootstrap.iter().map(|a| InterfaceConfig::TcpClient {
            target: *a,
            transit: None,
            ifac: None,
        }));
        v.extend(
            self.listen_ws
                .iter()
                .map(|a| InterfaceConfig::WebSocketServer {
                    listen: *a,
                    transit: None,
                    ifac: None,
                    max_per_source: None,
                }),
        );
        v.extend(
            self.bootstrap_ws
                .iter()
                .map(|u| InterfaceConfig::WebSocketClient {
                    url: u.clone(),
                    transit: None,
                    ifac: None,
                }),
        );
        v.extend(self.interfaces.iter().cloned());
        v
    }

    /// Add the genesis seats' dial hints beside what the host configured: a TCP
    /// client interface per resolved TCP address and a UDP one per resolved UDP
    /// address. An address the host already configured is not added twice, so
    /// the host's own entry wins and works alone. Returns how many of each were
    /// added.
    pub fn add_seat_addrs(&mut self, tcp: &[SocketAddr], udp: &[SocketAddr]) -> (usize, usize) {
        let (mut added_tcp, mut added_udp) = (0, 0);
        for a in tcp {
            let held = self.bootstrap.contains(a)
                || self
                    .interfaces
                    .iter()
                    .any(|i| matches!(i, InterfaceConfig::TcpClient { target, .. } if target == a));
            if !held {
                self.bootstrap.push(*a);
                added_tcp += 1;
            }
        }
        for a in udp {
            let held = self
                .interfaces
                .iter()
                .any(|i| matches!(i, InterfaceConfig::Udp { forward, .. } if forward == a));
            if !held {
                let listen = if a.is_ipv4() {
                    SocketAddr::from(([0, 0, 0, 0], 0))
                } else {
                    SocketAddr::from(([0u16; 8], 0))
                };
                self.interfaces.push(InterfaceConfig::Udp {
                    listen,
                    forward: *a,
                });
                added_udp += 1;
            }
        }
        (added_tcp, added_udp)
    }

    /// Ask the store for the genesis seats' dial hints and add them beside the
    /// host's own interfaces. A store before genesis, or one that cannot
    /// answer, adds nothing and the node starts as the host configured it.
    /// No address is logged or named in the result.
    pub async fn with_seat_bootstrap(
        mut self,
        store: &dyn crate::store_port::StorePort,
    ) -> (Self, SeatBootstrap) {
        use crate::store_port::BootstrapKind;
        let mut out = SeatBootstrap::default();
        let Ok(answer) = store.bootstrap_hints().await else {
            out.unavailable = true;
            tracing::info!("seat bootstrap: the store could not answer");
            return (self, out);
        };
        out.skipped = answer.skipped;
        if answer.hints.is_empty() {
            out.empty = true;
            tracing::info!("seat bootstrap: no seat hints (a store before genesis)");
            return (self, out);
        }
        let (mut tcp, mut udp) = (Vec::new(), Vec::new());
        for h in &answer.hints {
            match tokio::net::lookup_host((h.host.as_str(), h.port)).await {
                Ok(mut it) => match it.next() {
                    Some(a) if h.kind == BootstrapKind::Tcp => tcp.push(a),
                    Some(a) => udp.push(a),
                    None => out.unresolved += 1,
                },
                Err(_) => out.unresolved += 1,
            }
        }
        (out.tcp, out.udp) = self.add_seat_addrs(&tcp, &udp);
        tracing::info!(
            tcp = out.tcp,
            udp = out.udp,
            unresolved = out.unresolved,
            skipped = out.skipped.values().sum::<u32>(),
            "seat bootstrap applied"
        );
        (self, out)
    }

    /// Record the user's consent to local-network use, and why they gave it.
    /// Call it only from the user's own answer: the reason is what a reader
    /// of the host's code sees. See [`LocalNetworkConsent`].
    #[must_use]
    pub fn with_local_network_consent(mut self, reason: ConsentReason) -> Self {
        self.local_network = LocalNetworkConsent::Given { reason };
        self
    }

    /// Turn router port mapping on or off ([`Self::port_mapping`]). On needs
    /// [`Self::with_local_network_consent`] too, or the node does not build.
    #[must_use]
    pub fn with_port_mapping(mut self, on: bool) -> Self {
        self.port_mapping = on;
        self
    }

    /// A config with the defaults: no interfaces, a 5-minute idle timeout, a
    /// 30-second dial with a path and a 3 + 5-second one without, no
    /// forwarding.
    #[must_use]
    pub fn new(identity: RnsIdentity, app_name: &str, aspects: &[&str]) -> Self {
        Self {
            identity,
            app_name: app_name.to_owned(),
            aspects: aspects.iter().map(|a| (*a).to_owned()).collect(),
            listen: Vec::new(),
            bootstrap: Vec::new(),
            listen_ws: Vec::new(),
            bootstrap_ws: Vec::new(),
            interfaces: Vec::new(),
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            dial_timeout_with_path: Duration::from_secs(30),
            dial_timeout_no_path: Duration::from_secs(5),
            path_seek_budget: Duration::from_secs(3),
            enable_transport: false,
            link_keepalive_secs: 30,
            control_channel_capacity: None,
            data_channel_capacity: 1_024,
            direct: None,
            layer_max_links: DEFAULT_LAYER_MAX_LINKS,
            port_mapping: false,
            local_network: LocalNetworkConsent::NotGiven,
            link_requests: Some(RequestLimits::default()),
        }
    }
}

fn layer(what: &str, e: impl std::fmt::Display) -> LinkError {
    LinkError::Layer(format!("{what}: {e}"))
}

// ---- identity ---------------------------------------------------------------

impl RnsIdentity {
    /// Load, adopt or generate the identity.
    ///
    /// # Errors
    /// [`LinkError::Layer`].
    pub fn load(&self) -> Result<Identity, LinkError> {
        match self {
            Self::File { path } => load_or_generate_file(path),
            Self::Keystore {
                path,
                key_id,
                keystore,
            } => load_with_keystore(path, key_id, keystore.as_ref()),
        }
    }
}

fn parse_identity(bytes: &[u8]) -> Result<Identity, LinkError> {
    Identity::from_private_key_bytes(bytes).map_err(|e| layer("parse identity", e))
}

fn load_or_generate_file(path: &Path) -> Result<Identity, LinkError> {
    if path.exists() {
        let bytes = std::fs::read(path).map_err(|e| layer("read identity", e))?;
        return parse_identity(&bytes);
    }
    let identity = leviculum_std::generate_identity();
    let bytes = identity
        .private_key_bytes()
        .map_err(|e| layer("serialize identity", e))?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| layer("create identity dir", e))?;
    }
    write_private(path, &bytes)?;
    Ok(identity)
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), LinkError> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).map_err(|e| layer("create identity", e))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| layer("write identity", e))
}

fn load_with_keystore(
    path: &Path,
    key_id: &str,
    keystore: &dyn ciris_keyring::TransportIdentityKeystore,
) -> Result<Identity, LinkError> {
    let from_store = keystore
        .load(key_id)
        .map_err(|e| layer("keystore load", e))?;
    let bytes: [u8; 64] = if let Some(b) = from_store {
        b
    } else if path.exists() {
        let file = std::fs::read(path).map_err(|e| layer("adopt: read identity", e))?;
        let arr: [u8; 64] = file
            .as_slice()
            .try_into()
            .map_err(|_| LinkError::Layer("adopt: identity file is not 64 bytes".to_owned()))?;
        keystore
            .store(key_id, &arr)
            .map_err(|e| layer("adopt: keystore store", e))?;
        // The keystore copy is durable; archive the file as a recovery copy.
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let archived = path.with_extension(format!("migrated-{secs}"));
        if let Err(e) = std::fs::rename(path, &archived) {
            tracing::warn!(error = %e, "adopted the transport identity but could not archive its file");
        }
        arr
    } else {
        keystore
            .generate_and_store(key_id)
            .map_err(|e| layer("keystore generate", e))?;
        keystore
            .load(key_id)
            .map_err(|e| layer("keystore post-generate load", e))?
            .ok_or_else(|| {
                LinkError::Layer("keystore returned nothing after generate".to_owned())
            })?
    };
    parse_identity(&bytes)
}

// ---- the link table -----------------------------------------------------------

struct Rec {
    id: LinkId,
    /// The last traffic either way: every inbound message and every fragment
    /// that landed on a send.
    last: Instant,
    /// The stamp the previous reaper pass found idle: a link closes only on
    /// the second consecutive pass that sees the same stamp.
    idle_seen: Option<Instant>,
    /// The first pass that found the node no longer holds this link.
    gone_since: Option<Instant>,
    /// The last INBOUND traffic only (the stall guard's proof the peer lives).
    last_in: Option<Instant>,
    /// Which end dialled, known the moment a dial returns, before any event.
    initiator: Option<bool>,
    /// The destination this node dialled, known at the same moment.
    peer_destination: Option<[u8; 16]>,
    /// The hop count of the relayed path this link was last seen on, kept for
    /// when the path table names another path to the same destination.
    relayed_hops: Option<u8>,
    /// While set and in the future, new messages are cut at the direct part
    /// size (rule D10).
    guard_until: Option<Instant>,
    /// The other id this link has been called: an establishment retry can
    /// leave a dialled link under a fresh wire id.
    alt: Option<LinkId>,
    reasm: Reassembler,
    up_sent: bool,
    /// Held across one whole message, so messages never interleave.
    send_gate: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Default)]
struct Table {
    by_handle: HashMap<u64, Rec>,
    by_id: HashMap<LinkId, u64>,
    next: u64,
}

impl Table {
    /// The handle of `id`, making a record if there is none.
    fn ensure(&mut self, id: LinkId) -> u64 {
        if let Some(h) = self.by_id.get(&id) {
            return *h;
        }
        self.next += 1;
        let h = self.next;
        self.by_id.insert(id, h);
        self.by_handle.insert(
            h,
            Rec {
                id,
                last: Instant::now(),
                idle_seen: None,
                gone_since: None,
                last_in: None,
                initiator: None,
                peer_destination: None,
                alt: None,
                relayed_hops: None,
                guard_until: None,
                reasm: Reassembler::new(),
                up_sent: false,
                send_gate: Arc::new(tokio::sync::Mutex::new(())),
            },
        );
        h
    }

    fn remove(&mut self, id: &LinkId) -> Option<u64> {
        let h = self.by_id.remove(id)?;
        if let Some(rec) = self.by_handle.remove(&h) {
            // Every name the link had goes with it.
            self.by_id.remove(&rec.id);
            if let Some(alt) = rec.alt {
                self.by_id.remove(&alt);
            }
        }
        Some(h)
    }

    /// Record a dialled link under its wire id, and under the id it was
    /// connected with when they differ, so an event under either finds the
    /// one record. The dial's own knowledge (it dialled, and whom) is kept
    /// on the record. Returns the handle.
    fn register_dialled(&mut self, connect_id: LinkId, wire_id: LinkId, dest: [u8; 16]) -> u64 {
        let by_wire = self.by_id.get(&wire_id).copied();
        let by_connect = self.by_id.get(&connect_id).copied();
        let h = match (by_wire, by_connect) {
            (Some(w), Some(c)) if w != c => {
                // An event made a second record under the old id: one link, one record.
                self.by_handle.remove(&c);
                w
            }
            (Some(w), _) => w,
            (None, Some(c)) => c,
            (None, None) => self.ensure(wire_id),
        };
        self.by_id.insert(wire_id, h);
        self.by_id.insert(connect_id, h);
        if let Some(rec) = self.by_handle.get_mut(&h) {
            rec.id = wire_id;
            rec.alt = (connect_id != wire_id).then_some(connect_id);
            rec.initiator = Some(true);
            rec.peer_destination = Some(dest);
        }
        h
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// How long a dial may take, by what is known about the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DialTimeouts {
    /// With a path held.
    pub with_path: Duration,
    /// With none, after the seek.
    pub no_path: Duration,
    /// How long to wait for a path request to be answered.
    pub seek: Duration,
}

/// What a dial does first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialPlan {
    /// No identity is known for the destination: nothing to dial.
    Unreachable,
    /// Dial now and wait this long.
    Dial(Duration),
    /// Ask for a path first. Afterwards the dial waits `with_path` if one
    /// arrived and `no_path` if not ([`DialTimeouts::after_seek`]).
    SeekFirst,
}

impl DialTimeouts {
    /// The first step of a dial.
    #[must_use]
    pub fn plan(&self, identity_known: bool, has_path: bool) -> DialPlan {
        if !identity_known {
            DialPlan::Unreachable
        } else if has_path {
            DialPlan::Dial(self.with_path)
        } else {
            DialPlan::SeekFirst
        }
    }

    /// How long to wait for the link once the seek is over.
    #[must_use]
    pub fn after_seek(&self, found_path: bool) -> Duration {
        if found_path {
            self.with_path
        } else {
            self.no_path
        }
    }
}

/// How long a dial waits for the answer to its link request before it asks
/// again; each further wait is twice as long. A request is lost without a word
/// where a server on the way does not know the peer (yet): it restarted, and
/// the peer has not come back to it. A dial that asked once waited out its
/// whole time then, half a minute (CIRISEdge#1214).
pub const REASK_FIRST: Duration = Duration::from_secs(4);
/// The shortest time between two requests of one dial, when a sign that the
/// next one gets through asks for it.
pub const REASK_MIN: Duration = Duration::from_secs(1);

/// A sign that a dial's next link request may get through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DialSign {
    /// A lost connection is back.
    Carrier,
    /// This destination was heard.
    Heard([u8; 16]),
}

/// Wait until a link request to `dest` is to be made again: after `wait`, or
/// on a sign for it, not sooner than [`REASK_MIN`].
async fn until_reask(
    signs: &mut tokio::sync::broadcast::Receiver<DialSign>,
    dest: [u8; 16],
    wait: Duration,
) {
    use tokio::sync::broadcast::error::RecvError;
    let start = Instant::now();
    let end = start + wait;
    loop {
        let sign = tokio::select! {
            () = tokio::time::sleep_until(end) => return,
            s = signs.recv() => s,
        };
        match sign {
            Ok(DialSign::Heard(d)) if d != dest => {}
            Ok(_) | Err(RecvError::Lagged(_)) => {
                tokio::time::sleep_until(end.min(start + REASK_MIN)).await;
                return;
            }
            Err(RecvError::Closed) => {
                tokio::time::sleep_until(end).await;
                return;
            }
        }
    }
}

/// One path request per destination per this long that nothing answers,
/// whatever is dialling: a path request is a broadcast, so a retry loop at a
/// dead peer must not make one per dial. One that was answered is done with:
/// when the path is lost again (it goes with the direct link it led over), the
/// next dial asks afresh ([`PathSeeks::answered`]).
pub const PATH_SEEK_MIN_INTERVAL: Duration = Duration::from_secs(20);

/// Path requests remembered at once. A full memo drops the older half: the
/// only cost of forgetting one is an early repeat.
pub const PATH_SEEK_TRACKED: usize = 1_024;

/// The memo of path requests.
#[derive(Debug, Default)]
pub struct PathSeeks {
    asked: HashMap<[u8; 16], Instant>,
}

/// What the memo says about one seek.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeekClaim {
    /// Whether to send a path request now.
    pub ask: bool,
    /// How long to wait for the answer: the full budget after a new ask, the
    /// rest of the budget behind an ask still in flight, none behind an old
    /// unanswered one.
    pub wait: Duration,
}

impl PathSeeks {
    /// Claim a seek for `dest` at `now`.
    pub fn claim(&mut self, dest: [u8; 16], now: Instant, budget: Duration) -> SeekClaim {
        if self.asked.len() >= PATH_SEEK_TRACKED {
            let mut ages: Vec<Instant> = self.asked.values().copied().collect();
            ages.sort_unstable();
            if let Some(cut) = ages.get(ages.len() / 2).copied() {
                self.asked.retain(|_, at| *at > cut);
            }
        }
        match self.asked.get(&dest).copied() {
            Some(at) if now.saturating_duration_since(at) < PATH_SEEK_MIN_INTERVAL => SeekClaim {
                ask: false,
                wait: (at + budget).saturating_duration_since(now),
            },
            _ => {
                self.asked.insert(dest, now);
                SeekClaim {
                    ask: true,
                    wait: budget,
                }
            }
        }
    }

    /// A path to `dest` is held. Its ask was answered, and does not stand in
    /// the way of the next one: a node that had asked as it started, and lost
    /// the path with a direct link a second later, was not let ask again for
    /// twenty seconds, and nothing crossed between the two (CIRISEdge#1214).
    pub fn answered(&mut self, dest: &[u8; 16]) {
        self.asked.remove(dest);
    }

    /// Forget every ask: the next seek of each destination asks afresh.
    pub fn forget(&mut self) {
        self.asked.clear();
    }

    /// Destinations remembered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.asked.len()
    }

    /// Whether nothing is remembered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.asked.is_empty()
    }
}

/// The most interfaces attached for contact codes' hints at one time.
const MAX_HINT_INTERFACES: usize = 64;
/// How long a hint interface may carry no link before it is detached.
const HINT_IDLE: Duration = Duration::from_mins(2);
/// How long a hint's TCP interface has to come up.
const HINT_UP_WITHIN: Duration = Duration::from_secs(5);

/// One interface attached for a contact code's hint.
struct HintIface {
    /// The node's ids for it.
    ids: Vec<usize>,
    /// The TCP client's handle: dropping it detaches the interface.
    tcp: Option<leviculum_std::interfaces::TcpClientHandle>,
    /// When it was attached, or last seen carrying a link.
    used: Instant,
}

/// The interfaces attached for contact codes' hints, by address.
#[derive(Default)]
struct HintIfaces {
    by_addr: HashMap<HintAddr, HintIface>,
    /// Addresses being dialled now, one dial at a time each.
    opening: HashMap<HintAddr, Arc<tokio::sync::Mutex<()>>>,
    next: u64,
}

struct Inner {
    node: ReticulumNode,
    /// Tests only: the key each link's streams were last put under
    /// ([`LinkLayer::set_stream_key`]).
    #[cfg(test)]
    stream_keys: Mutex<HashMap<u64, [u8; 32]>>,
    /// What the node was built with toward the local network.
    local: Mutex<consent::Built>,
    /// Interfaces attached at run time for contact codes' hints.
    hints: Mutex<HintIfaces>,
    /// The TCP targets the node was built with: a hint to one is held already.
    static_tcp: Vec<SocketAddr>,
    /// The directory the transport identity is in.
    state_dir: PathBuf,
    own: [u8; 16],
    named: DestinationHash,
    identity: Identity,
    app_name: String,
    aspects: Vec<String>,
    table: Mutex<Table>,
    tx: mpsc::Sender<LinkEvent>,
    dgram_tx: mpsc::Sender<Datagram>,
    dgram_shed: AtomicU64,
    dgram_unknown: AtomicU64,
    dial_timeouts: DialTimeouts,
    /// What a waiting dial listens to.
    dial_signs: tokio::sync::broadcast::Sender<DialSign>,
    seeks: Mutex<PathSeeks>,
    limits: LayerLimits,
    idle: Duration,
    counters: AtomicCounters,
    /// What the rule for link requests counted.
    requests: Arc<strangers::RequestStats>,
    /// How often the router had answered too late when a direct link last
    /// failed: more since then means the next try has its answer.
    router_late: AtomicU64,
    /// Test seam: drop `LinkClosed` events, as a full control plane would.
    swallow_closed: AtomicBool,
    /// Test seam: wait this many milliseconds before each fragment, to make
    /// a send slow.
    fragment_delay_ms: AtomicU64,
    /// Test seam: drop `LinkEstablished` events, as a full control plane
    /// would.
    swallow_established: AtomicBool,
    /// Test seam for the stall guard: 1 = no fragment lands (each waits out
    /// as if the Channel's window never opened), 2 = the first lands and the
    /// rest do not.
    stall_seam: AtomicU8,
    /// Whether leviculum's own background re-proposal was switched off.
    direct_retry_off: AtomicBool,
    /// Test seam: from the second fragment of a message on, the part size
    /// reads as this (0 = off), as a link whose path moved mid-message.
    mdu_seam: AtomicUsize,
    /// The largest fragment cut so far, for the guard's witness.
    largest_fragment: AtomicUsize,
    stall: LinkStallGuard,
    /// `true` while the transport is suspended: the node is stopped and the
    /// reaper is parked (no timer runs).
    paused: watch::Sender<bool>,
}

#[derive(Default)]
struct AtomicCounters {
    vanished: AtomicU64,
    control_overflow: AtomicU64,
    idle_reaped: AtomicU64,
    stalled: AtomicU64,
    stall_held: AtomicU64,
    stall_retired_direct: AtomicU64,
    direct_unknown_link: AtomicU64,
    direct_probed: AtomicU64,
    hint_attached: AtomicU64,
    hint_detached: AtomicU64,
    carrier_closed: AtomicU64,
    dial_reasked: AtomicU64,
    announce_repeated: AtomicU64,
    address_blocked: AtomicU64,
}

/// What the reaper and the event pump counted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LayerCounters {
    /// Records dropped because the node no longer held the link
    /// (`link_vanished`).
    pub vanished: u64,
    /// Control-plane overflow markers seen (`link_control_overflow`).
    pub control_overflow: u64,
    /// Times the node closed its servers for a while to an address that flooded
    /// it or sent what is no packet. Whose it was is told nowhere.
    pub address_blocked: u64,
    /// Links closed for being idle (`link_idle_reaped`).
    pub idle_reaped: u64,
    /// Links closed because their Channel landed nothing (`link_stalled`).
    pub stalled: u64,
    /// Stall runs held because the peer was heard from within two seconds.
    pub stall_held: u64,
    /// Dead direct paths moved back onto their relayed path.
    pub stall_retired_direct: u64,
    /// Direct-link events for a link the layer does not hold.
    pub direct_unknown_link: u64,
    /// Direct-link probes finished (classes only, never an address).
    pub direct_probed: u64,
    /// Interfaces attached for a contact code's hint.
    pub hint_attached: u64,
    /// Hint interfaces detached (idle, or gone from the node).
    pub hint_detached: u64,
    /// Links closed because the connection they ran over was lost and is back.
    pub carrier_closed: u64,
    /// Link requests made again because the one before got no answer.
    pub dial_reasked: u64,
    /// Times the own announce was put on the other lines, once the line to a
    /// contact code's address was up.
    pub announce_repeated: u64,
}

/// How long a record whose link the node has dropped is kept before the layer
/// lets go and reports it closed.
pub const VANISH_GRACE: Duration = Duration::from_secs(2);

/// A destination's full name is its application name and its aspects joined by
/// dots, and the hash is taken over that whole name. A route row may state the
/// same name with the dot inside the application name (`ciris.federation` with
/// aspect `serve`), which the transport refuses as an application name. This
/// moves every dotted part after the first into the aspects, so both spellings
/// name one destination.
#[must_use]
pub fn split_name(app_name: &str, aspects: &[String]) -> (String, Vec<String>) {
    let mut parts = app_name.split('.').filter(|p| !p.is_empty());
    let app = parts.next().unwrap_or_default().to_owned();
    let mut all: Vec<String> = parts.map(str::to_owned).collect();
    all.extend(aspects.iter().cloned());
    (app, all)
}

/// The destination hash a peer's two Reticulum keys make under an application
/// name and aspects (`None` for keys that make no identity).
fn derive_destination(app_name: &str, aspects: &[String], keys: &PeerKeys) -> Option<[u8; 16]> {
    let (app_name, aspects) = split_name(app_name, aspects);
    let (app_name, aspects) = (app_name.as_str(), aspects.as_slice());
    let mut both = [0u8; 64];
    both[..32].copy_from_slice(&keys.reticulum_x25519);
    both[32..].copy_from_slice(&keys.reticulum_ed25519);
    let identity = Identity::from_public_key_bytes(&both).ok()?;
    let aspects: Vec<&str> = aspects.iter().map(String::as_str).collect();
    let dest = RnsDestination::new(
        Some(identity),
        Direction::Out,
        DestinationType::Single,
        app_name,
        &aspects,
    )
    .ok()?;
    Some(dest.hash().into_bytes())
}

/// The default idle bound of a link.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_mins(15);

/// Whether an idle bound outlasts the longest application keepalive: the
/// bound must exceed it by more than the reaper's second-observation margin
/// (a quarter of the bound, at most 30 s per tick, two ticks), so a link kept
/// alive only by that keepalive is never reaped between two of them.
#[must_use]
pub fn idle_timeout_covers(idle: Duration, longest_keepalive_ms: u64) -> bool {
    let margin = reaper_interval(idle) * 2;
    idle >= Duration::from_millis(longest_keepalive_ms).saturating_add(margin)
}

/// The reaper's cadence for an idle bound: a quarter of it, within [250 ms, 30 s].
fn reaper_interval(idle: Duration) -> Duration {
    (idle / 4).clamp(Duration::from_millis(250), Duration::from_secs(30))
}

/// What the datagram path dropped, by cause.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DatagramCounters {
    /// Dropped because the datagram stream was full (`link_datagram_shed`).
    pub shed: u64,
    /// Arrived on a link the layer does not hold
    /// (`link_datagram_unknown_link`).
    pub unknown_link: u64,
}

/// A link layer over a leviculum node.
pub struct RnsLink {
    inner: Arc<Inner>,
    events: Mutex<Option<mpsc::Receiver<LinkEvent>>>,
    datagrams: Mutex<Option<mpsc::Receiver<Datagram>>>,
    streams: Mutex<Option<mpsc::Receiver<Box<dyn StreamIn>>>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for RnsLink {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl std::fmt::Debug for RnsLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RnsLink")
            .field("destination", &hex::encode(self.inner.own))
            .finish_non_exhaustive()
    }
}

/// The reaper's rounds, for as long as the node runs.
async fn reap(inner: Arc<Inner>, idle: Duration) {
    let mut tick = tokio::time::interval(reaper_interval(idle));
    let mut paused = inner.paused.subscribe();
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            r = async { paused.wait_for(|p| *p).await.is_ok() } => {
                // Suspended: no timer runs until resume.
                if !r || paused.wait_for(|p| !*p).await.is_err() {
                    return;
                }
                tick.reset();
                continue;
            }
        }
        inner.reap_pass(Instant::now(), idle, VANISH_GRACE).await;
    }
}

impl RnsLink {
    /// Build the node, register the destination, start it and its tasks.
    ///
    /// # Errors
    /// [`LinkError::Layer`].
    pub async fn new(config: RnsConfig) -> Result<Self, LinkError> {
        let identity = config.identity.load()?;
        let limits = LayerLimits::resolve(
            &config,
            std::env::var(CONTROL_CHANNEL_CAPACITY_ENV).ok().as_deref(),
        );
        let builder = node_builder(&config, &identity, &limits)?;
        let mut node = builder.build().await.map_err(|e| layer("node build", e))?;

        let (own_app, own_aspects) = split_name(&config.app_name, &config.aspects);
        let aspects: Vec<&str> = own_aspects.iter().map(String::as_str).collect();
        let mut named = RnsDestination::new(
            Some(identity.clone()),
            Direction::In,
            DestinationType::Single,
            &own_app,
            &aspects,
        )
        .map_err(|e| layer("named destination", e))?;
        named.set_accepts_links(true);
        let named_hash = *named.hash();
        node.register_destination(named);

        let mut events = node
            .take_event_receiver()
            .ok_or_else(|| LinkError::Layer("event receiver unavailable".to_owned()))?;
        // Whose link request is answered: set before the node starts, so no
        // request goes unasked.
        let requests = Arc::new(strangers::RequestStats::default());
        if let Some(limits) = config.link_requests {
            node.set_link_admission(Some(strangers::hook(limits, Arc::clone(&requests))));
        }
        node.start().await.map_err(|e| layer("node start", e))?;
        // Edge's policy core owns every proposal and every retry: leviculum's
        // own background re-proposal is always off (rule D6).
        node.set_direct_link_retry(false);

        let (tx, rx) = mpsc::channel(EVENT_CAPACITY);
        let (dgram_tx, dgram_rx) = mpsc::channel(RNS_DATAGRAM_QUEUE);
        let local = Mutex::new(consent::Built::of(&config));
        let inner = Arc::new(Inner {
            node,
            #[cfg(test)]
            stream_keys: Mutex::new(HashMap::new()),
            local,
            hints: Mutex::new(HintIfaces::default()),
            static_tcp: config.bootstrap.clone(),
            state_dir: identity_dir(&config),
            own: named_hash.into_bytes(),
            named: named_hash,
            identity: identity.clone(),
            app_name: config.app_name.clone(),
            aspects: config.aspects.clone(),
            table: Mutex::new(Table::default()),
            tx,
            dgram_tx,
            dgram_shed: AtomicU64::new(0),
            dgram_unknown: AtomicU64::new(0),
            dial_timeouts: DialTimeouts {
                with_path: config.dial_timeout_with_path,
                no_path: config.dial_timeout_no_path,
                seek: config.path_seek_budget,
            },
            dial_signs: tokio::sync::broadcast::channel(64).0,
            seeks: Mutex::new(PathSeeks::default()),
            limits,
            idle: config.idle_timeout,
            counters: AtomicCounters::default(),
            requests,
            router_late: AtomicU64::new(0),
            swallow_closed: AtomicBool::new(false),
            fragment_delay_ms: AtomicU64::new(0),
            swallow_established: AtomicBool::new(false),
            stall_seam: AtomicU8::new(0),
            direct_retry_off: AtomicBool::new(true),
            mdu_seam: AtomicUsize::new(0),
            largest_fragment: AtomicUsize::new(0),
            stall: LinkStallGuard::default(),
            paused: watch::Sender::new(false),
        });
        let loop_inner = Arc::clone(&inner);
        let event_task = tokio::spawn(async move {
            while let Some(ev) = events.recv().await {
                loop_inner.handle(ev).await;
            }
        });
        let reap_task = tokio::spawn(reap(Arc::clone(&inner), config.idle_timeout));
        let (stream_tx, stream_rx) = mpsc::channel(streams::QUEUE);
        let stream_task = tokio::spawn(streams::take(Arc::clone(&inner), stream_tx));
        Ok(Self {
            inner,
            events: Mutex::new(Some(rx)),
            datagrams: Mutex::new(Some(dgram_rx)),
            streams: Mutex::new(Some(stream_rx)),
            tasks: vec![event_task, reap_task, stream_task],
        })
    }

    /// The 32-byte Ed25519 key a dialler needs to open a link to this node.
    #[must_use]
    pub fn signing_key(&self) -> [u8; 32] {
        let mut k = [0u8; 32];
        if let Some(id) = self.inner.node.get_identity(&self.inner.named) {
            k.copy_from_slice(&id.public_key_bytes()[32..64]);
        }
        k
    }

    /// Whether the node holds the identity that announced `destination`, so
    /// a dial to it can start.
    #[must_use]
    pub fn knows(&self, destination: [u8; 16]) -> bool {
        self.inner
            .node
            .get_identity(&DestinationHash::new(destination))
            .is_some()
    }

    /// Open a link to `destination` with the signing key given, for a
    /// destination whose identity the node has not heard announced.
    ///
    /// # Errors
    /// As [`LinkLayer::dial`].
    pub async fn dial_with_key(
        &self,
        destination: [u8; 16],
        signing_key: &[u8; 32],
    ) -> Result<LinkHandle, LinkError> {
        self.inner.dial(destination, signing_key, true).await
    }

    fn id_of(&self, link: LinkHandle) -> Option<LinkId> {
        lock(&self.inner.table).by_handle.get(&link.0).map(|r| r.id)
    }

    /// The key the streams of `link` were last put under, if the layer was
    /// told one.
    #[cfg(test)]
    pub(crate) fn stream_key_told(&self, link: LinkHandle) -> Option<[u8; 32]> {
        lock(&self.inner.stream_keys).get(&link.0).copied()
    }

    /// Whether leviculum's own background re-proposal is off (it always is).
    #[must_use]
    pub fn direct_retry_enabled(&self) -> bool {
        !self.inner.direct_retry_off.load(Ordering::Relaxed)
    }

    /// The limits the node was built with.
    #[must_use]
    pub fn layer_limits(&self) -> LayerLimits {
        self.inner.limits
    }

    /// This node's Reticulum public keys: what a peer needs to dial it
    /// without an announce.
    #[must_use]
    pub fn own_keys(&self) -> PeerKeys {
        let k = self.inner.identity.public_key_bytes();
        let (mut x, mut e) = ([0u8; 32], [0u8; 32]);
        x.copy_from_slice(&k[..32]);
        e.copy_from_slice(&k[32..]);
        PeerKeys {
            reticulum_x25519: x,
            reticulum_ed25519: e,
        }
    }

    /// What this node does on the local network, and on whose consent:
    /// the consent the host recorded, and which local-network uses are
    /// running. Booleans and counts only, never an address. See
    /// [`LocalNetworkGauges`].
    #[must_use]
    pub fn local_network(&self) -> LocalNetworkGauges {
        let built = *lock(&self.inner.local);
        built.gauges(self.inner.node.port_mapping_enabled())
    }

    /// Where this node's WebSocket servers listen, a port 0 read as the port
    /// the system gave. Empty when it runs none.
    #[must_use]
    pub fn websocket_listen_addrs(&self) -> Vec<SocketAddr> {
        self.inner.node.websocket_listen_addrs()
    }

    /// Turn router port mapping on or off while the node runs, for the switch in
    /// the user's settings: the listeners' ports and the one each direct link
    /// asks for, together ([`RnsConfig::port_mapping`]). It holds across
    /// a suspend and resume; at the next build the config decides
    /// again, so the host stores the answer too.
    ///
    /// Off deletes every port this node opened on the router, now: it returns
    /// when the router has confirmed the listeners' ones, or after leviculum's
    /// bound of 12 s. A direct link that came in through its port falls back to
    /// the relay.
    ///
    /// # Errors
    /// On without the user's consent, given here or recorded before
    /// ([`InterfaceError::NoLocalNetworkConsent`], feature `"port_mapping"`):
    /// nothing is changed and no router is asked.
    ///
    /// [`InterfaceError::NoLocalNetworkConsent`]: super::link::InterfaceError::NoLocalNetworkConsent
    pub async fn set_port_mapping(
        &self,
        on: bool,
        consent: LocalNetworkConsent,
    ) -> Result<(), LinkError> {
        if on {
            let mut local = lock(&self.inner.local);
            local.record(consent);
            if !local.consent().is_given() {
                return Err(LinkError::Interface(
                    super::link::InterfaceError::NoLocalNetworkConsent {
                        feature: LocalNetworkUse::PortMapping.as_str(),
                    },
                ));
            }
        }
        let failed = |e: leviculum_std::Error| LinkError::Layer(e.to_string());
        self.inner.node.set_punch_port_mapping(on).map_err(failed)?;
        self.inner.node.set_port_mapping(on).await.map_err(failed)
    }

    /// Router port mapping's gauges (leviculum#101): states and counts
    /// only, never an address or a port.
    #[must_use]
    pub fn port_mapping(&self) -> PortMappingGauges {
        PortMappingGauges::from_report(&self.inner.node.reachability())
    }

    /// How this node's direct-link attempts ended, by NAT class, and what the
    /// router did for them: counts and classes only, never an address.
    #[must_use]
    pub fn direct_links(&self) -> DirectLinkGauges {
        let o = self.inner.node.direct_link_outcomes();
        let p = self.inner.node.punch_port_mapping_stats();
        DirectLinkGauges {
            nat: self.inner.node.nat_report().map(|r| r.mapping.name()),
            total: o.totals().into(),
            by_nat: o
                .by_nat
                .iter()
                .map(|(nat, c)| (nat.map_or("unprobed", |n| n.name()), (*c).into()))
                .collect(),
            router: DirectRouterCounts {
                enabled: p.enabled,
                attempts: p.attempts,
                mapped: p.mapped_pcp + p.mapped_nat_pmp + p.mapped_upnp,
                no_gateway: p.no_gateway,
                refused: p.refused,
                cgnat: p.cgnat,
                late: p.late,
                held: p.held,
                peer_reachable: p.peer_reachable,
                path_on_reachable: p.path_on_reachable,
            },
        }
    }

    /// What the reaper and the event pump counted.
    #[must_use]
    pub fn counters(&self) -> LayerCounters {
        let c = &self.inner.counters;
        LayerCounters {
            vanished: c.vanished.load(Ordering::Relaxed),
            control_overflow: c.control_overflow.load(Ordering::Relaxed),
            address_blocked: c.address_blocked.load(Ordering::Relaxed),
            idle_reaped: c.idle_reaped.load(Ordering::Relaxed),
            stalled: c.stalled.load(Ordering::Relaxed),
            stall_held: c.stall_held.load(Ordering::Relaxed),
            stall_retired_direct: c.stall_retired_direct.load(Ordering::Relaxed),
            direct_unknown_link: c.direct_unknown_link.load(Ordering::Relaxed),
            direct_probed: c.direct_probed.load(Ordering::Relaxed),
            hint_attached: c.hint_attached.load(Ordering::Relaxed),
            hint_detached: c.hint_detached.load(Ordering::Relaxed),
            carrier_closed: c.carrier_closed.load(Ordering::Relaxed),
            announce_repeated: c.announce_repeated.load(Ordering::Relaxed),
            dial_reasked: c.dial_reasked.load(Ordering::Relaxed),
        }
    }

    /// What the rule for link requests answered and what it did not
    /// ([`RnsConfig::link_requests`]). All zero where no rule is set.
    #[must_use]
    pub fn request_counters(&self) -> RequestCounters {
        self.inner.requests.read()
    }

    /// What the datagram path has dropped so far.
    #[must_use]
    pub fn datagram_counters(&self) -> DatagramCounters {
        DatagramCounters {
            shed: self.inner.dgram_shed.load(Ordering::Relaxed),
            unknown_link: self.inner.dgram_unknown.load(Ordering::Relaxed),
        }
    }

    /// Stop the node.
    pub async fn shutdown(&self) {
        let _ = self.inner.node.stop_shared().await;
    }
}

/// The most plaintext one Channel message carries on a link of `link_mdu`.
fn channel_payload_mdu(link_mdu: usize) -> usize {
    link_mdu
        .saturating_sub(leviculum_core::constants::CHANNEL_ENVELOPE_HEADER_SIZE)
        .min(usize::from(u16::MAX))
}

/// The directory the transport identity's file is in.
fn identity_dir(config: &RnsConfig) -> PathBuf {
    match &config.identity {
        RnsIdentity::File { path } | RnsIdentity::Keystore { path, .. } => path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf),
    }
}

/// The leviculum builder for a config: identity, storage, limits, direct-link
/// settings and interfaces.
fn node_builder(
    config: &RnsConfig,
    identity: &Identity,
    limits: &LayerLimits,
) -> Result<ReticulumNodeBuilder, LinkError> {
    let all = config.all_interfaces();
    for i in &all {
        i.validate().map_err(LinkError::Interface)?;
    }
    consent::check(config, &all).map_err(LinkError::Interface)?;
    let storage = identity_dir(config).join("reticulum_storage");
    let mut builder = ReticulumNodeBuilder::new()
        .identity(identity.clone())
        .storage_path(storage)
        .enable_transport(config.enable_transport)
        .port_mapping(port_mapping_settings(config))
        .link_keepalive(limits.keepalive_secs)
        .data_channel_capacity(limits.data_capacity)
        .max_links(Some(limits.max_links))
        // For every TCP and WebSocket server that names no number of its own.
        .max_connections_per_source(SERVER_MAX_PER_SOURCE)
        // No stream on a link before its hosts have told the node their key
        // for it (`LinkLayer::set_stream_key`): what the node says about a
        // stream is never under Reticulum's own key alone.
        .bulk_needs_key();
    if let Some(capacity) = limits.control_capacity {
        builder = builder.control_channel_capacity(capacity);
    }
    if let Some(d) = &config.direct {
        builder = builder.direct_link(direct_settings(d, config.port_mapping));
    }
    let mut shared = iface::Shared::default();
    for i in &all {
        builder = i
            .apply(builder, &mut shared)
            .map_err(LinkError::Interface)?;
    }
    Ok(builder)
}

/// Leviculum's port-mapping settings from ours. Leviculum maps the listeners
/// and the facilitator's first UDP port; the facilitator's second port (the
/// one above it, served under `serve_second_port`) is asked for here, since a
/// probe to it from outside is how a peer learns whether its NAT maps by
/// destination port (#1135).
fn port_mapping_settings(config: &RnsConfig) -> leviculum_std::port_mapping::PortMappingConfig {
    use leviculum_std::port_mapping::{MappingProtocol, PortMappingConfig};
    let mut pm = PortMappingConfig {
        enabled: config.port_mapping,
        ..Default::default()
    };
    let second = config
        .direct
        .as_ref()
        .filter(|d| d.serve_second_port)
        .and_then(|d| d.serve_facilitator)
        .filter(|p| *p != 0)
        .and_then(|p| p.checked_add(1));
    if let Some(port) = second {
        pm.extra_ports.push((MappingProtocol::Udp, port));
    }
    pm
}

/// Leviculum's direct-link settings from ours. `map_router` is
/// [`RnsConfig::port_mapping`]: the user who let this node ask the router for a
/// port let it ask for one per direct link too, so the peer can dial straight
/// in where a plain punch fails.
fn direct_settings(
    d: &RnsDirectConfig,
    map_router: bool,
) -> leviculum_std::direct_link::DirectLinkSettings {
    use leviculum_core::direct_link::ProbeProtocol;
    use leviculum_core::node::DirectLinkPolicy;
    // Non-exhaustive: start from the default and set the fields.
    let mut st = leviculum_std::direct_link::DirectLinkSettings::default();
    st.policy = if d.accept {
        DirectLinkPolicy::AskHost
    } else {
        DirectLinkPolicy::Reject
    };
    st.facilitator.clone_from(&d.facilitator);
    st.protocol = ProbeProtocol::Rnsp;
    st.facilitator_port = d.serve_facilitator;
    st.facilitator2.clone_from(&d.facilitator2);
    st.protocol2 = ProbeProtocol::Rnsp;
    if !d.facilitators.is_empty() {
        // The order they are asked in: another host before the first one's
        // second port, which is silent when the first is.
        st.facilitators = d
            .facilitator
            .iter()
            .chain(&d.facilitators)
            .chain(&d.facilitator2)
            .cloned()
            .collect();
    }
    st.observers.clone_from(&d.observers);
    st.observers_protocol = ProbeProtocol::Rnsp;
    st.facilitator_second_port = d.serve_second_port;
    // The probe takes seconds: standing is asked again before an address goes.
    st.confirm_address = true;
    st.punch_port_mapping = map_router;
    st
}

/// Leviculum's close reason as ours. Only a close the peer made, or this node
/// asked for, is named; a timeout, a failed proof, a stale or exhausted
/// Channel and a removed interface are not ours to explain.
fn map_close(r: leviculum_core::link::LinkCloseReason) -> CloseReason {
    use leviculum_core::link::LinkCloseReason as R;
    match r {
        R::PeerClosed => CloseReason::PeerClosed,
        R::Normal => CloseReason::LocalClose,
        _ => CloseReason::Unknown,
    }
}

/// Leviculum's failure, mapped one to one.
fn punch_stats(p: leviculum_core::direct_link::PunchCounts) -> super::link::PunchStats {
    super::link::PunchStats {
        knocks: p.knocks,
        sprayed_ports: p.sprayed_ports,
        birthday_sockets: p.birthday_sockets,
    }
}

/// Whether a punch that did not get through is worth another try: `Row` on the
/// evidence the next one will hold (leviculum's `Strategy.tla`).
///
/// - One end's NAT picks ports at random and the other's does not (one end
///   sprayed, the other held sockets, never both on this end): each try is a
///   draw. With both random the odds are one in ten thousand, so no.
/// - The other end's NAT looked steady and this one knocked on the ports that
///   end predicted (knocks that were no spray): the reading may have been
///   chance, and the next try takes a new one (CIRISEdge#1217).
/// - The router answered after the try had gone on: the next one is told.
fn missed_or_failed(
    failure: DirectFailure,
    punch: leviculum_core::direct_link::PunchCounts,
    router_was_late: bool,
) -> DirectFailure {
    let one_random = (punch.sprayed_ports > 0) != (punch.birthday_sockets > 0);
    let wrong_guess = punch.knocks > punch.sprayed_ports && punch.birthday_sockets == 0;
    if failure == DirectFailure::PunchFailed && (one_random || wrong_guess || router_was_late) {
        DirectFailure::PunchMissed
    } else {
        failure
    }
}

/// An answer that is not a yes, as the reason the peer is told.
fn refusal_of(answer: DirectAnswer) -> leviculum_core::node::DirectLinkRefusal {
    use leviculum_core::node::DirectLinkRefusal as R;
    match answer {
        DirectAnswer::NotYet => R::NotYet,
        DirectAnswer::Reject | DirectAnswer::Accept => R::Policy,
    }
}

fn map_failure(f: leviculum_core::direct_link::Failure) -> DirectFailure {
    use leviculum_core::direct_link::Failure as F;
    match f {
        F::Rejected(r) => DirectFailure::Rejected(r),
        F::ProbeFailed => DirectFailure::ProbeFailed,
        F::Timeout => DirectFailure::Timeout,
        F::PunchFailed => DirectFailure::PunchFailed,
        F::Glare => DirectFailure::Glare,
        F::InterfaceLost => DirectFailure::InterfaceLost,
        F::HeldTooLong => DirectFailure::HeldTooLong,
        F::PeerFellBack => DirectFailure::PeerFellBack,
        F::Ended(r) => DirectFailure::Ended(r),
    }
}

impl Inner {
    async fn emit(&self, ev: LinkEvent) {
        let _ = self.tx.send(ev).await;
    }

    /// The punched interfaces this node's links were moved onto.
    fn direct_interfaces(&self) -> HashSet<usize> {
        let ids: Vec<LinkId> = lock(&self.table).by_handle.values().map(|r| r.id).collect();
        ids.iter()
            .filter_map(|id| self.node.direct_link_interface(id))
            .collect()
    }

    /// Detach the hint interfaces that have carried no link for
    /// [`HINT_IDLE`], or that the node no longer lists.
    fn reap_hint_interfaces(&self) {
        let carrying: HashSet<usize> = self
            .node
            .link_list()
            .into_iter()
            .filter_map(|l| l.interface_index)
            .collect();
        let listed: HashSet<usize> = self
            .node
            .interface_stats()
            .into_iter()
            .map(|s| s.interface_id.0)
            .collect();
        let now = Instant::now();
        let mut gone: Vec<HintIface> = Vec::new();
        {
            let mut h = lock(&self.hints);
            let mut drop_keys = Vec::new();
            for (k, i) in &mut h.by_addr {
                if i.ids.iter().any(|id| carrying.contains(id)) {
                    i.used = now;
                } else if now.duration_since(i.used) >= HINT_IDLE
                    || !i.ids.iter().any(|id| listed.contains(id))
                {
                    drop_keys.push(k.clone());
                }
            }
            for k in drop_keys {
                if let Some(i) = h.by_addr.remove(&k) {
                    gone.push(i);
                }
            }
        }
        for i in gone {
            self.detach_hint(i);
        }
    }

    fn detach_hint(&self, i: HintIface) {
        if i.tcp.is_none() {
            for id in &i.ids {
                let _ = self
                    .node
                    .remove_interface(leviculum_core::transport::InterfaceId(*id));
            }
        }
        // A TCP client detaches when its handle drops.
        drop(i);
        self.counters.hint_detached.fetch_add(1, Ordering::Relaxed);
    }

    async fn connect_hint(&self, hint: &HintAddr) -> HintPath {
        self.reap_hint_interfaces();
        // One dial to an address at a time. A second one meanwhile used to
        // open its own connection and then put it in the first one's place,
        // which closed the first under the link just opened over it.
        let turn = {
            let mut h = lock(&self.hints);
            h.opening.retain(|_, t| Arc::strong_count(t) > 1);
            Arc::clone(h.opening.entry(hint.clone()).or_default())
        };
        let _turn = turn.lock().await;
        if lock(&self.hints).by_addr.contains_key(hint) {
            return HintPath::Held;
        }
        // Resolved once here, to compare with what the node was built with
        // and to answer a name that does not resolve by its own token.
        let lookup = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::net::lookup_host((hint.host.as_str(), hint.port)),
        )
        .await;
        let Ok(Ok(mut addrs)) = lookup else {
            return HintPath::Unresolved;
        };
        let Some(addr) = addrs.next() else {
            return HintPath::Unresolved;
        };
        if hint.transport == HintTransport::Tcp && self.static_tcp.contains(&addr) {
            return HintPath::Held;
        }
        let n = {
            let mut h = lock(&self.hints);
            if h.by_addr.len() >= MAX_HINT_INTERFACES {
                return HintPath::Full;
            }
            h.next += 1;
            h.next
        };
        let iface = match hint.transport {
            HintTransport::Tcp => {
                let Ok(handle) = self.node.spawn_tcp_client(
                    &format!("code-hint-{n}"),
                    &addr.ip().to_string(),
                    addr.port(),
                    None,
                ) else {
                    return HintPath::NotUp;
                };
                let id = handle.id().0;
                // The transport gives no event for an interface coming up:
                // its status is read until it is online, within the bound.
                let deadline = Instant::now() + HINT_UP_WITHIN;
                loop {
                    let online = self
                        .node
                        .interface_stats()
                        .into_iter()
                        .any(|s| s.interface_id.0 == id && s.online);
                    if online {
                        break;
                    }
                    if Instant::now() >= deadline {
                        // Dropping the handle detaches it.
                        return HintPath::NotUp;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                HintIface {
                    ids: vec![id],
                    tcp: Some(handle),
                    used: Instant::now(),
                }
            }
            HintTransport::Udp => {
                let listen = if addr.is_ipv4() {
                    SocketAddr::from(([0, 0, 0, 0], 0))
                } else {
                    SocketAddr::from(([0u16; 8], 0))
                };
                let cfg = leviculum_std::config::InterfaceConfig {
                    interface_type: "UDPInterface".to_owned(),
                    listen_ip: Some(listen.ip().to_string()),
                    listen_port: Some(listen.port()),
                    forward_ip: Some(addr.ip().to_string()),
                    forward_port: Some(addr.port()),
                    ..Default::default()
                };
                let Ok(ids) = self.node.spawn_interface(cfg) else {
                    return HintPath::NotUp;
                };
                HintIface {
                    ids: ids.into_iter().map(|i| i.0).collect(),
                    tcp: None,
                    used: Instant::now(),
                }
            }
        };
        lock(&self.hints).by_addr.insert(hint.clone(), iface);
        self.counters.hint_attached.fetch_add(1, Ordering::Relaxed);
        self.repeat_announce().await;
        HintPath::Opened
    }

    /// The line to a contact code's address is up. leviculum announces this
    /// node on that one alone; the peer there passes it on, and a server both
    /// are connected to would route to this node through the peer, until that
    /// one restarts. The same announce goes out on the other lines too, so the
    /// server keeps the direct route (CIRISEdge#1243). For a line that is back
    /// leviculum does this by itself, and what is heard on a direct path is
    /// passed on by nobody.
    async fn repeat_announce(&self) {
        match self.node.repeat_own_announces().await {
            Ok(0) => {}
            Ok(_) => {
                self.counters
                    .announce_repeated
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => tracing::debug!(error = %e, "the announce was not repeated"),
        }
    }

    /// Ask for a path to `dest` (at most once per [`PATH_SEEK_MIN_INTERVAL`])
    /// and wait up to the budget for it. Returns whether a path is held.
    async fn seek_path(&self, hash: &DestinationHash) -> bool {
        let claim =
            lock(&self.seeks).claim(hash.into_bytes(), Instant::now(), self.dial_timeouts.seek);
        if claim.ask {
            if let Err(e) = self.node.request_path(hash).await {
                tracing::debug!(error = %e, "path request not sent");
            }
        }
        let until = Instant::now() + claim.wait;
        while !self.node.has_path(hash) && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let held = self.node.has_path(hash);
        if held {
            lock(&self.seeks).answered(hash.as_bytes());
        }
        held
    }

    async fn dial(
        &self,
        dest: [u8; 16],
        key: &[u8; 32],
        identity_known: bool,
    ) -> Result<LinkHandle, LinkError> {
        let hash = DestinationHash::new(dest);
        let timeout = match self
            .dial_timeouts
            .plan(identity_known, self.node.has_path(&hash))
        {
            DialPlan::Unreachable => return Err(LinkError::Unreachable),
            DialPlan::Dial(t) => {
                lock(&self.seeks).answered(&dest);
                t
            }
            DialPlan::SeekFirst => {
                let found = self.seek_path(&hash).await;
                self.dial_timeouts.after_seek(found)
            }
        };
        let connect_id = self.ask_until_up(dest, key, timeout).await?;
        // An establishment retry can leave the link under a fresh wire id. The
        // record is made here, with what the dial knows, before any event.
        let wire_id = self.node.wire_link_id(&connect_id).unwrap_or(connect_id);
        // The dial knows the link is up even if its event was lost. It says so while it
        // marks it as said: the far end's first message, read by the event task in between,
        // would have come before the link it is on, and been thrown away.
        let place = self.tx.reserve().await;
        let mut t = lock(&self.table);
        let h = t.register_dialled(connect_id, wire_id, dest);
        let first = t.by_handle.get_mut(&h).is_some_and(|r| {
            let first = !r.up_sent;
            r.up_sent = true;
            first
        });
        if let (true, Ok(place)) = (first, place) {
            place.send(LinkEvent::Up {
                link: LinkHandle(h),
                initiator: true,
                peer_destination: Some(dest),
            });
        }
        drop(t);
        Ok(LinkHandle(h))
    }

    /// Ask for the link until it is up or `timeout` is over: again after
    /// [`REASK_FIRST`], twice as long after that, and on a sign that a request
    /// gets through now. The link that came up; an earlier request's is closed.
    async fn ask_until_up(
        &self,
        dest: [u8; 16],
        key: &[u8; 32],
        timeout: Duration,
    ) -> Result<LinkId, LinkError> {
        let hash = DestinationHash::new(dest);
        let end = Instant::now() + timeout;
        let mut wait = REASK_FIRST;
        loop {
            // Listening before the request goes out: no sign is missed.
            let mut signs = self.dial_signs.subscribe();
            let (node_link, established) = self
                .node
                .connect_awaited(&hash, key)
                .await
                .map_err(|e| layer("connect", e))?;
            let id = *node_link.link_id();
            let left = end.saturating_duration_since(Instant::now());
            tokio::select! {
                up = established => return match up {
                    Ok(()) => Ok(id),
                    Err(e) => Err(layer("dial", e)),
                },
                () = until_reask(&mut signs, dest, wait.min(left)) => {}
            }
            let _ = self.node.close_link(&id).await;
            if Instant::now() >= end {
                return Err(LinkError::DialTimeout);
            }
            self.counters.dial_reasked.fetch_add(1, Ordering::Relaxed);
            wait = wait.saturating_mul(2);
        }
    }

    /// A lost connection is back. Whoever carried this node's links at its far
    /// end knows them no longer: it restarted, or took this for a new client.
    /// Nothing said so, and each link was found dead only when something
    /// written had waited for its answer in vain. They end here, and the
    /// dialler hears of the connection after that, so it dials them at once.
    async fn carrier_back(&self, interface: usize) {
        let dead: Vec<(LinkId, LinkId)> = self
            .node
            .link_list()
            .into_iter()
            .filter(|l| l.interface_index == Some(interface))
            .map(|l| (l.link_id, l.wire_link_id))
            .collect();
        for (id, wire) in dead {
            let gone = {
                let mut t = lock(&self.table);
                t.remove(&id).or_else(|| t.remove(&wire))
            };
            let Some(h) = gone else {
                continue;
            };
            self.stall.forget(id.as_bytes());
            self.counters.carrier_closed.fetch_add(1, Ordering::Relaxed);
            self.emit(LinkEvent::Closed {
                link: LinkHandle(h),
                reason: CloseReason::CarrierLost,
            })
            .await;
            let _ = self.node.close_link(&id).await;
        }
        let _ = self.dial_signs.send(DialSign::Carrier);
        self.emit(LinkEvent::CarrierBack).await;
    }

    async fn handle(&self, ev: NodeEvent) {
        match ev {
            NodeEvent::AnnounceReceived { announce, .. } => {
                let _ = self
                    .dial_signs
                    .send(DialSign::Heard(announce.destination_hash().into_bytes()));
                self.emit(LinkEvent::Announce {
                    destination: announce.destination_hash().into_bytes(),
                    app_data: announce.app_data().to_vec(),
                })
                .await;
            }
            NodeEvent::LinkEstablished {
                link_id,
                is_initiator,
                destination_hash,
            } => {
                if self.swallow_established.load(Ordering::Relaxed) {
                    return;
                }
                let up = {
                    let mut t = lock(&self.table);
                    let h = t.ensure(link_id);
                    t.by_handle.get_mut(&h).and_then(|r| {
                        let first = !r.up_sent;
                        r.up_sent = true;
                        // What the dial recorded beats what the event says.
                        let initiator = r.initiator.unwrap_or(is_initiator);
                        let peer = r
                            .peer_destination
                            .or_else(|| is_initiator.then(|| destination_hash.into_bytes()));
                        first.then_some((h, initiator, peer))
                    })
                };
                if let Some((h, initiator, peer_destination)) = up {
                    self.emit(LinkEvent::Up {
                        link: LinkHandle(h),
                        initiator,
                        peer_destination,
                    })
                    .await;
                }
            }
            NodeEvent::MessageReceived { link_id, data, .. }
            | NodeEvent::LinkDataReceived { link_id, data } => {
                self.on_data(link_id, &data).await;
            }
            ev @ (NodeEvent::DirectLinkRequested { .. }
            | NodeEvent::DirectLinkAddressDue { .. }
            | NodeEvent::DirectLinkEstablished { .. }
            | NodeEvent::DirectLinkFailed { .. }
            | NodeEvent::DirectLinkLost { .. }
            | NodeEvent::DirectLinkProbed { .. }) => self.handle_direct(ev).await,
            // Told of a connection that was lost, and of nothing new: a punched
            // link moves onto an interface that has just come up, and must not
            // end with it.
            NodeEvent::InterfaceReconnected(i) => self.carrier_back(i).await,
            NodeEvent::ControlPlaneOverflow { .. } => {
                // Control events were lost: a close may be among them. Look at
                // every link now rather than at the next tick.
                self.counters
                    .control_overflow
                    .fetch_add(1, Ordering::Relaxed);
                self.reap_pass(Instant::now(), self.idle, VANISH_GRACE)
                    .await;
            }
            NodeEvent::PeerBlocked {
                reason, seconds, ..
            } => {
                self.counters
                    .address_blocked
                    .fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    reason,
                    seconds,
                    "an address that sent this node far more than it may is blocked for a while"
                );
            }
            NodeEvent::LinkClosed {
                link_id, reason, ..
            } => {
                if self.swallow_closed.load(Ordering::Relaxed) {
                    return;
                }
                self.stall.forget(link_id.as_bytes());
                let gone = lock(&self.table).remove(&link_id);
                if let Some(h) = gone {
                    self.emit(LinkEvent::Closed {
                        link: LinkHandle(h),
                        reason: map_close(reason),
                    })
                    .await;
                }
            }
            NodeEvent::LinkDatagramReceived {
                link_id,
                sequence,
                data,
            } => self.on_datagram(link_id, sequence, data),
            // leviculum adds kinds without a new major version.
            _ => {}
        }
    }

    /// The direct-link events of leviculum, mapped to ours.
    async fn handle_direct(&self, ev: NodeEvent) {
        match ev {
            NodeEvent::DirectLinkRequested { link_id, .. } => {
                self.direct_event(link_id, |link| LinkEvent::DirectRequested { link })
                    .await;
            }
            NodeEvent::DirectLinkAddressDue { link_id, .. } => {
                self.direct_event(link_id, |link| LinkEvent::DirectAddressDue { link })
                    .await;
            }
            NodeEvent::DirectLinkEstablished {
                link_id,
                proposed,
                punch,
                ..
            } => {
                // The part size is read after the move: it only went down.
                let part_size = self.node.link_mdu(&link_id).map_or(0, channel_payload_mdu);
                self.direct_event(link_id, |link| LinkEvent::DirectUp {
                    link,
                    proposed,
                    part_size,
                    punch: punch_stats(punch),
                })
                .await;
            }
            NodeEvent::DirectLinkFailed {
                link_id,
                failure,
                proposed,
                punch,
                ..
            } => {
                let late = self.node.punch_port_mapping_stats().late;
                let router_was_late = late > self.router_late.swap(late, Ordering::Relaxed);
                let failure = missed_or_failed(map_failure(failure), punch, router_was_late);
                self.direct_event(link_id, |link| LinkEvent::DirectFailed {
                    link,
                    failure,
                    proposed,
                    punch: punch_stats(punch),
                })
                .await;
            }
            NodeEvent::DirectLinkLost { link_id, .. } => {
                self.direct_event(link_id, |link| LinkEvent::DirectDown { link })
                    .await;
            }
            NodeEvent::DirectLinkProbed {
                link_id,
                mapping,
                evidence,
                predicted,
                birthday,
                ..
            } => {
                // Classes only, never an address.
                self.counters.direct_probed.fetch_add(1, Ordering::Relaxed);
                self.direct_event(link_id, |link| LinkEvent::DirectProbed {
                    link,
                    class: mapping.as_str(),
                    evidence: evidence.as_str(),
                    predicted,
                    birthday,
                })
                .await;
            }
            _ => {}
        }
    }

    /// A direct-path event for a link: mapped through the table, never
    /// creating a record. An event for a link the layer does not hold is
    /// dropped and counted.
    async fn direct_event(&self, link_id: LinkId, make: impl FnOnce(LinkHandle) -> LinkEvent) {
        let handle = lock(&self.table).by_id.get(&link_id).copied();
        match handle {
            Some(h) => self.emit(make(LinkHandle(h))).await,
            None => {
                self.counters
                    .direct_unknown_link
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// A datagram arrived. Never awaits: an unknown link or a full stream
    /// drops it and counts.
    fn on_datagram(&self, link_id: LinkId, seq: u32, bytes: Vec<u8>) {
        let handle = {
            let mut t = lock(&self.table);
            let Some(h) = t.by_id.get(&link_id).copied() else {
                self.dgram_unknown.fetch_add(1, Ordering::Relaxed);
                return;
            };
            // Media keeps the link from looking idle, and proves the peer lives.
            if let Some(rec) = t.by_handle.get_mut(&h) {
                rec.last = Instant::now();
                rec.last_in = Some(rec.last);
            }
            h
        };
        let d = Datagram {
            link: LinkHandle(handle),
            seq,
            bytes,
        };
        if self.dgram_tx.try_send(d).is_err() {
            self.dgram_shed.fetch_add(1, Ordering::Relaxed);
        }
    }

    async fn on_data(&self, link_id: LinkId, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let (handle, whole, announce_up, who) = {
            let mut t = lock(&self.table);
            let h = t.ensure(link_id);
            let Some(rec) = t.by_handle.get_mut(&h) else {
                return;
            };
            rec.last = Instant::now();
            rec.last_in = Some(rec.last);
            let first = !rec.up_sent;
            rec.up_sent = true;
            (
                h,
                rec.reasm.accept(data),
                first,
                (rec.initiator.unwrap_or(false), rec.peer_destination),
            )
        };
        if announce_up {
            // Data on a link whose establishment event was lost: say it is up.
            self.emit(LinkEvent::Up {
                link: LinkHandle(handle),
                initiator: who.0,
                peer_destination: who.1,
            })
            .await;
        }
        if let Some(bytes) = whole {
            self.emit(LinkEvent::Data {
                link: LinkHandle(handle),
                bytes,
            })
            .await;
        }
    }

    /// The part size of `id` now, the test seam applied from the second
    /// fragment of a message. `None` once the node no longer holds the link.
    fn part_now(&self, id: &LinkId, fragment_index: usize) -> Option<usize> {
        let real = self.node.link_mdu(id).map(channel_payload_mdu)?;
        let seam = self.mdu_seam.load(Ordering::Relaxed);
        Some(if seam > 0 && fragment_index >= 1 {
            real.min(seam)
        } else {
            real
        })
    }

    /// Feed one send's outcome to the stall guard and act on its verdict.
    ///
    /// A dead link whose peer was heard from within two seconds is held: it
    /// is reaching us, so the run starts over (its clock does not). Any other
    /// dead link is closed, so the next dial opens a fresh one. (A link moved
    /// onto a punched path would first go back to its relayed path; that call
    /// does not exist in the layer yet, so it is closed.)
    async fn observe_stall(
        &self,
        link: LinkHandle,
        id: LinkId,
        landing: ChannelLanding,
        started: std::time::Instant,
    ) {
        let delivered = self.node.link_stats(&id).map(|s| s.bytes_delivered());
        let verdict = self
            .stall
            .observe(*id.as_bytes(), landing, delivered, started, |l| {
                self.node.link_is_established(&LinkId::new(*l))
            });
        if !matches!(verdict, StallVerdict::Dead { .. }) {
            return;
        }
        let alive = lock(&self.table)
            .by_handle
            .get(&link.0)
            .and_then(|r| r.last_in)
            .is_some_and(|t| t.elapsed() < PEER_ALIVE_FOR_STALL);
        if alive {
            self.stall.hold(id.as_bytes());
            self.counters.stall_held.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if self.node.direct_link_interface(&id).is_some() {
            // A dead punched path goes back to its relayed path first, and
            // starts a fresh run there (rule D11).
            if self.node.retire_direct_link(&id).await.is_ok() {
                self.stall.forget(id.as_bytes());
                self.counters
                    .stall_retired_direct
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
        self.counters.stalled.fetch_add(1, Ordering::Relaxed);
        let removed = lock(&self.table).remove(&id);
        self.stall.forget(id.as_bytes());
        let _ = self.node.close_link(&id).await;
        if removed.is_some() {
            self.emit(LinkEvent::Closed {
                link,
                reason: CloseReason::StallGuard,
            })
            .await;
        }
    }

    /// One reaper pass at `now`.
    ///
    /// First it reconciles: a record whose link the node no longer holds is
    /// dropped once that has been true for `grace`, and reported closed. Then
    /// it reaps the idle: a link with no traffic for `idle` closes on the
    /// SECOND consecutive pass that sees the same stamp, so a message still
    /// queued in the layer's data plane cannot be reaped under.
    async fn reap_pass(&self, now: Instant, idle: Duration, grace: Duration) {
        let snapshot: Vec<(u64, LinkId)> = lock(&self.table)
            .by_handle
            .iter()
            .map(|(h, r)| (*h, r.id))
            .collect();
        // The node answers outside the table lock.
        let held: Vec<bool> = snapshot
            .iter()
            .map(|(_, id)| self.node.link_is_established(id))
            .collect();
        let mut vanished = Vec::new();
        let mut idle_closed = Vec::new();
        {
            let mut t = lock(&self.table);
            for ((h, id), live) in snapshot.iter().zip(held) {
                let Some(r) = t.by_handle.get_mut(h) else {
                    continue;
                };
                if r.id != *id {
                    continue;
                }
                if !live {
                    let since = *r.gone_since.get_or_insert(now);
                    if now.saturating_duration_since(since) >= grace {
                        vanished.push((*h, *id));
                    }
                    continue;
                }
                r.gone_since = None;
                if now.saturating_duration_since(r.last) < idle {
                    r.idle_seen = None;
                } else if r.idle_seen == Some(r.last) {
                    idle_closed.push((*h, *id));
                } else {
                    r.idle_seen = Some(r.last);
                }
            }
            for (_, id) in vanished.iter().chain(&idle_closed) {
                t.remove(id);
            }
        }
        for (h, _) in &vanished {
            self.counters.vanished.fetch_add(1, Ordering::Relaxed);
            self.emit(LinkEvent::Closed {
                link: LinkHandle(*h),
                reason: CloseReason::Vanished,
            })
            .await;
        }
        for (h, id) in &idle_closed {
            self.counters.idle_reaped.fetch_add(1, Ordering::Relaxed);
            let _ = self.node.close_link(id).await;
            self.emit(LinkEvent::Closed {
                link: LinkHandle(*h),
                reason: CloseReason::IdleReap,
            })
            .await;
        }
    }
}

#[async_trait::async_trait]
impl LinkLayer for RnsLink {
    async fn dial(&self, to: &Destination) -> Result<LinkHandle, LinkError> {
        let hash = DestinationHash::new(to.hash);
        let identity = self
            .inner
            .node
            .get_identity(&hash)
            .ok_or(LinkError::Unreachable)?;
        let mut key = [0u8; 32];
        key.copy_from_slice(&identity.public_key_bytes()[32..64]);
        self.inner.dial(to.hash, &key, true).await
    }

    fn destination_for(&self, keys: &PeerKeys) -> Option<Destination> {
        derive_destination(&self.inner.app_name, &self.inner.aspects, keys)
            .map(|hash| Destination { hash })
    }

    async fn connect_hint(&self, hint: &HintAddr) -> HintPath {
        self.inner.connect_hint(hint).await
    }

    async fn dial_with_identity(
        &self,
        to: &Destination,
        keys: &PeerKeys,
    ) -> Result<LinkHandle, LinkError> {
        // The keys must make the destination, by the same rule the peer used
        // to name it: identity from the two keys, destination from the
        // application name, the aspects and the identity.
        let derived = derive_destination(&self.inner.app_name, &self.inner.aspects, keys)
            .ok_or(LinkError::IdentityMismatch)?;
        if derived != to.hash {
            return Err(LinkError::IdentityMismatch);
        }
        self.inner
            .dial(to.hash, &keys.reticulum_ed25519, true)
            .await
    }

    async fn send(&self, link: LinkHandle, bytes: Vec<u8>) -> Result<(), LinkError> {
        if bytes.len() > MAX_MESSAGE {
            return Err(LinkError::MessageTooLarge);
        }
        if bytes.starts_with(&FRAGMENT_MAGIC) || bytes.starts_with(&NAK_MAGIC) {
            return Err(LinkError::Layer(
                "message begins with a reserved prefix".to_owned(),
            ));
        }
        let (id, gate, guarded) = {
            let mut t = lock(&self.inner.table);
            let rec = t.by_handle.get_mut(&link.0).ok_or(LinkError::Closed)?;
            rec.last = Instant::now();
            let guarded = rec.guard_until.is_some_and(|t| Instant::now() < t);
            (rec.id, Arc::clone(&rec.send_gate), guarded)
        };
        let mdu = self
            .inner
            .node
            .link_mdu(&id)
            .map(channel_payload_mdu)
            .ok_or(LinkError::Closed)?;
        // While an upgrade is pending (rule D10) new messages are cut for the
        // part size the link will have after the move, so none outgrows it.
        let mdu = if guarded {
            mdu.min(DIRECT_CHANNEL_MDU)
        } else {
            mdu
        };
        let fragments = fragment(&bytes, mdu)
            .ok_or_else(|| LinkError::Layer("link MDU too small to fragment".to_owned()))?;
        let handle: NodeLink = self.inner.node.link_handle(&id);
        // One message at a time per link: fragments of two never interleave.
        let _turn = gate.lock().await;
        if self.inner.stall.is_dead(id.as_bytes()) {
            return Err(LinkError::Closed);
        }
        let started = std::time::Instant::now();
        let seam = self.inner.stall_seam.load(Ordering::Relaxed);
        let mut landed = 0usize;
        let mut result = Ok(());
        for (i, frag) in fragments.iter().enumerate() {
            let slow = self.inner.fragment_delay_ms.load(Ordering::Relaxed);
            if slow > 0 {
                tokio::time::sleep(Duration::from_millis(slow)).await;
            }
            let forced = seam == 1 || (seam == 2 && i >= 1);
            // The part size may fall between fragments (the link moved onto a
            // punched path). A fragment that no longer fits is not a dead
            // link: the message is cut again from the top by the caller.
            match self.inner.part_now(&id, i) {
                None if !forced => {
                    result = Err(LinkError::Closed);
                    break;
                }
                Some(m) if m < frag.len() && !forced => {
                    result = Err(LinkError::PathChanged);
                    break;
                }
                _ => {}
            }
            self.inner
                .largest_fragment
                .fetch_max(frag.len(), Ordering::Relaxed);
            let step = if forced {
                Err(LinkError::SendStalled)
            } else {
                match tokio::time::timeout(FRAGMENT_SEND_TIMEOUT, handle.send(frag)).await {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(_)) if self.inner.part_now(&id, i).is_some_and(|m| m < frag.len()) => {
                        Err(LinkError::PathChanged)
                    }
                    Ok(Err(_)) => Err(LinkError::Closed),
                    Err(_) => Err(LinkError::SendStalled),
                }
            };
            match step {
                Ok(()) => {
                    landed += 1;
                    // A landed fragment is traffic: a long message is never
                    // reaped as idle part-way through.
                    if let Some(rec) = lock(&self.inner.table).by_handle.get_mut(&link.0) {
                        rec.last = Instant::now();
                    }
                }
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        // What this send said about the peer: any fragment landing ends a
        // stall run; none landing because the window never opened extends it;
        // a local refusal says nothing.
        let landing = match (&result, landed) {
            (_, 1..) | (Ok(()), _) => ChannelLanding::Landed,
            (Err(LinkError::SendStalled), 0) => ChannelLanding::Starved,
            (Err(_), 0) => ChannelLanding::Refused,
        };
        self.inner.observe_stall(link, id, landing, started).await;
        result
    }

    async fn close(&self, link: LinkHandle) {
        let id = lock(&self.inner.table).by_handle.get(&link.0).map(|r| r.id);
        let Some(id) = id else { return };
        lock(&self.inner.table).remove(&id);
        self.inner.stall.forget(id.as_bytes());
        let _ = self.inner.node.close_link(&id).await;
        self.inner
            .emit(LinkEvent::Closed {
                link,
                reason: CloseReason::LocalClose,
            })
            .await;
    }

    fn part_size(&self, link: LinkHandle) -> usize {
        let id = lock(&self.inner.table).by_handle.get(&link.0).map(|r| r.id);
        id.and_then(|id| self.inner.node.link_mdu(&id))
            .map_or(0, channel_payload_mdu)
    }

    async fn suspend_transport(&self) {
        // The reaper parks first, then the node stops: its event loop exits
        // and every interface socket closes.
        self.inner.paused.send_replace(true);
        let _ = self.inner.node.stop_shared().await;
    }

    async fn resume_transport(&self) {
        // The node keeps its identity, destinations and announce policy and
        // rebuilds its configured interfaces (leviculum `start_shared`).
        if self.inner.node.start_shared().await.is_err() {
            tracing::warn!("mesh rns: the node did not restart on resume");
        }
        self.inner.paused.send_replace(false);
    }

    async fn network_changed(&self) -> Vec<LinkHandle> {
        let node = &self.inner.node;
        // Read before the closes: closing a moved link ends its punched path.
        let punched = self.inner.direct_interfaces();
        let redialled: HashSet<usize> = node
            .interface_stats()
            .into_iter()
            .map(|s| s.interface_id)
            .filter(|i| node.reconnect_interface(*i))
            .map(|i| i.0)
            .collect();
        // What was asked for on the old network may be asked for again.
        lock(&self.inner.seeks).forget();
        let mut closed = Vec::new();
        for l in node.link_list() {
            let lost = l
                .interface_index
                .is_none_or(|i| redialled.contains(&i) || punched.contains(&i));
            if !lost {
                continue;
            }
            let known = {
                let t = lock(&self.inner.table);
                [l.link_id, l.wire_link_id]
                    .iter()
                    .find_map(|id| t.by_id.get(id).copied())
            };
            match known {
                Some(h) => {
                    self.close(LinkHandle(h)).await;
                    closed.push(LinkHandle(h));
                }
                // Still being made: its dial ends now, not at its timeout.
                None => {
                    let _ = node.close_link(&l.link_id).await;
                }
            }
        }
        // A dial on a connection that is still down only fails. One that never
        // comes back does not hold the others up for long.
        let started = Instant::now();
        loop {
            tokio::time::sleep(NETWORK_BACK_POLL).await;
            let (mut back, mut down) = (0usize, 0usize);
            for s in node.interface_stats() {
                if redialled.contains(&s.interface_id.0) {
                    if s.online {
                        back += 1;
                    } else {
                        down += 1;
                    }
                }
            }
            let waited = started.elapsed();
            if down == 0
                || (back > 0 && waited >= NETWORK_BACK_BOUND / 3)
                || waited >= NETWORK_BACK_BOUND
            {
                return closed;
            }
        }
    }

    async fn announce(&self, app_data: Vec<u8>) -> Result<(), LinkError> {
        self.inner
            .node
            .announce_destination(&self.inner.named, Some(&app_data))
            .await
            .map_err(|e| layer("announce", e))
    }

    fn state_dir(&self) -> Option<PathBuf> {
        Some(self.inner.state_dir.clone())
    }

    fn own_destination(&self) -> [u8; 16] {
        self.inner.own
    }

    fn take_events(&self) -> Option<mpsc::Receiver<LinkEvent>> {
        lock(&self.events).take()
    }

    fn datagram_mtu(&self, link: LinkHandle) -> Option<usize> {
        let id = lock(&self.inner.table)
            .by_handle
            .get(&link.0)
            .map(|r| r.id)?;
        self.inner.node.link_datagram_mdu(&id)
    }

    fn try_send_datagram(&self, link: LinkHandle, bytes: &[u8]) -> Result<u32, DatagramError> {
        self.try_send_datagram_as(link, bytes, DatagramKind::Plain)
    }

    fn try_send_datagram_as(
        &self,
        link: LinkHandle,
        bytes: &[u8],
        kind: DatagramKind,
    ) -> Result<u32, DatagramError> {
        let id = {
            let mut t = lock(&self.inner.table);
            let rec = t.by_handle.get_mut(&link.0).ok_or(DatagramError::Closed)?;
            // Media keeps the link from looking idle.
            rec.last = Instant::now();
            rec.id
        };
        let handle = self.inner.node.link_handle(&id);
        let sent = match kind {
            // Not marked: leviculum's scheduler keeps these in send order.
            DatagramKind::Plain => handle.try_send_unordered(bytes),
            // Sound goes ahead of everything but control.
            DatagramKind::Sound => {
                handle.try_send_unordered_as(bytes, leviculum_std::MediaKind::Audio)
            }
        };
        sent.map_err(|e| match e {
            leviculum_std::Error::Send(
                leviculum_core::SendError::Busy | leviculum_core::SendError::PacingDelay { .. },
            ) => DatagramError::Congested,
            leviculum_std::Error::Send(leviculum_core::SendError::TooLarge) => {
                DatagramError::TooLarge {
                    max: self.inner.node.link_datagram_mdu(&id).unwrap_or(0),
                }
            }
            _ => DatagramError::Closed,
        })
    }

    async fn open_stream(
        &self,
        link: LinkHandle,
        options: StreamOptions,
        meta: StreamMeta,
    ) -> Result<Box<dyn StreamOut>, StreamError> {
        let id = self.id_of(link).ok_or(StreamError::Closed)?;
        streams::open(&self.inner.node, &id, options, meta).await
    }

    fn set_stream_key(&self, link: LinkHandle, key: &[u8; 32]) -> Result<(), StreamError> {
        let id = self.id_of(link).ok_or(StreamError::Closed)?;
        streams::set_key(&self.inner.node, &id, key)?;
        #[cfg(test)]
        lock(&self.inner.stream_keys).insert(link.0, *key);
        Ok(())
    }

    fn take_streams(&self) -> Option<mpsc::Receiver<Box<dyn StreamIn>>> {
        lock(&self.streams).take()
    }

    fn take_datagrams(&self) -> Option<mpsc::Receiver<Datagram>> {
        lock(&self.datagrams).take()
    }

    fn rtt_ms(&self, link: LinkHandle) -> Option<u32> {
        let id = lock(&self.inner.table)
            .by_handle
            .get(&link.0)
            .map(|r| r.id)?;
        let st = self.inner.node.link_stats(&id)?;
        let ms = st.srtt_ms().or_else(|| {
            st.rtt_ms()
                .map(|m| f64::from(u32::try_from(m).unwrap_or(u32::MAX)))
        })?;
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // clamped
        Some(ms.round().clamp(0.0, f64::from(u32::MAX)) as u32)
    }

    fn queue_age_ms(&self, link: LinkHandle) -> Option<u32> {
        let id = lock(&self.inner.table)
            .by_handle
            .get(&link.0)
            .map(|r| r.id)?;
        let st = self.inner.node.link_stats(&id)?;
        let learned = st.learned_srtt_ms().unwrap_or(0.0);
        let floor = st
            .min_rtt_ms()
            .map_or(0.0, |m| f64::from(u32::try_from(m).unwrap_or(u32::MAX)));
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // clamped
        Some((learned - floor).round().clamp(0.0, f64::from(u32::MAX)) as u32)
    }

    fn egress_lost(&self) -> EgressLost {
        use leviculum_std::EgressClass as C;
        let stats = self.inner.node.egress_stats();
        let refused = |c: C| stats.class(c).refused_packets;
        let other = [C::Control, C::Proof, C::LinkSetup, C::Announce, C::Bulk];
        let requests = self.inner.requests.read();
        EgressLost {
            refused_audio: refused(C::Audio),
            refused_video: refused(C::Video),
            refused_other: other.into_iter().map(refused).sum(),
            aged_media: [C::Audio, C::Video]
                .into_iter()
                .map(|c| stats.class(c).dropped_packets)
                .sum(),
            shed_in: self.inner.dgram_shed.load(Ordering::Relaxed),
            unknown_in: self.inner.dgram_unknown.load(Ordering::Relaxed),
            events_in: self.inner.node.plane_stats().data_dropped_total,
            requests_over_source: requests.over_source,
            requests_over_interface: requests.over_interface,
        }
    }

    fn egress_age_ms(&self) -> Option<u64> {
        use leviculum_std::EgressClass as C;
        // Unpaced, the scheduler queues nothing: the queue is the kernel's.
        self.inner.node.egress_rate()?;
        let depth = self.inner.node.egress_depth();
        [C::Control, C::Proof, C::LinkSetup, C::Audio, C::Video]
            .into_iter()
            .map(|c| depth.class(c).oldest_age_ms)
            .max()
    }

    fn set_egress(&self, rate_bps: Option<u64>, floor_bps: u64, media_age_bound_ms: u64) {
        use leviculum_std::{EgressFloor, MediaKind};
        let node = &self.inner.node;
        let rate = rate_bps.map(|r| r.max(leviculum_std::egress::MIN_RATE_BPS));
        if node.egress_rate() != rate {
            node.set_egress_rate(rate);
        }
        node.set_egress_floor(EgressFloor {
            min_bps: floor_bps,
            ..EgressFloor::default()
        });
        for kind in [MediaKind::Audio, MediaKind::Video] {
            node.set_egress_media_age_bound(kind, Duration::from_millis(media_age_bound_ms));
        }
    }

    async fn propose_direct(&self, link: LinkHandle) -> Result<(), LinkError> {
        let id = self.id_of(link).ok_or(LinkError::Closed)?;
        self.inner
            .node
            .propose_direct_link(&id)
            .await
            .map_err(|e| match e {
                leviculum_std::Error::DirectLink(
                    leviculum_core::node::DirectLinkError::NoFacilitator,
                ) => LinkError::Unsupported,
                other => layer("propose direct", other),
            })
    }

    async fn answer_direct(&self, link: LinkHandle, answer: DirectAnswer) -> Result<(), LinkError> {
        let id = self.id_of(link).ok_or(LinkError::Closed)?;
        let r = match answer {
            DirectAnswer::Accept => self.inner.node.accept_direct_link(&id).await,
            no => {
                self.inner
                    .node
                    .reject_direct_link_as(&id, refusal_of(no))
                    .await
            }
        };
        r.map_err(|e| layer("answer direct", e))
    }

    async fn show_address(&self, link: LinkHandle) -> Result<(), LinkError> {
        let id = self.id_of(link).ok_or(LinkError::Closed)?;
        self.inner
            .node
            .show_direct_link_address(&id)
            .await
            .map_err(|e| layer("show address", e))
    }

    async fn end_direct(&self, link: LinkHandle, answer: DirectAnswer) -> Result<(), LinkError> {
        let id = self.id_of(link).ok_or(LinkError::Closed)?;
        self.inner
            .node
            .end_direct_link_attempt(&id, refusal_of(answer))
            .await
            .map_err(|e| layer("end direct", e))
    }

    async fn retire_direct(&self, link: LinkHandle) -> Result<(), LinkError> {
        let id = self.id_of(link).ok_or(LinkError::Closed)?;
        self.inner
            .node
            .retire_direct_link(&id)
            .await
            .map_err(|e| layer("retire direct", e))
    }

    fn set_escalation(&self, link: LinkHandle, allowed: bool) {
        if let Some(id) = self.id_of(link) {
            self.inner
                .node
                .set_direct_link_escalation(&id, Some(allowed));
        }
    }

    fn set_upgrade_guard(&self, link: LinkHandle, on: bool) {
        if let Some(rec) = lock(&self.inner.table).by_handle.get_mut(&link.0) {
            rec.guard_until = on.then(|| Instant::now() + UPGRADE_GUARD_BOUND);
        }
    }

    fn link_profile(&self, link: LinkHandle) -> LinkProfile {
        use leviculum_core::traits::InterfaceKind as K;
        let mtu = self.part_size(link);
        let node = &self.inner.node;
        let iface = self.id_of(link).and_then(|id| {
            let idx = node
                .link_list()
                .into_iter()
                .find(|l| l.link_id == id || l.wire_link_id == id)?
                .interface_index?;
            node.interface_stats()
                .into_iter()
                .find(|s| s.interface_id.0 == idx)
        });
        match iface {
            Some(s) => LinkProfile {
                bitrate_bps: s.configured_bitrate.map(u64::from),
                mtu,
                // A radio cannot send and receive at once.
                half_duplex: matches!(s.kind, K::Rnode | K::Kiss),
            },
            None => LinkProfile {
                bitrate_bps: None,
                mtu,
                half_duplex: false,
            },
        }
    }

    fn hops_to(&self, destination: [u8; 16]) -> Option<u8> {
        self.inner.node.hops_to(&DestinationHash::new(destination))
    }

    fn path_of(&self, link: LinkHandle, peer: [u8; 16]) -> PathKind {
        let Some(id) = lock(&self.inner.table).by_handle.get(&link.0).map(|r| r.id) else {
            return PathKind::Unknown;
        };
        let node = &self.inner.node;
        if node.direct_link_interface(&id).is_some() {
            return PathKind::Direct;
        }
        let info = node
            .link_list()
            .into_iter()
            .find(|l| l.link_id == id || l.wire_link_id == id);
        let on = info.as_ref().and_then(|l| l.interface_index);
        // A link dialled after another to the same peer went direct travels the
        // punched path too, though no upgrade moved it there.
        if on.is_some_and(|i| self.inner.direct_interfaces().contains(&i)) {
            return PathKind::Direct;
        }
        let route = node.get_path_clone(&DestinationHash::new(peer));
        // The path table names the path a NEW link would take. It speaks for
        // this one only while both are on the same interface.
        match route {
            Some(r) if on.is_none_or(|i| i == r.interface_index) => match r.hops {
                0 => PathKind::Unknown,
                1 => PathKind::Neighbour,
                hops => {
                    if let Some(rec) = lock(&self.inner.table).by_handle.get_mut(&link.0) {
                        rec.relayed_hops = Some(hops);
                    }
                    PathKind::Forwarded { hops }
                }
            },
            _ => {
                let seen = lock(&self.inner.table)
                    .by_handle
                    .get(&link.0)
                    .and_then(|r| r.relayed_hops);
                let relayed = info.is_some_and(|l| l.via_relay.is_some());
                // Through a relay is two hops at least.
                match seen.or(relayed.then_some(2)) {
                    Some(hops) => PathKind::Forwarded { hops },
                    None => PathKind::Unknown,
                }
            }
        }
    }

    fn dials_direct(&self, destination: [u8; 16]) -> bool {
        self.inner
            .node
            .get_path_clone(&DestinationHash::new(destination))
            .is_some_and(|r| {
                r.hops == 1 && self.inner.direct_interfaces().contains(&r.interface_index)
            })
    }
}

#[cfg(test)]
#[path = "rns/tests.rs"]
mod tests;
