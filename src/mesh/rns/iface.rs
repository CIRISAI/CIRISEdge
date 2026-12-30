//! The interfaces a node can run: what a [`RnsConfig`](super::RnsConfig)
//! lists, validated here and built through leviculum's builder.
//!
//! Each variant says where it comes from. The released line (138f5afa) had
//! TCP server and client (with the transit and IFAC options), UDP, the LAN
//! auto-discovery interface, the local shared-instance interface, an RNode
//! config that was never wired to the builder, and an I2P gate that always
//! refused. The pinned leviculum builds more: RNode over a serial port, plain
//! serial, KISS and AX.25 KISS packet radio, a pipe to a program, I2P, and
//! (from 0.35) a WebSocket server and client.
//! Every one of those is built here through leviculum, with the parameters
//! the released config had (and its defaults) where it had them.
//!
//! A device-backed interface is checked before the node is built: a device
//! path that does not exist is a named error
//! ([`InterfaceError::DeviceMissing`]), not a silent retry loop.

use std::net::SocketAddr;
use std::path::PathBuf;

use leviculum_std::config::InterfaceConfig as Lev;
use leviculum_std::driver::ReticulumNodeBuilder;

use crate::mesh::link::InterfaceError;

/// The shared secret scoping an interface to members: packets without the code
/// drop at the interface (CIRISEdge#492).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfacConfig {
    /// The virtual network name, or leviculum's unnamed default.
    pub networkname: Option<String>,
    /// The shared passphrase.
    pub passphrase: String,
    /// The hash truncation size in BYTES: 16 for a network interface (TCP,
    /// UDP), 8 for a serial link. Both peers must agree.
    pub ifac_size: usize,
}

/// `AutoInterface`: zero-configuration LAN discovery over IPv6 multicast.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutoConfig {
    /// Multicast group id: peers with the same one discover each other.
    pub group_id: Option<String>,
    /// `link`, `admin`, `site`, `organisation` or `global`. Default `link`.
    pub discovery_scope: Option<String>,
    /// Discovery port (leviculum's default 29716).
    pub discovery_port: Option<u16>,
    /// Data port (leviculum's default 42671).
    pub data_port: Option<u16>,
    /// Comma-separated network interface names to use (`None` is all).
    pub devices: Option<String>,
    /// Comma-separated names to ignore.
    pub ignored_devices: Option<String>,
    /// Multicast loopback, for testing on one machine.
    pub multicast_loopback: Option<bool>,
}

/// An RNode (LoRa modem) on a serial port.
#[derive(Debug, Clone, PartialEq)]
pub struct RNodeConfig {
    /// The serial device, such as `/dev/ttyUSB0`.
    pub device_path: PathBuf,
    /// Frequency in MHz (868 in the EU, 915 in the US).
    pub freq_mhz: f64,
    /// Bandwidth in kHz (125, 250 or 500).
    pub bw_khz: u32,
    /// Spreading factor, 7 to 12.
    pub sf: u8,
    /// Coding rate, 5 to 8 (4/5 to 4/8).
    pub cr: u8,
    /// Transmit power in dBm.
    pub txpower_dbm: i32,
    /// Baud rate of the serial line to the RNode (115,200 if `None`).
    pub baud_rate: Option<u32>,
    /// Short-term airtime limit, percent.
    pub airtime_limit_short_pct: Option<f64>,
    /// Long-term airtime limit, percent.
    pub airtime_limit_long_pct: Option<f64>,
}

/// The serial line of a serial, KISS or AX.25 KISS interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerialLine {
    /// The serial device.
    pub port: PathBuf,
    /// Baud rate.
    pub speed: u32,
    /// Data bits (5 to 8).
    pub databits: u8,
    /// `N`, `E` or `O`.
    pub parity: String,
    /// Stop bits (1 or 2).
    pub stopbits: u8,
}

impl SerialLine {
    /// 9,600 baud, 8N1: leviculum's defaults for a serial line.
    #[must_use]
    pub fn new(port: impl Into<PathBuf>) -> Self {
        Self {
            port: port.into(),
            speed: 9_600,
            databits: 8,
            parity: "N".to_owned(),
            stopbits: 1,
        }
    }
}

/// One interface of a node.
#[derive(Debug, Clone, PartialEq)]
pub enum InterfaceConfig {
    /// Listen on a TCP socket and accept peers.
    TcpServer {
        /// The address to bind.
        listen: SocketAddr,
        /// `Some(false)` makes a public LEAF port that never relays;
        /// `None` is leviculum's relay-by-default.
        transit: Option<bool>,
        /// `Some` makes a member-only port.
        ifac: Option<IfacConfig>,
        /// Most connections from one source (an IPv4 address or an IPv6 /64)
        /// at once; `Some(0)` is no limit, `None` is
        /// [`SERVER_MAX_PER_SOURCE`]. Behind one address there may be an
        /// office: leviculum's own 16 would fill at its sixteenth device.
        /// How fast one source may ask for links is limited apart from this
        /// ([`super::RequestLimits`]).
        max_per_source: Option<usize>,
    },
    /// Dial a remote TCP server.
    TcpClient {
        /// The server to dial.
        target: SocketAddr,
        /// As on the server.
        transit: Option<bool>,
        /// `Some` applies the member access code to the dialled port.
        ifac: Option<IfacConfig>,
    },
    /// Accept WebSocket peers (`ws://`), so a node that can open no raw socket
    /// (a browser, a WASM host) reaches the mesh. One Reticulum packet per
    /// binary message (subprotocol `rns.raw`), or an HDLC byte stream
    /// (`rns.hdlc`); the peer chooses.
    ///
    /// The listener speaks plain `ws://`. For `wss://`, which a page served
    /// over HTTPS needs, bind it to loopback behind a proxy that terminates
    /// TLS (docs/WEBSOCKET.md).
    ///
    /// An address that cannot be bound (the port is taken) is left out with a
    /// warning and the node starts without it: a browser's way in is no reason
    /// to keep a node off the mesh. [`super::RnsLink::websocket_listen_addrs`]
    /// says what is bound.
    WebSocketServer {
        /// The address to bind.
        listen: SocketAddr,
        /// As on the TCP server.
        transit: Option<bool>,
        /// `Some` makes a member-only port.
        ifac: Option<IfacConfig>,
        /// Most connections from one source (an IPv4 address or an IPv6 /64);
        /// `Some(0)` is no limit, `None` is [`SERVER_MAX_PER_SOURCE`]. Behind
        /// a proxy on another machine every peer comes from the proxy's
        /// address, so set `Some(0)` there and limit clients in the proxy:
        /// with it leviculum blocks no address for what comes through this
        /// server either.
        max_per_source: Option<usize>,
    },
    /// Dial a WebSocket server, and dial again when the connection ends.
    WebSocketClient {
        /// `ws://host[:port][/path]` or `wss://...` (port 80 or 443 and path
        /// `/` when left out; an IPv6 host in brackets). `wss://` checks the
        /// certificate against the built-in public roots.
        url: String,
        /// As on the TCP server.
        transit: Option<bool>,
        /// `Some` applies the member access code to the dialled port.
        ifac: Option<IfacConfig>,
    },
    /// UDP, point to point or broadcast.
    Udp {
        /// Where to listen.
        listen: SocketAddr,
        /// Where outgoing datagrams go.
        forward: SocketAddr,
    },
    /// LAN auto-discovery over IPv6 multicast.
    Auto(AutoConfig),
    /// A local shared-instance interface (a unix socket): one process serves,
    /// sibling processes connect to the same name.
    Local {
        /// Serve (`true`) or connect (`false`).
        is_server: bool,
        /// The instance name.
        instance_name: String,
    },
    /// An RNode LoRa modem.
    RNode(RNodeConfig),
    /// KISS framing over a raw serial port (leviculum's `SerialInterface`).
    Serial(SerialLine),
    /// A KISS TNC on a serial port (packet radio).
    Kiss {
        /// The serial line.
        line: SerialLine,
        /// Hardware flow control.
        flow_control: bool,
    },
    /// A KISS TNC with AX.25 UI framing keyed on a callsign.
    Ax25Kiss {
        /// The serial line.
        line: SerialLine,
        /// The station callsign (3 to 6 characters).
        callsign: String,
        /// The SSID (0 to 15).
        ssid: u8,
        /// Hardware flow control.
        flow_control: bool,
    },
    /// HDLC frames through an external program's stdin and stdout.
    Pipe {
        /// The command line to run.
        command: String,
        /// How long to wait before relaunching it (5 s if `None`).
        respawn_delay_secs: Option<f64>,
    },
    /// An I2P overlay interface through a SAM bridge. It builds; no traffic
    /// has been witnessed (the tests have no SAM bridge). The released line
    /// only had a gate that always refused.
    I2p {
        /// Peers to dial, as `b32.i2p` addresses.
        peers: Vec<String>,
        /// Also accept inbound peers.
        connectable: bool,
    },
}

/// What the interfaces of a config do to the builder's shared state.
#[derive(Debug, Default)]
pub(super) struct Shared {
    serve: Option<String>,
    connect: Option<String>,
}

/// Whether there is a serial device `path`. Nothing is written to it.
///
/// On Windows a port is a device's name and no file. `Path::exists` asks for
/// a file's details, which a port that is there does not give, and takes a
/// bare `COM10` for a file in the current folder. So the name is asked for
/// that the driver opens (`\\.\COM10`), and only the answer that there is
/// none, or that this is no name, says it is missing: a port that somebody
/// else holds open is there.
#[cfg(windows)]
fn device_there(path: &std::path::Path) -> bool {
    let name = path.to_string_lossy();
    let device = if name.starts_with('\\') {
        name.into_owned()
    } else {
        format!(r"\\.\{name}")
    };
    std::path::Path::new(&device)
        .try_exists()
        .unwrap_or_else(|e| e.kind() != std::io::ErrorKind::InvalidFilename)
}

/// Whether there is a serial device `path`.
#[cfg(not(windows))]
fn device_there(path: &std::path::Path) -> bool {
    path.exists()
}

impl InterfaceConfig {
    /// A name for logs and errors.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::TcpServer { .. } => "tcp_server",
            Self::TcpClient { .. } => "tcp_client",
            Self::WebSocketServer { .. } => "websocket_server",
            Self::WebSocketClient { .. } => "websocket_client",
            Self::Udp { .. } => "udp",
            Self::Auto(_) => "auto",
            Self::Local { .. } => "local",
            Self::RNode(_) => "rnode",
            Self::Serial(_) => "serial",
            Self::Kiss { .. } => "kiss",
            Self::Ax25Kiss { .. } => "ax25_kiss",
            Self::Pipe { .. } => "pipe",
            Self::I2p { .. } => "i2p",
        }
    }

    /// The local-network use this interface makes, if any, which needs the
    /// user's consent ([`super::RnsConfig::local_network`]):
    ///
    /// - [`LocalNetworkUse::Auto`] for an [`InterfaceConfig::Auto`];
    /// - [`LocalNetworkUse::UdpBroadcast`] for a UDP interface whose
    ///   `forward` is a broadcast or multicast address;
    /// - [`LocalNetworkUse::LanPeer`] for a TCP client, a WebSocket client or
    ///   a UDP interface aimed at a private, link-local or unique-local
    ///   address, and for a WebSocket client aimed at a `.local` name. Another
    ///   name is not looked up here: one that resolves to a LAN address is
    ///   not seen.
    ///
    /// `None` for everything else: loopback, a public peer, a server
    /// socket, serial, radio, a pipe, I2P, a local instance.
    ///
    /// [`LocalNetworkUse::Auto`]: super::LocalNetworkUse::Auto
    /// [`LocalNetworkUse::UdpBroadcast`]: super::LocalNetworkUse::UdpBroadcast
    /// [`LocalNetworkUse::LanPeer`]: super::LocalNetworkUse::LanPeer
    #[must_use]
    pub fn local_network_use(&self) -> Option<super::LocalNetworkUse> {
        use super::consent::{is_lan, sends_to_many};
        use super::LocalNetworkUse as U;
        match self {
            Self::Auto(_) => Some(U::Auto),
            Self::Udp { forward, .. } if sends_to_many(forward.ip()) => Some(U::UdpBroadcast),
            Self::Udp { forward: peer, .. } | Self::TcpClient { target: peer, .. }
                if is_lan(peer.ip()) =>
            {
                Some(U::LanPeer)
            }
            Self::WebSocketClient { url, .. } if ws_host(url).is_ok_and(on_lan) => Some(U::LanPeer),
            _ => None,
        }
    }

    /// The serial device this interface opens, if it has one.
    fn device(&self) -> Option<&PathBuf> {
        match self {
            Self::RNode(r) => Some(&r.device_path),
            Self::Serial(l) | Self::Kiss { line: l, .. } | Self::Ax25Kiss { line: l, .. } => {
                Some(&l.port)
            }
            _ => None,
        }
    }

    /// Check the parameters, and that a device path exists. Nothing is opened.
    ///
    /// # Errors
    /// [`InterfaceError::DeviceMissing`] for a device path that does not
    /// exist, [`InterfaceError::Invalid`] for a parameter out of range.
    pub fn validate(&self) -> Result<(), InterfaceError> {
        let bad = |what: String| InterfaceError::Invalid {
            interface: self.kind(),
            what,
        };
        if let Some(path) = self.device() {
            if !device_there(path) {
                return Err(InterfaceError::DeviceMissing {
                    interface: self.kind(),
                    path: path.display().to_string(),
                });
            }
        }
        match self {
            Self::RNode(r) => {
                if !(7..=12).contains(&r.sf) {
                    return Err(bad(format!("spreading factor {} is not 7 to 12", r.sf)));
                }
                if !(5..=8).contains(&r.cr) {
                    return Err(bad(format!("coding rate {} is not 5 to 8", r.cr)));
                }
                if !(r.freq_mhz.is_finite() && r.freq_mhz > 0.0) || r.bw_khz == 0 {
                    return Err(bad("frequency and bandwidth must be positive".to_owned()));
                }
                for (name, p) in [
                    ("short", r.airtime_limit_short_pct),
                    ("long", r.airtime_limit_long_pct),
                ] {
                    if p.is_some_and(|p| !(0.0..=100.0).contains(&p)) {
                        return Err(bad(format!("{name} airtime limit is not 0 to 100 percent")));
                    }
                }
            }
            Self::Serial(l) | Self::Kiss { line: l, .. } => check_line(l, &bad)?,
            Self::Ax25Kiss {
                line,
                callsign,
                ssid,
                ..
            } => {
                check_line(line, &bad)?;
                if !(3..=6).contains(&callsign.len()) {
                    return Err(bad("callsign is not 3 to 6 characters".to_owned()));
                }
                if *ssid > 15 {
                    return Err(bad("ssid is not 0 to 15".to_owned()));
                }
            }
            Self::Pipe { command, .. } if command.trim().is_empty() => {
                return Err(bad("the command is empty".to_owned()));
            }
            Self::Local { instance_name, .. } if instance_name.is_empty() => {
                return Err(bad("the instance name is empty".to_owned()));
            }
            Self::WebSocketClient { url, .. } => {
                ws_host(url).map_err(|e| bad(e.to_owned()))?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Add this interface to the builder.
    pub(super) fn apply(
        &self,
        mut b: ReticulumNodeBuilder,
        shared: &mut Shared,
    ) -> Result<ReticulumNodeBuilder, InterfaceError> {
        Ok(match self {
            Self::TcpServer {
                listen,
                transit,
                ifac,
                max_per_source,
            } => tcp_server(b, *listen, *transit, ifac.as_ref(), *max_per_source),
            Self::TcpClient {
                target,
                transit,
                ifac,
            } => tcp_client(b, *target, *transit, ifac.as_ref()),
            Self::WebSocketServer {
                listen,
                transit,
                ifac,
                max_per_source,
            } => listen_ws(b, *listen, *transit, ifac.as_ref(), *max_per_source),
            Self::WebSocketClient { url, transit, ifac } => {
                b.add_interface_config(ws_client(url, *transit, ifac.as_ref()))
            }
            Self::Udp { listen, forward } => b.add_udp_interface(*listen, *forward),
            Self::Auto(a) => b.add_auto_interface_with_config(auto(a)),
            Self::Local {
                is_server,
                instance_name,
            } => {
                // Leviculum errors if one node both serves and connects.
                let slot = if *is_server {
                    &mut shared.serve
                } else {
                    &mut shared.connect
                };
                *slot = Some(instance_name.clone());
                if shared.serve.is_some() && shared.connect.is_some() {
                    return Err(InterfaceError::Conflict(
                        "a node cannot both serve and connect a local instance",
                    ));
                }
                if *is_server {
                    b.share_instance(true).instance_name(instance_name.clone())
                } else {
                    b.connect_to_shared_instance(instance_name.clone())
                }
            }
            Self::RNode(r) => b.add_interface_config(rnode(r)),
            Self::Serial(l) => b.add_serial_interface(
                l.port.display().to_string(),
                l.speed,
                l.databits,
                l.parity.clone(),
                l.stopbits,
            ),
            Self::Kiss { line, flow_control } => b.add_kiss_interface(
                line.port.display().to_string(),
                line.speed,
                line.databits,
                line.parity.clone(),
                line.stopbits,
                *flow_control,
            ),
            Self::Ax25Kiss {
                line,
                callsign,
                ssid,
                flow_control,
            } => b.add_ax25_kiss_interface(
                line.port.display().to_string(),
                callsign.clone(),
                *ssid,
                line.speed,
                line.databits,
                line.parity.clone(),
                line.stopbits,
                *flow_control,
            ),
            Self::Pipe {
                command,
                respawn_delay_secs,
            } => b.add_pipe_interface(command.clone(), *respawn_delay_secs),
            Self::I2p { peers, connectable } => {
                b = b.add_interface_config(Lev {
                    interface_type: "I2PInterface".to_owned(),
                    name: "I2P".to_owned(),
                    peers: (!peers.is_empty()).then(|| peers.clone()),
                    connectable: Some(*connectable),
                    ..Default::default()
                });
                b
            }
        })
    }
}

fn check_line(
    l: &SerialLine,
    bad: &impl Fn(String) -> InterfaceError,
) -> Result<(), InterfaceError> {
    if l.speed == 0 {
        return Err(bad("the baud rate is zero".to_owned()));
    }
    if !(5..=8).contains(&l.databits) {
        return Err(bad("data bits are not 5 to 8".to_owned()));
    }
    if !matches!(l.parity.as_str(), "N" | "E" | "O") {
        return Err(bad("parity is not N, E or O".to_owned()));
    }
    if !(1..=2).contains(&l.stopbits) {
        return Err(bad("stop bits are not 1 or 2".to_owned()));
    }
    Ok(())
}

/// The host of a WebSocket URL, as leviculum reads one. The error names what is
/// wrong and never the URL: it may reach a log.
fn ws_host(url: &str) -> Result<&str, &'static str> {
    let url = url.trim();
    let rest = url
        .strip_prefix("wss://")
        .or_else(|| url.strip_prefix("ws://"))
        .ok_or("the URL is not ws:// or wss://")?;
    let authority = rest.split(['/', '?']).next().unwrap_or(rest);
    if authority.contains('@') {
        return Err("the URL carries credentials");
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (host, tail) = v6
            .split_once(']')
            .ok_or("the IPv6 host is missing its ']'")?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("the host in brackets is not an IPv6 address");
        }
        match tail.strip_prefix(':') {
            Some(p) => (host, Some(p)),
            None if tail.is_empty() => (host, None),
            None => return Err("there is something between the host and the port"),
        }
    } else {
        match authority.rsplit_once(':') {
            Some((h, _)) if h.contains(':') => {
                return Err("an IPv6 host is written in brackets");
            }
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return Err("the URL has no host");
    }
    if port.is_some_and(|p| p.parse::<u16>().map_or(true, |p| p == 0)) {
        return Err("the port is not 1 to 65535");
    }
    Ok(host)
}

/// Whether a host is on the local network as written: a LAN address, or a
/// multicast-DNS name.
fn on_lan(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().map_or_else(
        |_| {
            let name = host.trim_end_matches('.');
            name.len() > 6 && name[name.len() - 6..].eq_ignore_ascii_case(".local")
        },
        super::consent::is_lan,
    )
}

/// Add a WebSocket server, or leave it out with a warning when its address
/// cannot be bound.
fn listen_ws(
    b: ReticulumNodeBuilder,
    listen: SocketAddr,
    transit: Option<bool>,
    ifac: Option<&IfacConfig>,
    max_per_source: Option<usize>,
) -> ReticulumNodeBuilder {
    match std::net::TcpListener::bind(listen) {
        Ok(bound) => {
            b.add_interface_config(ws_server(bound, listen, transit, ifac, max_per_source))
        }
        Err(e) => {
            tracing::warn!(
                reason = ?e.kind(),
                port = listen.port(),
                "a WebSocket listener could not bind: the node starts without it"
            );
            b
        }
    }
}

/// The listener is bound already, so the port is held from here on.
fn ws_server(
    bound: std::net::TcpListener,
    asked: SocketAddr,
    transit: Option<bool>,
    ifac: Option<&IfacConfig>,
    max_per_source: Option<usize>,
) -> Lev {
    Lev {
        interface_type: "WebSocketServerInterface".to_owned(),
        name: "WebSocket Server".to_owned(),
        listen_ip: Some(asked.ip().to_string()),
        listen_port: Some(bound.local_addr().map_or(asked.port(), |a| a.port())),
        prebound_tcp_listener: Some(std::sync::Arc::new(std::sync::Mutex::new(Some(bound)))),
        transit,
        networkname: ifac.and_then(|i| i.networkname.clone()),
        passphrase: ifac.map(|i| i.passphrase.clone()),
        ifac_size: ifac.map(|i| i.ifac_size),
        max_connections_per_source: max_per_source,
        ..Default::default()
    }
}

fn ws_client(url: &str, transit: Option<bool>, ifac: Option<&IfacConfig>) -> Lev {
    Lev {
        interface_type: "WebSocketClientInterface".to_owned(),
        name: "WebSocket Client".to_owned(),
        websocket_url: Some(url.trim().to_owned()),
        transit,
        networkname: ifac.and_then(|i| i.networkname.clone()),
        passphrase: ifac.map(|i| i.passphrase.clone()),
        ifac_size: ifac.map(|i| i.ifac_size),
        ..Default::default()
    }
}

fn auto(a: &AutoConfig) -> leviculum_std::interfaces::auto_interface::AutoInterfaceConfig {
    use leviculum_std::interfaces::auto_interface::AutoInterfaceConfig as LevAuto;
    let mut lev = LevAuto::default();
    if let Some(g) = &a.group_id {
        lev.group_id = g.as_bytes().to_vec();
    }
    if let Some(s) = &a.discovery_scope {
        lev.discovery_scope.clone_from(s);
    }
    if let Some(p) = a.discovery_port {
        lev.discovery_port = p;
    }
    if let Some(p) = a.data_port {
        lev.data_port = p;
    }
    lev.allowed_devices.clone_from(&a.devices);
    lev.ignored_devices.clone_from(&a.ignored_devices);
    if let Some(l) = a.multicast_loopback {
        lev.multicast_loopback = l;
    }
    lev
}

fn rnode(r: &RNodeConfig) -> Lev {
    // Whole Hz: the config is in MHz and kHz as the released line had it.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let frequency = (r.freq_mhz * 1_000_000.0).round() as u64;
    #[allow(clippy::cast_possible_truncation)]
    let tx_power = r.txpower_dbm.clamp(i32::from(i8::MIN), i32::from(i8::MAX)) as i8;
    Lev {
        interface_type: "RNodeInterface".to_owned(),
        name: "RNode".to_owned(),
        port: Some(r.device_path.display().to_string()),
        frequency: Some(frequency),
        bandwidth: Some(r.bw_khz.saturating_mul(1_000)),
        spreading_factor: Some(r.sf),
        coding_rate: Some(r.cr),
        tx_power: Some(tx_power),
        speed: r.baud_rate,
        airtime_limit_short: r.airtime_limit_short_pct,
        airtime_limit_long: r.airtime_limit_long_pct,
        ..Default::default()
    }
}

/// Most connections one source may hold on a TCP or WebSocket server whose
/// config names no number: the node's builder is told it once. leviculum's
/// own is 16, which an office behind one address reaches with its sixteenth
/// device. A connection costs a socket and its buffers; the key work comes
/// with a link request, and those have a limit of their own
/// ([`super::RequestLimits`]). A server's total stays leviculum's 4,096, so
/// one source can hold a sixteenth of it.
pub const SERVER_MAX_PER_SOURCE: usize = 256;

/// A TCP server by leviculum's own helpers, which have its defaults. Two
/// things they cannot say, and those are said in whole: a member-only port
/// that never relays, and a limit for one source that is this server's own.
fn tcp_server(
    b: ReticulumNodeBuilder,
    addr: SocketAddr,
    transit: Option<bool>,
    ifac: Option<&IfacConfig>,
    max_per_source: Option<usize>,
) -> ReticulumNodeBuilder {
    match (ifac, transit == Some(false), max_per_source) {
        (None, false, None) => b.add_tcp_server(addr),
        (None, true, None) => b.add_tcp_server_no_transit(addr),
        (Some(i), false, None) => {
            b.add_tcp_server_ifac(addr, i.networkname.as_deref(), &i.passphrase, i.ifac_size)
        }
        (ifac, no_transit, max_per_source) => b.add_interface_config(Lev {
            interface_type: "TCPServerInterface".to_owned(),
            name: "TCP Server".to_owned(),
            listen_ip: Some(addr.ip().to_string()),
            listen_port: Some(addr.port()),
            // Only ever said to turn it off: leviculum relays by default.
            transit: no_transit.then_some(false),
            networkname: ifac.and_then(|i| i.networkname.clone()),
            passphrase: ifac.map(|i| i.passphrase.clone()),
            ifac_size: ifac.map(|i| i.ifac_size),
            max_connections_per_source: max_per_source,
            ..Default::default()
        }),
    }
}

fn tcp_client(
    b: ReticulumNodeBuilder,
    addr: SocketAddr,
    transit: Option<bool>,
    ifac: Option<&IfacConfig>,
) -> ReticulumNodeBuilder {
    match (ifac, transit == Some(false)) {
        (i, true) => b.add_interface_config(Lev {
            interface_type: "TCPClientInterface".to_owned(),
            name: "TCP Client".to_owned(),
            target_host: Some(addr.ip().to_string()),
            target_port: Some(addr.port()),
            transit: Some(false),
            networkname: i.and_then(|i| i.networkname.clone()),
            passphrase: i.map(|i| i.passphrase.clone()),
            ifac_size: i.map(|i| i.ifac_size),
            ..Default::default()
        }),
        (Some(i), false) => {
            b.add_tcp_client_ifac(addr, i.networkname.as_deref(), &i.passphrase, i.ifac_size)
        }
        (None, false) => b.add_tcp_client(addr),
    }
}
