# WebSocket interfaces (for host developers)

A node that can open no raw socket, such as a browser page or a WASM host, reaches the mesh over
WebSocket. The transport is leviculum's (leviculum#109, from 0.35). Links, the seal, replication and
direct links run over it as they do over TCP.

## Quick start

```rust
// A node others connect to.
config.listen_ws = vec!["127.0.0.1:4244".parse()?];
// A node that dials one.
config.bootstrap_ws = vec!["wss://mesh.example.org/reticulum".to_owned()];
```

Both lists are **empty by default**: a node listens for WebSocket peers, or dials one, only where
its host says. Nothing listens on a phone or a laptop unless the host fills `listen_ws` there.

## Listening

- The listener speaks plain `ws://`. A page served over HTTPS may only open `wss://`, so put a proxy
  that terminates TLS (nginx, Caddy) in front and bind the listener to loopback.
- `RnsLink::websocket_listen_addrs()` says what is bound, port 0 read as the port the system gave.
- **A port that is taken leaves that listener out**, with a warning, and the node starts without it.
- One source (an IPv4 address or an IPv6 /64) may hold 256 connections, as on a TCP server
  (`SERVER_MAX_PER_SOURCE`; it was 16 up to 47.10). An address that floods a server is blocked by
  leviculum for a time. Behind a proxy on another machine every peer has the proxy's address, so lift
  the limit there and set one in the proxy; with no limit, no address is blocked for what comes through
  this listener either. A proxy on the same machine is never blocked. It is on the interface:

```rust
config.interfaces.push(InterfaceConfig::WebSocketServer {
    listen: "127.0.0.1:4244".parse()?,
    transit: None,
    ifac: None,
    max_per_source: Some(0), // no limit
});
```

- A source also has a number of link requests answered in ten seconds (`RnsConfig::link_requests`,
  64 by default). A proxy on the same machine needs no change: a loopback address is counted by
  connection. Behind a proxy on another machine every peer has the proxy's address, so set
  `per_source` to `0` there and limit the clients in the proxy.
- With router port mapping on (docs/PORT_MAPPING.md: only on the user's yes), a listener that is not
  on loopback is mapped like the TCP one.

## Dialling

- `ws://host[:port][/path]` or `wss://...`; the port is 80 or 443 and the path `/` when left out, and
  an IPv6 host is in brackets. `wss://` checks the certificate against the built-in public roots.
- A URL that cannot be used is `InterfaceError::Invalid` before anything is built. The message says
  what is wrong and never repeats the URL.
- A URL that names a LAN address or a `.local` host needs local-network consent, like a TCP peer
  there (docs/LOCAL_NETWORK.md). Another name is not looked up first, so one that resolves to a LAN
  address is not seen.
- The connection is dialled again when it ends, with the TCP client's waits.

## The wire

The subprotocol `rns.raw` (the default) carries one Reticulum packet in one binary message.
`rns.hdlc` carries the framed byte stream. The client asks, the server serves either.

## Not there yet

- A WebSocket driver for a node that itself runs as WASM. These interfaces are native: they let such
  a node connect once it has a driver of its own.
- Contact codes that carry a `ws://` hint.
