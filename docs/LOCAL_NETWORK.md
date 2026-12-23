# Local-network consent (for host developers)

## Quick start

```rust
use ciris_edge::mesh::rns::{ConsentReason, RnsConfig};
let mut config = RnsConfig::new(identity, "ciris", &["node"]); // consent: NotGiven
if user_said_yes_to_port_mapping {
    config = config.with_local_network_consent(ConsentReason::PortMappingOptIn).with_port_mapping(true);
}
let link = RnsLink::new(config).await?; // refuses local-network features without consent
let lan = link.local_network();         // LocalNetworkGauges: consent, port_mapping, auto, broadcast, lan_peers
```

Set consent from the user's answer and nothing else. Edge refuses every local-network feature
without it.

## The rule

**The invariant is consent.** A node touches the local network only because the user chose to:
they opted into router port mapping (`ConsentReason::PortMappingOptIn`), the operator installed
it as a server (`ConsentReason::ServerInstall`, never on a person's own device), or they started a
local discovery (`ConsentReason::UserStartedDiscovery`), such as scanning for a local service.
The host records that choice in `RnsConfig::local_network: LocalNetworkConsent`, which is
`NotGiven` by default. On iOS this is also what keeps the system's local-network prompt from
appearing before the user asked for anything local (CIRISAgent#1429).

## What it gates

Without consent, `RnsLink::new` returns
`LinkError::Interface(InterfaceError::NoLocalNetworkConsent { feature })` and builds nothing, so
a host can never believe a feature is on when it is not.

| config asks for | `feature` | message starts |
|---|---|---|
| `port_mapping = true` / `with_port_mapping(true)` | `port_mapping` | `port mapping needs local-network consent` |
| `InterfaceConfig::Auto(..)` | `auto` | `an AutoInterface (LAN discovery) needs ...` |
| `InterfaceConfig::Udp` with `forward` at a broadcast (limited, or any IPv4 `.255`) or multicast address | `udp_broadcast` | `a UDP interface that broadcasts or multicasts needs ...` |
| `InterfaceConfig::TcpClient` (or `bootstrap`), `InterfaceConfig::WebSocketClient` (or `bootstrap_ws`) or `InterfaceConfig::Udp` aimed at a LAN address: RFC 1918, `169.254/16`, `fe80::/10`, `fc00::/7`; for WebSocket also a `.local` name | `lan_peer` | `an interface to a LAN address needs ...` |

Every message ends the same way, with what to do: `...: set RnsConfig::local_network from the
user's answer (RnsConfig::with_local_network_consent; see docs/LOCAL_NETWORK.md)`. The telemetry
token is `link_interface_no_local_network_consent`.

**The fix:** ask the user. On a yes, call `with_local_network_consent(reason)`. On a no, take
the feature out of the config. `InterfaceConfig::local_network_use()` tells you which feature an
interface needs before you build.

`port_mapping` does not imply consent; it needs both. Consent is recorded in one place, so a
`port_mapping` left on by a stale default or a copied config fails loudly at build. It never
maps silently.

## What it never gates

- Loopback, and public peers. Carrier-grade `100.64/10` is not a LAN address.
- Server sockets, serial lines, radios, pipes, I2P, a local instance.
- Direct links between accepted contacts, including a punch to a same-router LAN address
  (leviculum host candidates). Accepting the contact was the consent.

## Reading it back

`RnsLink::local_network() -> LocalNetworkGauges`. Booleans and counts only, never an address:

| field | meaning |
|---|---|
| `consent` | the `LocalNetworkConsent` recorded at build, with its reason |
| `port_mapping` | router port mapping is on (detail: `RnsLink::port_mapping()`, docs/PORT_MAPPING.md) |
| `auto` | AutoInterfaces running |
| `broadcast` | UDP interfaces sending to a broadcast or multicast address |
| `lan_peers` | configured interfaces aimed at a LAN address (contact direct links are not counted) |

The `.255` rule is conservative: edge cannot see the netmask, so a unicast peer at `.255` in a
wider subnet needs consent like a broadcast.
