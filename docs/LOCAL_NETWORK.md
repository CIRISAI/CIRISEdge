# Local-network consent

**The invariant is consent.** Every way a node reaches the local network is the user's own
choice. Edge keeps that with one host switch.

**For hosts:** set `RnsConfig::local_network` from the user's choice, and nothing else. That
choice is a yes to router port mapping, or a LAN discovery the user started (for example,
scanning for a local service). Edge refuses every local-network feature without it. The node
does not build, and the error names the feature, so a host can never believe a feature is on
when it is not:

| asked for | without `local_network` |
|---|---|
| `RnsConfig::port_mapping = true` | `InterfaceError::NoLocalNetworkConsent { feature: "port_mapping" }` |
| `InterfaceConfig::Auto(..)` (IPv6 multicast discovery) | `... { feature: "auto" }` |
| `InterfaceConfig::Udp` whose `forward` is the limited broadcast, a multicast group, or an IPv4 `.255` address | `... { feature: "udp_broadcast" }` |

The message is `local network: <feature> needs the user's consent (RnsConfig::local_network is
false)`, and the telemetry token is `link_interface_no_local_network_consent`.

`port_mapping` does not imply consent. It needs both switches. `local_network` is the single
record of the user's yes, so a host that sets `port_mapping` from a stale default or a copied
config fails loudly at build. It never maps silently. Turning mapping on means the host sets
both from the same answer.

**Read it back:** `RnsLink::local_network() -> LocalNetworkGauges` returns these fields. It
holds no address.
- `consent`
- `port_mapping` (on for the running node)
- `auto` (AutoInterfaces running)
- `broadcast` (broadcast or multicast UDP interfaces)

**Not gated:**
- Unicast interfaces the host named (TCP, UDP to one peer, serial, radio, a local instance).
- Direct links between accepted contacts, including a punch to a same-router LAN address
  (leviculum host candidates). Accepting the contact was the consent.

On iOS, a unicast interface the host points at a private LAN address can still raise the
local-network prompt. Configure one only from a user's choice too.
