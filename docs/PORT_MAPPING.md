# Router port mapping (NAT gap 1)

Leviculum can ask the home router to forward this node's ports, so peers
can reach it directly instead of through a relay. Port mapping lives in
leviculum (`leviculum_std::port_mapping`, leviculum#101). Edge passes the
host's switch through and reports the state.

## The switch

`RnsConfig::port_mapping: bool`. Default `false`.

```rust
let mut config = RnsConfig::new(identity, app_name, aspects);
if user_said_yes {
    config = config
        .with_local_network_consent(ConsentReason::PortMappingOptIn) // docs/LOCAL_NETWORK.md
        .with_port_mapping(true);
}
```

`port_mapping` needs local-network consent. If it is on without consent, the node does not
build: `InterfaceError::NoLocalNetworkConsent { feature: "port_mapping" }`, "port mapping needs
local-network consent: ...". See docs/LOCAL_NETWORK.md.

Edge always hands this value to leviculum's builder
(`ReticulumNodeBuilder::enable_port_mapping`), so a leviculum config file
cannot turn it on without the host. It is read when the layer is built; to
change it, rebuild the layer.

### What it does when on

- It asks the default gateway to forward these ports: each TCP server port
  in `listen` and `interfaces` (not loopback-bound ones), and the UDP port of
  the direct-link facilitator, if this node serves one. It tries PCP
  (RFC 6887), then NAT-PMP (RFC 6886), then UPnP-IGD.
- It runs in the background, and building the node never waits for a
  gateway.
- Mappings are renewed at half their lease (two hours by default). They are
  asked for again when the gateway changes, and deleted on a clean stop
  (bounded). A crash's leftover UPnP entries are deleted at the next start.
  They are found by a hashed tag in the description, never by the identity.
- If the router's own external address is private or carrier-grade (double
  NAT, mobile data), the mapping is deleted and reported as `cgnat`.
- At info level it logs the protocol, port and method, never the external
  address. The address is logged at debug only.

Session (punch) sockets are not mapped. That follow-up is leviculum#112
item 3, with a built branch, `feat/gap1-punch-portmap`. A phone usually
has no listener, so on a phone this switch maps nothing until that lands.
It matters for a home node that listens or serves a facilitator.

## What the host must ask the user (first run)

Turning this on opens ports on the user's own router to their device, for
as long as the node runs. Ask once, on first run, before turning it on, and
offer the same setting later to turn it off. Suggested copy:

> **Let others reach this device directly?**
> CIRIS can ask your home router to open a port to this device, so your
> contacts and your other devices connect straight to it instead of through
> a relay. The port closes when CIRIS stops. Your router must allow UPnP,
> NAT-PMP or PCP; if it does not, nothing changes. You can turn this off
> any time in Settings.
> [Allow] [Not now]

The default answer is "Not now", which means off.

## The gauges

`RnsLink::port_mapping() -> PortMappingGauges` is a snapshot of
leviculum's `ReachabilityReport`, reduced to states and counts. It holds no
address and no port.

| field | meaning |
|---|---|
| `enabled` | port mapping is on for the running node |
| `reachability` | `verified`, `mapped`, `global_ipv6` or `unlikely` (leviculum's honest summary; it also reads the host's global IPv6 addresses, so it can be `global_ipv6` while mapping is off) |
| `cgnat_detected` | the router sits behind another NAT; mapping cannot help |
| `ports` | ports asked for |
| `held` | entries the router holds now (`Mapped` or `Renewing`) |
| `held_pcp`, `held_nat_pmp`, `held_upnp` | held entries, by method |
| `renewing` | held entries whose renewal is failing, still inside the lease |
| `pending` | still being asked for |
| `failed` | refused or lapsed |
| `no_gateway` | no gateway answered |
| `cgnat` | deleted because of carrier or double NAT |
| `removed` | deleted on stop or switch-off |
| `remove_failed` | the delete failed (the lease lapses on its own) |

How to read them: with `enabled` and `held > 0`, the router maps. With
`no_gateway` or `cgnat`, the network cannot help. `reachability` is
`mapped` until a host check proves it `verified`
(`ReticulumNode::record_reachability_check`, not yet wired in edge).

## Limits

- On Android 10+ and iOS, apps may not be able to read the routing table.
  PCP and NAT-PMP then find no gateway. UPnP needs multicast (a multicast
  lock on Android, the multicast entitlement on iOS).
- A router can grant a mapping and still drop inbound traffic. `mapped` is
  not `verified`.
- Some IDS and router firmware log PCP, NAT-PMP or SSDP traffic.
