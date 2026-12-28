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
(`ReticulumNodeBuilder::port_mapping`), so neither leviculum's own default,
which is on, nor a leviculum config file can turn it on without the host.

**The rule: no port is opened on a user's router without that user's yes.**
Every other NAT technique (punching, IPv6, prediction, asking observers what
this node's NAT looks like) changes nothing on the router and is on by default.

To change it on a running node, for a switch in the settings:

```rust
link.set_port_mapping(true, LocalNetworkConsent::Given {
    reason: ConsentReason::PortMappingOptIn,
}).await?;
link.set_port_mapping(false, LocalNetworkConsent::NotGiven).await?;
```

It holds at once, both ways, and across suspend and resume. Off deletes every
port this node opened. On without consent is refused and asks no router. The
next build reads the config again, so store the answer too.

### What it does when on

- It asks the default gateway to forward these ports: each TCP and WebSocket
  server port in `listen`, `listen_ws` and `interfaces` (not loopback-bound
  ones), and the UDP port of the direct-link facilitator, if this node serves
  one.
- With `RnsConfig::direct` set it also asks for one port per direct link, for
  as long as that link lives. The peer then dials straight in where a punch
  fails and the link would stay on the relay. This is the part that matters
  for a node with no listener. The port is asked for while the facilitator is
  probed, so it adds no wait. It tries PCP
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

`RnsLink::direct_links()` says what this did for direct links: how attempts
ended by this node's NAT class, and, for the router, ports asked for, granted
and refused, and paths that came in through one. Counts and classes only.

## What the host shows the user

Turning this on opens ports on the user's own router to their device, for
as long as the node runs. Offer it as a switch, off until the user turns it
on, that says what it opens and who can then reach the device. Suggested copy:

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

- **Phones (leviculum#125).** On iOS the gateway cannot be found, so PCP and
  NAT-PMP have nobody to ask, and UPnP needs Apple's multicast entitlement:
  without it the switch does nothing there. On Android 10 and later only UPnP
  works, while the app holds a multicast lock.
- A router can grant a mapping and still drop inbound traffic. `mapped` is
  not `verified`.
- Some IDS and router firmware log PCP, NAT-PMP or SSDP traffic.
