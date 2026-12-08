# Punch port mapping (NAT gap 1)

Edge's direct links are punched by leviculum. Many home routers have an
endpoint-dependent or strictly filtering NAT, which a plain punch cannot get
through. Most of those routers will open a port if asked over PCP
(RFC 6887), NAT-PMP (RFC 6886) or UPnP-IGD. Punch port mapping asks for one.

Port mapping lives in leviculum (`leviculum_std::port_mapping`). Edge only
passes the host's switch through and reports the counts.

## The switch

`RnsDirectConfig::punch_port_mapping: bool`. Default `false`.

```rust
let mut direct = RnsDirectConfig::default();
direct.facilitator = Some(facilitator);
direct.punch_port_mapping = user_said_yes; // false unless the user agreed
config.direct = Some(direct);
```

It reaches `leviculum_std::direct_link::DirectLinkSettings::punch_port_mapping`.
A leviculum config file can also set `[reticulum] punch_port_mapping = yes`.
The switch is read when the node starts. To change it, restart the layer.

### What it does when on

For each punch, while the session socket probes the facilitator:

1. leviculum asks the default gateway to forward one external UDP port to
   that socket. It tries PCP first, then NAT-PMP, then UPnP-IGD. On a
   network, it remembers which method worked and which stayed silent, so
   later punches cost one round trip to the router, or nothing.
2. If the router answers within 2 s of the probe's start, the external
   address goes to the peer in the proposal or the answer (wire key `"m"`).
   It travels inside the encrypted link, only to the peer the punch is for,
   like the reflexive address does today.
3. The peer punches that address first, beside the usual ones.
4. Connection reversal (RFC 5128 §3.2). The reachable end listens: for
   `max(600 ms, 2 x relay RTT)`, capped at 3 s, it sends only to sources it
   heard from. The other end dials it. If both are reachable, the initiator
   dials. If nothing is heard in the hold, the listener punches as usual,
   so a mapping that the router accepted but never honours costs at most
   the hold.
5. The mapping is renewed at half its lease (20 minutes) for as long as the
   punch, and then the punched path, uses the socket. It is deleted when
   the session fails, when the path closes, and on a clean shutdown. A
   crash's leftover UPnP entries are deleted the next time the gateway is
   found. They are found by a hashed tag in the description, which never
   holds the identity.

A node with the switch on and no NAT counts as reachable at its own address.

### What it does when off

Nothing is sent to the router. A peer that mapped is still dialled at its
mapped address, so one side opting in helps the pair. Every build sends
`"w"` (reversal understood), so a mapped peer can listen first. A peer on
an older build sends neither `"m"` nor `"w"`, and both ends punch as before.

## What the host must ask the user

Turning this on opens a port on the user's own router to their device. The
port stays open while a direct link is up. Ask before turning it on, and say
so plainly. Suggested copy:

> **Faster direct connections**
> Let CIRIS ask your home router to open a temporary port, so people you
> have accepted as contacts can connect to this device directly instead of
> through a relay. Only accepted contacts are given the address. The port
> closes when the connection ends. Your router must allow UPnP, NAT-PMP or
> PCP; if it does not, nothing changes.
> [Allow] [Not now]

Rules for the host:

- Default off. Never turn it on without the user's yes, and offer the same
  setting to turn it off.
- Do not turn it on for an anonymous identity. Edge never proposes for one
  (rule D1), and the switch adds nothing there.
- Network and VPN apps on the device may block it. That is fine; the
  counters say so.

## The counters

`RnsLink::punch_port_mapping() -> PunchPortMapGauges`. Counts and classes
only, never an address or a port. `enabled` and `held` are gauges. The rest
count from the start of the layer.

| field | meaning |
|---|---|
| `enabled` | the switch is on for the running node |
| `held` | router mappings held now |
| `attempts` | session sockets this node asked to map |
| `mapped_pcp`, `mapped_nat_pmp`, `mapped_upnp` | mappings granted, by method |
| `no_gateway` | no gateway answered any method |
| `refused` | a gateway answered and refused |
| `cgnat` | the router is behind another NAT; its mapping was deleted unused (and the network is not asked again for 6 h) |
| `late` | the router answered after the punch had to go on without it |
| `renewed` | leases renewed |
| `lost` | held mappings lost (a renewal failed past the lease, or the network changed) |
| `removed` | mappings deleted from the router |
| `remove_failed` | deletes that failed (the lease lapses within 20 minutes) |
| `reclaimed_stale` | a crash's leftover entries deleted |
| `advertised` | proposals and answers that carried this node's reachable address |
| `peer_reachable` | punches toward a peer that sent one |
| `reversal_dial` / `reversal_listen` | punches that dialled, or listened first |
| `path_on_reachable` | punches whose path settled on the peer's reachable address |
| `reversal_heard_in_hold` | listening punches that heard the dial inside the hold |

Per attempt, `LinkEvent::DirectUp` / `DirectFailed` carry
`PunchStats::path_on_reachable` and `PunchStats::reversal_heard_in_hold`.
The direct wire counts `direct_wire_up_on_reachable` and
`direct_wire_reversal_heard_in_hold`.

How to read them: `mapped_* / attempts` is the share of this node's
networks whose router maps. `path_on_reachable` against all direct ups is
how much the mapping won. `cgnat + no_gateway` is where it cannot help
(carrier NAT, no UPnP/PMP/PCP).

## Limits

- IPv4 only. IPv6 candidates are already punched directly; PCP IPv6
  pinholes are not used.
- The gateway is read from the routing table. On Android 10 and later and
  on iOS, apps may not be able to read it. PCP and NAT-PMP are then skipped,
  and UPnP needs multicast (on Android, a multicast lock).
- Double NAT and carrier NAT are detected from the router's external
  address and reported as `cgnat`. Upstream PCP is not attempted.
- A router can accept a mapping and still drop inbound traffic. The
  listener's hold bounds the cost.
