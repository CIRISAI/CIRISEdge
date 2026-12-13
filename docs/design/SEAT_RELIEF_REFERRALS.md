# Seat relief: referrals and two-source revocation checks

CIRISEdge#1108, part one, built to CC rc24 at `c04f7bf8`: 5.4.3 (referrals)
and 5.2 *Two sources for revocations*. Claims: `CLM-referral-order-not-self-report`
and `CLM-revocation-two-sources`; the witnesses carry those names. Custody
order, ranking, fetch order and pull-through are out of scope.

## Self-reports and freshness

A node reports slots (`CSHC`: free slots, unsolicited inbound dials in the
last hour) only while it offers relay, so the report is its relay offer. A
phone's host offers only while it charges on unmetered Wi-Fi. It now also
resends every 300 s, two reports per 600 s window, 8 bytes each in a cell.

The seat keeps each peer's last report in memory only (`relief::SlotTable`,
at most 4,096 peers, about 1 MiB). A report costs `O(log n)` and no store
write; at 1M nodes with 30% offering, that is about 1,000 reports/s at one
seat. A full table refuses a newcomer unless the oldest report is stale, so
new identities cannot push out live reports (`mesh_relief_slot_table_full`).
A report older than 600 s, or of zero free slots, makes no node eligible.

## Eligibility

1. **Announced.** `StorePort::relay_candidates` (persist 62.12.0, paged in kid
   order) lists every node whose route is in force (Kernel `route::in_force`),
   phones and serve seats included. Kind, device class, owner and the opt-out
   marker are information only. Until then the seam answers `Unavailable` and
   only the roster's serve seats are candidates.
2. **A fresh relay offer** with at least one free slot.
3. **Not anonymous.** An anonymous identity relays nothing (CC 5.4.6); its
   report is refused if the store lists it (`mesh_relief_slot_report_anonymous`).
4. Neither the asker nor this node, with a usable route in the store.

## Order

The referrer orders the eligible set by `SHA-256(seed || node)`, its own seed
drawn at start, and names nodes in turn from a cursor. No self-report and no
shared `capacity:` record orders it.

## Wire

`CSRI` is a referral by reference, at most 1,554 bytes:

```
"CSRI" | 0x01 | count u8 (0..=3)
per entry: free_slots u8 | inbound_dials u16 | n u8 (1..=8)
           | n * (row_id[32] | statement_id[32])
```

The asker wants the ids it lacks from the referring peer's session, as class
0 rows, and checks each against its own trust root.

- **Request plane.** A `Busy` to an attributed peer carries `CSRI` as its
  payload; old askers ignore it. `Refused(name)` stays bare.
- **Replication and a shaping `off`.** The `Miss` (or `off`) is unchanged.
  After it comes `Response { REFERRAL_ID, Busy, CSRI }`. A v47.4.1 peer
  delivers it like any response and its request table answers no waiter with
  it; nothing is refused or closed (witnessed against the v47.4.1 frame path).
- **Shaping `CSHR`: receiver now, sender next release.** A v47.4.1 dialler
  closes the link on a `CSHR` (unknown magic). This release decodes and keeps
  a `CSHR`, closing nothing, and sends none. A shaped-only refusal closes the
  link at once, so it stays bare (`mesh_shape_referral_bare`) until the sender
  ships, once enough peers receive.

An asker gets one referral per 600 s on the request plane; every shed pull
carries one.

## When a node sheds

Any request-plane `Busy` may refer. Replication refuses only under the relief
lever `relief.shed_pulls`: a lease the host pulls (`MeshHandle::pull_shed_pulls`),
at most 5 min, walking back to off when not renewed, off at start. While it
holds, a class 2 `Want` from a non-seat peer gets `Miss` and a referral.
Classes 0 and 1 are always served. The lever sheds only while a referral can
name a node; with none it serves. If the store then finds no usable route,
that asker is served for the window (`mesh_relief_shed_unreferred`).
`load_levers` now says this lever refuses, but never without a referral.

## Revocations from two sources

Every `revocation_check_interval_ms` (default 15 min, `MeshConfig.relief`; 0
is off) `relief::RevocationCheck` picks a reachable serve seat and a peer, or
two peers when no seat is reachable, the peer changing each check. One source
only counts `mesh_revocation_check_one_source`.

Each source gets a `REVOCATION_IDS` request, paged (192 ids, 32 pages), served
from `StorePort::revocations_since`. The asker wants the ids it lacks; the
store checks each snapshot's one signer and `seq`/`refs.prev` chain (CC
2.6.1.11). An old peer's `Refused` is counted and the check goes on.

## Supply (informative)

At least one eligible slot in three must be a home's or a server's (every
class but a phone). `MeshHandle::relief_supply_milli` reads the share;
`mesh_relief_supply_short` counts picks under 333.

## Counters

The `mesh_relief_`, `mesh_shape_referral_` and `mesh_revocation_` counters are
in `docs/TELEMETRY.md`.
