# Seat relief: referrals and two-source revocation checks

CIRISEdge#1108, part one: CC 5.4.3 (rc24) and CC 5.2 *Two sources for
revocations*. Custody order, ranking, fetch order and pull-through are out of
scope.

## Self-reports and freshness

A relay-offering node sends `CSHC` (free slots, unsolicited inbound dials in
the last hour) on its shaped links, until now only on a change, so a steady
reporter went stale. It now also resends every 300 s: two reports per 600 s
window, 8 bytes each inside a cell.

The seat keeps each peer's last report and its arrival time
(`relief::SlotTable`, 4,096 peers, oldest evicted). A report older
than 600 s makes no node eligible (`SLOT_REPORT_FRESH_MS`), and neither does
a report of zero free slots.

## Eligibility

Eligible means all of:

1. It is a relay candidate. The store names candidates through the new seam
   `StorePort::relay_candidates`: node, kind (`Home` or `ServeSeat`) and
   device class (persist 62.12.0). An owned node is listed only under its
   owner's relay offer, an anonymous identity never. Until then the default
   answers `Unavailable` and only the roster's serve seats are candidates.
2. Its report is fresh and shows at least one free slot.
3. It is neither the asker nor this node.
4. The store holds a usable route for it.

A phone's host clears its own `relay_offering` unless it is charging on
unmetered Wi-Fi.

## Order

The referrer orders the eligible set by `SHA-256(seed || node)`, with a seed
of its own drawn once at start. It names nodes in turn from a cursor that
moves on after each referral. No self-report and no shared `capacity:` record
orders the list. The shaping book's ranking (most free first, seats last) is
replaced by this order.

## Wire

**Shaping plane: no `CSHR` on the wire yet.** No edge decodes `CSHR`. A
dialler that gets one on a link still negotiating reads it as a frame, finds
an unknown magic and closes the link. A non-shaped-only dialler would then
lose the unshaped link that `off` gives it. So the book's `BuildReferral`
(until now dropped, `mesh_shape_referral_skipped`) is carried out as `CSRI`
(below), sent as a frame once the `off` has released the link unshaped. A
shaped-only refusal closes the link at once, and its referral stays unsent
(`mesh_shape_referral_bare`) until diallers decode `CSHR`. That rollout is
the owner's call.

**Replication and request plane: no new frame, no version bump.** A `CSHR`
with hybrid rows inline runs to about 15 KiB per entry, over the 8 KiB payload
old decoders accept and too much for a shed peer. `CSRI` is the same entry by
reference:

```
"CSRI" | version 0x01 | count u8 (0..=3)
per entry: free_slots u8 | inbound_dials u16 | n u8 (1..=8)
           | n * (row_id[32] | statement_id[32])
```

`CSRI` is at most 1,554 bytes. The asker wants the ids it lacks from the refusing peer's session, as
PERSON_ROWS does: class 0 rows, which no lever sheds.

- **Request plane.** A `Busy` to an attributed peer carries `CSRI` as its
  payload, and old askers ignore a `Busy` payload. Only `Busy` refers, so no
  reason is given. `Refused(name)` stays bare.
- **Replication.** The reasonless `Miss` is unchanged. After it comes
  `Response { request_id: REFERRAL_ID, status: Busy, payload: CSRI }`, where
  `REFERRAL_ID` is a reserved constant. An old peer drops a response that
  answers none of its requests (`PendingRequests::on_response`). A new peer
  takes it as the refusing peer's referral.

A stranger gets silence; an asker, one referral per 600 s at most.

## When a node sheds

On the request plane, any `Busy` throttle may refer, at any tier. Replication
refuses only while the relief lever is on (`MeshConfig.relief.shed_pulls`, or
the host's `set_seat_relief`), and it is off by default. While it is on, a
`Want` for a class 2 row from a peer that is not a serve seat gets `Miss` plus
a referral. Classes 0 and 1 are always served. CC lets a seat shed every
pull; `load_levers` says a lever refuses nothing. The owner settles that.

## Revocations from two sources

`relief::RevocationCheck` is a pure core. Every
`revocation_check_interval_ms` (default 15 min, in `MeshConfig.relief`) it
picks two sources: a reachable serve seat and a peer, or two peers when no
seat is reachable. The peer changes from the last check whenever another is
available. A check with only one source counts
`mesh_revocation_check_one_source`.

Each source gets a `REVOCATION_IDS` request, paged like PERSON_ROWS. The answer
lists the ids and classes of the revocations and revocation snapshots the
source holds (`StorePort::revocation_ids`, a seam defaulting to
`Unavailable`). The asker wants the ids it lacks; the store checks each snapshot's one signer
and `seq`/`refs.prev` chain (CC 2.6.1.11). An old peer's `Refused` (no
handler) is counted and the next check asks another.

## Supply (informative)

At least one eligible slot in three must come from a home or a server. The
gauge `mesh_relief_supply_home_server_milli` is the share of free eligible
slots held by `Home` and `ServeSeat` candidates. `mesh_relief_supply_short`
counts each pick that finds it under 333.

## Counters

Every counter is named, under the `mesh_relief_`, `mesh_shape_referral_` and
`mesh_revocation_` prefixes, in `docs/TELEMETRY.md`.
