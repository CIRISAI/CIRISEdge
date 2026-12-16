**The cover bit (edge proposal for CC 5.4.6 item 3).**

The routing block's `flags` gain one bit:
`flags = FINAL 0x01 | MAILBOX 0x02 | FETCH 0x04 | COVER 0x08`; any other bit, or a non-zero reserved byte, is
refused, as now.

*The sender.* A cover packet is an ordinary route (item 8). Its sender sets `FINAL | COVER` in the last hop's
block and leaves `COVER` clear in every other block; `MAILBOX` and `FETCH` are never set with it. Its body is
the ordinary body with an empty payload, `0^16 ‖ len = 0x0000 ‖ 0-pad`, layered as any body. Every slot, the
body and every layer are formed as for a real packet, and the sealed block is the same 64 bytes, so no hop but
the exit can tell.

*The exit.* A packet whose block carries `FINAL | COVER` passes every check a final packet passes, in the same
order: the shaped link, the period, the replay tag (recorded), the body opened and its sixteen zero bytes
checked. It is then dropped: no store write, no answer, no forward, no mailbox. It is counted
`onion_cover_dropped`. A cover body that fails a check is refused under the token a real body would get.

*Any other hop.* `COVER` without `FINAL`, or with `MAILBOX` or `FETCH`, is refused `onion_cover_not_final`:
the packet is dropped and counted, its replay tag already recorded, and nothing is forwarded. A hop reads only
its own block, so this can only be a malformed sender's packet.

*Why in the block and not the body.* The block is sealed to each hop under that hop's `k_hdr`, so the exit
alone reads the bit, and it reads it before it opens the body. A marker in the body would need a body
format change, and only the exit opens the body anyway.

*Compatibility.* A relay built before the bit refuses `0x08` as malformed. Only an exit reads it, and no node
sends through the tier before the release that carries the bit, so no exit without it ever meets one.

Known answers: one cover packet through three hops (each hop's peeled block, the exit's drop), and the
refusal of `COVER` on a non-final block.
**Standing relay links (edge proposal for CC 5.4.6 items 4 and 7).**

*The epoch.* The relay-link epoch is the deal's period, `e = floor(unix / 3600)` on the global clock, whose
low 32 bits item 3 carries as `period`. Links follow the deal, because the layers are re-dealt each period.

*Which links.* For each adjacent pair of layers, `l = 1 → 2` and `l = 2 → 3`: `A` is layer `l` and `B` layer
`l + 1`, each in deal order (ascending `H(key_id ‖ period)`, the deal's own hash); `n = |A|`, `m = |B|`; `D` is
the out-degree.

```
s_l = SHA-256("ciris:onion:relay-link:v1" ‖ u8 l ‖ u64 e)
o_l = u64_be(s_l[0..8]) mod m
A[i] links to B[(o_l + i·D + k) mod m]   for k = 0 .. min(D, m) − 1
```

Every node holding the same rows computes the same graph, so a sender walks links it can compute and
nothing is dialled per route. Each relay of `A` has `min(D, m)` links forward. Each relay of `B` has
`⌊n·D/m⌋` or `⌈n·D/m⌉` links back. The round-robin deal keeps `|n − m| ≤ 1`, so that is at most `D + 1`.

*D.* A relay's layer links count within the eight (5.4.3). A layer-2 relay holds `D` links forward and up to
`D + 1` back: `2D + 1` must fit in eight less the links it keeps for its own homing. Edge proposes **`D = 3`**:
seven layer links at most, one left. The steward may set `D` lower. It must never set it so that
`2D + 1 > 8`.

*Who dials.* The relay in the lower layer dials, as a relay of the tier, so it asks for shaping and each end
runs its own class. A layer link is a shaped link and nothing else rides it.

*The change of epoch.* Epoch `e + 1`'s links can be computed during `e`. A relay dials them in the last 300 s
of `e` and keeps `e`'s links until 180 s after the boundary: three hops at item 3's 60 s delay clamp, so a
packet built in `e` crosses on `e`'s links. It then closes the links that are not in `e + 1`. A link present in
both epochs stays up.

*Routes over the links.* A route of period `e` is a walk over epoch `e`'s links, built from the exit back. For
a cover packet the exit is drawn uniformly from layer 3 (item 8 as ruled). Hop 2 is drawn uniformly from the
layer-2 relays linked to that exit, filtered by the sender's own probes, owner age and one relay per owner.

*Open, for CC.* Hop one is the sender's sticky guard, which need not be dealt to layer 1, so the formula
gives it no link to layer 2. Edge sees two shapes and asks CC to choose:
(a) a guard that is a relay holds the same `D` links to layer 2 as a layer-1 relay, computed by
    rendezvous hashing, the `D` lowest `SHA-256("ciris:onion:guard-link:v1" ‖ guard ‖ b ‖ u64 e)` over `b` in
    layer 2. This adds in-links at layer 2 that the formula does not bound.
(b) the guard dials hop 2 on demand, for the epoch, when its sender first routes through it. The guard
    then sees which hop 2 its sender chose.
