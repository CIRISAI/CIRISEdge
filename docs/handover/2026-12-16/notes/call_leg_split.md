# Cross-call media leg and the ~16 s leg cycle (edge v47.4.4)

Read-only investigation, 2026-12-15. Code read at tag v47.4.4 (b5d4dd7b). Between
v47.4.4 and origin/next/47.5 (372c6ed5) the diff does not touch `src/call/`,
`src/mesh/node.rs` or `src/mesh/wire/call.rs`, so every line below holds on next/47.5.
Paths: `src/mesh/node.rs` = N, `src/mesh/wire/call.rs` = W, `src/call/core.rs` = C.

## 1. Why a leg comes up across different call ids

The call id is never compared anywhere. It is not on the wire and not part of any key.

- `src/call/types.rs:15`: `CallId`: "The host's handle for a call. It names the call
  and is never key input." Its only uses are to store it and report it back:
  C:800/864/928, `src/call/api.rs:351/372/658/926`, W:986/1101/1154 (CallSummary). No
  frame in `src/call/wire.rs` carries it. The control kinds are 0x01..0x08
  (wire.rs:69-76): binding, subscribe, unsubscribe, admit, refuse, shed, offer,
  stamp. There is no hello.
- **Dial (wanting side).** `sync_media` (W:790) calls `MediaLinks::want` for every
  attendee in `JoinSpec.attendees` or `set_call_attendees` (W:806). The media keeper
  (N:3281) dials each wanted destination. The caller's standing check is
  `media_caller_standing` (N:3960). It asks `may_show_address` (does the peer share
  a room or contact with this node), and when the store cannot answer yet, falls
  back to `roster_state` (W:817). That is the **room** roster.
- **Accept (responder).** `media_open_refusal` (N:4104) admits on
  `may_show_address == Yes` (N:4123), or, while that read is waiting, on
  `RosterState::OnRoster` (N:4132). Again this is room standing and room roster.
- **Binding to the call.** `media_link_task` hands the attributed link to the
  running call (N:4315, `on_link_attributed`). `CallWire::bring_up` (W:1256) admits
  it when `active.roster.index_of(peer)` finds the peer (W:1273). That is the room
  roster the host passed in `JoinSpec.roster`. It then builds `LinkEvent::Up`
  (W:1295) with hop keys from the link's own E1 seal (`rec.seal.hop_keys()`), which
  are per link, not per call.
- **LegUp.** `api.rs:979` passes it to `CallCore::on_link_up` (C:1257). That
  function refuses only `m == me_ix` or an index out of range (C:1267), then
  raises `CallEvent::LegUp` (C:1297). It also immediately sends this node's own
  stream bindings and every binding it holds to the new peer (C:1316-1323), and
  re-announces them every `BINDING_REANNOUNCE_MS` (C:1839).
- Bindings and stream keys are room-scoped (`Bindings::new(room)` C:874;
  `src/call/keys.rs` `stream_key_name(room, publisher, epoch)`). `auth.rs:5` says
  "Every member of a room can derive every stream's key".

So every check on the path is "same room, peer on the room roster". Two nodes in
different calls of one room pass all of them. A side effect beyond the false LegUp:
each side's stream bindings for its own call reach a node in another call, and under
47.4.4's room-key scheme that node can derive the keys. I did not trace whether the
room tree would actually forward media to a member that is not an attendee. That is
worth one witness.

## 2. The ~16 s cycle: the idle reaper on the side that does not want the link

This is not a key mismatch, not a failure to authenticate, and not a backoff. The leg
is fully up and keyed. One side closes it as idle because its own call does not want
that peer.

Precondition: exactly **one** of the two nodes names the other in its call's
attendees. The other node's attendees for its own call do not name the first. If both
named each other there would be no cycle (the 1 min 45 s same-call period: one LegUp,
no LegDown). If neither did, nothing would dial.

The cycle:

1. **Up.** The wanting side's keeper dials (N:3342-3398). The non-wanting side
   accepts on room standing. On Keep, both sides set
   `last_used[dest] = now` (N:4284), sleep `crossing_settle` (N:4294), then hand the
   link to the call. LegUp is raised on both sides.
   `crossing_settle_ms` defaults to **1 000 ms** (`src/mesh/peer.rs:413`).
2. **Down.** On the non-wanting side, the keeper's idle sweep (N:3413-3424) skips
   only destinations in `wanted_dests` or `bulk_dests`. This peer is in neither, so
   once `now - last_used >= MEDIA_IDLE` it closes the link
   (`mesh_media_link_idle_closed`, N:3482).
   - `MEDIA_IDLE = 15 s` (N:3089)
   - `MEDIA_KEEP_EVERY = 500 ms` (N:3091)

   Both sides raise LegDown with cause `link_closed` (C:1337). Measured from LegUp,
   that is about 15 to 15.5 s, less the 1 s settle: **about 14 to 14.5 s up**.
3. **Redial.** The link lived longer than `MEDIA_EARLY_CLOSE_MS = 5 000` (N:3141,
   check at N:4449), so it does not count as a failed dial. There is no bar and no
   `fails` wait. The wanting side's next keeper tick (0 to 0.5 s) sees no link and
   dials at once. Down to up = tick + standing read + `dial_keyed` (link request, E1
   KEX, attribution) + `crossing_settle` 1.0 s, which matches the **~1.8 s** reported.
4. Period ≈ 14.5 + 1.8 ≈ **16 to 16.5 s**, and it never stops while the call
   asymmetry lasts.

To confirm from the field logs: the side with `mesh_media_link_idle_closed` is the
non-wanting side, and the side with `mesh_media_dial_started` every cycle is the
wanting side.

## 3. Against CC: yes, this is a bug

CC part 5 (origin/main):
- 5.3.3.5, "A call and its room's epoch": "A call is keyed by its own call group
  ([CC 2.6.1.11]) ... its publisher is a leaf of that call group."
- 5.3.3.5, bindings: "**Bindings travel only on member-to-member legs:** a node dials
  only the room's MLS members at their derived call addresses ... and an inbound link
  from a non-member is closed before any frame is read." The acceptance order requires
  "the publisher is a leaf of the call group".
- 5.1, exporter scope table: the group's exporter keys scope "addressing" (destination
  secret, 5.4.1/5.4.6) and "live call media" (stream DEK).
- 2.6.1.11: call group id = SHA-256(CDE(["CEG-mls-call-group/3", room, call, gen])),
  where `call` is the host-minted 32-byte call id.

A different call id means a different call group, and so different addresses and
different keys. A node in call Y is not a member of call X's group. Under CC there is
no leg between them. 47.4.4 predates call groups (room-key era), but its call core
already holds the call id and the CC intent is plain: a leg is between members of one
call. LegUp across calls is a defect. Sending bindings across calls is the more
serious half of it.

## 4. Fix for 47.5

### (i) Minimal edge fix (no MLS dependency, safe with mixed versions)

1. **Call hello, control kind 0x09.** On every new leg, before any binding, each side
   sends `CallHello { call: H }` with
   `H = SHA-256("ciris-edge:av-call-hello:v1" ‖ room ‖ call_id)`. Sending the digest
   rather than the raw id keeps the id from a contact that has standing but is not in
   the room. On 47.4.x an unknown kind is counted and dropped, and the link stays up
   (`decode` → `WireError::KindUnknown` wire.rs:702; `on_control` bumps and returns,
   C:1975-1981), so this is wire-compatible.
2. **Leg pending until the hello matches.** `on_link_up` (C:1257) records the link and
   sends the hello. It does **not** raise LegUp, push `TreeIn::PeerUp`, or send
   bindings yet. On a matching hello, do all three as today. On a mismatched hello:
   - no LegUp;
   - count `call_leg_other_call`;
   - raise a new `CallEvent::PeerInOtherCall { peer }`, so the split is named to the
     host and not just hidden;
   - release the link from the call. Both sides send the hello, so both learn of the
     mismatch at the same moment.
3. **Stop the redial loop.** The wanting side must not redial a peer that answered
   "other call" every 0.5 s. Bar that destination in `MediaState` with the existing
   doubling (`bar`, N:3184; 10 s first, up to 10 min) under its own token
   `mesh_media_peer_other_call`. Clear the bar on `join` / `set_call_attendees` /
   `end_call`, the host's signals that its reading changed.
4. **Legacy peer (no hello within a grace, e.g. 2 s).** Raise LegUp with
   `call_checked: false`. The leg still works with 47.4.x peers, and the host can see
   the leg is unconfirmed.
5. **LegUp/LegDown carry the call id** (Server's request). Add `call_id: CallId`, this
   node's own call (`self.call_id`), to both, plus `call_checked: bool` on LegUp. With
   the hello in place, a LegUp with `call_checked: true` means the peer's call id
   equals `call_id`. The same fields go on the host binding's event conversion.
6. Optional, separate: the non-wanting side's 15 s reap of a link the peer's call
   still uses is correct once (1)-(3) exist. Leave `MEDIA_IDLE` alone.

Witness: two nodes, one room roster, JoinSpecs with different `call_id`s, A's
attendees naming B and B's not naming A. Assert no LegUp on either side, one
`PeerInOtherCall` each, no binding frames crossing, and no further dial within the
bar. A same-call control in the same suite must show one LegUp with
`call_checked: true`.

### (ii) Do 47.5's MLS call groups make this impossible by construction? Only partly

On `mls/47.5` (~/edge-wt-mls, HEAD 6e7c14d8 plus uncommitted work):
- `src/rooms/mls/ids.rs` derives call group ids by Verify's `mls_call_group_id`.
- `src/rooms/mls/stream_key.rs` derives the stream DEK from that group's exporter.
- `src/call/` and `src/mesh/wire/call.rs` do not reference `rooms::mls` at all.
  Media dial, accept and `bring_up` are still room-standing and room-roster based.

Exporter-keyed DEKs alone make cross-call **media** undecryptable. They do **not**
stop the leg or LegUp, because the leg's hop keys are the per-link E1 seal and
admission reads the room roster. The MLS agent must ensure:

1. **Leg admission is call-group membership.** Both on dial and on accept, the peer is
   a leaf of *this* call group (the group id recomputed from room, call id and gen).
   The check happens before any frame is read (CC 5.3.3.5), and a non-member is
   closed by name. This replaces `roster.index_of` in `bring_up` (W:1273) and the
   roster fallback in `media_open_refusal` / `media_caller_standing`.
2. **LegUp only after that check.** Bindings and `PeerUp` to the tree also wait for
   it. Bindings are accepted only where the publisher is a leaf of the call group
   (`av_binding_publisher_not_member`).
3. **Call addresses derived from the call group's destination secret** (CC 5.1
   addressing, 5.4.6), if 47.5 adopts derived call addresses. Then a node in another
   call cannot dial or answer, which is the real by-construction guarantee. If 47.5
   keeps dialing the node's route destination, (1) and (2) are what enforce it.
4. **The hello names the call group id** (and epoch). Then a mismatch is a named
   refusal (`call_leg_other_call`), never a silent decrypt failure or a
   ~16 s reap loop, and the redial bar of (i)3 still applies.
5. **`types.rs:15` changes meaning.** The call id becomes key input through the group
   id, so the "never key input" doc and any code that treats `CallId` as cosmetic
   must change with it.
6. **Keep the asymmetric-attendees witness from (i) in the MLS lane.**

## Text for Server

> Edge v47.4.4 (and next/47.5 as of today) never compares call ids. The call id in
> `JoinSpec` is a host handle only: it is not on the wire and not in any key. A media
> leg comes up between any two nodes on the same room roster when one side's
> attendees name the other. So `LegUp` means "a media link to a room member", not
> "that member is in my call". That is how your split stayed hidden. The ~16 s cycle
> was the side that did not list the other as an attendee closing the link as idle
> after 15 s (`MEDIA_IDLE`; counter `mesh_media_link_idle_closed`). The other side
> redialed about 1.8 s later (keeper tick + dial + 1 s crossing settle). It was not a
> key or authentication failure.
>
> Edge 47.5 will: (a) add a per-leg call hello and raise `LegUp` only when the peer's
> call id matches; (b) raise a new `PeerInOtherCall { peer }` on a mismatch and stop
> redialing that peer until you call join, set_call_attendees or end_call again;
> (c) put `call_id` on `LegUp` and `LegDown`, plus `call_checked` on `LegUp` (false
> only for a pre-47.5 peer that sends no hello). Until then: on 47.4.4, key your
> "linked" set on your own reading of the attend rows, not on `LegUp`. A
> `LegDown { cause: "link_closed" }` recurring every ~16 s to the same peer is the
> signature of a call-id split.
