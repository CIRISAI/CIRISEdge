# Onion tier: hookup notes for the runtime owner

Branch `s47/agy-onion`. The tier's code is in `src/onion/` and `src/mesh/wire/onion.rs`.
This branch does not edit `node.rs`, `peer.rs`, `dialer.rs`, `shape/*`, `wire/shaper.rs` or
`onion_status.rs`. Each change below names the file, the place and the exact edit.

## 1. `src/mesh/wire/shaper.rs`: carry `CONP` inside the cells (required)

Today a `CONP` message delivered out of a shaped link's cells fails `Frame::decode` in
`ShapeWire::on_message` and **closes the link** (`mesh_wire_shape_bad_message`). There is also no
way to enqueue one, because `ShapeInput::Enqueue` takes a `Frame`. Three edits:

1. A new input, beside `ShapeInput::Enqueue`:

   ```rust
   /// An onion frame (`"CONP" ‖ packet`) to send on a shaped link.
   EnqueueOnion {
       /// The link.
       link: LinkHandle,
       /// The whole frame, 15,300 bytes.
       frame: Vec<u8>,
   },
   ```

   handled in `ShapeWire::on` as:

   ```rust
   ShapeInput::EnqueueOnion { link, frame } => {
       if crate::onion::relay::packet_of_frame(&frame).is_err() {
           out.push(ShapeOut::Refused { link, token: TOKEN_ENCODE_FAILED, retry: false });
       } else {
           self.enqueue_raw(link, crate::onion::carriage::ONION_LANE, frame, now_ms, &mut out);
       }
   }
   ```

2. A new output, beside `ShapeOut::Deliver`:

   ```rust
   /// An inbound onion frame from inside the cells: give it to
   /// `OnionWire::on(OnionIn::Frame { from: link, shaped: true, .. })`.
   DeliverOnion {
       /// The link.
       link: LinkHandle,
       /// The whole frame.
       frame: Vec<u8>,
   },
   ```

3. In `ShapeWire::on_message`, after the `SLOTS_MAGIC` branch and before `Frame::decode`:

   ```rust
   if crate::onion::relay::is_onion_frame(message) {
       out.push(ShapeOut::DeliverOnion { link, frame: message.to_vec() });
       return;
   }
   ```

   The length and every other check are the tier's (`OnionWire`), so the shaping layer never
   closes a link over an onion frame's contents.

The `RUNTIME HOOKUP` block of `wire/shaper.rs` should list `EnqueueOnion` / `DeliverOnion` in its
items 5 and 7. `lane_of` is unchanged: an onion frame is not a `Frame` variant, on purpose (no
`Frame::Onion` is added to `frame.rs`, so no exhaustive match elsewhere changes).

## 2. `src/mesh/node.rs`: build and drive `OnionWire`

1. `MeshConfig` gains `pub onion: Option<crate::mesh::wire::onion::OnionConfig>` (default `None`).
   With `Some`, `Mesh::start` resolves `NodeLinkKeys::onion_hop` (when present) with
   `crate::onion::hop_key::OwnHopKey::resolve(source, &transit_public)` and builds
   `OnionWire::new(me, cfg, hop)`. A resolve error is counted by `HopKeyError::token()` and the
   node runs with `hop = None` (it relays nobody: `onion_no_valid_hop_key`). One task owns the
   `OnionWire`; give it inputs through a channel, as with `ShapeWire`.
2. `ShapeOut::DeliverOnion { link, frame }` → `OnionIn::Frame { from: link, shaped: true, frame,
   now_ms }`.
3. A sealed message on an UNSHAPED identity-plane link that starts with `CONP` (it is not a
   `Frame`, so today it fails decode): give it to `OnionIn::Frame { shaped: false, .. }`, which
   refuses it as `onion_unshaped_link` and counts nothing else; do not close the link for it
   unless `onion_status.rs`'s misplaced-`CONP` rule says so (see section 4).
4. `OnionOut::SendShaped { next_dest, frame, own }` → the link to the node at `next_dest`
   (`LinkLayer`'s link to that destination); if `ShapeWire::is_shaped(link)`, feed
   `ShapeInput::EnqueueOnion { link, frame }`; a `Refused { retry: true }` is retried when `room`
   grows. With no shaped link: count `onion_next_hop_unroutable` (`own == false`) or
   `onion_first_hop_unshaped` (`own == true`) and drop the frame. Never on an unshaped link, never
   on the bulk or A/V plane, and a failed dial never falls back to anything.
5. `OnionOut::Exit { payload }` → `crate::mesh::wire::onion::exit(&*store, &payload).await`;
   count the returned token.
6. `OnionOut::Count { token }` → `Metrics::count(token, Scope::Node)`.
7. Timer arm: after every input, `OnionWire::next_wake()`; feed `OnionIn::Tick { now_ms }` at or
   after it. Once per period (and on the store's route-change cursor moving), call
   `crate::mesh::wire::onion::fetch_relays(&*store, now_ms).await` and feed the result.
8. Liveness: on `ShapeOut::Release { link, shaped: true }` for a peer, feed
   `OnionIn::Evidence { relay: peer, kind: LivenessEvidence::ShapedLinkUp, now_ms }`.
9. `MeshHandle` gains: `onion_submit(payload: Vec<u8>, carry: Carry)`,
   `onion_enable_anonymous(tier: TierInput) -> Result<&'static str, AnonymousRefusal>`,
   `onion_tier() -> TierInput` (`OnionWire::tier_input`), `onion_hop_key() -> Option<[u8; 1216]>`.

## 3. `src/mesh/peer.rs` and `src/mesh/dialer.rs`: anonymous mode's two gates

- Before a call or a stream is opened or accepted: `OnionWire::may_carry_media()`; an `Err` is
  the refusal token `onion_anonymous_no_media`.
- Before a direct-link upgrade is proposed or accepted (dialer and the direct plane):
  `OnionWire::may_upgrade_direct()`; an `Err` is `onion_anonymous_no_direct`.

## 4. `src/mesh/onion_status.rs` (another agent's file): the join

`OnionWire::enable_anonymous_mode(&TierInput)` takes the availability answer as
`crate::mesh::wire::onion::TierInput { relays_per_layer: [usize; 3], liveness_holds: bool }`.
`onion_status.rs` should produce exactly that (or a type with a `From` into it); the refusal it
returns carries the token (`onion_tier_unavailable_floor` when any layer has fewer than three,
else `onion_tier_unavailable_liveness`), the served string `tokens::UNAVAILABLE_SERVED` ("The mesh
is not large enough for anonymous mode yet") and the per-layer counts. If `onion_status.rs` also
computes the deal and liveness, it should call `crate::onion::layers::deal_layers` and
`crate::onion::liveness::LivenessFold` rather than a second copy; `OnionWire::tier_input` is the
same answer from the wire's own copy, and the two must agree.

`onion_status.rs`'s misplaced-`CONP` refusal and `OnionWire`'s own acceptance step 1 use the same
token (`onion_unshaped_link`); `OnionWire` keeps its check as the core's defence. Whichever runs
first, a misplaced `CONP` is counted once: the runtime should send it to only one of them.

## 5. `src/store_port/persist.rs` (and persist): the two new verbs

`StorePort::onion_relays(at_ms) -> Vec<OnionRelayFacts>` and `StorePort::onion_exit(payload) ->
PutOutcome` are new, with default bodies answering `Unavailable` (read as a wait). The persist
adapter needs:

- `onion_relays`: per node in force at `at_ms`, from its route row and the fold: destination hash,
  seat, conferred relay standing, row live, announced, owner-bound under a bundle root, the
  owner and whether its age from the witnessed head meets the threshold (`owner_aged`), the
  `onion_relay` opt-out marker, `onion_hop_xwing_pubkey` (1,216 bytes) and
  `transit_xwing_pubkey`. The answer names at most one relay per owner (the store chooses which);
  edge refuses an answer that names two dealable relays of one owner
  (`onion_relay_set_owner_repeated`). Persist names no such read at this pin.
- `onion_exit`: a door that takes a publication arriving through the tier. Persist names none.

## 6. The host

- Put `OwnHopKey::route_row_bytes()` on the node's route row as `onion_hop_xwing_pubkey` (every
  relaying node and every serve node); write the opt-out marker when the owner opts out. A seat
  imports its hop seed as `StaticKeySource::Seed`; edge custody keeps it at
  `hop_key::hop_seed_path(<transit seed path>)`.
- The wizard lists anonymous mode, calls `onion_enable_anonymous`, and on a refusal shows the
  served string and the per-layer counts; it creates no anonymous identity and falls back to
  nothing. The anonymous identity itself (CC 5.4.6 item 9, the pseudonym's key record) is not
  built by edge: its key record form is not specified in binary (see the report).
