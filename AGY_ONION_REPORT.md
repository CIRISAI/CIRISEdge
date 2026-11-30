# Onion tier port to the 47 tree: report

Branch `s47/agy-onion`, cut from `c2317cab`. Five commits, each gated (fmt, clippy with
`transport-reticulum mesh-harness test-anchor` and `-D warnings`, `cargo test --lib -- onion`), plus
this report. Every cargo and TLC run went through the build scheduler.

## The draft I took over

The previous agent's uncommitted draft (`src/onion/{mod,packet,relay,hop_key,tokens}.rs`, the
`Cargo.toml` change, the `mod onion` line) was never compiled. I compared it file by file with
`138f5afa`. Its packet and relay code was a close port, but it had rewritten every doc comment,
dropped the old test `a_hop_secret_is_deterministic_from_its_seed` and changed the error type.
I did not review it line by line. I started again from the `138f5afa` files and made only the
changes the new tree needs. Two ideas from the draft are kept: the custody form of the hop secret
(`SecretForm::Custody(Arc<dyn StaticDecap>)`) and the fixed entropy source gated to
`cfg(any(test, feature = "mesh-harness"))`. A copy of the draft is in the session scratchpad and
is not committed.

**Cargo.toml.** I kept the draft's choice: `libcrux-kem =0.0.10` and `libcrux-sha3 =0.0.11` are
now ordinary dependencies, and `rooms-mls` no longer lists them as `dep:`. They are the same
exact pins the lock already held through the openmls fork, so `Cargo.lock` is unchanged. I did
not use a default-on `onion` feature, for three reasons:

- The hop key on the route row and the refusal of `CONP` are day-one obligations of 47.0.
- A downstream crate that takes edge with `default-features = false` would lose them silently.
- The old tree also had these crates unconditionally.

`libcrux` rather than ciris-crypto's X-Wing: the known answers need a derandomised encapsulation,
and ciris-crypto keeps `encapsulate_derand` `pub(crate)`.

`rooms-mls` still resolves to the same crates. I did not build it on its own.

## Per item

| Item | State | Commit | Tests |
|---|---|---|---|
| 1. Packet, hop key shape, sender header plus the receiver's appended route, relay peel-and-forward with replay bound, tokens | done | `e50f5ca0` | `onion::packet::tests::*` (10 tests, both known answers among them), `onion::relay::tests::*` (7, including the new `an_onion_frame_is_the_magic_and_one_whole_packet`) |
| 1b. Hop key custody beside the transit key | done | `e50f5ca0` | `onion::hop_key::tests::the_same_hop_seed_gives_the_same_public_key_twice`, `the_hop_key_in_edge_custody_differs_from_the_transit_key` (also checks the 1,216-byte length), `a_hop_seed_equal_to_the_transit_seed_is_refused`, `use_time_separation_refuses_a_hop_key_equal_to_another_key`; `onion::packet::tests::a_custody_hop_secret_agrees_with_the_libcrux_seed_form` |
| 2. Layer deal and liveness | done | `fa3ea1a8` | `onion::layers::tests::*` (7, one new: `never_worse_and_the_floor_is_honest_over_the_model_configurations`), `onion::liveness::tests::*` (4, one new: `a_full_ledger_refuses_a_new_relay_by_name_and_evicts_nothing_live`), `onion::sender::tests::*` (5, two new: `a_delivery_builds_the_senders_three_hops_onto_the_receivers_route`, `a_seat_is_chosen_only_when_no_answering_non_seat_is_left`) |
| 3. Carriage and byte budget | done | `a161b13d` | `onion::carriage::tests::an_onion_frame_is_eleven_cells_at_every_class`, `the_tier_carries_rows_and_small_files_and_never_media` |
| 4. `src/mesh/wire/onion.rs` with its `RUNTIME HOOKUP` block | done, not connected to the runtime (that needs the edits in the hookup notes) | `71cf4b6d` | see item 5 |
| Refusing enable call (the addition) | done | `71cf4b6d` | `mesh::wire::onion::tests::enable_anonymous_is_refused_below_the_floor_and_changes_nothing`, `enable_anonymous_is_refused_when_the_floor_holds_but_liveness_does_not`, `enable_anonymous_succeeds_when_the_tier_is_up` |
| 5. Witnesses | done at the core level | `71cf4b6d` | `a_payload_crosses_three_relays_in_shaped_cells_and_arrives`, `each_relay_learns_only_its_predecessor_and_successor`, `a_replayed_packet_is_refused`, `a_packet_on_an_unshaped_link_is_refused`, `with_two_relays_in_a_layer_the_tier_is_unavailable_and_nothing_is_sent`, `a_relay_that_opted_out_is_never_dealt`, plus `a_node_relays_when_it_holds_a_hop_key_and_has_not_opted_out`, `a_relay_without_a_valid_hop_key_is_not_dealt`, `a_store_without_the_onion_doors_is_a_wait` |
| 6. Formal model | done | `f5439c57` | TLC, see below |

### Notes on the items

**1.** The packet's bytes, labels, suite and acceptance order are those of `138f5afa`. What
changed for the new tree:

- `HopSecret::from_decap` takes the node's own custody.
- `HopKey::from_xwing_bytes` parses the 1,216-byte form.
- `FixedEntropy` and the `build_*_with` builders exist only under
  `cfg(any(test, feature = "mesh-harness"))`. Release builds draw from `ciris_crypto::random`.
- Error labels come from `tokens.rs`.
- `REPLAY_BOUND` (62,134) is now derived from `mesh::shape::RATE_SEAT × book::DEFAULT_MAX_LINKS`.

A packet that fails a check comes back as a fixed token. Nothing in `src/onion` or the wire file
logs, and no token carries a byte of the packet.

**1b.** `NodeLinkKeys` already had `onion_hop: Option<StaticKeySource>`; `keys.rs` is unchanged.
Edge custody keeps the hop seed in its own file, `<transit seed path>.onion-hop`
(`hop_key::hop_seed_path`), as a 32-byte X-Wing seed like the transit seed. This replaces the old
tree's 64-byte root seed plus HKDF; `HopSecret::from_root_seed` is ported but nothing in custody
uses it. `OwnHopKey::resolve` refuses a hop key that shares either half with the transit key
(`onion_no_valid_hop_key`). The node's custody uses ciris-crypto's RustCrypto `x-wing`, and the
packet uses libcrux. They agree byte for byte on the public key and on every peel
(`a_custody_hop_secret_agrees_with_the_libcrux_seed_form`, three seeds).

**2.** The deal is `138f5afa:src/transport/onion_layers.rs` with `PeerRef` keys. Its logic is
unchanged. The liveness ledger now takes the time as unix milliseconds and is bounded at 4,096
entries: when full it drops expired entries, then refuses by name (`onion_liveness_table_full`).
It never evicts a live entry.

The ruling says the seat is "guard of last resort, directory and mailbox only". The route choice
(`sender::pick_route`) applies this as follows: a serve seat is chosen in a layer only when no
answering non-seat member remains. This is my reading, and I applied it to all three layers. The
seat still counts toward the floor and liveness, which belong to the deal.

**3.** One frame is `"CONP" ‖ packet` = 15,300 bytes.

- At the 1,400-byte cell (1,396 bytes of segment room), the first piece carries 1,388 bytes and
  each later piece 1,392. That makes **11 real cells**, or **15,686 sealed bytes** on the wire,
  the same at every hop.
- The frame is below `MAX_SHAPED_MESSAGE`. The shaper's own `Agreement::cells_for` agrees at
  every class, and the slowest class (phone on cellular, 450 real cells per window) fits it.
- One body carries 8,174 payload bytes.
- Streams and calls are refused (`onion_anonymous_no_media`), and so is a file over 64 KiB by its
  whole size (`onion_file_too_large`). A payload over one body is refused as
  `onion_body_too_large`, because splitting it over packets is not specified (see below).
- The lane is sync. That is edge's choice; the specification does not set one.

**4.** `OnionWire` is a pure core: `OnionIn` in, `OnionOut` out, the time passed in. Its tables
are bounded: the relay set at 4,096, the ledger at 4,096, held packets at 256 by the relay's
hold bound. The only async code is `fetch_relays` and `exit`. Two store-port verbs were added
with default `Unavailable` bodies, which the core reads as a wait: `onion_relays` and
`onion_exit` (`OnionRelayFacts` carries the fold facts and the two keys as bytes).

Defaults: the relay is on for a node with a valid hop key that has not opted out. A phone relays
only on Wi-Fi while charging. A seat always relays. Sending requires anonymous mode, and
`enable_anonymous_mode` refuses below the floor or without liveness. A refusal returns the token,
the served string "The mesh is not large enough for anonymous mode yet" and the per-layer counts,
and changes nothing (the tests compare `Debug` before and after).

**5.** All witnesses run at the core level, because joining the in-memory mesh needs
`node.rs`/`wire/shaper.rs` edits that I was not allowed to make. Every hop is carried through two
real `Shaper` cores, and each test asserts the frame is delivered whole in exactly 11 real cells.

"Learns only predecessor and successor" is asserted on what each core is given and what it emits:

- a core receives the frame and the link it arrived on;
- it names exactly one next destination, its successor;
- the bytes it is handed contain no destination hash, not the sender's name and not the payload.

The witnesses never draw a seed: the wire uses the OS generator. I wrote the tests so that a
zero mixing delay, which has a small chance of being drawn, passes as well.

## Known answers

Both known answers pass byte for byte:

- **`kat_outfox_xwing_v1`**: all nine values. Source: `138f5afa:src/onion/packet.rs`, the test
  and `KAT_EXPECTED`. The same nine values are in `138f5afa:docs/onion_packet_wire.md` §8.
- **`kat_split_and_seed_forms_agree`**: four seeds, public keys and shared secrets. Source: the
  same file.

Both are copied unchanged.

## Where the old code used JSON

| Old code | JSON use | What replaced it |
|---|---|---|
| `src/onion/pseudonym.rs` | `serde_json::json!` key record for the anonymous publication key | Not ported. Its form is not specified in binary. |
| `src/onion/runtime.rs` | `serde::Serialize` status for the FFI's JSON | Plain types: `TierInput`, `AnonymousRefusal` (token, served string, counts), `OnionOut::Count` tokens. |
| `src/onion/hop_key.rs` | Read `transit_kex_pubkeys` off a signed row through persist's JSON envelope reader | The store port verb `onion_relays`, with keys as raw 1,216-byte arrays. Edge reads no row. |

The opt-out marker `"onion_relay": {"opt_out": true}` is a member of the row. Edge receives it
only as the boolean `OnionRelayFacts::opted_out`.

## Forms not specified in binary (stopped on, not invented)

1. **The anonymous identity's key record** (CC 5.4.6 item 9). The old code built it as JSON.
   Edge does not create the identity.
2. **Mailbox deposit and fetch framing** beyond the FETCH flag (wire document §9). A MAILBOX
   packet is counted as `onion_mailbox_unspecified` and not kept.
3. **Splitting a payload over several packets.** A file between 8,174 bytes and 64 KiB cannot
   ride the tier yet (`onion_body_too_large`).
4. **How the receiver's route blob travels on `rendezvous:route:v1`.** The old JSON used
   `route_blob_base64`. Edge takes the blob as bytes (`sender::build_delivery`) and never builds
   the row.
5. **Wire forms for liveness evidence** other than a shaped link coming up: the forward
   acknowledgement and the probe have no frame.
6. **The shaped lane** an onion frame rides (edge chose sync).

## Formal model (TLC; the jar reports "TLC2 Version 2.19 of 08 August 2024", OpenJDK 21, 2 workers, 20-minute cap per run)

| Config | Distinct states | Generated | Time | Result |
|---|---|---|---|---|
| `OnionLayers_2s3o.cfg` | 960 | 123,840 | 4 s | no error |
| `OnionLayers_2s4o.cfg` | 11,520 | 8,490,240 | 4 min 22 s | no error |
| `OnionLayers_3s3o.cfg` | 5,760 | 4,199,040 | 2 min 18 s | no error |
| `OnionLayers_3s3o_c1.cfg` | 5,760 | 4,199,040 | 1 min 54 s | no error |

None of the runs timed out. The state counts match the committed `RESULTS.md`. `lean
OnionLayersCount.lean` (Lean 4.14.0) exits 0.

The ported code matches the spec's rule. `deal_layers` uses the spec's sort key (seat-like
first, then rank) and the same round-robin. A non-seat goes to the first layer from `next` that
has cap room, otherwise it is capped with `next` unchanged. The floor is three per layer. No
code change was needed.

| Spec property | Witness |
|---|---|
| `Inv_DealDeterministic` | `two_nodes_holding_the_same_rows_deal_identical_layers_over_the_catalogue` |
| `Inv_HostileShareBound` | `no_layer_is_more_than_c_over_one_plus_c_unconferred` (the cap half also in the catalogue test) |
| `Inv_NeverWorse` | `never_worse_and_the_floor_is_honest_over_the_model_configurations` (new) |
| `Prop_FloorHonest` | the catalogue test (first conjunct), `the_floor_makes_the_tier_unavailable_on_every_catalogue_topology`, and the new test (second and third conjuncts) |

## Final gate (at `f5439c57`; the report commit changes no code)

- `cargo test --lib --features "transport-reticulum mesh-harness test-anchor"`: **1,433 passed,
  0 failed, 5 ignored**. None of the ignored tests is mine.
- `cargo clippy --all-targets -- -D warnings` with default features: clean, 0 warnings.
- `cargo clippy --features "transport-reticulum mesh-harness test-anchor" --all-targets -- -D
  warnings`: clean (last run at `71cf4b6d`; `f5439c57` adds only the formal files).
- Onion tests: 51 pass (`cargo test --lib -- onion`).
- `cargo check --lib` with default features: clean, after the dependency change.

## Not verified

- The Android cross-build with libcrux in the default build.
- `rooms-mls` built on its own.
- The tier on the in-memory mesh or over Reticulum: it is not connected (see the notes).
- The join with `onion_status.rs`, which I have not seen.
- A persist adapter for the two new verbs.
- The rotation overlap of a node's own hop key: the relay core supports it, but `OnionWire` has
  no rotate call.

## `AGY_ONION_HOOKUP_NOTES.md`, as committed

## Onion tier: hookup notes for the runtime owner

Branch `s47/agy-onion`. The tier's code is in `src/onion/` and `src/mesh/wire/onion.rs`.
This branch does not edit `node.rs`, `peer.rs`, `dialer.rs`, `shape/*`, `wire/shaper.rs` or
`onion_status.rs`. Each change below names the file, the place and the exact edit.

### 1. `src/mesh/wire/shaper.rs`: carry `CONP` inside the cells (required)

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

### 2. `src/mesh/node.rs`: build and drive `OnionWire`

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

### 3. `src/mesh/peer.rs` and `src/mesh/dialer.rs`: anonymous mode's two gates

- Before a call or a stream is opened or accepted: `OnionWire::may_carry_media()`; an `Err` is
  the refusal token `onion_anonymous_no_media`.
- Before a direct-link upgrade is proposed or accepted (dialer and the direct plane):
  `OnionWire::may_upgrade_direct()`; an `Err` is `onion_anonymous_no_direct`.

### 4. `src/mesh/onion_status.rs` (another agent's file): the join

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

### 5. `src/store_port/persist.rs` (and persist): the two new verbs

`StorePort::onion_relays(at_ms) -> Vec<OnionRelayFacts>` and `StorePort::onion_exit(payload) ->
PutOutcome` are new, with default bodies answering `Unavailable` (read as a wait). The persist
adapter needs:

- `onion_relays`: per node in force at `at_ms`, from its route row and the fold: destination hash,
  seat, conferred relay standing, row live, announced, owner-bound under a bundle root, the
  `onion_relay` opt-out marker, `onion_hop_xwing_pubkey` (1,216 bytes) and
  `transit_xwing_pubkey`. Persist names no such read at this pin.
- `onion_exit`: a door that takes a publication arriving through the tier. Persist names none.

### 6. The host

- Put `OwnHopKey::route_row_bytes()` on the node's route row as `onion_hop_xwing_pubkey` (every
  relaying node and every serve node); write the opt-out marker when the owner opts out. A seat
  imports its hop seed as `StaticKeySource::Seed`; edge custody keeps it at
  `hop_key::hop_seed_path(<transit seed path>)`.
- The wizard lists anonymous mode, calls `onion_enable_anonymous`, and on a refusal shows the
  served string and the per-layer counts; it creates no anonymous identity and falls back to
  nothing. The anonymous identity itself (CC 5.4.6 item 9, the pseudonym's key record) is not
  built by edge: its key record form is not specified in binary (see the report).
