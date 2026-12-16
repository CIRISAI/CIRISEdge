# 47.5.0 wiring plan: #1138, #1140–#1146, #1062

Read-only design, 2026-12-15. Code read at `origin/next/47.5` (372c6ed5; persist v63.0.0, verify v24.1.0).
CC read at `CIRISConstitution origin/rc24` (b7cec6ee). The contact-secret text is **not on CC main** (a5678d72);
cite rc24. FSD-009 read at CIRISVerify PR #391 (`fsd-009-recut`, open, text-only re-cut of 24.1.0's code).
Server read at `~/CIRISServer-07` (f0e64c11).

Sizes are lines touched (src + tests), not time.

---

## 0. Facts that change the shape of the work

1. **Persist's store adapter does not implement `onion_relays` or `onion_exit`** (`src/store_port/persist.rs`
   has neither; only the port default `Unavailable` and `mem.rs`). In production the relay set is always
   "waiting": no deal, no sender, no route. Relaying a received `CONP` does not need the set, so #1140/#1142/
   #1143/#1145 are testable; #1062/#1144/#1146's *sender* side is not reachable on persist until the adapter
   exists. Persist v63 has the reads for most of it (`ask::relay::{relay_candidates,node_facts}`, CIRISEdge#1108;
   the `build-1108` agent is on that adapter) but **no owner-age read** (`owner_aged`).
2. **Persist cannot write the opt-out marker.** `BindTransport` (persist `occurrence.rs:1268`) has
   `transit_xwing_pubkey` and `onion_hop_xwing_pubkey` and no `onion_relay`; `bind_payload` never emits it.
   Admission (`occurrence.rs:424`) and the route read (`ask/route.rs:334`, `ask/relay.rs:261`) already read it.
   #1142's row needs a persist field: **persist ask** below.
3. **Persist already refuses hop-key reuse in-row** with the two registered tokens at admission
   (`occurrence.rs:509`, `self_at_login::check_xwing_halves(XWingKeyRole::OnionHop, ..)`, pure and `pub`).
   That is the split #1145 asks to write down.
4. **No layer-link dialler exists.** `onion_carry_out` (node.rs:2309) finds an existing shaped link to
   `next_dest` or counts `onion_next_hop_unroutable`. CC 5.4.6 item 4: "Relay links are standing shaped links
   assigned by hash from the fold". The hash assignment has **no CC text** (CC#202's last status comment lists
   "relay-link epoch" among build questions with no text).
5. **`evidence/CIRISEdge.cc_impl.tsv` does not exist on next/47.5** (purged in c8e37d5f). #1138's evidence row
   needs the file re-created or a decision from the lead.
6. Verify: CC re-pinned its evidence at 24.1.1; 24.1.1/24.1.2 change no Rust (`3be0dac`: "Rust consumers keep
   pinning v24.1.0"). Stay on v24.1.0. The keyring's slot store is behind the **`link` feature** of
   `ciris-keyring`, which edge's Cargo.toml line 17 does not enable.
7. Handshake ids: `MeshConfig.me` is "this node's identity reference" (node.rs:444) and is what edge puts in
   `bound` as its key id; the dialler uses `route.peer`. CC: the slot name is "the one the handshake carries".
   So slot names are `me` / `route.peer` / `ResponderOpened::initiator_key_id()`. `key_end::first_key` (named in
   #1138) is **not in persist v63 or ciris-kernel 0.7.x**. Edge does not need it as long as `me` is already the
   first-key identity reference. **Check in phase 2** that `me` is `identity_ref_of(first key)` and never a
   rotated key's own reference; if it can be the latter, a rotation strands the slot and reads as "never
   traded" (FSD-009 §5.7), and that is a stop.

---

## 1. Per issue

### #1141 — shaping always available on a direct link (do first; #1140 builds on it)

**Edge changes**
- `src/mesh/node.rs` `MeshConfig` (l.438): add `pub device_class: BudgetClass` (required). Keep
  `shaping: Option<ShapingPolicy>` as "the host's saved choice".
- `src/mesh/node.rs` `Mesh::start` (l.990–1110, 1506): `let policy = shaping.unwrap_or_else(||
  ShapingPolicy::for_node(device_class, owned, false))`. The shaper task and `ShapeWire` are then
  **always** built; `session.shaping` (l.1109) is always true; `own_class` is always `Some`. Delete the
  `Option` plumbing for `shape_tx`/`shape_cmd_rx`.
- `src/mesh/peer.rs` `on_shape_control` (l.3304–3325): the `_ if !initiator` arm (`mesh_shape_offer_declined`,
  answer `off`) becomes unreachable on a node. Keep it only as a counted refusal for a link with no sink
  (`mesh_shape_no_task`), never as the answer to an asking peer.
- `src/mesh/wire/shaper.rs` header (l.16–26): rewrite "DEFAULT FOR 47.0: OFF". The book's row 6
  (`book.rs` l.1134–1138: `asks && !offers` → asked link) and the 600 s idle TTL (`book.rs:56`) already do the
  rest.
- Check before landing: an `Off` dialler sends an `off` CSHO and **holds the replication layer until
  `Release`** (peer.rs `shape_hold`). Every non-server link now pays one CSHO round trip at bring-up. If that
  shows in the mesh suites, short-circuit: an `Off` dialler with `shaped_only == false` releases unshaped at
  once and sends no offer (the far end, if it wants shaping, is not a server and is not shaped-only, or it
  would have dialled with the ask). Decide with the numbers, not ahead of them.
- Test builders: `tests.rs::config` (l.223/234), `lifecycle_tests.rs:71`, `wire_witness_anchor.rs:161`,
  `wire_witness_person.rs:167`, `wire_witness_restart.rs:38`, `rns_witness.rs:185`, `live_tests.rs:1251`
  set `device_class: BudgetClass::Home` (Off) so every existing suite keeps its unshaped behaviour; only the
  new witnesses use `Server`.

**Host API**: `MeshConfig.device_class` (new, required). Breaking for every `MeshConfig` literal; with Server
the only external one, MINOR is defensible, but say it in the CHANGELOG (memory: version bump follows who
adopted).

**Telemetry**: no new token. Existing: `mesh_shape_asked_idle`, `mesh_shape_shaped`, `mesh_shape_offer_declined`
(now should read zero on a node).

**Witnesses**
- `node_with_no_host_policy_gives_a_shaped_only_dialler_a_shaped_link`: node B `shaping: None,
  device_class: Home`; node A `ShapingPolicy::for_node(Home,..).with_position(ShapedOnly)`. Assert B's book
  `is_shaped && is_asked`, cells flow both ways, `mesh_shape_offer_declined == 0`.
  **Mutation**: restore `shaping: None → no shaper` (or drop the `asks` term in book row 6) → A closes
  `mesh_shape_unshaped_link`/B answers off → witness red. Run the mutation once, record it in the commit body.
- `asked_link_closes_ten_minutes_after_the_last_real_frame_cover_not_counting`: virtual clock; real frame
  at t0, only cover after; closed at `t0 + 600 s (+ spread)`, not before; a real frame at t0+599 s moves it.
  (A book-level version may exist; this one is through `Mesh::start` with `None`.)

**Size**: M, ~250 lines (half test-builder churn).

### #1140 — a server with no saved choice shapes, and its relay carries

**Edge changes** (on top of #1141, which already makes `None → for_node(class, owned, false)`)
- Nothing new in `Mesh::start`; this commit is the witness, the #1110 pin, and docs.
- **#1110** (`book.rs:226` `for_node`, `shape/mod.rs:163` `offers_by_default`). CC 5.4.3: "on by default for
  the `server` class"; a seat's hardware class is server, and `seat` is a link class offered only between two
  proved seats. So the CC-conformant answer is: **`for_node(Seat, ..)` offers** (`offers_by_default` matches
  `Server | Seat`). the maintainer's 0.6.6 choice to keep canonical-1 unshaped is then a *saved host choice*
  (`with_position(Off)`), and under #1141 that Off seat still accepts any asking peer. This is a cost decision
  (#1110: ~21 GB/link/month at server class, 8-link cap) and needs the maintainer's word before the pin. Witness pins
  whichever he picks: `for_node(Seat, true, false).position() == Offering` (or `Off` with the doc line on
  `for_node`).
- Production consequence to state in the release note: with this cut, **every server that never ran setup
  shapes server↔server links by default.**

**Telemetry**: none new.

**Witnesses**
- `a_default_server_shapes_and_forwards_a_conp`: three nodes R, N1, N2 with `shaping: None,
  device_class: Server`, `onion: Some(default)`, valid hop keys; links R–N1 and R–N2 come up shaped (book
  `is_shaped`). N1 builds a packet with `onion::sender::build_publication` over the route [R, N2, N1]
  (hop keys from the test's facts) and sends it to R as its own `SendShaped`. Assert at R
  `onion_forwarded == 1`, `onion_unshaped_link == 0`; at N2 `onion_exit_*`. Base on
  `wire_witness_onion.rs::node_a_payload_crosses_three_relays_over_shaped_links_and_arrives` (l.211), with
  the explicit `policy()` (l.114) replaced by `None`.
  **Mutation**: `device_class: Home` for R → R's links run unshaped → `onion_unshaped_link` at R → red.
- `for_node_seat_position_is_pinned` (book tests, l.~2709 neighbourhood).

**Size**: S–M, ~150 lines (mostly the witness).

### #1143 — a phone's relay facts at runtime

**Edge changes**
- `src/mesh/wire/onion.rs`: `OnionWire::set_device(&mut self, d: DeviceRelay)`; `OnionIn::Device(DeviceRelay)`.
  `relay_decision` (l.~180) already reads `cfg.device` per frame, so the next frame sees it.
- `src/mesh/node.rs`: `OnionMsg::Device(DeviceRelay)` into `onion_loop` (l.2236);
  `MeshHandle::set_device_relay(&self, d: DeviceRelay) -> Result<(), &'static str>` beside `onion_submit`
  (l.6861); refused `onion_not_configured` with no onion config.
- CC 5.4.6 also says a phone "reports no capacity otherwise": the same call must flip the shaping book's
  `relay_offering` (free-slot reports / referability). Add `ShapeCmd::RelayOffering(bool)` → `ShapingBook`
  setter, fed from the same handle call (`Phone{wifi && charging}` or the owner's `On`).
- Rename semantics in the doc: `wifi` means "on Wi-Fi that is not metered" (CC: "Wi-Fi that is not metered").
  Keep the field name, fix the doc.
- Out of scope, say so in the doc: switching budget class `PhoneWifi ↔ PhoneCellular` at runtime.

**Host API**: `MeshHandle::set_device_relay(DeviceRelay)`. Host contract doc (module header of
`wire/onion.rs`, item 1): the input is required on a phone; until called, a phone relays only if the start
config said Wi-Fi+charging.

**Telemetry**: `onion_device_facts_set` (count, Scope::Node). Existing `onion_relay_device_policy`.

**Witnesses**
- `a_phone_relays_only_while_on_wifi_and_charging_and_the_change_applies_on_the_next_frame`: node R as phone
  (`DeviceRelay::Phone{false,false}`), shaped link to a sender; frame 1 → `onion_relay_device_policy`;
  `set_device_relay(Phone{true,true})`; frame 2 → `onion_forwarded`; set back `{true,false}`; frame 3 →
  refused. Mutation: make `set_device_relay` a no-op → frame 2 refused → red.

**Size**: S, ~150 lines.

### #1142 — seat from the roster; the opt-out row's terms

**Edge changes**
- `src/mesh/wire/onion.rs`: remove `OnionConfig.seat` (Server never names it, it uses `..Default`, so Server
  compiles unchanged). `OnionWire` gains `seated: bool` (false until the roster answers), set by
  `OnionIn::Seats { seated: bool }`. `relay_decision(cfg, seated, has_key)`.
- `src/mesh/node.rs` `onion_loop` (l.2236–2290): on start and on the existing fetch tick, read
  `store.serve_seats()` (port l.1336; persist adapter l.2476 reads `genesis_in_force().seats()`) and feed
  `Seats { seated: seats.contains(&me) }`. `Unavailable` keeps the last answer and counts
  `onion_seat_read_waiting`.
- Row terms, pure: `src/onion/hop_key.rs` `pub fn route_row_terms(relay: RelaySetting, seated: bool, hop:
  Option<&OwnHopKey>) -> Result<RouteRowOnion, &'static str>` with `RouteRowOnion { onion_hop_xwing_pubkey:
  Option<[u8;1216]>, onion_relay_opt_out: bool }`:
  - seated: hop key present, no marker; `OptedOut` on a seat → `Ok` with the key (the seat relays; the
    setting is ignored) plus a counted `seat_opted_out` on the node, never a row with the marker;
    seated with no hop → `Err(seat_without_hop_key)`;
  - non-seat `OptedOut`: `{None, true}` — the key withdrawn on the same row;
  - otherwise `{Some(key), false}`.
- `MeshHandle::onion_route_terms(&self) -> Result<RouteRowOnion, &'static str>` (reads live `seated`), and
  `onion_hop_key()` (l.6929) returns `None` for an opted-out non-seat (today it returns the key regardless).
- Deal side needs nothing in edge: `layers::is_relay` (l.98) already drops `opted_out`; persist's route read
  sets it from the marker.

**Host API**: `MeshHandle::onion_route_terms()`; `OnionConfig.seat` removed.

**Telemetry**: `onion_seat_read_waiting`, existing `seat_opted_out`, `seat_without_hop_key`,
`onion_relay_opted_out`.

**Witnesses**
- `a_seated_node_configured_opted_out_still_relays`: mem store `serve_seats` names R; R's config
  `relay: OptedOut`; shaped CONP → `onion_forwarded`. Mutation: read the host flag instead of the roster →
  `onion_relay_opted_out` → red.
- `a_node_leaving_the_roster_stops_bypassing_its_opt_out`: roster drops R at the next tick → refused.
- `an_opted_out_non_seat_publishes_the_marker_and_no_key_and_is_not_dealt`: `route_row_terms` gives
  `{None,true}`; feed facts built from those terms (`opted_out: true`, `onion_hop_xwing_pubkey: None`) to
  `OnionIn::Relays`; R is in no layer of the deal. Mutation: terms keep the key → `hop_key_valid` true but
  `opted_out` still drops it; so mutate `is_relay`'s `!c.opted_out` too, in a separate run, and record both.
  The persist round trip (row admitted with the marker) waits on the persist ask.
- `route_row_terms_table`: the six cases above.

**Size**: M, ~300 lines.

### #1145 — the reuse tokens

**Split (written in the commit and in `hop_key.rs`'s header)**
- *In-row, at admission*: persist (`occurrence.rs:509`, both tokens, every key on the row CC names).
- *Edge, own key at start*: `OwnHopKey::resolve` checks the hop key against this node's own transit key,
  Reticulum X25519 and Ed25519 (`layer.own_keys()`) and its signer's pinned keys where edge holds them; a
  repeat refuses the start with the token of the half.
- *Edge, a peer's key at use* (cross-row, CC 3.3.6.2 "a consumer that finds the hop key equal to any key on
  the identity's current occurrence treats the node as carrying no valid hop key"): in
  `OnionWire::on_relays` (wire/onion.rs l.~560), count the half's token and treat the relay as no valid hop
  key.

**Edge changes**
- `src/onion/tokens.rs`: `HOP_ML_KEM_768_REUSE = "onion_hop_ml_kem_768_reuse"`, `HOP_X25519_REUSE =
  "onion_hop_x25519_reuse"`.
- `src/onion/hop_key.rs`: replace `hop_key_valid -> bool` with `hop_key_check(hop, others) -> Result<(),
  &'static str>`, ML-KEM half first (persist's order). Prefer calling persist's
  `ciris_persist::federation::self_at_login::check_xwing_halves(XWingKeyRole::OnionHop, ..)` and mapping its
  `code()`: one rule, one implementation (memory: fix the class). `HopKeyError::Reuse(&'static str)`; `token()`
  returns it. `MeshError::OnionHopKey` carries the token.
- `src/store_port.rs` `OnionRelayFacts` (l.978): add `other_keys: Vec<Box<[u8]>>` (the occurrence's Reticulum
  keys, `encryption_pubkeys` halves, signer keys) so the use-time check covers "any key on the identity's
  current occurrence". Default empty; the persist adapter fills it when `onion_relays` exists.

**Telemetry**: the two registered tokens.

**Witnesses** (one per token, per site):
- `own_hop_key_reusing_the_transit_ml_kem_half_refuses_the_start_with_onion_hop_ml_kem_768_reuse`; same for
  the X25519 half (build a 1216-byte key sharing one half, as the existing test at hop_key.rs l.~140 does).
- `a_relay_whose_hop_key_repeats_another_key_on_its_occurrence_is_not_dealt_and_counted_by_half`.
- Mutation: swap the two halves' tokens → both witnesses red.

**Size**: S, ~200 lines.

### #1146 — onion rides shaped frames; routes rotate on the global clock (with #1062)

**What exists**: receive side refuses bare CONP (`OnionWire::on_frame` step 1, peer.rs l.3221, node.rs l.2661);
send side uses only a shaped link (`onion_carry_out` l.2309). Routes are drawn **per packet**
(`pick_route` with a fresh RNG draw in `on_submit`), not per period.

**Edge changes**
- Rotation: `OnionWire` keeps `route: Option<(period, [RouteHop; 3])>`; `on_submit` reuses it inside the period
  and redraws only when `period_of_ms(now)` changes (`onion/mod.rs` `PERIOD_SECONDS = 3600`, CC 5.4.6 item 3
  `period = floor(unix/3600)`). The guard (hop 1) is exempt once #1062's sticky guard lands. Edge case to pin:
  a packet built at `period p` and peeled after the boundary; `relay.accept(.., period)` must keep accepting
  `p-1` (check `onion_period_mismatch` behaviour at the boundary before changing anything).
- "Only inside shaped frames": already true; this cut adds the witness and makes `OnionOut::SendShaped` the only
  path (no other emitter of `CONP`).
- Standing layer links: **not buildable from the text** (fact 4). The cut ships rotation + the witnesses, and
  names the dialler as owed on CC text.

**Telemetry**: `onion_route_rotated` (count at each redraw).

**Witnesses**
- `routes_rotate_at_the_period_boundary_on_the_global_clock`: two `OnionWire`s with different start times and
  seeded entropy; submits at `boundary − 1 ms` reuse each sender's route; the first submit at `boundary`
  redraws; both senders redraw at the same instant. Mutation: key the cache on `start_ms`-relative periods →
  red.
- `no_onion_bytes_leave_outside_a_shaped_cell`: MemNet tap on every raw message; run a 3-relay delivery; assert
  no sealed message on any link opens to plaintext starting `CONP` unless it came out of a shaped cell
  (check at the seal layer: every `CONP` plaintext was in a `ShapeCmd::EnqueueOnion`). Mutation: send
  `SendShaped` raw when no shaped link exists → red.

**Size**: M, ~250 lines.

### #1062 — the layer deal's cap and the guard

**Edge changes (buildable)**
- `src/onion/layers.rs` `deal_layers`: drop the per-layer cap (CC 5.4.6 item 4: "there is no steward cap");
  `cap_factor` leaves `OnionConfig` and `DEFAULT_CAP_FACTOR` goes. The deal is a pure function every node shares,
  so it changes in one release; no node sends today (one canonical, floor fails), so 47.5 is the release.
- `formal/onion_layers/*` proves the retired rule. Per the #1062 comment, `Route.tla` (model first) is owed
  **before** the walk. Either the model lands first in this cut, or this cut ships only the cap removal and
  marks `formal/onion_layers` as checking the retired rule (CLM-onion-layer-model is already re-staged at CC).
- CC side note for the lead: `mesh_config_keys.tsv` still lists `onion.cap_factor` (default 2). That row is stale
  against the rc24 text.

**Blocked on text (do not invent, per #1062)**: how the two guards are used for one packet; "outside any room
the route serves"; what "answers" means for dropping a guard; the hash that assigns standing relay links.
Guard selection also needs a store read of the sender's consented relay contacts that does not exist.

**Witnesses**: `the_deal_caps_no_layer` (nine candidates, mixed seats, every relay that passes the two owner
filters is dealt); the floor witness stays.

**Size**: M for the cap + model; the walk is L and is not in this cut unless the text arrives.

### #1144 — end-to-end cover (blocked; answer to CC's question in §4)

Nothing buildable that does not invent a number or a wire form. Recommend: no code in 47.5; edge sends CC the
list in §4. If the lead wants plumbing, the only safe piece is the counters (`onion_cover_sent`,
`onion_cover_dropped`) and a `cover: Option<CoverRate>` field defaulting to `None`, and that is plumbing the
text may reshape.

### #1138 — transit sessions carry the contact secret (largest)

**Edge changes**
- `Cargo.toml` l.17: `ciris-keyring` features `["software", "pqc-ml-dsa", "link"]`.
- **The store, once per node.** `src/mesh/keys.rs` `NodeLinkKeys` gains `link_slots: LinkSlotsPlace { alias:
  String, dir: PathBuf }` (no default: the host places it in a no-backup directory). `Mesh::start` calls
  `LinkSlots::open(alias, dir, me)` once and keeps `Arc<LinkSlots>` in `NodeIdentity` (peer.rs, `self.node`).
  Any `OpenRefused` **fails the start** (`MeshError::LinkSlots(OpenRefused)`, token
  `mesh_node_link_slots_<code>`): FSD-009 §5.5 "while `open` refuses, the caller runs no session with any
  peer". Edge never calls `NoSlot::for_a_build_with_no_slot_store()` and never calls `Responder::accept` or
  `Initiator::start` from a path that has not consulted the store (`Responder::accept` calls that constructor
  internally).
- **`src/mesh/handshake.rs`** (the driver):
  - Initiator: `InitiatorHandshake::start` takes `slots: &LinkSlots, peer: &str`. `slots.hold(peer)`:
    `Ok(None)` → `Initiator::start` as today; `Ok(Some(h))` → `h.offer()` → `Initiator::start_link(..,
    offer.fresh(), ..)`; `Err(Busy)` / `Err(Refused(_))` → no dial (FSD §4.4 step 1).
    New stage `LinkPending { pending: InitiatorLinkPending, attempt: Option<LinkAttempt> }`. On msg2:
    `InitiatorOffer::finish` (gives `LinkRequired` for a msg2 without the flag) → `offer.open(f_r, x,
    caller_part)` → `attempt.settle(proof_r)`:
    `Done{key}` → `msg4(proof_i)`, `complete(key)`, CTKC; `Moved{key, reply}` → `msg4(reply)`, `complete`, CTKC;
    `Wait(a)` → `msg4(proof_i)`, keep `a`, wait for msg5; `Closed` → close. On msg5: `read_msg5` → `settle` →
    `Done|Moved` → `complete` → CTKC; anything else closes. `InitiatorStep` gains `SendParts(Vec<Vec<u8>>)`
    for msg4 without keys.
  - Responder: replace `Responder::accept` with `Responder::open` **once per link**, then after the store's
    route answer: no offer → `slots.no_slot(peer)`: `Some(t)` → `opened.answer(t, ..)`; `None` → refuse
    `LinkRequired`. Offer → `slots.hold_to_answer(peer)`: `Slot(h)` → `h.fresh()` → `opened.answer_link(..,
    f_r, ..)` → `h.answer(f_i, pending.x(), pending.caller_part())` → `pending.msg2(proof_r)`; `NoSlot(t)` →
    `opened.answer(t, ..)` (initiator refuses). On msg4: `read_msg4` → `attempt.settle` → `Done|Moved` →
    `complete(key, moved)` → `(ResponderState, Option<msg5>)`; `Wait|Closed` → close.
  - `transit_token` (l.120): add `TransitError::LinkRequired => "link_hs_link_required"`.
- **`src/mesh/peer.rs`** (the session):
  - `accept_pass` (l.1340–1385) today calls `accept` **twice** (first pass records the key id, then the store
    lookup, then a second `accept` with fresh randomness). That breaks caller rule 2 (`hold_to_answer` would
    answer twice → `AlreadyAnswered`) and decapsulates twice. New: `Responder::open` once, keep the
    `ResponderOpened` in `Pending::Lookup` (l.583/1378/1671), answer once after the route answer. A second
    msg1 on a link closes it (`mesh_peer_second_msg1`). Side win: one decapsulation per msg1.
  - Responder between msg2 and msg4 has **no seal** (FSD §4.4: no key before msg4). Today any non-CTKX,
    non-plain frame before keys fails `mesh_peer_unexpected_before_keyed`. New: in that state, sealed frames are
    held in a bounded queue (count and bytes; reuse E1 item 9's hold bound, memory "seal hold bound" 256 KiB),
    opened in order after `complete`; overflow refuses by name and closes (`mesh_link_hold_full`), never trims.
  - msg5 at the initiator arrives unsealed (it has no keys) through `on_part` → `on_answer_part`; msg3 still
    arrives sealed (l.1533) and is unchanged. Dispatch by stage, not by guess.
  - The handshake budget (`on_tick`, l.1120; `handshake_timeout_ms` 15 s) must count the new stages as unkeyed so
    an attempt ends and its hold drops (FSD §7.7, §8.8). Dropping `LinkAttempt`/`Hold` on `fail()` gives the
    half up.
  - `settle` does an fsync. Run it (and `trade_complete`, `remove`) off the async worker
    (`tokio::task::spawn_blocking` with the attempt moved in, or `block_in_place`); a stalled disk must not stall
    every link's task.
- **Trade surface** (`src/mesh/contact.rs`, new, plus `MeshHandle` methods beside `set_owned` l.7115):
  `contact_trade_begin() -> Result<ContactHalf, ContactError>` (`ContactHalf::bytes() -> &[u8;32]` to show);
  `contact_trade_complete(peer, half, theirs: [u8;32]) -> Result<Traded, ContactError>`;
  `contact_confirm(peer) -> Result<SlotReport, MeshError>` (dial, run the one session in the room, report
  `proven`); `contact_remove(peer) -> Result<SlotRemoved, ContactError>` (doc: only on the person's act);
  `contact_report(peer)`, `contact_store_report()`. Free `contact::remove_store(alias, dir)` for a mesh that
  cannot start (the person's way out, FSD §5.8). Nothing returns or logs a value.
- **Evidence**: `CLM-transit-contact-secret` row for the calling side once the evidence file question (fact 5)
  is settled; cite `handshake.rs#InitiatorHandshake::start` and `#ResponderHandshake::answer`.

**FSD-009 §6.1 calls as re-cut for 24.1.0, and where each lands**

| Call (verify 24.1.0) | Edge site |
|---|---|
| `LinkSlots::open(alias, dir, local_name)` | `Mesh::start`, once; `local_name = me` |
| `slots.trade_begin()` → `TradeHalf` | `MeshHandle::contact_trade_begin` |
| `slots.trade_complete(peer, half, &theirs)` | `MeshHandle::contact_trade_complete` |
| `slots.remove(peer)` | `MeshHandle::contact_remove` (person's act) |
| `LinkSlots::remove_store(alias, dir)` | `contact::remove_store` (no open store) |
| `slots.hold(peer)` → `Option<Hold>` | `InitiatorHandshake::start` |
| `hold.offer()` → `LinkOffer`; `offer.fresh()` | same; `f_i` into `Initiator::start_link` |
| `Initiator::start_link(.., f_i, ..)` → `(InitiatorOffer, msg1)` | same |
| `InitiatorOffer::finish(msg2, decap3)` → `InitiatorLinkPending` | `InitiatorHandshake::on_parts` |
| `offer.open(f_r, x, caller_part)` → `(LinkAttempt, proof_i)` | same |
| `attempt.settle(proof)` → `Done/Moved/Wait/Closed` | initiator after msg2 and msg5; responder after msg4 |
| `pending.msg4(proof)`, `pending.read_msg5`, `pending.complete(K_L)` | initiator stages |
| `Responder::open(..)` → `ResponderOpened` | `peer.rs::accept_pass`, once per link |
| `opened.link_offer()` / `require_link()` | responder branch |
| `slots.hold_to_answer(peer)` → `Answering::{Slot, NoSlot}` | responder, msg1 that offered |
| `slots.no_slot(peer)` → `Option<NoSlot>` | responder, msg1 that did not offer |
| `AnswerHold::fresh()`, `AnswerHold::answer(f_i, x, caller_part)` | responder, slot path |
| `opened.answer_link(static, f_r, ..)` → `ResponderLinkPending`; `pending.msg2(proof_r)` | same |
| `opened.answer(NoSlot, ..)` | responder, no-slot paths only |
| `pending.read_msg4`, `pending.complete(K_L, moved)` → `(ResponderState, Option<msg5>)` | responder |
| `NoSlot::for_a_build_with_no_slot_store()`, `Responder::accept`, plain `Initiator::start` without a lookup | **never** |

**§8 caller rules only edge can keep, and where**

| Rule | Edge site |
|---|---|
| 2 — one msg1 answered per link | `peer.rs::accept_pass` single `open`; `mesh_peer_second_msg1` |
| 3 — one msg2, at most one msg5 per handshake | initiator stage machine in `handshake.rs`; a second of either closes |
| 6 — durable storage, no backup/sync, no fork-without-exec while a store/hold lives | `LinkSlotsPlace` doc + host contract (Server) |
| 7 — no downgrade: a slot in any state refuses a session without it | the lookup-before-answer order; never the no-slot constructor; `Refused(_)` ≠ absent |
| 8 — attempts end at the handshake budget | `peer.rs::on_tick` covers the new stages; drop hold on fail |
| §7.8 — sealed frames before msg4 held, not dropped, bounded | `peer.rs` pre-msg4 hold, `mesh_link_hold_full` |
| 9 — the trade's bytes reach nobody else; one session in the room ends it | `contact_confirm`; nothing logs a half |
| 10 — one name, one device | slot name = `me` / `route.peer`; check fact 7 |

**Telemetry** (prefix `mesh_` so `tools/token_list.py` lists them; `link_hs_*` is not on its prefix list):
`link_hs_link_required`; `mesh_node_link_slots_<OpenRefused::code>`; `mesh_link_slot_<LinkSlotError::code>`
with `refused` split by `SlotRefusal::code` (`mesh_link_slot_refused_damaged|malformed|unsupported|unreadable`);
outcomes `mesh_link_mixed`, `mesh_link_moved`, `mesh_link_msg5_sent`, `mesh_link_msg5_taken`,
`mesh_link_no_match_closed`, `mesh_link_fourth_proof_closed`, `mesh_link_held_before_msg4`,
`mesh_link_hold_full`, `mesh_link_trade_completed`, `mesh_link_removed`. All through `sh.rec.refused/count`
(the #1059 path, `gauge.rs`).

**Witnesses** (two in-process nodes over MemNet, temp dirs for stores)
1. `traded_pair_confirms_and_both_ends_step`: trade, `contact_confirm`; both `proven`; a second session works.
   "Steps at both ends": copy A's slot file before session 2, restart A on the copy after it → session 3 needs
   a move (`mesh_link_moved` at A) — proves the stored value changed.
2. `slot_removed_at_one_end_only_refuses_link_required`: B removes; A↔B session refused at A
   (`link_hs_link_required`, A offered, msg2 without flag) and, dialled the other way, at A as responder
   (msg1 with no offer). Mutation: map `None` from `no_slot` to "answer as today" → red.
3. `session_without_the_secret_to_an_end_that_holds_one_is_refused_in_the_handshake`: covered by 2's second
   direction; plus a raw msg1 with `caps = 1`.
4. `a_refused_slot_refuses_every_session_never_no_slot`: corrupt A's slot file → `Refused(Damaged)` →
   `mesh_link_slot_refused_damaged`, no keys. Second case `Unreadable` (replace the file with a directory, or a
   permission; confirm which variant verify gives). Third: a second `LinkSlots::open` on the same dir in-process
   (`Locked`) → `Mesh::start` fails `mesh_node_link_slots_locked`. Mutation: treat `Refused(_)` as no slot →
   red.
5. `a_responder_behind_sends_msg5_and_the_initiator_takes_it`: drop msg4 once at the MemNet layer (session 1
   fails, initiator stepped, responder did not); session 2: `mesh_link_msg5_sent` at responder,
   `mesh_link_msg5_taken` at initiator, keyed.
6. `frames_overtaking_msg4_are_held_and_opened_after_complete`: delay msg4 behind a Resource/Datagram-lane
   sealed frame; it is delivered after keying, not dropped. Mutation: drop instead of hold → red.
7. Unchanged vectors: `transit_ctkx_v2_v1.json` and `transit_seal_frame_v2_v1.json` replay (FSD §4.6).

**Size**: L, ~1,200–1,500 lines (handshake.rs ~400, peer.rs ~350, contact.rs + handle ~250, witnesses ~500).

---

## 2. Server changes (list for the lead to send)

All paths `~/CIRISServer-07`.

| Issue | Where | Change |
|---|---|---|
| #1140/#1141 | `src/mesh_runtime.rs:111-117` (`choices`) and `src/compose.rs:971`, `src/python.rs:569-570` | Pass the class always, not only with saved choices: a new `MeshStart.class: NodeClass` (= `NodeClass::of_host()`), `choices` stays the saved choice. |
| #1140/#1141 | `src/mesh_runtime.rs:907-909` | Add `device_class: s.class.budget()` to edge's `MeshConfig`; keep `shaping: s.choices.map(..)`. Update the log text at l.941-944 ("no first-run choice; no shaper" is no longer true). |
| #1140 (#1110) | operator config for canonical-1 | If the maintainer keeps canonical-1 unshaped, it needs a **saved** choice `shaping: Off` (today it relies on having no choice). Under #1141 it still accepts asking peers. |
| #1142 | `src/mesh_runtime.rs:739-747` (`BindTransport`) | Build the onion members from `handle.onion_route_terms()` (or, before start, `ciris_edge::onion::hop_key::route_row_terms(relay, seated, Some(&hop))` with `seated = engine.is_canonical(..)` as setup_options.rs:505 reads it): no hop key and the marker for an opted-out non-seat. Needs the persist field below. |
| #1142 | `src/mesh_runtime.rs:914-933` | Nothing required (`seat` is no longer read; `..Default` keeps it compiling). Keep `setup_options.rs:437` as the wizard's guard; edge no longer depends on it. |
| #1143 | `src/mesh_runtime.rs:921-930` | Initial `DeviceRelay::Phone{wifi, charging}` from the host's real facts, not `charging: false`. |
| #1143 | `src/python.rs` (mobile FFI) + `MeshRuntime` | New call `set_device_facts(unmetered_wifi: bool, charging: bool)` → `handle.set_device_relay(..)`, driven by the mobile host's network/charging callbacks. `setup_options.rs` `of_host` TODO (l.~105) is the same input for the class. |
| #1138 | `src/mesh_runtime.rs` near l.716 (transit seed) | Place `link_slots: LinkSlotsPlace { alias, dir }` in a **no-backup, no-sync** directory (Android no-backup dir; Apple excluded from backup; elsewhere outside `identity_dir` if that is backed up). One alias per directory, opened by one program (Apple keychain prompt hangs a headless host, FSD §5.1). |
| #1138 | new routes (e.g. `/v1/contacts/{peer}/link/begin`, `/complete`, `/confirm`, `DELETE`) | The trade UI: show 32 bytes (QR), read the other's, call edge; removal only behind the person's explicit act; show `proven` and `hardware_backed`. |
| #1138 | start failure path | A `mesh_node_link_slots_*` start refusal must surface to the person with the remove-store way out (`ciris_edge::mesh::contact::remove_store`). |
| #1138 | process model | No fork-without-exec while the mesh runs (`std::process::Command` is fork+exec; fine). |
| #1144 | `src/setup_options.rs` anonymous section (l.~190-220) | When CC states the rate, the wizard states cover's cost at the anonymous choice. Nothing now. |

**Persist asks** (separate from Server): (a) `BindTransport.onion_relay_opt_out: bool` writing exactly
`{"opt_out": true}` and refusing it beside an `onion_hop_xwing_pubkey`; (b) an owner-age read for
`OnionRelayFacts.owner_aged`; (c) the occurrence's other keys for #1145's use-time check (or edge reads them
itself through the adapter); (d) a door for the tier's exit (`onion_exit`), already tracked as "pending persist".

---

## 3. Order, dependencies, shared files, conflicts

```
#1141 ──► #1140 ──► #1146 (rotation + witnesses)
                     ▲
#1062 (cap removal, model) ──┘           #1144: blocked on CC text
#1143   (independent)
#1142   (independent; row needs persist ask (a))
#1145   (independent; use-time needs OnionRelayFacts widening)
#1138   (independent of all the onion work)
```

Suggested commit order, one commit per issue: **#1145 → #1143 → #1142 → #1141 → #1140 → #1062 → #1146**, then
**#1138** on its own (it can run in parallel in a second worktree; its files barely overlap).
- #1145, #1143, #1142 all touch `src/mesh/wire/onion.rs`; serialise them in that order (smallest first) to keep
  rebases trivial. #1142 and #1143 both add an `OnionIn` variant and a handle method; same commit series, separate
  commits.
- #1141 and #1140 share `Mesh::start` and the test builders. #1141 carries the builder churn; #1140 is witness +
  #1110 pin + docs.
- #1146's route cache sits in `OnionWire::on_submit`, which #1062 also touches (`ensure_deal`, `cap_factor`);
  #1062 first.
- #1138 touches `Cargo.toml`, `handshake.rs`, `peer.rs`, `node.rs` (start + handle), `keys.rs`, new
  `contact.rs`. Only `node.rs` overlaps the onion series (different regions).

**Conflicts with the MLS work** (`src/rooms/mls`, call keys, `src/mesh/hidden/derive.rs`): none of these issues
edit those files. `src/call/inner.rs` uses `transit::link_seal_key` and is untouched by #1138 (the per-frame seal is
unchanged). Exposure is the shared test builders: if MLS witnesses build `MeshConfig` through
`tests.rs::config`, #1141's new field lands there; rebase whichever is second. `mls/47.5` shows no commits past
next/47.5 at the time of reading.

**Conflicts with the cleanup work** (`cleanup/47.5`: T1 manifest/doc debris, T2 dead modules
`reachability.rs`, `runtime_budget.rs`, `transport/av_backpressure.rs`, `wire/replication_counters.rs`):
- `Cargo.toml`: cleanup rewrites the dependency block; #1138 adds the keyring `link` feature (one line). Land
  after cleanup's T1 or resolve by hand.
- `docs/TELEMETRY_TOKENS.md` is generated by `tools/token_list.py` (cleanup reworks it, with a `check` mode).
  Never merge it; regenerate after each rebase. Every new token here uses a listed prefix (`mesh`, `onion`)
  except `link_hs_link_required` (follows the existing `link_hs_*` family, which the script does not list; ask
  cleanup whether to add `link` to `PREFIXES`).
- cfg(test) moves: `hop_key.rs` and `book.rs` keep inline `mod tests`. If cleanup moves them to `_tests.rs`
  files, #1145 and the #1110 pin must follow; put new tests in the moved files, or land after the move.
- No dead module of T2 is touched here.
- Release gates also run source-scan suites (memory: gate source-scan suites); run `token_list.py check` and the
  log-citation scans on each commit.

---

## 4. #1144: what CC 5.4.6 item 8 leaves out

The text (rc24, part 5, 5.4.6):
- item 1: an anonymous node "sends end-to-end cover packets by default, at the steady rate whose cost item 8
  states, since it carries no media and the cover is what protects it against a relay it did not choose."
- item 8: "The cover is a steady rate of packets to a random relay that is on by default for an anonymous node
  and costs a share of a home's shaped budget. Without it a hostile relay narrows the set of possible
  senders." and "What stands between such a seat and the node's traffic is the end-to-end cover of item 1."
- CC#202's status comment at rc22 lists "the cover rate" among build questions with no text; constants.tsv has no
  cover row; CLM-anonymous-e2e-cover is `staged` "at the stated rate".

**Derivable, with the sentences:**
- *Packet size*: 15,296 bytes, the one packet length (item 3: "A packet is 15,296 bytes at every hop"). A cover
  packet that a relay "can't tell from real" must be that packet.
- *Carriage*: `"CONP" ‖ packet` fragmented into the shaped link's `SHPF` frames (item 3, "The carriage"); 11
  cells per packet at the 1,400-byte frame (`carriage.rs` `CELLS_PER_FRAME`).
- *Route length*: three hops (item 4: "A route has exactly three hops"), hop 1 the sender's guard; so a cover
  packet's first hop is the guard, the same link real packets take.
- *Who*: every anonymous node, any class, phone on Wi-Fi included (item 1; CLM-anonymous-e2e-cover).

**Missing (edge cannot derive any of these):**
1. **The rate.** "costs a share of a home's shaped budget" names a cost bound, not a number: no share, no
   packets per period. A home link is 2,800 B/s (5.4.3 table); one packet is ~5.5 s of a whole home link, so the
   share is the whole question. Also unstated: whether the share is of one link's budget or of the home's
   eight-link total, and whether it differs on a phone (item 1 allows a phone on Wi-Fi at 1,400 B/s).
2. **The distribution, and how real packets relate to it.** "Steady" does not say constant interval or Poisson
   (shaped links use Poisson, 5.4.3 item 3), nor whether a real packet **takes a cover slot** (total rate
   constant) or is **added** (then the rate bump is the signal cover was meant to hide from a hostile relay).
   Also whether the sender's per-hop mixing delay (`delay_ms`) is drawn for cover as for real.
3. **The exit's drop rule (the wire form of "cover").** The packet has no cover marker: routing-block `flags` are
   `FINAL | MAILBOX | FETCH` and "any other bit … is refused"; the body is `0^16 ‖ len ‖ payload ‖ 0-pad` and
   the exit "refuses a body whose first 16 bytes are not zero". 5.4.3's `type=cover` byte lives in the symbol
   envelope, not in the onion body. So nothing says how the exit recognises cover and drops it without a store
   write (e.g. `len = 0`, or a body type byte inside the payload). It must be inside the body, readable only at
   the exit, or a relay could tell.
4. **The destination.** "to a random relay": uniform over the fold's relays, over the third hop's candidates, or
   the exit of the sender's current route; and whether it may be the sender itself (edge's 46 FSD suggested
   "the default cover packet is the probe (a cover packet whose route returns to the sender)", which conflicts
   with "the exit drops them" and is not in the text).
5. **When the tier is down** (floor or liveness fails): whether cover still flows on the guard link.

Item 1 points at item 8 for the number; item 8 gives a cost class, not a rate. So the answer to CC is items 1–3
as blocking, 4–5 as needed for the witnesses.

---

## 5. #1138 summary for CC/Verify (the asked list)

§6.1's calls and their edge sites are the table in §1 (#1138). The rules only edge can keep are the second table
there. Two points to raise with Verify, not blockers:
- `Responder::accept` and `Initiator::start` remain public and complete a session without the link for a
  slot-holding end; edge's defence is structural (no call site reaches them without the store lookup). A
  `#[deprecated]` or a feature gate on those two in a slot-linked build would make the rule checkable.
- `settle`'s fsync is synchronous; edge will move it off the async worker. If Verify wants a non-blocking shape,
  this is where.

---

## 6. Added 2026-12-15: Server 0.7.1 harness needs, #1147, the candidate knob

Every item states: the edge API, its default, and whether Server (`~/CIRISServer-07`) compiles against it
unchanged. Server pins edge without `mesh-harness` (Cargo.toml l.134/369); its harness build forwards only
`test-anchor` (l.70). So anything gated on `mesh-harness` needs one Server Cargo line:
`harness = ["test-anchor", "ciris-edge/mesh-harness"]` (or add `ciris-edge/mesh-harness` to `test-anchor`).

### 6a. A node can SEND through the onion tier (H1)

**What is there.** `MeshHandle::onion_submit` (node.rs l.6861) and `onion_enable_anonymous` (l.6900) are
complete as calls: submit checks anonymous mode and the tier, queues `OnionMsg::Submit`, `OnionWire::on_submit`
picks a route over the deal and liveness, builds the packet and emits `SendShaped` to hop 1. What stops a host
from sending, in the order it bites:

1. **Enable at start always refuses.** Server calls `onion_enable_anonymous()` right after `Mesh::start`
   (mesh_runtime.rs:955). The deal is built only after the onion loop's first `fetch_relays` (interval
   `ONION_FETCH_EVERY` = 30 s, first tick asynchronous) and liveness needs evidence, so the call races and
   gets `onion_tier_unavailable_floor`. Nothing retries.
2. **No relay set on persist.** `onion_relays` is unimplemented in the persist adapter (§0 fact 1): the deal
   never exists on a real store. Persist v63's `ask::relay::relay_candidates` gives node, seat, opt-out,
   owner, route; it lacks `owner_aged` and the hop/transit keys need the route read (`ask/route.rs`).
3. **Liveness cannot reach the floor.** `is available` needs ≥3 answering relays in each of 3 layers = 9 relays.
   The only evidence wired is `ShapedLinkUp` (node.rs l.2621), one per shaped link up, and a node runs at most 8
   shaped links (CC 5.4.3). The other three CC kinds (route request answered, forward acknowledged,
   self-addressed probe returned) are not wired. Evidence is also given only at link-up, so a link standing
   longer than the 1 h window stops counting.
4. **No first-hop link.** `SendShaped { own: true }` needs an existing shaped link to hop 1 or counts
   `onion_first_hop_unshaped`; nothing dials it. Relays forwarding to layer 2/3 likewise need standing shaped
   links between relays (§0 fact 4).
5. **The exit lands nowhere on persist.** `onion_exit` is unimplemented: the final hop counts
   `onion_exit_pending_persist`. A harness can see the packet arrive; the row is not admitted. The payload must
   also be a pseudonym-signed row (CC 5.4.6 item 9), which needs persist's pseudonym door.
6. Not enforced (correctness, not a send blocker): an announced node can enable anonymous mode, which CC forbids
   ("an announced node never enters anonymous mode").

**Edge changes**
- `MeshHandle::onion_want_anonymous(&self, on: bool) -> Result<(), &'static str>`: latch the choice; the onion
  loop enables at the first tick the tier is available and counts `onion_anonymous_enabled`, or keeps
  `onion_anonymous_waiting` with the per-layer counts. `onion_enable_anonymous` stays (immediate, as today).
  Refuse `onion_anonymous_announced` on an announced node (item 6).
- Liveness: wire the **self-addressed probe** (CC 5.4.6 item 4 names it). The sender builds a 3-hop packet whose
  final hop is itself, remembers its replay tag (bounded, per period), and on receiving it FINAL counts evidence
  for all three relays. No cover marker is needed: the sender recognises its own tag. Probe cadence is a local
  setting (`OnionConfig.probe_every_ms`, default off in production until CC states the cover rate; the harness
  turns it on). Also wire `ForwardAcknowledged` / `RouteAnswered` where those events exist, and re-feed
  `ShapedLinkUp` for standing links each tick.
- Persist adapter `onion_relays` from `ask::relay::relay_candidates` + route reads (coordinate with the
  `build-1108` agent; `owner_aged` waits on persist (§2 ask b); until then the adapter answers `Unavailable`,
  never a guessed `true`).
- Standing links: in production, owed on CC text. For the harness, the host dials relays itself with
  `want_peer` (exists, l.~7062); the anonymous node's policy is `ShapedOnly`, so every link it dials asks.

**API, default, Server compiles?**
| API | Default | Server compiles unchanged? |
|---|---|---|
| `MeshHandle::onion_want_anonymous(bool)` (new) | not wanted | yes (additive); Server should switch l.955 to it |
| `OnionConfig.probe_every_ms: Option<u64>` (new) | `None` | yes (Server uses `..OnionConfig::default()`) |
| persist `onion_relays` / `onion_exit` adapter | — | yes (edge-internal) |

**Witness**: `a_harness_node_sends_after_the_tier_comes_up`: 9 relay nodes + 1 anonymous sender on MemNet
(full-meshed by `want_peer`), `onion_want_anonymous(true)` at start, probes on; the sender enables by itself,
`onion_submit` → `onion_published`, three `onion_forwarded`, `onion_exit_*` at the exit. Mutation: drop the
probe evidence → stays `onion_anonymous_waiting`.

**Size**: M–L, ~600 lines without the persist adapter.

### 6b. Per-packet hop report under `mesh-harness` (H2)

- `src/mesh/wire/onion.rs`: in `on_submit` (and probe builds) emit, under
  `#[cfg(any(test, feature = "mesh-harness"))]`, `OnionOut::Routed(OnionRouteRecord { at_ms, period, kind:
  Publication|Probe, hops: [(PeerRef, layer u8); 3], tag: [u8;8] })`; relays record `(tag-prefix, from link,
  next_dest)` per forward so the harness can join paths across nodes.
- `src/mesh/node.rs`: a bounded ring (1,024, drop-oldest counted `onion_route_log_dropped`) in `Shared`;
  `#[cfg(any(test, feature = "mesh-harness"))] pub fn onion_routes(&self) -> Vec<OnionRouteRecord>`.
- Never compiled into a production build: a route log on an anonymous node is the thing the tier hides.

| API | Default | Server compiles unchanged? |
|---|---|---|
| `MeshHandle::onion_routes()` (harness only) | empty ring | yes; to **use** it Server forwards `ciris-edge/mesh-harness` in its harness feature (one Cargo line) |

**Witness**: the 6a witness reads `onion_routes()` and checks one hop per layer, hop ≠ sender, and rotation per
period (ties into #1146). **Size**: S, ~150 lines.

### 6c. Per-shaped-link cell counters, real vs cover, with bytes (H3)

**What is there**: `Shaper::emitted() -> (real, cover)` (shape/shaper.rs l.435), outbound only, no bytes, not
reachable by the host; `MeshHandle::shaped_links()` gives a count only.

**Edge changes**
- `Shaper`: add `received: (real, cover)` (counted where `ShapeInput::Cell` opens a cell) and
  `real_payload_bytes_out/in`. Sealed bytes per cell are `cell_bytes + SEAL_OVERHEAD` (26); report
  `sealed_bytes_out/in = cells × (cell_bytes + 26)` exactly, and leave the Reticulum packet overhead to the
  harness (edge's `WIRE_OVERHEAD_PER_CELL` = 216 is an estimate, not a measurement).
- `ShapeWire::link_stats(link) -> Option<ShapedLinkStats>`; `shape_loop` publishes a snapshot into `Shared` on
  each wake (no round trip from the handle).
- `ShapedLinkStats { link: LinkHandle, peer: PeerRef, side: LinkSide /* Dialler | Listener */, class, cell_bytes, since_ms, cells_out_real,
  cells_out_cover, cells_in_real, cells_in_cover, payload_bytes_out, payload_bytes_in, sealed_bytes_out,
  sealed_bytes_in }`.
- Exposure: the per-link real/cover split is exactly what shaping hides from an observer; Server exports the
  metrics bag on `/v1/federation/metrics`. So: `MeshHandle::shaped_link_stats()` under
  `#[cfg(any(test, feature = "mesh-harness"))]`; in production the bag gets only node totals of cells and
  sealed bytes (`mesh_shape_cells_out`, `mesh_shape_cells_in`, `mesh_shape_sealed_bytes_out`), no split.
  If the lead wants the split in production, it is a host-local read only and must never reach the export.

| API | Default | Server compiles unchanged? |
|---|---|---|
| `MeshHandle::shaped_link_stats()` (harness only) | — | yes; using it needs the `mesh-harness` forward |
| bag totals `mesh_shape_cells_*`, `mesh_shape_sealed_bytes_out` | always | yes (new tokens only) |

**Witness**: two Offering nodes, one shaped link, virtual clock 600 s: out cells ≈ λ·t within the Poisson bound,
real ≤ `ceil(ρ·λ·W)` per window, `cells_out(A) == cells_in(B)` per kind, `sealed_bytes == cells × (cell+26)`.
**Size**: S–M, ~250 lines.

### 6d. #1147: a link keyed before the peer's announce reads Unknown and is never shaped (lands WITH #1140)

**Cause** (rns.rs l.2391–2403): `path_of` reads `hops_to(peer)` from the path table. The responder (a
canonical) often has **no path entry ever** for a person's node, which may never announce; the dialler can key
before the announce lands. `shapeable` is decided once at `Keyed` (book.rs l.~982) and `path_changed` can only
close a shaped link.

**The link already knows its hops.** Leviculum's `Link` keeps `hops` (leviculum-core `link/mod.rs` l.438):
the responder copies the link request's hop count (`link_management.rs` l.1532), the initiator adopts the proof's
(l.1733). It is not exposed: `LinkInfo` (`node/telemetry.rs` l.31) has `interface_index` and `via_relay` but no
`hops`. `via_relay` is a heuristic ("the one relay heard on its interface"), not proof.

**Fix (recommended): one leviculum fork change + edge.**
- Fork (`CIRISAI/leviculum`, next tag `v0.34.0+ciris.7`): `LinkInfo.hops: u8` filled from `Link::hops()` in
  `link_list()`, or `NodeHandle::link_hops(&LinkId) -> Option<u8>`. Additive. Verify in the fork's tests that a
  TCP neighbour reads 1 at both ends after establishment and 2 through a transport node (the in-memory
  `packet.hops += 1` at receipt makes a neighbour 1).
- Edge `RnsTransport::path_of`: `Direct` if `direct_link_interface` (as now); else the link's own hops (1 →
  `Neighbour`, >1 → `Forwarded`); the path table only if the link is not listed. Rewrite the test that accepts the
  ambiguity (`rns/tests.rs:470-477`).
- Belt (edge-only, second commit if wanted): a link resolved unshaped **because** its path was `Unknown`
  re-offers when `path_changed` reports `Neighbour|Direct`. Costlier than it looks: the link is already carrying
  unshaped frames, so the switch needs the dialler to hold the replication queue, a renegotiation state at the
  responder (today a CSHO on a `Done` link is answered `off`), and a drain. With link-native hops it should be
  unnecessary; build it only if the witness shows a case the hop count misses.

**API, default, Server**: no API change; Server compiles unchanged (Server has no direct leviculum dependency;
the lock follows edge).

**Witnesses**: `rns_witness.rs` (real Reticulum TCP): A and B `device_class: Server`, no saved choice
(post-#1140), B dials A over TCP with A's destination from `prefer`, **announces suppressed until after keying**;
both books `is_shaped`, `mesh_shape_link_not_shapeable == 0`. Mutation: revert `path_of` to the path table →
red. Second case: through a transport node → `Forwarded { hops: 2 }`, unshaped by rule.

**Size**: fork S (~40 lines + test), edge S (~80 lines + witness ~150).

### 6e. Harness knob: direct-link candidates restricted to the reflexive address

**Where**: the pin is leviculum `1f5abc5` (`v0.34.0+ciris.6`); `host_candidates` is at `leviculum-std
src/direct_link.rs:2747` there (l.466 is another checkout), called at l.3145 in the probe task, and the result
goes both into NAT classification (`classify_nat(public, second, &local)`) and into the advertisement
(`Outcome::Probed { local, .. }`). It is private; `DirectLinkSettings` has no switch. So **yes, it needs a fork
change.**

- Fork: `DirectLinkSettings.advertise_host_candidates: bool`, default `true` (the struct is
  `#[non_exhaustive]`, so additive). When `false`, still compute `local` for `classify_nat` (an empty list would
  turn "no NAT" into "unknown" and start allocation probes and birthday sockets), but send
  `Outcome::Probed { local: Vec::new(), .. }`. Same tag as 6d (`+ciris.7`).
- Edge: put the setting on **`RnsConfig`**, not `RnsDirectConfig`: Server builds `RnsDirectConfig` with a full
  struct literal (mesh_runtime.rs:568), so a new field there breaks its build; it builds `RnsConfig` with
  `RnsConfig::new(..)` then assigns fields (l.648), so a field defaulted in `new` does not.
  `pub direct_candidates: DirectCandidates { All, ReflexiveOnly }`, default `All`, mapped in
  `direct_settings` (rns.rs l.1371). Gate it `#[cfg(any(test, feature = "mesh-harness"))]` only if the lead
  wants it impossible in production; then Server must forward `mesh-harness` to set it.
- Caveat for Server's harness: "reflexive only" stops the bypass only if the facilitator sees a non-local
  source. A facilitator on the same host reached over loopback or the LAN reports that address as reflexive, and
  the punch succeeds on it again. The facilitator must sit behind a different address (netns or a second host),
  or the punch target set must also exclude loopback and private reflexive addresses (a second fork switch; say
  if wanted).

| API | Default | Server compiles unchanged? |
|---|---|---|
| `RnsConfig.direct_candidates` | `All` | yes (set after `RnsConfig::new`) |

**Witness**: leviculum-std unit test that the advertisement carries no host candidate with the switch off and the
NAT class is unchanged; edge: two nodes on one host, `ReflexiveOnly`, facilitator in a separate netns where CI
allows (else a mock facilitator that answers a fixed public address) → no direct link forms, the forwarder
carries the link. **Size**: fork S, edge S.

### 6f. Where these go in the order

#1147 lands **in the #1140 commit series**: after #1141, before #1140's witness (fork tag first, then edge's
`path_of`, then #1140 whose witness then runs on real TCP too). 6e rides the same fork tag. 6c is independent
(shaper + handle) and can go any time after #1141. 6a/6b follow #1062/#1146 (they share `on_submit`) and depend
on the persist adapter for real-store runs; on MemStore they run now.

Server list additions: l.955 `onion_enable_anonymous` → `onion_want_anonymous(true)`; harness Cargo feature
forwards `ciris-edge/mesh-harness`; harness sets `rns.direct_candidates = ReflexiveOnly` and places its
facilitator off-host/netns; harness dials relays with `want_peer` for 6a.

## 6. Rulings and answers received after phase 1 (2026-12-15)

**the maintainer (lead session):** canonical-1 SHAPES on 47.5 (#1110 is resolved by #1140: a seat follows the server-class default and offers). No saved Off choice for it.

**Persist (63.2.0):**
- (a) `BindTransport.onion_relay_opt_out: bool` writes `{"opt_out": true}` under `onion_relay`. The producer refuses it alongside an `onion_hop_xwing_pubkey` on the same row; persist is checking whether the door also enforces this.
- (b) An owner-age READ, not a threshold: a node's live owner (kernel `seat::live_owner`) and when that binding entered the receipted head. The floor is edge's sender-local policy (CC states no value). Name and signature follow with the build.
- (c) Call `self_at_login::check_xwing_halves(XWingKeyRole::OnionHop, ..)` yourself over the occurrence keys you read. No new read.
- (d) No exit door: the exit hands the inner publication to the ordinary statement door; every row passes its own door. If edge's receive call needs a sending peer, name the exact call and persist adds a no-peer variant in 63.2.0.

**CC (#1144 and #1146), its reading, with rc24 text to follow:**
- (2) Distribution: Poisson on its own timer. A real packet TAKES a cover slot and never adds one, so the node's onion packet rate is constant.
- (4) A cover packet is an ordinary route with a random exit: it leaves by the node's own sticky guard, the middle hops are drawn from the fold over the standing links, and the exit is drawn uniformly from the relays dealt to the last layer for the period. It is never sent to the guard as exit.
- (5) Tier down (fewer than three relays dealt to any layer): no cover packets. The guard link stays shaped and its link-level cover cells continue.
- (1) Rate: the maintainer picks it. CC proposes the guard link's real share, ρ × the class budget (home 1,400 B/s, one packet about every 11 s; phone Wi-Fi about every 22 s; cellular about every 87 s), and will send the formula. Build with the rate as a parameter.
- (3) EDGE PROPOSES the exit's cover bit: a bit in the exit's own per-hop block (`flags u8` / `reserved[9]`). The exit alone learns it, drops with no store write and no answer; a non-exit hop seeing it set refuses. Send CC the bit and the non-exit behaviour.
- #1146/#1062: EDGE PROPOSES the standing relay-link hash and the relay-link epoch, shaped like the layer deal's hash, on item 7's period clock (`period` = low 32 bits of floor(unix / 3600)). 47.5 ships route rotation on the global clock; standing layer links follow, and the release notes say so.

---

## 7. Phase-1 follow-up (2026-12-15): two CC proposals, the exit's receive call, feat/1108-referrals

### 7.1 CC proposal (i): the exit's cover bit (CC 5.4.6 item 3)

> **The cover bit (edge proposal for CC 5.4.6 item 3).**
>
> The routing block's `flags` gain one bit:
> `flags = FINAL 0x01 | MAILBOX 0x02 | FETCH 0x04 | COVER 0x08`; any other bit, or a non-zero reserved byte, is
> refused, as now.
>
> *The sender.* A cover packet is an ordinary route (item 8). Its sender sets `FINAL | COVER` in the last hop's
> block and leaves `COVER` clear in every other block; `MAILBOX` and `FETCH` are never set with it. Its body is
> the ordinary body with an empty payload, `0^16 ‖ len = 0x0000 ‖ 0-pad`, layered as any body. Every slot, the
> body and every layer are formed as for a real packet, and the sealed block is the same 64 bytes, so no hop but
> the exit can tell.
>
> *The exit.* A packet whose block carries `FINAL | COVER` passes every check a final packet passes, in the same
> order: the shaped link, the period, the replay tag (recorded), the body opened and its sixteen zero bytes
> checked. It is then dropped: no store write, no answer, no forward, no mailbox. It is counted
> `onion_cover_dropped`. A cover body that fails a check is refused under the token a real body would get.
>
> *Any other hop.* `COVER` without `FINAL`, or with `MAILBOX` or `FETCH`, is refused `onion_cover_not_final`:
> the packet is dropped and counted, its replay tag already recorded, and nothing is forwarded. A hop reads only
> its own block, so this can only be a malformed sender's packet.
>
> *Why in the block and not the body.* The block is sealed to each hop under that hop's `k_hdr`, so the exit
> alone reads the bit, and it reads it before it opens the body. A marker in the body would need a body
> format change, and only the exit opens the body anyway.
>
> *Compatibility.* A relay built before the bit refuses `0x08` as malformed. Only an exit reads it, and no node
> sends through the tier before the release that carries the bit, so no exit without it ever meets one.
>
> Known answers: one cover packet through three hops (each hop's peeled block, the exit's drop), and the
> refusal of `COVER` on a non-final block.

Edge site when built: `onion/packet.rs` (`FLAG_COVER`, `FLAGS_KNOWN`), `onion/relay.rs::accept` (after the body
check, `RelayAction::CoverDropped`), `onion/tokens.rs` (`onion_cover_dropped`, `onion_cover_not_final`,
`onion_cover_sent`), `mesh/wire/onion.rs` (the Poisson cover timer at the parameter rate; a real packet takes the
next slot; no cover when the deal is below the floor).

### 7.2 CC proposal (ii): standing relay links and the relay-link epoch (CC 5.4.6 items 4 and 7)

> **Standing relay links (edge proposal for CC 5.4.6 items 4 and 7).**
>
> *The epoch.* The relay-link epoch is the deal's period, `e = floor(unix / 3600)` on the global clock, whose
> low 32 bits item 3 carries as `period`. Links follow the deal, because the layers are re-dealt each period.
>
> *Which links.* For each adjacent pair of layers, `l = 1 → 2` and `l = 2 → 3`: `A` is layer `l` and `B` layer
> `l + 1`, each in deal order (ascending `H(key_id ‖ period)`, the deal's own hash); `n = |A|`, `m = |B|`; `D` is
> the out-degree.
>
> ```
> s_l = SHA-256("ciris:onion:relay-link:v1" ‖ u8 l ‖ u64 e)
> o_l = u64_be(s_l[0..8]) mod m
> A[i] links to B[(o_l + i·D + k) mod m]   for k = 0 .. min(D, m) − 1
> ```
>
> Every node holding the same rows computes the same graph, so a sender walks links it can compute and
> nothing is dialled per route. Each relay of `A` has `min(D, m)` links forward. Each relay of `B` has
> `⌊n·D/m⌋` or `⌈n·D/m⌉` links back. The round-robin deal keeps `|n − m| ≤ 1`, so that is at most `D + 1`.
>
> *D.* A relay's layer links count within the eight (5.4.3). A layer-2 relay holds `D` links forward and up to
> `D + 1` back: `2D + 1` must fit in eight less the links it keeps for its own homing. Edge proposes **`D = 3`**:
> seven layer links at most, one left. The steward may set `D` lower. It must never set it so that
> `2D + 1 > 8`.
>
> *Who dials.* The relay in the lower layer dials, as a relay of the tier, so it asks for shaping and each end
> runs its own class. A layer link is a shaped link and nothing else rides it.
>
> *The change of epoch.* Epoch `e + 1`'s links can be computed during `e`. A relay dials them in the last 300 s
> of `e` and keeps `e`'s links until 180 s after the boundary: three hops at item 3's 60 s delay clamp, so a
> packet built in `e` crosses on `e`'s links. It then closes the links that are not in `e + 1`. A link present in
> both epochs stays up.
>
> *Routes over the links.* A route of period `e` is a walk over epoch `e`'s links, built from the exit back. For
> a cover packet the exit is drawn uniformly from layer 3 (item 8 as ruled). Hop 2 is drawn uniformly from the
> layer-2 relays linked to that exit, filtered by the sender's own probes, owner age and one relay per owner.
>
> *Open, for CC.* Hop one is the sender's sticky guard, which need not be dealt to layer 1, so the formula
> gives it no link to layer 2. Edge sees two shapes and asks CC to choose:
> (a) a guard that is a relay holds the same `D` links to layer 2 as a layer-1 relay, computed by
>     rendezvous hashing, the `D` lowest `SHA-256("ciris:onion:guard-link:v1" ‖ guard ‖ b ‖ u64 e)` over `b` in
>     layer 2. This adds in-links at layer 2 that the formula does not bound.
> (b) the guard dials hop 2 on demand, for the epoch, when its sender first routes through it. The guard
>     then sees which hop 2 its sender chose.

Edge site when built: `onion/layers.rs` (`relay_links(deal, epoch, d)`, pure; witnesses: determinism over
shuffled input, the degree bounds, `D ≥ m`), a dialler task in `mesh/wire/onion.rs` + `node.rs` (dial at
`e_end − 300 s`, retire at `boundary + 180 s`, ask = shaped-only), and `on_submit` building the walk backwards.

### 7.3 (d) The exit's receive call

- Edge today: `OnionOut::Exit { payload }` → `mesh::wire::onion::exit` → `StorePort::onion_exit(payload)`
  (port l.2032, default `Unavailable`; the persist adapter has none).
- Per persist's ruling (no exit door), the adapter's `onion_exit` becomes the ordinary replicated door
  **without a peer**. That call already exists in persist v63:
  `Engine::apply_replicated_statement(statement: &[u8], offered_row_id: &Digest32)` (engine.rs l.5456). It runs
  `ingest::apply_replicated_statement` under the engine's bytes plane and records the presenter as
  `Presenter::Unknown`. It is the door edge's `StorePort::apply` uses (`apply_replicated_statement_from`,
  l.5326), minus the peer. **No new no-peer variant is needed for one statement.** The exit derives
  `offered_row_id` from the bytes itself (`row_of`), so the row-id check is a self-consistency check only.
- What persist still has to answer, because one publication is two statements (CC 5.4.6 item 9: the
  pseudonym's `key:record:v1` travels inline): does `apply_replicated_statement` admit a `key:record:v1` of
  `identity_type: pseudonym` (no occurrence, no standing), and then the row it signs, from one payload in that
  order? v63 has no pseudonym handling (grep finds none). The payload's framing of two statements in one body
  (≤ 8,174 bytes) is edge's to define, as a length-prefixed list. Persist should confirm the order its door
  needs.
- Edge must not call `put_edition2_statement` here: that is the local door (`Presenter::Local`), so the
  publication would read as the exit's own write.

### 7.4 feat/1108-referrals (6 commits, read with git)

What it adds that phase 2 builds on:
- `StorePort::relay_candidates(cursor, limit) -> RelayCandidatePage` (port default `Unavailable`; MemStore
  implements it). It mirrors persist `Engine::relay_candidates` (persist v63 `engine.rs:1035`,
  `ask/relay.rs:342`). Edge shape: `RelayCandidate { kid, node, kind: Home|ServeSeat, device_class, routes:
  Vec<RowId>, facts: RelayRowFacts { owner_bound, occurrence_live, announced, opted_out, holds_serve_seat,
  anonymous } }`.
- **No persist adapter**: `src/store_port/persist.rs` is untouched on the branch, so `relay_candidates` is
  `Unavailable` on a real store too. Phase 2 should write that adapter **once**, wherever it lands first, and
  build `onion_relays` on it. It should not add a second candidate walk.
- No `onion_relays` work on the branch.
- `onion_relays` on top of it needs, per candidate: the route row's `onion_hop_xwing_pubkey` /
  `transit_xwing_pubkey` (persist `ask/route.rs` route read), the **owner key**, and the occurrence keys for
  #1145. The owner key matters because "one relay per owner" needs it and the 1108 mirror keeps only
  `owner_bound: bool`, while persist's `NodeFacts.owner` has the key. Also needed: the owner-age read
  (persist 63.2.0 (b)). Proposed: extend `RelayRowFacts` with `owner: Option<PeerRef>`, or keep a separate onion
  facts read keyed by `node`.
- Name clash to avoid: 1108's `store_port::RelayCandidate` vs `onion::layers::RelayCandidate`. Import with
  paths, don't rename either in phase 2.
- Overlap with my plan:
  - `shape/book.rs`: 1108 rewrites referrals, slot reports (`SLOT_REPORT_REFRESH_MS`) and the `SlotTable`.
    #1143's `relay_offering` setter feeds the slot report, so it must go through 1108's `ReportSlots` path.
  - `wire/shaper.rs` docs, `peer.rs` (`ShapeReferral`), `node.rs` (+94).
  - The test builders `wire_witness_anchor.rs`, `wire_witness_person.rs`, `rns_witness.rs`, `live_tests.rs` each
    gain 2 lines on the branch. #1141's `device_class` field touches the same literals.

  So #1141/#1140/#1143 rebase onto 1108 if it merges first. Order: land 1108, then #1141.

### 7.5 Server's harness requirements (2026-12-15, accepted into phase 2)

- **`shaped_link_stats()` entries are keyed for joining.** Each `ShapedLinkStats` carries `peer: PeerRef` (the
  attributed key id; a shaped link is always attributed, since `negotiate_unattributed` is false, so it is not an
  `Option`), `link: LinkHandle`, and `side: LinkSide { Dialler, Listener }`. The side comes from the book's
  `initiator` flag at `Keyed` (`ShapeCmd::Keyed { initiator, .. }`, peer.rs `shape_start`). The harness joins on
  `(dialler key, listener key)`: a dialler entry's `(me, peer)` matches the listener entry `(peer, me)` on the
  other node. A link folded into another reports the survivor's handle (`current_link`). Witness: in 6c's
  two-node witness, A's entry is `Dialler` with peer B, B's is `Listener` with peer A, and their cell counts
  cross-match.
- **Server side** (their work, recorded here so the API is held stable):
  - a server Cargo feature forwards `ciris-edge/mesh-harness`;
  - loopback-only routes serve `onion_routes()` and `shaped_link_stats()`;
  - `mesh_runtime.rs:955` moves from `onion_enable_anonymous()` to `onion_want_anonymous(true)`.
- Edge consequence: `onion_routes()`, `shaped_link_stats()`, `OnionRouteRecord`, `ShapedLinkStats` and `LinkSide`
  are public types under `#[cfg(any(test, feature = "mesh-harness"))]`, `Serialize`-free (Server maps them
  to JSON). Field names are frozen once Server mounts the routes; any change is a CHANGELOG line.

## 8. CC on the two proposals (2026-12-15)

- **Cover bit: ACCEPTED whole.** `COVER 0x08` with FINAL only, the same checks in the same order, the replay tag recorded, dropped with no store write, answer, forward or mailbox. `onion_cover_not_final` at any other hop; counter `onion_cover_dropped`. BUILD IT. CC registers the token and the counter name.
- **Relay links: the epoch, seed and offset formula, walk-from-exit, lower-layer dials and the 300 s / 180 s overlap are ACCEPTED.** D is a CONSTANT 3, with no steward setting.
- **Guard: open.** (b), dialling on demand, is RULED OUT: CC 5.4.6 item 4 says "nothing is dialled per route", and 5.4.3 item 5 says the dial schedule must not follow real traffic. CC also found a text conflict: hop one is always the guard (a contact), so the deal's layer-1 → 2 links carry nothing. CC's candidate: layer 1 holds no links; every relay holds g standing guard-hash links into layer 2; layer 2 → 3 by the formula. With D=3, g=1 that is ~7 links at a layer-2 relay; with D=2, g=1 it is ~6.
  CC asks edge: (1) what does the build use deal layer 1 for today, other than the guard draw #1062 retires? (2) is "about 3g in" right as a mean, and what is the WORST case under the round-robin deal plus the guard hash? (3) does a fixed hop 2 per guard per epoch hurt reach or load skew in anything measured? CC takes the D/g choice to the maintainer with edge's counts.
- **47.5:** build route rotation and the cover bit; standing links stay OUT of 47.5.

### 8.1 Edge's numbers on the guard (answer to CC, 2026-12-15)

Scripts (seeded, reproducible): `handover-47/guard_sim/guard_links.py`
(CC's candidate as stated) and `handover-47/guard_sim/bounded.py` (the bounded-load variant below). A uniform hash is
drawn directly: the g lowest of a uniform hash over layer 2 is a uniform g-subset. The deal is the code's
round-robin, so n1 = ceil(R/3), n2 = ceil((R−1)/3), n3 = floor(R/3). A relay's count is DISTINCT shaped links:
guards that picked it, its own g guard links (a mutual pick is one link), and its min(D, n3) links to layer 3
(a layer-3 partner that also picked it as a guard is the same link).

**(1) What the build uses deal layer 1 for today.** Besides the guard draw (`sender::pick_route`, retired by
#1062), only counting:
- the floor: `onion_tier_unavailable_floor` when any layer, layer 1 included, has fewer than three dealt;
- liveness: `onion_tier_unavailable_liveness` when any layer, layer 1 included, has fewer than three answering
  (`liveness::availability_at`);
- the per-layer counts shown to the person (`TierInput.relays_per_layer`, which Server's setup wizard displays).

The relay never reads its own layer: `OnionRelay::accept` forwards on the block alone, and `LayerDeal::layer_of`
is used only in tests. So under CC's candidate, layer 1 would gate the tier's availability on relays that carry
no layer links. If layer 1 holds no links, edge suggests one of two changes. Either count the floor and liveness
on layers 2 and 3 plus "the sender has a live guard". Or deal two layers and keep the third hop as the guard, in
which case a third of the relays stop sitting idle as layer-1 members.

**(2) Shaped links at a layer-2 relay, CC's candidate as stated** (unbounded hash):

| g | D | R | layers | mean | p99.9 one relay | max seen | worst relay/epoch p50 | p99.9 | P(some L2 relay > 8) | max/mean guard load p50 | p99.9 | exits reachable per sender (g*D/n3) | absolute worst (R-1) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 3 | 9 | (3, 3, 3) | 5.50 | 8 | 8 | 6 | 8 | 0.000 | 1.33 | 2.33 | 1.00 | 8 |
| 1 | 3 | 30 | (10, 10, 10) | 6.59 | 12 | 16 | 9 | 14 | 0.770 | 2.00 | 3.33 | 0.30 | 29 |
| 1 | 3 | 100 | (34, 33, 33) | 6.91 | 13 | 19 | 11 | 16 | 1.000 | 2.31 | 3.96 | 0.09 | 99 |
| 1 | 3 | 1000 | (334, 333, 333) | 6.99 | 14 | 17 | 13 | 17 | 1.000 | 3.00 | 4.33 | 0.01 | 999 |
| 1 | 2 | 9 | (3, 3, 3) | 4.83 | 8 | 8 | 6 | 8 | 0.000 | 1.33 | 2.67 | 0.67 | 8 |
| 1 | 2 | 30 | (10, 10, 10) | 5.69 | 11 | 16 | 8 | 13 | 0.411 | 2.00 | 3.33 | 0.20 | 29 |
| 1 | 2 | 100 | (34, 33, 33) | 5.94 | 12 | 16 | 10 | 15 | 0.962 | 2.31 | 3.96 | 0.06 | 99 |
| 1 | 2 | 1000 | (334, 333, 333) | 5.99 | 13 | 18 | 12 | 17 | 1.000 | 3.00 | 4.66 | 0.01 | 999 |
| 2 | 2 | 9 | (3, 3, 3) | 6.67 | 8 | 8 | 8 | 8 | 0.000 | 1.17 | 1.33 | 1.00 | 8 |
| 2 | 2 | 30 | (10, 10, 10) | 9.16 | 16 | 21 | 12 | 18 | 1.000 | 1.67 | 2.50 | 0.40 | 29 |
| 2 | 2 | 100 | (34, 33, 33) | 9.81 | 18 | 23 | 15 | 21 | 1.000 | 1.81 | 2.81 | 0.12 | 99 |
| 2 | 2 | 1000 | (334, 333, 333) | 9.98 | 19 | 25 | 18 | 24 | 1.000 | 2.33 | 3.33 | 0.01 | 999 |

- **Mean: "about 3g in" is right.** Guard in-links average (R − n2)·g/n2 + g ≈ 3g. Totals average ≈ 3g + g +
  D, a little less from overlaps: **7.0 for g=1, D=3; 6.0 for g=1, D=2; 10.0 for g=2, D=2.**
- **The worst case breaks the eight-link bound.** The worst layer-2 relay in an epoch has a median of 9 to 13
  links, and a 99.9th percentile of 14 to 17 for g=1 and 18 to 24 for g=2. That grows like the maximum of
  Poisson(3g) samples, about log R / log log R. Some layer-2 relay is over 8 in 77% of epochs at R=30 (g=1, D=3)
  and in every epoch from R=100. g=1, D=2 is over in 41% at R=30 and 96% at R=100. Only R=9 stays at or under 8.
- **The absolute worst case is R − 1**: every other relay picks the same layer-2 relay. It is reachable on
  purpose, because the hash is public and the epoch is predictable. A party with k owner-bound relays can grind
  their key ids (about n2/g tries each) so that all k land on one target in a chosen epoch. That target is then
  pushed past eight and must displace or refuse, and the routes every sender computed through it fail
  (`onion_next_hop_unroutable`). This is the same grinding #202's model found for `deal_hash`.
- **g=2, D=2 is infeasible under the bound** even in the mean: 10 is more than 8.

**A fix edge can offer: a deterministic bounded-load guard hash.** It is still a pure function of the fold.
- Process the relays in ascending SHA-256("ciris:onion:guard-link:v1" ‖ guard ‖ u64 e).
- Each guard takes, among the layer-2 relays b ≠ itself in ascending SHA-256("ciris:onion:guard-link:v1" ‖ guard
  ‖ b ‖ u64 e), the first g whose guard in-load is below cap = ceil(R·g/n2).
- A guard that finds no slot under the cap (only possible when R ≡ 0 mod 3, for the last layer-2 guard) takes
  its first b ≠ itself. That is at most one over the cap per epoch.

Result (`bounded.md`):

| g | D | R | cap | worst links at a layer-2 relay (upper bound) | P(any > 8) | guards forced over cap |
|---|---|---|---|---|---|---|
| 1 | 3 | 9 | 3 | 8 | 0.000 | 2617 |
| 1 | 3 | 30 | 3 | 8 | 0.000 | 862 |
| 1 | 3 | 100 | 4 | 8 | 0.000 | 0 |
| 1 | 3 | 1000 | 4 | 8 | 0.000 | 0 |
| 1 | 2 | 9 | 3 | 7 | 0.000 | 2569 |
| 1 | 2 | 30 | 3 | 7 | 0.000 | 844 |
| 1 | 2 | 100 | 4 | 7 | 0.000 | 0 |
| 1 | 2 | 1000 | 4 | 7 | 0.000 | 0 |
| 2 | 2 | 9 | 6 | 13 | 1.000 | 14965 |
| 2 | 2 | 30 | 6 | 13 | 1.000 | 11481 |
| 2 | 2 | 100 | 7 | 11 | 1.000 | 0 |
| 2 | 2 | 1000 | 7 | 11 | 1.000 | 0 |

- With this, **g=1, D=3 is at most 8 at every R** (the in-load is at most 4) and **g=1, D=2 at most 7**.
- Grinding can no longer push a relay past the cap; the attacker's guards spill onto the next relays.
- Cost: every node computes the whole assignment, about R·n2 hashes per epoch: 333,000 at R=1000 each hour,
  33 million at R=10,000.
- g=2, D=2 still exceeds 8, at 11.

**(3) A fixed hop 2 per guard per epoch: reach and load.** Edge has **measured nothing**: the tier has never
carried a packet in the field or in a mesh run. These figures are computed.
- **Reach.** A sender's routes in an epoch end at most at g·D distinct layer-3 relays: the layer-3 links of its
  guard's g hop-2s. That is g·D/n3 of layer 3: 30% at R=30 and 1% at R=1000 for g=1, D=3. **This conflicts with
  the ruling that a cover packet's exit is drawn uniformly from layer 3**, together with the walk built from the
  exit. A uniform exit has a hop 2 linked to the guard only with probability g·D/n3. Under the candidate, the exit
  can be uniform only over the guard's g·D reachable exits. CC should restate item 8's "random relay" in those
  terms, or the guard needs more links.
- **Availability.** With g=1, a guard whose single hop 2 is down for the epoch has no route for up to an hour.
  The sender cannot pick another hop 2 without dialling per route, which (b) ruled out. With g=2 both must be
  down.
- **Load skew.** Take senders as spread evenly over guards. A layer-2 relay then carries guard traffic in
  proportion to its guard in-degree. The busiest layer-2 relay carries **2 to 3× the mean** in a median epoch and
  **3.3 to 4.7× in the 99.9th-percentile epoch** (g=1); g=2 gives 1.7 to 2.3× and 2.5 to 3.3×. The bounded-load
  hash caps it at cap/mean ≈ 1.33×. Guards are contacts, not uniform, so real skew is this times the skew of
  guard popularity.
- **Exposure.** With g=1, one hop 2 sees all of a guard's senders' packets for the hour.

## 9. CC after §8.1 (2026-12-15)

- **Corrected rule (build to it):** a cover packet's exit "is drawn uniformly from the exits its routes reach for the period, and is never the guard." This replaces "uniform over layer 3".
- **Findings accepted into the text:** the floor and liveness never count a layer that carries no links; any guard hash is bounded-load or it isn't written.
- **Not ruled:** the guard topology. CC takes three options to the maintainer: (i) g=1, D=3 bounded-load, with the reach and availability limits stated; (ii) layer links counted outside the eight; (iii) no standing links.
- CC asks edge: (1) in 47.5, with route rotation and no standing links, how does a packet get from hop to hop: over an existing shaped link, a dial per route, or not at all? (2) A targeted delivery is six hops (the sender's three, then the receiver's three): under layer-to-layer standing links, what link carries it from the sender's exit to the first hop of the receiver's route?

### 9.1 Edge's answer to CC's two transport questions (2026-12-15)

**(1) How a packet moves hop to hop in 47.5: only over a shaped link that already exists, else it is lost.**
- Confirmed. `onion_carry_out` (`src/mesh/node.rs:2309`, `SendShaped` arm at l.2317–2350) looks for a link in
  `sh.links` with `plane == 0`, `destination == next_dest` and membership in `sh.shaped`. If there is one, it
  enqueues `ShapeCmd::EnqueueOnion`. If there is none, it counts `onion_first_hop_unshaped` (own packet) or
  `onion_next_hop_unroutable` (forward), and the packet is dropped. Nothing dials, nothing waits, and nothing
  holds the packet for a link to appear. The relay core (`onion/relay.rs:275`) has already recorded the replay tag
  by then, so a resend of the same packet is refused.
- **When two relays hold a shaped link at all.** Edge dials only what a node wants:
  - its prefer/bootstrap seats;
  - its contacts', person's and room members' nodes (`want_peer`, l.7061);
  - announced nodes, on a seat that sets `CIRIS_MESH_DIAL_ANNOUNCED`.

  That link is shaped only where both ends offer (servers, after #1140) or one end asks (a shaped-only node).
  So two relays are linked only when one is the other's seat, contact or co-member and their classes shape, and
  two home relays that are strangers are never linked. Packets also do not route over the deal at all in
  practice: the sender draws hops from the deal (`OnionWire::on_submit`, `mesh/wire/onion.rs` l.~640), not from
  links it knows exist.
- **So in production 47.5 the tier delivers nothing.** That was already true before links: the floor needs nine
  dealt relays, the persist `onion_relays` adapter does not exist yet (§0 fact 1), and the sender's liveness can't
  reach nine answering relays (§6a point 3). It works only in a harness that full-meshes server-class relays by
  hand (`want_peer` + #1140), or on MemNet.
- **The smallest thing that would make it deliver** is the accepted relay-link formula **dialled on the epoch
  schedule**:
  - Each layer-2 relay dials its `D = 3` layer-3 partners, asking for shaping, in the last 300 s of the epoch
    before, and keeps the old ones 180 s past the boundary (as accepted in §8).
  - The guard → hop 2 links come from whichever guard topology the maintainer picks. With no guard links the sender cannot
    reach hop 2 except by luck.
  - The sender's walk is restricted to the links that formula names.

  Nothing smaller works: a route over hops that hold no link is lost, and the sender cannot see a relay's ad hoc
  links.
- **CC 5.4.3 item 5 allows it and asks for it.** "A node SHOULD open such links on a schedule that does not
  depend on whether it has something real to send." A dial at a fixed offset before each epoch boundary, to
  partners computed from the fold, depends on nothing real. 5.4.6 item 4 ("nothing is dialled per route") is
  kept, and 5.4.3's "a peer that asks (… a relay of the Anonymous Tier)" makes every such link shaped at the
  dialled end's class. A dial **per route** (on first use) is the one form both texts exclude.

**(2) What carries a targeted delivery from the sender's exit to the receiver's first hop: nothing is defined, in
the code or in the text.**
- Code: `sender::build_delivery` (`src/onion/sender.rs:159`) builds the sender's three hops onto the receiver's
  route blob. The third block's `next_dest` is `blob_first_dest` (l.177) and no sender hop is final, so the
  sender's hop 3 just forwards like any relay. The packet goes through `onion_carry_out`, onto an existing shaped
  link to the receiver's first hop or lost as `onion_next_hop_unroutable`.
- The runtime never reaches this path: `build_delivery`, `build_route_blob` and `RouteBlob` have no caller outside
  `src/onion/` and its tests. No handle call sends a targeted delivery, nothing reads a `rendezvous:route:v1` row,
  and the receiver's last hop (`FLAG_MAILBOX`) is refused `onion_mailbox_unspecified` (`mesh/wire/onion.rs`
  `on_frame`).
- Under the accepted layer links, the formula defines only `1 → 2` and `2 → 3`. The sender's hop 3 is a layer-3
  relay. The receiver's first hop is whatever relay the receiver put first in its own route, which is not
  necessarily any layer and is not linked to anything by the formula. **No link is defined for that hop.**
- For CC to choose (edge does not pick): a layer-3 → rendezvous-entry link set by the same epoch hash; the
  receiver's route starting at a relay its publishers can reach (for example a serve seat, which federation-scope
  mailboxes already require and which most nodes link to); or shortening the sender's own route so that its
  last hop is the receiver's first. Each changes item 6's "three hops, and a targeted delivery six".

## 10. CC's position for 47.5 (2026-12-15; the maintainer not yet ruled)

CC: option (iii) is dead (no standing links means no tier). Delivery between arbitrary pairs needs a topology design with a model, so it is NOT in 47.5. DON'T build any exit-to-entry option.
CC recommends 47.5 ship: relaying on by default with hop keys, the seat rule (#1142), the phone rule (#1143), the cover bit and cover timer (#1144, with the rate a parameter until the maintainer picks it), route rotation on the global clock (#1146), the relay-link formula dialled on the epoch schedule IF ready, and release notes stating the tier carries no delivery yet. Keep guard_sim/ and §9.1 where they are, as inputs to CC's design pass.

### 10.1 Phase-2 order under CC's 47.5 scope (edge, 2026-12-15)

The sections above are left as they are; §9.1 and `guard_sim/` are CC's inputs and are not edited. Commits, one per item, in order:

1. #1145: the reuse tokens; the use-time check calls persist `check_xwing_halves` over the occurrence keys (§6, persist (c)).
2. #1143: `set_device_relay` plus the book's `relay_offering`, on 1108's `ReportSlots` path if 1108 has landed.
3. #1142: the seat from the roster, and `route_row_terms` with persist 63.2.0's `BindTransport.onion_relay_opt_out`.
4. #1141, then #1147 (leviculum `+ciris.7`: `LinkInfo.hops`, plus 6e's candidate switch on the same tag), then #1140.
   This is shaping, not onion, and still in scope.
5. #1144: the cover bit (§7.1 as accepted: `FLAG_COVER 0x08`, `onion_cover_dropped`, `onion_cover_not_final`,
   `onion_cover_sent`), plus the Poisson cover timer.
   - The rate is `OnionConfig.cover: Option<CoverRate>`, default `None` until the maintainer picks the number.
   - A real packet takes the next slot and never adds one.
   - No cover while the deal is below the floor.
   - The exit is drawn uniformly from the exits the sender's routes reach this period, never the guard (§9).
   - In production 47.5 the floor never holds, so no cover is sent; the witnesses run on MemNet.
6. #1146: route rotation on the global clock, and the witness that no onion bytes go out bare.
7. Harness items 6a (`onion_want_anonymous`, the self-addressed probe), 6b (`onion_routes`) and 6c/7.5
   (`shaped_link_stats` with peer, link and side), in that order. 6a's probe uses the period's routes from step 6.
8. **Last, separable, droppable:** the relay-link formula dialled on the epoch schedule (§7.2 as accepted, D = 3
   constant, dial 300 s before the boundary, keep 180 s after, lower layer dials and asks).
   - It lives in its own module (`onion/links.rs`, pure) and its own dialler task, with no edit outside them
     except one spawn line in `Mesh::start`.
   - Guard links are not built: the guard topology is unruled.
   - So this step only makes layer-2 → 3 links stand. The walk does not use them yet.
9. Release note (CHANGELOG): owner age is "a filter not yet applied" and does not constrain hop choice (§11.2); relaying is on by default with hop keys; the tier carries no delivery yet (no
   standing guard links, no route between arbitrary pairs, no exit door wired); cover is built and off until its
   rate is set.

**Points the lead should confirm**
- **#1062's cap removal is not in CC's list**, but step 8's degree bound (`|n − m| ≤ 1`, in-degree ≤ D + 1)
  holds only for the uncapped round-robin deal. With the steward cap, layers can differ by more, and capped relays
  sit out. If #1062 stays out, step 8 uses the deal as capped and states its in-degree bound from the actual layer
  sizes (⌈n·D/m⌉).
- **#1138 (contact secret)** is outside the onion scope and stays as planned in §1, in its own worktree.
- Build nothing exit-to-entry: `build_delivery`/`RouteBlob` stay unreachable, and `onion_mailbox_unspecified`
  stays the answer at a `MAILBOX` hop.

### 10.2 Lead's confirmations (2026-12-15)

- **#1062 is OUT of 47.5** (Route.tla is owed first). Step 8 runs on the capped deal and states its in-degree
  bound from the actual layer sizes (⌈n·D/m⌉ per pair).
- **#1138 shares the one worktree** (disk allows two live edge build trees). It goes on its own branch off the
  same base, after the onion series, or interleaved while a persist dependency stalls the onion work. It lands as
  its own PR-sized series. Switching branches in one tree: commit before switching, never stash (memory), and
  `CARGO_INCREMENTAL=0` so the shared `target/` does not balloon.
- The §10.1 order is approved. Phase 2 starts when the lead sends the worktree and "go".

## 11. Persist onion items (2026-12-15)

- Opt-out built on persist branch `v63.2` at 01d27bc6: `BindTransport.onion_relay_opt_out` (also `ceremony::BindTransport`). The PRODUCER refuses the marker with a hop key; the DOOR doesn't (withdrawing the key is the node's duty, and the route read ignores a hop key under the marker). Every `BindTransport` literal needs the new field, Server's included. Note: handover-47/persist_v63_2_onion_note.md.
- Owner age NOT built: CC states no instant ("owner age read from the receipted head"); persist asked Kernel and CC for a head-relative reading. Ship the relay filter with the owner-age term OFF or stubbed, marked pending.
- Owner age is KERNEL scope (seat::owner_since + bound, a later kernel). 47.5 release notes MUST say plainly: owner age does not constrain onion hop choice yet.

### 11.1 Edge consequences of the persist onion items (2026-12-15)

**The pin.** #1142's persist round trip needs persist `v63.2` at `01d27bc6`, a git rev pin in both
`[dependencies]` and `[dev-dependencies]`, `Cargo.toml` l.15 and l.116. That rev is **not** v63.0.0 plus one
field. It is all of 63.1.0 and 63.2.0 so far: 20 commits, about 30 `src` files, +1,700/−170 lines, including MLS
roster/leaf changes, the withdrawal and erasure semantics, and `store/link_material_gate.rs`. Treat it as an
adopt:
- **Owned by the MLS branch** (§11.3): edge cherry-picks the MLS branch's `build(persist): pin v63.2 at 01d27bc6`
  commit (the lead gives the hash) before #1142, and authors no bump of its own.
- After the bump, grep every caller of a changed persist surface for swallowed refusals (memory: secondary doors).
- Gate the suites it reaches: `store_port/persist/*`, `live_tests`, `live_call`, and the MLS witnesses.
- **Coordinate with mls-core/mls-scope**: the MLS work likely wants the same 63.2 commits (`ae3440eb`,
  `5a870fed`, `07f0d011`). There must be one persist pin for the 47.5 tree, not two. Ask the lead which branch
  owns the bump.
- Edge's own `BindTransport` literals each gain `onion_relay_opt_out: false`:
  `store_port/persist/live_call.rs:1283`, `live_tests.rs:572`, `live_tests.rs:1199`.

**#1142 against the real producer.**
- `route_row_terms` gives `{ onion_hop_xwing_pubkey: None, onion_relay_opt_out: true }` for an opted-out non-seat.
  The producer refuses the marker together with a hop key (`edition2_payload_invalid`), so the
  "terms keep the key" mutation now fails at the producer. Record that as the witness's second guard.
- The door does not enforce the pairing; the route read ignores a hop key under the marker
  (`hop_key_ignored_under_opt_out`). Persist does not stop the marker on a seat, so edge's `route_row_terms`
  never writes it for a seated node (§1 #1142). Edge also counts `seat_opted_out` on a relay set that shows one
  (`seat_violation`).
- New witness, now possible: a live persist round trip. Publish the opted-out bind, read it back through
  `ask::relay` (`NodeFacts.opted_out`) into `OnionRelayFacts`, and check the node is in no layer of the deal.

**Owner age**: superseded. See §11.2 and §11.3. It is not built: no constant, no adapter value, no field, no test.

**Server list additions** (§2):

| Where (Server-07) | Change |
|---|---|
| `src/mesh_runtime.rs:739` (`BindTransport` literal) | add `onion_relay_opt_out`, from edge's `route_row_terms` (`false` today) |
| `tests/ceremony_seat.rs:34` (`BindTransport` literal) | add `onion_relay_opt_out: false` (a seat never opts out) |
| `src/ceremony_pipeline.rs:355` (`ceremony::BindTransport` field) | no literal here; whatever builds it gets the field |
| Cargo pin | persist `v63.2` at `01d27bc6` (or the 63.2.0 tag), the same rev as edge, since the field is in a public struct |

Without the field, Server does not compile against persist 63.2.
- (12-15 later) Kernel/CC: DON'T build owner age; the release names it exactly "a filter not yet applied". "At most one relay per owner" comes as a kernel answer via persist (edge asked for it); call it, don't compute owners in edge.

### 11.2 Owner age and one relay per owner: revised (2026-12-15, Kernel and CC through persist; supersedes §11.1 "Owner age")

- **Owner age is not built at all.** No `OWNER_AGE_FILTER` constant, no stub term and no default value. Edge
  today *does* carry the term, so phase 2 **removes** it:
  - `OnionRelayFacts.owner_aged` (`store_port.rs` l.~998);
  - `RelayCandidate.owner_aged` and its conjunct in `layers::is_relay` (`onion/layers.rs` l.98–105);
  - its uses in `mesh/wire/onion.rs::on_relays` and the witnesses that set it (`wire_witness_onion.rs`, layer tests).

  The Kernel owns the read (`seat::owner_since`, a later kernel release). This goes in the #1142 commit (relay
  facts), or in its own small commit just before it.
- **Release note (step 9), verbatim wording required:** owner age is "a filter not yet applied": it does not
  constrain onion hop choice yet, so nobody should read the tier as sybil-filtered. The Kernel owns the read.
- **One relay per owner comes from the Kernel, exposed by persist** (63.2.0 if it fits). Edge **calls** it and does
  not compute owners. When phase 2 reaches the relay filter:
  - if it has landed, the persist adapter's `onion_relays` answers only the relays the Kernel's answer keeps;
  - if not, leave a named seam: `// SEAM(one-relay-per-owner): kernel answer via persist, pending` at the
    adapter, keep the port's existing doc that the store chooses, and **tell the lead**. Edge writes no owner
    fold of its own.
- The existing edge check in `OnionWire::on_relays` (refuse a store answer that names two dealable relays of one
  `owner`, `onion_relay_set_owner_repeated`) is a guard on the store's answer, not an owner fold. It stays only if
  the persist answer still carries an `owner` per relay. If the kernel answer drops `owner` from the facts, the
  guard goes, and its witness with it, in the same commit.

### 11.3 Lead's decisions (2026-12-15; final)

1. **The persist bump belongs to the MLS branch**: one commit, `build(persist): pin v63.2 at 01d27bc6`. When phase 2
   reaches #1142, cherry-pick that commit (the lead sends the hash). Edge authors no bump, so the 47.5 tree has
   one persist pin. The post-bump gating (§11.1: the swallowed-refusal grep, the persist, live and MLS suites, and
   edge's three `BindTransport` literals) runs after the cherry-pick, in #1142's series. If the cherry-pick does
   not already add `onion_relay_opt_out: false` to `live_call.rs:1283`, `live_tests.rs:572` and `:1199`, that fix
   goes in #1142.
2. **Owner age is out of the code entirely.** There is no constant, no adapter fill, no `owner_aged` field in
   `OnionRelayFacts` or `RelayCandidate`, no conjunct in `is_relay`, and no test about it; the existing field and
   conjunct are removed (§11.2). The only traces allowed are one comment at the relay filter (`layers::is_relay`)
   in CC's exact words, *owner age: a filter not yet applied*, and the release-note line.
3. **One relay per owner** is a kernel answer through persist. If it is missing, the seam is named
   `SEAM(one-relay-per-owner)` and the lead is told (§11.2).
4. **Server list (final for persist 63.2):**
   - `src/mesh_runtime.rs:739` (`BindTransport` literal): add `onion_relay_opt_out`, from edge's `route_row_terms`
     (`false` until opt-out is offered at runtime);
   - `tests/ceremony_seat.rs:34` (`BindTransport` literal): add `onion_relay_opt_out: false` (a seat never opts
     out);
   - **Server must pin the same persist rev as edge** (`01d27bc6`, or the 63.2.0 tag cut from it). The field is on a
     public struct that crosses the edge–Server boundary, so a skew fails to compile. Without the field, Server
     does not build against persist 63.2.
- One relay per owner: kernel 0.7.4 seat::relays_by_owner(candidates) -> (owner→nodes, unowned); UNOWNED = no relay; pick ≤1 per owner (sender's draw). Interim: group by persist live-owner read, drop unowned, SEAM marker; swap when persist pins 0.7.4.

### 11.4 One relay per owner: kernel 0.7.4 and the interim (2026-12-15; supersedes §11.2's seam text)

- **Target:** kernel 0.7.4 `seat::relays_by_owner(candidates) -> (owner → nodes, unowned)`, exposed by persist as an
  Engine read once persist pins kernel 0.7.4 (possibly after 63.2.0).
- **Rules:**
  1. An **unowned** candidate is no relay at all. It is dropped first, before the deal and before every other filter.
  2. At most one node per owner. **Which** node is the sender's local draw (edge's, per sender, seeded locally),
     not the store's choice and not part of the shared deal.
- **Interim (persist's suggestion, allowed: it groups a kernel answer, it does not fold rows in edge):** the persist
  adapter's `onion_relays` reads persist's live-owner answer per candidate (`ask::relay` `NodeFacts.owner`,
  kernel `seat::live_owner`), drops the candidates with no owner, and passes the rest with their `owner`.
  Grouping is marked:
  `// SEAM(one-relay-per-owner): swap to relays_by_owner at kernel 0.7.4`.
- **Edge consequences:**
  - The port's doc changes from "the store names at most one relay per owner" to "the store names owned relays
    with their owner; the sender picks one per owner". `OnionWire::on_relays` drops its whole-answer refusal
    `onion_relay_set_owner_repeated` (it would now refuse every honest answer). In its place, the sender's draw
    keeps one per owner in `pick_route` (seeded from the sender's own entropy, per period).
  - The deal itself (`deal_layers`) must stay a pure function of the fold that every node computes alike, so
    per-owner selection cannot happen inside the deal. The deal holds every owned relay, and the sender's walk
    skips a second relay of an owner it already used in the route. Point for CC/lead: if "at most one per owner"
    is meant to bound the deal (who is dealt), not the route, it must be a shared rule, not a local draw.
    Edge builds the route-level reading unless told otherwise.
- **Witnesses:**
  - `unowned_candidates_never_reach_a_layer` (adapter and wire): a facts list with an ownerless node gives a deal
    without it. Mutation: keep the unowned → red.
  - `a_route_never_holds_two_relays_of_one_owner`: two owned relays sharing an owner, both dealt; over many seeded
    draws no route holds both.
- Lands with #1142's relay-facts commit (after the MLS persist pin is cherry-picked).

**§11.4 confirmed by the lead (2026-12-15):** build the route-level reading. CC is asked to confirm, and the lead
reports only if CC disagrees. In the same commit, retire `onion_relay_set_owner_repeated`: the refusal in
`OnionWire::on_relays`, the constant `tokens::RELAY_SET_OWNER_REPEATED`, its witness, and its line in
`docs/TELEMETRY_TOKENS.md` (regenerate with `tools/token_list.py`, then run its `check`).
- CC confirmed: one-per-owner is a ROUTE rule (item 4); deal holds every owned relay. CC extension: the guard's owner counts too (no two hops incl. guard share an owner).

**§11.4 CC confirmation (2026-12-15):** the route reading is right (item 4: every clause filters the sender's hops,
and the deal has no owner cap). CC adds, and will write into the text: **the guard's owner counts too**, so no
two hops of one route share an owner, guard included.
- In 47.5 (#1062 out) hop 1 is still drawn from layer 1, so the rule is "all three hops pairwise distinct by
  owner". `pick_route` draws hop 1 first and filters hops 2 and 3 against every owner already in the route.
- Once the sticky guard lands (#1062, not dealt necessarily), its owner comes from the same live-owner read
  (the §11.4 seam), so the filter is the same code.
- Witness: `a_route_never_shares_an_owner_with_its_guard`. The guard (hop 1) has owner O, and O also owns a
  relay dealt to layer 2 or 3. Over many seeded draws, that relay is never in a route whose hop 1 is that guard,
  while it is drawn in routes with other guards. Mutation: filter only hops 2–3 against each other → red.

## 12. CC corrections (2026-12-15)

- 47.5 release notes: the Anonymous Tier "is planned and not shipped" (CC Part 8) and carries no delivery. 47.5 ships relaying on by default with hop keys, the seat and phone rules, the cover bit and timer, and route rotation. Nothing holds 47.5 for the tier.
- The end-to-end cover RATE is EDGE'S TO PROPOSE (#202 lists it as open for edge's build). Constraints: it rides already-paid bytes (an onion packet displaces link-level cover cells and adds nothing on the wire); the ceiling is ρ × the guard link's class budget (~1 packet / 11 s at home, / 22 s on phone Wi-Fi, / 87 s on cellular); purpose: "a quiet shaped phone looks like any shaped phone"; the binding cost is relay supply (3 crossings per packet against 0.37 crossings/s per home relay; at the full ceiling one home anonymous node takes ~0.27 crossings/s). Propose a FORMULA on the class budget: the largest fraction of ρ at which expected relays still carry real traffic, stating the anonymous-to-relay ratio it assumes. CC writes it into item 8.
- Topology (standing links, guard links, exit→entry, owner age) is one design pass after 47.5, with guard_sim and §9.1 as inputs.

### 12.1 Edge's proposed end-to-end cover rate (2026-12-15)

Script: `handover-47/guard_sim/cover_rate.py` (pure arithmetic over edge's constants: `SHAPED_CELL_BYTES` 1,400,
`DEFAULT_RHO_MILLI` 500, `RATE_HOME` 2,800, `RATE_PHONE_WIFI` 1,400, `RATE_PHONE_CELLULAR` 350, `RATE_SERVER`
7,000, `CELLS_PER_FRAME` 11). Output: `guard_sim/cover_rate.md`, reproduced below.

**Model.**
- **Ceiling.** The ceiling is `P_c = ρ·B_c / (11·S)` packets/s on the guard link's real share. That is CC's
  1/11 s at home, 1/22 s on phone Wi-Fi and 1/88 s on cellular.
- **Cover rate.** The cover rate is `r = f·P_c`, Poisson. Because a real packet takes a slot, `r` is also the
  node's whole onion send rate.
- **Relay supply.** A relay crossing takes 11 real cells in and 11 out. So a relay that lets the tier use L
  links' real share supplies `C = L·ρ·(B_link/S)/11` crossings/s. CC's 0.37 is L = 4 at home class (0.364). A
  server relay with server-class links gives 0.909.
- **Utilisation.** `u = 3·k·r / C`, with k anonymous nodes per relay.
- **Headroom.** The relay keeps half its tier share for its own rows (H = 0.5 of C), so
  `f_max = min(1, H·C / (3·k·P_c))`.
- **Wire bytes.** Cover adds none anywhere: at the sender it displaces guard-link cover cells, and at each relay
  a crossing displaces that relay's link cover. Its only cost is relay headroom.

Ceilings: home 1 packet / 11 s, phone-wifi 1 packet / 22 s, phone-cellular 1 packet / 88 s
Relay supply: home relay (L=4, home links) 0.364 crossings/s, server relay (L=4, server links) 0.909 crossings/s

#### Relays: home relay (L=4, home links), supply 0.364 crossings/s, headroom kept for real rows = 50%

| anonymous class | k (anon : relay) | u at f=1 | u at f=0.5 | u at f=0.25 | u at f=0.125 | f_max (H=0.5) |
|---|---|---|---|---|---|---|
| home | 0.3:1 | 0.23 | 0.11 | 0.06 | 0.03 | 1.00 |
| home | 1:1 | 0.75 | 0.37 | 0.19 | 0.09 | 0.67 |
| home | 3:1 | 2.25 | 1.12 | 0.56 | 0.28 | 0.22 |
| home | 10:1 | 7.50 | 3.75 | 1.88 | 0.94 | 0.07 |
| phone-wifi | 0.3:1 | 0.11 | 0.06 | 0.03 | 0.01 | 1.00 |
| phone-wifi | 1:1 | 0.37 | 0.19 | 0.09 | 0.05 | 1.00 |
| phone-wifi | 3:1 | 1.12 | 0.56 | 0.28 | 0.14 | 0.44 |
| phone-wifi | 10:1 | 3.75 | 1.88 | 0.94 | 0.47 | 0.13 |
| phone-cellular | 0.3:1 | 0.03 | 0.01 | 0.01 | 0.00 | 1.00 |
| phone-cellular | 1:1 | 0.09 | 0.05 | 0.02 | 0.01 | 1.00 |
| phone-cellular | 3:1 | 0.28 | 0.14 | 0.07 | 0.04 | 1.00 |
| phone-cellular | 10:1 | 0.94 | 0.47 | 0.23 | 0.12 | 0.53 |

#### Relays: server relay (L=4, server links), supply 0.909 crossings/s, headroom kept for real rows = 50%

| anonymous class | k (anon : relay) | u at f=1 | u at f=0.5 | u at f=0.25 | u at f=0.125 | f_max (H=0.5) |
|---|---|---|---|---|---|---|
| home | 0.3:1 | 0.09 | 0.04 | 0.02 | 0.01 | 1.00 |
| home | 1:1 | 0.30 | 0.15 | 0.07 | 0.04 | 1.00 |
| home | 3:1 | 0.90 | 0.45 | 0.23 | 0.11 | 0.56 |
| home | 10:1 | 3.00 | 1.50 | 0.75 | 0.38 | 0.17 |
| phone-wifi | 0.3:1 | 0.04 | 0.02 | 0.01 | 0.01 | 1.00 |
| phone-wifi | 1:1 | 0.15 | 0.07 | 0.04 | 0.02 | 1.00 |
| phone-wifi | 3:1 | 0.45 | 0.23 | 0.11 | 0.06 | 1.00 |
| phone-wifi | 10:1 | 1.50 | 0.75 | 0.38 | 0.19 | 0.33 |
| phone-cellular | 0.3:1 | 0.01 | 0.01 | 0.00 | 0.00 | 1.00 |
| phone-cellular | 1:1 | 0.04 | 0.02 | 0.01 | 0.00 | 1.00 |
| phone-cellular | 3:1 | 0.11 | 0.06 | 0.03 | 0.01 | 1.00 |
| phone-cellular | 10:1 | 0.38 | 0.19 | 0.09 | 0.05 | 1.00 |

#### Mean wait for a real packet's slot, 1/r (s)

| class | f=1 | f=0.5 | f=0.25 | f=0.125 |
|---|---|---|---|---|
| home | 11 | 22 | 44 | 88 |
| phone-wifi | 22 | 44 | 88 | 176 |
| phone-cellular | 88 | 176 | 352 | 704 |

**Proposal (the formula CC can write into item 8):**

```
r_c = ρ · B_c / (2 · 11 · S)      packets per second, Poisson, real packets taking slots
    = ρ · B_c / 30,800 B
home 1 / 22 s,  phone Wi-Fi 1 / 44 s,  phone cellular 1 / 176 s
```

That is **half the guard link's real share, in whole onion packets** (f = 1/2).

**Why 1/2.**
- **Design point.** At most one anonymous node per relay (k ≤ 1), with home-class relays. Every owned,
  announced node relays by default, and anonymous mode is a separate opt-in node, so anonymous nodes should be a
  minority of relays.
- **Headroom at the design point.** A home anonymous node uses 37% of a home relay's tier share (k = 1). Phone
  Wi-Fi uses 19% and cellular 5%. Each leaves at least half for the relay's own rows (H = 0.5).
- **Stretch.** It stays within H up to k ≈ 1.3 for home anonymous nodes and k ≈ 2.7 for phone Wi-Fi ones on home
  relays. On server relays it stays within H up to k ≈ 3.3 for home anonymous nodes.
- **The full ceiling (f = 1)** leaves home relays 25% headroom at k = 1 and none past k ≈ 1.3.
- **f = 1/4** survives k = 3 at home, but a real packet then waits 44 s at home, 88 s on Wi-Fi and 352 s on
  cellular for its slot.

**Costs to state with it.**
- **It caps real sends.** `r` is also the most an anonymous node can send through the tier, and a real packet waits
  on average 1/r for its slot: 22 s at home, 44 s on phone Wi-Fi, 176 s on cellular.
- **Overload past k ≈ 1.3.** With home-class relays and home anonymous nodes past k ≈ 1.3, cover alone takes the
  relays past half their tier share. Past k ≈ 2.7 it takes them past all of it: relays then defer holds
  (`onion_hold_deferred`) and the tier degrades.
- **No node can measure k.** Anonymous nodes do not announce, so the rate cannot adapt. It is a text constant to
  revisit if the anonymous share grows.

**Build.** `OnionConfig.cover: Option<CoverRate>` stays a parameter, default `None` (§10.1 step 5). The
formula above fills it, as `CoverRate::from_class(class) = ρ·B_c / (2·11·S)`, once CC writes the formula and the maintainer
confirms. Until then the witnesses set an explicit rate.
- Cover rate PROPOSED to CC 12-15: r_c = ρ·B_c/30,800 B (half the guard link's real share; home 1/22 s, Wi-Fi 1/44 s, cellular 1/176 s); assumes k ≤ 1 anonymous node per relay; details §12.1, guard_sim/cover_rate.*
- CC ACCEPTED the cover rate into CC 5.4.6 item 8 (rc24 after CC's gate): r = ρ·B/30,800 B; DEFAULT for anonymous mode via CoverRate::from_class.

**§12.1 ruled (2026-12-15):** CC accepted the rate and wrote it into CC 5.4.6 item 8 (rc24, after CC's gate). No
separate confirmation from the maintainer is needed: CC ruled the rate edge's to propose. Phase 2, step 5 (§10.1) changes
accordingly:
- `CoverRate::from_class(class: BudgetClass) -> CoverRate`, with `r = ρ·B_c / 30,800 B` packets/s (ρ from
  `DEFAULT_RHO_MILLI`, B_c from `default_bytes_per_s()`, 30,800 = 2 × `CELLS_PER_FRAME` × `SHAPED_CELL_BYTES`, kept
  as an expression over those constants, never a literal), Poisson. The doc cites CC 5.4.6 item 8.
- **The default in anonymous mode is `from_class(own class)`, not `None`.** `OnionConfig.cover: Option<CoverRate>`
  becomes an override only: `None` means "the class default"; an explicit value is for tests and the harness.
  The node's class is the guard link's class.
- Cover still does not flow while the deal is below the floor, and never on a node that is not in anonymous mode.
- Witnesses:
  - `from_class` gives 1/22 s home, 1/44 s phone Wi-Fi, 1/176 s cellular (exact rationals);
  - an anonymous node with no override emits at that rate over a virtual hour (Poisson bound);
  - a real packet takes a slot and the total rate is unchanged;
  - below the floor, zero cover.

  Mutation: default to `None` → no cover emitted → red.
- CC rc24 4d8e7e11 has the cover text (item 8 rate, cover bit, timer, exit rule). Cite it in the code.
- 12-16: relays_by_owner is NOT in persist 63.2.0; 47.5 ships the interim live-owner grouping with its SEAM marker.
