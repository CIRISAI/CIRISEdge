# Hookup notes (shaping conformance)

For the runtime owner. No edit was made to node.rs, peer.rs or dialer.rs.

1. Class to policy: `ShapingPolicy::for_node(class, owned, relay_opt_out)` sets `offers_by_default` from `BudgetClass::offers_by_default()` (on for `Server` only). `MeshConfig.shaping: Option<ShapingPolicy>` must be built from the host's class; `with_position(Off | Offering | ShapedOnly)` applies the person's choice, at once via `ShapeInput::Policy`.
2. Chat carriage: `wire::shaper::carriage_of(frame, row, one_end_shaped_only)` is the decision. `ShapeWire::enqueue` computes `one_end_shaped_only` from the book. On `ShapeOut::Refused { token: mesh_wire_shape_needs_unshaped_link, retry: false }` the runtime sends the frame on the unshaped BULK plane link to the same peer. A failed bulk dial never falls back onto shaped frames: wait or fail by name.
3. Files over 64 KiB: a shaped-only node calls `ShapingPolicy::check_file_size(size)` (`mesh_shape_file_too_large`, text `FILE_TOO_LARGE_TEXT`); any other node sends them on the bulk plane. `check_call_allowed()` refuses a call on a shaped-only node (`shaped_only_no_media`).
4. Anonymous mode: call `onion_status::onion_tier_status([layer1, layer2, layer3], liveness_met)`; `.refusal()` gives (`ANONYMOUS_UNAVAILABLE_TEXT`, token, counts). Counts come from the fold's dealt relays per layer; the host supplies liveness.
5. `CONP`: in the inbound path, before routing a message from a cell, call `onion_status::check_conp_frame(bytes, ConpContext { shaped_link, relay, has_valid_hop_key })`; on `Refused { token }` count the token and drop. A link that is not shaped must pass `shaped_link: false`. The wire must also carry `onion_hop_xwing_pubkey` and the opt-out marker on route rows (store side, not here).
6. Referral rows still come from the store (counted skip kept).
7. Client table: `ShapingPolicy::wizard_class_table(8)` gives latency and monthly bytes per class.
