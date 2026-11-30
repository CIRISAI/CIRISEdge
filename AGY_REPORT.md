# Shaping conformance report

Branch s47/agy-shaping. Gate: clippy `--all-targets -D warnings` clean (Checking ciris-edge present); `-- mesh::shape mesh::wire::shaper mesh::onion_status` 70 passed, 0 failed.

- A1 classes, lower offer wins, both or neither: already conformed (book.rs `agree`; tests `the_agreement_is_the_conservative_of_the_two_offers_and_both_ends_get_the_same`).
- A2 default on for server only: changed in 52fb57f7 (`BudgetClass::offers_by_default`; test `shaping_is_on_by_default_for_server_and_off_for_every_other_class`). Class reaches the policy via `for_node`; MeshConfig wiring in notes.
- A3 three positions: already/changed (`ShapingPosition`, `check_file_size`, `check_call_allowed`; test `three_positions_off_offering_and_shaped_only_conform_to_ruling`, ten-minute asked close: `an_off_node_asked_answers_at_its_own_class_and_closes_ten_minutes_after_the_last_real_cell`).
- A4 bound of eight with referral: already conformed (tests `at_the_bound_a_shaped_only_node_refuses...`, `default_bound_is_eight_shaped_links_and_ninth_is_refused_with_referral`).
- A5 1,400-byte cells, real/cover indistinguishable: already conformed (shaper.rs; tests `every_emitted_cell_is_the_same_size_real_or_cover`, `the_emission_schedule_does_not_depend_on_what_is_queued`). The wire is the design's cell, not the old `SHPF` name.
- A6 carriage: changed (wire/shaper.rs `carriage_of`, `Carriage`; test `chat_rides_a_shaped_link_only_when_one_end_is_shaped_only`).
- A7 numbers: already conformed in 52fb57f7 (test `policy_exposes_class_latency_and_monthly_cover_byte_budget`).
- B: done (`onion_status.rs`: `onion_tier_status`, `OnionTierStatus::refusal`, `ANONYMOUS_UNAVAILABLE_TEXT`; tests incl. `one_seat_only_is_unavailable_by_floor_with_counts`).
- C: done (`check_conp_frame`, `ConpContext`, `RelayState`; test `conp_is_refused_on_unshaped_link_not_relaying_or_no_valid_hop_key`).

52fb57f7 review: sound; no correction needed. Added `FILE_TOO_LARGE_TEXT`.

Hookup: see AGY_HOOKUP_NOTES.md.
