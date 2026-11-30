# CIRIS Edge 47.0.0: the features it has, and where each stands

Read from the code on `int/47.0-build` at `82795f45`, 2026-11-30. Every state below was decided
by reading that code, not from earlier reports. No test was run for this document; that a named
test passes is not verified here.

## Read this first

- **A node starts on the real persist store.** `Mesh::start` reads the node's own route through
  the persist adapter, and one node starts and two nodes key a link and exchange what the store
  allows on real engines (`node_one_node_starts_on_the_persist_adapter`,
  `node_two_nodes_on_the_persist_adapter_exchange_what_the_store_allows`, over the in-memory
  network).
- **Two nodes come up and converge over the Reticulum layer** on TCP and on UDP loopback
  (`node_two_nodes_over_rns_tcp_loopback_come_up_and_converge`), over the in-memory store.
- **The persist adapter serves 14 of the store port's 34 verbs**: `put`, `apply`, `get`, `has`,
  `statements_of`, `since`, `held_reason`, `may_receive`, `id_of`, `node_route`, `apply_object`,
  `accord_set`, `node_at`, `routes_changed_since`. It answers `Unavailable` for
  `may_show_address`, `audience` and the fourteen blob verbs, and leaves `since_class`,
  `admit_dialled_hello`, `record_dial_hints` and `admit_contact_owner` at their trait defaults,
  which also answer `Unavailable` (`src/store_port/persist.rs`, `src/store_port.rs`).
- **Much is built and not yet driven.** Calls, the blob plane, the mailbox, shaping, direct
  links, hidden groups, the contact-code dial and room keys each compile with their own tests,
  and each has a `RUNTIME HOOKUP` block in `src/mesh/wire/` naming what the runtime must call.
  The runtime does not call them yet.

## What edge is

`ciris-edge` is the transport layer of CIRIS. It moves signed rows (`ceg-row/2`, carried as
opaque bytes) between nodes over Reticulum, keys and seals every link, and asks the store, never
itself, who may have each row. It builds, parses and stores no row. It is a Rust library
(`rlib`) a host links in.

## The three states

| State | Meaning |
|---|---|
| **DRIVEN** | Reachable from `Mesh::start` / `MeshHandle` today: `src/mesh/node.rs` or `src/mesh/peer.rs`, or a module they call, runs it |
| **BUILT** | The module compiles and has its own tests, but nothing in `node.rs` or `peer.rs` calls it (directly or through a module they call) |
| **ABSENT** | No code in the tree |

Each feature gives its module path and one test that witnesses it.

## Status at a glance

| # | Group | Features | DRIVEN | BUILT | ABSENT |
|---|---|---|---|---|---|
| 1 | Links and transport | 18 | 16 | 1 | 1 |
| 2 | Link security | 9 | 8 | 1 | 0 |
| 3 | First contact and device join | 8 | 4 | 1 | 3 |
| 4 | Rows: carriage and replication | 13 | 12 | 0 | 1 |
| 5 | Rooms and chat keys | 5 | 0 | 4 | 1 |
| 6 | Sealed envelopes and the mailbox | 2 | 0 | 2 | 0 |
| 7 | Calls | 8 | 1 | 6 | 1 |
| 8 | Traffic shaping and privacy | 4 | 0 | 1 | 3 |
| 9 | NAT traversal and direct links | 2 | 0 | 2 | 0 |
| 10 | Files and large content | 3 | 1 | 1 | 1 |
| 11 | Hidden groups | 1 | 0 | 1 | 0 |
| 12 | Load, budgets and back-pressure | 6 | 3 | 2 | 1 |
| 13 | Trust, the accord and the halt | 3 | 1 | 0 | 2 |
| 14 | Telemetry | 5 | 2 | 1 | 2 |
| 15 | Host API | 4 | 1 | 0 | 3 |
| 16 | Tools | 3 | 0 | 0 | 3 |
| | **All** | **94** | **49** | **23** | **22** |

## Interfaces

All interfaces are variants of `InterfaceConfig` (`src/mesh/rns/iface.rs`) under the one cargo
feature `transport-reticulum`. There is no per-interface feature and no packet-radio feature.

| Interface | State of its testing | Witness |
|---|---|---|
| TCP server, TCP client | Traffic tested (loopback), and the runtime over it | `node_two_nodes_over_rns_tcp_loopback_come_up_and_converge` |
| UDP | Traffic tested (loopback), and the runtime over it | `node_two_nodes_over_rns_udp_loopback_come_up_and_converge` |
| Auto (LAN discovery) | Discovery tested on a host with multicast; skipped by name where there is none | `two_auto_nodes_discover_each_other_over_multicast_loopback` |
| Local (shared instance), Pipe, I2P | Build only; I2P has no traffic witnessed | `every_interface_that_needs_no_hardware_builds` |
| RNode (LoRa), serial, KISS, AX.25 KISS | Build only; never tested against hardware | `the_device_backed_interfaces_build_when_the_device_exists` |

---

## 1. Links and transport

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 1.1 | The link layer interface (`LinkLayer`): whole messages up to 2 MiB, one event stream | DRIVEN | `src/mesh/link.rs` | `peer_driver_first_contact_both_ways_over_the_link_layer` |
| 1.2 | The in-memory network (`MemNet`, `MemLink`); test and `mesh-harness` builds only | DRIVEN | `src/mesh/link/mem.rs` | `data_arrives_whole_and_in_order` |
| 1.3 | Reticulum link layer over leviculum (`RnsLink`) | DRIVEN | `src/mesh/rns.rs` | `node_two_nodes_over_rns_tcp_loopback_come_up_and_converge` |
| 1.4 | Interfaces (table above), validated before the node is built | DRIVEN | `src/mesh/rns/iface.rs` | `a_missing_device_is_a_named_error_for_every_device_backed_interface` |
| 1.5 | Transport identity kept across restarts | DRIVEN | `src/mesh/rns.rs` | `a_node_keeps_its_destination_across_restarts` |
| 1.6 | Layer limits set, clamped, and a link cap | DRIVEN | `src/mesh/rns.rs` | `the_limits_are_the_designed_ones_clamped_and_resolved_in_order` |
| 1.7 | Announcing: at start, periodically, after a change, gap-coalesced | DRIVEN | `src/mesh/dialer.rs` | `announces_at_start_periodically_and_coalesced_after_a_change` |
| 1.8 | Announced and unannounced nodes (`MeshConfig::announced`) | DRIVEN | `src/mesh/peer.rs` | `peer_a_dialler_without_the_route_gets_nothing_from_an_unannounced_node` |
| 1.9 | Forwarding for others (`RnsConfig::enable_transport`; default `false`) | DRIVEN | `src/mesh/rns.rs` | `path_of_reads_forwarded_through_a_transport_node_and_neighbour_to_it` |
| 1.10 | The dial policy: one link per peer, backoff, capacity, a direct link wins only a tie | DRIVEN | `src/mesh/dialer.rs` | `both_ends_keep_the_same_link_when_both_dialled` |
| 1.11 | Idle links reaped at both ends | DRIVEN | `src/mesh/rns.rs` | `a_quiet_link_is_closed_at_both_ends_on_the_same_bound` |
| 1.12 | The stall guard | DRIVEN | `src/mesh/stall.rs` (through `mesh::rns`) | `peer_a_stalled_send_is_counted_and_the_link_lives` |
| 1.13 | Dial patience follows the path | DRIVEN | `src/mesh/rns.rs` | `the_dial_waits_as_long_as_the_path_warrants` |
| 1.14 | An event pump that never waits on one link | DRIVEN | `src/mesh/peer.rs` | `peer_driver_a_stuck_link_does_not_delay_another_and_a_full_queue_closes_it` |
| 1.15 | Sealed link datagrams, gated until attribution, handed to the host with each link | DRIVEN | `src/mesh/media.rs`, `src/mesh/peer.rs` | `peer_media_gate_is_shut_until_the_promotion_then_datagrams_cross` |
| 1.16 | A path change resends and re-reads the part size; `path_of` in the link stream | DRIVEN | `src/mesh/peer.rs`, `src/mesh/node.rs` | `peer_a_path_changed_send_is_sent_again_and_the_link_comes_up` |
| 1.17 | Suspend and resume (the carried 46 core; egress hooks are in 12.5) | BUILT | `src/transport/lifecycle.rs` | `a_guarded_send_is_refused_and_an_in_flight_one_cancelled` |
| 1.18 | Forward admission and roster-relay ordering | ABSENT | | |

## 2. Link security

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 2.1 | The link handshake, `CTKX` version 2 (mutual and first contact) | DRIVEN | `src/mesh/handshake.rs` | `a_mutual_handshake_keys_both_ends_alike_and_attributes_only_after_confirm` |
| 2.2 | The handshake transcript hash, handed to the request door | DRIVEN | `src/mesh/handshake.rs` | `both_ends_report_the_same_transcript_and_another_run_reports_another` |
| 2.3 | The per-frame seal, version `0x02` | DRIVEN | `src/mesh/seal.rs` | `a_flipped_bit_anywhere_in_a_frame_is_refused` |
| 2.4 | Static link keys: edge custody, host seed, host decapsulation | DRIVEN | `src/mesh/keys.rs` | `a_seed_file_resolves_to_the_same_public_key_twice` |
| 2.5 | The pinned own route | DRIVEN | `src/mesh/keys.rs`, `src/mesh/node.rs` | `node_a_pinned_node_refuses_to_start_on_each_kind_of_mismatch` |
| 2.6 | Link bring-up and attribution (route must have the dialled destination) | DRIVEN | `src/mesh/peer.rs` | `peer_a_hello_with_another_nodes_route_does_not_key_the_link` |
| 2.7 | No before-keys hold: a frame before keying closes the link | DRIVEN | `src/mesh/peer.rs` | `peer_a_frame_injected_before_keying_closes_the_link` |
| 2.8 | Node-wide admission for bring-up (raw and unattributed caps, lifetime, proven-key quotas) | DRIVEN | `src/mesh/admit.rs`, `src/mesh/peer.rs` | `peer_admission_charges_the_proven_key_not_the_claimed_one` |
| 2.9 | The checked admission of a contact-code dial (`code_*` refusals) | BUILT | `src/mesh/anchor.rs`, `src/mesh/wire/anchor.rs` | `each_pre_seal_code_refusal_closes_the_dial_with_its_exact_name_and_nothing_is_keyed` |

The pinned check compares a fixed row id; a seat after a counted canonical re-bind
(CIRISEdge#1043) is not handled.

## 3. First contact and device join

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 3.1 | The device-join request door: ruled check order, one pending per verified key, silence to strangers | DRIVEN | `src/mesh/request.rs` | `the_checks_run_link_then_ceiling_then_id_then_signature_then_key` |
| 3.2 | The join request bound to the link's handshake transcript | DRIVEN | `src/mesh/join_proof.rs`, `src/mesh/request.rs` | `a_valid_request_replayed_on_a_link_with_another_transcript_is_dropped` |
| 3.3 | The Hello: exactly the own hello set (key record first, then the route row) | DRIVEN | `src/mesh/peer.rs` | `peer_the_hello_is_exactly_the_hello_set_and_carries_no_accord_row` |
| 3.4 | The host's gate verdicts at the door (`MeshHandle::set_gate`, `clear_gate`) | DRIVEN | `src/mesh/gauge.rs`, `src/mesh/node.rs` | `node_the_hosts_gate_verdict_is_read_by_the_door` |
| 3.5 | The pairing code and its decision book | BUILT | `src/mesh/pairing_code.rs`, `src/mesh/wire/pairing.rs` | `both_screens_show_the_same_code_and_it_is_the_known_answer` |
| 3.6 | An unowned node serves the pairing plane only (CIRISEdge#1051) | ABSENT | | |
| 3.7 | A stranger receives the consent-free public set by replication (CIRISEdge#1040); today a stranger gets the hello set and at most eight accord objects | ABSENT | | |
| 3.8 | Bootstrap from the genesis seats' dial hints | ABSENT | | |

## 4. Rows: carriage and replication

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 4.1 | The store port (34 verbs, bytes and ids) | DRIVEN | `src/store_port.rs` | `store_port_bytes_put_are_the_bytes_got` |
| 4.2 | The in-memory store (`MemStore`); test and `mesh-harness` builds only | DRIVEN | `src/store_port/mem.rs` | `store_port_may_receive_follows_the_audience_and_a_narrowing_changes_it` |
| 4.3 | The persist adapter (14 of 34 verbs served) | DRIVEN | `src/store_port/persist.rs` | `node_one_node_starts_on_the_persist_adapter` |
| 4.4 | Binary frames; a statement may be 1 MiB plus 16 KiB | DRIVEN | `src/mesh/frame.rs` | `the_statement_bound_is_one_mib_plus_sixteen_kib` |
| 4.5 | The replication exchange | DRIVEN | `src/mesh/replicate.rs` | `two_stores_with_disjoint_rows_converge_to_the_union` |
| 4.6 | The replication driver | DRIVEN | `src/mesh/driver.rs` | `two_peers_blocked_on_each_other_with_capacity_one_channels_do_not_deadlock` |
| 4.7 | Rows carried as opaque bytes | DRIVEN | `src/mesh/replicate.rs` | `bytes_applied_at_the_receiver_equal_bytes_put_at_the_sender_for_a_64_kib_row` |
| 4.8 | The store decides who may have a row | DRIVEN | `src/mesh/replicate.rs` | `a_row_outside_the_audience_is_never_named_and_a_narrowed_one_is_a_miss` |
| 4.9 | A wait is retried, never booked as a refusal (the adapter maps engine waits to `Waiting`) | DRIVEN | `src/mesh/replicate.rs`, `src/store_port/persist.rs` | `a_held_row_is_kept_not_booked_and_admitted_when_its_dependency_arrives` |
| 4.10 | Class 0 first (identity and trust); on the real store, within each page, because the per-class feed is not served | DRIVEN | `src/mesh/replicate.rs` | `a_store_without_a_class_feed_falls_back_asks_once_per_pass_and_still_converges` |
| 4.11 | Three nodes converge; a dropped link is redialled | DRIVEN | `src/mesh/node.rs` | `node_three_nodes_rows_audiences_and_held_rows_converge_without_refusals` |
| 4.12 | Replication back-pressure | DRIVEN | `src/mesh/replicate.rs` | `with_in_flight_capped_at_two_and_fifty_rows_all_arrive_and_never_more_than_two_fly` |
| 4.13 | Replication by request, required first, no superseded rows unasked (CIRISEdge#1041) | ABSENT | | |

## 5. Rooms and chat keys

Edge owns room cryptography and builds no row. The runtime does not call `rooms`.

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 5.1 | Room epoch keys, grants to a room key and to a device, the chat seal and the stream key | BUILT | `src/rooms/keys.rs` | `a_device_grant_round_trips_and_only_that_device_opens_it` |
| 5.2 | Room-key policy for the runtime: removals coalesced into one mint, an admission grants the current key only, past-epoch keys deleted after the archive window | BUILT | `src/mesh/wire/rooms.rs` | `a_burst_of_removals_closes_keys_at_once_and_makes_one_mint_due_after_the_window` |
| 5.3 | The seal's write refusals (`recipient_excluded`, no wrap target) | BUILT | `src/rooms/keys.rs` | `recipient_excluded_has_one_spelling_and_is_counted` |
| 5.4 | MLS, lifted and off (cargo feature `rooms-mls`, off by default; not day one) | BUILT | `src/rooms/mls/` | `a_short_init_key_past_the_gate_is_refused_and_the_group_survives` |
| 5.5 | Room and chat row producers (persist's, by ruling) | ABSENT | | |

## 6. Sealed envelopes and the mailbox

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 6.1 | Sealed envelope frames `CSEV`, `CSEA`, `CSER` | BUILT | `src/mesh/frame.rs` | `sealed_frames_refuse_every_out_of_range_field` |
| 6.2 | The mailbox (hold for an asleep recipient, stranger budgets, room-body carriers); no runtime hookup | BUILT | `src/mesh/mailbox.rs` | `a_sleeping_recipient_gets_the_envelope_once_when_it_connects` |

## 7. Calls

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 7.1 | `Frame::Call` routed to a host-registered consumer (`MeshHandle::register_consumer`) | DRIVEN | `src/mesh/node.rs` | `node_a_call_frame_reaches_its_registered_consumer` |
| 7.2 | The call wire: chunk header, outer hop AEAD, trailer, control messages | BUILT | `src/call/wire.rs`, `src/call/types.rs` | `the_header_golden_bytes_are_exact` |
| 7.3 | Source authentication; the stream binding `ciris-edge:call-stream:v3` | BUILT | `src/call/auth.rs` | `the_library_binding_vectors_parse_rewrite_verify_and_resign_byte_for_byte` |
| 7.4 | Send and receive pipelines; a key refuses the chunk after 2^24 | BUILT | `src/call/send.rs`, `src/call/recv.rs`, `src/call/inner.rs` | `a_key_seals_two_to_the_24_chunks_and_then_refuses_the_next` |
| 7.5 | The call core, the host's call handle, and its runtime hookup | BUILT | `src/call/core.rs`, `src/call/api.rs`, `src/mesh/wire/call.rs` | `two_members_hear_each_other_over_real_links` |
| 7.6 | The relay tree (the shipped closed-loop controller) | BUILT | `src/call/tree/` | `a_capped_publisher_sheds_to_one_child_and_the_rest_are_relayed` |
| 7.7 | The egress budget and the pacer, and the per-link pacer hookup | BUILT | `src/mesh/budget.rs`, `src/mesh/pace.rs`, `src/mesh/wire/pacer.rs` | `strict_class_order_audio_then_video_then_bulk` |
| 7.8 | Delivery acknowledgements and the accountable profile | ABSENT | | |

## 8. Traffic shaping and privacy

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 8.1 | The shaper and its cell, offer, slot-report and referral codecs | BUILT | `src/mesh/shape/` | `the_emission_schedule_does_not_depend_on_what_is_queued` |
| 8.2 | Shaping negotiation, the bound, seat links and load rules (the shaping book) | ABSENT | | |
| 8.3 | A shaping referral built from the store and applied by a dialler | ABSENT | | |
| 8.4 | The onion tier (47.1) | ABSENT | | |

## 9. NAT traversal and direct links

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 9.1 | The direct-link policy and its runtime hookup (standing, glare, retries, retire, facilitator) | BUILT | `src/mesh/direct.rs`, `src/mesh/wire/direct.rs` | `a_forwarded_attributed_link_at_the_initiator_asks_standing_then_escalates_guards_and_proposes_in_order` |
| 9.2 | Scripted direct paths in the in-memory network | BUILT | `src/mesh/link/mem/direct.rs` | `an_accepted_upgrade_moves_both_ends_and_retiring_moves_them_back` |

Today the runtime answers a direct-link proposal at once and counts it
(`peer_unknown_links_and_direct_proposals_are_answered_and_counted`).

## 10. Files and large content

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 10.1 | Small files inside their rows | DRIVEN | `src/mesh/replicate.rs` | `bytes_applied_at_the_receiver_equal_bytes_put_at_the_sender_for_a_64_kib_row` |
| 10.2 | The blob plane: frames, pull core, serve core, host handle, runtime hookup | BUILT | `src/blob/`, `src/mesh/wire/blob.rs` | `a_pull_between_two_nodes_lands_the_bytes_unchanged_through_the_pacer_as_blob_pieces` |
| 10.3 | Durability, rename and receipts for files (the store's; the adapter serves no blob verb) | ABSENT | | |

## 11. Hidden groups

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 11.1 | Scope addresses from the room key, the address table, resolution from held keys; off by default | BUILT | `src/mesh/hidden/`, `src/mesh/wire/hidden.rs` | `resolve_emits_nothing` |

## 12. Load, budgets and back-pressure

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 12.1 | Bounded decoding and size limits | DRIVEN | `src/mesh/frame.rs`, `src/mesh/seal.rs` | `every_prefix_of_every_valid_frame_is_refused_without_a_panic` |
| 12.2 | Request-door rate windows | DRIVEN | `src/mesh/request.rs` | `forged_requests_with_a_victims_key_record_do_not_spend_the_victims_budget` |
| 12.3 | One keyed rate limiter (admission's per-key ledger) | DRIVEN | `src/rate_limit.rs` (through `mesh::admit`) | `a1_a_flooding_key_is_denied_and_others_are_untouched` |
| 12.4 | The service ladder, shed levers, reachability tracker, runtime thread budget (carried) | BUILT | `src/load_ladder.rs`, `src/load_levers.rs`, `src/reachability.rs`, `src/runtime_budget.rs` | `host_pressure_raises_at_once_and_lowers_one_step_per_cooldown` |
| 12.5 | The link layer's egress hooks (queue age, rate), read by the pacer hookup only | BUILT | `src/mesh/rns.rs` | `the_egress_hooks_set_a_rate_and_read_the_queue_age` |
| 12.6 | Relief levers read from mesh configuration | ABSENT | | |

## 13. Trust, the accord and the halt

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 13.1 | The accord set first on every link, both ways, to attributed and unattributed ends, bounded | DRIVEN | `src/mesh/accord.rs`, `src/mesh/peer.rs` | `node_the_accord_set_goes_both_ways_first_even_to_an_unattributed_end` |
| 13.2 | The Rooted floor and the build-attestation gate in edge | ABSENT | | |
| 13.3 | Probe-pattern detection in edge (ruled the server's; edge exposes 14.1) | ABSENT | | |

## 14. Telemetry

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 14.1 | Typed counters by (token, scope) and the refusal stream (`metrics_snapshot`, `metrics_totals`, `refusal_totals`, `events`) | DRIVEN | `src/mesh/metrics.rs`, `src/mesh/gauge.rs` | `node_a_refusal_on_an_attributed_link_is_counted_under_its_peer_and_streamed_once` |
| 14.2 | The stream of attributed links (`MeshHandle::links`) | DRIVEN | `src/mesh/node.rs` | `node_the_link_stream_hands_over_each_attributed_link_with_its_media` |
| 14.3 | The carried observability and telemetry modules | BUILT | `src/observability.rs`, `src/telemetry.rs` | `every_bundle_field_has_exactly_one_row_and_every_row_a_field` |
| 14.4 | Store read labels and structure sizes | ABSENT | | |
| 14.5 | An announce and path-change event stream for the host | ABSENT | | |

## 15. Host API

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 15.1 | `Mesh::start` and `MeshHandle` | DRIVEN | `src/mesh/node.rs` | `node_shutdown_returns_within_its_deadline_with_links_up_and_a_send_blocked` |
| 15.2 | Language bindings (Python, Kotlin, Swift) and mobile artifacts (the server builds and publishes mobile assets, embedding edge as a Rust dependency) | ABSENT | | |
| 15.3 | Peer reach and transport stats | ABSENT | | |
| 15.4 | Suspend and resume as host verbs | ABSENT | | |

## 16. Tools

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 16.1 | The multi-container mesh harness | ABSENT | | |
| 16.2 | Benches and the instruction-count gate | ABSENT | | |
| 16.3 | The log-citation source scan (the script remains in `tools/`; no test runs it) | ABSENT | | |

## Formal models (not counted as features)

TLA+ models in the call-congestion model repository (`rules_453/`). Reported TLC-checked for the
rebuild's core: `RowCarrier`, `Replication`, `Dialer`, `LinkBringUp`, `RequestDoor`, and the
short-handle `Envelope` encoding. The run outputs were not read for this document.

---

## Known limits

- `may_receive` (per persist) answers yes for an ordinary key record, the seat binding and the bundle.
- Another node's route row is not replicated.
- A not-yet direct answer cannot travel on the real link layer (CIRISEdge#1061).
- Hidden groups are off by default.
- Radio interfaces build only; none is tested against hardware.
- There is no range digest to avoid re-advertising after a restart (CIRISEdge#1060).
- The per-class feed and a store watch wait on persist; class order is within each page.
- Selective room-key rotation after a removal is not built: the key rotates on every removal.

## What is retired, and what serves each purpose now

Agreed by the steward on 2026-11-29. These do not return in edge.

| Retired | What it was for | What serves that now |
|---|---|---|
| The v0.20 multimedia tier | Takedowns, key grants and external content references as envelope contributions | Row kinds the store and the host own; the call stack carries media |
| The directory cache and its anti-entropy driver | Resolving keys and group addresses locally, never by a query | The store's replicated key records: a node holds the keys its audiences give it and reports an honest miss (ruled) |
| The fountain (erasure-coded) swarm; holder downweight | Durability of large content across holders | Plain multi-holder chunk pull, rarest first; erasure coding is not in the text |
| The older call leaves (spine, heal, join, delivered) | Earlier relay and repair for calls | The relay tree controller |
| The call capability negotiation | Telling an older peer from a newer one | Nothing needed: no older peer exists |
| The contextual-integrity record | Recording what was delivered and why | A rule on who a row reaches, enforced by the store's audience answer |
| JSON wire forms for key boundary and cohort scope | Naming a row's scope on the envelope | The same members on the row, and the store's audience answer |
| The role-matrix gauntlet, the field-conformance harness, the counting directory | Test instruments for the old mesh | Each module's tests, the formal models, the cross-artifact conformance suite |
| The holonomic set, in edge only | The census, the wholeness witness, the source-count gate, consent decay (Part 6) | Nothing yet. Required by the text; its functions over rows are kernel candidates. The old code stays reachable at `138f5afa` |
| The probe-pattern observer, in edge | Detecting an adversary's probing | Detection lives in the server's lens crate; edge exposes typed telemetry (every refusal by its registered name, rate hits, the link or peer where known) |

Removed by earlier rulings: the HTTP transport, the LXMF propagation node, store-and-forward,
the Python and UniFFI bindings, the signed JSON envelope and its typed messages, the older
replication wire, every compatibility path, and MLS on the day-one path.
</content>
</invoke>
