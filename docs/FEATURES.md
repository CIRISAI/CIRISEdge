# CIRIS Edge: the features it has, and where each stands

Read from the code at `683752ad` (the integrated `int/47.0`, merged into `s47/docs`),
2026-11-30. Every state below was decided by reading the code at that revision, not from earlier
reports.

## Read this first

- **On the real persist store, a node does not start at this revision.** `Mesh::start` first
  reads the node's own route (`StorePort::node_route`), and the persist adapter answers that
  verb `Unavailable`, so `start` returns `MeshError::Store` (`src/mesh/node.rs`, `start`).
- **Every runtime witness runs on the in-memory store** (`store_port::mem::MemStore`) and, for
  the runtime itself, the in-memory network (`mesh::link::mem::MemNet`). No test runs
  `Mesh::start` over the Reticulum layer.
- **The persist adapter serves 8 of the store port's 33 verbs**: `put`, `apply`, `get`, `has`,
  `statements_of`, `since`, `held_reason`, `id_of` (`src/store_port/persist.rs`). It answers
  `Unavailable` for the rest, among them `may_receive`, `audience`, `node_route`, `node_at`,
  `routes_changed_since`, `may_show_address` and every blob verb.

## What edge is

`ciris-edge` is the transport layer of CIRIS. It moves signed rows (`ceg-row/2`, carried as
opaque bytes) between nodes over Reticulum, keys and seals every link, and asks the store, never
itself, who may have each row. It builds, parses and stores no row. The released line (the 45.x
tags, newest `v45.3.1`, and the 46 candidate `138f5afa`) ships the full feature set; 47 is a
clean-break rebuild on persist v62, and every feature returns before the 47.0 tag except those
the steward retired (end of this document).

## The three states

| State | Meaning |
|---|---|
| **DRIVEN** | Reachable from `Mesh::start` / `MeshHandle` today: the runtime (`src/mesh/node.rs`) or link bring-up (`src/mesh/peer.rs`), or a module they call, runs it |
| **BUILT** | The module compiles and has its own tests, but nothing in `src/mesh/node.rs` or `src/mesh/peer.rs` calls it (directly or through a module they call) |
| **ABSENT** | No code in the tree |

Each feature gives its module path and one test that witnesses it. "Released line (45/46)"
says whether the shipped line had the feature: **yes**, **no** or **partly**. No test was run
for this document; that a named test passes is not verified here.

## Status at a glance

| # | Group | Features | DRIVEN | BUILT | ABSENT |
|---|---|---|---|---|---|
| 1 | Links and transport | 18 | 14 | 3 | 1 |
| 2 | Link security | 9 | 7 | 2 | 0 |
| 3 | First contact and device join | 8 | 3 | 2 | 3 |
| 4 | Rows: carriage and replication | 14 | 12 | 1 | 1 |
| 5 | Rooms and chat keys | 8 | 0 | 7 | 1 |
| 6 | Sealed envelopes and the mailbox | 2 | 0 | 2 | 0 |
| 7 | Calls | 9 | 0 | 8 | 1 |
| 8 | Traffic shaping and privacy | 4 | 0 | 1 | 3 |
| 9 | NAT traversal and direct links | 3 | 0 | 3 | 0 |
| 10 | Files and large content | 3 | 1 | 1 | 1 |
| 11 | Hidden groups | 1 | 0 | 0 | 1 |
| 12 | Load, budgets and back-pressure | 6 | 2 | 3 | 1 |
| 13 | Trust, the accord and the halt | 3 | 1 | 0 | 2 |
| 14 | Telemetry | 4 | 1 | 1 | 2 |
| 15 | Host API | 4 | 1 | 0 | 3 |
| 16 | Tools | 3 | 0 | 0 | 3 |
| | **All** | **99** | **42** | **34** | **23** |

## Interfaces

All interfaces are variants of `InterfaceConfig` (`src/mesh/rns/iface.rs`) under the one cargo
feature `transport-reticulum`. There is no per-interface feature and no packet-radio feature.

| Interface | State of its testing | Witness |
|---|---|---|
| TCP server, TCP client | Traffic tested (loopback) | `two_nodes_dial_exchange_messages_both_ways_and_close` |
| UDP | Traffic tested (loopback) | `two_nodes_exchange_a_message_over_udp_on_loopback` |
| Auto (LAN discovery) | Discovery tested on a host with multicast; the test skips by name where there is none | `two_auto_nodes_discover_each_other_over_multicast_loopback` |
| Local (shared instance), Pipe, I2P | Build only; I2P has no traffic witnessed (no SAM bridge in the tests) | `every_interface_that_needs_no_hardware_builds` |
| RNode (LoRa), serial, KISS, AX.25 KISS | Build only; never tested against hardware | `the_device_backed_interfaces_build_when_the_device_exists` |

---

## 1. Links and transport

### 1.1 The link layer interface
`LinkLayer`: reliable, ordered whole messages (at most 2 MiB) and one event stream; default
methods for datagrams, egress hooks and `path_of`. The runtime holds an `Arc<dyn LinkLayer>`.
- **State:** DRIVEN
- **Module:** `src/mesh/link.rs`
- **Witness:** `peer_driver_first_contact_both_ways_over_the_link_layer`
- **Released line (45/46):** yes (as the older `Transport` trait)

### 1.2 The in-memory network
`MemNet`: ordered per-endpoint queues, partitions, dropped links, announces. Every runtime
witness uses it.
- **State:** DRIVEN
- **Module:** `src/mesh/link/mem.rs`
- **Witness:** `data_arrives_whole_and_in_order`
- **Released line (45/46):** no

### 1.3 Reticulum link layer over leviculum
`RnsLink`: builds a leviculum node, registers the destination, announces, dials, accepts, sends
one whole message on a link's Channel (cut into `CFRG` fragments above one Channel message),
reassembles, maps events. A host passes it to `Mesh::start` as the layer; no test does so.
- **State:** DRIVEN
- **Module:** `src/mesh/rns.rs`
- **Witness:** `two_nodes_dial_exchange_messages_both_ways_and_close`
- **Released line (45/46):** yes

### 1.4 Interfaces
The interface list a node runs (table above), validated before the node is built; a missing
device is a named error.
- **State:** DRIVEN (through `RnsConfig`)
- **Module:** `src/mesh/rns/iface.rs`
- **Witness:** `a_missing_device_is_a_named_error_for_every_device_backed_interface`
- **Released line (45/46):** partly (TCP, UDP, Auto, Local; RNode never wired; I2P always refused)

### 1.5 Transport identity custody
The Reticulum identity loaded from a keystore entry or a file, or generated, so the node keeps
its destination.
- **State:** DRIVEN
- **Module:** `src/mesh/rns.rs`
- **Witness:** `a_node_keeps_its_destination_across_restarts`
- **Released line (45/46):** yes

### 1.6 Layer limits set, not inherited
Keepalive, control-channel capacity and leviculum's link cap set from config and clamped; a link
past the cap is refused.
- **State:** DRIVEN
- **Module:** `src/mesh/rns.rs`
- **Witness:** `the_limits_are_the_designed_ones_clamped_and_resolved_in_order`
- **Released line (45/46):** partly

### 1.7 Announcing
At start, every 300 s, once after a route change or an attributed link, and on a network change,
never twice within 10 s.
- **State:** DRIVEN (the runtime runs the dialer's `AnnounceNow`)
- **Module:** `src/mesh/dialer.rs`
- **Witness:** `announces_at_start_periodically_and_coalesced_after_a_change`
- **Released line (45/46):** yes

### 1.8 Announced and unannounced nodes
`MeshConfig::announced`: an announced node hands its hello set to any dialler as a plain `Hello`;
an unannounced node sends nothing before keying and keys only a dialler that holds its route.
- **State:** DRIVEN
- **Module:** `src/mesh/peer.rs`
- **Witness:** `peer_a_dialler_without_the_route_gets_nothing_from_an_unannounced_node`
- **Released line (45/46):** yes (announce suppression)
- **Not here:** an *unowned* node that serves the pairing plane only (CIRISEdge#1051): no code.

### 1.9 Forwarding for others
Leviculum transport mode (`RnsConfig::enable_transport`), so a node behind NAT is reached
through a public node.
- **State:** DRIVEN (a host setting)
- **Module:** `src/mesh/rns.rs`
- **Witness:** `path_of_reads_forwarded_through_a_transport_node_and_neighbour_to_it`
- **Released line (45/46):** yes
- **Limit:** the default is `false`; CIRISEdge#1053 rules it on for an owned node.

### 1.10 The dial policy
One link per peer (both ends close the same duplicate), raw links counted as links, capped dials
ordered prefer/want/announced, seeded jittered backoff 1 s to 300 s, give-up after 8 for
non-preferred peers, forgiveness only after 60 s attributed, network change handling, a direct
link winning only a tie.
- **State:** DRIVEN
- **Module:** `src/mesh/dialer.rs`
- **Witness:** `both_ends_keep_the_same_link_when_both_dialled`
- **Released line (45/46):** partly (pools and a dial semaphore in another shape)

### 1.11 Idle links reaped at both ends
Closed when nothing crossed for the idle bound, on a second observation, stamped on every landed
fragment; records the node lost are removed after 2 s; an overflow runs a pass at once.
- **State:** DRIVEN
- **Module:** `src/mesh/rns.rs`
- **Witness:** `a_quiet_link_is_closed_at_both_ends_on_the_same_bound`
- **Released line (45/46):** yes

### 1.12 The stall guard
A link whose sends land nothing three times is closed; a slow link that lands some fragments is
not; a message from the peer holds the run.
- **State:** DRIVEN (`mesh::rns` calls it)
- **Module:** `src/mesh/stall.rs`
- **Witness:** `a_link_that_lands_nothing_on_three_sends_is_closed_and_the_next_dial_opens_a_new_one`
- **Released line (45/46):** yes (#926)

### 1.13 Dial patience follows the path
With a path held the dial waits its with-path bound; with none it asks for a path at most once per
20 s per destination, from a bounded memo.
- **State:** DRIVEN
- **Module:** `src/mesh/rns.rs`
- **Witness:** `the_dial_waits_as_long_as_the_path_warrants`
- **Released line (45/46):** yes

### 1.14 An event pump that never waits on one link
A stuck link does not delay another; a full link queue closes that link.
- **State:** DRIVEN
- **Module:** `src/mesh/peer.rs`
- **Witness:** `peer_driver_a_stuck_link_does_not_delay_another_and_a_full_queue_closes_it`
- **Released line (45/46):** yes

### 1.15 Link datagrams
Unordered, unreliable datagrams on leviculum's unordered stream, never fragmented, refreshing the
link's idle stamp.
- **State:** BUILT (no runtime path sends or takes datagrams)
- **Module:** `src/mesh/rns.rs`, `src/mesh/link/mem/datagram.rs`
- **Witness:** `a_datagram_reaches_take_datagrams_with_its_sequence`
- **Released line (45/46):** yes

### 1.16 Egress hooks and `path_of`
The uplink's queue age, a rate hook, and the path kind (neighbour, forwarded, direct, unknown).
- **State:** BUILT (nothing in the runtime reads them)
- **Module:** `src/mesh/rns.rs`
- **Witness:** `the_egress_hooks_set_a_rate_and_read_the_queue_age`
- **Released line (45/46):** partly

### 1.17 Suspend and resume
Refuse new sends, close every link, then stop; resume rebuilds.
- **State:** BUILT (the carried 46 module; nothing calls it)
- **Module:** `src/transport/lifecycle.rs`
- **Witness:** `a_guarded_send_is_refused_and_an_in_flight_one_cancelled`
- **Released line (45/46):** yes

### 1.18 Forward admission and roster-relay ordering
- **State:** ABSENT (designed: FILES_DESIGN RE-T4)
- **Released line (45/46):** yes

Bounded reassembly as RETURN_DESIGN H13 specifies (2 partials per link, 32 MiB node-wide) is not
counted separately: each link's `Reassembler` has its own 32 MiB in-flight budget
(`src/transport/frame_fragment.rs`, driven through `mesh::rns`); the node-wide budget is not
there. That reading was not traced further.

## 2. Link security

### 2.1 The link handshake (CTKX version 2)
A sans-I/O driver around CIRISVerify's mutual X-Wing handshake; mutual and first-contact modes;
sending the answer attributes nothing.
- **State:** DRIVEN
- **Module:** `src/mesh/handshake.rs`
- **Witness:** `a_mutual_handshake_keys_both_ends_alike_and_attributes_only_after_confirm`
- **Released line (45/46):** no (46 had version 1)

### 2.2 The handshake transcript hash
Both ends report the same transcript hash; the runtime hands it to the request door.
- **State:** DRIVEN
- **Module:** `src/mesh/handshake.rs`, `src/mesh/node.rs`
- **Witness:** `both_ends_report_the_same_transcript_and_another_run_reports_another`
- **Released line (45/46):** no

### 2.3 The per-frame seal
CIRISVerify's seal frame `0x02`: five lanes, a counter per lane, a 128-frame replay window, one
re-key.
- **State:** DRIVEN
- **Module:** `src/mesh/seal.rs`
- **Witness:** `a_flipped_bit_anywhere_in_a_frame_is_refused`
- **Released line (45/46):** yes (an older version)

### 2.4 The node's static link keys
The X-Wing transit seed: edge custody (a mode-0600 seed file), a host seed, or a host-held
decapsulation.
- **State:** DRIVEN (`Mesh::start` resolves it)
- **Module:** `src/mesh/keys.rs`
- **Witness:** `a_seed_file_resolves_to_the_same_public_key_twice`
- **Released line (45/46):** partly

### 2.5 The pinned own route
A pinned seat refuses to start on any difference between what it loaded and its stored route, or
on no route.
- **State:** DRIVEN
- **Module:** `src/mesh/keys.rs` (`check_pinned`), `src/mesh/node.rs`
- **Witness:** `node_a_pinned_node_refuses_to_start_on_each_kind_of_mismatch`
- **Released line (45/46):** partly
- **Not here:** following a counted canonical re-bind (CIRISEdge#1043): the check still compares a
  fixed row id.

### 2.6 Link bring-up and attribution
`CLNK` link-open, the dialled end's Hello, the route-equals-dialled-destination check, keying,
first-contact promotion; the dialler sends only `Hello`, `Request`, `Response` until the far end
can take rows.
- **State:** DRIVEN
- **Module:** `src/mesh/peer.rs`
- **Witness:** `peer_a_hello_with_another_nodes_route_does_not_key_the_link`
- **Released line (45/46):** yes (other mechanics)

### 2.7 No before-keys hold
Any frame before keying closes the link.
- **State:** DRIVEN
- **Module:** `src/mesh/peer.rs`
- **Witness:** `peer_a_frame_injected_before_keying_closes_the_link`
- **Released line (45/46):** no (46 held up to 256 KiB)

### 2.8 Node-wide admission for bring-up
Caps on raw and unattributed links, an unattributed lifetime, a node-wide handshake window, and
per-key quotas charged only on a proven key.
- **State:** BUILT (not called by `peer.rs` or `node.rs`; CIRISEdge#1042)
- **Module:** `src/mesh/admit.rs`
- **Witness:** `the_1025th_raw_link_closes_the_oldest_raw_link_never_a_keyed_one`
- **Released line (45/46):** yes

### 2.9 The checked admission of a contact-code dial
A pure core for one dial from a contact code: each pre-seal `code_*` refusal closes the dial with
its name and nothing is keyed (CIRISEdge#1049).
- **State:** BUILT (not called by the runtime; the store verb `admit_dialled_hello` is a trait
  default the adapter does not serve)
- **Module:** `src/mesh/anchor.rs`
- **Witness:** `each_pre_seal_code_refusal_closes_the_dial_with_its_exact_name_and_nothing_is_keyed`
- **Released line (45/46):** partly (#964)

## 3. First contact and device join

### 3.1 The device-join request door
`CREQ` / `CRSP`, kind `0x0000_0002`, one host handler. Checks in the ruled order: per-link rate,
node-wide ceiling, duplicate id, signature, then the per-key rate on the verified key
(CIRISEdge#1047); one pending request per verified key (CIRISEdge#1045); silence to a stranger
for every refusal, `Busy` to an attributed peer (CIRISEdge#1056).
- **State:** DRIVEN (`MeshHandle::on_request`, `MeshHandle::request`)
- **Module:** `src/mesh/request.rs`
- **Witness:** `the_checks_run_link_then_ceiling_then_id_then_signature_then_key`
- **Released line (45/46):** partly (the opaque plane inside the JSON envelope)

### 3.2 The join request bound to the link
The request's signature covers the link's handshake transcript; a valid request replayed on
another link is dropped (CIRISEdge#1050).
- **State:** DRIVEN
- **Module:** `src/mesh/join_proof.rs`, `src/mesh/request.rs`
- **Witness:** `a_valid_request_replayed_on_a_link_with_another_transcript_is_dropped`
- **Released line (45/46):** no

### 3.3 The Hello with the accord set
The node's hello set, then as much of the store's accord set as fits, in order; overflow cut and
counted; an unannounced node sends it sealed.
- **State:** DRIVEN
- **Module:** `src/mesh/peer.rs`
- **Witness:** `peer_a_stranger_gets_the_accord_rows_in_the_first_frame_in_order`
- **Released line (45/46):** partly (route fetch and `CANN`)
- **Limit:** on the real store `accord_set` is a trait default the adapter does not serve; not
  traced further.

### 3.4 The host's gate at the door
Verdicts the host pushes (allow, slow, refuse), read after the cheap checks and before the
signature.
- **State:** BUILT (the runtime always passes `Allow`; no host method pushes a verdict)
- **Module:** `src/mesh/gauge.rs`, `src/mesh/request.rs`
- **Witness:** `the_gate_refuses_after_the_cheap_checks_and_before_the_signature`
- **Released line (45/46):** no

### 3.5 The pairing code
A code over two 32-byte values, as BIP-39 words or digits (SAS version 2).
- **State:** BUILT
- **Module:** `src/mesh/pairing_code.rs`
- **Witness:** `peer_sas_order_independent`
- **Released line (45/46):** yes

### 3.6 An unowned node serves the pairing plane only (CIRISEdge#1051)
- **State:** ABSENT
- **Released line (45/46):** no

### 3.7 A stranger receives the consent-free public set (CIRISEdge#1040)
Replication on a keyed, unattributed link. Today such a link refuses `Have`, `Want`, `Row` and
`Miss` (`peer_unattributed_link_refuses_have_and_delivers_request_marked`); only the Hello and
accord set reach a stranger.
- **State:** ABSENT
- **Released line (45/46):** yes

### 3.8 Bootstrap from the genesis seats and their dial hints
- **State:** ABSENT (the store verbs `record_dial_hints` and `admit_contact_owner` exist as trait
  defaults; nothing in the runtime calls them)
- **Released line (45/46):** yes

## 4. Rows: carriage and replication

### 4.1 The store port
One trait, 33 verbs, bytes and two 32-byte ids. Rules: bytes in equal bytes out; edge never
decides who may have a row; a wait is never a refusal.
- **State:** DRIVEN
- **Module:** `src/store_port.rs`
- **Witness:** `store_port_bytes_put_are_the_bytes_got`
- **Released line (45/46):** no

### 4.2 The in-memory store
Keeps the port's rules honestly; every runtime witness runs on it.
- **State:** DRIVEN
- **Module:** `src/store_port/mem.rs`
- **Witness:** `store_port_may_receive_follows_the_audience_and_a_narrowing_changes_it`
- **Released line (45/46):** no

### 4.3 The persist adapter
The port over `ciris_persist`; serves 8 of 33 verbs; maps an engine wait to `Waiting`
(CIRISEdge#1038 addressed in the adapter).
- **State:** BUILT (`Mesh::start` cannot run on it: see the top of this document)
- **Module:** `src/store_port/persist.rs`
- **Witness:** `store_port_live_the_unbuilt_verbs_are_unavailable`
- **Released line (45/46):** no

### 4.4 Binary frames
`magic || version || body`, bounded decoder; a statement may be 1 MiB plus 16 KiB
(CIRISEdge#1054).
- **State:** DRIVEN
- **Module:** `src/mesh/frame.rs`
- **Witness:** `the_statement_bound_is_one_mib_plus_sixteen_kib`
- **Released line (45/46):** no (JSON framing)

### 4.5 The replication exchange
Advertise from the feed with `may_receive` per item, want within a bounded in-flight set, ask
again at serve, hand rows to the store untouched; a `Miss` never says why.
- **State:** DRIVEN
- **Module:** `src/mesh/replicate.rs`
- **Witness:** `two_stores_with_disjoint_rows_converge_to_the_union`
- **Released line (45/46):** yes (another protocol)

### 4.6 The replication driver
One task per attributed link; store calls in order; sends never block.
- **State:** DRIVEN
- **Module:** `src/mesh/driver.rs`
- **Witness:** `two_peers_blocked_on_each_other_with_capacity_one_channels_do_not_deadlock`
- **Released line (45/46):** yes

### 4.7 Rows carried as opaque bytes
- **State:** DRIVEN
- **Module:** `src/mesh/replicate.rs`, `src/store_port.rs`
- **Witness:** `bytes_applied_at_the_receiver_equal_bytes_put_at_the_sender_for_a_64_kib_row`
- **Released line (45/46):** no (46 re-encoded rows)

### 4.8 The store decides who may have a row
- **State:** DRIVEN (on the in-memory store; the adapter answers `Unavailable`)
- **Module:** `src/mesh/replicate.rs`
- **Witness:** `a_row_outside_the_audience_is_never_named_and_a_narrowed_one_is_a_miss`
- **Released line (45/46):** partly (decided in edge)

### 4.9 A wait is retried, never booked as a refusal
- **State:** DRIVEN
- **Module:** `src/mesh/replicate.rs`
- **Witness:** `a_held_row_is_kept_not_booked_and_admitted_when_its_dependency_arrives`
- **Released line (45/46):** yes

### 4.10 Class 0 first
Identity and trust rows (class 0) are advertised, wanted and served before other classes, from a
per-class feed when the store has one, with a counted fallback when it does not.
- **State:** DRIVEN
- **Module:** `src/mesh/replicate.rs`, `src/mesh/driver.rs`
- **Witness:** `a_class_0_row_behind_5000_class_2_rows_is_the_first_id_advertised`
- **Released line (45/46):** partly (accord priority on the old envelope)

### 4.11 The runtime's three-node convergence
Rows, audiences and held rows converge across three nodes without refusals; a dropped link is
redialled.
- **State:** DRIVEN
- **Module:** `src/mesh/node.rs`
- **Witness:** `node_three_nodes_rows_audiences_and_held_rows_converge_without_refusals`
- **Released line (45/46):** yes

### 4.12 Reading a node's route
`node_route` and `node_at`; the route used must have the dialled destination.
- **State:** DRIVEN (on the in-memory store)
- **Module:** `src/store_port.rs`, `src/mesh/peer.rs`
- **Witness:** `store_port_a_node_route_is_served_and_its_change_is_fed`
- **Released line (45/46):** partly (a JSON route envelope)

### 4.13 Replication back-pressure
Wants capped in flight, a backlog, feed reads held back while the outbox is long.
- **State:** DRIVEN
- **Module:** `src/mesh/replicate.rs`
- **Witness:** `with_in_flight_capped_at_two_and_fifty_rows_all_arrive_and_never_more_than_two_fly`
- **Released line (45/46):** yes

### 4.14 Replication by request, required first, no superseded rows unasked (CIRISEdge#1041)
- **State:** ABSENT
- **Released line (45/46):** partly (subject pull)

An idle round that reads nothing from the store (#971) is not counted separately: the runtime
wakes on `store_changed` without a tick (`node_admitted_bumps_on_replication_and_store_changed_wakes_without_a_tick`),
but the design's store watch (FILES_DESIGN RE-T1) is not there.

## 5. Rooms and chat keys

Edge owns room cryptography and builds no row. No runtime path calls `rooms`.

### 5.1 Room epoch keys
Keys named (room, minter, epoch), local handles, state through `RoomStateStore`.
- **State:** BUILT
- **Module:** `src/rooms/keys.rs`, `src/rooms/store.rs`
- **Witness:** `mint_grant_install_round_trip_between_two_rooms`
- **Released line (45/46):** partly (MLS epoch keys)

### 5.2 Grants to a room key and to a device
A room wrap carrying the host's binding flows back, and a device grant only that device opens;
a bare-key room wrap is refused by name.
- **State:** BUILT
- **Module:** `src/rooms/keys.rs`
- **Witness:** `a_device_grant_round_trips_and_only_that_device_opens_it`
- **Released line (45/46):** partly (MLS Welcome)

### 5.3 The chat body seal
- **State:** BUILT
- **Module:** `src/rooms/keys.rs`
- **Witness:** `the_chat_body_suite_has_this_known_answer`
- **Released line (45/46):** partly (under an MLS-derived key)

### 5.4 The stream key for calls
- **State:** BUILT
- **Module:** `src/rooms/keys.rs`
- **Witness:** `the_stream_dek_has_this_known_answer`
- **Released line (45/46):** partly

### 5.5 Past-epoch keys deleted after the archive window (CIRISEdge#1044)
- **State:** BUILT
- **Module:** `src/rooms/keys.rs`
- **Witness:** `expired_keys_no_longer_open_and_are_gone_after_reload`
- **Released line (45/46):** yes (MLS archive mode)

### 5.6 The seal's write refusals (CIRISEdge#1046)
A key with no grant refuses to seal; `recipient_excluded` has one spelling and is counted.
- **State:** BUILT
- **Module:** `src/rooms/keys.rs`
- **Witness:** `recipient_excluded_has_one_spelling_and_is_counted`
- **Released line (45/46):** no

### 5.7 MLS, lifted and off
The per-room MLS group, Welcome wrap, archive mode, state at rest and openmls panic isolation,
compiled only under the cargo feature `rooms-mls` (off by default). Not day one.
- **State:** BUILT (behind `rooms-mls`)
- **Module:** `src/rooms/mls/`
- **Witness:** `a_short_init_key_past_the_gate_is_refused_and_the_group_survives`
- **Released line (45/46):** yes

### 5.8 Room and chat row producers
- **State:** ABSENT (persist's, by ruling)
- **Released line (45/46):** yes (in edge)

## 6. Sealed envelopes and the mailbox

### 6.1 Sealed envelope frames
`CSEV`, `CSEA`, `CSER`: at most 16 KiB, lifetime at most 3,600 s (CIRISEdge#1055 rules 7,200 s),
at most 2 hops.
- **State:** BUILT (frame variants exist; no runtime path sends or handles them)
- **Module:** `src/mesh/frame.rs`
- **Witness:** `sealed_frames_refuse_every_out_of_range_field`
- **Released line (45/46):** no

### 6.2 The mailbox
A forwarder holds sealed ciphertext for an asleep recipient, delivers it once on connect,
refuses past its bounds; stranger budgets; room-body carriers.
- **State:** BUILT (not wired into the runtime)
- **Module:** `src/mesh/mailbox.rs`
- **Witness:** `a_sleeping_recipient_gets_the_envelope_once_when_it_connects`
- **Released line (45/46):** no
- **Limits:** `hold` defaults to off (CIRISEdge#1053 rules on for an owned node); hold 3,600 s.
  Whether recipient ids are told only to member links (CIRISEdge#1058) was not found in the code.

## 7. Calls

No runtime path calls `call`. Every call witness runs on in-process harnesses.

### 7.1 The call wire
52-byte chunk header, outer hop AEAD, 72-byte trailer, 245 B media per chunk; control messages in
`Frame::Call`.
- **State:** BUILT
- **Module:** `src/call/wire.rs`, `src/call/types.rs`
- **Witness:** `the_header_golden_bytes_are_exact`
- **Released line (45/46):** yes

### 7.2 Source authentication and the stream binding version 3
The binding `ciris-edge:call-stream:v3` with the composite signature (CIRISEdge#1048), checked
against the crypto library's known answers.
- **State:** BUILT
- **Module:** `src/call/auth.rs`
- **Witness:** `the_library_binding_vectors_parse_rewrite_verify_and_resign_byte_for_byte`
- **Released line (45/46):** partly (version 2)

### 7.3 The send pipeline
Media frame to sealed units in the pacer; frames over the budget refused before sealing; the
2^24th chunk under one key refused (`EpochExhausted`, CIRISEdge#1052).
- **State:** BUILT
- **Module:** `src/call/send.rs`
- **Witness:** `an_audio_frame_over_the_budget_is_refused_before_sealing_and_consumes_no_sequence`
- **Released line (45/46):** yes

### 7.4 The receive pipeline
- **State:** BUILT
- **Module:** `src/call/recv.rs`
- **Witness:** `a_subscriber_receives_the_publishers_audio_in_order`
- **Released line (45/46):** yes

### 7.5 The call core and the host's call handle
- **State:** BUILT
- **Module:** `src/call/core.rs`, `src/call/api.rs`
- **Witness:** `a_published_track_is_heard_through_the_handle`
- **Released line (45/46):** yes

### 7.6 The relay tree
The lifted controller (admission, selector, meters, peer state, decision log, receiver moves),
the room's tree, the closed-loop simulator. Day one is this controller (CIRISEdge#1057).
- **State:** BUILT
- **Module:** `src/call/tree/`
- **Witness:** `t1_herding_closed_loop`
- **Released line (45/46):** yes

### 7.7 The media port of a link
Unreliable datagrams under the link's seal; a lost datagram is never resent.
- **State:** BUILT
- **Module:** `src/mesh/media.rs`
- **Witness:** `a_lost_datagram_is_never_resent_and_the_next_one_opens`
- **Released line (45/46):** yes (another shape)

### 7.8 The egress budget and the pacer
One delay-based rate for the uplink; class queues served control, audio, video, bulk.
- **State:** BUILT
- **Module:** `src/mesh/budget.rs`, `src/mesh/pace.rs`
- **Witness:** `control_is_never_held_and_is_charged`
- **Released line (45/46):** partly

### 7.9 Delivery acknowledgements and the accountable profile
- **State:** ABSENT (calls run best effort)
- **Released line (45/46):** no

## 8. Traffic shaping and privacy

### 8.1 The shaper and its cell codecs
Fixed-size cells at a Poisson schedule that does not depend on what is queued; the offer, cell,
slot report and referral codecs.
- **State:** BUILT
- **Module:** `src/mesh/shape/shaper.rs`, `src/mesh/shape/cell.rs`
- **Witness:** `the_emission_schedule_does_not_depend_on_what_is_queued`
- **Released line (45/46):** yes

### 8.2 Shaping negotiation, the bound, seat links and load rules (the shaping book)
- **State:** ABSENT (designed: RETURN_DESIGN Group 2, `ShapingBook`)
- **Released line (45/46):** yes

### 8.3 Shaping referral built from the store and applied by a dialler
- **State:** ABSENT (the referral codec is in 8.1)
- **Released line (45/46):** yes

### 8.4 The onion tier
- **State:** ABSENT (47.1)
- **Released line (45/46):** partly (dormant)

## 9. NAT traversal and direct links

### 9.1 The direct-link policy
When to propose on a forwarded attributed link, standing asked first, escalation, retries, retire,
the facilitator rule.
- **State:** BUILT
- **Module:** `src/mesh/direct.rs`
- **Witness:** `a_forwarded_attributed_link_at_the_initiator_asks_standing_then_escalates_guards_and_proposes_in_order`
- **Released line (45/46):** yes

### 9.2 Leviculum's direct-link calls and the upgrade guard
Re-proposal off, calls refused by name when they cannot run, messages cut at the direct part size
while the guard is on, `PathChanged` keeps the link.
- **State:** BUILT (the runtime makes no direct-link call)
- **Module:** `src/mesh/rns.rs`
- **Witness:** `a_part_size_that_falls_between_fragments_returns_path_changed_and_the_link_lives`
- **Released line (45/46):** yes

### 9.3 Scripted direct paths in the in-memory network
- **State:** BUILT
- **Module:** `src/mesh/link/mem/direct.rs`
- **Witness:** `an_unscripted_upgrade_is_unsupported`
- **Released line (45/46):** no

## 10. Files and large content

### 10.1 Small files on rows
A file inside its row is carried as any row.
- **State:** DRIVEN (row carriage; persist produces the row)
- **Module:** `src/mesh/replicate.rs`
- **Witness:** `bytes_applied_at_the_receiver_equal_bytes_put_at_the_sender_for_a_64_kib_row`
- **Released line (45/46):** yes

### 10.2 The blob plane
`CBWT`/`CBPC`/`CBMS`/`CBCN` frames, the pull core (many holders, every chunk checked), the serve
core (the store asked before a byte is read), and the in-memory store's blob verbs.
- **State:** BUILT
- **Module:** `src/blob/`, `src/store_port/mem/blob.rs`
- **Witness:** `three_holders_and_five_chunks_complete_with_every_chunk_asked_once_outside_endgame`
- **Released line (45/46):** yes

### 10.3 Durability, rename and receipts for files
- **State:** ABSENT (the store's and the host's; the persist adapter serves no blob verb)
- **Released line (45/46):** yes

## 11. Hidden groups

### 11.1 Scope-native addressing from the room key
- **State:** ABSENT (designed: FILES_DESIGN 2A)
- **Released line (45/46):** yes

## 12. Load, budgets and back-pressure

### 12.1 Bounded decoding and size limits
- **State:** DRIVEN
- **Module:** `src/mesh/frame.rs`, `src/mesh/seal.rs`
- **Witness:** `every_prefix_of_every_valid_frame_is_refused_without_a_panic`
- **Released line (45/46):** yes

### 12.2 Request-door rate windows
- **State:** DRIVEN
- **Module:** `src/mesh/request.rs`
- **Witness:** `forged_requests_with_a_victims_key_record_do_not_spend_the_victims_budget`
- **Released line (45/46):** partly

### 12.3 One keyed rate limiter
Used by the admission core and the mailbox, neither of which the runtime calls.
- **State:** BUILT
- **Module:** `src/rate_limit.rs`
- **Witness:** `a1_a_flooding_key_is_denied_and_others_are_untouched`
- **Released line (45/46):** yes

### 12.4 The service ladder and shed levers
- **State:** BUILT (carried; nothing calls them)
- **Module:** `src/load_ladder.rs`, `src/load_levers.rs`
- **Witness:** `host_pressure_raises_at_once_and_lowers_one_step_per_cooldown`
- **Released line (45/46):** yes

### 12.5 Reachability tracker and runtime thread budget
- **State:** BUILT (carried; nothing calls them)
- **Module:** `src/reachability.rs`, `src/runtime_budget.rs`
- **Witness:** `ratio_zero_when_no_attempts`
- **Released line (45/46):** yes

### 12.6 Relief levers read from mesh configuration
- **State:** ABSENT
- **Released line (45/46):** yes

## 13. Trust, the accord and the halt

### 13.1 The halt carried first
Class 0 first (4.10), the accord set in every link's first frames (3.3), and a wait never booked
as a refusal (4.9).
- **State:** DRIVEN (on the in-memory store)
- **Module:** `src/mesh/peer.rs`, `src/mesh/replicate.rs`
- **Witness:** `peer_a_keyed_unattributed_dialler_sends_its_accord_rows_sealed`
- **Released line (45/46):** yes
- **Limit:** on the real store the node does not start (top of this document).

### 13.2 The Rooted floor and the build-attestation gate
- **State:** ABSENT (the Rooted floor rests on the store; the gate is recommended for retirement,
  not yet retired by name)
- **Released line (45/46):** yes

### 13.3 Probe-pattern detection in edge
- **State:** ABSENT (ruled the server's; edge exposes typed telemetry, 14.1)
- **Released line (45/46):** partly

## 14. Telemetry

### 14.1 Typed counters and the refusal stream
Counters keyed by (token, scope), a bounded refusal stream that never slows a link, a bounded
table that folds closed links.
- **State:** DRIVEN (`MeshHandle::metrics_snapshot`, `metrics_totals`, `events`)
- **Module:** `src/mesh/metrics.rs`, `src/mesh/node.rs`
- **Witness:** `node_a_refusal_on_an_attributed_link_is_counted_under_its_peer_and_streamed_once`
- **Released line (45/46):** partly

### 14.2 The carried observability and telemetry modules
- **State:** BUILT (carried; the runtime does not call them)
- **Module:** `src/observability.rs`, `src/telemetry.rs`, `src/wire_bytes.rs`, `src/link_census.rs`, `src/log_throttle.rs`
- **Witness:** `every_bundle_field_has_exactly_one_row_and_every_row_a_field`
- **Released line (45/46):** yes

### 14.3 Store read labels and structure sizes
- **State:** ABSENT
- **Released line (45/46):** yes

### 14.4 A link and announce event stream for the host
Link up, attributed, down, announced, path changed (FILES_DESIGN HS-T3).
- **State:** ABSENT (`events` carries refusals only)
- **Released line (45/46):** yes

## 15. Host API

### 15.1 The mesh runtime
`Mesh::start` and `MeshHandle`: `on_request`, `request`, `peers`, `knows_peer`, `admitted`,
`store_changed`, `metrics_snapshot`, `metrics_totals`, `events`, `own_destination`, `shutdown`.
- **State:** DRIVEN
- **Module:** `src/mesh/node.rs`
- **Witness:** `node_shutdown_returns_within_its_deadline_with_links_up_and_a_send_blocked`
- **Released line (45/46):** yes (`Edge::builder`)

### 15.2 Language bindings (Python, Kotlin, Swift)
- **State:** ABSENT (retired; the host API is Rust)
- **Released line (45/46):** yes

### 15.3 Peer reach and transport stats
- **State:** ABSENT
- **Released line (45/46):** yes

### 15.4 Suspend and resume as host verbs
- **State:** ABSENT (the carried core is 1.17)
- **Released line (45/46):** yes

## 16. Tools

### 16.1 The multi-container mesh harness
- **State:** ABSENT
- **Released line (45/46):** yes

### 16.2 Benches and the instruction-count gate
- **State:** ABSENT (the workflows remain)
- **Released line (45/46):** yes

### 16.3 The log-citation source scan
- **State:** ABSENT (the script remains in `tools/`)
- **Released line (45/46):** yes

## Formal models (not counted as features)

TLA+ models in the call-congestion model repository (`rules_453/`). Reported TLC-checked for the
rebuild's core: `RowCarrier`, `Replication`, `Dialer`, `LinkBringUp`, `RequestDoor`, and the
short-handle `Envelope` encoding. The run outputs were not read for this document.

---

## What is retired, and what serves each purpose now

Agreed by the steward on 2026-11-29 (plan section 9). These do not return in edge.

| Retired | What it was for | What serves that now |
|---|---|---|
| The v0.20 multimedia tier | Takedowns, key grants and external content references as envelope contributions | Row kinds the store and the host own; the call stack carries media |
| The directory cache and its anti-entropy driver | Resolving keys and group addresses locally, never by a query | The store's replicated key records: a node holds the keys its audiences give it and reports an honest miss (ruled) |
| The fountain (erasure-coded) swarm; holder downweight | Durability of large content across holders | Plain multi-holder chunk pull, rarest first (the files design); erasure coding is not in the text |
| The older call leaves (spine, heal, join, delivered) | Earlier relay and repair for calls | The relay tree controller |
| The call capability negotiation | Telling an older peer from a newer one | Nothing needed: no older peer exists |
| The contextual-integrity record | Recording what was delivered and why | A rule on who a row reaches, enforced by the store's audience answer |
| JSON wire forms for key boundary and cohort scope | Naming a row's scope on the envelope | The same members on the row, and the store's audience answer |
| The role-matrix gauntlet, the field-conformance harness, the counting directory | Test instruments for the old mesh | Each module's tests, the formal models, the cross-artifact conformance suite |
| The holonomic set, in edge only | The census, the wholeness witness, the source-count gate, consent decay (Part 6) | Nothing yet. Required by the text; its functions over rows are kernel candidates for the steward to schedule. The old code and its conformance vectors stay reachable at `138f5afa` |
| The probe-pattern observer, in edge | Detecting an adversary's probing | Ruled by the steward: detection is required and lives in the server's lens crate over all the telemetry. Edge exposes typed telemetry for it (every refusal by its registered name, rate hits, the link or peer where known) and holds no detection logic |

Already removed by earlier rulings: the HTTP transport, the LXMF propagation node,
store-and-forward, the Python and UniFFI bindings, the signed JSON envelope and its typed
messages, the older replication wire, every compatibility path, and MLS on the wire for day one.

## Known limits of day one

1. A node does not start on the real store at this revision (top of this document).
2. No healing after a device compromise without a removal: a room key is minted on a removal only
   (CIRISEdge#1052).
3. No MLS on day one; the lifted code is behind `rooms-mls`.
4. Calls are best effort: no `delivery_ack` producer (7.9).
5. The relay tree is the shipped closed-loop controller, not the text's deterministic topology
   with signed capacity ads (CIRISEdge#1057).
6. The mailbox is hour-scale and not wired; past its hold the sender sends again, and nothing
   tells it to.
7. No cover traffic until the shaping book is wired; an observer sees when and how much a link
   sends.
8. A sender does not learn why a row was refused: a `Miss` never says why.
9. TCP and UDP are the only interfaces with traffic witnessed; radio interfaces are untested on
   hardware.
</content>
</invoke>
