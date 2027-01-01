# CIRIS Edge 47.11.2: the features it has, and where each stands

**47.11.2** is 47.11.1 on persist v63.11.0 (security) and Kernel 0.18.0. It has no new features.

**47.11.1** is 47.11.0 on persist v63.10.1, CIRISVerify v27.4.1 (security), Kernel 0.17.0 and leviculum
0.36.0+ciris.6 (#1296, #1295). It has no new features.

**47.11.0** is 47.10.1 on persist v63.9.0, CIRISVerify v27.4.0, Kernel 0.16.2 and leviculum 0.36.0+ciris.5: an
agent that runs on two devices of its owner's is one agent on both, and the owner reads on their own device what it
keeps (CIRISAgent#840); a line that does not carry every voice takes some from each, and a voice that comes over two
full lines is heard (#1271); a call finds out in seconds that its direct path is gone (#1276), and two who add each
other have one right away (#1274). Two slow phones get into a call together: whoever joins has a minute to be let in,
and the one who called is not told meanwhile that nobody is there (CIRISServer#1121).

**47.10.1** is 47.10.0, and a line that stands still for a moment keeps no picture small (#1273), and an announced
node tells whose it is only to who knows the person (#1275).

**47.10.0** is 47.9.1 on leviculum 0.35.0+ciris.8 and persist v63.6.2: in calls of three and more nobody loses a voice because a
picture does not fit (#1256), every camera sends as much as the narrowest line on the way takes (#1265), a standby
is sent the sound alone (#1259), and a call that rings can open its link ahead (#1263).

**47.9.1** is 47.9.0 on persist v63.6.1: a call starts quickly, however many its chat has had (#1262).

**47.9.0** is 47.8.0 on persist v63.6.0, CIRISVerify v27.0.0 and leviculum 0.35.0+ciris.7: a 4K picture
comes through a call, both ways (#1251), several people who join at once are let in on one key (#1245),
somebody who is being let in waits a minute (#1249), a new group's invitations fit in a link's mail budget
(CIRISServer#1121), a blocked person gets no answer (#1181), and a device that leaves a room lets go of its
keys (#1202).

**47.8.0** is 47.7.1 on leviculum 0.35.0+ciris.6: a message and its text arrive together or the text
follows within seconds (#1230), a refused row is not given up (#1231), a call goes on when the room
changes (#1235), a session always sends what it has ready (#1227), and new rows go ahead of a long
walk (#1213).

**47.7.1** is 47.7.0 on leviculum 0.35.0+ciris.5: a pair behind a router whose ports step without a
pattern goes direct on the first try, and a wrong guess is tried again soon.

**47.7.0** is 47.6.3 on leviculum 0.35.0+ciris.4, persist v63.4.2 and CIRISVerify v26.1.0: WebSocket
interfaces, a punch in the strategy model's order, a router port per direct link on the user's yes,
store walks that give way to the peer (#1205), messages that pass a long sync on a shaped link, and
a call that goes on when somebody leaves its room.

**47.6.3** is 47.6.2 with contacts handed device lists on the real store (#1178), and counters
for each shaped link's agreed class and its cells.

**47.6.2** is 47.6.1 with a parked envelope reported to the host as `Waiting` and a refused mail
claim logged by name (#1114).

**47.6.1** is 47.6.0 with the add-device join fixed when its request crosses the link's promotion
(#1175).

**47.6.0** adopts persist v63.3.0 (CIRISVerify v25.2.0, Kernel 0.8.3): a counted later trust-root
bundle is in force once held, a node stands in a room only through its owner, and the store refuses
rows signed by a refused peer. One node-local store migration (V315).

**47.5.4** is 47.5.3 with a seat's eight shaped links split: the other seats in force (at most
four) and everyone else, seat links no longer outside the eight; and the shaper learns which peers
are seats from the host (`WireConfig::serve_seats`, `Node::set_serve_seats`) and the store, so two
seats agree the `seat` class.

**47.5.3** is 47.5.2 with two fixes: a link's accord set carries only the root trust bundle, so a
successor never reaches an old node that cannot read it (`WireConfig::accord_bundles`); and person
lookups to one peer take turns, and an abandoned lookup
no longer stays marked as under way (#1184).

**47.5.2** is 47.5.1 with three fixes: a seat re-walks its feed for an overflowed withheld set only
on the repeating-pass clock (#1182); a call joiner whose standing read waits reads the key (#1180);
a host waiting for a call frame is told when the call ends.

**47.5.1** (persist v63.2.1; 47.5.0 was on v63.2.0; CIRISKernel kernel-v0.7.14, CIRISVerify v25.0.0, leviculum
v0.34.0+ciris.7). The section "What 47.5.0 changes" was checked against the 47.5.0 tree and its
tests on 2026-12-18. The sections after it were read at 47.0.1 (`8cd839c2`) and are kept for
what did not change; where they and the 47.5.0 section disagree, the 47.5.0 section holds.

## What the refactor toward 48 adds

On the fork's `main`, on 47.11.1, and in no release. [`REFACTOR_48.md`](REFACTOR_48.md) says why each is
there, what was measured and what is open. These rows are not in the count of "Status at a glance".

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| R.1 | Sealed streams of a link: a key and a count for each, bound to leviculum's number of it, and leviculum's stream packets under a key of the link's hybrid exchange | DRIVEN | `src/mesh/streams.rs`, `src/mesh/seal/stream.rs` | `a_stream_crosses_whole_and_the_carrier_sees_only_sealed_bytes`, `a_meta_sealed_for_another_number_closes_the_link` |
| R.2 | A node says that it reads streams, and one is opened only to a peer that said so; none on a link whose handshake is not over, none on a shaped link | DRIVEN | `src/mesh/node/streams.rs` | `node_a_peer_that_reads_no_streams_is_sent_frames_and_no_stream`, `no_stream_is_opened_or_read_on_a_link_whose_handshake_is_not_over` |
| R.3 | A file's pieces on streams of the last rank, and a file's chunks asked for together from a holder that answers so | DRIVEN when configured | `src/mesh/wire/blob.rs`, `src/blob/pull.rs` | `node_a_file_crosses_on_streams_between_two_nodes_that_read_them`, `node_the_chunks_of_a_file_are_asked_for_together_from_a_holder_that_writes_streams` |
| R.4 | A link's rows, envelopes and objects on a stream, in order; one over 64 KiB on a stream of its own | DRIVEN | `src/mesh/streams/frames.rs` | `node_rows_cross_on_the_links_stream_of_frames_between_two_nodes_that_read_streams` |
| R.5 | The uplink's rate set in one place, from what the host was told (`WireConfig::uplink_bps`) or from the pacer's budget | DRIVEN | `src/mesh/node.rs` | `node_told_its_uplink_gives_the_layer_that_less_five_in_a_hundred_and_nothing_else` |
| R.6 | A picture as a stream, one for each picture, layer and child, given up at both ends when it is late | DRIVEN when configured | `src/mesh/wire/call_pictures.rs`, `src/call/picture.rs` | `node_pictures_cross_as_streams_whole_and_the_time_of_each_is_kept`, `node_the_one_between_passes_pictures_on_as_streams_of_its_own` |
| R.7 | Pictures ranked by whom the viewer looks at (`CallWire::look_at_track`); no relay learns it | DRIVEN, host-driven | `src/call/core.rs`, `src/call/wire.rs` | `node_the_viewers_look_changes_the_rank_the_source_asks_of_the_link` |
| R.8 | Sound goes ahead at the link where its pictures are streams | DRIVEN when configured | `src/call/api.rs`, `src/mesh/rns.rs` | `node_sound_goes_ahead_at_the_link_only_where_pictures_go_as_streams` |
| R.9 | A rule for link requests before any key is made (`RnsConfig::link_requests`) | DRIVEN | `src/mesh/rns/strangers.rs` | `a_source_has_its_answers_for_a_window_and_another_source_its_own`, `a_connection_this_node_dialled_counts_for_itself` |
| R.10 | 256 connections for one address on TCP and WebSocket servers | DRIVEN | `src/mesh/rns/iface.rs` | `a_tcp_server_keeps_more_than_sixteen_connections_from_one_address` |
| R.11 | A row is taken only under the statement id its bytes have | DRIVEN | `src/mesh/driver.rs` | `a_row_that_is_not_the_statement_its_frame_names_is_refused` |
| R.12 | No blob is served unless the Kernel's gate was asked | DRIVEN when configured | `src/mesh/wire/blob.rs` | `a_blob_is_not_served_on_the_placement_answer_alone`, `a_chunk_of_a_file_with_no_plan_is_asked_about_at_the_gate` |
| R.13 | An own stream of a call kept as it was sent, with signed heads, and read back; a room can forbid it | BUILT | `src/call/kept.rs`, `src/call/keeper.rs`, `src/call/replay.rs` | `a_kept_call_reads_back_bit_for_bit_as_the_viewer_got_it`, `node_pictures_kept_cross_the_real_layer_whole_and_read_back` |
| R.14 | A serial device that is there is found on Windows | BUILT | `src/mesh/rns/iface.rs` | `the_device_backed_interfaces_build_when_the_device_exists`, on Windows |
| R.15 | A file's bytes go into the store as they come, a blob is served in parts, and the adapter names no backend | DRIVEN when configured | `src/store_port/persist/blobs.rs`, `src/mesh/wire/blob.rs` | `store_port_live_files_a_blob_is_read_in_parts_that_join_to_the_blob_as_stored`, `a_file_arrives_whole_with_one_receiver_at_a_time`, `a_receiver_that_is_given_up_idle_or_fed_other_bytes_keeps_nothing` |

R.13 runs in tests and in `mesh-harness` builds, over a store in memory. In a release build a wish to keep is
refused by name (`call_keeping_no_store`), because Persist has no doors for a kept stream yet.

## What 47.5.0 changes

Tested: the library suite on the 47.5.0 tree passes except the named reds below; Server's call
scenarios (two-person call, a ring to both devices, joining from a second device, declining on one
device, back-to-back calls with room setup in the same minute) passed on the 47.5 line.

- **Calls on MLS groups, on by default.** A call is its own MLS group in the room. Its media key
  comes only from a standing branch: during a fork no key is given, and once a branch is decided
  every member on it reads the key (CC 5.1). A ring reaches every device of the person called.
  Joining a running call from a second device works.
- **Mail budget.** A link takes 20 envelopes a minute of ordinary mail (from 47.9.0 on 60 at once and one
  more each second, CIRISServer#1121) and, apart from that, 240
  room bodies (a call's rings, asks and answers). A rate refusal is reported as `RateLimited`.
- **Leaf ends (CC 5.1).** A withdrawn vouch is read as withdrawn; a lapsed device renews by its
  own Update alone; a Commit removes every leaf whose vouch has ended.
- **Withdrawn files** are cut on other nodes, under the device keys the host reports to persist.
- **File pulls.** A file that gets nothing gives its slot to one that waits; a lost want is asked
  again; a pull does not wait out a backoff when a link comes up while its holders are asked.
- **Strangers' rows** are bounded by one limit (#1157); a stranger's row goes in with its signer's
  key record and route.
- **Device lists**: the exchange with contacts (each device of a contact asks; a fetch keeps its
  place) works on the in-memory store only. The persist adapter does not implement its four reads
  yet, so on the real store contacts get no device list from edge (#1178).
- **Direct links**: standing is asked again at the moment an address would go out (#1149).

### Not working or not verified in 47.5.0

- **Real-store file delivery to a person's second device (chunked files) is not verified.** The
  real-store receipt tests (`live_receipt_tests`) fail for chunked files on persist 63.2, also run
  alone; a one-blob file passes alone, close to its limit. Under investigation.
- #1169: a call Welcome can be sealed to a key package the joiner no longer holds (once in eleven
  loaded runs); that joiner is not let in until both leave.
- #1170: a member who joined on the winning side of a call fork reads its key once persist carries
  the Kernel release with the Constitution's ruling.
- A node's room messages reaching a node its owner bound in-room (persist's reading, with persist).
- #1171: four real-node link tests time out when the whole suite runs at once; CI runs them alone.
- #1178: device lists do not reach contacts on the real store (see above).
- #1176: a device removed and added back with its old key does not rejoin its rooms (Kernel fix
  pending; CC 3.3.6.4 asks for a new key on return).

## Read this first

- **A node runs on the real persist store.** Four runtime witnesses run `Mesh::start` on real
  engines through the persist adapter (over the in-memory network), in
  `src/store_port/persist/live_tests.rs`:
  - `node_one_node_starts_on_the_persist_adapter`
  - `node_two_nodes_on_the_persist_adapter_exchange_what_the_store_allows`
  - `node_two_nodes_dialling_each_other_on_the_persist_adapter_exchange_the_accord_set`
  - `node_a_stranger_with_no_genesis_is_rooted_by_the_accord_set_over_the_mesh`
- **Two nodes come up and converge over the Reticulum layer** on TCP and on UDP loopback
  (`src/mesh/rns_witness.rs`), over the in-memory store.
- **What the persist adapter serves**: the row verbs (`put`, `apply`, `get`, `has`,
  `statements_of`, `since`, `held_reason`, `id_of`, `apply_object`), the audience check
  (`may_receive`, and `may_receive_many` in one read per feed page), the route reads
  (`node_route`, `node_at`, `routes_changed_since`, and `transit_key`, which `Mesh::start` asks
  so a node starts only on a node key's own route), the seat reads (`room_member`, `node_member`,
  `room_of_key`), `accord_set`, and the blob verbs for inline and chunked files, with the holder
  list, the owed list and "received by" (47.1.0, persist 62.2.0). Each feed item carries the
  row's family as persist names it (`FeedItem.family`, persist 62.0.2); edge reads no family off
  a row. It answers `Unavailable` for `may_show_address` and `audience`, and leaves
  `since_class`, `admit_dialled_hello`, `record_dial_hints` and `admit_contact_owner` at their
  trait defaults, which answer `Unavailable`. So on the real store the direct-link standing
  check, the contact-code dial and the per-class feed wait on persist; each answers a named
  wait, never a refusal.
- **Every runtime hookup is wired.** The cores in `src/mesh/wire/` (accord budget, contact
  codes, direct links, pacer, pairing, rooms, blobs, calls, mailbox, shaping, hidden groups) are
  called by `src/mesh/node.rs` or `src/mesh/peer.rs`. Several are on only when the host
  configures them (`MeshConfig::wire`, `MeshConfig::shaping`); that is said per feature.
- The counter tokens of replication and the accord set are listed in
  [`TELEMETRY.md`](TELEMETRY.md).

## What edge is

`ciris-edge` is the transport layer of CIRIS. It moves signed rows (`ceg-row/2`, carried as
opaque bytes) between nodes over Reticulum, keys and seals every link, and asks the store, never
itself, who may have each row. It builds, parses and stores no row. It is a Rust library
(`rlib`) a host links in.

## The three states

| State | Meaning |
|---|---|
| **DRIVEN** | Reachable from `Mesh::start` / `MeshHandle`: `src/mesh/node.rs` or `src/mesh/peer.rs`, or a module they call, runs it. "When configured" or "when enabled" names the `MeshConfig` field that turns it on |
| **BUILT** | The module compiles and has its own tests, but nothing in `node.rs` or `peer.rs` calls it |
| **ABSENT** | No code in the tree |

Each feature gives its module path and one test that witnesses it.

## Status at a glance

| # | Group | Features | DRIVEN | BUILT | ABSENT |
|---|---|---|---|---|---|
| 1 | Links and transport | 20 | 18 | 1 | 1 |
| 2 | Link security | 9 | 9 | 0 | 0 |
| 3 | First contact and device join | 9 | 7 | 0 | 2 |
| 4 | Rows: carriage and replication | 16 | 15 | 0 | 1 |
| 5 | Rooms and chat keys | 6 | 4 | 1 | 1 |
| 6 | Sealed envelopes and the mailbox | 3 | 3 | 0 | 0 |
| 7 | Calls | 11 | 10 | 0 | 1 |
| 8 | Traffic shaping and privacy | 8 | 6 | 0 | 2 |
| 9 | NAT traversal and direct links | 2 | 1 | 1 | 0 |
| 10 | Files and large content | 4 | 3 | 0 | 1 |
| 11 | Hidden groups | 1 | 1 | 0 | 0 |
| 12 | Load, budgets and back-pressure | 6 | 4 | 1 | 1 |
| 13 | Trust, the accord and the halt | 4 | 2 | 0 | 2 |
| 14 | Telemetry | 6 | 3 | 0 | 3 |
| 15 | Host API | 4 | 1 | 0 | 3 |
| 16 | Tools | 3 | 0 | 0 | 3 |
| | **All** | **112** | **87** | **4** | **21** |

"DRIVEN" here includes "DRIVEN when configured" and "DRIVEN when enabled".

## Interfaces

All interfaces are variants of `InterfaceConfig` (`src/mesh/rns/iface.rs`) under the one cargo
feature `transport-reticulum`. There is no per-interface feature and no packet-radio feature.

| Interface | State of its testing | Witness |
|---|---|---|
| TCP server, TCP client | Traffic tested (loopback), and the runtime over it | `node_two_nodes_over_rns_tcp_loopback_come_up_and_converge` |
| WebSocket server, WebSocket client (off until the host names an address; docs/WEBSOCKET.md) | Traffic tested (loopback), and the runtime over it, also to a TCP node through a third | `node_two_nodes_over_rns_websocket_loopback_come_up_and_converge`, `node_a_websocket_node_reaches_a_tcp_node_through_a_third` |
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
| 1.9 | Forwarding for others (`RnsConfig::enable_transport`; default `false`, the host sets it) | DRIVEN | `src/mesh/rns.rs` | `path_of_reads_forwarded_through_a_transport_node_and_neighbour_to_it` |
| 1.10 | The dial policy: one link per peer, backoff, capacity, a direct link wins only a tie | DRIVEN | `src/mesh/dialer.rs` | `both_ends_keep_the_same_link_when_both_dialled` |
| 1.11 | Idle links reaped at both ends | DRIVEN | `src/mesh/rns.rs` | `a_quiet_link_is_closed_at_both_ends_on_the_same_bound` |
| 1.12 | The stall guard | DRIVEN | `src/mesh/stall.rs` (through `mesh::rns`) | `peer_a_stalled_send_is_counted_and_the_link_lives` |
| 1.13 | Dial patience follows the path | DRIVEN | `src/mesh/rns.rs` | `the_dial_waits_as_long_as_the_path_warrants` |
| 1.14 | An event pump that never waits on one link | DRIVEN | `src/mesh/peer.rs` | `peer_driver_a_stuck_link_does_not_delay_another_and_a_full_queue_closes_it` |
| 1.15 | Sealed link datagrams, gated until attribution, handed to the host with each link | DRIVEN | `src/mesh/media.rs`, `src/mesh/peer.rs` | `peer_media_gate_is_shut_until_the_promotion_then_datagrams_cross` |
| 1.16 | A path change resends and re-reads the part size; `path_of` in the link stream | DRIVEN | `src/mesh/peer.rs`, `src/mesh/node.rs` | `peer_a_path_changed_send_is_sent_again_and_the_link_comes_up` |
| 1.17 | Suspend and resume (the carried 46 core) | BUILT | `src/transport/lifecycle.rs` | `a_guarded_send_is_refused_and_an_in_flight_one_cancelled` |
| 1.18 | Forward admission and roster-relay ordering | ABSENT | | |
| 1.19 | A dial that cannot key is named and held (47.0.1): a bring-up deadline names its cause at each end whoever closes first (`mesh_peer_handshake_timeout_no_route`, `_dialler_silent`); a destination whose dial ended with no anchor is not redialled on a timer, only by an announce heard after a delay of 60 s doubling to 1 h, or at once when the host asks, a route or key record for it lands, or a link to it is attributed (`mesh_node_dial_held_no_anchor`, `mesh_node_dial_held_released`); debug lines say why a dial started, with no destination, address or key | DRIVEN | `src/mesh/dialer.rs`, `src/mesh/peer.rs`, `src/mesh/node.rs` | `node_a_held_stranger_is_dialled_again_only_by_an_announce_after_its_delay`, `node_a_cause_is_counted_when_the_far_end_closes_first`, `node_first_contact_with_an_announced_node_keys_and_holds_nothing` |
| 1.20 | After a lost connection: the links that ran over it end at both ends when it is back and are dialled at once; a dial that waits asks again after 4, 8 and 16 s, when the connection is back and when the peer is heard (CIRISEdge#1214) | DRIVEN | `src/mesh/rns.rs`, `src/mesh/dialer.rs` | `node_two_nodes_are_together_again_soon_after_the_server_between_them_restarts`, `a_link_that_ends_with_its_lost_connection_is_redialled_at_once`, `node_a_direct_link_stays_when_its_path_is_new_and_when_the_server_restarts` |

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
| 2.9 | A contact-code dial checked by the store before sealing (`MeshHandle::dial_contact_code`, `code_*` refusals) | DRIVEN | `src/mesh/anchor.rs`, `src/mesh/wire/anchor.rs` | `node_a_code_with_bs_keys_dials_b_with_no_route_heard_and_the_link_keys` |

The pinned check compares a fixed row id; a seat after a counted canonical re-bind
(CIRISEdge#1043) is not handled. The anchor's owner-row step (`on_owner_rows`) is not called by
the runtime (see Known limits).

## 3. First contact and device join

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 3.1 | The device-join request door: ruled check order, one pending per verified key, silence to strangers | DRIVEN | `src/mesh/request.rs` | `the_checks_run_link_then_ceiling_then_id_then_signature_then_key` |
| 3.2 | The join request bound to the link's handshake transcript | DRIVEN | `src/mesh/join_proof.rs`, `src/mesh/request.rs` | `a_valid_request_replayed_on_a_link_with_another_transcript_is_dropped` |
| 3.3 | The Hello: exactly the own hello set (key record first, then the route row) | DRIVEN | `src/mesh/peer.rs` | `peer_the_hello_is_exactly_the_hello_set_and_carries_no_accord_row` |
| 3.4 | The host's gate verdicts at the door (`MeshHandle::set_gate`, `clear_gate`) | DRIVEN | `src/mesh/gauge.rs`, `src/mesh/node.rs` | `node_the_hosts_gate_verdict_is_read_by_the_door` |
| 3.5 | The pairing code on both screens, held join requests, confirm or deny (`pairing_code`, `confirm_pairing`, `deny_pairing`, `pairing_events`) | DRIVEN | `src/mesh/pairing_code.rs`, `src/mesh/wire/pairing.rs` | `node_a_join_shows_one_code_at_both_ends_is_held_and_a_confirm_releases_it` |
| 3.6 | An unowned node holds no mail (`MeshConfig::owned`); nothing else in edge restricts an unowned node to the pairing plane (CIRISEdge#1051) | DRIVEN | `src/mesh/mailbox.rs`, `src/mesh/wire/mailbox.rs` | `an_unowned_node_does_not_hold_and_a_stranger_is_told_nothing` |
| 3.7 | A stranger receives the consent-free public set by replication (CIRISEdge#1040); a stranger gets the hello set and at most eight accord objects, under a node-wide accord budget | ABSENT | | |
| 3.8 | Bootstrap from the genesis seats' dial hints | ABSENT | | |
| 3.9 | A peer this node refuses gets no answer to a request (by its signer and by its link, the door's `Busy` included, no pairing code), and its sealed mail is taken only for a room both are in (CIRISEdge#1181) | DRIVEN | `src/mesh/node.rs`, `src/store_port/persist.rs` | `persist_adapter_a_blocked_persons_node_gets_no_answer_until_the_block_is_withdrawn`, `node_sealed_mail_of_a_refused_peer_is_taken_only_for_a_room_both_are_in` |

## 4. Rows: carriage and replication

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 4.1 | The store port (34 verbs, bytes and ids) | DRIVEN | `src/store_port.rs` | `store_port_bytes_put_are_the_bytes_got` |
| 4.2 | The in-memory store (`MemStore`); test and `mesh-harness` builds only | DRIVEN | `src/store_port/mem.rs` | `store_port_may_receive_follows_the_audience_and_a_narrowing_changes_it` |
| 4.3 | The persist adapter (the verbs listed under "Read this first") | DRIVEN | `src/store_port/persist.rs` | `node_a_stranger_with_no_genesis_is_rooted_by_the_accord_set_over_the_mesh` |
| 4.4 | Binary frames; a statement may be 1 MiB plus 16 KiB | DRIVEN | `src/mesh/frame.rs` | `the_statement_bound_is_one_mib_plus_sixteen_kib` |
| 4.5 | The replication exchange | DRIVEN | `src/mesh/replicate.rs` | `two_stores_with_disjoint_rows_converge_to_the_union` |
| 4.6 | The replication driver; it sleeps to the session's own wake time, so a re-ask held back by its interval is asked when the interval ends, not at the next tick (47.0.1), and a pass over withheld rows goes in turns with all else (47.11.0) | DRIVEN | `src/mesh/driver.rs` | `two_peers_blocked_on_each_other_with_capacity_one_channels_do_not_deadlock`, `a_change_inside_the_reask_interval_is_asked_when_the_interval_ends`, `what_a_call_waits_for_goes_before_the_rest_of_a_pass_over_withheld_rows` |
| 4.7 | Rows carried as opaque bytes | DRIVEN | `src/mesh/replicate.rs` | `bytes_applied_at_the_receiver_equal_bytes_put_at_the_sender_for_a_64_kib_row` |
| 4.8 | The store decides who may have a row | DRIVEN | `src/mesh/replicate.rs` | `a_row_outside_the_audience_is_never_named_and_a_narrowed_one_is_a_miss` |
| 4.9 | A wait is retried, never booked as a refusal (the adapter maps engine waits to `Waiting`) | DRIVEN | `src/mesh/replicate.rs`, `src/store_port/persist.rs` | `a_held_row_is_kept_not_booked_and_admitted_when_its_dependency_arrives` |
| 4.10 | Class 0 first (identity and trust); on the real store, within each page, because the per-class feed is not served | DRIVEN | `src/mesh/replicate.rs` | `a_store_without_a_class_feed_falls_back_asks_once_per_pass_and_still_converges` |
| 4.11 | Three nodes converge; a dropped link is redialled; crossed dials leave one live replication session per end | DRIVEN | `src/mesh/node.rs` | `node_three_nodes_rows_audiences_and_held_rows_converge_without_refusals`, `node_crossed_dials_leave_one_live_session_per_end_and_rows_cross` |
| 4.12 | Replication back-pressure | DRIVEN | `src/mesh/replicate.rs` | `with_in_flight_capped_at_two_and_fifty_rows_all_arrive_and_never_more_than_two_fly` |
| 4.13 | Replication by request, required first, no superseded rows unasked (CIRISEdge#1041) | ABSENT | | |
| 4.14 | A row and its content stay together: a row is not served while its content is being stored, content whose sender cannot be judged yet waits and is offered to the store again, and missing content is asked for after 3 s and 15 s and on each new session (CIRISEdge#1230) | DRIVEN | `src/store_port/persist.rs`, `src/mesh/late_reader.rs` | `a_row_is_not_passed_on_before_its_content_is_stored`, `content_that_came_before_the_room_could_be_read_is_kept_once_it_can`, `a_new_link_asks_at_once_for_what_was_tried_in_vain` |
| 4.15 | A refused row is asked for again after a store change, in gaps that double up to half an hour (CIRISEdge#1231) | DRIVEN | `src/mesh/replicate.rs` | `a_row_refused_until_a_later_one_lands_is_taken_however_often_the_store_changes`, `a_row_never_taken_is_asked_for_a_few_times_an_hour_at_most` |
| 4.16 | A new link to a known peer begins with only those trust-root rows that did not cross to it before (CIRISEdge#1210) | DRIVEN | `src/mesh/accord.rs`, `src/mesh/node.rs` | `node_a_new_link_to_a_known_peer_begins_with_only_the_accord_rows_it_lacks` |

## 5. Rooms and chat keys

Edge owns room cryptography and builds no row. The rooms wire runs when the host sets
`WireConfig::room_state`; `MeshHandle::rooms` and `rooms_events` reach it. No runtime-level
witness exercises it; its witnesses are the wire's own tests.

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 5.1 | Room epoch keys, grants to a room key and to a device, the chat seal and the stream key | DRIVEN when configured | `src/rooms/keys.rs` | `a_device_grant_round_trips_and_only_that_device_opens_it` |
| 5.2 | Room-key policy: removals coalesced into one mint (2 s), an admission grants the current key only, past-epoch keys deleted after the archive window | DRIVEN when configured | `src/mesh/wire/rooms.rs` | `a_burst_of_removals_closes_keys_at_once_and_makes_one_mint_due_after_the_window` |
| 5.3 | The seal's write refusals (`recipient_excluded`, no wrap target) | DRIVEN when configured | `src/rooms/keys.rs`, `src/mesh/wire/rooms.rs` | `a_recipient_that_cannot_be_wrapped_to_is_named_and_the_others_still_get_their_grant` |
| 5.4 | The MLS groups of a room and of each call (cargo feature `rooms-mls`, on by default; `WireConfig::mls`) | DRIVEN when configured | `src/rooms/mls/`, `src/mesh/wire/mls.rs` | `call_a_two_node_group_forms_over_rows_with_no_chat_group` |
| 5.5 | Room and chat row producers (persist's, by ruling) | ABSENT | | |
| 5.6 | A device leaves a room: its vouch withdrawn, its seat, groups and secrets dropped at rest (`MeshHandle::mls_leave_seat`, CIRISEdge#1202) | DRIVEN when configured | `src/mesh/wire/mls_leave.rs` | `leave_a_device_that_leaves_keeps_nothing_and_the_others_commit_it_out`, `leave_a_removed_member_leaves_by_itself_once_the_store_reads_it_so` |

## 6. Sealed envelopes and the mailbox

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 6.1 | Sealed envelope frames `CSEV`, `CSEA`, `CSER`; lifetime at most 7,200 s, at most 48 KiB, 2 hops | DRIVEN | `src/mesh/frame.rs` | `sealed_frames_refuse_every_out_of_range_field` |
| 6.2 | The mailbox: `send_sealed`, `set_identity_recipients`, `set_room_recipients`; an owned node holds mail for others unless `mail_opt_out` | DRIVEN | `src/mesh/mailbox.rs`, `src/mesh/wire/mailbox.rs` | `node_a_sealed_envelope_goes_through_the_mailbox_and_is_delivered_once` |
| 6.3 | Room-key recipient ids announced only to member links (CIRISEdge#1058) | DRIVEN | `src/mesh/wire/mailbox.rs` | `a_room_is_announced_only_after_a_member_answer_and_asks_are_not_repeated` |

## 7. Calls

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 7.1 | `Frame::Call` routed to a registered consumer (`MeshHandle::register_consumer`) | DRIVEN | `src/mesh/node.rs` | `node_a_call_frame_reaches_its_registered_consumer` |
| 7.2 | The call wire: chunk header, outer hop AEAD, trailer, control messages | DRIVEN when configured | `src/call/wire.rs`, `src/call/types.rs` | `the_header_golden_bytes_are_exact` |
| 7.3 | Source authentication; the stream binding `ciris-edge:call-stream:v3` | DRIVEN when configured | `src/call/auth.rs` | `node_a_non_members_frames_are_refused_and_its_start_is_refused_by_name` |
| 7.4 | Send and receive pipelines; a key refuses the chunk after 2^24 | DRIVEN when configured | `src/call/send.rs`, `src/call/recv.rs`, `src/call/inner.rs` | `a_key_seals_two_to_the_24_chunks_and_then_refuses_the_next` |
| 7.5 | The call core and the host's call handle (`MeshHandle::call`, when `WireConfig::call` is set) | DRIVEN when configured | `src/call/core.rs`, `src/call/api.rs`, `src/mesh/wire/call.rs` | `node_two_members_a_call_carries_the_publishers_chunks_under_the_publishers_own_epoch_key` |
| 7.6 | The relay tree (the shipped closed-loop controller) | DRIVEN when configured | `src/call/tree/` | `node_three_members_the_far_member_hears_through_the_one_between` |
| 7.7 | The egress budget and the per-link pacer (`pacer_stats`) | DRIVEN | `src/mesh/budget.rs`, `src/mesh/pace.rs`, `src/mesh/wire/pacer.rs` | `node_a_claimed_link_is_paced_under_its_claim_and_an_unclaimed_one_is_not_held_before_measurement` |
| 7.8 | Delivery acknowledgements and the accountable profile | ABSENT | | |
| 7.9 | A call on its own unshaped media link beside a shaped identity link; refused at open for a stranger; never falls back onto shaped frames | DRIVEN when configured | `src/mesh/planes.rs`, `src/mesh/node.rs`, `src/mesh/wire/call.rs` | `node_a_call_rides_its_own_media_link_beside_a_shaped_identity_link`, `node_a_failed_bulk_dial_never_falls_back_onto_shaped_frames` |
| 7.10 | A call goes on when the room changes: the tree follows the members to their new numbers, and a listener its only source sends nothing asks it again after 2 s, then in doubling gaps up to 32 s (CIRISEdge#1235) | DRIVEN when configured | `src/call/core.rs`, `src/call/tree/room.rs`, `src/call/tree/selector.rs` | `a_member_that_leaves_does_not_silence_the_two_that_stay`, `a_member_that_joins_does_not_silence_the_two_that_talk`, `a_listener_its_only_source_forgot_is_heard_again_in_seconds` |
| 7.11 | A line that becomes slower in a call is heard again after about a second (CIRISEdge#1244) | DRIVEN | `src/call/recv.rs` | `a_line_that_becomes_slower_is_heard_again_after_a_second`, `single_late_chunks_and_a_burst_after_a_break_do_not_move_the_floor` |
| 7.12 | Pictures up to 8 MiB, 4K at 30 a second both ways (CIRISEdge#1251): chunks of 8 KB that each hop divides for its link, sealing in slices, a lost datagram asked for again, a lost picture said to its publisher; every node says what it takes, and with one up to 47.8.0 in the call the pieces stay at 245 bytes and pictures under 1 MB | DRIVEN when configured | `src/call/parts.rs`, `src/call/send.rs`, `src/call/recv.rs`, `src/call/core.rs` | `large_pictures_come_whole_over_a_line_that_loses`, `with_an_older_node_the_pieces_stay_small`, `a_picture_that_never_came_is_said_to_its_publisher`; measured with `measure_a_4k_call` |
| 7.13 | A call fits itself to its line: only so much is on the way as the line takes, the receiver reports what came when, the encoder hears its target (`TargetBitrate`) when a queue stays, the sound never waits, and after a jam the picture is back as soon as the line is (CIRISServer#1130) | DRIVEN when configured | `src/call/parts.rs`, `src/call/api.rs`, `src/call/recv.rs`, `src/mesh/budget.rs`, `src/mesh/pace.rs` | `two_that_fill_one_line_both_ways_are_heard_all_the_same`, `a_line_that_is_narrow_for_a_while_costs_no_sound`, `a_call_fits_itself_to_a_narrow_line`, `after_a_jam_the_picture_is_back_as_soon_as_the_line_is`, `only_so_much_is_on_the_way_as_the_line_takes`, `a_relay_whose_clock_is_off_passes_on_all_the_same` |
| 7.14 | Who has no room for a picture keeps the sound: a listener that is refused a speaker's stream, or thrown out of it, asks for the sound alone before anything else, and has the picture back once there is room (CIRISEdge#1256). A standby is sent the sound, not a second picture (#1259) | DRIVEN when configured | `src/call/tree/selector.rs`, `src/call/tree/admission.rs`, `src/call/tree/room.rs` | `where_not_every_picture_fits_nobody_loses_a_voice`, `where_nobody_has_room_for_the_picture_the_sound_is_asked_for`, `after_a_refusal_the_sound_comes_before_the_next_ones_picture`, `a_standby_is_not_silent_while_the_speaker_is_muted` |
| 7.15 | A call that rings opens its media link before anybody answers (`MeshHandle::expect_call`, `forget_expected`): to eight nodes at most, for 90 s and three minutes in all; nothing goes over it before, and neither the app nor the caller learns that a device can be reached, or that its person refuses the caller (CIRISEdge#1263) | WIRED, host-driven | `src/mesh/node.rs` | `node_a_call_that_rings_has_its_media_link_before_the_answer`, `node_a_ring_does_not_tell_of_a_refusal`, `node_a_ring_nobody_ends_does_not_hold_its_link_for_good` |
| 7.16 | Who passes pictures on tells their publishers how large they may be: every copy on its line has the same share, the narrowest line on the way counts, and the encoder hears it as its `TargetBitrate` (`PictureRoom`, kind 0x0C; CIRISEdge#1265) | DRIVEN when configured | `src/call/fair.rs`, `src/call/core.rs`, `src/call/wire.rs` | `who_passes_on_for_all_says_how_large_a_picture_may_be`, `each_copy_has_a_fair_share`, `a_publisher_is_told_while_it_holds_and_when_it_no_longer_does`, `the_narrowest_line_on_the_way_counts` |
| 7.17 | The encoder's target is steady: a lower one is told at once, a higher one step by step after there was room for five seconds, with "no limit" as the last step; it goes back to what stood after a short fall and looks for the middle below what the line did not bear. The least with a picture is 100 kbit/s, sound included; where the node's own line had no room for that for twelve seconds it is told 50, the voice alone (CIRISEdge#1265) | DRIVEN when configured | `src/call/fair.rs`, `src/call/core.rs` | `a_target_falls_at_once_and_rises_when_it_held`, `where_no_picture_fits_the_voice_alone_is_told`, `node_a_running_call_hears_the_pacer_budget_and_emits_target_bitrate` |
| 7.18 | On a line that several share, because their links run through a third node, whoever is held to a limit says so to the others (`PictureRoom` about its own stream), and where there is no room who has more than the mean goes down to it (CIRISEdge#1265) | DRIVEN when configured |

## 8. Traffic shaping and privacy

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 8.1 | The shaper and its cells: fixed-size cells at a Poisson schedule, real and cover alike (`MeshConfig::shaping`, off by default; `shaped_links`) | DRIVEN when enabled | `src/mesh/shape/shaper.rs`, `src/mesh/wire/shaper.rs` | `node_two_shaping_nodes_negotiate_and_carry_a_row_in_shaped_cells` |
| 8.2 | Shaping negotiation, the bound, seat links and load rules (the shaping book); a peer that does not shape proceeds unshaped | DRIVEN when enabled | `src/mesh/shape/book.rs` | `node_one_shaping_node_and_one_plain_node_exchange_rows_unshaped` |
| 8.3 | A shaping referral built from the store's rows (the runtime counts `mesh_shape_referral_skipped` instead) | ABSENT | | |
| 8.4 | The anonymous tier's cores: the `outfox-xwing-v1` packet (build, peel, both known answers), the hop key in edge's custody, the layer deal with its floor of three, liveness, the `CONP` carriage budget, the relay step with its replay bound | DRIVEN when configured (as a relay) | `src/onion/`, `src/mesh/wire/onion.rs`, `formal/onion_layers/` | `kat_outfox_xwing_v1`, `node_a_payload_crosses_three_relays_over_shaped_links_and_arrives`, `peer_a_bare_onion_frame_is_handed_to_the_onion_wire_and_the_link_stays_up` |
| 8.5 | Anonymous mode's availability answer: listed, and refused below the floor with the fixed string and the per-layer counts | DRIVEN when configured (`MeshHandle::onion_tier`, `onion_enable_anonymous`) | `src/mesh/onion_status.rs` | `node_with_two_relays_in_a_layer_nothing_is_sent_and_the_refusal_carries_the_counts` |
| 8.6 | Sending through the tier; an anonymous identity; mailbox deposit and fetch; a body over one packet (8,174 bytes) | ABSENT | | |
| 8.7 | The plane a row rides is the kernel's rule (`planes::plane` through persist's re-export, `store_port::plane::row_plane`): the shaper is handed each row's family and size; on (`ROW_FACTS_LIVE`) for offering pairs with the bulk agreement. A file over 16 KiB by whole size never crosses a shaped link (`mesh_shape_file_too_large`); a row a link can never carry is refused by name (`mesh_plane_refused_*`, `mesh_row_refused_capped`) (47.0.1) | DRIVEN | `src/store_port/plane.rs`, `src/mesh/wire/shaper.rs`, `src/mesh/node.rs` | `the_kernels_plane_for_every_family_shaping_and_size_and_where_it_left_the_old_rule`, `node_with_no_bulk_link_a_small_file_rides_shaped_and_a_large_one_is_refused_by_name` |
| 8.8 | Replication and file bytes on the bulk plane: between two offering nodes a `BULK` request (agreed before use; a shaped-only node refuses it `bulk_refused_shaped_only`, link up) opens a second replication session on the media link; chat, file rows, file bytes, stream heads, delivery acks and rows over 64 KiB ride it, a call shares it, and a dropped bulk link hands its rows back to the identity session without loss (`BULK_REPL_LIVE`, on) (47.0.1) | DRIVEN | `src/mesh/bulk.rs`, `src/mesh/node.rs`, `src/mesh/peer.rs`, `src/mesh/wire/blob.rs` | `node_an_inline_file_moves_end_to_end_over_the_bulk_link`, `persist_adapter_an_inline_file_moves_between_two_offering_nodes`, `node_a_shaped_only_node_refuses_the_bulk_statement_by_name_and_the_link_stays` |

## 9. NAT traversal and direct links

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 9.1 | Direct links: the policy and its runtime hookup (standing, glare, retries, retire, facilitator; `direct_links`), when `WireConfig::direct` is set | DRIVEN when configured | `src/mesh/direct.rs`, `src/mesh/wire/direct.rs` | `node_a_relayed_link_is_proposed_accepted_and_reads_direct_with_the_new_part_size` |
| 9.3 | What a punch tries, in the order of leviculum's `Strategy.tla`: the same network, then IPv6, then the public address, then predicted ports and birthday sockets where the NAT calls for them. Peers and observers at other addresses say what this node's NAT is. Every technique is on by default except the one that opens a port on the user's router | DRIVEN when configured | leviculum 0.35 `direct_link`, `src/mesh/rns.rs` | leviculum `a_pair_on_one_network_settles_there_and_falls_back_when_it_is_dead`, `every_facilitator_and_observer_is_handed_to_the_transport` |
| 9.4 | A port on the user's router per direct link and per listener, only on the user's yes, switched while the node runs | DRIVEN when the user says yes | `src/mesh/rns.rs`, `src/mesh/rns/consent.rs` | `a_direct_link_asks_the_router_only_on_the_users_yes`, `port_mapping_cannot_be_turned_on_without_the_users_yes` |
| 9.5 | A punch that failed is tried again soon where another try can go otherwise, at most three times, and otherwise waits an hour or for a network change | DRIVEN | `src/mesh/direct.rs` | `a_missed_punch_is_tried_again_soon_and_not_for_ever`, `a_failed_punch_is_a_miss_only_on_evidence` |
| 9.6 | How direct links ended, by NAT class, and the router's part (`RnsLink::direct_links`): counts, never an address | DRIVEN | `src/mesh/rns.rs` | `a_new_node_reports_no_direct_link_and_no_router_use` |
| 9.2 | Scripted direct paths in the in-memory network | BUILT | `src/mesh/link/mem/direct.rs` | `an_accepted_upgrade_moves_both_ends_and_retiring_moves_them_back` |

Without `WireConfig::direct` the runtime refuses a direct-link proposal at once and counts it
(`mesh_peer_direct_declined`).

## 10. Files and large content

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 10.1 | Small files inside their rows | DRIVEN | `src/mesh/replicate.rs` | `bytes_applied_at_the_receiver_equal_bytes_put_at_the_sender_for_a_64_kib_row` |
| 10.2 | The blob plane: frames, pull core, serve core, host handle (`MeshHandle::blobs`), when `WireConfig::blob` is set | DRIVEN when configured | `src/blob/`, `src/mesh/wire/blob.rs` | `node_a_published_blob_is_pulled_by_the_other_node_through_the_handle_and_a_counts_the_serve` |
| 10.3 | Inline files on the real store (at most 1 MiB): the adapter serves the blob verbs on persist's file calls | DRIVEN when configured | `src/store_port/persist/blobs.rs` | tests in `src/store_port/persist/live_blobs.rs` |
| 10.4 | Chunked files on the real store (47.1.0, persist 62.2.0): plan and chunk list with the stored and the plaintext lengths (`Engine::file_plan`, `file_chunks`), a digest's file rows and a stream's file rows read from the store on every call (`file_blobs_of`, `file_rows_of_stream`; a restarted holder serves), lengths read without the body (`blob_len`), manifest and chunks kept by `put_file_manifest` / `put_file_chunk` | DRIVEN when configured | `src/store_port/persist/blobs/chunks.rs` | `store_port_live_files_a_restarted_adapter_serves_a_chunked_file_it_holds`, `a_chunked_file_of_several_mib_moves_between_two_real_stores_from_a_restarted_holder`, `persist_adapter_a_2_mib_file_moves_in_chunks_between_two_offering_nodes` |
| 10.5 | The holder list (`holders_of`: node keys with a `here` in force for the file's manifest or blob), "received by" (`received_by`), and a multi-holder chunk pull that takes chunks from every holder the store lists (47.1.0) | DRIVEN when configured | `src/store_port/persist/blobs.rs`, `src/mesh/wire/blob.rs` | `store_port_live_files_the_holder_list_the_owed_list_and_received_by`, `a_chunked_file_is_pulled_from_both_holders_the_store_lists` |
| 10.6 | The owed scan on the real store (`owed_blobs` from `Engine::owed_files`): at most once per 30 s, store changes coalesced, once at once when a new peer links; a size bound per node (`BlobWireConfig::owed_max`; by device class a phone's is 16 MiB, otherwise none) (47.1.0) | DRIVEN when configured | `src/mesh/wire/blob.rs` | `the_owed_scan_runs_once_per_interval_and_once_when_a_peer_links`, `an_owed_file_over_the_bound_is_not_pulled` |

## 11. Hidden groups

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 11.1 | Scope addresses from the room key, the address table, resolution from held keys (`hidden_sync_room`, `hidden_leave_room`, `hidden_resolve`); off by default (`WireConfig::hidden`) | DRIVEN when enabled | `src/mesh/hidden/`, `src/mesh/wire/hidden.rs` | `registers_rotates_and_retires` |

## 12. Load, budgets and back-pressure

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 12.1 | Bounded decoding and size limits | DRIVEN | `src/mesh/frame.rs`, `src/mesh/seal.rs` | `every_prefix_of_every_valid_frame_is_refused_without_a_panic` |
| 12.2 | Request-door rate windows | DRIVEN | `src/mesh/request.rs` | `forged_requests_with_a_victims_key_record_do_not_spend_the_victims_budget` |
| 12.3 | One keyed rate limiter (admission's per-key ledger) | DRIVEN | `src/rate_limit.rs` (through `mesh::admit`) | `a1_a_flooding_key_is_denied_and_others_are_untouched` |
| 12.4 | The service ladder, shed levers, reachability tracker, runtime thread budget (carried) | BUILT | `src/load_ladder.rs`, `src/load_levers.rs`, `src/reachability.rs`, `src/runtime_budget.rs` | `host_pressure_raises_at_once_and_lowers_one_step_per_cooldown` |
| 12.5 | The link layer's egress hooks (queue age, rate), read by the pacer | DRIVEN | `src/mesh/rns.rs`, `src/mesh/wire/pacer.rs` | `the_egress_hooks_set_a_rate_and_read_the_queue_age` |
| 12.6 | Relief levers read from mesh configuration | ABSENT | | |

## 13. Trust, the accord and the halt

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 13.1 | The accord set first on every link, both ways, to attributed and unattributed ends, bounded | DRIVEN | `src/mesh/accord.rs`, `src/mesh/peer.rs` | `node_the_accord_set_goes_both_ways_first_even_to_an_unattributed_end` |
| 13.2 | A node-wide budget for accord intake from unattributed links (`accord_budget_bytes`) | DRIVEN | `src/mesh/wire/accord_budget.rs` | `only_an_unattributed_link_gets_the_shared_budget` |
| 13.3 | The Rooted floor and the build-attestation gate in edge | ABSENT | | |
| 13.4 | Probe-pattern detection in edge (ruled the server's; edge exposes 14.1) | ABSENT | | |

## 14. Telemetry

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 14.1 | Typed counters by (token, scope) and the refusal stream (`metrics_snapshot`, `metrics_totals`, `refusal_totals`, `events`) | DRIVEN | `src/mesh/metrics.rs`, `src/mesh/gauge.rs` | `node_a_refusal_on_an_attributed_link_is_counted_under_its_peer_and_streamed_once` |
| 14.2 | The stream of attributed links (`MeshHandle::links`) | DRIVEN | `src/mesh/node.rs` | `node_the_link_stream_hands_over_each_attributed_link_with_its_media` |
| 14.3 | Per-link and per-peer replication and accord counters (listed in [`TELEMETRY.md`](TELEMETRY.md)) | DRIVEN | `src/mesh/replicate.rs`, `src/mesh/node.rs` | `two_peers_taking_10_and_2_rows_have_their_own_counts_and_the_node_total_is_12` |
| 14.4 | The carried observability and telemetry modules: RETIRED in 47.1 (nothing in the clean mesh read them; the 47 counters, gauges and feeds in 14.1 to 14.3 replace them) | ABSENT | | |
| 14.5 | Store read labels and structure sizes | ABSENT | | |
| 14.6 | An announce and path-change event stream for the host | ABSENT | | |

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

Each checked against the code at `643cd480` unless it says "per persist".

- `may_receive` (per persist) answers yes for an ordinary key record, the seat binding and the bundle.
- Another node's route row replicates only where the store says that peer may have it (an unowned node's route, or one bound at federation scope); a node also learns a route by dialling.
- A not-yet direct answer cannot travel on the real link layer: `RnsLink` answers `DirectAnswer::NotYet` with `LinkError::Unsupported` (CIRISEdge#1061).
- Hidden groups are off by default (`WireConfig::hidden` is `None`).
- Radio interfaces build only; none is tested against hardware.
- There is no range digest to avoid re-advertising after a restart (CIRISEdge#1060).
- Replication does not keep the writer's order between rows: rows are wanted and served as a set, so rows written close together may be admitted at the receiver in another order. The store keeps a row that waits on another, and a reader orders chat by the rows' own instants.
- A row the store refuses for a peer is kept (ids only, at most 1,024 per link) and asked again whenever the store changes (a row admitted from any peer, or the host's `store_changed`), at most one pass a second; a refusal that answers a question asked before the latest change is asked again too. Past the bound the link walks the feed again from the start. A row the host writes straight to the store without telling edge (`store_changed`) is only seen at the next repeating pass.
- The per-class feed and a store watch wait on persist; on the real store class order is kept within each page.
- Selective room-key rotation after a removal is not built: the key rotates on every removal (removals inside 2 s make one mint).
- A contact-code dial does not yet check the dialled node's owner rows: the anchor's owner-row step (`on_owner_rows`) is not called by the runtime.
- A stalled direct link is not handed back to the relay by the direct core: the layer's stall guard closes it (close reason `StallGuard`) and the dial policy redials.
- A sealed envelope to a room's members is one envelope per member key, and the mailbox's bounds apply to each: at most 64 outstanding sends per node, 20 envelopes per minute per attributed link (4 per stranger link), at most 4 carriers per room body. A host sending to a large room must pace; room chat itself is replicated rows and is not affected.
- Between two offering nodes a call, chat, files and other bulk rows share the one unshaped media link once both ends agree `BULK` (8.8); a host must configure a request signer for the agreement, or the pair stays on the shaped link (`mesh_bulk_probe_failed`). A non-file row over 64 KiB still rides the identity session until persist's feed item carries a row size. A file pull whose bulk link drops mid-transfer parks on the shaped link (refused by name) and is not resumed.
- A call or live stream in a public room is refused (`call_room_has_no_key`) by rule until CIRISConstitution#245 closes: it waits on public-room moderation and a moderator's sign-off and presence for the stream. Private-room calls are unaffected.
- A call's media link opens on standing. Where the store's `may_show_address` answers, it rules. Otherwise the running call's roster, which the host supplies, gives it at both ends: a peer on the roster is dialled and its open is kept; a peer not on it is not dialled (`mesh_media_no_standing`), and its open is held for the roster to name it (`mesh_media_open_held_roster`, woken by a roster or attendee change) and refused if the hold runs out first (`mesh_media_refused_not_on_roster`). A link no call takes is closed when idle. A shaped identity link never carries a call.
- Edge's default membership check for a call's stream bindings and its join gate (`StoreRoomMembers`, used when the host supplies no membership port) ask the store for a node's standing (`node_member`): its own seat, or an in-room owner binding to a member. The key that verifies a publisher's binding is the one the host's roster names for it. Edge's real-store test of this uses a community room; a private room on two real stores is proven only by the server's suite.
- A provisional media link (opened before any call names its peer) needs an attributed identity link to the same peer, is held one per peer and at most 8 in all (`mesh_media_refused_no_identity_link`, `_provisional_peer`, `_provisional_full`), and is closed when idle.
- The mailbox answers a membership ask from the store: the presented room key's room (`room_of_key`), then the peer node's standing there (`node_member`). A room key with no held record, a wait or an unavailable read is answered unknown and asked again; nothing is announced to member links on a guess.
- A call toward a peer that offered shaped-only is refused by name at the caller (`call_refused_peer_shaped_only`). A peer's anonymous status is not learned.
- The anonymous tier runs on the runtime as a relay (`MeshConfig::onion`): a `CONP` out of a shaped cell is peeled and forwarded, a bare one on an unshaped link is refused (`onion_unshaped_link`) and the link stays up. No node sends through it yet: anonymous mode is listed and refused ("The mesh is not large enough for anonymous mode yet") below the floor. The relay set is re-read every 30 s, not on a store change; a phone's charging state is fixed at start; an anonymous node's refusal of direct upgrades is not connected.
- The tier's layer deal still applies the retired cap (others capped at twice the seat-like count per layer; `formal/onion_layers` proves that retired rule). The Constitution's rule is a per-sender bound with every relay that passes the owner filters dealt. The per-layer counts shown with the refusal are the capped deal's and may read lower than the text's. The deal and its model change together, in one release for all nodes, before the tier is first enabled.
- The tier's guard is drawn from layer one. The Constitution's rule is a sticky guard chosen by the sender from its own consented contacts that relay, kept for as long as it answers, with a serve seat only when the sender has no such contact. This also changes before the tier is first enabled.
- No binary form exists yet for mailbox deposit and fetch (`onion_mailbox_unspecified`), a body over one packet (`onion_body_too_large`), the route blob's row, or liveness evidence other than a completed shaped handshake.
- With shaping on, a frame too large for the cell plane is not sent on the shaped link (`mesh_shape_frame_too_large`).
- Shaping referral rows are not built (`mesh_shape_referral_skipped`).
- On a shaped-only link no file's bytes cross (the shaped tier carries rows only): a file over 16 KiB ends `mesh_shape_file_too_large`, a smaller one `mesh_blob_on_shaped_link`, until persist's in-row `bytes` member lets a file of at most 16 KiB arrive inside its row (47.0.2). Toward an offering peer whose `BULK` agreement is still pending a small-file pull waits; one that declined ends by name. In 47.0.0 file bytes had no path between two shaping nodes at all.
- The wire has no final "never on this link" answer to a want: a row a link cannot carry is answered with a `Miss`, the receiver's re-wants back off to its maximum retry, and the sender stops answering after five per link and row (`mesh_row_refused_capped`). A final form needs a wire decision.
- Two unannounced nodes that hold nothing of each other never key, by design (an unannounced node sends no plain Hello). Each end names the cause and holds the other (1.19). The hold is a derived reading of CC 5.3.3.10 step 6 and CC 5.4.6, recorded as a gap with the Constitution's authors. An announced peer silent for one bring-up (for example its hello set not encodable yet) is held too, and is dialled again on its next announce after the delay. Whether the dialled end may close at once rather than at the deadline is a recorded gap; it closes at the deadline.
- What strangers leave in the store has one limit per node (`src/mesh/strangers.rs`, CIRISEdge#1157): a bucket that empties by a fixed amount per day, asked before a hello, a replicated row, a dialler's owner rows, an accord row and a device list's row reach the store. Rows are counted by what they take on disk, estimated from their length. The host can set the size and the daily amount (`WireConfig::stranger_rows`). On a serve seat half of both is kept for keys whose record the seat held before the current day (UTC), and the seat says in its log, at most once an hour, that the limit is reached. A row that takes something out of what the node holds (the end of a seat, a withdrawal, a recant, a takedown notice, a key revocation) and a row that a trusted key names are taken although the limit is reached, and counted (CC 2.7.3, 5.2). Its limits: (a) On a node that announces itself, a person who dials it by its contact code cannot be told from any other stranger. Such a request uses a small reserve, which strangers can use up too; then the request is put back, offered again, and kept once the buckets have emptied (the reserve empties within a day, and what it takes counts toward the bucket's daily amount). A node that does not announce itself can be dialled only by those who have its code, so there this does not arise. A contact code this node dials itself is never counted. (b) While a serve seat's limit is reached, a newcomer still links to it and receives its rows, but is not stored there, so others cannot look the newcomer up at that seat. (c) Whether a row takes something out is judged before it is stored, over the rows held: a row whose own past is not held here is put back and offered again, and a row that later turns out not to count may be taken. A second revocation of a key already revoked here, with an earlier date, is counted like any other row. (d) The limit slows growth and does not remove anything: rows once kept stay until the store can evict them. (e) There is no share per source yet: many strangers behind one relay look the same to the node, at the handshake as well, and a newcomer among them gets through after retries. (f) A row of a key unknown here that a trusted key names brings its signer's key record with it, but until that record is held the row cannot be checked, so at most four statements of one such row are taken while the limit is reached; a further one is put back and kept later.
- The dial policy's and stranger admission's own wake times are not served by their drivers; both are ticked (every 100 ms and 250 ms), so a timer there fires up to one tick late.
- While a room's widening is pending, the invitee's proposal and its room key record answer Undecided at the store and wait; that is fixed by persist 62.0.3 and a kernel placement rule, not in edge. A joiner is not given the key records of the members whose voices admit it (a rule gap with Kernel and the Constitution's authors); the server carries those rows meanwhile.
- A call's epoch key reaches edge's room-key store only when the host installs the grant (`RoomsWire::install_room_grant`); edge parses no row, so it does not see a grant row land. A host installs grants as it reads them from the store's admission feed.
- The replication want timeout is 20 s on an unshaped link. On a shaped link it grows with the link's agreed rate (the base plus the time the rate needs for the rows in flight at an assumed 4,096 bytes each, at most 120 s), because a row in cells takes longer than a plain one. A Have does not carry a row's size, so one large row (up to 64 KiB) on the slowest shaped class can still outlast the timeout and be served twice; the second copy is counted `mesh_row_duplicate` and not applied, and a row that answers a want already given up is taken, never counted unsolicited. A radio interface is not rate-aware yet.
- A new replication session asks the store `may_receive` for each item of its first feed page before it reads the peer's first frame, so the first exchange after link-up is slow on a large feed.
- On the real store the blob verbs serve inline files (a file row with a digest, at most 1 MiB) and chunked files (47.1.0): plan, serve check, get, adopt, plain read of a public file, assembly in parts (inline only), the holder list, the owed list and "received by". A holder list is read only once the file's manifest is held here (a receipt names a digest, not the file row): before that the pull asks the linked peers the row's audience allows. A pull moves to another holder when one misses a chunk, and asks another holder too at a want's first silence (CIRISEdge#1072). A file this node dropped (its own `none` in force) is not on the owed list. A puller keeps what it wants within a window of the pieces its inbox can queue; on a link whose pieces are small one chunk is larger than that window, so a slow receiver can still shed, and the pieces past a hole are kept and the hole asked for once the stream ends. Backpressure from the blob inbox into the RNS Channel on the bulk link is not built. The owed list, the holder list and a digest's file rows are reads persist marks slow (they scan the file rows). A private file is never opened by the store: a plain read of one is refused (`blob_sealed_not_plain`). A withdrawn file's bytes are cut by the store when the author's withdraw is admitted. The bytes of a finished blob are parked by the store itself (64 MiB in all, at most 1 MiB each, ten minutes, in memory) and kept when a file row naming their digest is admitted through either put; a full park is a wait (`blob_park_full`). A statement the store holds on a key answers `waits_on_key_covering_record` or `waits_on_key_proof` to `held_reason`.
- On the real store the direct-link standing check and the contact-code dial wait on persist verbs the adapter does not serve yet (`Unavailable`, a named wait).
- Edge is pinned to persist 62.2.0 by rev (`e7772b22`, untagged; 47.1.0) and CIRISVerify `v23.15.0` (tag); CIRISKernel 0.6.22 comes through persist, and edge reaches the kernel only through persist.
- This document was read at an earlier tree (see the top). What 47.0.1 added after it, and its own known limits, are in `docs/RELEASE_NOTES.md`.

## What is retired, and what serves each purpose now

Agreed by the steward on 2026-11-29. These do not return in edge.

| Retired | What it was for | What serves that now |
|---|---|---|
| The v0.20 multimedia tier | Takedowns, key grants and external content references as envelope contributions | Row kinds the store and the host own; the call stack carries media |
| The directory cache and its anti-entropy driver | Resolving keys and group addresses locally, never by a query | The store's replicated key records: a node holds the keys its audiences give it and reports an honest miss (ruled) |
| The fountain (erasure-coded) swarm; holder downweight | Durability of large content across holders | Plain multi-holder chunk pull, rarest first; erasure coding is not in the text |
| The older call leaves (spine, heal, join, delivered) | Earlier relay and repair for calls | The relay tree controller |
| The call capability negotiation | Telling an older peer from a newer one | From 47.9.0 on each end of a link says what it takes (`Carries`, 7.12); a peer that says nothing is an older one |
| The contextual-integrity record | Recording what was delivered and why | A rule on who a row reaches, enforced by the store's audience answer |
| JSON wire forms for key boundary and cohort scope | Naming a row's scope on the envelope | The same members on the row, and the store's audience answer |
| The role-matrix gauntlet, the field-conformance harness, the counting directory | Test instruments for the old mesh | Each module's tests, the formal models, the cross-artifact conformance suite |
| The holonomic set, in edge only | The census, the wholeness witness, the source-count gate, consent decay (Part 6) | Nothing yet. Required by the text; its functions over rows are kernel candidates. The old code stays reachable at `138f5afa` |
| The probe-pattern observer, in edge | Detecting an adversary's probing | Detection lives in the server's lens crate; edge exposes typed telemetry (every refusal by its registered name, rate hits, the link or peer where known) |

Removed by earlier rulings: the HTTP transport, the LXMF propagation node, store-and-forward,
the Python and UniFFI bindings, the signed JSON envelope and its typed messages, the older
replication wire, every compatibility path, and MLS on the day-one path.
