# CIRIS Edge: the features it has, and where each stands

Read from the code at `f9dacc61` on 2026-12-16. That is the base of the next release: 47.4.4 plus
the changes merged since, on persist 63.1. `Cargo.toml` still says 47.4.4. **No test was
run for this document.** A named test is there; that it passes is not verified here. Every state
that changed, and every new row, was decided by reading that code. For rows whose state did not
change, the module and the named test were confirmed to be there, and not every one was read again
line by line; an ABSENT row rests on a search of the source.

## Where this release leaves us

For someone who uses the app. Edge is the part that moves things between devices. The app or
server that contains edge (the "host") decides which parts to switch on, so whether you have
something also depends on your app.

### The three must-haves of this release

None of the three is finished in this base. What is missing is not counted in the tables below.

| Must-have | What works today | What is missing |
|---|---|---|
| **The newer group encryption (MLS) switched on**, for chats and calls (#1139) | A chat group works in the code: people join, are removed, and a device keeps its place over a restart. It is left out of a normal build, and the host must also set it | Switching it on. Calls still take their keys from the room key, not from the group. The second cipher suite and moving a group to it. A branch, `mls/47.5`, is not merged: it adds the checks on who may join and who may change the group, removes devices whose permission has ended, lets a device ask to be added again, and runs the MLS tests in CI. On that branch, too, MLS is off, calls use the room key and there is one suite; it leaves some real-store tests switched off until the store and the kernel can answer them |
| **A node never fills its own disk** (#1154, #1157, CIRISServer#1025) | Edge limits the size of a file it fetches by itself, set once at start: 16 MiB on a phone, if the host says it is a phone; no limit otherwise. Under the highest pressure the host can report, no new download starts, but other work is held too. Messages held for others and whole files waiting for their message stay in memory while they wait, with a limit (16 MiB and 64 MiB). Edge writes no log file; it hands log lines to the host | **No limit on the total of these:** the messages, keys and files kept in the store; the key and route records strangers leave by saying hello, which never expire (only how fast they arrive is limited, #1157); old room keys in the room state file, unless the host sets how long a room keeps them. Also missing: a switch that pauses only automatic downloads while everything else goes on (#1154). Edge never looks at free space. Measuring all a node writes, acting on it and recovering is the server's part (CIRISServer#1025) |
| **Direct connections between contacts** (#1149) | On by default, when the host names a meeting point. Two nodes go direct when each one's own person has accepted the other. If a direct connection stalls, it goes back to the relay | A contact accepted on a person's second device: that person's first device still says no. The fix is shared by server, store and edge. Edge's part: tell "not yet" from "no" (#1061), try again at once when the answer turns to yes, also during a call, and let the host read why a connection is not direct |

### Also coming in this release, not merged yet

Not counted in the tables below.

| What | What is in the code today | What is missing |
|---|---|---|
| A file from another device starts downloading by itself, and a stuck download moves to a holder that has the file (#1153) | The search for missing files, and downloads that start without the host | A download can wait two minutes on someone who does not have the file, and then end |
| Contacts learn when a person removes a device | A removal notice is never held back by the rule on needed keys | Nothing makes sure that contacts get it |
| Removing a lost device, with persist 63.1 | This base is built on an unreleased persist 63.1 | No edge code for the removal was found |
| Hiding traffic works without the host setting it up (#1140, #1141) | The rule that servers offer it and other devices do not | Nothing applies that rule unless the host does. A node with no setting also refuses a peer that asks for it |
| Passing on anonymous messages follows the node's real role (#1142, #1143) | A server's duty to pass them on, a way to opt out, and the rule for phones (only on Wi-Fi while charging) | The host has to say that a node is a server seat. Opting out tells nobody. A phone's Wi-Fi and charging state is read once, at start |

### Wanted, may come later

These do not hold up the release.

| What | What is in the code today | What is missing |
|---|---|---|
| Sending anonymously (#1144 to #1146) | Building, passing on and opening a message through three devices. Which device may sit at which step changes each hour on the global clock | The store does not yet say which devices may pass messages on, nor take a message at the end. Cover messages (#1144). The right name for a refused, reused key (#1145). Connections that hide traffic by default, which it rides on (#1146, after #1140 and #1141) |
| Faster rings, with sound (#1150) | A ring is sent when a connection is up | With no connection it fails at once. Edge does not wait for one, check whether a connection is still alive, or act when the relay connection is lost. Edge has no ring sound; ringing is the host's part |

### Everything, in plain words

- **On by default**: it works as soon as the host starts edge.
- **On when the host sets it**: it is finished here; the host has to switch it on or supply something.
- **Built, off**: the code is there, but it is not ready to be used for real.
- **Not there**: no code for it yet.

| What | Where it stands | In plain words |
|---|---|---|
| Messages reach your other devices and the people they are for | On by default | What you missed while offline is caught up when you reconnect |
| Every connection is encrypted, also against future quantum computers | On by default | There is no unencrypted mode |
| Lost connections come back | On by default | Also after the other side restarts or loses power |
| A new device is sent only the keys it needs | On by default | It no longer receives the whole key directory. This needs the server side to be up to date too |
| A message you could not read yet opens later | On by default | Your device asks for the missing part again, more and more slowly, until it arrives |
| Small files, up to 16 KiB | On by default | They travel inside the message |
| Larger files | On when the host sets it | In pieces, from several holders at once. Files you are missing are fetched without asking; up to 16 MiB each if the host says the device is a phone |
| Direct connections between two devices | On when the host sets it | Edge tries by default, but the host must name a meeting point. Only with your own devices and people you accepted as contacts |
| Opening a port on your home router | On when the host sets it | Off until you say yes |
| Finding devices on your home network | On when the host sets it | Off until you say yes |
| First connection through the built-in servers | On when the host sets it | The addresses are read once, at start |
| Adding a contact by code; adding a device with the same code on both screens | On when the host sets it | The host supplies the screens |
| Looking up a person's devices | On when the host sets it | The host asks, and chooses whether to answer others |
| Room keys, and a new key when someone is removed | On when the host sets it | |
| Old messages readable on your new device | On when the host sets it | Off by default; some hosts do this themselves |
| Holding sealed messages for someone who is offline | On when the host sets it | Only a device that has an owner holds them, for two hours at most |
| Calls in private rooms, voice and video | On when the host sets it | One call at a time. Leaving and joining again now works over the connection that is still open |
| Passing a call on for others | On when the host sets it | The device that passes it on cannot listen in |
| Sleeping in the background and waking up | On when the host sets it | The host says when. A running call ends |
| Doing less when the device is under pressure | On when the host sets it | The host reports the pressure |
| Hiding when and how much you send | On when the host sets it | Off by default; slower and uses more data |
| Radio links | On when the host sets it | Never tried on real radio hardware |
| The newer group encryption for chats (MLS) | Built, off | Left out of a normal build. Chat only, not calls |
| Sending anonymously through other devices | Built, off | The parts are there, but the real store does not yet say which devices may pass messages on, so it always answers "not large enough yet" |
| Room addresses that outsiders cannot recognise | On when the host sets it | Off by default |
| Calls in public rooms | Not there | Refused, until the rules for moderating them are settled |
| Proof that a call was delivered | Not there | |
| Being sent to a less busy server | Not there | A full server only says no |
| A stranger's device receiving public information on its own | Not there | It gets only what it needs to connect |

## Read this first

- **A node runs on the real persist store.** The runtime witnesses that start `Mesh::start` on real
  engines through the persist adapter (over the in-memory network) are in
  `src/store_port/persist/live_*.rs`, among them:
  - `node_one_node_starts_on_the_persist_adapter`
  - `node_two_nodes_on_the_persist_adapter_exchange_what_the_store_allows`
  - `node_two_nodes_dialling_each_other_on_the_persist_adapter_exchange_the_accord_set`
  - `node_a_stranger_with_no_genesis_is_rooted_by_the_accord_set_over_the_mesh`
- **Two nodes come up and converge over the Reticulum layer** on TCP and on UDP loopback
  (`src/mesh/rns_witness.rs`), over the in-memory store.
- **What the persist adapter serves**: 76 of the store port's 79 verbs have an answer of their own
  in `src/store_port/persist.rs`. Three stay at the trait default, `Unavailable`: `since_class`
  (the per-class feed), `onion_relays` and `onion_exit` (the anonymous tier's relay set and its
  exit). Two more answer `Unavailable` by name: `may_show_address` (a running call's roster
  decides instead) and `audience`. Each is a named wait, never a refusal. The direct-link
  standing check (`may_go_direct`) and the contact-code dial are served.
- **Every runtime hookup is wired.** The cores in `src/mesh/wire/` (accord budget, contact
  codes, direct links, pacer, pairing, rooms, blobs, calls, mailbox, shaping, hidden groups, the
  anonymous tier, and MLS with its cargo feature) are called by `src/mesh/node.rs` or
  `src/mesh/peer.rs`. Several are on only when the host configures them (`MeshConfig::wire`,
  `MeshConfig::shaping`, `MeshConfig::onion`); that is said per feature.
- The counter tokens of replication and the accord set are listed in
  [`TELEMETRY.md`](TELEMETRY.md), and every token in [`TELEMETRY_TOKENS.md`](TELEMETRY_TOKENS.md).

## What edge is

`ciris-edge` is the transport layer of CIRIS. It moves signed rows (`ceg-row/2`, carried as
opaque bytes) between nodes over Reticulum, keys and seals every link, and asks the store, never
itself, who may have each row. It builds, parses and stores no row. It is a Rust library
(`rlib`) a host links in.

## The three states

| State | Meaning |
|---|---|
| **DRIVEN** | Reachable from `Mesh::start` / `MeshHandle`: `src/mesh/node.rs` or `src/mesh/peer.rs`, or a module they call, runs it. "When configured" or "when enabled" means the host turns it on, by a `MeshConfig` field or on the link layer's `RnsConfig`. In group 16 (tools): CI runs it |
| **BUILT** | The module compiles and has its own tests, but nothing in `node.rs` or `peer.rs` calls it. In group 16: it is in the tree and run by hand |
| **ABSENT** | No code in the tree |

Each feature gives its module path and one test that witnesses it.

## Status at a glance

| # | Group | Features | DRIVEN | BUILT | ABSENT |
|---|---|---|---|---|---|
| 1 | Links and transport | 22 | 21 | 0 | 1 |
| 2 | Link security | 10 | 10 | 0 | 0 |
| 3 | First contact and device join | 9 | 8 | 0 | 1 |
| 4 | Rows: carriage and replication | 16 | 15 | 0 | 1 |
| 5 | Rooms and chat keys | 6 | 5 | 0 | 1 |
| 6 | Sealed envelopes and the mailbox | 4 | 4 | 0 | 0 |
| 7 | Calls | 11 | 10 | 0 | 1 |
| 8 | Traffic shaping and privacy | 9 | 7 | 0 | 2 |
| 9 | NAT traversal and direct links | 4 | 3 | 1 | 0 |
| 10 | Files and large content | 6 | 6 | 0 | 0 |
| 11 | Hidden groups | 1 | 1 | 0 | 0 |
| 12 | Load, budgets and back-pressure | 7 | 5 | 1 | 1 |
| 13 | Trust, the accord and the halt | 4 | 2 | 0 | 2 |
| 14 | Telemetry | 7 | 4 | 0 | 3 |
| 15 | Host API | 5 | 3 | 0 | 2 |
| 16 | Tools | 5 | 1 | 2 | 2 |
| | **All** | **126** | **105** | **4** | **17** |

"DRIVEN" here includes "DRIVEN when configured" and "DRIVEN when enabled".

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
| 1.9 | Forwarding for others (`RnsConfig::enable_transport`; default `false`, the host sets it) | DRIVEN | `src/mesh/rns.rs` | `path_of_reads_forwarded_through_a_transport_node_and_neighbour_to_it` |
| 1.10 | The dial policy: one link per peer, backoff, capacity, a direct link wins only a tie | DRIVEN | `src/mesh/dialer.rs` | `both_ends_keep_the_same_link_when_both_dialled` |
| 1.11 | Idle links reaped at both ends | DRIVEN | `src/mesh/rns.rs` | `a_quiet_link_is_closed_at_both_ends_on_the_same_bound` |
| 1.12 | The stall guard | DRIVEN | `src/mesh/stall.rs` (through `mesh::rns`) | `peer_a_stalled_send_is_counted_and_the_link_lives` |
| 1.13 | Dial patience follows the path | DRIVEN | `src/mesh/rns.rs` | `the_dial_waits_as_long_as_the_path_warrants` |
| 1.14 | An event pump that never waits on one link | DRIVEN | `src/mesh/peer.rs` | `peer_driver_a_stuck_link_does_not_delay_another_and_a_full_queue_closes_it` |
| 1.15 | Sealed link datagrams, gated until attribution, handed to the host with each link | DRIVEN | `src/mesh/media.rs`, `src/mesh/peer.rs` | `peer_media_gate_is_shut_until_the_promotion_then_datagrams_cross` |
| 1.16 | A path change resends and re-reads the part size; `path_of` in the link stream | DRIVEN | `src/mesh/peer.rs`, `src/mesh/node.rs` | `peer_a_path_changed_send_is_sent_again_and_the_link_comes_up` |
| 1.17 | Suspend and resume (`MeshHandle::suspend`, `suspend_report`, `resume`): closes every link, starts nothing while suspended, and returns within its deadline; a stop that is late finishes on its own | DRIVEN | `src/mesh/node/lifecycle.rs`, `src/transport/lifecycle.rs` | `suspend_closes_every_link_and_nothing_starts_while_suspended`, `a_suspended_node_owns_no_wake_ups` |
| 1.18 | Forward admission and roster-relay ordering | ABSENT | | |
| 1.19 | A dial that cannot key is named and held: a bring-up deadline names its cause at each end whoever closes first (`mesh_peer_handshake_timeout_no_route`, `_dialler_silent`); a destination whose dial ended with no anchor is not redialled on a timer, only by an announce heard after a delay of 60 s doubling to 1 h, or at once when the host asks, a route or key record for it lands, or a link to it is attributed (`mesh_node_dial_held_no_anchor`, `mesh_node_dial_held_released`); debug lines say why a dial started, with no destination, address or key | DRIVEN | `src/mesh/dialer.rs`, `src/mesh/peer.rs`, `src/mesh/node.rs` | `node_a_held_stranger_is_dialled_again_only_by_an_announce_after_its_delay`, `node_a_cause_is_counted_when_the_far_end_closes_first`, `node_first_contact_with_an_announced_node_keys_and_holds_nothing` |
| 1.20 | Which announced nodes are dialled (`DialAnnounced`, default `DirectOnly`): a node heard only through a relay is dialled only when the host wants it (`want_peer`, `unwant_peer`) | DRIVEN | `src/mesh/dialer.rs`, `src/mesh/node.rs` | `a_destination_heard_through_a_relay_is_not_dialled_unless_wanted_or_heard_directly`, `node_a_wanted_peer_is_dialled_when_no_announced_destination_is` |
| 1.21 | The user's consent to use the local network (`RnsConfig::local_network`, default not given): without it port mapping, LAN discovery and LAN addresses do not build | DRIVEN | `src/mesh/rns/consent.rs` | `local_network_features_need_the_users_consent` |
| 1.22 | A peer back from a power cut is linked again although its dead link is still held; a graceful stop closes its links on the wire | DRIVEN | `src/mesh/dialer.rs`, `src/mesh/node.rs` | `node_a_peer_back_from_a_power_cut_dials_in_and_its_dead_link_does_not_keep_it_out`, `node_a_graceful_stop_closes_its_links_on_the_wire_before_it_returns` |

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
| 2.10 | The owner rows after a `user` contact-code dial: the dialled node hands over the rows that tie it to its person, only to whoever dialled it, and the store checks them; a refusal closes the link | DRIVEN | `src/mesh/owner_rows.rs`, `src/mesh/node.rs` | `persist_adapter_an_unannounced_node_serves_its_own_owner_rows` |

The pinned check compares a fixed row id; a seat after a counted canonical re-bind
(CIRISEdge#1043) is not handled.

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
| 3.8 | Bootstrap from the genesis seats' dial hints (`RnsConfig::with_seat_bootstrap`): TCP and UDP hints only, read once before the link layer is built; the built-in bundle's seats before a genesis is held | DRIVEN when the host calls it | `src/mesh/rns.rs`, `src/store_port/persist.rs` | `seat_hints_become_interfaces_beside_the_host_bootstrap`, `store_port_live_bootstrap_hints_are_the_genesis_seats_and_empty_before_it` |
| 3.9 | Fetching a person's key rows from a peer (`fetch_person`, `fetch_person_from`), paged and rate-limited; a host answers others by installing `person_rows_handler` | DRIVEN | `src/mesh/node.rs` | `node_a_person_fetch_wants_the_answered_ids_and_the_rows_arrive_with_the_peer_as_presenter` |

## 4. Rows: carriage and replication

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 4.1 | The store port (79 verbs, bytes and ids) | DRIVEN | `src/store_port.rs` | `store_port_bytes_put_are_the_bytes_got` |
| 4.2 | The in-memory store (`MemStore`); test and `mesh-harness` builds only | DRIVEN | `src/store_port/mem.rs` | `store_port_may_receive_follows_the_audience_and_a_narrowing_changes_it` |
| 4.3 | The persist adapter (the verbs listed under "Read this first") | DRIVEN | `src/store_port/persist.rs` | `node_a_stranger_with_no_genesis_is_rooted_by_the_accord_set_over_the_mesh` |
| 4.4 | Binary frames; a statement may be 1 MiB plus 16 KiB | DRIVEN | `src/mesh/frame.rs` | `the_statement_bound_is_one_mib_plus_sixteen_kib` |
| 4.5 | The replication exchange | DRIVEN | `src/mesh/replicate.rs` | `two_stores_with_disjoint_rows_converge_to_the_union` |
| 4.6 | The replication driver; it sleeps to the session's own wake time, so a re-ask held back by its interval is asked when the interval ends, not at the next tick | DRIVEN | `src/mesh/driver.rs` | `two_peers_blocked_on_each_other_with_capacity_one_channels_do_not_deadlock`, `a_change_inside_the_reask_interval_is_asked_when_the_interval_ends` |
| 4.7 | Rows carried as opaque bytes | DRIVEN | `src/mesh/replicate.rs` | `bytes_applied_at_the_receiver_equal_bytes_put_at_the_sender_for_a_64_kib_row` |
| 4.8 | The store decides who may have a row | DRIVEN | `src/mesh/replicate.rs` | `a_row_outside_the_audience_is_never_named_and_a_narrowed_one_is_a_miss` |
| 4.9 | A wait is retried, never booked as a refusal (the adapter maps engine waits to `Waiting`) | DRIVEN | `src/mesh/replicate.rs`, `src/store_port/persist.rs` | `a_held_row_is_kept_not_booked_and_admitted_when_its_dependency_arrives` |
| 4.10 | Class 0 first (identity and trust); on the real store, within each page, because the per-class feed is not served | DRIVEN | `src/mesh/replicate.rs` | `a_store_without_a_class_feed_falls_back_asks_once_per_pass_and_still_converges` |
| 4.11 | Three nodes converge; a dropped link is redialled; crossed dials leave one live replication session per end | DRIVEN | `src/mesh/node.rs` | `node_three_nodes_rows_audiences_and_held_rows_converge_without_refusals`, `node_crossed_dials_leave_one_live_session_per_end_and_rows_cross` |
| 4.12 | Replication back-pressure | DRIVEN | `src/mesh/replicate.rs` | `with_in_flight_capped_at_two_and_fifty_rows_all_arrive_and_never_more_than_two_fly` |
| 4.13 | The rest of replication by request: subject pulls toward seats, families off the key plane, required rows first (CIRISEdge#1134), no superseded rows unasked (CIRISEdge#1041) | ABSENT | | |
| 4.14 | The required-set rule on the key plane: a peer that is not a serve seat is sent, and a node that is not a seat takes, only the `key:*`, `identity:*` and `ownership:*` rows it requires; a revocation always passes | DRIVEN | `src/mesh/required.rs`, `src/mesh/driver.rs` | `a_fresh_device_linked_to_a_seat_ends_holding_only_its_required_set`, `live_a_non_seat_device_on_the_persist_adapter_receives_only_its_required_set` |
| 4.15 | Kept sessions, bounded: at most 16,384 per lane, dropped after 6 h idle (`MeshHandle::replication_sessions`) | DRIVEN | `src/mesh/kept.rs` | `the_map_never_passes_its_cap_and_the_least_recently_kept_goes_first`, `an_ended_session_is_kept_compact_and_dropped_after_the_idle_bound` |
| 4.16 | Disclosure sets: a row goes to a reader with its set and to a holder bare; the late reader asks again for a row it may now read; a set over 16 KiB is fetched on an unshaped link (`fetch_disclosures`) | DRIVEN | `src/mesh/wire/disclosure.rs`, `src/mesh/late_reader.rs` | `persist_adapter_a_disclosure_set_reaches_a_reader_and_not_a_holder`, `a_member_fetches_a_set_over_16_kib_on_the_bulk_link_and_the_store_keeps_it` |

## 5. Rooms and chat keys

Edge owns room cryptography and builds no row. The rooms wire runs when the host sets
`WireConfig::room_state`; `MeshHandle::rooms` and `rooms_events` reach it. The witnesses of 5.1
to 5.3 are the modules' own tests; MLS has a runtime-level one.

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 5.1 | Room epoch keys, grants to a room key and to a device, the chat seal and the stream key | DRIVEN when configured | `src/rooms/keys.rs` | `a_device_grant_round_trips_and_only_that_device_opens_it` |
| 5.2 | Room-key policy: removals coalesced into one mint (2 s), an admission grants the current key only, past-epoch keys deleted after the archive window | DRIVEN when configured | `src/mesh/wire/rooms.rs` | `a_burst_of_removals_closes_keys_at_once_and_makes_one_mint_due_after_the_window` |
| 5.3 | The seal's write refusals (`recipient_excluded`, no wrap target) | DRIVEN when configured | `src/rooms/keys.rs`, `src/mesh/wire/rooms.rs` | `a_recipient_that_cannot_be_wrapped_to_is_named_and_the_others_still_get_their_grant` |
| 5.4 | MLS for a room's chat group, first suite (X-Wing): leaf keys, joining, adds and removals, restart (`MeshHandle::mls` and its verbs). Needs the cargo feature `rooms-mls`, off by default, and `WireConfig::mls` | DRIVEN when configured | `src/mesh/wire/mls.rs`, `src/rooms/mls/` | `node_mls_two_running_nodes_hold_one_chat_group_through_join_restart_and_removal` |
| 5.5 | Room and chat row producers (persist's, by ruling) | ABSENT | | |
| 5.6 | The voice grant: a person's new room key is granted the earlier epochs this device minted (`RoomsWireConfig::voice_grants`, off by default; a host that writes its own grants leaves it off) | DRIVEN when enabled | `src/mesh/wire/rooms_voice.rs` | `voice_key_a_second_device_reads_the_rooms_history_on_two_real_stores`, `voice_grant_is_off_by_default_and_then_reads_and_emits_nothing` |

## 6. Sealed envelopes and the mailbox

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 6.1 | Sealed envelope frames `CSEV`, `CSEA`, `CSER`; lifetime at most 7,200 s, at most 48 KiB, 2 hops | DRIVEN | `src/mesh/frame.rs` | `sealed_frames_refuse_every_out_of_range_field` |
| 6.2 | The mailbox: `send_sealed`, `set_identity_recipients`, `set_room_recipients`; an owned node holds mail for others unless `mail_opt_out`; a node claimed after its start says so with `set_owned` | DRIVEN | `src/mesh/mailbox.rs`, `src/mesh/wire/mailbox.rs` | `node_a_sealed_envelope_goes_through_the_mailbox_and_is_delivered_once`, `a_node_owned_after_its_start_holds_mail_without_a_restart` |
| 6.3 | Room-key recipient ids announced only to member links (CIRISEdge#1058) | DRIVEN | `src/mesh/wire/mailbox.rs` | `a_room_is_announced_only_after_a_member_answer_and_asks_are_not_repeated` |
| 6.4 | A peer's claim to a recipient id is checked against the store | DRIVEN | `src/mesh/wire/mailbox.rs` | `a_claimed_recipient_id_is_honoured_only_when_the_store_proves_it`, `node_the_mailbox_checks_a_claimed_recipient_id_against_the_store` |

## 7. Calls

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 7.1 | `Frame::Call` routed to a registered consumer (`MeshHandle::register_consumer`) | DRIVEN | `src/mesh/node.rs` | `node_a_call_frame_reaches_its_registered_consumer` |
| 7.2 | The call wire: chunk header, outer hop AEAD, trailer, control messages | DRIVEN when configured | `src/call/wire.rs`, `src/call/types.rs` | `the_header_golden_bytes_are_exact` |
| 7.3 | Source authentication; the stream binding `ciris-edge:call-stream:v3` | DRIVEN when configured | `src/call/auth.rs` | `node_a_non_members_frames_are_refused_and_its_start_is_refused_by_name` |
| 7.4 | Send and receive pipelines; a key refuses the chunk after 2^24 | DRIVEN when configured | `src/call/send.rs`, `src/call/recv.rs`, `src/call/inner.rs` | `a_key_seals_two_to_the_24_chunks_and_then_refuses_the_next` |
| 7.5 | The call core and the host's call handle (`MeshHandle::call`, when `WireConfig::call` is set) | DRIVEN when configured | `src/call/core.rs`, `src/call/api.rs`, `src/mesh/wire/call.rs` | `node_two_members_a_call_carries_the_publishers_chunks_under_the_publishers_own_epoch_key` |
| 7.6 | The relay tree (the shipped closed-loop controller); the host chooses whether this node relays (`JoinSpec::relay`, `set_call_relay`) | DRIVEN when configured | `src/call/tree/` | `node_three_members_the_far_member_hears_through_the_relay_that_holds_no_key` |
| 7.7 | The egress budget and the per-link pacer (`pacer_stats`) | DRIVEN | `src/mesh/budget.rs`, `src/mesh/pace.rs`, `src/mesh/wire/pacer.rs` | `node_a_claimed_link_is_paced_under_its_claim_and_an_unclaimed_one_is_not_held_before_measurement` |
| 7.8 | Delivery acknowledgements and the accountable profile | ABSENT | | |
| 7.9 | A call on its own unshaped media link beside a shaped identity link; refused at open for a stranger; never falls back onto shaped frames | DRIVEN when configured | `src/mesh/planes.rs`, `src/mesh/node.rs`, `src/mesh/wire/call.rs` | `node_a_call_rides_its_own_media_link_beside_a_shaped_identity_link`, `node_a_failed_bulk_dial_never_falls_back_onto_shaped_frames` |
| 7.10 | Leaving a call and joining another over the media link still held: media goes both ways again | DRIVEN when configured | `src/mesh/wire/call.rs`, `src/mesh/node.rs` | `node_a_rejoin_over_a_held_media_link_carries_media_both_ways` |
| 7.11 | Call statistics and events for the host: per leg, per stream, a summary, timed events (`call_leg_stats`, `next_timed_event`) | DRIVEN when configured | `src/call/api.rs`, `src/mesh/wire/call.rs` | `a_short_session_is_in_the_summary_even_after_its_stream_ended` |

## 8. Traffic shaping and privacy

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 8.1 | The shaper and its cells: fixed-size cells at a Poisson schedule, real and cover alike (`MeshConfig::shaping`, off by default; `shaped_links`) | DRIVEN when enabled | `src/mesh/shape/shaper.rs`, `src/mesh/wire/shaper.rs` | `node_two_shaping_nodes_negotiate_and_carry_a_row_in_shaped_cells` |
| 8.2 | Shaping negotiation, the bound, seat links and load rules (the shaping book); a peer that does not shape proceeds unshaped | DRIVEN when enabled | `src/mesh/shape/book.rs` | `node_one_shaping_node_and_one_plain_node_exchange_rows_unshaped` |
| 8.3 | A shaping referral built from the store's rows (the runtime counts `mesh_shape_referral_skipped` instead) | ABSENT | | |
| 8.4 | The anonymous tier's cores: the `outfox-xwing-v1` packet (build, peel, both known answers), the hop key in edge's custody, the layer deal with its floor of three, liveness, the `CONP` carriage budget, the relay step with its replay bound | DRIVEN when configured (as a relay) | `src/onion/`, `src/mesh/wire/onion.rs`, `formal/onion_layers/` | `kat_outfox_xwing_v1`, `node_a_payload_crosses_three_relays_over_shaped_links_and_arrives`, `peer_a_bare_onion_frame_is_handed_to_the_onion_wire_and_the_link_stays_up` |
| 8.5 | Anonymous mode's availability answer: listed, and refused below the floor with the fixed string and the per-layer counts | DRIVEN when configured (`MeshHandle::onion_tier`, `onion_enable_anonymous`) | `src/mesh/onion_status.rs` | `node_with_two_relays_in_a_layer_nothing_is_sent_and_the_refusal_carries_the_counts` |
| 8.6 | Sending one payload through the tier (`MeshHandle::onion_submit`), only in anonymous mode and with the tier up. On the real store the relay set is not served, so this never happens there | DRIVEN when configured | `src/onion/sender.rs`, `src/mesh/wire/onion.rs` | `node_a_payload_crosses_three_relays_over_shaped_links_and_arrives` |
| 8.7 | The plane a row rides is the kernel's rule (`planes::plane` through persist's re-export, `store_port::plane::row_plane`): the shaper is handed each row's family and size; on (`ROW_FACTS_LIVE`) for offering pairs with the bulk agreement. A file over 16 KiB by whole size never has its bytes cross a shaped link (`mesh_shape_file_too_large`), though its row does; a row a link can never carry is refused by name (`mesh_plane_refused_*`, `mesh_row_refused_capped`) | DRIVEN | `src/store_port/plane.rs`, `src/mesh/wire/shaper.rs`, `src/mesh/node.rs` | `the_kernels_plane_for_every_family_shaping_and_size_and_where_it_left_the_old_rule`, `node_with_no_bulk_link_a_small_file_rides_shaped_and_a_row_over_64_kib_is_refused_by_name` |
| 8.8 | Replication and file bytes on the bulk plane: between two offering nodes a `BULK` request (agreed before use; a shaped-only node refuses it `bulk_refused_shaped_only`, link up) opens a second replication session on the media link; chat, file rows, file bytes, stream heads, delivery acks and rows over 64 KiB ride it, a call shares it, and a dropped bulk link hands its rows back to the identity session without loss (`BULK_REPL_LIVE`, on) | DRIVEN | `src/mesh/bulk.rs`, `src/mesh/node.rs`, `src/mesh/peer.rs`, `src/mesh/wire/blob.rs` | `node_an_inline_file_moves_end_to_end_over_the_bulk_link`, `persist_adapter_an_inline_file_moves_between_two_offering_nodes`, `node_a_shaped_only_node_refuses_the_bulk_statement_by_name_and_the_link_stays` |
| 8.9 | An anonymous identity; mailbox deposit and fetch through the tier; a body over one packet (8,174 bytes); cover packets end to end (CIRISEdge#1144) | ABSENT | | |

## 9. NAT traversal and direct links

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 9.1 | Direct links: the policy and its runtime hookup (standing, glare, retries, retire; `direct_links`). `WireConfig::direct` is on by default, proposing and accepting; it works only when the host names a facilitator (`RnsConfig::direct`). The store decides with whom: a node of the same person, an accepted contact, or a peer that a route row placed at a room reaches | DRIVEN when configured | `src/mesh/direct.rs`, `src/mesh/wire/direct.rs`, `src/mesh/rns.rs` | `node_a_relayed_link_is_proposed_accepted_and_reads_direct_with_the_new_part_size`, `persist_adapter_a_link_goes_direct_only_with_whom_the_nodes_person_chose` |
| 9.2 | Scripted direct paths in the in-memory network | BUILT | `src/mesh/link/mem/direct.rs` | `an_accepted_upgrade_moves_both_ends_and_retiring_moves_them_back` |
| 9.3 | Router port mapping (`RnsConfig::port_mapping`, off by default, needs the consent of 1.21): the TCP server ports and the facilitator's one or two UDP ports; its state in `RnsLink::port_mapping`, with no address | DRIVEN when enabled | `src/mesh/rns.rs` | `port_mapping_is_off_by_default_and_reported_off`, `port_mapping_asks_for_the_facilitators_second_port_when_it_is_served` |
| 9.4 | Serving as the facilitator for others, on one UDP port or two (`RnsDirectConfig::serve_facilitator`, `serve_second_port`) | DRIVEN when configured | `src/mesh/rns.rs` | none of its own found |

With `WireConfig::direct` set to `None` the runtime refuses a direct-link proposal at once and counts it
(`mesh_peer_direct_declined`).

## 10. Files and large content

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 10.1 | Small files inside their rows (at most 16 KiB; no pull is needed) | DRIVEN | `src/mesh/replicate.rs`, `src/mesh/wire/blob.rs` | `bytes_applied_at_the_receiver_equal_bytes_put_at_the_sender_for_a_64_kib_row` |
| 10.2 | The blob plane: frames, pull core, serve core, host handle (`MeshHandle::blobs`), when `WireConfig::blob` is set | DRIVEN when configured | `src/blob/`, `src/mesh/wire/blob.rs` | `node_a_published_blob_is_pulled_by_the_other_node_through_the_handle_and_a_counts_the_serve` |
| 10.3 | Inline files on the real store (at most 1 MiB): the adapter serves the blob verbs on persist's file calls | DRIVEN when configured | `src/store_port/persist/blobs.rs` | tests in `src/store_port/persist/live_blobs.rs` |
| 10.4 | Chunked files on the real store: plan and chunk list with the stored and the plaintext lengths (`Engine::file_plan`, `file_chunks`), a digest's file rows and a stream's file rows read from the store on every call (`file_blobs_of`, `file_rows_of_stream`; a restarted holder serves), lengths read without the body (`blob_len`), manifest and chunks kept by `put_file_manifest` / `put_file_chunk` | DRIVEN when configured | `src/store_port/persist/blobs/chunks.rs` | `store_port_live_files_a_restarted_adapter_serves_a_chunked_file_it_holds`, `a_chunked_file_of_several_mib_moves_between_two_real_stores_from_a_restarted_holder`, `persist_adapter_a_2_mib_file_moves_in_chunks_between_two_offering_nodes` |
| 10.5 | The holder list (`holders_of`: node keys with a `here` in force for the file's manifest or blob), "received by" (`received_by`), and a multi-holder chunk pull that takes chunks from every holder the store lists | DRIVEN when configured | `src/store_port/persist/blobs.rs`, `src/mesh/wire/blob.rs` | `store_port_live_files_the_holder_list_the_owed_list_and_received_by`, `a_chunked_file_is_pulled_from_both_holders_the_store_lists` |
| 10.6 | The owed scan on the real store (`owed_blobs` from `Engine::owed_files`) pulls files this node is missing with no host call: at most once per 30 s, store changes coalesced, once at once when a new peer links; a size bound per node (`BlobWireConfig::owed_max`; by device class a phone's is 16 MiB, otherwise none) | DRIVEN when configured | `src/mesh/wire/blob.rs` | `a_row_the_store_lists_as_owed_is_pulled_with_no_host_call`, `the_owed_scan_runs_once_per_interval_and_once_when_a_peer_links`, `an_owed_file_over_the_bound_is_not_pulled` |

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
| 12.4 | The service ladder: the host reports pressure (`set_load_pressure`), and the node holds announces and dials of strangers, pauses between feed pages, then holds bulk dials and file pulls (`service_tier`, `tier_changes`) | DRIVEN when the host reports pressure | `src/load_ladder.rs`, `src/mesh/pressure.rs`, `src/mesh/node/lifecycle.rs` | `tier_changes_are_readable_from_the_mesh_handle_with_cause` |
| 12.5 | The link layer's egress hooks (queue age, rate), read by the pacer | DRIVEN | `src/mesh/rns.rs`, `src/mesh/wire/pacer.rs` | `the_egress_hooks_set_a_rate_and_read_the_queue_age` |
| 12.6 | Relief levers read from mesh configuration | ABSENT | | |
| 12.7 | The shed levers, the reachability tracker, the runtime thread budget and the A/V back-pressure module (carried) | BUILT | `src/load_levers.rs`, `src/reachability.rs`, `src/runtime_budget.rs`, `src/transport/av_backpressure.rs` | the modules' own tests |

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
| 14.6 | An event stream of path, budget and load-tier changes (`MeshHandle::path_events`) | DRIVEN | `src/mesh/path_events.rs` | `node_a_running_call_hears_the_pacer_budget_and_emits_target_bitrate` |
| 14.7 | An announce event stream for the host | ABSENT | | |

## 15. Host API

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 15.1 | `Mesh::start` and `MeshHandle` | DRIVEN | `src/mesh/node.rs` | `node_shutdown_returns_within_its_deadline_with_links_up_and_a_send_blocked` |
| 15.2 | Language bindings (Python, Kotlin, Swift) and mobile artifacts (the server builds and publishes mobile assets, embedding edge as a Rust dependency) | ABSENT | | |
| 15.3 | Reach per peer and medium over time, as a host read (the tracker in 12.7 is not connected) | ABSENT | | |
| 15.4 | Suspend and resume as host verbs (1.17); a running call ends with a word to the others | DRIVEN | `src/mesh/node/lifecycle.rs` | `node_suspend_ends_a_running_call_with_a_backgrounded_word_and_it_stays_over` |
| 15.5 | Gauges of links and transport: `peers`, `attributed_links`, `media_links`, `shaped_links`, `direct_links`, `egress`, and `RnsLink::counters` | DRIVEN | `src/mesh/node.rs`, `src/mesh/rns.rs` | none of its own found |

## 16. Tools

| # | Feature | State | Module | Witness |
|---|---|---|---|---|
| 16.1 | The multi-container mesh harness | ABSENT | | |
| 16.2 | Six benches (calibration, receive, admission, file fetch, Reticulum loopback, instruction counts); CI does not run them | BUILT | `benches/` | |
| 16.3 | The log-citation source scan; no test or CI step runs it | BUILT | `tools/log_citations.py` | |
| 16.4 | An instruction-count gate in CI | ABSENT | | |
| 16.5 | The token list is generated from the source, and CI checks it | DRIVEN | `tools/token_list.py`, `docs/TELEMETRY_TOKENS.md` | CI step "the token list matches the source" |

## Formal models (not counted as features)

TLA+ models in the call-congestion model repository (`rules_453/`). Reported TLC-checked for the
rebuild's core: `RowCarrier`, `Replication`, `Dialer`, `LinkBringUp`, `RequestDoor`, and the
short-handle `Envelope` encoding. The run outputs were not read for this document.

---

## Known limits

Checked against the code at `f9dacc61` unless a line says "per persist" or "per the issue". Limits
carried over unchanged were checked by their names and bounds in the source.

- `may_receive` (per persist) answers yes for an ordinary key record, the seat binding and the bundle.
- Another node's route row replicates only where the store says that peer may have it (an unowned node's route, or one bound at federation scope); a node also learns a route by dialling.
- A not-yet direct answer cannot travel on the real link layer: `RnsLink` answers `DirectAnswer::NotYet` with `LinkError::Unsupported` (CIRISEdge#1061).
- Hidden groups are off by default (`WireConfig::hidden` is `None`).
- Radio interfaces build only; none is tested against hardware.
- There is no range digest, so rows already sent are named again. One pass names at most 4,096 old ids (CIRISEdge#1060).
- Replication does not keep the writer's order between rows: rows are wanted and served as a set, so rows written close together may be admitted at the receiver in another order. The store keeps a row that waits on another, and a reader orders chat by the rows' own instants.
- A row the store refuses for a peer is kept (ids only, at most 1,024 per link) and asked again whenever the store changes (a row admitted from any peer, or the host's `store_changed`), at most one pass a second, and down to one in 30 s while passes find nothing new; a refusal that answers a question asked before the latest change is asked again too. Past the bound the link walks the feed again from the start. A row the host writes straight to the store without telling edge (`store_changed`) is only seen at the next repeating pass.
- The per-class feed waits on persist; on the real store class order is kept within each page.
- Selective room-key rotation after a removal is not built: the key rotates on every removal (removals inside 2 s make one mint).
- A sealed envelope to a room's members is one envelope per member key, and the mailbox's bounds apply to each: at most 64 outstanding sends per node, 20 envelopes per minute per attributed link (4 per stranger link), at most 4 carriers per room body. A host sending to a large room must pace; room chat itself is replicated rows and is not affected.
- Between two offering nodes a call, chat, files and other bulk rows share the one unshaped media link once both ends agree `BULK` (8.8); a host must configure a request signer for the agreement, or the pair stays on the shaped link (`mesh_bulk_probe_failed`). A file pull whose bulk link drops waits while only a shaped link is left; chunks already held are kept. No test of a pull that runs across such a drop was found.
- A call or live stream in a public room is refused (`call_room_has_no_key`) by rule until CIRISConstitution#245 closes: it waits on public-room moderation and a moderator's sign-off and presence for the stream. Private-room calls are unaffected.
- A call's media link opens on standing. Where the store's `may_show_address` answers, it rules. Otherwise the running call's roster, which the host supplies, gives it at both ends: a peer on the roster is dialled and its open is kept; a peer not on it is not dialled (`mesh_media_no_standing`), and its open is held for the roster to name it (`mesh_media_open_held_roster`, woken by a roster or attendee change) and refused if the hold runs out first (`mesh_media_refused_not_on_roster`). A link no call takes is closed when idle. A shaped identity link never carries a call.
- Edge's default membership check for a call's stream bindings and its join gate (`StoreRoomMembers`, used when the host supplies no membership port) ask the store for a node's standing (`node_member`): its own seat, or an in-room owner binding to a member. The key that verifies a publisher's binding is the one the host's roster names for it.
- A provisional media link (opened before any call names its peer) needs an attributed identity link to the same peer, is held one per peer and at most 8 in all (`mesh_media_refused_no_identity_link`, `_provisional_peer`, `_provisional_full`), and is closed when idle.
- The mailbox answers a membership ask from the store: the presented room key's room (`room_of_key`), then the peer node's standing there (`node_member`). A room key with no held record, a wait or an unavailable read is answered unknown and asked again; nothing is announced to member links on a guess.
- A call toward a peer that offered shaped-only is refused by name at the caller (`call_refused_peer_shaped_only`). A peer's anonymous status is not learned.
- The anonymous tier relays when `MeshConfig::onion` is set: a `CONP` out of a shaped cell is peeled and forwarded, a bare one on an unshaped link is refused (`onion_unshaped_link`) and the link stays up. On the real store it cannot run end to end: persist answers neither the relay set (`onion_relays`) nor the exit (`onion_exit`), so anonymous mode is always refused ("The mesh is not large enough for anonymous mode yet"). The relay set is re-read every 30 s, not on a store change; a phone's charging state is fixed at start; an anonymous node's refusal of direct upgrades (`may_upgrade_direct`) is not connected.
- The tier's layer deal still applies the retired cap (others capped at twice the seat-like count per layer; `formal/onion_layers` proves that retired rule). The Constitution's rule is a per-sender bound with every relay that passes the owner filters dealt. The per-layer counts shown with the refusal are the capped deal's and may read lower than the text's. The deal and its model change together, in one release for all nodes, before the tier is first enabled.
- The tier's guard is drawn from layer one. The Constitution's rule is a sticky guard chosen by the sender from its own consented contacts that relay, kept for as long as it answers, with a serve seat only when the sender has no such contact. This also changes before the tier is first enabled.
- No binary form exists yet for mailbox deposit and fetch (`onion_mailbox_unspecified`), a body over one packet (`onion_body_too_large`), the route blob's row, or liveness evidence other than a completed shaped handshake.
- With shaping on, a frame too large for the cell plane is not sent on the shaped link (`mesh_shape_frame_too_large`).
- Shaping referral rows are not built (`mesh_shape_referral_skipped`).
- On a shaped-only link no file is pulled: a file of at most 16 KiB arrives inside its row, and a larger one ends `mesh_shape_file_too_large`. Toward an offering peer whose `BULK` agreement is still pending a pull waits; one that declined ends by name.
- The wire has no final "never on this link" answer to a want: a row a link cannot carry is answered with a `Miss`, the receiver's re-wants back off to its maximum retry, and the sender stops answering after five per link and row (`mesh_row_refused_capped`). A final form needs a wire decision.
- Two unannounced nodes that hold nothing of each other never key, by design (an unannounced node sends no plain Hello). Each end names the cause and holds the other (1.19). The hold is a derived reading of CC 5.3.3.10 step 6 and CC 5.4.6, recorded as a gap with the Constitution's authors. An announced peer silent for one bring-up (for example its hello set not encodable yet) is held too, and is dialled again on its next announce after the delay. Whether the dialled end may close at once rather than at the deadline is a recorded gap; it closes at the deadline.
- The dial policy's and stranger admission's own wake times are not served by their drivers; both are ticked (every 100 ms and 250 ms), so a timer there fires up to one tick late.
- A call's epoch key reaches edge's room-key store only when the host installs the grant (`RoomsWire::install_room_grant`); edge parses no row, so it does not see a grant row land. A host installs grants as it reads them from the store's admission feed.
- The replication want timeout is 20 s on an unshaped link. On a shaped link it grows with the link's agreed rate (the base plus the time the rate needs for the rows in flight at an assumed 4,096 bytes each, at most 120 s), because a row in cells takes longer than a plain one. A Have does not carry a row's size, so one large row (up to 64 KiB) on the slowest shaped class can still outlast the timeout and be served twice; a row that comes late is taken (`mesh_row_late_accepted`), and a second copy is counted `mesh_row_duplicate` and not applied. A radio interface is not rate-aware yet.
- On the real store the blob verbs serve inline files (a file row with a digest, at most 1 MiB) and chunked files: plan, serve check, get, adopt, plain read of a public file, assembly in parts (inline only), the holder list, the owed list and "received by". A holder list is read only once the file's manifest is held here (a receipt names a digest, not the file row): before that the pull asks the linked peers the row's audience allows. A pull moves to another holder when one misses a chunk, and asks another holder too at a want's first silence (CIRISEdge#1072). A file this node dropped (its own `none` in force) is not on the owed list. A puller keeps what it wants within a window of the pieces its inbox can queue; on a link whose pieces are small one chunk is larger than that window, so a slow receiver can still shed, and the pieces past a hole are kept and the hole asked for once the stream ends. Backpressure from the blob inbox into the RNS Channel on the bulk link is not built. The owed list, the holder list and a digest's file rows are reads persist marks slow (they scan the file rows). A private file is never opened by the store: a plain read of one is refused (`blob_sealed_not_plain`). A withdrawn file's bytes are cut by the store when the author's withdraw is admitted. The bytes of a finished blob are parked by the store itself (64 MiB in all, at most 1 MiB each, ten minutes, in memory) and kept when a file row naming their digest is admitted through either put; a full park is a wait (`blob_park_full`). A statement the store holds on a key answers `waits_on_key_covering_record` or `waits_on_key_proof` to `held_reason`.
- Edge is pinned to persist 63.1 by an untagged rev (`36b5bc72`), so this base cannot be released as it is. CIRISVerify is `v24.1.0` (tag). CIRISKernel 0.7.2 comes through persist, and edge reaches the kernel only through persist.
- A file pull can wait 120 s on a member that does not have the file and then end (`sender_no_receipt`), though another member could serve it (CIRISEdge#1153). Automatic pulls cannot be paused while the node runs, only bounded in size at start (CIRISEdge#1154); the 16 MiB bound of a phone applies only when the host states the device class (the shaping policy's, or `BlobWireConfig::device_class`). Edge reads no free disk space.
- What edge writes to disk, and its limits (CIRISEdge#1154, CIRISEdge#1157). **No total limit:** rows and file bytes put into persist's store (`src/store_port/persist.rs`, `src/store_port/persist/blobs.rs`). A stranger's hello is stored before the stranger is attributed (`src/mesh/peer.rs`, `StoreQuery::Apply`): at most 32 rows and 256 KiB each, at most 256 handshakes in 10 s for the node and 16 for one new key (`src/mesh/admit.rs`), but no limit over time. Persist's statement door at this rev has no quota or expiry for key and route rows either. The room state file (`SealedKv`) keeps every past room key until the host sets an archive window (`RoomsWire::set_archive_window`, kept in memory, so it must be set again after a restart); with `rooms-mls` it also keeps one small mark for each Welcome used and each vouch row, never deleted. **Limited:** the transport's `reticulum_storage` folder (50,000 known destinations, 100,000 packet hashes; its ratchet files expire after 30 days but have no count limit) and a few small key files. **Not on disk:** the mailbox (16 MiB), parked files (64 MiB, ten minutes). Logs go out as `tracing` events; the host decides where they are kept and how large they grow.
- Direct links need a facilitator named by the host; without one nothing is proposed. A contact accepted on a person's second device does not go direct, and sharing a room is not enough in practice because no node writes the route row it needs, both per the issue (CIRISEdge#1149).
- A pinned seat does not start after a counted canonical re-bind (CIRISEdge#1043), and an unowned node that is announced is not held to the pairing plane (CIRISEdge#1051).
- Port mapping asks for the TCP server ports and the facilitator's ports only. The socket a direct link is punched from is not mapped, so a phone that serves neither maps nothing.
- A sealed envelope to a person goes to one link: the most recently attributed one that answers for the recipient (`mesh_mail_recipient_two_links`). The person's other devices do not get a copy.
- A room-body envelope, which a ring uses, ends `NoRoute` at once when no peer or carrier is linked; it does not wait (CIRISEdge#1150).
- A node holds one call at a time (`call_already_in_a_call`). Nodes in different calls of one room can still bring up a media link to each other, which then cycles, per the issue (CIRISEdge#1148).
- The required-set rule covers the key plane only (4.14). A contact's new device reaches a person's node with the first row it signs or by a person fetch, not by itself (CIRISEdge#1134). A peer on an older release still sends rows this node does not need; each crosses the link once per session and is not kept.
- MLS drives a room's chat group only; a call's keys do not come from it. One suite is built (0x004D). Seats are not kept over a restart: the host supplies them again. A group keeps the trees of its newest 1,024 Commits; past that a long-lived reader's own head reads as not standing (CIRISEdge#1075).
- The genesis seats' addresses are read once, before the link layer is built. A changed address is read only at the next start.
- The load ladder follows the host's report only; the node's own load signals are not connected.
- A suspended node ends its running call, and a resume does not rejoin it.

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
replication wire, and every compatibility path.
</content>
</invoke>
