# Calls on the new link layer (47.0 day one): design

**Revision 2.** Item (i) is ruled by the specification's authors, and this revision designs to it.
- No MLS anywhere in a call.
- The stream DEK comes from the room's granted key through `rooms::stream_dek`.
- The member check is a store-port verb.
- The host names the current key.
- The binding bytes do not change.
- Everything else (binding, trailer, chunks, the **double seal**, the relay's check, pacing) stays as the old code ships it.

What this revision changed:
- **P3 and the form byte are withdrawn.** The outer hop AEAD stays, and the chunk is byte-identical to the old one.
- C.2 is rewritten.
- A.3 lists every MLS tie being deleted.
- The A4 and budget figures are corrected to 245 B.
- The call handle gains reach, `end` and the ruled events.

The superseded revision 1 is kept beside this file as `calls_design.r1.md`.

Read-only design. Nothing edited, built or committed. Three supporting digests sit beside this file
and carry the full citations it summarises:
- `EDGE_47_CALLS_INV.md`: section A in detail, with every exact construction and its line ranges.
- `EDGE_47_CALLS_LINK.md`: section B in detail, with leviculum citations, the arithmetic and the test network.
- `EDGE_47_CALLS_DOCS.md`: the documents, the formal models' checked status, and the bc1aaefa controller against its models.

I re-checked the load-bearing claims against the code myself; each row below says where.

Short names used throughout:
- `OLD` = `git show 138f5afa:` in /home/emoore/CIRISEdge-saf.
- `NEW` = `git show s47/peer:`.
- `LEV` = `~/.cargo/git/checkouts/leviculum-151b2aae733ae767/1af9a23`, the only checkout carrying `0.34.0+ciris.5`.
- `FSD` = /home/emoore/CIRISEdge-453/FSD.
- `CM` = /home/emoore/CIRISEdge-callmodel/docs/design/call_congestion.

---

## 0. The design in twelve lines

1. **Placement.** Calls live in a new top-level `src/call/`, a client of `mesh`. `mesh` never imports `call`. `mesh` gains three things for it:
   - a datagram path, from the link layer up through `peer.rs`;
   - one opaque reliable frame, `Frame::Call`;
   - the node-wide budget and pacer, in `mesh::budget` and `mesh::pace`.
2. **One link per peer.** Media rides the existing attributed link to each peer:
   - chunks go on the seal's Datagram lane, through leviculum's unordered link datagrams;
   - bindings, subscriptions, offers and stamps go whole and reliable on the Channel, in `Frame::Call`.
   There is no per-call address, no A/V leg, and no dial race of its own.
3. **Direct links are free.** When leviculum moves the link onto a punched path (RETURN_DESIGN Group 3), media moves with it. The call reacts to `PathChanged` and an MTU drop and nothing else.
4. **The wire is the old wire** (ruled: "everything else stays as the old code ships it"):
   - the 52-byte header;
   - the inner AEAD under the stream DEK, using the STREAM nonce `av_inner_nonce`, which the old code already named as owed and the pinned verify exports;
   - the outer hop AEAD;
   - the 72-byte trailer on every chunk;
   - the link seal on top.
   Only the capability bits are deleted. P1, P2 and P3 are not day one (F.2).
5. **Pure cores, thin drivers.** Every piece is a sans-I/O core (events in, actions out, `now_ms` passed in, every table bounded) except one async driver per call and the node's pacer task.
6. **Keys and membership are ports:**
   - `CallKeys` is a thin view of `rooms::stream_dek` and `rooms::holds`;
   - the host names the current key;
   - membership is the store-port verb `room_member` (C.2), asked once per binding off the chunk path and cached.
   The receive path never waits on the store or the host for a chunk.
7. **The relay tree ships on day one:**
   - it is the lifted ALM controller, capacity-first;
   - full mesh is its own degenerate case, so there is no separate mode;
   - the field data shows that a star with a capped publisher fails.
8. **Day one does not need direct links.** Media through the seat on a forwarded link is the floor. The punched path arrives with Group 3 at no call cost.
9. **Retired:** keep/recording, the codecs, the fountain, replace-stream and P1 (the short handle). Each is in the after-day-one order of section D.

---

## A. Inventory of the old call stack (138f5afa)

Line counts are `wc -l` at OLD. Tie counts were made with `grep -c`. Full detail, with every test name and every exact layout, is in `EDGE_47_CALLS_INV.md` §A.1–A.3.

### A.1 The two stacks

There were two A/V stacks (FSD/TRANSPORT_INVENTORY.md:51-53, checked against the `use` lines at OLD src/transport/av_call.rs:98-122):

- **The live stack.**
  - `Call` is av_call.rs plus av_call/{alm, frame, legs, rxmove}.rs.
  - It runs the ALM controller (`realtime_av_alm/controller/*`).
  - It sits on realtime_av.rs (chunk and seals), realtime_av_dispatcher.rs, realtime_av_runtime.rs and av_chunk_auth.rs.
- **The older stack.** av_spine, realtime_av_relay, av_leg_choice, and from realtime_av_alm: heal, join, capacity, capacity_estimator, delivered, transit_gate and sim.
  - It is reached only from tests, pyo3, and `OLD reticulum.rs:7758 / :9250`.

The older leaves are slated for deletion in writing:
- FSD/TRANSPORT_PRIMITIVES.md §5.2 ("To delete before modelling");
- FSD/EDGE_47_CLEAN_MESH.md:73 and :183 (task D, "the older call stack's leaves");
- FSD/EDGE_47_FEATURE_LEDGER.md:342 (`PeerBackoff`), :347 (fountain and Opus PLC) and :348 (the leaves, RETIRED).

Several pieces have **no production caller**:
- join.rs (it says so itself, :3-7);
- delivered.rs;
- heal.rs (sim only);
- sim.rs (cfg(test));
- capacity_estimator.rs (one counters site);
- `PeerBackoff`;
- the codecs and the fountain;
- `direct_leg_stalled` and `fall_back_from_direct` (TRANSPORT_INVENTORY.md:57).

### A.2 Table

Model column: CC = CallCongestion.tla; the rest are in `CM/rules_453/`. "Checked" means TLC results exist (see `EDGE_47_CALLS_DOCS.md` §d).

| Old file | Lines | What it does | Witnesses | Model | Verdict |
|---|---|---|---|---|---|
| transport/av_call.rs | 7571 | The host API (`Call::join/publish/frames/events`) and the whole async driver. Holds the legs, hello, bindings, the C3 send ladder, the reorder window (:1387-1609), uplink backlog, stamp, STALE, the dial race (:4900-4990) and the call row (:1122-1335). | av_call_805 (15 tests), alm_mesh_stage2 (48), av_call_nat_805 (13), av_call_record_805 (6) | LinkPath (dial race), UplinkBacklog, RoomStamps, StaleAtSender, AgeFloor, SendClock, Receive | **REBUILD.** A core/IO monolith. Ties: 14 persist (attendance fold), serde_json (call row :1262), MLS `CohortGroup`, cap bits, per-call addresses. Lift the pure pieces: `call_stream_id` (:1347-1357), `ReorderWindow` (:1387-1609), `is_stale_end_to_end` (:159), `MEDIA_STALE_BUDGET` 800 ms (:146), the KeyframeWanted pacing (:4482-4495). The call-row code goes to the host and the store. |
| av_call/alm.rs | 6196 | `AlmState`: the per-call ALM state. Synchronous, `now_ms` passed in, seeded SplitMix64. Covers offers, subscriptions, forwarding, relay hold (:856-894, verified), SendClock and UplinkDrain. | all of alm_mesh_stage2 | Tree, ShedLiveness, ShedMovers, RoomStamps, RoomBuilt, StaleAtSender, AgeFloor, RelayAdvert, OfferAsLife, Liveness, CC | **LIFT WITH CUTS.** Cut 51 cap-bit sites, the legacy pre-C3 relay (7 sites), `CANONICAL_AV_FALLBACK` and the serve seat (:567, :1912), and peers keyed by string key id (key by member index instead). |
| av_call/frame.rs | 678 | Fragments a video frame into chunks: an 8 B marker `frag_index u16, frag_count u16, frame_seq u32` (:36), at most 4096 fragments and 1 MiB. | frame_tests.rs; `framed_video_arrives_whole_and_audio_unmarked`, `a_keyframe_reaches_a_loaded_receiver_whole` | EnvelopeCost | **LIFT AS IS.** Make framing=1 the only mode for video. |
| av_call/legs.rs | 651 | Per-leg telemetry rows. | `every_leg_reports_its_path_and_mdu` | none | **LIFT WITH CUTS:** per-peer counters instead of legs. |
| av_call/rxmove.rs | 330 | ReceiverMoves RM1-RM7 and `LatencyFloor`. Pure. | `a_capped_publishers_children_move_themselves_and_come_back`, `a_receiver_whose_own_downlink_is_slow_does_not_move` | AgeFloor, ShedMovers | **LIFT AS IS.** |
| av_chunk_auth.rs (+ tests 1516) | 2133 | Per-(stream, epoch) Ed25519 `ChunkSigner` (:682); hybrid `StreamKeyBinding` v1/v2; `CSKB` parts; `BindingAssembler`; `ChunkAuth` (:1721, :2064); `BacklogStamp` (:761-860). | KATs; `a_member_cannot_forge_another_members_stream_through_a_relay` | Envelope, EnvelopeCost, Liveness, RoomStamps | **LIFT WITH CUTS.** The cryptography is kept exactly. Cut: the persist directory verify (:1387-1416), replaced by the roster's key; the MLS member check, replaced by the roster; v1 and its dual send; CSKB parts and the assembler, since the Channel now carries whole messages. |
| av_call_key.rs | 270 | Stream DEK = HKDF(MLS exporter seed, `"ciris-stream-dek/v1"`, …) (:104-143). | own KAT | none | **RETIRE** (MLS). Superseded by `rooms::stream_dek` (ruled), which `CallKeys` wraps. |
| av_keep.rs (+ tests) | 620 | Keep/recording: a DEK per (stream, epoch) registered with persist. | `budget_keep_refused_and_no_key_door` | none | **RETIRE for day one, REBUILD later** as host-written opaque rows. Ties: 4 persist, 3 MLS. |
| av_attribution.rs | 575 | Per-frame attribution verdicts kept off the event loop. | `a_hello_before_attribution_waits_and_the_leg_comes_up_first_time` | Receive | **RETIRE.** Superseded by `mesh::peer`, which hands up only attributed links. The properties carry into C.7. |
| av_sink.rs | 1054 | Routes link data and datagrams to the A/V plane, with a strict order filter (:506-540) that drops every reordered datagram. | av_spine_live_node_805 | none | **REBUILD** as the datagram path of `peer.rs` (B.4). The strict filter is retired. |
| av_backpressure.rs | 576 | `CongestionRegistry` from leviculum `PeerCongested`, plus `PeerBackoff`. | none | Pacer (SendRefused) | **LIFT WITH CUTS** (it survives on work/47.0). Delete `PeerBackoff`. |
| av_leg_choice.rs | 441 | The subscriber picks the direct or the relay leg. | `a_subscriber_moves_between_relay_and_direct_legs_and_back` | none | **RETIRE.** Superseded by Group 3: the same link moves. |
| av_spine.rs (+ tests) | 1300 | The older one-call runtime. | realtime_av_spine_e2e | none | **RETIRE** (TP §5.2). |
| av_transit_handshake.rs | 518 | The old hybrid transit KEX. | `the_transit_kex_refuses_a_false_claim_…` | none | **RETIRE.** Superseded by `mesh::handshake` and `mesh::seal`. |
| av_addressing.rs | 172 | Per-call scoped address from the MLS group. | none | LinkPath | **RETIRE.** One link per peer. |
| alm_link.rs | 243 | The transport telemetry ALM reads (lv#35/#94/#91). | indirect | Estimate, SendClock | **LIFT WITH CUTS** into the `LinkLayer` egress reading (B.3). Timed-frame expiries are retired. |
| egress_budget.rs | 636; 835 at bc1aaefa | The node rate R. bc1aaefa adds a cut to 0.95 × delivered and a 1.1× probe. A token bucket with class order and a bulk floor. `BudgetCore` is pure. | in-file tests; `a_two_person_call_under_a_capped_uplink_engages_stale_and_the_budget`, `six_members_hear_a_publisher_whose_whole_uplink_is_capped` | EstimateRate (checked: `pick` passes), PacerBucket (checked: only `spec` passes), Estimate, Classes | **LIFT WITH CUTS.** Take bc1aaefa's `BudgetCore`. Cut the tokio `task_local!` class (:136-167) and use an explicit class argument. It must sit behind the pacer's class queues (C.6). bc1aaefa is "not yet compiled" (its commit message). |
| realtime_av.rs | 2101 | `SealedAvChunk`, the 52 B header (:330-420); inner and outer AEAD; codec ids (:181-208); `ReceiverLayerPolicy`; `RealtimeFanout`. | relay_multi_tier_inner_byte_identity | Envelope, EnvelopeCost | **LIFT WITH CUTS.** Keep the header, codec/layer, inner seal, **outer hop seal** (`seal_av_outer`/`open_av_outer` :740-762, nonce `av_chunk::outer_nonce(link_id, link_seq)`) and `ReceiverLayerPolicy`. Delete `RealtimeFanout`. Switch the inner nonce to STREAM (:502-506 records it as owed). |
| realtime_av_dispatcher.rs | 2052 | Async fan-out over old traits, the per-link outer key, and trial-opening `link_seq` (:252-260, :400-440 `HopGap`, `open_at_first_counter`). | realtime_av_dispatcher_e2e | none | **REBUILD** as the call driver's forward over `MediaPort`. **LIFT AS IS** `HopGap`, `hop_counter_candidates` and `open_at_first_counter`: the hop counter belongs to the double seal, which stays. |
| realtime_av_runtime.rs | 2405 | `LeviculumAvSender` (:1595-1900): `try_send_unordered_as`, the timed-Channel fallback, `MediaTtl`. | `a_lost_datagram_is_never_resent_and_the_hop_resyncs_past_it` | Pacer | **REBUILD** into `rns.rs` (B.3). The fallback is retired: it existed only for older peers. |
| realtime_av_relay.rs | 1503 | The older SFU `RelayNode`. | relay_multi_tier_inner_byte_identity | none | **RETIRE.** Superseded by ALM forwarding. |
| realtime_av_mls.rs | 2403 | openmls X-Wing wrapper (111 MLS refs). | spine e2e | none | **RETIRE** (A.3). No MLS in a call (ruled). |
| realtime_av_session.rs | 1865 | `AvSession` per-stream MLS rekey. | spine e2e | none | **RETIRE.** |
| controller/mod.rs | 597 | Config (hysteresis 0.20, dwell 10 s, failover 2 s, join jitter 1 s), `hash_rank`, `ControlMsg`. | closed_loop_sim | Tree | **LIFT AS IS** (3 cap mentions to strip). |
| controller/admission.rs | 2552 | C2: usable = min(commit·advertised, measured) − committed − reserve; admit, refuse, shed by hash rank. | `c3_admits_and_a_closed_relay_refuses_by_name`, `a_capped_publisher_sheds_to_one_child_and_the_rest_are_relayed` | Tree, ShedMovers | **LIFT AS IS.** Drop the canonical 5 % class: serve seats never relay (`a_serve_seat_in_the_room_never_relays`). |
| controller/selector.rs | 2896 | C4: parent selector, warm standby, randomised join, failover, offer-as-life (:1342-1440). | `a_closed_primary_link_fails_over_on_a_live_call`, `a_relay_that_turns_off_hands_its_children_to_another_relay` | OfferAsLife, RelayAdvert, ShedLiveness (checked), RoomBuilt, Tree | **LIFT AS IS** (one `direct_path` reference to cut). |
| controller/path_meter.rs | 916 | C1: `PathMeter` (rate, loss, burst, latency, jitter, RTT) and `EgressMeter`. | `a_layered_standby_is_not_read_as_lossy…`, `a_primary_dropping_base_is_read_as_lossy…` | Estimate, Feedback | **LIFT AS IS.** |
| controller/peer_state.rs | 220 | C6: Available, Degraded, Suspected, Down. | unit | Liveness, ShedLiveness | **LIFT AS IS.** |
| controller/decision_log.rs | 228 | C7: a SHA-256 fold of decisions. | unit | none | **LIFT AS IS.** |
| controller/wire.rs | 791 | The CALM frame: CAPS, SUBSCRIBE, UNSUBSCRIBE, ADMIT, REFUSE, SHED, OFFER, STAMP (:9-27). | unit | none | **REBUILD** as the fixed binary `call::wire` (C.3). CAPS and all 7 cap bits (:82-111) are deleted. RELAY becomes an OFFER flag. LAYER_REQUEST becomes a SUBSCRIBE field. Key ids in OFFER become 16 B hashes. |
| closed_loop_sim.rs | 3150 | Closed-loop room sim grading LS1-5. | itself | CC | **LIFT WITH CUTS** as a test harness (26 cap mentions). |
| realtime_av_alm/{sim, heal, join, capacity, capacity_estimator, delivered, transit_gate} | 1953 / 654 / 831 / 1116 / 1029 / 1421 / 588 | The older primitives. | own unit tests | none | **RETIRE** (TP §5.2). Superseded by C2 + C4 and by EstimateRate/PacerBucket. |
| realtime_av_codec/{av1, opus_voice, fountain} | 728 / 676 / 1202 | Codec adapters and RaptorQ. | unit | none | **RETIRE from the core.** The host encodes. The fountain is off the call path (ledger :347). |
| media_path.rs | 1879 | Failed/restored media-path events and the NAT cause decider (4 serde_json). | `a_failed_media_path_says_why_once_and_is_restored` | none | **LIFT WITH CUTS:** the pure decider becomes the typed `CallEvent::PathChanged`. |
| direct_path.rs | 2249 | #805 item 8 direct proposals for call members. | direct_links_805 (42), av_call_nat_805 | DirectStanding, PunchTrust | **RETIRE from calls.** Superseded by Group 3 (`mesh::direct`). |
| relay_tier.rs | 439 | Roster relays in leviculum's relay table. | relay_roster_752 | none | Not a call module; it belongs to RETURN_DESIGN. |
| telemetry/call_legs.rs | 416 | OTLP per-leg series. | unit | none | **LIFT WITH CUTS** (it survives per ledger :340). |
| wire_bytes.rs | 33516 B | No frame layouts. It only classifies the tags CHLO, CSKB and CALM (:387-418). | — | — | Re-point it at `call::wire` tags. |

Inside `OLD reticulum.rs`, the call-relevant sites:
- `open_av_link*` and `accept_av_arrival` (:6183-6858): **RETIRE**.
- `wait_egress` (:8871-8899; bulk at wire = bytes + bytes/7 + 64): its job moves to `mesh::pace`.
- `follow_egress_budget` (:8807-8832; `set_egress_rate`, `set_egress_floor`, `set_egress_media_age_bound`) and `egress_own_queue_age_ms` (:8843): **LIFT** into `rns.rs` behind the reading API (B.3).
- **The pacer and class queues inside the old transport are leviculum-std's** (`egress.rs`, `EgressClass`, `MediaKind`). Edge has no `Pacer` or `ClassQueue` type in OLD src (I grepped). Edge's "pacer" was the budget's token bucket.
- **The relay hold** is alm.rs:856-894, `hold = uplink_stall || (relay_hold && budget_in_force)`, then shed (verified). It is modelled by Tree.tla and ShedLiveness.tla. `Hold.tla` is the mailbox, not this hold.

**Retired witnesses** (older peers or retired machinery):
- `a_member_on_an_older_build_gets_its_media_on_the_channel`
- `the_datagram_lever_off_keeps_new_legs_on_the_channel`
- `a_v1_peer_behind_a_v2_relay_still_binds_and_hears`
- `a_v44_publisher_behind_a_relay_plays_audio_and_its_video_is_held_then_dropped`
- `a_reannounce_is_spread_over_its_parts`: parts are gone.
- `the_transit_kex_refuses_…`
- realtime_av_spine_e2e and realtime_av_dispatcher_e2e.
- relay_multi_tier_inner_byte_identity, except the intent "a relay never holds the stream key", which is kept in C.7.
- av_call_record_805's 6 tests: they move to the host and store, since edge does not parse the row.

### A.3 MLS ties in the call stack: deleted, not ported (ruled)

Counts are `grep -cE 'openmls|realtime_av_mls|CohortGroup|cohort_group|exporter|ScopeLifecycle|group_epoch'` at OLD.

| Site | MLS refs | What it was | Replaced by |
|---|---|---|---|
| transport/realtime_av_mls.rs | 111 | openmls 0.8.1 X-Wing wrapper (`Member`, KeyPackage, commits) | nothing; deleted |
| transport/realtime_av_session.rs | 94 | `AvSession`, the older shape's per-stream MLS group and epoch rekey | nothing; deleted |
| transport/av_call_key.rs | 19 | stream DEK from the room group's MLS exporter (:3-36, :104-143) | `rooms::stream_dek(&KeyName, &StreamId)` |
| transport/av_call.rs | 11 | `use crate::mls::CohortGroup` (:99) and `ScopeLifecycle` (:100); `room_group: CohortGroup` in the start args and state (:1306, :1315, :1617, :1812-1814); `call_group_id` (:1363, :2636); epoch rolls on the room group's epoch (:3907, :3969, :4622); the module doc (:10) | `CallStart.key` and `Call::set_key` from the host; `CallId` from the host |
| transport/av_call/tests.rs | 10 | MLS fixtures | `FixedKeys` + an in-memory `room_member` |
| transport/av_chunk_auth.rs | 1 call (+ doc :6-43) | "publisher is a member of the room's MLS group" | store-port `room_member` (C.2); the token `av_binding_publisher_not_member` stays |
| transport/realtime_av_runtime.rs | 8 | `realtime_av_mls::Member` (:108); `joiner_key_package` (:581); the epoch-DEK test (:2188) | deleted |
| transport/av_spine.rs (+tests) | 10 + 4 | the older runtime over `AvSession` | deleted with the leaves |
| transport/av_keep.rs (+tests) | 3 + 1 | keep DEK under the MLS epoch | deleted (keep is later; it will use `rooms::stream_dek`) |
| av_addressing.rs | 6 | per-call address from the `AvSession` group | deleted (one link per peer) |
| mls/{cohort_group, boot, scope_state, welcome_wrap, crypto_panic, mod}.rs; cohort_addressing.rs | 425 / 13 / 8 / 2 / 39 / 10; 26 | the room MLS group itself | outside the call stack; already gone in 47 (CLEAN_MESH §5.1a "no MLS anywhere on day one") |

Witnesses that read MLS go with it: `realtime_av_spine_e2e` and the `publisher_create_wires_mls_epoch_dek` unit test. Their intent is kept as K4's derivation and roll tests.

---

## B. The link layer gap

Full text is in `EDGE_47_CALLS_LINK.md`. I verified these against the code: `LEV leviculum-std/src/driver/stream/datagram.rs:44-71`, `LEV leviculum-core/src/node/event.rs:731`, `LEV leviculum-core/src/link/datagram.rs:39` (`REPLAY_WINDOW = 64`), `NEW src/mesh/link.rs:104-137`, `NEW src/mesh/rns.rs:513-516`, and `NEW src/mesh/seal.rs:20-27, 215-262`.

### B.1 How the old code sent and received media

- **Send.**
  - OLD realtime_av_runtime.rs:1826-1900 checks `link_datagram_message_limit` (OLD reticulum.rs:691-694, which is `link_datagram_mdu − SEAL_OVERHEAD`).
  - It seals on `link_seal::Lane::Datagram` (:1846).
  - It sends with `node.link_handle(id).try_send_unordered_as(&sealed, MediaKind::{Audio|Video})` (:1871).
  - `Busy` or `PacingDelay` becomes Congested (the frame is not numbered); `TooLarge` becomes ChunkTooLarge.
  - One chunk is one datagram. There is no fragmenting.
- **Receive.**
  - `NodeEvent::LinkDatagramReceived` goes to `route_datagram` (OLD reticulum.rs:18385, dispatched at :20652).
  - It opens the seal on Lane::Datagram and refuses links that are not A/V legs.
  - It applies the strict order filter `av_sink.order_datagram` (av_sink.rs:506-540), which drops every reordered datagram because the outer hop counter was spent.
- **Leviculum underneath.**
  - `NodeCore::send_unordered` (`LEV leviculum-core/src/node/datagram.rs:55-96`) sends a link DATA packet with `PacketContext::Datagram`.
  - Its plaintext is `[seq u32_be][payload]`. It is sent once, with no proof and no retransmit.
  - The receiver keeps a 64-wide window.
  - Do not use `send_packet_on_link`: it draws a proof per packet.
- **The MTU, verified.** link MDU = floor((MTU − 1 − 19 − 48) / 16) × 16 − 1.
  - At MTU 500: link MDU 431, datagram MDU 427.
  - Old seal 25 B, so 402 plaintext, and 402 − 156 = **246 B frame budget**. The old notes were right for the old seal.
  - The new seal is `0x02 | phase | counter u64 | tag 16`, **26 B** (`cirisverify transit.rs:1455-1459`). It gives 401 B plaintext.

| Plaintext layout | Frame budget at MTU 500 | At MTU 1400 (direct) |
|---|---|---|
| The old (and day-one) layout: 52 + 16 + 16 + 72 = 156 B overhead | **245 B** | 1141 B |

### B.2 What the new tree lacks

- `LinkLayer` (`NEW link.rs:104-137`) has `dial`, `send` (whole message, reliable), `close`, `part_size`, `announce`, `own_destination` and `take_events`. It has no datagram.
- `rns.rs` maps only `MessageReceived | LinkDataReceived` (:513-516). `LinkDatagramReceived` falls into `_ => {}` and is dropped silently.
- `rns.rs` has one awaited event channel (`emit`, :454), so media would backpressure rows.
- `peer.rs`: the seal lives in the pure `LinkSession`, which seals Channel only (:539-559). The link task awaits store answers inline. A full inbound queue closes the link. That is right for rows and wrong for media.

### B.3 Additions

**`mesh::link`.** The defaults keep `mem` and existing layers compiling.

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram { pub link: LinkHandle, pub seq: u32, pub bytes: Vec<u8> }

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DatagramError {
    #[error("link_datagram_congested")] Congested,            // nothing numbered; drop the unit
    #[error("link_datagram_too_large")] TooLarge { max: usize },
    #[error("link_datagram_closed")]    Closed,
    #[error("link_datagram_unsupported")] Unsupported,
}

pub trait LinkLayer {   // additions
    /// Largest `try_send_datagram` payload on `link` now; only ever falls over a link's life.
    fn datagram_mtu(&self, link: LinkHandle) -> Option<usize> { None }
    /// One unordered, unreliable datagram. Sync, never waits. Returns the layer's sequence.
    fn try_send_datagram(&self, link: LinkHandle, bytes: &[u8]) -> Result<u32, DatagramError> { Err(DatagramError::Unsupported) }
    /// The datagram stream, separate from `take_events`. Taken once.
    fn take_datagrams(&self) -> Option<mpsc::Receiver<Datagram>> { None }
    /// Egress reading for the budget (Estimate.tla: aged from hand-off, all traffic):
    /// the age of the oldest own unit queued at the layer, node-wide. Lifted from OLD reticulum.rs:8843.
    fn egress_age_ms(&self) -> Option<u64> { None }
    /// The budget's levers into the layer's scheduler (OLD reticulum.rs:8807-8832).
    fn set_egress(&self, rate_bps: Option<u64>, floor_bps: u64, media_age_bound_ms: u64) {}
}
```

The last two are shared with the egress-budget work in flight. Name them once, there.

**`mesh::rns`:**
- A node-wide `dgram_tx`, `RNS_DATAGRAM_QUEUE = 1024`.
- `LinkDatagramReceived` looks up `by_id`, never `ensure`; an unknown link drops and counts `link_datagram_unknown_link`.
- It refreshes `rec.last`, so a media-only link is never idle-reaped. This gives Group 3's "reaper exemption under a call" for free.
- It hands on with `try_send`; on a full queue it drops and counts `link_datagram_shed`.
- `try_send_datagram` calls `link_handle(&id).try_send_unordered(bytes)`, **untagged** (rule R1 below).
  - `Busy` or `PacingDelay` becomes `Congested`.
  - `TooLarge` becomes `TooLarge { max: link_datagram_mdu }`.
  - `NotRunning`, `NoLink` and `LinkFailed` become `Closed`.
- `datagram_mtu` is `link_datagram_mdu`.
- Datagrams never enter the fragment reassembler.

**`mesh::peer`.** Datagrams bypass the ordered frame channel and the link task.
- `type SharedSeal = Arc<std::sync::Mutex<LinkSeal>>`. Seal, open and rekey are sync and short, and are never held across an await. `FrameOpener` is one upstream object across lanes, so the seal cannot be split per lane.
- `LinkUp` gains:
  - `pub media: MediaPort`
  - `pub media_in: mpsc::Receiver<MediaIn>`, holding `MEDIA_IN_CAPACITY = 256`, which drops when full and never closes the link.

```rust
#[derive(Clone)]
pub struct MediaPort { /* link, Arc<dyn LinkLayer>, SharedSeal, gate: Arc<AtomicU8>, stats */ }
impl MediaPort {
    /// `datagram_mtu − SEAL_OVERHEAD` (401 at MTU 500); None when closed.
    pub fn max_plaintext(&self) -> Option<usize>;
    /// Seal on Lane::Datagram and hand to the layer, BOTH under the seal lock. Never waits.
    pub fn try_send(&self, plaintext: &[u8]) -> Result<u32, MediaSendError>;
}
pub struct MediaIn { pub link_seq: u32, pub bytes: Vec<u8> }
pub enum MediaSendError { NotReady, Congested, TooLarge { max: usize }, Closed, Seal(SealError) }
```

- `run_links_with` selects over `events` and `take_datagrams()`. It opens under the seal lock on the event loop, which never awaits the store.
  - `Ok` goes to `media_in.try_send` (counted `mesh_media_in_shed` when full).
  - `Replayed` and `StalePhase` are counted.
  - An error with `closes_link()` set closes the link, per the upstream rule.

**The rules.** Each is a witness test.

| Rule | Statement | Why |
|---|---|---|
| R1 | Numbering order is wire order. | Seal and send run under one lock, and datagrams go to leviculum untagged so its egress scheduler keeps them FIFO. Audio-before-video priority happens in edge's pacer before sealing. With `_as(kind)` tagging, one audio packet could jump a video queue up to 800 ms deep (≈122 sequences at 153 pkt/s). That is past leviculum's 64, and the whole queue would be dropped as late. |
| R2 | Overload on the media lane never closes a link. | |
| R3 | The media gate opens only once the link is attributed and no promotion is in flight. | Otherwise a responder's phase-1 datagram can overtake its own Channel promotion. The initiator then gets `PhaseBeforePromotion` and closes the link. |
| R4 | Every chunk is cut at the fixed base budget (245 B of media), never at the current link's MTU. | A relay forwards unchanged onto any link, and a direct move only ever lowers the MTU (1400, then probes at 1280 and 1232; `LEV direct_link/wire.rs:1025`). A link whose `max_plaintext() < 401` cannot carry the call and is refused by name. |
| R5 | No fallback, no capability bit, no lever. | |

### B.4 Is a 128 window enough?

There are two windows in series: leviculum's 64 (this one binds) and the seal's 128 (upstream's, fixed by the known answers, `NEW seal.rs:23-27`). Under R1 they advance together.

Packet rates at a 245 B frame budget:

| Stream | Packets/s |
|---|---|
| Audio, 40 ms framing | 25 per stream |
| Video 300 kbit/s | 153 |
| Video 1 Mbit/s | 510 |
| Video 2.5 Mbit/s | 1276 |
| A relay link to one child carrying 6 × 300 kbit/s | 918 |

The reorder a window of W tolerates at rate r is T = W / r:
- at 64: 418 ms, 125 ms, 50 ms, 70 ms for the four video and relay rates above;
- at 128: double those.

Where reorder comes from:
- **Jitter on one FIFO path does not reorder.** TCP to the seat never reorders.
- **A path move does,** once per move, at a depth of about r × Δ (Δ ≈ 100 ms). The excess past the window is late-dropped, which looks like a short loss burst.
- **Loss** never causes a false refusal: the window moves only on frames that opened.

**With the double seal kept, the binding filter is the old strict order filter, not a window.**
- The outer hop seal's `link_seq` is implicit. The receiver opens at the first counter candidate that authenticates (`open_at_first_counter`, OLD dispatcher.rs:432-440), steered by `HopGap` from the leviculum sequence gap. A datagram behind the newest one opened is dropped (OLD av_sink.rs:506-540).
- That is the old shipped behaviour, and day one lifts it as is: a reorder is read as a loss.
- Under R1 and one FIFO path there is no reorder, so this costs nothing in steady state. A path move costs one burst of about r × Δ datagrams.
- The seal's 128 window and leviculum's 64 never bind before the strict filter does.
- The improvement belongs after day one (F.12): bind `link_seq` to leviculum's per-datagram sequence, which the receiver already gets. That removes the trial-open and lets reorder inside the window survive. It changes no bytes on the wire, only the counter both ends feed the outer nonce.

Verdict on the windows themselves:
- **128 suffices.** A wider window would only admit frames already past playout (≤ 400 ms audio, 800 ms video).
- I recommend one small leviculum fork change after day one: make its window 128 too (a u128 bitmap, `LEV link/datagram.rs:37-38, 88-145`), so a 1.2 kpkt/s link tolerates 100 ms.
- If P2 lands (section F.2), leviculum's window goes and the seal's 128 binds, which is the same answer.
- The call keeps its own de-jitter buffer keyed by `chunk_seq` and does not use link sequences.

### B.5 The in-memory network

`mesh::link::mem` today delays with real sleeps from one shared RNG (`NEW mem.rs:140-176`). Its `MEM_PART_SIZE = 402` (:18) is the old-seal number, so set it to 427 − 4. Add a per-direction model:

```rust
#[derive(Clone, Debug)]
pub struct DatagramModel {
    pub mtu: usize,                     // default 427
    pub delay_ms: RangeInclusive<u64>,  // drawn per datagram -> reorder emerges
    pub loss_ppm: u32, pub burst_enter_ppm: u32, pub burst_mean: u32,   // Gilbert-Elliott
    pub dup_ppm: u32,
    pub rate_bps: Option<u64>, pub max_age_ms: u64,                     // capped uplink, head-drop by age
}
impl MemNet {
    pub fn set_datagram_model(&self, from: [u8;16], to: [u8;16], m: DatagramModel);
    pub fn lose_next_datagrams(&self, from: [u8;16], to: [u8;16], n: u64);
    pub fn move_path(&self, a: [u8;16], b: [u8;16], to: DatagramModel); // old path's in-flight still land
}
```

- **Determinism.** Every draw happens at send time, from `StdRng::seed_from_u64(hash(net_seed, from, to))`. Delivery comes from a per-endpoint heap ordered by (deliver_at, send_index) on `start_paused` virtual time. Datagrams sit outside the reliable FIFO.
- **Leviculum semantics copied:** u32 sequence numbers, the 64 window, `TooLarge` over mtu − 4, `Congested` on an empty token bucket.
- The **reliable** side needs the same rate cap (`rate_bps`) so a "capped uplink" test caps both lanes together. Old alm_mesh_stage2 used a netem pipe; `the_netem_pipe_cuts_the_stream_at_hdlc_frames_and_keeps_every_byte` stays an rns-level test.

---

## C. The new shape

### C.1 Placement: `src/call/`, plus three additions to `mesh`

**Why `src/call/` and not `src/mesh/call/`:**
- `mesh` is the row-agnostic, call-agnostic link stack, and CLEAN_MESH §5.1 keeps its frame set small.
- A call is a client of the mesh, the way `replicate` is a client of `peer`.
- Putting it outside makes the dependency one-way by construction: `call` imports `mesh`, never the reverse.

**What is not call-specific goes in `mesh`** (TRANSPORT_PRIMITIVES §1.1, "nothing call-only"):
- `mesh::budget`: `BudgetCore`, lifted from bc1aaefa.
- `mesh::pace`: the node pacer, the one charge for all egress.
- The datagram path (B.3).
- `mesh::frame::Frame::Call { bytes }`: one opaque reliable frame, magic `CCAL`, at most 8 KiB (`MAX_OPAQUE_PAYLOAD`, `NEW frame.rs:27`). `mesh::frame` never parses its contents.

```
src/call/
  mod.rs        Call handle, CallStart, CallEvent, CallError                 (driver-facing API)
  types.rs      RoomRef, CallId, StreamId, KeyName, MemberIx, Layer, CodecClass, Class
  keys.rs       trait CallKeys (view of rooms), KeyName, held-key set          (port + pure)
  wire.rs       chunk header, CallFrame (control), binding codec               (pure codec)
  auth.rs       ChunkSigner, StreamKeyBinding, Bindings (bound-key table), BacklogStamp  (pure + crypto)
  seal.rs       inner AEAD (STREAM nonce) + outer hop AEAD + HopGap/hop counter (pure + crypto, lifted)
  send.rs       Packetiser (40 ms audio, video fragmenter), SendStage         (pure core)
  recv.rs       ReceiveStage (typed stages 1-5), ReorderWindow                (pure core)
  tree/         lifted ALM: mod (config, hash_rank), admission, selector, path_meter,
                peer_state, decision_log, rxmove, room.rs (AlmState cut)       (pure cores)
  core.rs       CallCore: composes keys state, bindings, tree, send, recv     (pure core)
  driver.rs     the one async task per call                                   (driver)
src/mesh/
  budget.rs     BudgetCore (bc1aaefa, explicit class)                         (pure core)
  pace.rs       Pacer core + PacerTask                                        (core + driver)
```

### C.2 The ports: `CallKeys`, `room_member`, and what the host hands the call (ruled)

**Keys: a thin view of `rooms`.**

The `rooms` module (edge-owned, CLEAN_MESH §5.1a) holds the room epoch keys and exposes, as ruled:
- `stream_dek(key: &KeyName, stream_id) -> StreamDek`, which is HKDF-SHA256 with:
  - `ikm` = the room epoch key `seed`;
  - `salt` empty;
  - `info` = the deterministic encoding of `["CEG-stream-dek/1", room group id, minter, epoch, stream_id]`;
  - output length 32;
- `holds(key) -> bool`.

```rust
/// A room epoch key's name: (room, minter, epoch). `epoch` is the room key's epoch number and is
/// what the binding's `epoch` field and the chunk header's `epoch` carry (bytes unchanged).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KeyName { pub room: RoomRef, pub minter: PeerRef, pub epoch: u64 }

pub use crate::rooms::StreamDek;   // 32 B, zeroized, no Debug

pub trait CallKeys: Send + Sync + 'static {
    /// `rooms::stream_dek`. Sync, local, never waits. `None` iff `!holds(key)`.
    fn stream_dek(&self, key: &KeyName, stream: &StreamId) -> Option<StreamDek>;
    /// `rooms::holds`.
    fn holds(&self, key: &KeyName) -> bool;
}
impl CallKeys for crate::rooms::Rooms { /* two one-line forwards */ }
```

- **There is no watch in the trait. The host names the current key** (ruling 3):
  - `CallStart.key` gives the first key;
  - `Call::set_key(KeyName)` says a newer one was chosen.
- **On `set_key`, every own stream rolls:**
  - a new chunk key;
  - a binding with `epoch = key.epoch`, re-sent;
  - `chunk_seq` back to 0 (the STREAM counter is epoch-local, per `av_inner_nonce`'s doc at av_chunk.rs:136-143);
  - `last = true` on the final chunk under the old key.
  Old and new overlap, and a stream keeps its two newest (the old install rule).
- **Receiving: a chunk's epoch selects the held keys with that number.** The core keeps `held: SmallVec<[KeyName; 4]>`, made of the keys the host named (current plus previous), further bounded per stream to its two newest bound epochs.
  - Where two held keys share a number (two members minted at once), the sender seals under the one the host named.
  - A receiver holding both opens with the one that authenticates: at most 2 inner AEAD trials, and the winner is cached per (stream, epoch) so later chunks open first time.
  - A chunk whose epoch matches no held key is `call_epoch_not_held`.
- **A removed member hears nothing after the roll.** The host mints on removal (§5.1a), names the new key, and every stream rolls. The removed device never holds the new key.

**The member check: a store-port verb.** The refusal token stays `av_binding_publisher_not_member`.

```rust
// src/store_port.rs, on the store trait:
/// Is `peer` a member of `room` by the store's roster answer, and with which verifying key.
/// The library never parses a roster or key row; the store answers.
async fn room_member(&self, room: &RoomRef, peer: &PeerRef) -> Result<RoomMember, PortError>;

pub enum RoomMember {
    /// A member now. `key` is the member's hybrid verifying key (Ed25519 32 B + ML-DSA-65 1952 B)
    /// from the store's key record, used to verify the binding's bound signature.
    Member { key: HybridVerifyingKey, roster_version: u64 },
    NotMember,
    /// The store cannot answer yet (a roster row still held); retried, never read as NotMember.
    Waiting(WaitKind),
}
```

- **Where it sits:** binding acceptance step 5 (C.4) only.
  - The call driver asks it once per (publisher, roster version) and caches the answer in `RosterView`.
  - While the answer is pending, the binding waits in a bounded table: `BINDINGS_PENDING = 4` per link, `16` per call. Chunks for that stream are counted `av_chunk_unbound`.
  - So the chunk path never waits on the store (Receive.tla LoopNeverBlocks).
  - The old code already verified the hybrid signature "via the directory" (OLD av_chunk_auth.rs:1387-1416). The verifying key rides this same answer, so there is one store round trip per binding, not two.
- **Roster changes:** the host calls `Call::roster_changed()`. The driver drops cached answers, re-asks for every bound publisher, and a `NotMember` drops that member's bindings and forwarding at once (RevocationStopsForwarding). The key roll then follows from `set_key`.

**`CallStart`: what the host hands the call, as plain values.**

```rust
pub struct CallStart {
    pub room: RoomRef,               // Arc<str>; utf8 into StreamId and the binding (bytes unchanged)
    pub call_id: CallId,             // [u8;32], the host's handle from the chat:call:v1 row it signed; never key input
    pub me: PeerRef,                 // own federation key id = the binding's publisher field
    pub signer: Arc<dyn HybridSigner>, // the node's federation signer; signs bindings (Ed25519, then ML-DSA-65 over bytes‖sig_ed)
    pub key: KeyName,                // the room key the host names current (ruling 3)
    pub attendees: Vec<PeerRef>,     // who has joined, the host's reading of chat:call:v1 rows; ≤ MAX_ATTENDEES
    pub relay: bool,                 // offer to relay (the old RELAY bit, now policy)
    pub layers: LayerPolicy,         // default receive policy (ReceiverLayerPolicy, lifted)
}
```

- **Own stream id inputs** are `room` and `me`. The 32-byte join nonce is **drawn by edge** from OsRng per published track, never handed in, so a host restart cannot reuse a stream id (OLD AV_CALL_API.md §3.1).
- `CallEvent::TrackPublished { stream }` reports it, in case the host's row names streams.
- **Attendance:** `Call::set_attendees(Vec<PeerRef>)`. An attendee is dialled, offered and subscribed. A non-attendee member's binding is still accepted when it arrives (a late joiner whose row has not reached us yet).
- **Carried, not parsed:** the `chat:call:v1` row travels as an ordinary row. **The ring is the host's** (a row or a sealed envelope), not the call core's.

### C.3 Frames: `call::wire`

**Datagram lane plaintext: one chunk per datagram, byte-identical to the old chunk** (OLD realtime_av.rs:330-420, :740-762).

```
off  len  field
0    32   stream_id
32   8    epoch u64be     (= the room key's epoch number)
40   8    chunk_seq u64be (epoch-local, from 0; < 2^32 per av_inner_nonce)
48   1    codec_id        (0x01 SVC, 0x04 temporal-layered, 0xFF opaque/audio; OLD :181-208)
49   1    spatial
50   1    temporal
51   1    quality         (0xFF requires 0,0,0; 0x04 requires s=q=0: OLD :612-619)
52   n+88 OuterAEAD_hop( InnerAEAD_dek(media) ‖ trailer 72 ) ‖ outer tag 16
          inner = AES-256-GCM(StreamDek, av_inner_nonce(dek, stream, epoch, seq, last)), tag 16
          trailer = u64be source_ms ‖ Ed25519(chunk_key, msg) 64
          outer = AES-256-GCM(hop key, av_chunk::outer_nonce(link_id, link_seq))
```

- The whole thing then rides the link seal's Datagram lane (26 B).
- **Bounds:** 156 B of overhead. `BASE_CHUNK_PLAINTEXT = 401` (the base `max_plaintext`), so the media budget is `BASE_FRAME_BUDGET = 245` B. R4 cuts every chunk to it.
- P1, the short handle, is not day one:
  - Envelope's SX rows passed only at K=3, with reorder never reached.
  - The Constitution's text is owed.
  - There is no form byte.

```rust
pub const HEADER_LEN: usize = 52;
pub const TRAILER_LEN: usize = 72;
pub const CHUNK_OVERHEAD: usize = HEADER_LEN + 16 + 16 + TRAILER_LEN;      // 156
pub const BASE_CHUNK_PLAINTEXT: usize = 401;
pub const BASE_FRAME_BUDGET: usize = BASE_CHUNK_PLAINTEXT - CHUNK_OVERHEAD; // 245
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkHeader { pub stream: StreamId, pub epoch: u64, pub seq: u64, pub codec: CodecClass, pub layer: Layer }
pub struct ChunkRef<'a> { pub header: ChunkHeader, pub header_bytes: &'a [u8; 52], pub sealed: &'a [u8] /* outer ct ‖ tag */ }
pub fn parse_chunk(bytes: &[u8]) -> Result<ChunkRef<'_>, WireError>;          // parse once: the proof is the type
pub fn write_header(h: &ChunkHeader, out: &mut [u8; 52]);
```

**Reliable control: `CallFrame` inside `Frame::Call`.**

The layout is `ver 0x01 ‖ kind u8 ‖ body`. Every body has a fixed layout, and no JSON is used (CLEAN_MESH §2).

| Kind | Name | Body (bytes) | Lifted from |
|---|---|---|---|
| 0x01 | BINDING | the whole hybrid-signed v2 binding, ≤ 8192 | OLD av_chunk_auth.rs:1060-1123. Sent whole: the Channel carries whole messages, so CSKB parts are retired. |
| 0x02 | SUBSCRIBE | stream 32 ‖ role u8 (0 primary, 1 standby) ‖ flags u8 ‖ max_spatial u8 ‖ max_temporal u8 ‖ max_quality u8 | CALM 02. The maxima were LAYER_REQUEST; F.6 covers them. |
| 0x03 | UNSUBSCRIBE | stream 32 | CALM 03 |
| 0x04 | ADMIT | stream 32 ‖ role u8 | CALM 04 |
| 0x05 | REFUSE | stream 32 ‖ reason u8 ‖ retry_after_ms u32be | CALM 05 |
| 0x06 | SHED | stream 32 ‖ reason u8 | CALM 06 |
| 0x07 | OFFER | stream 32 ‖ depth u8 ‖ flags u8 (bit0 relays, bit1 forwarding) ‖ headroom_bps u64 ‖ fwd_headroom_bps u64 ‖ upstream_latency_ms u32 ‖ estimate_age_ms u32 ‖ n u8 (≤ 3) ‖ n × ancestor 16 | CALM 07. The ancestry was UTF-8 key ids (≤ 8 × 256 B) and becomes `SHA-256(key id)[..16]`; depth ≤ 3 per CALLS_SOTA §5.1. `estimate_age` is CALLS_SOTA §5.1's added field. |
| 0x08 | STAMP | 124 B BacklogStamp, forwarded byte for byte | OLD av_chunk_auth.rs:761-860 |

- The hello `CHLO` is **retired**.
  - It was unsigned and named the stream a leg carried.
  - With one link per peer, the binding that arrives on a publisher's own link does that job, and it is signed.
  - Its relay rule, "the hello named the stream and the verified publisher is the link's peer", becomes "the binding's publisher is the link's attributed peer", or "it arrived from the parent we subscribed to".
- REPORT (child feedback, 0x09) is reserved. It is needed only if the build target is Estimate.tla's spec rather than `pick` (F.3).

```rust
pub enum CallFrame<'a> { Binding(&'a [u8]), Subscribe(Subscribe), Unsubscribe(StreamId), Admit(StreamId, Role),
    Refuse { stream: StreamId, reason: RefuseReason, retry_after_ms: u32 }, Shed { stream: StreamId, reason: ShedReason },
    Offer(Offer), Stamp(&'a [u8; 124]) }
pub fn decode(bytes: &[u8]) -> Result<CallFrame<'_>, WireError>;
pub fn encode(f: &CallFrame<'_>, out: &mut Vec<u8>) -> Result<(), WireError>;
```

### C.4 Per-chunk source authentication (`call::auth`): lifted exactly

The construction is unchanged (OLD av_chunk_auth.rs:113-134, 509-522, 682, 724-755; OLD docs/av_chunk_auth_wire.md §1-3).

- **StreamId.** `SHA-256("ciris-edge:call-stream:v2" ‖ utf8 room ‖ utf8 publisher ‖ join_nonce[32])`, with no length prefixes (OLD av_call.rs:1347-1357).
  - A nonce whose id starts `CSKB 01` or `CALM 01` is no longer re-drawn: those tags are gone and the stream id travels only inside fixed fields.
- **The chunk key.** A fresh `Ed25519Signer::random()` per (stream, epoch). It is dropped at the roll.
- **The trailer.**
  - `msg = "ciris-edge:av-chunk-sig:v2" ‖ stream_id ‖ u64be epoch ‖ u64be chunk_seq ‖ codec ‖ s ‖ t ‖ q ‖ u64be source_ms ‖ inner_aead (incl. tag)`
  - `trailer = u64be source_ms ‖ Ed25519.sign(chunk_key, msg)`. Verification is `verify_strict`.
- **The binding (v2 only).** Its byte layout is in `EDGE_47_CALLS_INV.md` §A.3. Its domain is `"ciris-edge:av-stream-key:v2"`.
  - It is hybrid bound: `sig_ed = Ed25519(fed key, signed_bytes)` and `sig_mldsa = ML-DSA-65(fed key, signed_bytes ‖ sig_ed)`, verified Strict.
  - It is at most 8192 B.
  - It is re-announced every 10 s, at each roll before the first chunk, and to each new subscriber.
  - Per the ruling "the binding's bytes do not change": version 0x02, layout and known answers stand. Its `epoch` field = the room key's epoch number.
- **Acceptance order**, the old order with the MLS check replaced by the store's roster answer:
  1. parse;
  2. a seen-ring of 128 ids;
  3. room = the call's room;
  4. the stream id re-derives;
  5. the publisher is a member by the store-port verb `room_member` (C.2), cached per roster version, else `av_binding_publisher_not_member`;
  6. hybrid verify against the `key` that answer carries;
  7. install: the two newest epochs per stream, `MAX_STREAMS_PER_PUBLISHER = 4`, stale refused.
- **BacklogStamp.** 124 B, signed by the chunk key over `"ciris-edge:av-backlog-stamp:v1" ‖` its first 60 B. Unchanged.
- **The inner seal** (`call::seal`). `AES-256-GCM(StreamDek, nonce = av_inner_nonce(dek, stream, epoch, chunk_seq, last))`.
  - This is verify's CC 5.3.3.1 construction, `av_inner_nonce(epoch_dek, stream_id, epoch, chunk_seq, last)`, exported by the pinned verify (av_chunk.rs:133-167). OLD realtime_av.rs:502-506 records it as owed in place of the deprecated nonce.
  - It is the change the old code recorded as owed. **Not invented here:** the function comes from verify.
- **The outer hop AEAD stays** (ruled), lifted from OLD realtime_av.rs:740-762 and dispatcher.rs:252-260, 400-440. Per hop:
  - `AES-256-GCM(hop key, nonce = ciris_verify_core::substrate::av_chunk::outer_nonce(link_id, link_seq))` over `inner ‖ trailer`;
  - `link_seq` is implicit, monotonic per direction per link;
  - the receiver opens at the first `hop_counter_candidates` value that authenticates, bounded by `HOP_COUNTER_MAX_OPENS` and steered by `HopGap` from leviculum's sequence gap;
  - the strict order filter drops any datagram at or behind the newest one opened.
  A relay opens only the link seal and the outer seal, verifies the trailer with the bound chunk key, and re-seals the outer seal for the next hop with that link's hop key and counter. The inner bytes and the trailer are forwarded unchanged. **It never holds the stream DEK.**
- **The hop key is the one new input.** The old `transit_key` was "this end's SEAL key from the link's transit KEX" (OLD dispatcher.rs:443-446, `av_transit_handshake::LinkTransit::seal_key`), and that KEX is retired.
  - The new handshake's nearest equivalent is `ciris_crypto::transit::SessionKeys::seal_key(role)` / `open_key(role)` (cirisverify d0e20f2 `transit.rs:362-375`). These are the raw per-direction keys, of which E1's Datagram-lane key is the HKDF `link_seal_key(k_dir, link_id)` (`transit.rs:1525-1535`).
  - Reusing either one as the AES key under a second nonce construction is a cryptographic choice, not a port, so it goes to verify (F.4).
  - The hop key changes at each key phase, and the promoted phase's key is used once the seal reports phase 1.
  - `peer.rs` hands the hop key pair to the call through `MediaPort::hop_keys()`. Tests use a fixed key.

```rust
pub struct ChunkSigner { /* ed25519 secret, stream, epoch */ }
impl ChunkSigner { pub fn generate(rng: &mut impl CryptoRngCore, stream: StreamId, epoch: u64) -> Self;
                   pub fn public(&self) -> [u8; 32]; pub fn sign(&self, h: &ChunkHeader, source_ms: u64, inner: &[u8]) -> [u8; 72]; }
pub struct StreamKeyBinding { pub room: RoomRef, pub publisher: PeerRef, pub join_nonce: [u8;32], pub stream: StreamId,
    pub epoch: u64, pub chunk_key: [u8;32], pub codecs: CodecMap, pub replaces: Option<StreamId>, pub end: End,
    pub kind: StreamKind, pub framing: Framing }
impl StreamKeyBinding { pub fn sign(&self, s: &dyn HybridSigner) -> Result<Vec<u8>, AuthError>;
                        pub fn parse(bytes: &[u8]) -> Result<(Self, BindingSigs<'_>), AuthError>; }
/// The bound-key table. Pure apart from signature arithmetic; bounded.
pub struct Bindings { /* (stream) -> [epoch;2] -> chunk key, publisher MemberIx, kind, framing; seen ring 128 */ }
impl Bindings {
    /// Steps 1-4; returns the publisher to ask `room_member` about, or Bound if the cached answer is held.
    pub fn accept(&mut self, now_ms: u64, bytes: &[u8], room: &RoomRef, members: &RosterView) -> Result<Accept, AuthError>;
    /// Steps 5-7 once the answer lands (`Accept::NeedMember { publisher, pending_id }`).
    pub fn on_member(&mut self, now_ms: u64, pending_id: u32, answer: &RoomMember) -> Result<Bound, AuthError>;
    pub fn check(&self, c: &ChunkRef<'_>) -> Result<Authentic, AuthError>;   // stage 4
    pub fn drop_member(&mut self, m: MemberIx);
}
```

Bounds:
- streams held ≤ `MAX_ATTENDEES × 4`;
- epochs held per stream: 2;
- seen-ring: 128;
- bindings in flight per link: 4.

The refusal tokens are kept from av_chunk_auth_wire.md §4. `av_binding_publisher_not_member` is unchanged and is now answered by `room_member`.

### C.5 The send pipeline (`call::send`, then `mesh::pace`)

These are the typed stages of TRANSPORT_PRIMITIVES §9.2 OUT. Each arrow is a type, and each stage happens once.

```
host MediaFrame{track, codec, layer, bytes, capture_ms}
  -> Packetiser::push(now, frame)           -> Vec<Unit>       (audio: one 40 ms frame = one chunk, refused if > 245 B;
                                                                video: frame.rs fragmenter, 8 B marker, ≤ 4096 frags, ≤ 1 MiB)
  -> SendStage::seal(unit, &StreamDek, &ChunkSigner) -> InnerChunk  (inner AEAD once, trailer once; chunk_seq consumed HERE)
  -> CallCore fan-out: InnerChunk × children (the tree's forwarding set, own stream depth 0)
  -> Pacer::offer(now, Queued{class, link, inner, deadline_ms})  (ONE charge at wire size, at dequeue)
  -> MediaPort::try_send_chunk(header, inner)  (outer hop AEAD at this link's link_seq, then link seal Datagram lane,
                                               then layer, all under one lock: R1 and the hop counter advance together)
```

```rust
pub struct MediaFrame { pub track: TrackId, pub codec: CodecClass, pub layer: Layer, pub bytes: Vec<u8>, pub capture_ms: u64 }
pub struct Unit { pub header: ChunkHeader, pub plaintext: Vec<u8>, pub class: Class, pub deadline_ms: u64, pub keyframe: bool }
pub struct Packetiser { /* per track: chunk_seq, frame_seq, framing; bounded */ }
impl Packetiser { pub fn push(&mut self, now_ms: u64, f: MediaFrame) -> Result<Vec<Unit>, SendError>; // FrameTooLarge before sealing
                  pub fn roll(&mut self, track: TrackId, epoch: u64); }
pub struct InnerChunk { pub header: [u8; 52], pub inner: Arc<[u8]> /* inner ct ‖ trailer */, pub class: Class, pub deadline_ms: u64 } // shared across fan-out; the outer seal is per link
```

- **40 ms framing** (CALLS_SOTA §4.4). The host's encoder frames audio at 40 ms, and the packetiser refuses any audio frame over 245 B by name. Redundancy is in-chunk, codec level, and never a second chunk under a used `chunk_seq`.
- **Deadlines.** Audio source + 400 ms; this ruling is owed, and F.5 recommends 400 for day one. Video source + 800 ms (`MEDIA_STALE_BUDGET`).
  - A unit past its deadline is dropped at the pacer's dequeue: CALLS_SOTA "one deadline checked at source, pacer, hand-out".
  - A relay's forwarded unit keeps the publisher's `source_ms` from its trailer, which is AgeFloor's NeverForwardStale.
- **KeyframeWanted** is lifted from OLD av_call.rs:4195-4216 and 4482-4495. It fires when a held or dropped video frame resumes, at most once per second per stream.

**`mesh::pace`, the node pacer.** It is node-wide because it charges every unit the node sends: media, control and bulk replication.

```rust
pub enum Class { Control, Audio, Video, Bulk }
pub struct Queued { pub class: Class, pub link: LinkHandle, pub bytes: Arc<[u8]>, pub wire_bytes: usize, pub deadline_ms: Option<u64>, pub lane: Lane /*Datagram|Channel*/ }
pub struct Pacer { budget: BudgetCore, q: [VecDeque<Queued>; 4], /* bounds */ }
pub enum PaceOut { Send(Queued), Drop { item: Queued, why: &'static str /* pace_stale | pace_overflow */ }, Wake(u64) }
impl Pacer {
    pub fn offer(&mut self, now_ms: u64, item: Queued) -> Option<PaceOut>;     // overflow -> Drop (oldest of class)
    pub fn poll(&mut self, now_ms: u64) -> Option<PaceOut>;                     // strict class order; bulk in ≤ 4 kbit units
    pub fn observe(&mut self, now_ms: u64, egress_age_ms: Option<u64>);         // BudgetCore::observe
    pub fn rate_bps(&self) -> Option<f64>; pub fn media_bps(&self) -> Option<f64>;
}
```

- The **PacerBucket.tla spec variant**, the only variant that passes, is the build target:
  - strict class order at the take;
  - the floor resets on a lift;
  - bulk is handed over in units of at most 4 kbit.
  - bc1aaefa's `take()`, called by each sender in arrival order, is the failing `specarrival` shape, so `take` moves behind these queues.
- `wire_bytes` is computed once: `EnvelopeCost`'s one cost function, plaintext + 26 + 4 + pad + 48 + 19. That fixes the four-formula defect of TRANSPORT_PRIMITIVES §5.3.
- **Bounds:** Audio 64 units, Video 1024 units, Control 256 units, Bulk 64 units, each also bounded by its deadline.
- `PacerTask` is the thin driver. It wakes on `Wake(at)`, feeds `observe` from `LinkLayer::egress_age_ms()` every 100 ms, and pushes `set_egress(R × over, floor, 800)` into leviculum. That last step is OLD `follow_egress_budget`, lifted.
- Replication's reliable sends charge through the same pacer (class Bulk, or Control for `chat:call` rows per Classes.tla). That part belongs to the egress-budget task, in E.

### C.6 The receive pipeline (`call::recv`)

These are TRANSPORT_PRIMITIVES §9.2 IN. No stage awaits anything.

```
stage 1  peer.rs: Datagram -> link seal open (Datagram lane, replay 128)                -> MediaIn{link_seq, bytes}    [mesh]
stage 1b outer hop open: open_at_first_counter(next_link_seq, HopGap) + strict order    -> Opened{inner ‖ trailer}     (av_hop_open_failed, av_hop_behind)
stage 2  wire::parse_chunk                                                              -> ChunkRef                    (call_header_malformed)
stage 3  Bindings lookup (stream, epoch) in memory                                       -> Bound{publisher, kind}      (av_chunk_unbound, call_epoch_not_held)
stage 4  trailer verify_strict with the bound chunk key                                  -> Authentic                   (av_chunk_trailer_missing/_invalid)
         -- relay branch: Forward(header, inner ‖ trailer) to subscribed children by layer request; re-sealed per child hop; never decrypts
stage 5  inner open with the held key(s) of that epoch (≤ 2 trials, winner cached per (stream, epoch)), then ReorderWindow -> Deliver(ReceivedFrame)
```

```rust
pub struct ReceiveStage { /* refs into Bindings, key cache (stream, epoch) -> the KeyName that authenticated, ≤ 2 per stream */ }
pub enum RecvOut { Forward { to: SmallVec<[MemberIx; 8]>, bytes: Arc<[u8]>, class: Class, deadline_ms: u64 },
                   Deliver(ReceivedFrame), Count(&'static str) }
impl ReceiveStage { pub fn on_chunk(&mut self, now_ms: u64, from: MemberIx, bytes: &[u8], out: &mut Vec<RecvOut>); }
pub struct ReorderWindow { /* lifted OLD av_call.rs:1387-1609: per stream, (epoch, chunk_seq) keyed,
                              window 40..400 ms adaptive (prior 50), dedup across parents, skip-and-count at deadline,
                              framed video reassembled whole or dropped whole */ }
pub struct ReceivedFrame { pub publisher: PeerRef, pub stream: StreamId, pub epoch: u64, pub chunk_seq: u64,
                           pub codec: CodecClass, pub layer: Layer, pub source_ms: u64, pub bytes: Vec<u8> }
```

- **Who may send a chunk.** A chunk is accepted on a link only from that link's attributed peer, when that peer is:
  - the stream's publisher; or
  - the parent this node subscribed to for that stream.
  Anything else is `call_chunk_unsolicited`. This replaces the hello rule and the old `AV_INBOUND_DATAGRAM_OFF_AV`.
- **Delivery.** `ReceivedFrame`s go to the host through a bounded `mpsc` (`FRAMES_OUT = 512`). When the host is behind, the oldest is dropped and counted, and the call never waits. This is the old `a_member_whose_host_never_reads_frames_keeps_its_place`.
- **Receive.tla.**
  - LoopNeverBlocks and NoDeliveryPastRevocation hold by construction for chunks: no chunk awaits the store or the host. Only a binding waits, in a bounded pending table, on `room_member`. Membership and key changes swap tables whole.
  - The M1 `NoCheckStarvation` failure concerned waiting on store attribution checks. Here the binding verify is synchronous CPU work (one ML-DSA-65 verify per binding, not per chunk), bounded by the seen-ring and 4 bindings in flight per link.

### C.7 The relay tree, hold, liveness and shed (`call::tree`)

**Lifted cores:**
- controller/{mod, admission, selector, path_meter, peer_state, decision_log};
- rxmove;
- `alm.rs` cut into `tree/room.rs` as `RoomTree`.

All of them are already pure, with `now_ms` passed in and SplitMix64 seeded. The interface becomes the sans-I/O form:

```rust
pub struct RoomTree { /* AlmState minus cap bits, legacy relay, canonical fallback; members by MemberIx */ }
pub enum TreeIn<'a> { Tick, Frame { from: MemberIx, frame: CallFrame<'a> }, PeerUp { m: MemberIx, path: PathKind },
    PeerDown(MemberIx), Estimate { rate_bps: Option<f64>, media_bps: Option<f64>, stall: bool },
    OwnStream { stream: StreamId, rate_bps: u64 }, Delivered { stream: StreamId, from: MemberIx, bytes: usize, seq: u64, at_ms: u64 },
    Members(&'a RosterView), Attendees(&'a [PeerRef]), Relay(bool) }
pub enum TreeOut { Send { to: MemberIx, frame: CallFrameOwned }, Forwarding { stream: StreamId, children: SmallVec<[MemberIx; 8]> },
    Subscribed { stream: StreamId, parent: MemberIx }, Lost { m: MemberIx, cause: LostCause }, Count(&'static str) }
impl RoomTree { pub fn new(cfg: TreeConfig, me: MemberIx, seed: u64) -> Self;
                pub fn handle(&mut self, now_ms: u64, ev: TreeIn<'_>, out: &mut Vec<TreeOut>);
                pub fn poll_timeout(&self) -> Option<u64>; }
```

- **Capacity-first fan-out** (CALLS_SOTA §5.1). Children = floor((estimate − audio − control − relay commitments) / copy rate), at least 1. An unknown estimate starts at 1. Depth is at most 3, and there is a warm standby per listener, audio only.
- **The relay hold** is alm.rs:856-894 unchanged, and the model wins: `hold' = stall ∨ (hold ∧ budget_in_force)` (Tree.tla). It sheds relay children with `OverCommitted` and keeps the relay the movers chose (ShedMovers). It never holds live media (Hold.tla NoLiveHeld).
- **Liveness.**
  - Offer-as-life: a 1 s offer cadence to every node this node receives from or forwards its own stream to (ShedLiveness rests on it).
  - The backlog stamp excuses silence. The relay forwards the latest verified stamp only if it is not overtaken (Liveness.tla M8 spec).
  - `ATTENDEE_LOST_AFTER = 5 s` (OLD av_call.rs:660). ShedLiveness checks death detected within 5 s and never within 4 s.
- **Bounds.**
  - `MAX_ATTENDEES = 16` per call, the hard table bound, tested at 6.
  - Streams per member ≤ 4 (`MAX_OWN_STREAMS = 3`, OLD :986, plus one share).
  - Children per stream ≤ 15.
  - Ancestry ≤ 3.
  - Decision log as old.
  - Admission ledger ≤ `MAX_ATTENDEES × 4` entries.

### C.8 `CallCore` and the driver

```rust
pub struct CallCore { current: KeyName, held: SmallVec<[KeyName; 4]>, bindings: Bindings, tree: RoomTree, pack: Packetiser,
                      recv: ReceiveStage, reorder: ReorderWindow, own: OwnStreams /* signer per (stream, epoch) */, members: RosterView }
pub enum CoreIn<'a> { Tick, Host(HostCmd), Media { from: MemberIx, bytes: &'a [u8] }, Control { from: MemberIx, bytes: &'a [u8] },
                      Link(CallLinkEvent), SetKey(KeyName), Member { pending_id: u32, answer: RoomMember },
                      RosterChanged, Attendees(Vec<PeerRef>), Budget { rate_bps: Option<f64>, media_bps: Option<f64>, stall: bool } }
pub enum CoreOut { Pace(Queued /*Datagram*/), Control { to: MemberIx, bytes: Vec<u8> /*Frame::Call*/ }, Event(CallEvent),
                   Frame(ReceivedFrame), NeedLink(PeerRef), AskMember { pending_id: u32, peer: PeerRef }, Count(&'static str) }
impl CallCore { pub fn handle(&mut self, now_ms: u64, input: CoreIn<'_>, keys: &dyn CallKeys, out: &mut Vec<CoreOut>); // keys: sync rooms view
                pub fn poll_timeout(&self) -> Option<u64>; }
```

- **Crypto in the core.** `CallCore` does signature and AEAD arithmetic but no I/O, no clock and no awaits. The randomness for chunk keys and join nonces comes from an injected `StdRng` seeded at start (so tests are deterministic). Production seeds it from OsRng.
- **The driver** (`call::driver`) is one tokio task per call. It selects over the host command channel, `media_in` and `Frame::Call` from the hub's per-peer ports, the store's `room_member` answers (spawned, bounded 16 in flight), the pacer's budget watch, and the timer from `poll_timeout`.
- **The hub port it needs**, from `run_links`, Group 1 H-T9:

```rust
pub trait CallLinks: Send + Sync {
    fn port(&self, peer: &PeerRef) -> Option<PeerPort>;     // attributed, unshaped link; None = no link now
    fn want_link(&self, peer: &PeerRef);                     // ask the dialer (one link per peer, D16 tie-break)
    fn subscribe(&self) -> mpsc::Receiver<CallLinkEvent>;    // Up{peer, path, max_plaintext} / Down / PathChanged / Control{peer, bytes} / Media{peer, MediaIn}
}
pub struct PeerPort { pub media: MediaPort, pub control: mpsc::Sender<Frame> /*try_send only*/ }
```

**The `Call` handle the host uses.** It covers what the host asked for: start or join, publish and subscribe streams, reach and peer reach, keyframe-wanted, target-bitrate, leave and end.

```rust
impl CallService {                                  // one per node; owns the pacer handle, CallLinks, the store port, Rooms
    /// Start and join are one verb at edge: starting is the first join. The chat:call:v1 row and the ring are the host's.
    pub fn join(&self, start: CallStart) -> Result<Call, CallError>;
}
impl Call {
    pub fn id(&self) -> CallId;
    pub fn publish(&self, spec: TrackSpec) -> Result<Track, CallError>;    // TrackSpec{kind: Media|Share, class: Audio|Video, codec, framing}
    pub fn subscribe(&self, publisher: &PeerRef, stream: Option<StreamId>, policy: LayerPolicy); // None = all of its streams
    pub fn unsubscribe(&self, publisher: &PeerRef, stream: Option<StreamId>);
    pub fn set_key(&self, key: KeyName);                                  // the host names a newer room key: every stream rolls
    pub fn roster_changed(&self);                                         // re-ask room_member for every bound publisher
    pub fn set_attendees(&self, attendees: Vec<PeerRef>);
    pub fn set_relay(&self, on: bool);
    pub fn reach(&self) -> Vec<PeerReach>;                                 // a snapshot: every attendee's reach now
    pub fn frames(&mut self) -> mpsc::Receiver<ReceivedFrame>;            // taken once
    pub fn events(&mut self) -> mpsc::Receiver<CallEvent>;               // taken once
    /// Leave: each own stream's final signed binding carries end = 1 (left) or 2 (backgrounded); flush ≤ 2 s (END_FLUSH_CEILING).
    pub async fn leave(self, why: LeaveCause /*Left|Backgrounded*/) -> CallSummary;
    /// End: this node's part of the call ends. Every own stream gets end = 3 (stream ended), subscriptions and relay duty drop.
    /// Ending the call for others is the host's (its row); the core cannot end another member's streams.
    pub async fn end(self) -> CallSummary;
}
impl Track {
    pub fn send(&self, f: MediaFrame) -> Result<(), CallError>;  // sync, never waits: FrameTooLarge{bytes,budget}, NoKey, Closed
    pub fn stream(&self) -> StreamId;
    pub fn end(self);                                            // binding end = 3 for this stream only
}
pub struct PeerReach { pub peer: PeerRef, pub path: PathKind /*Neighbour|Forwarded{hops}|Direct|Unknown*/, pub link_up: bool,
                       pub receiving: Vec<(StreamId, ReachRole /*Primary|Standby*/, PeerRef /*parent*/)>,
                       pub sending: Vec<StreamId>, pub state: PeerHealth /*Available|Degraded|Suspected|Down: controller/peer_state*/ }
pub enum CallEvent {
    TrackPublished { stream: StreamId }, TrackBound { publisher: PeerRef, stream: StreamId, kind: StreamKind },
    TrackEnded { stream: StreamId, cause: EndCause },
    AttendeeLost { peer: PeerRef, cause: LostCause /*Left|Backgrounded|Removed|Lost*/ },
    KeyRolled { key: KeyName },                                   // own streams now sealing under it
    KeyframeWanted { stream: StreamId },                          // ≤ 1/s per stream (OLD av_call.rs:4482)
    TargetBitrate { stream: StreamId, bps: u64 },                 // from media_bps; ≥ 10 % move, ≤ 4/s, never audio
    Reach(PeerReach),                                             // on any change of one attendee's reach (path move, parent change, health)
    Stranded { why: StrandCause /*NoKey|NoLink|NoBudget*/ },
}
pub enum CallError { NotAMember, NoKey, FrameTooLarge { bytes: usize, budget: usize }, TooManyTracks, Closed }
```

- **Retired from the old API** (OLD FSD/AV_CALL_API.md §4, §8):
  - `RoomGroupUnavailable`, an MLS error;
  - `ConsentMissing`, which is the host's to decide;
  - `KeepRefused` and `RecordingRootMismatch`, which belong to keep;
  - `EpochRollFailed`: the host names keys, and a roll cannot fail at edge. A key not held is `NoKey`.
- **Kept:** the old `Congested`-per-leg in `PublishReport`, now as pacer counters. The frame is dropped and never queued past its deadline.
- **`TargetBitrate`** (CALLS_SOTA §6.3) is emitted from `media_bps` divided across own tracks. It fires only on a move of 10 % or more, at most 4 times a second, and never targets audio.

**Pure cores versus drivers:**
- Pure: Packetiser, SendStage, ReceiveStage, ReorderWindow, Bindings, RoomTree and its controller parts, BudgetCore, Pacer, CallCore.
- Drivers: the call driver, `PacerTask`, the rns datagram arm, and the peer.rs datagram arm.

---

## D. Day one versus later

**The smallest call that is still the call the owner means:**
- A room call of up to 6 publishing members with audio and video; tables are bounded at 16.
- Members may be behind NAT.
- Every chunk is signed, and a relay cannot forge.
- A removed member hears nothing after the roll.
- A capped uplink degrades instead of collapsing.

**Day one needs the relay tree. Yes.**
- The field result is the argument (CALLS_SOTA.md:107-110): a publisher fanning out to everyone delivered 0.46 on time with 4 members at 300 kbit/s, and 0.09 with 6 members at 250 kbit/s.
- Full mesh is not a separate mode. Under the capacity-first rule, a member with spare estimate fans out to everyone, which is `a_room_where_nobody_relays_hears_every_publisher_directly`.
- So "full mesh up to N, tree after" would be more code (two modes, a switch-over), not less.
- The controller is the most mature, mostly-pure part of the old stack: lift, not rebuild.

**Day one does not need direct links. Relayed through the seat is acceptable first.**
- A device behind NAT already has a forwarded link to every peer through the seat. Leviculum forwards link datagrams by link id and classes them Media (`LEV egress.rs:97`).
- Cost: a seat round trip of added latency, and the seat carrying every copy. With 6 members at 300 kbit/s that is at most N(N−1) × 300 kbit/s = 9 Mbit/s through one seat. That is acceptable for a small room, and is what the one-canonical-seat policy is meant to expose.
- When Group 3 T3 and T5 land, the same link moves and media follows, with no call code. The only call-side work is reacting to an MTU drop (R4 makes even that a no-op) and `PathChanged`.
- If Group 3 is in 47.0, which section 0 item 3 makes likely for shaped chat anyway, the punched-path test joins the call release gate.

**Day one has no recording or keep.** It needs a store-side row producer (persist) and a host writer, and the old version was MLS- and persist-tied.

**Simulcast and layers.** Day one carries the layer bytes in the header and lifts `ReceiverLayerPolicy`. A relay forwards only the layers a child's SUBSCRIBE maxima allow. Enforcement on by default waits on the CC carriage sentence (F.6). A host that encodes SVC gets base-layer-only for constrained children.

**Screen share ships on day one.** It is a second stream with binding `kind = 1`, nearly free, witnessed by `a_share_beside_the_camera_is_heard_and_ends_alone`.

**Recommended day-one cut:**
- datagram path (K0, K1);
- frames, and auth with the double seal and the STREAM nonce as shipped;
- `CallKeys` over `rooms`;
- `room_member` in the store port;
- send/receive pipelines;
- budget (`pick`) and pacer (PacerBucket spec);
- the tree with relay hold, liveness and shed;
- the `Call` API;
- 6-member witnesses on the mem net and one rns loopback.

**Ordered after it:**
1. The punched-path witnesses, once Group 3 T5 lands (no call code).
2. P2 (skip leviculum's token for sealed datagrams; F.2), if it does not make day one. P3 (one per-hop seal) needs a ruling to reopen the double seal.
3. Leviculum's datagram window raised to 128.
4. Estimate.tla's spec controller plus the REPORT frame (child feedback), if `pick` is the day-one target.
5. P1, the compact handle: the Envelope rows re-run at K = 7 with reorder actually reached, then the Constitution text.
6. Replace-stream (`a_replaced_stream_carries_on_with_no_leave`, make-before-break).
7. Receiver-driven keyframe requests. The old code had only the sender-local KeyframeWanted; I found no PLI-like frame (grepped OLD av_call.rs).
8. Keep and recording.
9. The av plane split, if shaping lands on member links (F.1).

---

## E. The build split

Each task is sized for a mid-level engineer working alone against named inputs. ★ marks the critical path. All tests use the mem net on `start_paused` unless they say rns.

**K0 ★ The link datagram path**
- **Inputs:** NEW link.rs, rns.rs (:376, :454, :513-516, :563-580), link/mem.rs (:18, :140-176); `LEV leviculum-std/src/driver/stream/datagram.rs:31-71`, `leviculum-core/src/node/event.rs:722-739`, `link/datagram.rs`.
- **Outputs:** the B.3 trait additions (`datagram_mtu`, `try_send_datagram`, `take_datagrams`), the rns arm, and `DatagramModel` in mem (B.5).
- **Tests:**
  - a datagram never waits behind a reliable message;
  - a full datagram queue drops and counts and the link lives;
  - a link carrying only media is not reaped as idle (replaces direct_links_805 `a_relay_leg_carrying_media_outlives_the_reaper_863`);
  - the in-memory network gives the same deliveries for the same seed;
  - rns loopback: a datagram reaches `take_datagrams` with its sequence;
  - an oversize datagram is refused by name with the limit.
- **Model:** none (substrate).
- **Dependencies:** none. Coordinate the trait edit with Group 3 T1, which adds `path_of` and friends to the same trait.

**K1 ★ The peer media port**
- **Inputs:** NEW peer.rs (:539-559 seal, :825-989 promotion, :1198-1211 `LinkUp`, :1306-1550 `run_links`); seal.rs.
- **Outputs:** `SharedSeal`, `MediaPort` (plus `try_send_chunk`, which applies the outer hop seal at this link's `link_seq` under the same lock, and `hop_keys()` per key phase), `MediaIn`, the gate (R3), and the datagram arm in `run_links_with`.
- **Tests:**
  - a lost datagram is never resent and the hop resyncs past it (lifts av_call_nat_805 `a_lost_datagram_is_never_resent_and_the_hop_resyncs_past_it` as is: the hop counter stays);
  - a datagram behind the newest opened is dropped as behind, and a repeat as replayed (keeps av_sink.rs:589's assertion; the strict filter ships as before);
  - a datagram before attribution or during a promotion is dropped by name and the link survives;
  - a responder's phase-one datagram never reaches an initiator before its promotion;
  - the seal counter and the layer sequence advance together under two concurrent senders (R1);
  - a full media queue drops and never closes the link (R2).
- **Model:** Receive LoopNeverBlocks (by construction).
- **Dependencies:** K0. The hub (H-T9) must route `media_in` into `CallLinks`; interim, `LinkUp` carries it. The hop key's source is F.4: use a fixed test key until verify answers.

**K2 Call wire codecs**
- **Inputs:** OLD realtime_av.rs:181-208, 330-420, 612-619; controller/wire.rs:9-27, 82-123; av_chunk_auth.rs:1060-1123 (binding layout).
- **Outputs:** `call/wire.rs` and `call/types.rs` (C.3); `mesh::frame::Frame::Call` with magic `CCAL`.
- **Tests:**
  - every frame round-trips and every length, kind or form error is refused by name;
  - a header with an opaque codec and a nonzero layer is refused;
  - an OFFER with more than three ancestors is refused;
  - fuzz: decode never panics (lift the frame_tests.rs intent).
- **Model:** Envelope FullHeaderAlwaysAccepted, for the full form.
- **Dependencies:** none.

**K3 Source authentication and the two seals**
- **Inputs:**
  - OLD av_chunk_auth.rs (:113-134, 509-522, 682, 724-860, 1060-1123, 1721-2064; minus the parts and the MLS check) and its KATs;
  - OLD av_call.rs:1347-1357;
  - OLD realtime_av.rs:484-521, 740-762 (inner and outer);
  - OLD realtime_av_dispatcher.rs:252-260, 400-440 (`HopGap`, `open_at_first_counter`, `hop_counter_candidates`);
  - cirisverify `av_chunk::av_inner_nonce` and `outer_nonce`.
- **Outputs:** `call/auth.rs` and `call/seal.rs` (C.4); the `room_member` verb on `store_port` plus its in-memory test store.
- **Tests:**
  - the binding and trailer known answers from the old suite still pass, v2 bytes unchanged;
  - a member cannot forge another member's stream through a relay (from av_call_805);
  - a binding from a peer the store answers NotMember is refused as `av_binding_publisher_not_member`;
  - a binding whose member answer is Waiting is held, not refused, and binds when the answer lands;
  - a third epoch evicts the oldest and a stale epoch is refused;
  - a relay verifies and re-seals a chunk's hop without the stream DEK, and its inner bytes and trailer are unchanged (the relay_multi_tier intent);
  - the inner nonce is `av_inner_nonce` of (dek, stream, epoch, seq, last) and the epoch's final chunk sets last;
  - a chunk_seq at 2^32 is refused, never sealed;
  - the outer hop opens across a gap of lost datagrams within `HOP_COUNTER_MAX_OPENS`.
- **Model:** EnvelopeCost NoUnverifiedForward; Liveness ForgedMeansBadSignature (stamps).
- **Dependencies:** K2. The store-port verb lands in `store_port.rs` (the store authors own its implementation).

**K4 CallKeys over rooms**
- **Inputs:** C.2; the ruling; `rooms` (`stream_dek`, `holds`).
- **Outputs:**
  - `call/keys.rs`: the trait, `KeyName`, the held-key set and the two-trial open;
  - `impl CallKeys for rooms::Rooms`;
  - a `FixedKeys` test implementation.
- **Tests:**
  - two members derive the same stream DEK from the same named key (rooms' known answer for `CEG-stream-dek/1`);
  - the DEK differs per stream and per key name;
  - after `set_key` every own stream re-sends its binding and seals under the new key, and the old key's chunks still open while it is one of the two newest;
  - with two held keys of one epoch number, the sender seals under the one the host named and a receiver holding both opens with the one that authenticates, trying the other at most once;
  - a removed member never opens a chunk after the host names the next key (from av_call_805 `a_removed_member_hears_nothing_after_the_roll`).
- **Model:** none. The `CEG-stream-dek/1` known answer is owed to the CC (CLEAN_MESH §5.1a).
- **Dependencies:** `rooms`, in flight elsewhere. The trait and `FixedKeys` do not wait on it.

**K5 ★ Budget and pacer**
- **Inputs:** `bc1aaefa:src/transport/egress_budget.rs` (whole; :136-167 cut); `rules_453/EstimateRate.tla` (`pick`) and `PacerBucket.tla` (`spec`); OLD reticulum.rs:8807-8899.
- **Outputs:** `mesh/budget.rs`, `mesh/pace.rs`, `PacerTask`; `LinkLayer::egress_age_ms` and `set_egress` in rns.
- **Tests:**
  - lift the 10 in-file tests (names in `EDGE_47_CALLS_DOCS.md` §g);
  - audio is never starved by video or bulk, and video is never starved by bulk, under a full queue (PacerBucket);
  - a unit past its deadline is dropped at dequeue and never sent;
  - every unit is charged once at its wire size;
  - the reading ages from hand-off, so a scheduler pause reads as no backlog (Estimate NoFalseBacklog).
- **Model:** EstimateRate `pick` (all 7 properties); PacerBucket `spec`.
- **Dependencies:** K0 for the trait, and the egress-budget work in flight (it is that work; merge them).

**K6 ★ The tree core (the largest task; splittable as K6a controller/, K6b room.rs)**
- **Inputs:** OLD realtime_av_alm/controller/* (whole); av_call/alm.rs (whole; cut the 51 cap sites, the pre-C3 legacy sites, :567, :1912); av_call/rxmove.rs; closed_loop_sim.rs as the harness.
- **Outputs:** `call/tree/*`, with `RoomTree::handle` (C.7).
- **Tests:** the sim-level halves of these alm_mesh_stage2 witnesses:
  - `c3_admits_and_a_closed_relay_refuses_by_name`
  - `a_capped_publisher_sheds_to_one_child_and_the_rest_are_relayed`
  - `a_capped_publishers_children_move_themselves_and_come_back`
  - `a_receiver_whose_own_downlink_is_slow_does_not_move`
  - `a_closed_primary_link_fails_over_on_a_live_call`
  - `a_relay_that_turns_off_hands_its_children_to_another_relay`
  - `a_serve_seat_in_the_room_never_relays`
  - `a_member_claiming_depth_zero_is_not_the_publisher`
  - `a_refused_admit_is_resent_not_withdrawn`
  - `a_layered_standby_is_not_read_as_lossy_on_a_live_call`
  - `a_primary_dropping_base_is_read_as_lossy_on_a_live_call`
  - plus closed_loop_sim LS1-5 green.
- **Model:** Tree (M3 spec: NoRelayUnderHeldCap, NoThrash, ReleaseBounded); ShedLiveness; ShedMovers; OfferAsLife; RelayAdvert.
- **Dependencies:** K2 (frame types only).

**K7 ★ The receive pipeline**
- **Inputs:** C.6; OLD av_call.rs:1387-1609 (`ReorderWindow`), :159; av_call/frame.rs (reassembly).
- **Outputs:** `call/recv.rs`.
- **Tests:**
  - a chunk from a peer that is neither publisher nor chosen parent is dropped by name;
  - a chunk under an epoch not held is counted and never opened;
  - framed video arrives whole or is dropped whole (from alm_mesh_stage2);
  - a duplicate from the standby parent is delivered once;
  - stale media is dropped by age and the stream recovers (from `stale_media_is_dropped_by_age_and_the_hop_recovers`);
  - a host that reads nothing never stalls the call or its relaying (from `a_member_whose_host_reads_nothing_still_relays_to_its_child`).
- **Model:** Receive (LoopNeverBlocks, NoDeliveryPastRevocation); AgeFloor NeverForwardStale.
- **Dependencies:** K1, K3.

**K8 ★ The send pipeline**
- **Inputs:** C.5; OLD av_call/frame.rs; av_call.rs:4195-4216 and 4482-4495 (keyframe pacing).
- **Outputs:** `call/send.rs`.
- **Tests:**
  - an audio frame over the budget is refused before sealing and consumes no sequence;
  - a keyframe of 1 MiB is cut into fragments that each fit the base budget;
  - every chunk fits a link at 1232 B and at 500 B (R4);
  - KeyframeWanted fires at most once a second.
- **Model:** EnvelopeCost ChargedIsWire.
- **Dependencies:** K1, K3, K5.

**K9 ★ CallCore, the driver and the Call API**
- **Inputs:** C.8; OLD FSD/AV_CALL_API.md §4.
- **Outputs:** `call/core.rs`, `call/driver.rs`, `call/mod.rs` (the C.8 API: join, publish, subscribe, set_key, reach, leave, end, events); `CallLinks` implemented on the hub.
- **Tests:** the av_call_805 intents without the MLS or the row:
  - a three-member room call over keyed links;
  - joining is membership by the store's roster answer (from `joining_is_membership_by_name`);
  - leave says left or backgrounded per stream, and end ends only this node's streams;
  - reach reports a peer's path, its parent per stream and its health, and fires on a path move;
  - a removed member hears nothing after the roll;
  - a late joiner hears every publisher;
  - a signed leave says why and a killed node is lost after the bound (from alm_mesh_stage2);
  - a member who never joins produces no path event;
  - a key change rolls every own stream before its next chunk.
- **Model:** Liveness (M8); ShedLiveness DeadDetectedWithin.
- **Dependencies:** K4, K6, K7, K8, and the `run_links` hub (Group 1 H-T9).

**K10 ★ The room witnesses (the release gate)**
- **Inputs:** OLD tests/alm_mesh_stage2.rs and av_call_805.rs (scenarios).
- **Outputs:** `tests/call_room.rs` on the mem net; `tests/call_rns.rs` (two or three RnsLinks on loopback, one through a forwarding seat).
- **Tests:**
  - six members hear a publisher whose whole uplink is capped;
  - four members hear the same;
  - a two-person call under a capped uplink engages STALE and the budget;
  - a call that starts on a capped uplink keeps every link;
  - a room where nobody relays hears every publisher directly;
  - a member unreachable directly is heard through a roster relay;
  - a share beside the camera is heard and ends alone;
  - every pair keeps both directions uncapped;
  - a call between two NATed members runs through the seat (rns).
- **Model:** the S-rows of CALLS_SOTA §11 that have a model.
- **Dependencies:** K9.

**K11 The punched-path witnesses**
- **Inputs:** OLD tests/av_call_nat_805.rs and direct_links_805.rs (the call rows).
- **Tests:**
  - a room call behind NAT runs over a punched interface (from `a_room_call_behind_t_runs_over_a_punched_interface`);
  - a member that cannot punch is heard through another member;
  - a punched link closed under a call comes back within seconds;
  - a move onto a lower-MTU path keeps every chunk sendable;
  - the old path's in-flight datagrams after a move are late-dropped only past the window.
- **Model:** DirectStanding (Group 3's).
- **Dependencies:** K10 and Group 3 T3 + T5. The stall guard (Group 3 D11/T9) must treat a link with media landing as not stalled; give it the `media_in` counter.

**K12 Model work, in parallel with no code dependency**
- TLC for Pacer (SP), Tree restated (ST), Receive restated (SR) and Liveness restated (SV). I found no results for any of them, per `EDGE_47_CALLS_DOCS.md` §d.
- Re-run Envelope at K = 7 with reorder reached, before P1.
- Owner: the model authors. The day-one code targets the scenario forms that are checked: M3, M8, PacerBucket `spec`, EstimateRate `pick`.

**Critical path.** K0 → K1 → (K7 ∥ K8, with K3 and K5 ready by then) → K9 → K10.
- K6 runs alongside from day 0 and is the longest single task. If it slips, K9 slips.
- K2 → K3 start at once. K4's trait is a day-0 stub.
- External gates on K9: the `run_links` hub (H-T9), `rooms` (for the real keys only, since `FixedKeys` unblocks the tests), the store-port `room_member` implementation, and verify's answer on the hop key (F.4).

---

## F. Risks and open questions

Item (i) is ruled. These remain.

1. **The av plane against shaping** (RETURN_DESIGN Group 2 c.6, :1352-1355: "A shaped link never carries a non-Channel lane; Datagram stays on the av plane"; section 0 item 2, "build one plane"). For the owner.
   - **Recommend:** day one, one plane. A call member's peer link is unshaped. Shaped-only nodes neither join nor accept call media (old `a_shaped_only_node_neither_joins_nor_accepts_call_media`).
   - `CallLinks::port` returns only an unshaped link, so the plane byte is additive later behind that one function.
   - Risk: two links per peer would each need their own punch under Group 3.
2. **A4 (≤ 64 kbit/s per audio copy) is missed on day one.** For the steward or owner.
   - With the double seal ruled to stay and the full header, 12 kbit/s LBRR d1 at 40 ms is 69.6 kbit/s (CM/CallCongestion.md:1849-1866, "today" with the 52 B header). The 26 B v2 seal adds 0.2 kbit/s, giving **about 69.8 kbit/s, 9 % over**.
   - P2 alone (skip leviculum's classical token under E1, about 53 B, a leviculum fork change, no edge wire change) gives about 59 kbit/s, which meets A4.
   - P3 is closed by the ruling.
   - **Recommend:** put P2 into the 47.0 cut if the fork's sealed-datagram packet context can land inside it. Every link-level wire change should land before older peers exist. Otherwise restate A4 for 47.0 at 70 kbit/s.
3. **Build target for the rate controller:** EstimateRate `pick` (bc1aaefa, checked) or Estimate.tla's spec (checked; needs the REPORT frame). For the owner or the model authors.
   - The ruling's "pacing stays as the old code ships it" I read as covering the pacer's behaviour on the wire. The revised controller is the brief's own instruction.
   - **Recommend:** `pick` on day one, fed by the hand-off-aged, all-traffic reading.
   - bc1aaefa is uncompiled, and its `take` order is the failing PacerBucket shape. K5 fixes both.
   - If "pacing as shipped" was meant to exclude the strict class queues of PacerBucket's spec, say so, because the shipped arrival-order take fails AudioNotStarvedByLower.
4. **The outer hop key.** For verify.
   - The double seal stays, but its key came from the retired transit KEX (`LinkTransit::seal_key`, OLD dispatcher.rs:443-446).
   - The new handshake's direction keys are `SessionKeys::seal_key/open_key(role)` (cirisverify d0e20f2 `transit.rs:362-375`). E1's Datagram-lane AES key is `link_seal_key(k_dir, link_id)` (:1525-1535).
   - Using either as the hop AEAD key under `outer_nonce` is a second AEAD construction on a key the first already uses or derives from. That is a cryptographic decision.
   - **Recommend:** verify exports a labelled derivation for the A/V hop key (an HKDF of `k_dir` with a distinct label and the link id), with a known answer.
   - Edge must not pick one itself. Until then K1 and K3 use a fixed test key, so nothing else waits.
   - The inner nonce is settled: the pinned verify exports `av_inner_nonce(epoch_dek, stream_id, epoch, chunk_seq, last)` (`ciris-verify-core/src/substrate/av_chunk.rs:133-167`, a 32-bit counter).
   - The pinned `ciris_crypto::stream_dek` is the MLS-exporter derivation and is not used. The ruled DEK is `rooms::stream_dek`.
5. **The audio stale bound: 400 ms or 800 ms** (CALLS_SOTA.md:250-252). For the steward.
   - **Recommend:** 400 ms for audio and 800 ms for video. It is one pacer constant.
6. **The layer-request carriage sentence** (CALLS_SOTA §5.1). For the CC.
   - **Recommend:** SUBSCRIBE carries the maxima from day one. Relays enforce them once the sentence is corrected; until then they forward all layers.
7. **The CC's plaintext budget figure.** "244 B: channel limit less 156" assumes the 25 B v1 seal. Under the v2 seal it is 245 B on a datagram and 243 B on the Channel. For the CC.
   - **Recommend:** the CC states it as "the link payload limit less the seal less 156", and edge fixes 245 at base (R4).
8. **The `room_member` verb's shape.** For the store-port authors.
   - It returns the member's hybrid verifying key with the answer, so the binding's bound signature verifies on one round trip.
   - It returns `Waiting` rather than `NotMember` while a roster row is held.
   - **Recommend** as written in C.2. If the store would rather keep keys apart, a second verb `member_key(peer) -> Option<HybridVerifyingKey>` works at the cost of one more round trip per binding.
9. **Seat load.** A call relayed through the one canonical seat costs about N(N−1) × copy rate: about 9 Mbit/s for 6 members at 300 kbit/s. For the owner.
   - **Recommend:** accept it on day one and watch the seat's egress gauges. Serve seats never take relay duty.
10. **Models not yet checked.** The restated Pacer, Tree, Receive and Liveness models have no results. Day one rests on their checked scenario forms (K12).
11. **The strict hop order turns a path move into a burst of loss.** This is the old shipped behaviour, kept by the ruling.
    - **Recommend, after day one:** feed `outer_nonce` the leviculum datagram sequence as `link_seq`. The receiver already gets that sequence, so the trial-open goes and reorder inside the window survives. No bytes on the wire change, but the counter convention does, so it needs the same "as shipped" waiver.

## Not found
- A formal model of the reorder window (OLD av_call.rs:1387-1609). None of the rules_453 headers names it.
- A receiver-driven keyframe request in the old code. KeyframeWanted is sender-local (OLD av_call.rs:4195-4216).
- A pinned N for full mesh against the tree in any document (AV_ALM_DESIGN.md:314 says "the criteria suite will pin it"; I did not find a pinned value).
