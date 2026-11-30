# A. Inventory of the old call stack (138f5afa)

Read from `git archive 138f5afa` (extracted to scratchpad/inv_old; nothing checked out). Line counts are `wc -l` at 138f5afa. Tie counts are `grep -c` per file: json = `serde_json`, mls = `openmls|realtime_av_mls|mls_`, persist = `ciris_persist`, kex = `transit_kex|ctkx|av_transit_handshake`, cap = capability bits. Models live in /home/emoore/CIRISEdge-callmodel/docs/design/call_congestion/ (CC = CallCongestion.tla; the rest are in rules_453/).

## A.0 Headline facts

1. **There were two A/V stacks** (FSD/TRANSPORT_INVENTORY.md:51-53, checked against the `use` lines at av_call.rs:98-122):
   - **The live stack:** `Call` (av_call.rs + av_call/{alm,frame,legs,rxmove}.rs) running the ALM controller (realtime_av_alm/controller/*). It sits on realtime_av.rs (the chunk and its seals), realtime_av_dispatcher.rs (`AvLinkSender`, `open_hop_outer`), realtime_av_runtime.rs (`LeviculumAvSender`, `MediaTtl`) and av_chunk_auth.rs.
   - **The older stack:** spine, relay SFU, leg choice, heal, join, capacity, capacity_estimator, delivered and transit_gate. `av_call.rs` references none of it. It is reached only from tests, pyo3, reticulum.rs:7758 (`relay_admits`) and reticulum.rs:9250 (`capacity_link_counters`).
2. **The older leaves are already slated for deletion, in writing:**
   - CIRISEdge-453/FSD/TRANSPORT_PRIMITIVES.md section 5.2 ("To delete before modelling"): "The older A/V stack (spine, relay forwarder, leg choice, heal, join, capacity, the older capacity estimator, delivered accounting, transit gate)". The same list adds `PeerBackoff`, "the direct-leg stall functions; the fountain codec and concealment on the call path".
   - EDGE_47_CLEAN_MESH.md:73 and :183 (task D: "the older call stack's leaves").
   - EDGE_47_FEATURE_LEDGER.md:348 marks them RETIRED. Row :347 retires the fountain on the call path and Opus PLC. Row :342 slates `PeerBackoff` for deletion.
   - realtime_av_alm/join.rs:3-7 calls itself "SUPERSEDED by controller ... no production caller".
3. **Media already rode unordered link datagrams.** Sends went through `link_handle(..).try_send_unordered_as(&sealed, MediaKind)` at realtime_av_runtime.rs:1826-1871, with the frame sealed on the E1 seal's `Lane::Datagram` (:1846). The limit was `link_datagram_mdu − SEAL_OVERHEAD` (reticulum.rs:691-694). Receives came in on `NodeEvent::LinkDatagramReceived` (reticulum.rs:12292, 18960, 20652). A peer without `CAP_LINK_DATAGRAMS` fell back to timed Channel frames (`try_send_timed`, RT:1785-1800). Section B owns the details.
4. **The capability bits** (controller/wire.rs:82-111): C3_V1, TIMED_FRAMES, RELAY, LINK_DATAGRAMS, LAYER_REQUEST, BINDING_V2, BACKLOG_STAMP. Every bit except RELAY only describes how old the peer is, so they get DELETED.
   - RELAY is a policy flag ("this member offers to relay") and stays as one bit in the new call control.
   - LAYER_REQUEST is a host lever waiting on a CC correction. Keep it as a host option, not as a capability bit.
   - The bits are used 10 (C3_V1), 9 (BINDING_V2), 7 (LINK_DATAGRAMS), 7 (LAYER_REQUEST), 5 (TIMED_FRAMES), 11 (RELAY) and 1 (BACKLOG_STAMP) times across av_call.rs, alm.rs, av_chunk_auth.rs and the runtime.
5. **egress_budget.rs:** work/47.0 is byte-identical to 138f5afa (636 lines; `git diff --stat` is empty). bc1aaefa adds +222/−23 (835 lines) and its own commit message says "not yet compiled". Its one non-pure tie is the tokio `task_local!` send class (`sending_as`, `current_send_class`, :136-167), which classifies replication sends.

## A.1 Table

Verdicts: **LIFT** = lift as is (pure, no ties); **CUTS** = lift with cuts (ties named); **REBUILD** (reason given); **RETIRE** (what supersedes it).

| File | Lines | What it does | Production callers | Witness tests | Model | Verdict |
|---|---|---|---|---|---|---|
| transport/av_call.rs | 7571 | Host call API (`Call::join/publish/frames/events/set_relay/request_layers`, :2590-3348) plus the whole async driver: dial and accept legs, hello, bindings, the C3 send/resend ladder, pump, reorder window (:1387-1609), uplink backlog (:4381), stamp (:4275), STALE (:4463), dial race (:4900-4990), call row (:1122-1335). | edge.rs, pyo3, edge_node | av_call_805 (15), alm_mesh_stage2 (48), av_call_nat_805 (14), av_call_record_805 (6) | LinkPath (dial race, StepShipped4531 cites av_call.rs:4914), UplinkBacklog (:4187-4219), RoomStamps (:4224-4260), StaleAtSender (:4235), AgeFloor (:146-161, :5953, :6663), SendClock (:4196, :7071), Receive | **REBUILD.** A 7.5k-line monolith mixing core and I/O. Ties: 14 persist (attestation fold :1223-1224), 1 serde_json (call row :1262), MLS `CohortGroup` + `ScopeLifecycle` (:98-101), cap bits, per-call derived addresses (`call_group_id` :1363). Pure pieces to lift: `call_stream_id` (:1350), hello (:1367-1385), `ReorderWindow` (:1387-1609), `is_stale_end_to_end` (:159), `MEDIA_STALE_BUDGET` (:146), `chunk_plaintext_budget` (:2873). The call row code (`ensure_actor_is_subject` :1002, `attendance_of` :1276) goes to the host and store: the library must not parse the row. |
| av_call/alm.rs | 6196 | `AlmState`: the per-call ALM controller state, synchronous with no I/O, `now_ms` passed in, seeded SplitMix64 (doc :1-10). Covers offers, subscriptions, forwarding, relay hold (:856-894), SendClock (:491-553), UplinkDrain (:438-466), stale_seen, the own-queue word. | av_call.rs only | alm_mesh_stage2 (all 48), av_call/tests.rs | Tree, ShedLiveness, ShedMovers, RoomStamps, RoomBuilt, StaleAtSender, UplinkBacklog, SendClock, AgeFloor (:1553-1567), RelayAdvert (:1722-1750), OfferAsLife, Liveness, CC | **CUTS.** Already a core. Cut: 51 cap-bit references and the legacy pre-C3 first-hand relay (7 "legacy/pre-C3" sites), `CANONICAL_AV_FALLBACK`/serve-seat (:567, :1912), peers keyed by string key id (move to a link/peer handle). Depends on load_ladder::ServiceTier (a survivor) and the controller. Where the model and the code disagree, the model's `fixed`/`spec` variant wins. |
| av_call/frame.rs | 678 | Frame fragmentation before the seal: an 8-byte marker `frag_index u16 ‖ frag_count u16 ‖ frame_seq u32` (:36), ≤4096 fragments (:41), ≤1 MiB (:46), 16 layer slots (:362), reassembly after the reorder window. | av_call.rs | frame_tests.rs (690 lines); alm_mesh_stage2 `framed_video_arrives_whole_and_audio_unmarked`, `a_keyframe_reaches_a_loaded_receiver_whole`, `framed_video_through_a_relay_arrives_whole_or_counted` | EnvelopeCost (one fragmenter) | **LIFT.** Pure. Make `framing = 1` the only mode for non-audio chunks and drop the v1/v2 framing switch. |
| av_call/legs.rs | 651 | Per-leg telemetry rows, published once a second. | av_call.rs | alm_mesh_stage2 `every_leg_reports_its_path_and_mdu` | none | **CUTS.** Lift onto the new call driver's counters. |
| av_call/rxmove.rs | 330 | ReceiverMoves RM1-RM7, `LatencyFloor` (:51-58), mover choice (:193-217). Pure, clocks passed in. | alm.rs | av_call/tests.rs; alm_mesh_stage2 `a_capped_publishers_children_move_themselves_and_come_back`, `a_receiver_whose_own_downlink_is_slow_does_not_move` | AgeFloor, ShedMovers, CC rows RM1-7/N4 | **LIFT.** Imports only `StreamId` and `hash_rank`. |
| av_call/tests.rs | 1273 | Unit tests for av_call. | n/a | n/a | n/a | Lift the intent with the cores. |
| transport/av_chunk_auth.rs (+tests 1516) | 2133 | Per-chunk source authentication. Per-(stream, epoch) ephemeral Ed25519 `ChunkSigner` (:682), hybrid-signed `StreamKeyBinding` v1/v2, `CSKB` parts (:472-493), `BindingAssembler`, `ChunkAuth::accept_binding` (:1721) and `check_timed` (:2064), `BacklogStamp` (:761-860). | av_call.rs, edge.rs, pyo3, wire_bytes | av_chunk_auth/tests.rs (KATs); av_call_805 `a_member_cannot_forge_another_members_stream_through_a_relay`; alm_mesh_stage2 `a_v1_peer_behind_a_v2_relay_still_binds_and_hears` (retires with v1) | Envelope (handle encoding), EnvelopeCost (relay forwards only verified), Liveness (stamp `sig_ok`), RoomStamps | **CUTS.** Keep the cryptography exactly (A.3). Cut: 4 persist refs (`StreamKeyVerifier for FederationDirectory`, `verify_hybrid_via_directory`, `DirectoryKeys` :1387-1416). These become a port: "verify this hybrid signature by this key id" through store_port. Also cut: the MLS member check (the roster comes from the store), the v1 binding domain and its dual send (`CAP_BINDING_V2`, 8 v1 sites), and the `CohortGroup` doc ties. |
| transport/av_call_key.rs | 270 | Stream DEK = HKDF-SHA256(MLS-Exporter seed, info = `"ciris-stream-dek/v1" ‖ "av-"+hex(stream) ‖ u64_be(epoch)`) (:104-143). | av_call, chunk_auth, runtime, mls/cohort_group | own unit tests (label KAT :197-204) | none | **REBUILD** as the `CallKeys` implementation. Tie: MLS `CohortGroup::stream_key_seed`. The HKDF info layout can be kept if the authors derive from the room key. |
| transport/av_keep.rs (+tests 346) | 620 | The keep/recording path: one DEK per (stream, epoch) registered with persist when a stream is kept (`history_on_join: full`, `set_keep`); `KeptAvPublisher`, `StreamDekRegistrar`. | av_call.rs, edge, pyo3, runtime | av_call_805 `budget_keep_refused_and_no_key_door`; keep/tests.rs | none | **RETIRE for day one; REBUILD later.** Ties: 4 persist, 3 MLS. A later version is a host-side writer of opaque rows through store_port. |
| transport/av_attribution.rs | 575 | Per-frame A/V attribution verdicts kept off the event loop (Rooted ∧ owns_key + hybrid binding gate), written to Receive.tla `fixed`. | av_sink, reticulum, observability | av_call_805 `a_hello_before_attribution_waits_and_the_leg_comes_up_first_time` | Receive | **RETIRE.** Superseded by mesh/peer.rs, which hands up only attributed links. The Receive.tla properties (LoopNeverBlocks, NoDeliveryPastRevocation, HoldBounded) carry over to the call receive driver plus the store's standing push. |
| transport/av_sink.rs | 1054 | Routes `LinkDataReceived`/`LinkDatagramReceived` off the transport's single event receiver to the A/V plane. Inbound queues 64/1024 (SINK:71/188). | reticulum, av_call | av_spine_live_node_805 `av_chunks_ride_the_replicating_node_805`, `a_quiet_av_link_is_reaped_and_a_live_one_is_not_853` | none | **REBUILD** as the datagram/frame-kind demux on the peer channel. Tie: 2 old KEX refs. |
| transport/av_backpressure.rs | 576 | `CongestionRegistry` fed from leviculum `PeerCongested`, plus `PeerBackoff`. | dispatcher, reticulum | none | Pacer (`SendRefused`) | **CUTS** (survives on work/47.0). Delete `PeerBackoff` (18 refs; no production caller, TRANSPORT_INVENTORY.md:55, ledger :342). |
| transport/av_leg_choice.rs | 441 | The subscriber chooses the direct or the relay leg. | runtime, reticulum:7758 | direct_links_805 `a_subscriber_moves_between_relay_and_direct_legs_and_back` | none | **RETIRE.** Slated in TP 5.2. Superseded by RETURN_DESIGN Group 3, where the same link moves onto the punched path. |
| transport/av_spine.rs (+tests 1045) | 1300 | The older one-call runtime (join → media → heal) over `AvSession`. | runtime, av_sink only | realtime_av_spine_e2e | none | **RETIRE** (TP 5.2). Superseded by `Call`. |
| transport/av_transit_handshake.rs (+tests 291) | 518 | The hybrid transit KEX that ran as every link's first frame (13 KEX refs). | link_seal, reticulum, many | direct_links_805 `the_transit_kex_refuses_a_false_claim_and_a_missing_pair_by_name` | LinkBringUp (new) | **RETIRE.** Superseded by mesh/handshake.rs and seal.rs. |
| av_addressing.rs | 172 | A per-call scoped address from the `AvSession` MLS group (#499). | edge, runtime, sink, spine, reticulum | none direct | LinkPath (epoch-rolled call address) | **RETIRE.** In the new tree a call rides the one peer link (dialer.rs). No per-call address and no MLS. |
| transport/alm_link.rs | 243 | What ALM reads from the transport: per-link delivery telemetry (lv#35), timed-frame expiries (lv#94), relay routes (lv#91). | reticulum, av_call | indirect | Estimate (reading), SendClock | **CUTS.** Becomes link-stats events/queries on the `LinkLayer` (bytes_delivered, oldest_unacked, srtt). Drop timed-frame expiries: no timed Channel media. |
| transport/egress_budget.rs | 636 (bc1aaefa: 835) | One node rate R. Delay AIMD, then (bc1aaefa) a cut to 0.95 × delivered and a 1.1× probe. Token bucket in Control > Audio > Video > Bulk order with a bulk floor; `BudgetCore` is pure with the clock passed in. | reticulum `wait_egress` :8871, `follow_egress_budget` :8807, av_call, replication | budget unit tests; alm_mesh_stage2 `a_two_person_call_under_a_capped_uplink_engages_stale_and_the_budget`, `six_members_hear_a_publisher_whose_whole_uplink_is_capped` | EgressBudget (R28), EstimateRate (rate), Estimate (reading), PacerBucket, BulkPacers, Classes | **CUTS.** Take bc1aaefa's `BudgetCore` (compile and check it to EstimateRate `spec`). Cut the `task_local!` send class (:136-167) into an explicit class argument. |
| transport/realtime_av.rs | 2101 | `SealedAvChunk` (52-byte header :330-420), `seal_av_inner`/`open_av_inner` (AES-256-GCM, nonce from ciris_verify_core :508), `seal_av_outer`/`open_av_outer` (hop AEAD, nonce from (link_id, link_seq) :512-521, :744-760), codec ids (:181-208), `ReceiverLayerPolicy`, `RealtimeFanout` (older, RAV:953-1040). | everywhere | relay_multi_tier_inner_byte_identity (5) | Envelope (header), EnvelopeCost | **CUTS.** Lift the chunk header, codec/layer, the inner seal and its nonce, and `ReceiverLayerPolicy`. Decide the outer hop AEAD (open question: it doubles the seal's Datagram lane, 16 B per chunk, and its implicit `link_seq` trial-open, `open_at_first_counter` DSP:434, is a second replay window). Retire `RealtimeFanout`. Note: realtime_av.rs:502-506 records that verify v20 deprecated `inner_nonce` in favour of the CC 5.3.3.1 STREAM nonce. The switch "lands with the A/V spine", so it is still owed and is a wire change to make once, on day one. |
| transport/realtime_av_dispatcher.rs | 2052 | Layer-2 async driver: the `AvLinkSender`/`AvLinkReceiver` traits (:293), `AvSubscriberLink` with the per-link outer key and `link_seq` (:448-459), `open_hop_outer` (:252), fan-out. | av_call, runtime, sink, keep, reticulum | realtime_av_dispatcher_e2e (5) | none | **REBUILD.** async-trait over the old transport. The fan-out becomes the call driver's forward over `LinkLayer`. Tie: 2 KEX refs. |
| transport/realtime_av_runtime.rs | 2405 | `LeviculumAvSender` (:1595-1900: `try_send_unordered_as`, `try_send_timed`, channel/datagram limits, `MediaTtl`, direct-path guard, outbound liveness), inbound queues 256/1024 (RT:1445/1488/2043), the older spine glue. | av_call, reticulum, edge_node | av_spine_live_node_805; av_call_nat_805 `a_lost_datagram_is_never_resent_and_the_hop_resyncs_past_it`, `the_datagram_lever_off_keeps_new_legs_on_the_channel` (retire), `a_member_on_an_older_build_gets_its_media_on_the_channel` (retire) | Pacer | **REBUILD.** The datagram send moves into rns.rs behind a new `LinkLayer::send_datagram`. The timed-Channel fallback is RETIRED (it existed only for peers without lv#102). Ties: 4 MLS, 2 persist, 1 cap. |
| transport/realtime_av_relay.rs | 1503 | Older SFU `RelayNode` with a roster and an address-rotation window. | older stack, pyo3 | relay_multi_tier_inner_byte_identity | none | **RETIRE** (TP 5.2 "relay forwarder"). Superseded by ALM forwarding in alm.rs:1572 / AC:6687. |
| transport/realtime_av_mls.rs | 2403 | openmls 0.8.1 X-Wing MLS wrapper (101 MLS refs), used by `CohortGroup`. | mls/*, session, keep, runtime, pyo3 | realtime_av_spine_e2e | none | **RETIRE.** No MLS on the wire in 47. `CallKeys` replaces it. |
| transport/realtime_av_session.rs | 1865 | `AvSession`: per-stream MLS epoch rekey (61 MLS refs). | spine, keep, addressing | realtime_av_spine_e2e | none | **RETIRE.** It was the pre-item-5 per-stream group (av_call_key.rs:3-5). |
| realtime_av_alm/controller/mod.rs | 597 | The controller core: config (hysteresis 0.20, dwell 10 s, failover 2 s, join jitter 1 s, CMOD:266-277), `hash_rank`, `ControlMsg`. | alm.rs, av_call | closed_loop_sim (cfg(test)) | Tree | **LIFT.** One `use` (StreamId). Remove 3 cap mentions. |
| controller/admission.rs | 2552 | C2: `usable = min(commit·advertised, measured) − committed − reserve`; admit/refuse/shed over a ledger; shed by hash rank (:1325-1372). | alm.rs | closed_loop_sim; alm_mesh_stage2 `c3_admits_and_a_closed_relay_refuses_by_name`, `a_capped_publisher_sheds_to_one_child_and_the_rest_are_relayed` | Tree, ShedMovers | **LIFT** (drop the canonical class 5 %, ADM:150, if serve seats never relay). |
| controller/selector.rs | 2896 | C4: one parent selector per (node, remote stream), primary plus warm standby, randomised join, failover/MBB, offer-as-life (:1342-1440), late move. | alm.rs | alm_mesh_stage2 `a_closed_primary_link_fails_over_on_a_live_call`, `a_relay_that_turns_off_hands_its_children_to_another_relay` | OfferAsLife, RelayAdvert (:429), ShedLiveness, RoomBuilt (:1405-1440), Tree | **LIFT** (0 cap refs). One `direct_path` reference to cut. |
| controller/path_meter.rs | 916 | C1: receive-side `PathMeter` (rate, loss, burst, latency above floor, RFC 3550 jitter, RTT) and sender `EgressMeter` (PM:411-555). | alm.rs, av_call | closed_loop_sim; alm_mesh_stage2 `a_layered_standby_is_not_read_as_lossy_on_a_live_call`, `a_primary_dropping_base_is_read_as_lossy_on_a_live_call` | Estimate, Feedback | **LIFT.** |
| controller/peer_state.rs | 220 | C6: Available/Degraded/Suspected/Down. | selector | unit | Liveness, ShedLiveness | **LIFT.** |
| controller/decision_log.rs | 228 | C7: SHA-256 fold of decisions, a replayable log. | alm.rs | unit | none | **LIFT.** |
| controller/wire.rs | 791 | C3 `CALM` frame: CAPS/SUBSCRIBE/UNSUBSCRIBE/ADMIT/REFUSE/SHED/OFFER/STAMP (:9-27). | av_call, alm | unit; docs/alm_calm_wire.md | none | **REBUILD** as a fixed binary layout under the link seal. Delete CAPS and all cap bits (26 refs) except a relay flag in OFFER. OFFER's ancestry carries UTF-8 key ids (≤8 × ≤256 B, :120-123): keep it, or replace it with fixed 16-byte peer hashes. |
| realtime_av_alm/closed_loop_sim.rs | 3150 | Closed-loop sim (per-node uplink FIFO); grades the controller LS1-5. | cfg(test) only (mod.rs:89-94) | itself | CC (shape) | **LIFT** as a test harness (ledger: PLANNED-LATER). 26 cap mentions to cut. |
| realtime_av_alm/sim.rs | 1953 | DST sim of the older primitives (imports capacity, heal and join, :81-88). | cfg(test) | itself | none | **RETIRE** with the leaves. |
| realtime_av_alm/capacity.rs | 1116 | Signed `RelayCapacity` advert (5 serde_json). | sim, join, heal, delivered; holonomic/deterministic_topology | unit | none | **RETIRE** (TP 5.2). OFFER headroom (C3) supersedes it. |
| realtime_av_alm/capacity_estimator.rs | 1029 | Passive uplink capacity estimate used to sign the advert. | reticulum.rs:9250 only | unit | none | **RETIRE** (TP 5.2). EgressBudget/EstimateRate supersedes it. |
| realtime_av_alm/delivered.rs | 1421 | `capacity:relay_delivery:v1` delivered-vs-claimed accounting (18 persist, 6 serde_json). | none on the call path | unit | none | **RETIRE** (TP 5.2). Never live (memory: relay receipts not live). |
| realtime_av_alm/heal.rs | 654 | ALM-C multi-parent re-parenting. | mod.rs, sim | unit | none | **RETIRE** (TP 5.2). Superseded by the C4 selector. |
| realtime_av_alm/join.rs | 831 | ALM-B stateless parent finder (herds: 500/500). | none ("no production caller", :3-7) | unit | none | **RETIRE** (TP 5.2). Superseded by C2 + C4. |
| realtime_av_alm/transit_gate.rs | 588 | Fail-closed `infra:transport` hop-eligibility gate (17 persist, 3 serde_json). | replication/accord_relay_gate, bridge | unit | none | **RETIRE** (TP 5.2). Relay eligibility comes from the room roster (store) plus the C2 admission. |
| realtime_av_alm/mod.rs | 119 | Module root. | n/a | n/a | n/a | Retire with the leaves; keep controller/. |
| realtime_av_codec/{av1,opus_voice,mod}.rs | 728/676/46 | rav1e/dav1d and libopus adapters behind feature flags. | not on the call path (av_call does not import them) | unit | none | **RETIRE from the library core** (the host encodes; ledger :346 PLANNED-LATER as an optional adapter). |
| realtime_av_codec/fountain.rs | 1202 | RaptorQ wrap/unwrap. | holonomic | unit | none | **RETIRE** on the call path (TP 5.2, ledger :347). |
| transport/media_path.rs | 1879 | `MediaPathFailed/Restored` events and the one place the NAT cause is decided (4 serde_json). | av_call, edge, ffi | av_call_nat_805 `a_failed_media_path_says_why_once_and_is_restored` | none | **CUTS.** The pure decider stays. Cut the JSON report into a typed event. |
| transport/direct_path.rs | 2249 | #805 item 8: direct link proposals for call members over leviculum direct links; `DirectPathGuard`. | reticulum, av_call, selector, runtime | direct_links_805 (42); av_call_nat_805 `a_room_call_behind_t_runs_over_a_punched_interface`, `a_member_that_cannot_punch_is_heard_through_another_member`, `a_punched_link_closed_under_a_call_comes_back_within_seconds` | DirectStanding, PunchTrust | **RETIRE from calls.** Superseded by RETURN_DESIGN Group 3 (T1-T5): the call needs no direct-path code of its own. `direct_leg_stalled`/`fall_back_from_direct` had no production caller (TRANSPORT_INVENTORY.md:57). |
| transport/relay_tier.rs | 439 | Roster relays before the canonical in leviculum's relay table (lv#91). | reticulum, telemetry | relay_roster_752 | none | **Not a calls module.** Transport route choice. Defer to RETURN_DESIGN. |
| telemetry/call_legs.rs | 416 | OTLP `ciris.edge.call.*` per-leg series. | av_call, pyo3 | unit | none | **CUTS** (survives per ledger :340). |

Inside reticulum.rs (1.4 MB, not a calls file; call-relevant sites only):
- `open_av_link*` (:6183-6858) and `accept_av_arrival` (:6858): A/V legs dialled on derived call addresses. **RETIRE**: the call rides the peer's one link.
- `wait_egress` (:8871-8899): bulk paced on the budget at `wire = bytes + bytes/7 + 64`. BulkPacers.tla. **CUTS** into the egress driver.
- `follow_egress_budget` (:8807-8832): pushes R × `EGRESS_PACE_OVER_BUDGET`, the floor and the media age bound into the leviculum egress scheduler (`set_egress_rate`, `set_egress_floor`, `set_egress_media_age_bound`). **Keep as is** in rns.rs.
- `egress_own_queue_age_ms` (:8843): the own-queue word across Control/Proof/LinkSetup/Audio/Video. **Keep as is** in rns.rs.
- `scheduler_class` (:920): First → Control, Bulk → Bulk.
- **The pacer and the class queues are leviculum's, not edge's.** They are leviculum-std `egress.rs` (`EgressClass`, `MediaKind`), as described in the BulkPacers.tla header and TRANSPORT_INVENTORY.md:48. Edge's own "pacer" is egress_budget's token bucket. No `Pacer` or `ClassQueue` struct exists in edge src (grep of the old tree, not found).

Not part of calls, but name-adjacent:
- `link_shaping.rs:3033` `enable_capacity_reports` is shaping free-slot reporting, not call capacity.
- `Hold.tla` models the mailbox holder for an absent owner. The **call** relay hold (alm.rs:856-894: `hold = uplink_stall || (relay_hold && budget_in_force)`, then `shed_all_now` with `ShedReason::OverCommitted`) is modelled by ShedLiveness.tla and Tree.tla. The Hold.tla header was read; it is not this hold.

## A.2 Older-stack leaves (the deletion list), consolidated

av_spine (+tests), realtime_av_relay, av_leg_choice, realtime_av_alm/{heal, join, capacity, capacity_estimator, delivered, transit_gate, sim}, realtime_av_session, realtime_av_mls, av_addressing, `PeerBackoff`, `direct_leg_stalled`/`fall_back_from_direct`, the fountain and Opus PLC on the call path.

Their witnesses retire with them: realtime_av_spine_e2e, realtime_av_dispatcher_e2e, relay_multi_tier_inner_byte_identity (except the "a relay never holds the DEK" intent, which is worth keeping as a sentence test).

These have **no production caller**:
- join.rs (self-declared);
- delivered.rs;
- heal.rs (sim only);
- sim.rs (cfg(test));
- capacity_estimator.rs (only reticulum.rs:9250 `capacity_link_counters`);
- `PeerBackoff`;
- the codecs;
- the fountain.

## A.3 Exact constructions to lift

### StreamId
`SHA-256("ciris-edge:call-stream:v2" ‖ utf8(room) ‖ utf8(publisher) ‖ join_nonce[32])`, with no length prefixes (av_call.rs:1347-1357). A nonce whose stream id starts `CSKB 01` or `CALM 01` is re-drawn (`collides_with_binding_part`, `collides_with_control_frame`).

### Stream hello (av_call.rs:200-204, 1367-1385)
`"CHLO" ‖ 0x01 ‖ stream_id[32]`, 37 bytes, unsigned. It is the first frame on a publisher's leg. Note: `wire_bytes.rs` holds no frame layouts. It is the byte ledger, and only classifies the tags `CHLO`/`CSKB`/`CALM` at :387-389 and :418.

### Chunk header (realtime_av.rs:330-420): the fixed 52 bytes

| Bytes | Field |
|---|---|
| 0..32 | stream_id |
| 32..40 | epoch u64be |
| 40..48 | chunk_seq u64be |
| 48 | codec_id (0x01 AV1-SVC, 0x02 JPEG-XS, 0x03 MDC, 0x04 temporal-layered, 0xFF opaque/audio, :181-208) |
| 49 | spatial |
| 50 | temporal |
| 51 | quality |
| 52.. | `OuterAEAD_transit(inner_aead ‖ trailer)` |

- The header fields are not AEAD inputs (:598).
- The minimum ciphertext is 32 bytes (two tags).
- `0xFF` requires layer (0,0,0); `0x04` requires spatial = quality = 0 (:612-619).

### Inner seal
- `AES-256-GCM(epoch_dek, nonce = ciris_verify_core::substrate::av_chunk::inner_nonce(stream, epoch, seq))`. The nonce is `SHA-256("CIRIS-AV-INNER-V1" ‖ stream ‖ epoch ‖ seq)[..12]` (:484-510).
- Deprecated in verify v20. The STREAM nonce switch is owed (:502-506).

### Outer hop seal
- `AES-256-GCM(link seal key, nonce = av_chunk::outer_nonce(link_id, link_seq))` (:512-521, :744-760).
- `link_seq` is implicit: it is not on the wire. The receiver trial-opens candidates around the expected counter (`open_at_first_counter`, dispatcher.rs:434-440).
- On top of this the frame also takes the E1 link seal (version 1 + counter 8 + tag 16 = 25 B, Lane::Datagram).

### Trailer v2 (av_chunk_auth.rs:113-134, 509-522, 724-755): 72 bytes
```
msg = "ciris-edge:av-chunk-sig:v2"(26) ‖ stream_id(32) ‖ u64be epoch ‖ u64be chunk_seq
      ‖ codec_id ‖ spatial ‖ temporal ‖ quality ‖ u64be source_ms ‖ inner_aead (incl. its 16 B tag)
trailer = u64be source_ms ‖ Ed25519.sign(chunk_key[stream,epoch], msg)     (8 + 64)
```
- The trailer sits after the inner ciphertext and inside the outer seal. A relay opens only the outer seal, verifies, and forwards the inner unit and the trailer byte for byte.
- The chunk key is `ChunkSigner::generate` (:682), a fresh `Ed25519Signer::random()` per (stream, epoch), dropped at the roll.
- Verification uses `verify_strict`.
- Verification order (doc section 2.3):
  1. a part goes to the assembler;
  2. parse;
  3. open outer;
  4. look up the bound key for (stream, epoch), else `av_chunk_unbound`;
  5. a body under 72 bytes is `av_chunk_trailer_missing`;
  6. verify, else `av_chunk_trailer_invalid`;
  7. a relay forwards only if it relays, the hello named the stream, and the verified publisher is the link's peer;
  8. a receiver then takes the DEK and opens inner.
- No store read on the chunk path. The two newest epochs are held per stream.

### StreamKeyBinding (docs/av_chunk_auth_wire.md section 1; code :132-134, 1060-1123)
- Body:
  - `version u8 (1|2)`
  - `‖ u16be len ‖ room utf8`
  - `‖ u16be len ‖ publisher key id utf8`
  - `‖ join_nonce[32]`
  - `‖ stream_id[32]`
  - `‖ u64be epoch`
  - `‖ chunk_key[32]`
  - v2 only:
    - `‖ codecs (u8 n ≤8; n × class u8 ‖ u16be len ‖ ascii token 1..32)`
    - `‖ replaces (u8 0|1 [‖ stream_id 32])`
    - `‖ end u8 (0 live, 1 left, 2 left-backgrounded, 3 stream ended)`
    - `[‖ final_seq u64be if end≠0]`
    - `‖ kind u8 (0 media, 1 share)`
    - `‖ framing u8 (0|1)`
- Then: `‖ u16be 64 ‖ sig_ed25519 ‖ u16be n ‖ sig_ml_dsa_65 (3309)`.
- `signed_bytes = "ciris-edge:av-stream-key:v1"` or `":v2"` ‖ body (:1108-1116).
- The hybrid signature is bound: `sig_ed = Ed25519(fed key, signed_bytes)` and `sig_mldsa = ML-DSA-65(fed key, signed_bytes ‖ sig_ed)` (identity::sign_bound_hybrid). It is verified Strict through the directory.
- Size is 3486 + |room| + |publisher| bytes; at most 8192 bytes.
- Acceptance order:
  1. parse;
  2. the seen-ring of 128 ids;
  3. room equals the call's room;
  4. the stream id re-derives;
  5. the publisher is a member (its source becomes the store's roster);
  6. the hybrid verify;
  7. install: two newest epochs per stream, four streams per publisher, stale refused.
- Re-announced every 10 s (`BINDING_REANNOUNCE` :493), at every roll before the first chunk, and after each hello.
- Part: `"CSKB" ‖ 0x01 ‖ id = SHA-256(binding)[0..8] ‖ index u8 ‖ count u8 (1..64) ‖ payload`.
  - The header is 15 bytes; payload = link limit − 15, at least 64.
  - At most 4 bindings in flight per link.
  - Parts ride reliably (Channel).

### BacklogStamp (:761-860): 124 bytes
`stream[32] ‖ u64be epoch ‖ u64be sent_ms ‖ u32be backlog_ms ‖ u64be last_sealed_seq ‖ Ed25519 sig[64]`, signed by the chunk key over `"ciris-edge:av-backlog-stamp:v1" ‖` the first 60 bytes. A relay forwards it byte for byte.

### Fragment marker (frame.rs:36-46)
`frag_index u16be ‖ frag_count u16be ‖ frame_seq u32be`, at the start of the plaintext of every non-0xFF chunk on a `framing = 1` stream.

### Budget arithmetic (doc section 3)
- `channel_limit = min(mdu−6, 65535) − 25`.
- `AV_CHUNK_WIRE_OVERHEAD = 84` (52 + 2 × 16). The plaintext max is limit − 156 with the trailer.
- At MTU 500: MDU 431, limit 400, plaintext 244, fragment media 236.
- TRANSPORT_INVENTORY.md:271-293 tallies a 246 B frame at 532 B on the wire (AC:4432). The "402-byte datagram / 246 B frame" check is section B's work.

### C3 CALM (wire.rs:9-27)
`"CALM" ‖ ver 1 ‖ kind ‖ body`, with these kinds:

| Kind | Body |
|---|---|
| CAPS 01 | caps u32 |
| SUBSCRIBE 02 | stream ‖ role ‖ flags [‖ mode ‖ 3 maxima] |
| UNSUBSCRIBE 03 | stream |
| ADMIT 04 | stream ‖ role |
| REFUSE 05 | stream ‖ reason ‖ retry_after u32 |
| SHED 06 | stream ‖ reason |
| OFFER 07 | stream ‖ depth ‖ forwarding ‖ headroom u64 ‖ fwd_headroom u64 ‖ upstream_latency u32 ‖ n ‖ n × (u16 len ‖ key id) |
| STAMP 08 | 124 B |

## A.4 Not found
- A recorded TLC result for Envelope.tla's rows SX-seq-*/SX-handle-* (defined at rules_453/rows_453.py:342-355; looked in results/ and rules_453/reviews/). Treat the short-handle link encoding as **unchecked**, which means day one uses the full 52-byte header.
- A formal model for the reorder window (av_call.rs:1387-1609; 40-400 ms, prior 50 ms). None of the rules_453 headers names it.
