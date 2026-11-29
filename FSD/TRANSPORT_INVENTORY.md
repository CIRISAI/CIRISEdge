# Transport mechanism inventory (edge 1949c70d, leviculum v0.34.0+ciris.5 @ 1af9a23)

**Status:** taken 2026-11-29 by read-only search for [`TRANSPORT_PRIMITIVES.md`](TRANSPORT_PRIMITIVES.md) section 5. Items marked **[checked]** were confirmed against the source; the rest are search results and each is re-read before it is acted on.

Nothing was built or run.

## Path key

**Edge** paths are relative to `src/`. The `transport/` files are abbreviated:

| Group | Abbreviations |
|---|---|
| Call core | `AC`=av_call.rs · `ALM`=av_call/alm.rs · `FR`=av_call/frame.rs · `LG`=av_call/legs.rs · `RX`=av_call/rxmove.rs |
| Realtime A/V | `RAV`=realtime_av.rs · `RT`=realtime_av_runtime.rs · `DSP`=realtime_av_dispatcher.rs · `REL`=realtime_av_relay.rs · `MLS`=realtime_av_mls.rs |
| ALM controller | `CMOD/ADM/SEL/PM/PS/WIRE` = realtime_av_alm/controller/{mod,admission,selector,path_meter,peer_state,wire}.rs |
| ALM, older stack | `CAP/CE/DEL/HEAL/JOIN/TG` = realtime_av_alm/{capacity,capacity_estimator,delivered,heal,join,transit_gate}.rs |
| Codecs | `FTN/OPUS` = realtime_av_codec/{fountain,opus_voice}.rs |
| Other A/V | `AUTH`=av_chunk_auth.rs · `BP`=av_backpressure.rs · `SPINE`=av_spine.rs · `SINK`=av_sink.rs · `LC`=av_leg_choice.rs · `KEY`=av_call_key.rs · `HS`=av_transit_handshake.rs · `AL`=alm_link.rs · `MP`=media_path.rs |
| General transport | `RET`=reticulum.rs · `EB`=egress_budget.rs · `LSH`=link_shaping.rs · `LS`=link_seal.rs · `LK`=link_keying.rs · `LST`=link_stall.rs · `DP`=direct_path.rs · `FF`=frame_fragment.rs · `SAF`=store_and_forward.rs · `RF`=route_fetch.rs |

Files outside `transport/` are written as their path under `src/`.

**Leviculum** paths are relative to `the leviculum checkout at 1af9a23, `:

| Abbreviation | Path |
|---|---|
| `lc/` | leviculum-core/src/ |
| `ls/` | leviculum-std/src/ |
| `CH` | lc/link/channel/mod.rs |
| `LNK` | lc/link/mod.rs |
| `LM` | lc/node/link_management.rs |
| `TR` | lc/transport.rs |
| `K` | lc/constants.rs |
| `EG` | ls/egress.rs |
| `DRV` | ls/driver/mod.rs |

## Findings to read first

1. **[checked] A reply-path send can pay the egress budget twice.**
   - `send_on_reply_path` calls `wait_egress` at RET:12128.
   - Its fallback `self.send(...)` at RET:13403 calls `wait_egress` again at RET:12115.
2. **[checked] Shaper emissions go out with plain `.send()`** at RET:19493, not with `send_as(scheduler_class())`. Shaper cover traffic and real emissions are never charged to the egress budget. Onion publish/forward (RET:9158, RET:19307), scoped-lease sends (RET:6042) and http.rs are not charged either.
3. **[checked] Forwarded chunks are overcharged relative to own chunks.**
   - The meter charges `inner_ciphertext.len()+84` for a forward (AC:6756) against `plaintext+84+72` for an own chunk (AC:4523).
   - The budget charges `chunk_wire_bytes(inner_ciphertext.len())` (AC:6744). `chunk_wire_bytes` adds 84+72+25+75+28 (AC:4433-4439).
   - `AV_CHUNK_WIRE_OVERHEAD` already includes both AEAD tags (RAV:848). If, as the A/V explorer reports, the inner ciphertext carries the 72 B trailer (AUTH:745-749), forwards are overcharged by 16 B in the meter and by 88 B in the budget.
4. **[checked] The leviculum scheduler's floor and media age bound are overridden by edge.**
   - Leviculum defaults are `DEFAULT_FLOOR_MIN_BPS=4000` (EG:244) and `DEFAULT_MEDIA_AGE_BOUND=800ms` (EG:246).
   - edge pushes 8000 bps and `MEDIA_STALE_BUDGET` instead (RET:8820-8832).
5. **[checked] Doc/code drift on `CHANNEL_MAX_TRIES`.** It is 5 in leviculum (K:511). FSD/REPLICATION_ROUND_CORRELATION.md:63 says 8.
6. **There are two A/V stacks.**
   - The live one: `Call` (AC, ALM) with the controller (ADM/SEL/PM/PS/WIRE) over DSP, RT and AUTH.
   - An older one: SPINE, REL, LC, HEAL, JOIN, CAP, CE, DEL and TG. AC references none of these. They are reachable only from tests, pyo3, RET:7758 (`relay_admits`) and RET:9258 (`capacity_link_counters`).
7. **Mechanisms with no production caller:**
   - `BP::PeerBackoff`. **[checked]** Its only other reference is a doc comment at DSP:116.
   - FF CNAK/RetransmitBuffer ARQ (only replication/sim.rs uses it).
   - `transport/addressing.rs::ReplayWindow`.
   - `DP::direct_leg_stalled` and `fall_back_from_direct` (tests only).
   - The onion liveness feeder and the layer-deal install.
   - FTN and OPUS PLC (not on the call path).
   - The LXMF propagation client (tests only).
   - `FederationSession`.
   - Store-and-forward is wired only through `with_store_and_forward` (tests and pyo3).
8. **`rate_limit.rs` is used by no transport limiter.** Its only callers are first_contact.rs, invite_gate.rs and replication/bridge.rs.

---

## 1. Rate and capacity estimators and meters

| Name | Where | Traffic | Key constants | Reads → controls | Overlaps |
|---|---|---|---|---|---|
| **EgressBudget R** (delay AIMD) | EB:165 `BudgetCore`, `observe` EB:213, `delivered_estimate` EB:269 | All own egress: control, audio, video, identity bulk | MD_ABOVE_MS 200 (EB:62), AI_BELOW_MS 100 (EB:64), MD_FACTOR 0.7, MD_EVERY 500 ms, MD_SPACING_MAX 1 s, AI_FLOOR 8000, AI_DIVISOR 32, MIN_BPS 64000, LIFT_AFTER 3 s, LIFT_USE 0.6, CUT_TO_DELIVERED 0.95, PROBE_AFTER 250 ms, PROBE_FACTOR 1.1 (EB:62-103) | Call uplink backlog in ms (AC:4395) → R, which drives the token bucket and the leviculum rate (RET:8809) | Fed only by A/V. In series with ADM and EgressMeter on own media. MD_ABOVE 200 = UPLINK_BACKLOG_MS |
| **EgressMeter** (C1, sender) | PM:411; `on_sent`/`on_dropped`/`on_delivered`/`roll`/`verdict` PM:442-555 | Call media and forwards (AC:5472, AC:7403-7404) | UPLINK_SPAN 30 s (PM:353), MIN_WINDOWS 5, REFUSED_SHARE 0.05, REFUSAL_WINDOWS 3, PERCENTILE 10, SAFETY_MARGIN 0.75 (PM:356-368); meter window 1 s (CMOD:261) | Leg outcomes, `bytes_delivered`, expiries → `EgressWindow{congested,capacity_bps}` → ADM (ALM:2314/2420) | **Same algorithm as CE.** `queue_ms` is collected but unused (PM:421) |
| **CapacityEstimator** (older stack) | CE:406, `observe` CE:468 | Signed RelayCapacity adverts | FLOOR_WINDOW 30 s, p10, 0.75, CEILING_STALE 60 s, DECAY 60 s, UPGRADE_HOLD 3 (CE:93-125) | `LinkCounters` RET:9258 → CAP bucket | Duplicates EgressMeter and the ADM staleness rule |
| **Admission ceiling/probe** (C2) | ADM:197, `on_egress_window` ADM:1171, `limit_bps` ADM:811 | Own, share and relayed streams | commit_fraction 0.65 (CMOD:263), CEILING_STALE 60 s / max 120 s (ADM:188/190), MAX_PROBE_STREAMS 16, PROBE_FAILS_MAX 4, probe_clean 2, over_claim 2.0, probe backoff `(2·window)<<fails` (ADM:619) | EgressWindow, demand, drain, probe hold → ceiling, offer headroom, sheds (ADM:1339-1388) | Third capacity figure |
| **Stream `Rate`** | ALM:144, `roll` ALM:162 (EWMA α=0.3 literal at ALM:170) | Per-stream bitrate | MIN_STREAM_BPS 16000, MIN_AUDIO 8000 (ALM:124-126) | Bytes published or received → admission role costs, offer units | α duplicated in `ewma_alpha` (CMOD:262) |
| **PathMeter** (C1, receiver) | PM:109, `on_chunk` PM:173, `roll` PM:271 | Media per (stream, parent) | BURST_RUN 3, STABILITY 4, BASE_TRACKED 256; RTT EWMA 1/8, jitter /16 | Arrivals, hop_lost, latency → PathSnapshot → selector (SEL:1482) | RFC 3550 jitter duplicated in LG:110 |
| **SendClock** | ALM:522, `age_of` ALM:553 (MAX_MARKS 240) | Per out-leg Channel | — | `last_sent_seq`/`oldest_unacked_seq` (AC:4358) → leg backlog age | Feeds the backlog reading |
| **Uplink backlog reading** | AC:4318/4344 | Whole uplink | UPLINK_CLEAR_EVIDENCE 4 s (AC:4303) | max(send-clock inference, `egress_own_queue_age_ms` RET:8843) → drain, STALE, EB.observe, stamp (AC:4393-4397) | Two inputs folded by max |
| **Stall verdict** (G8) | AC:7343-7372, ALM:740 | Uplink | UPLINK_STALL 400, STALL_LEGS 2, BACKLOG 200, LATCH 2000 ms, STALL_PROBE_HOLD 10 s (ALM:67, ALM:414-429) | Leg ages → probe hold, synthetic congested window, offer/standby/redial gates | `detected ||= drain.active()` (ALM:748) |
| **UplinkDrain** | ALM:469 | Own media | ENTER = STALL 400, LEAVE = BACKLOG 200, CLEAR 1 s (ALM:436-443) | Backlog → `active` | Thresholds aliased to the stall verdict |
| **Per-leg queue gauge** | `AvLinkStats::queue_delay_ms` AL:50 | Per out leg | congestion_queue 150 ms (CMOD:266) | `learned_srtt − min_rtt` → leg queue, offer word (ALM:2723) | Third queue reading |
| **Forward meter (edge)** | relay_tier.rs:262 `ForwardAdmission::refresh`; 1 s loop RET:12189 | Transit links | TOP_N 10, commit 0.65 | leviculum `forwarded_links()` → pps/bps/ratio → load ladder | Wraps lv `ForwardMeters` |
| **Load ladder** | load_ladder.rs:418, `observe` :492, `settle` :545 | Node tier | relay_commit 0.65, av_queue_age_raise 800 ms, transit 0.65/0.90, sustain 3, lower 0.8, cooldowns 60/120 s, host lease 30 s (:369-383) | Host pressure + signals → ServiceTier | Fed from AC:7464, RET:12471 and edge.rs:2458 (transit reported twice) |
| **Host shed levers** | load_levers.rs:39-49 | Walk, page, bulk replication, blob in-flight | MAX_LEVEL 3, RAISE 10 s, RELEASE 30 s, LEASE 5 min, PAGE_FLOOR 32 | Host pull → intervals, pages, in-flight | A separate "do less" axis from the ladder |
| **ReachabilityTracker** | reachability.rs:381 | Durable dispatch outcomes | MAX_ENTRIES 10000; window 300 s (edge.rs:604) | outbound.rs:576-703 → transport pick (outbound.rs:758) | vs peer_reach (§7) |
| **HolderDownweight** | RET:1689 | Blob holder misses | 3600 s, threshold 3 (edge.rs:67/73) | Miss count → holder sort | vs blob EWMA |
| **Shaping λ/ρ/W** | LSH:1301 `agree`, LSH:1253, `lambda_now` LSH:1855 | Shaped identity rows, onion | SHAPED_FRAME 1400 B (LSH:89); class 350/1400/2800/7000 B/s, seat 33000 (LSH:222-240); ρ 0.5, W 600 s (3600 s cellular) (LSH:975-985); MIN_LAMBDA 0.001; MAX_WINDOW 86400; NODE_CAP_LINKS 8 | Offers → Poisson λ, real budget ρλW | `set_share` LSH:1878 / `rebalance` LSH:2970 |
| **BudgetMeter** | emission/budget.rs; used LSH:1679, LSH:1952, LSH:2046; emission/scheduler.rs:168 | Shaped links and community emission | ceil(ρλW) | Real vs cover per window | Same primitive, two users |
| **Blob holder RTT EWMA** | blob_swarm/mod.rs:208 | Blob chunks (whole and DAG, pull.rs:1069) | α 0.3; timeout counts as 30 s sample | Answer RTT → `pick_peer` (mod.rs:1762) | Third α=0.3 EWMA in the codebase |
| **Holder path rank** | blob_swarm/mod.rs:194-202 | Blob | DIRECT 0 / PEER_RELAY 1 / OTHER 2 / SEAT_ONLY 3 | Rank → pick | — |
| **Diversity RTT** | swarm/diversity.rs:81/116/195 | Fountain eviction | median fill | ALM observed_rtt → eviction order | Separate RTT source; Reticulum observer not implemented (:52-56) |
| **Rarity / holder equivalents** | holonomic/swarm_rarity.rs:388, :728-745; swarm/runtime.rs:531 | Fountain | weights 2/1/0 | Claims → eject or RepairNeeded | vs durability rarest-first |
| **Round/sweep gate meters** | replication/scheduler.rs:179-272; bridge.rs:1420 | Replication | 16 rounds; 2 sweep permits (bridge.rs:1231) | In-flight counts | Nested semaphores |
| **Reply budget** | replication/reply_lane.rs:91-102 | Replies | 4×512 KiB/lane, 64 MiB/node | Queued bytes | — |
| lv **Handshake RTT** | LNK:924, LNK:1323, LNK:1345 | Every link | DEFAULT_RTT 500 (K:529), clamp 3600 s | LRRTT/proof → keepalive, stale, timeouts, window tier, seed | lv RTT estimator 1 of 4 |
| lv **Karn SRTT/RTTVAR** | CH:670, seed CH:662 | Channel | α 1/8, β 1/4 | First-try proofs → cold RTO, pacing cap | lv estimator 2 |
| lv **Learned SRTT** | CH:1264, CH:692, cap CH:1443 | Channel | ×2.5, base 1.5, tries 5 | Attempt-tagged proofs → learned RTO, RACK window | lv estimator 3; cap is the stale bound |
| lv **RttFloor** | CH:154/172, `pacing_floor_ms` CH:734 | Channel | epoch 120 s × 8 samples (K:567/571) | → pacing (floor×1.25), cap ≤4×floor | lv estimator 4; same shape as AgeEstimator |
| lv **RACK** | CH:1374-1423 | Channel | reorder window max(learned/4, 20 ms) | → early retransmit | Its own RTT |
| lv **Channel window tier by RTT** | CH:772 | Channel | FAST 180 / MEDIUM 750 / VERY_SLOW 2000 ms; windows 2..48 (K:480-501) | RTT → window min/max | vs resource tiers by rate |
| lv **Resource EIFR / goodput / part gap** | lc/resource/incoming.rs:231/645; resource/window.rs:62/149; incoming.rs:932 | Resources | RATE_FAST 6250, VERY_SLOW 250 (window.rs:36/40); FAST/SLOW/VERY_SLOW 50000/15000/1000 (resource/mod.rs:180-186); PART_GAP_SAMPLES 4 | → window tier, part timeout | Two threshold sets for one decision |
| lv **Interface turnaround/acquisition, next-slot, max airtime, bitrate** | TR:11255/11273/11231/11325/10096 | Links, announces, receipts | UNKNOWN_BITRATE 300 (K:296), TCP guess 10 Mbps | Driver pushes (DRV:7830-7840) → resource pace floor, PacingDelay, announce jitter, first-hop timeouts | One bitrate feeds three formulas |
| lv **Announce/PR frequency deques** | TR:11626/11646 | Announces, PRs | 48 samples, decay 10 s | → ingress/egress limiters | — |
| lv **AirtimeCredit** | ls/interfaces/airtime.rs:23/80 | LoRa serial | ±airtime(max payload) | → BufferFull, next_slot | Meter + shaper; bypasses EG |
| lv **DirectLinkEvidence (ETX)** | TR:427/351 | Path choice | window 16, min 4, cap 64 | → HopsAndLoss | Only routing loss estimator |
| lv **ForwardMeters** | lc/forward_meter.rs:146, Bucket :105 | Relayed link data | host caps | → drop (TR:9259) | Read by edge relay_tier |
| lv telemetry | LinkStats lc/node/mod.rs:375; LinkSeqStats lc/node/send_seq.rs:20; DatagramStats lc/link/datagram.rs:61; EgressDepth/Stats EG:157/204; InterfaceCounters | — | — | Read by edge (RET:7486, RET:10529, RET:8843, RET:8856) | Same `bytes_delivered` read by stall guard and ALM |

## 2. Pacers, shapers, schedulers and queues

| Name | Where | Traffic | Constants | Reads → controls | Overlaps |
|---|---|---|---|---|---|
| **EB token bucket** (strict class priority) | EB:282 `take`, EB:384 `wait_bulk` (FIFO mutex EB:343, 20 ms poll EB:389) | Control (may go negative), audio (≥0 or +20 ms), video (≥40 ms reserve), bulk (≥120 ms reserve) | DEPTH 250 ms | Identity sends `wait_egress` RET:8872 (wire = b + b/7 + 64, RET:8878); A/V take AC:4157 (frame), AC:4502 (control), AC:6742 (forward per chunk) | Pacer 1 of 3 in series |
| **Bulk floor** | EB:325, second bucket EB:206 | Bulk | FLOOR_SHARE 0.10, MIN 8000, DEPTH 100 ms (EB:85-89) | Bulk guarantee | **Enforced twice**: also pushed into lv EG (RET:8820) |
| **SendClass FIRST/BULK** | EB:121-159; replication/egress_class.rs:23 | Identity plane | default FIRST | Budget class + lv class (RET:920) | Set at coordinator.rs:1318/1547/1806, swarm/runtime.rs:1070, edge.rs:8666 |
| **lv EgressScheduler** | EG:368, `submit_at` :527, `pump` :633; classify lc/egress.rs:82; exempt EG:283 | Everything on TCP/UDP/direct/I2P/Auto | 7 classes, floor 10%/4000 (edge 8000), media age 800 ms, MIN_RATE 1000, burst 1500 B/10 ms, per-class bound 256K/128K/64K/256K (EG:242-273) | Rate = 2×R (RET:8809, EGRESS_PACE_OVER_BUDGET 2.0 RET:936) → strict priority, pacing, media head-drop, BufferFull | Pacer 2; exempts serial/RNode/BLE/local |
| lv **Channel window** | CH:~305, `is_ready_to_send` CH:422, `adjust_window` CH:1892 | Channel | see §1 | Proofs/timeouts → `Busy` | Pacer 3 (with the Channel pacer) |
| lv **Channel pacer** | `recalculate_pacing` CH:1912, `send_raw` CH:873 | Channel | rtt/window within [1, rtt] | → `PacingDelay` | In series with EG and iface gate |
| lv **Iface next-slot gate** | LM:1204; lc/node/datagram.rs:72; TR:5124; TR:13268 | Channel, datagrams, originated packets, rebroadcasts | — | → PacingDelay / defer | Re-checked in DRV:7783 |
| lv **Resource window** (receiver) | resource/window.rs:149, policies :75 | Resources | INITIAL 4, MIN 2, MAX_SLOW 10, MAX_FAST 75 (K:462-465); VERY_SLOW 4; ByMedium RTT 1 s | → parts per REQ | No sender-side resource pacer; parts burst |
| lv **Announce cap / rebroadcast / held / duty hold** | TR:942/993/13581/13792; TR:13198; TR:1301/11807/11882; TR:10251 | Announces | CAP 2% (K:403), 16384 queued, 24 h life; PATHFINDER_G 5 s, RW 500 ms; MAX_HELD 256, burst penalty 15 s, release 5 s | Bitrate/burst → allowed_at, hold | Inbound and outbound announce queues mirror each other; EG Announce class is a third |
| lv **Per-interface mpsc** | ls/interfaces/mod.rs:845 | Per interface | TCP 256, UDP 256, LOCAL 4096, PIPE 64 | → BufferFull | Below EG |
| lv **Driver retry queue** | DRV:~170, `SendRetry` TR:658, drain DRV:~7770 | BufferFull frames (datagrams shed, TR:~847) | CAP 1024 drop-oldest (DRV:140) | Re-send next slot | Re-queues bytes Channel/Resource may also retransmit |
| lv **Channel rx ring / held drain** | K:505 (512), K:517 (50 ms), LM:2279, CH:971 | Channel rx | 512; 50 ms; std RELIABLE_HOLD_RETRY 20 ms (DRV:367) | Host sink room → proof withheld | Two wake timers for one hold |
| lv **Direct-link punch pacing / outbox** | ls/direct_link.rs:386/696/805/1089; lc/node/direct_link.rs:~97 | Punch/probe, signals | SPRAY 32/tick, PUNCH_INTERVAL 100 ms, BUDGET_WINDOW 300 s, OUTBOX 8 | — | Own token bucket |
| lv **Event planes** | ls/config.rs:594/600; DRV:134, DRV:237 | Host events | control 256, data 128 (edge overrides 1024, RET:276) | — | Shares the budget with datagram shed (`DATAGRAM_SINK_RESERVE` 32) |
| **LinkShaper** (Poisson + 2 lanes) | LSH:1598, `next_emission` LSH:2023, `enqueue` LSH:1802; task RET:19465 | Shaped identity, contact rows, onion | CONTACT_RUN_MAX 3 (LSH:565); lane queue max(reach×body, 64 KiB) (LSH:1589); SHAPED_ROW_MAX 64 KiB | Constant-size frame per fire; real or cover | After `wait_egress` (RET:11778): pacer in series. Not charged for cover |
| **Shaped/bulk split, contact/sync lane** | LSH:495-523, LSH:3640/3662; LSH:546/629/642/649 | Shaped | — | Routes bulk unshaped; lane priority | Second priority scheme, different classifier from SendClass |
| **Shaped share/bound** | LSH:380, LSH:2970, LSH:3018, LSH:3191; layer reserve 4 (LSH:754) | Shaped links | 8 links | Admission | — |
| **Durable outbound queue** | outbound.rs:463/543; FSD/EDGE_OUTBOUND_QUEUE.md §2 | `send_durable/mandatory/federation` (edge.rs:3202/3592/3797) | batch 32, claim 30 s, idle 500 ms, backoff 1 s→1 h ±12.5% (outbound.rs:412-427), concurrency 16 (:539) | Claims rows → `transport.send` | Each attempt pays `wait_egress` |
| **Store-and-forward / LXMF store** | SAF:114 (256/dest, 64 MiB, 7 d, SAF:80-86); lxmf_serve.rs ~195-206; lxmf_propagation.rs:142 | Unrooted peers (RET:13144); LXMF | same bounds three times | Queue → `Queued` (outbound.rs:592) | Duplicate bounded stores |
| **Link pool / scoped lease** | RET:3137/3147/15839; RET:3248/13463/14226/6042; reaper RET:5138 | Identity / scoped links | IDLE 2 min, CAP 4, MIN 100 ms (RET:29012-29028) | Idle lane hand-out | Scoped leases skip EB |
| **Dial semaphore** | RET:3228/10698/10874 | Dials | 4 per destination (RET:29057) | Shaped row takes all 4 | — |
| **Channel-first vs Resource** | RET:456 (8 fragments), RET:820 | Replies, CANN, CBND | 3 s per fragment, 15 s per frame (RET:443/447) | Picks the carrier | Over lv Channel |
| **Edge inbound queues** | RET:1199/1203 (announce 256/64); RET:29061 (homing 8); edge.rs:5202/5738 (1024), edge.rs:973 (256 slots); LK:79-92 (decap 4 workers, 1024/256) | Inbound | as listed | Drop past cap | — |
| **Onion relay hold / exit** | onion/relay.rs:86-88 (256, 1 min); onion/policy.rs:44 (mix 2 s); onion/runtime.rs:24 (64) | Onion | — | Delay → next-hop shaper | — |
| **C3 pending + resend** | AC:5535/5709/5739 | Must-arrive call control | budget 30 s, pause 25→250 ms (AC:188-193) | Per-member FIFO | Retry ladder |
| **Offer pacing / cadence / stamp** | AC:5832; ALM:2513-2663; ALM:89 | OFFER, STAMP | window 250 ms (AC:198), pause 1→25 ms literals; OFFER_EVERY 1 s; stall stretch 2/3.5 s; OFFER_WIRE_OVERHEAD 120 | Stall/ceiling → spacing | Control budget ¼ of ceiling, separate from the EB Control class |
| **Binding re-announce** | AC:6449/6400/6546 | Binding parts | 10 s (AUTH:493), gap 1 s, 20×10 ms retries, 6 skips | Stall → skip legs | DSP:863 has its own 20×10 ms |
| **Dispatcher settle/park** | DSP:1071/977/937; AC:7038 | Per-leg media, control | MEDIA_IDLE 1 s, RAMP 400, CONTROL_SETTLE 150, C3_SETTLE 50, RETRY 5 ms (DSP:552-569) | Depth-1 park per leg | — |
| **Timed Channel TTL** | RT:1534/1573/1914 | Channel media | AUDIO 300, VIDEO 400 ms (ALM:120-122); header 10 B | → lv `try_send_timed` RT:1967 | 4th age bound in series |
| **A/V inbound queues** | RT:1445/1488/2043 (256 media, 1024 control); AC:2659 (1024), AC:2660 (256); SINK:71/188 (64/1024) | Inbound A/V | as listed | Drop newest when full | — |
| **Replication cadence / pacing** | replication/scheduler.rs:113-172, :1290-1330, :1402-1421 | Replication | CADENCE 30 s; gaps 28.4 / 31.41 | `pacing_gap` (coordinator.rs:1228) → interval | Reads shaper gap in 3 places |
| **Replication gates and queues** | scheduler.rs:179/302/440/521/1371/1628; runtime.rs:607/1221/2599; reply_lane.rs:191; coordinator.rs:345-367 | Replication | 16 rounds; bootstrap hold 5 s, 250 ms doubling; redial [0.5,1.5]×cadence, KICK_HOLD 45 s; first-contact 4 s ×3; propagate debounce 500 ms; bundle 10 min/30 s; inbox 8; Pull 8/2 min/16 | Round admission and timing | — |
| **Courier / grants / sweeps** | replication/wrap_courier.rs:68-88/495; key_grant_emitter.rs:68-77; bridge.rs:1120/1172/2050/2709/2722 | Key wraps, grants, sweeps | 250 ms debounce; 10 s→5 min ×6; page 1024; 512 KiB cursor page | — | — |
| **Blob puller / DAG / swarm / serve** | blob_swarm/pull.rs:1641-1753, pull.rs:1141, pull.rs:951; blob_swarm/mod.rs:1288-1514; blob_swarm/chunk_waits.rs:86-101 | Blobs | in-flight 4 (+lever); DAG K=8 and 8×INLINE bytes; 4 per peer; serve permits 2, 2 min | Four in-flight caps in series | Requester asks for 8 lanes, holder serves 2 |
| **Swarm publish/observe, durability pass** | swarm/runtime.rs:211-221; pull.rs:1649; blob_swarm/durability.rs:357 | Fountain, durability | 1 min / 30 s; 15 min | — | — |

## 3. Rate limiters and admission (inbound and abuse-facing)

| Name | Where | Traffic | Constants | Effect | Overlaps |
|---|---|---|---|---|---|
| **`rate_limit::RateLimiter`** ("the one") | rate_limit.rs:379, `check_from` :485, fair eviction `make_room` :605, Backoff :60 | first_contact.rs:208-240 (sender 3/600 s + 12/day, link 6/600, node 32/h, tracked 4096); invite_gate.rs:130; bridge.rs:3244/3251/10408 (60/60 s, 600/h, 2000/day; 12/120/400) | — | Allow/deny | No transport user. FSD_RATE_LIMIT §2 says log throttle uses it; log_throttle.rs:64 is its own implementation |
| **Route request limiters** | RF:97 (sliding VecDeque), RF:384 | CTKR | 32 per 10 s, 4 per sender, 8 unidentified, 1024 tracked (RF:67-79) | Refuse before parse | Reused by the handshake order |
| **Handshake receiver order** | LK:131, `admit` LK:162 | CTKX | stranger node 256, standing 2048, per-stranger 16, per-standing 64, unidentified 16 (LK:100-115) | Refuse and close | Uses RF limiter types |
| **Seal hold bounds** | LS:161-213; `hold` LS:2103, `park` LS:1331, `expire` LS:2008 | Frames before keys | 32 frames, 8 MiB+25, node 8×, 1024 awaiting (evict oldest), 512 stranger, 2 MiB, 256 keying, 128 deferred | Hold/drop | Eviction rule differs from rate_limit |
| **ForwardAdmission** (edge) | relay_tier.rs:238 | Transit link requests | 0.65; per-link buckets handed to lv | Admit/refuse | Wraps lv `admit_forward` TR:37567 |
| **Shaped link admission / tier shed** | LSH:2508/3191/3243; RET:19409, LSH:2518 | Shaping offers, shaped links | 8 links; tier ≥1 admit-close; tier 2 shed 1/s | Refuse with referrals; close newest | Driven by the ladder |
| **Onion replay set** | onion/relay.rs:132 | Onion | 62,134 per period | Refuse when full | — |
| **Path seek / event announce gates** | RET:1171-1175, RET:21285; RET:1189 | Own path requests and announces | 20 s / 1024; 10 s | — | Same 20 s as lv PATH_REQUEST_MIN_INTERVAL |
| **Log throttles** | log_throttle.rs:64; RET:1253-1462 | Logs | e.g. 5/min | — | Another window limiter |
| **Body/peer caps, HTTP 429, inbound slots** | FF:139 (8 MiB, the single authority); RET:1242 (4096 peers); http.rs:184/554; edge.rs:973 | All | — | Reject | — |
| **ALM admission** (C2) | ADM:974; ALM:1908-2038 | Subscriptions | canonical class 5% (ADM:150), max_depth 3, preemption ADM:1136 | ADMIT / REFUSE(retry_after) / SHED | — |
| **ALM gate set** | Stall S2 ALM:1924; slow-start ALM:1954 (2 s / provisional 10 s); serve-seat ALM:1912 (`CANONICAL_AV_FALLBACK` false ALM:567); tier ALM:1164 / AC:4533; depth-0 ALM:1339; redial AC:4971 (1→8 s); frame caps AC:4071, FR:36-46 (4096 fragments / 1 MiB / 3 streams); peer evidence 100 ms AC:5657 | Call | as listed | — | `sheds_relayed_video` (LL:160) has no caller |
| **Older A/V gates** | TG:142 (30 s TTL); JOIN:211 (0.5, 2 backups), CAP:309 (30/60 s); LC:273 (RET:7758) | Older stack | — | — | 0.5 also at RAV:907 |
| **Replication admission** | replication/refusal_backoff.rs:122-183 (20 s→5 min transient; 30 min→6 h terminal; 4096/65536); no_route_backoff.rs:53-66 (30 s→15 min, full jitter); accord_relay_gate.rs:171 (10 s); registry.rs:234 (1024 / 10 min); protocol.rs:728 (64 withheld); session.rs:94 (512 KiB Deliver), session.rs:396 (256 KiB push); range_fp.rs:87 (RF rebuild bucket 3 / 20 min); subject_pull.rs:25-41 | Replication | as listed | — | RF bucket is another hand-rolled limiter |
| **Blob/fountain gates** | blob_swarm/mod.rs:927-1077, store_gate.rs; blob_swarm/scope.rs; revocation.rs:92; key_wake.rs:118; chunk_waits.rs:193; swarm/scope.rs:899; bundle_gate.rs:94 | Blobs, claims, bundles | — | — | — |
| lv **Announce rate / dedup / ingress burst** | TR:14611 (target 3600 s, grace 5, penalty 0, TR:201-205); TR:7301 (2 s, K:345); TR:11692 (3/10 Hz, hold 15 s) | Announces | — | Drop/hold | `ANNOUNCE_RATE_GRACE/PENALTY` (K:348/351) unused and disagree with TR |
| lv **PR limits** | TR:11741 (3/8 Hz), TR:11781 (5 Hz egress), TR:9899 (20 s, K:269), tag dedup 32000 (K:249) | Path requests | — | — | — |
| lv **Dedup / replay** | packet hash 1e6 (K:414); datagram ReplayWindow 64 (lc/link/datagram.rs:39/90) | Packets, datagrams | — | Drop duplicate | Under edge's E1 and hop replay windows |
| lv **Table/resource caps, RequestPolicy, blackhole** | LM:577/1487; LM:3505 (4 incoming per link); lc/node/request.rs; TR:6338 | Links, resources | — | — | — |
| lv **PeerBreaker** | ls/driver/breaker.rs:98/155 | All outbound except proofs | trip 3, cooldown 500 ms→300 s | Shed before IFAC; emits `PeerCongested` | Edge consumes via BP `CongestionRegistry` (RET:20643, RET:3594) |
| lv **Facilitator / peer announce limits** | ls/direct_link.rs:2817 (10/200/5000 per s); DRV:93/979 (32 slots) | Direct link, announces | — | — | Another bucket |

## 4. Reliability and loss recovery

| Name | Where | Traffic | Constants | Notes and overlaps |
|---|---|---|---|---|
| lv **Channel retransmit** (timer ladder + RACK + held) | CH:114/1504/1693/1423 | Channel (all edge identity sends and A/V Channel legs) | MAX_TRIES 5, MIN_RTO 100 ms, ×2.5, 1.5^n, held max 2 s (K:511-552) | Bounded by the stale bound (CH:1470). Exhaustion tears down the link |
| lv **Channel timed expiry** | lc/link/channel/timed.rs:25-27/88 | Channel | AgeEstimator 30 s | Carries the edge A/V TTL |
| lv **Receipts** (3 stores) | ReceiptTracker LM:165/304/401 (8 attempts, 30 s); raw LM:355/1318; transport TR:4008/11007/13189 | Channel, raw, packets | 30 s | A proof crosses ReceiptTracker then the Channel |
| lv **Resource receiver retry, HMU, sender watchdogs, segments** | lc/resource/incoming.rs:1085/991/707; lc/resource/outgoing.rs:1228/306/340/1503 | Resources | 16 retries, part factors 4/2, grace 250/500 ms; ADV 4, proof 3, sender grace 10 s; 1 MiB segments | Receiver-driven |
| lv **Link establishment retry, discovery retry, announce retries** | LM:4498, LNK:1202; TR:14225; PATHFINDER_RETRIES 1 | Links, PRs | 2 retries, 6 s per hop, +54 s responder; discovery 5/30 s | — |
| lv **Driver BufferFull retry** | DRV:140 | Refused frames | 1024 | Retries the same frames Channel/Resource also retransmit |
| lv **Datagrams** | lc/node/datagram.rs:56 | A/V datagram lane | — | No recovery |
| **CFRG fragment/reassembly** | FF:231/335/368/444; node-wide RET:3087/4477/16712 | Channel frames, shaped bodies, onion, CANN/CBND | 16 B header, 65535 fragments, 256 in flight, 32 MiB; msg_id = sha256[..8] | Keyed by content, not link; evicts oldest |
| **CNAK / RetransmitBuffer** | FF:280/306/500 | Sim only | 14 B + 2/index | Not wired |
| **START/CONT tagged framing** | HS:287/336 | CTKX 8 KiB, CTKA 48 KiB (RF:57), SHRF 96 KiB (shaping_referral.rs:56) | 10/6 B | Second fragmenter |
| **Emission fragments** | emission/fragment.rs:33 | §3.1 emission | 10 s reassembly | Third fragmenter |
| **A/V frame fragments** | FR:177/336/584 | Framed video | 8 B marker; FRAMING_HOLD = 400 ms; 16 layer slots | Fourth fragmenter (whole frame or nothing) |
| **Identity-send retries** | RET:432/959 (busy 8 s / 500 ms); RET:1131 (no-progress 6 s, 30 s on dial, max 45 s, Resource 2 min RET:348); RET:~13310 (pooled Gone, once) | Replies, Resources | — | — |
| **Shaped row retract** | LSH:154/1931; 1 min + 5 s | Shaped | — | Timeout → dispatcher retry |
| **Durable retries** | outbound.rs:427; per-message ttl/attempts (edge.rs:3220; messages/mod.rs:639-2101) | Durable | 1 s→1 h | — |
| **Anti-entropy** | replication/session.rs:80-94; protocol.rs:651-808; expectations session.rs:795; salvage coordinator.rs:638; RF range_fp.rs:61-117 (off by default, bridge.rs:1103); re-sweep bridge.rs:1844; known_hashes.rs:61; holdings audit holdings_index.rs:222 | Replication | — | The general recovery path above Channel ARQ |
| **Blob re-queue / endgame / late keep / retry ladder / key wake / durability repair** | blob_swarm/mod.rs:1396-1496 (strikes 1/3, silence 3×30 s); mod.rs:1306/1606 (endgame threshold 2, effectively off :1630); chunk_waits.rs:121/242 (30 s); pull.rs:1924 (5 s×2^n, 5 tries); key_wake.rs:44; durability.rs:357/388 (24 h) | Blobs | — | Whole-blob and DAG copies differ (pull.rs:1084 vs mod.rs:1401) |
| **Fountain** | holonomic/fountain_defaults.rs:116-159 (N 20, K 6, H 30, MIN 5); swarm/runtime.rs:23; FTN | Persist symbols | — | No transport FEC anywhere; FTN not on the call path |
| **Call recovery** | ReorderWindow AC:1444/1423/1526 (40-400 ms, prior 50, ring 512 AC:1556); keyframe AC:4465 (≥1 s); C3 resend AC:5739 + ALM:1234; leg shed AC:5515 (3 / 50); selector failover/MBB SEL:1546-1597 (8 chunks / 250 ms; request 3 s); stale witness AC:6224, ALM:1829 (6 s cap); hop resync DSP:406 (slack 8, 10 opens); LinkIdGuard DSP:198 (8) | Call | — | No NACK (only proposed, CALLS_SOTA:276); Opus PLC (OPUS:345) not wired |
| **Older heal** | HEAL:213/296 (1500/500/250 ms), DedupRing HEAL:92 (1024) | Older stack | — | 1500 reused at CMOD:280 |
| **File receipts** | receipts.rs:800/980/1141 (65536 / 4096) | Files | — | Suppresses re-offer |

## 5. Feedback paths (receiver to sender)

| Signal | Producer → consumer | Carries | Cadence |
|---|---|---|---|
| lv Channel proof | LM:2514 → LM:1824 → ReceiptTracker → CH SRTT/learned/RACK/window/floor | 96 B proof (64 implicit) (K:438/444) | Per message |
| lv proof aggregates → edge | `av_link_stats` RET:7486 → EgressMeter AC:7403, SendClock AC:4358, `await_delivered` AC:6592; RET:10529 → stall guard | bytes_delivered, oldest_unacked | WATCH_TICK 250 ms (AC:214) |
| lv packet/raw proofs, LRPROOF, LRRTT, keepalive | TR:4084, LM:1333; LNK:828/2167 (99 B); LNK:2768; LNK:2816 (1 B 0xFF/0xFE) | — | Keepalive 360 s default; edge clamps 30 s (RET:221) |
| lv Resource REQ / HMU / proof / cancel | incoming.rs:429 → outgoing.rs:983; incoming.rs:707; incoming.rs:919; LM:4210 | map hashes | Per round |
| lv path response, request/response, direct-link signals | TR:12316; LM:2809/2994; lc/direct_link/wire.rs:27-36/829-834 | — | — |
| lv `PeerCongested` | ls/driver/breaker.rs → RET:20643 → BP:490 → RET:3594 | — | — |
| Peer evidence (receiver → its own lv, not to the sender) | AC:5669 → RET:7514 → stall guard + lv `note_peer_evidence` (lc/node/mod.rs:4025) | — | 100 ms (two constants: AC:5657, K:559) |
| A/V timed expiries / Busy / PacingDelay | AL:119 → AC:7404 (`on_dropped(1000)`); RT:1888/1995 → AC:5515 | — | — |
| **OFFER** (C3) | ALM:2735 → SEL:474; ALM:2105 | headroom, depth, ancestry, upstream latency (= own queue word ALM:2741) | 1 s; is-life 2.5 s |
| **STAMP** (signed backlog) | AC:4238 → AC:5870 → SEL:533; relayed byte for byte ALM:2625 | backlog_ms, sent_ms, last_sealed_seq | from 300 ms (AC:4232) |
| Stale witness | AC:6240 → SEL:552 | Verified stale chunk | 1 per stream per second |
| SUBSCRIBE / UNSUBSCRIBE (+layer cap) | ALM:1747 → ALM:1908/2040; child UNSUBSCRIBE read as congestion ALM:2054 | — | — |
| ADMIT / REFUSE / SHED | ALM:2022-2038, ALM:2371 → SEL | role, reason, retry_after | — |
| CAPS | ALM:995 → AC:5929-5981 | Capability bits (WIRE:82-111) | Once per link; reply 5×10 ms |
| Replication Summary / Diff / Deliver | protocol.rs:651-808; empty Diff coordinator.rs:1214; RoundEvent scheduler.rs:358 | refs, want (= ack/NACK), withheld, rf, SubjectPullThrottled | Per round |
| Reachability evidence | RET:3033 (cap 256) → no_route_backoff; registry.rs:610 | path, link-up, inbound frame | — |
| Blob chunk body/miss; custody `here`; holding claims; CursorPull since | messages/mod.rs:1932-1994; durability.rs:26; swarm/runtime.rs:1047; protocol.rs:788 | — | — |
| Durable app ACK | FSD/EDGE_OUTBOUND_QUEUE §2; outbound.rs:818 | ack envelope | 30 s sweep |
| SHAP offer/answer, SHCP capacity, SHRF referral | LSH:1154/1170/3417/3512; LSH:1226/3057/3073; shaping_referral.rs:102/141 | λ, free slots, ≤3 rows | — |
| CTKR/CTKA, CTKX | RF; RET:15754; HS; LS:1568/1631/1277 | Route row; KEX | — |
| Owner-binding answer, courier confirm | first_contact.rs:650; wrap_courier.rs:86 | — | — |
| Proposed, no code | Receive report CAP_RX_REPORT (CALLS_SOTA:138/294), TargetBitrate (SOTA:257), NACK (SOTA:276) | — | — |

## 6. Distribution, fan-out and peer selection

| Name | Where | Rule and constants |
|---|---|---|
| **ParentSelector** (live call) | SEL:215+, `tick` SEL:1358, `pick` SEL:1165, `late_move` SEL:1069 | hysteresis 0.20, dwell 10 s, failover 2 s, join jitter 1 s, backoff 0.5-8 s (CMOD:270-277); PICK_BAND 0.10; FLAP 120 s; publisher asks 2 s × 3; `direct_first` on (ALM:587) |
| **Receiver move** RM2 | ALM:2769/2876; RX:41/126/193-217 | LATE 300, OTHER_LATE 150, READING 250 / 2 samples / 200 span; floor reanchor 30 s / near 50 (RX:14-121); `hash_rank` ADM:273, shared with the shed ADM:1366 |
| **Own-chunk targeting** | AC:4514 | In series: stalled legs AC:5458 → STALE → tier audio-only → `own_exclude_on` ALM:1457 → `layer_exclude` ALM:2157 → DSP `policy.admits` DSP:1088 |
| **Forwarding** | AC:6687, ALM:1572 | ALM children + legacy pre-C3 relay (AC:6713) |
| **Dispatcher fan-out** | DSP:1071, DSP:814-848 | One outer seal per leg; LinkSeqLedger RAV:681 |
| Older A/V | RAV:953-1040 (RealtimeFanout); REL:229/566; SPINE:580-1098; LC:106 (RT:1150); JOIN:191; HEAL:213; MP:877/1045 (diagnosis only, RELAY_WAIT 6 s AC:224) | Mostly unused in the live call |
| **Onion deal / route** | onion_layers.rs:178/126 (3 layers, floor 3, cap ×2, 3600 s); onion/sender.rs:54/107 (MIN_ANSWERING 3, onion_liveness.rs:28; first hop shaped RET:9133) | Deterministic per period |
| **Relay/dial/reply/pool/referral/transport pick** | relay_tier.rs:73; RET:1942/10205; RET:17688; RET:15839; shaping_referral.rs:141 (3, 8 reads); outbound.rs:758 | Each has its own ranking |
| **Mandatory/federation fan-out** | edge.rs:3592/3797 | One durable row per peer |
| **Self route, direct path** | self_route.rs:116 (RET:12938); DP:806/537 (glare 30 s, ±25%) | — |
| **Replication fan-out** | registry.rs:1-45, scheduler.rs:400-471, runtime.rs:615; send set bridge.rs:3284 (10 s memo, 4096); bundle seats runtime.rs:898/1174; subject-pull miss kick (≤8 nodes / 60 s) | Propagate to every other peer on the plane |
| **Blob holders** | blob_swarm/mod.rs:1753 (rank, EWMA, untimed first); pull.rs:946 (same `pick_peer`, K lanes); durability rarest-first durability.rs:357; fountain eject swarm_rarity.rs:579 (H+15% = 34); swarm/diversity.rs:195 | — |
| lv **Path table / same-emission / PathChoice / RelayRoutes / relay / split horizon / iface modes / peer sends / direct-link policy / tunnels / local client** | lc/storage_types.rs:30, TR:6550/6988; TR:272/316/1028/3955; lc/relay_routes.rs:78 (4/1024); TR:9428/9655/9726; TR:955/4827; TR:10465-10599; TR:538; lc/node/direct_link.rs:103-351 (cooldown 60 s, backoff 60-900 s, fallback grace 10 s, ask host 5 s); lc/tunnel.rs; TR:11041 | One next hop per destination; two rules for same-emission replacement |

## 7. Liveness, reachability and link state

| Name | Where | Bounds | Overlaps |
|---|---|---|---|
| lv **Link state / keepalive / stale / close** | LNK:186; LNK:1572/1621, LM:4727; LNK:1523/1538/1556, LM:4757/3310 | keepalive 360 s (min 5, ×1.75 RTT); stale ×2; close +4×RTT +5 s (K:272-278) | The stale bound also bounds the Channel hold, srtt cap and wait share |
| lv **Authenticated-inbound evidence** | LNK:1648 | — | Separate from `last_inbound_ms` |
| lv **Relay link table, path expiry, interface online, TCP/local/direct-UDP keepalives, direct-link phases, breaker, core-stall watchdog** | TR:14082 (900 s), TR:8190; TR:13176 (7 d / 1 d / 6 h); TR:10204/10228; ls/interfaces/tcp.rs:83-302; ls/interfaces/local.rs:347; ls/interfaces/direct_udp.rs:47-57 (15/120 s, fast 5/15 s); lc/direct_link/session.rs:36-70; DRV:5079 | as listed | Direct UDP adds a second keepalive/stale pair under the link's own |
| **Link stall guard** | LST:133/189; hold RET:10614 | 3 zero sends, 30 s, prune 256; PEER_ALIVE 2 s (RET:160) | Excludes links from pool and reply pick (RET:11103-15849) |
| **Peer reach / undialable** | peer_reach.rs:80; RET:10934/10950/11114; RET:13082 | — | vs ReachabilityTracker |
| **No-route, route-fetch, bulk-dial negative caches** | replication/no_route_backoff.rs:178 (30 s→15 min); route_fetch_backoff.rs:71 (5 s→5 min, first free, 4096); RET:353 (2 min, two maps) | — | Three negative caches |
| **Resource no-progress, pool/inbound idle reap, asked-idle, shaper transition** | RET:981-1012; RET:5138/4688 (2 min, VANISH 2 s); RET:19434 / LSH:3303 (10 min); LSH:1898 (10 s) | — | — |
| **Seal keying/attribution expiry** | LS:2008/2146; RET:12854 (100 ms) | attribution 5 s, keying 10 s, identify grace 1 s | — |
| **Suspend/resume** | transport/lifecycle.rs; RET:24015/24019/24041/24094/12539 | 5 s / 100 ms / 10 s | The dispatcher skips without charging an attempt (outbound.rs:663) |
| **Direct path state** | DP:716/710 | §11 | `direct_leg_stalled` unused |
| **Onion liveness** | onion_liveness.rs:75 | 1 h | No feeder |
| **Persisted standing** | persisted_standing.rs:58-86 | unproven 30 min, stale 10 min | — |
| **PeerHealth** (C6) | PS:38/99/118 | suspect 1.5 s, down 5 s, recover 5 s, hold 15 s (CMOD:280-283); depth stretch SEL:1480 | vs HEAL silence |
| **Offer-as-life / first-chunk grace / F14a** | SEL:1406-1438 (2.5 / 0.8 / 5 s, SEL:1918-1927); SEL:1469; AC:5550, ALM:2665 | — | Offers double as Channel liveness |
| **Leg death / attendee lost / hello / KEX** | AC:6020/6050/6067, ALM:1202/1213; AC:7285 (5 s, AC:640); AC:5146 (10 s, AC:220); HS:108 = LS:208 (10 s) | — | — |
| **Replication liveness** | coordinator.rs:1195/1234; scheduler.rs:1468/1706; registry.rs:238; runtime.rs:1815 | — | `round_carriable` and `completed_within` |
| **Blob/fountain liveness** | blob_swarm/mod.rs:249 (90 s); swarm/runtime.rs:152 (10 min); durability.rs:17/388 (72 h / 24 h) | — | Blob silence is never shared with the scheduler |

## 8. Envelopes, headers, seals (bytes per unit)

**A/V media chunk, innermost first:**

| Layer | Bytes | Where |
|---|---|---|
| Fragment marker (framed video) | 8 | FR:36 |
| Inner AEAD tag (E2E epoch DEK) | 16 | RAV:343/604 |
| Source timestamp + Ed25519 trailer | 72 | AUTH:113-121/745 |
| Clear header (stream 32, epoch 8, seq 8) + codec/layer | 48 + 4 | RAV:330-364 |
| Outer hop AEAD (per-link key, link_seq nonce) | 16 | RAV:520/876, DSP:1093 |
| `AV_CHUNK_WIRE_OVERHEAD` | 84 = 52 + 2×16 | **[checked]** RAV:848 |
| Timed wrapper | 10 | RT:1925; lv timed.rs |
| E1 link seal (version 1 + counter 8 + tag 16) | 25 | LS:88-94/134-149 |
| lv Channel envelope | 6 | lv envelope.rs:15, K:474 |
| lv link token | 48 + PKCS7 to 16 B | K:131, LNK:2511 |
| lv packet header | 19-35 | K:69/73 |
| lv IFAC | 8-16 | K:596-602 |
| Code's RNS estimate | 75 | **[checked]** AC:4438 |
| IP/UDP | 28 | AC:4439 |

Totals as stated:
- Code: a 246 B frame costs 532 B on the wire (AC:4432).
- CALLS_SOTA: about 258 B overhead, about 355 B for 20 ms of audio (SOTA:120/156).
- Link MDU 431 at MTU 500 (LNK:127).

**Other units:**

| Unit | Overhead | Where |
|---|---|---|
| CALM control | 6 B header (WIRE:79) | CAPS 10, SUBSCRIBE 40/44, UNSUBSCRIBE 38, ADMIT 39, REFUSE 43, SHED 39, OFFER 73+ (CALMD:338-353). C3 carries E1 only, no hop counter or outer AEAD (WIRE:4-5) |
| STAMP | 6+124 | AUTH:761 |
| Binding | ~3.5 KB; 15 B part header; ≤8192 B; ≤64 parts | AUTH:474-479 |
| Stream hello | 37 B | AC:204 |
| CTKX/CTKA/SHRF | START 10 / CONT 6 B | HS:96/99 |
| CTKR | 6 B + key id | RF:52 |
| CFRG fragment | 16 B | FF:98 |
| CNAK | 14 + 2/index | FF:165 |
| SHPF shaped frame | 8 B (+2 per body for multi), padded to 1400 B | LSH:52/1440 |
| SHAP offer | 18 B | LSH:50 |
| SHCP | 5+ B | LSH:61 |
| Per-frame packet + proof | 107 + 83 B (about 15% at 1400 B) | LSH:95; docs/LINK_SHAPING_COST.md:17 |
| CANN | 85 B + app_data | announce_frame.rs:37 |
| CBND | 5 B | peer_bundle_frame.rs:32 |
| CONP onion | 4 B + fixed 15,296 B packet | onion/relay.rs:37, packet.rs:65-95 |
| CIRP packet radio | 32 + 4 CRC | packet_radio/frame.rs:63 |
| Budget wire estimate | b/7 + 64 | RET:8878 |
| Request/response bin | +2/3/5 B | LS:262 |
| CRPL v1/v2 | 5 B + JSON | replication/wire_frame.rs:133-163 |
| CRPL v3 | 14 B | wire_frame.rs:163-176 |
| Blob chunk body (JSON int array) | 262,188 B → 940,543 B (3.59×); 270,123 B after bz2 | FSD/CONTENT_TRANSFER.md:1304 |
| DAG chunk | 256 KiB plaintext | group_content/store.rs:726 |
| lv resource | SDU overhead 36, ADV 134, 4 B map hash per part | lc/resource/mod.rs:52-67/252-270 |
| lv link request / proof | 64 (+3) / 99 B | LNK:63-75 |
| lv announce | ≥148 (180 with ratchet) | lc/announce.rs |
| lv datagram | 4 B seq | lc/link/datagram.rs:39 |
| lv stream data | 2 B | lc/link/channel/stream.rs:61 |
| lv punch frame | 56 B | lc/direct_link/wire.rs:832 |

## 9. Stream/flow identity and context

| Item | Where | Notes |
|---|---|---|
| `StreamId` 32 B, `CallId`, epoch = room MLS epoch, epoch-local `chunk_seq` (≤2³²), `frame_seq` per (stream, codec, layer) | RAV:104, AC:1330/7164; AC:1320; AC:4105; FR:9, AC:4049 | In every chunk header |
| DEK schemes | Room HKDF KEY:121 (`STREAM_DEK_LABEL` KEY:40); older per-stream MLS MLS:213/1566 | Two schemes (KEY:256 asserts they differ) |
| Epoch retention, current + previous | AC:1592; AUTH:76/1823; ALM:1652 | Three implementations |
| How the receiver learns context | Unsigned hello per link (AC:1347); signed binding v1/v2 (AUTH:410-496); CAPS; `bound_publisher` overrides hello (ALM:270) | SOTA P1 proposes dropping per-packet context |
| **Per-link counters** | Edge: hop `link_seq` (DSP:509), E1 lane counter (LS:88-98), datagram seq (SINK:211/220). lv: Channel u16 seq (CH, `CHANNEL_SEQ_MODULUS`), datagram u32 | Four or five per link |
| Two AEADs from one KEX | E1 via HKDF (LS:582/611); hop raw `seal_key` (AC:5158, RET:7764), both from `LinkTransit` (HS:251/259) | — |
| Destination, link plane, scope addresses | sha256(pk)[..16] (transport/addressing.rs:41); link plane Identity/Scoped/Av from the dialled destination (RET:16263/16291/16329); scope addresses + epoch rotation (scope_addressing.rs:552, cohort_addressing.rs, scope_lifecycle.rs:116 5 min) | — |
| Frame kind, attribution | 4-byte magic (RET:16939/18778); LINKIDENTIFY + CANN + claim (RET:16921) | — |
| Fragment group, shaped ticket, onion period, IFAC dwell | FF:205 (content hash); LSH:571; onion_layers.rs:74 (1 h); RET:396 (2 min) | — |
| Replication identity | (peer, EnvelopeKind) (registry.rs:11); round id (coordinator.rs:451, wire_frame.rs:189); wire version by kind (protocol.rs:600); egress family (egress_class.rs:48) | — |
| Blob/fountain identity | (blob_sha, chunk_sha) (chunk_waits.rs:37); DAG = manifest sha; `scope_discriminator` 16 B (messages/mod.rs:1915); content_id + symbol_ids; sweep cursors; CursorPull since | — |
| lv identity | LinkId 16 B (LNK:338; rekey alias LM:939); PacketContext byte (lc/packet.rs:95, also the egress classifier input); msgtype ranges (user <0xF000, stream 0xFF00, direct 0xFE00-04, timed 0xFD00/01); resource hash/key; frame fingerprint (lc/egress.rs:128) | — |

## 10. Source-adaptation and pressure signals to the host

**Call events.** All are declared in AC; emit sites in parentheses.
- Keep and epoch: `KeepRefused` AC:407 (AC:2761 and others); `EpochRolled` AC:414 (AC:4771).
- Membership: `MemberJoined`/`MemberLeft` AC:421/426; `Stranded` AC:431; `AttendeeJoined` AC:438; `AttendeeLeft` AC:483.
- Records: `RecordRefused` AC:444.
- Video: `VideoUnavailable`/`VideoRestored` AC:450/457 (ALM:2493-2503, canonical tier).
- Load: `LoadTier` AC:464 (ALM:1171).
- **`KeyframeWanted`** AC:473 (AC:4177; fired after a budget hold or STALE drop, at most once per second, AC:4448).
- Streams: `StreamAdded`/`StreamEnded`/`StreamReplaced` AC:500/513/526.
- Media path: `MediaPathFailed`/`MediaPathRestored` AC:541/574 (6 s); `RelayStatus` AC:589 (ALM:2704).

**Call pulls:**
- `media_budget_bps` AC:3025: EB media rate, "what the encoder sizes to".
- `uplink_drain` AC:3033.
- `PublishReport`/`LegOutcome` AC:316-364.
- `chunk_plaintext_budget` AC:2843.
- `leg_info` AC:3045.

There is no `TargetBitrate` event. The codec rate knobs (AV1:89, OPUS:89) are not wired.

**Node-level signals:**
- Load: `set_load_pressure` / `service_tier` / `load_ladder` (edge.rs:2381/2452/2471); shed levers (edge.rs:2434/2445).
- Status: `shaping_status` (edge.rs:2531); `peer_reach` (edge.rs:2552); `onion_status` (edge.rs:2572).
- Media refusal: `media_refusal`/`media_refused_now` (RET:8782/8904; used at AC:2584/7084).
- Subscriptions: `subscribe_reachability`/`subscribe_homed` (RET:12097/12101).
- Lifecycle and stats: suspend report (edge.rs:5276); `transport_stats`/`link_list` (RET:8300/9186).

**Replication and blob signals:** `RoundEvent`, `RoundBoundStats`, `NoRouteBackoffEntry`, `subject_pull_retry_after`, `PullOutcome`, `SwarmEvent::RepairNeeded` (paths in §5).

**Leviculum signals to its host (edge):**
- Errors: `ChannelError::{Busy, PacingDelay, RxRingFull, TooLarge}` (lc/link/channel/error.rs:5); `SendError` (lc/node/send.rs:5); `LinkError` (LNK:201); `TransportError::PacingDelay` (TR:3181); `InterfaceError::BufferFull` (lc/traits.rs:52).
- Std handle behaviour: `LinkHandle` maps Busy to WouldBlock and auto-sleeps on PacingDelay (ls/driver/stream.rs:128).
- `NodeEvent` (lc/node/event.rs), with lines in that file:
  - Link: `LinkStale` :165, `LinkRecovered` :171, `LinkClosed` :287, `LinkRefused` :312.
  - Channel: `ChannelRetransmit` :179, `ChannelMessageExpired` :190.
  - Delivery: `PacketDeliveryConfirmed` :111, `DeliveryFailed` :117, `LinkDelivery*` :477/489.
  - Resources: `Resource*` :499-579.
  - Backpressure and drops: `PeerCongested` :653, `FramesDropped` :675, `ControlPlaneOverflow` :697.
  - `DirectLink*` :204-267.

## 11. Time bounds, deadlines and staleness

**Call (edge):**

| Name | Value | Where | Bounds |
|---|---|---|---|
| MEDIA_STALE_BUDGET | 800 ms | AC:146 | AGE, STALE, C5 queue age, lv media age (RET:8832) |
| HANDOFF_ALLOWANCE_MS | 20 | AC:169 | Hand-out AGE margin |
| C3_RESEND_BUDGET / PAUSE / MAX | 30 s / 25 / 250 ms | AC:188-193 | Must-arrive control |
| OFFER_SEND_WINDOW | 250 ms | AC:198 | Offer retry |
| REORDER_WINDOW_MIN / MAX / GAP_PRIOR | 40 / 400 / 50 ms | AC:207-211 | Reorder wait |
| WATCH_TICK | 250 ms | AC:214 | ALM tick |
| DIAL_BACKOFF_MIN / MAX | 1 / 8 s | AC:217-218 | Redial |
| HELLO_BUDGET | 10 s | AC:220 | Hello |
| RELAY_WAIT | 6 s | AC:224 | MediaPathFailed |
| ATTENDEE_LOST_AFTER | 5 s | AC:640 | Lost |
| REPLACE_SWITCH / END_FLUSH / DELIVERY_POLL | 3 s / 2 s / 10 ms | AC:648-656 | MBB flush |
| END_VERDICT_AFTER, FRAMING_HOLD | = 400 ms | AC:685, AC:6797 | — |
| STAMP_FROM_MS | 300 | AC:4232 | Stamp |
| UPLINK_CLEAR_EVIDENCE_MS | 4000 | AC:4303 | Clear leg |
| KEYFRAME_WANTED_MIN_INTERVAL | 1000 | AC:4448 | Event spacing |
| PEER_EVIDENCE_EVERY | 100 ms | AC:5657 | Evidence |
| REANNOUNCE_PART_GAP / skips | 1 s / 6 | AC:6392/6525 | — |
| CONTROL_RETRIES × PAUSE | 20 × 10 ms | AC:6409; DSP:863 | — |
| ROLL_FAILURE_RELOG | 30 s | AC:7111 | — |
| OFFER_EVERY_MS | 1000 | ALM:58 | Offer, stamp, witness |
| STALE_WITNESS_CAP_MS | 6000 | ALM:56 | — |
| STALL_PROBE_HOLD_MS | 10 s | ALM:67 | Probe, redial |
| STALL_NONCHILD_OFFER / MAX | 2 / 3.5 s | ALM:70-73 | — |
| SLOW_START_BRIDGE / PROVISIONAL | 2 / 10 s | ALM:114-118 | — |
| AUDIO_TTL / VIDEO_TTL | 300 / 400 ms | ALM:120-122 | Timed frames |
| STREAM_LIVE_MS | 2000 | ALM:409 | — |
| UPLINK_STALL / BACKLOG / LATCH | 400 / 200 / 2000 | ALM:414-429 | — |
| DRAIN_ENTER / LEAVE / CLEAR | 400 / 200 / 1000 | ALM:436-443 | — |
| RX floor / LATE / READING | 30 s, 50; 300/150/250/200 | RX:14-121 | — |
| LG publish / stale / span | 1 / 10 / 1 s | LG:26-32 | — |
| DSP settle set | 1 s / 400 / 150 / 50 / 5 ms | DSP:552-569 | — |
| ControllerConfig | meter 1 s, dwell 10 s, failover 2 s, jitter 1 s, backoff 0.5-8 s, MBB 250 ms, suspect 1.5 s, down 5 s, recover 5 s, hold 15 s, latency budget 400 ms | CMOD:261-285 | — |
| REQUEST_TIMEOUT / LATE_ANSWER / PUBLISHER_ASK / LAYERED_RECENT / FLAP | 3 / 30 / 2 / 2 / 120 s | SEL:173-204 | — |
| OFFER_IS_LIFE / STALE_UPSTREAM / STALE_ONLY_EXCUSE | 2.5 / 0.8 / 5 s | SEL:1918-1927 | — |
| UPLINK_SPAN_MS | 30 s | PM:353 | — |
| CEILING_STALE / MAX | 60 / 120 s | ADM:188-190 | — |
| BINDING_REANNOUNCE | 10 s | AUTH:493 | — |
| HANDSHAKE_BUDGET = KEYING_BUDGET | 10 s | HS:108, LS:208 | — |
| Older stack | LC 250 ms; HEAL 1500/500/250; TG 30 s; CE 30/60/60 s; CAP 30/60 s; BP 5 min / 25 ms | LC:59, HEAL:74-80, TG:66, CE:93-119, CAP:119-127, BP:51-55 | — |

**General transport (edge):**

| Name | Value | Where | Bounds |
|---|---|---|---|
| LINK_ESTABLISH / NO_PATH | 30 / 5 s | RET:153/178 | Establish |
| PEER_ALIVE_FOR_STALL | 2 s | RET:160 | — |
| BOOTSTRAP_LINK_KEEPALIVE | 30 s (5-360) | RET:221-234 | Keepalive |
| RESOURCE_TRANSFER_TIMEOUT | 2 min | RET:348 | — |
| BULK_DIAL_NEGATIVE_TTL | 2 min | RET:353 | Two maps |
| IFAC dwell | 2 min | RET:396 | — |
| Busy retry window / backoff | 8 s / 500 ms | RET:432/959 | — |
| Fragment / frame send | 3 / 15 s | RET:443/447 (and RET:19492) | — |
| No-progress / max / dial | 6 / 45 / 30 s | RET:981/985/1012 (= RET:29024) | — |
| PATH_SEEK budget / interval | 3 / 20 s | RET:1164/1171 | — |
| EVENT_ANNOUNCE | 10 s | RET:1189 | — |
| Blackhole / binding cache | 2 / 3 s | RET:1210/1218 | — |
| Announce interval / relay establish | 5 min / 5 s | RET:2291/2309 | — |
| Heartbeat / NodeTick / direct recheck / attribution tick | 1 s / 1 s / 5 s / 100 ms | RET:12270-12710 | — |
| Resume announce / standing boot / shed step / asked-idle step | 10 s / 10 s / 1 s / 15 s | RET:12539/19399/19404/19428 | — |
| Resume connect / suspend flush | 5 s / 100 ms | RET:24015/24019 | — |
| Pool / inbound idle, min, vanish | 2 min; 100 ms / 1 s; 2 s | RET:29012-29047 | — |
| EB timers | 500 ms / 1 s / 250 ms / 3 s; poll 20 ms | EB:68-100/389 | — |
| STALL_BOUND | 30 s | LST:54 | — |
| Shaping offer-answer / row leave / margin / asked idle / poll / W | 10 s / 1 min / 5 s / 10 min / 50 ms / 600 or 3600 s | LSH:1527/2387/2390/2419/176/977 | — |
| Seal identify / attribution | 1 / 5 s | LS:202/213 | — |
| Route fetch / window / backoff | 30 s / 10 s / 5 s→5 min | RF:62/69; route_fetch_backoff.rs:39-41 | — |
| Referral build | 2 s | shaping_referral.rs:59 | — |
| Direct path set | budget 20 s, proposing-stale 40 s, record 10 min, retry → 30 min, glare 30 s, punch-failed 1 h, leg no-progress 2 s, standing wait (ASK_HOST−1 s)/50 ms | DP:138-644 | — |
| Onion | liveness 1 h, period 1 h, hold 1 min, mix 2 s | onion_liveness.rs:30, onion_layers.rs:32, onion/relay.rs:88, onion/policy.rs:44 | — |
| Persisted standing | 10 s / 20 s / 10 min / 30 min / 10 min / 1 min | persisted_standing.rs:58-86 | — |
| Seat roster refresh | 30 s | peer_obligation.rs:76 | — |
| Dispatcher | claim 30 s, idle 500 ms, backoff 1 s→1 h; sweeps 30 s / 1 min / 30 s | outbound.rs:417-420/806-808 | — |
| Reachability window / ephemeral response | 300 / 30 s | edge.rs:604/674 | — |
| Ladder cooldowns / lease; levers | 60 s, 120 s / 30 s; 10 s / 30 s / 5 min | load_ladder.rs:378-381; load_levers.rs:41-46 | — |
| SaF / LXMF retention | 7 d / 168 h | SAF:84; lxmf_serve.rs:204 | — |
| HTTP request | 30 s | http.rs:111/451 | — |
| Emission reassembly | 10 s | emission/fragment.rs:33 | — |

**Replication and blobs (edge):**

| Name | Value | Where |
|---|---|---|
| CADENCE / ROUND_TIMEOUT / ROUND_SEND | 30 s / 10 s / 3 min | replication/scheduler.rs:130/131/277 |
| Bootstrap hold / look | 5 s / 250 ms | scheduler.rs:529/534 |
| KICK_HOLD_MAX | 45 s | scheduler.rs:1385 |
| First-contact retry base | 4 s | scheduler.rs:1628 |
| Error log window | 5 min | scheduler.rs:1779 |
| Responder reply send | 1 min | reply_lane.rs:79 |
| Pull late window / max retry-after | 2 min / 3600 s | coordinator.rs:358/367 |
| Propagate debounce / kick slice | 500 / 1500 ms | runtime.rs:607/2599 |
| Bundle pull interval / spacing | 10 min / 30 s | runtime.rs:1221/1226 |
| Refusal backoff | 20 s→5 min; 30 min→6 h | refusal_backoff.rs:144-156 |
| No-route backoff | 30 s→15 min (min 1 s) | no_route_backoff.rs:53-66 |
| Unattributed / relay verdict / send-set memo / owner memo | 10 min / 10 s / 10 s / 30 s | registry.rs:238; accord_relay_gate.rs:171; bridge.rs:3533/3565 |
| Tip margin / history page / re-sweep bound | 1 min / 1 min / 15 min | bridge.rs:1120/1127/1896 |
| Relief / serve tier / key-plane memo | 30 s / 1 min / 10 min, 1 min lag | mesh_config.rs:73; serve_tier.rs:260; key_plane_memo.rs:97/107 |
| Feed probe / audit / RF salt, rebuild, pending | 5 s / 1 min / 10 min, 20 min, 5 min | store_feed.rs:86; holdings_index.rs:222; range_fp.rs:85-104 |
| Poll floor / grant debounce | 250 / 250 ms | convergence.rs:74; key_grant_emitter.rs:76 |
| Courier | 250 ms / 2 s / 10 s→5 min | wrap_courier.rs:81-88 |
| Subject pull miss kick / offer TTL | 60 / 120 s | subject_pull.rs:28/36 |
| Blob request / silence / serve max / keep-on-race / retry / durability / custody | 30 s / 90 s / 2 min / 30 s / 5 s / 15 min / 24 h | blob_swarm/mod.rs:143/129; chunk_waits.rs:86/242; pull.rs:342/324; durability.rs:388 |
| Swarm publish / observe / claim TTL | 1 min / 30 s / 10 min | swarm/runtime.rs:152/214-215 |
| Durable message TTLs / acks | 1 h-14 d / 300-600 s | messages/mod.rs:639-2101 |

**Leviculum:**

| Name | Value | Where |
|---|---|---|
| Per-hop / establishment / responder bonus / jitter | 6 s / 6 s / 54 s / 25% | K:113/285/303/315 |
| LINK_PENDING_TIMEOUT_MS (tests only) | 30 s | K:281 |
| Keepalive / stale factor / timeout factor / grace | 360 s (min 5) / ×2 / ×4 / 5 s | K:272-278 |
| LINK_STALE_TIME_SECS (unreferenced) | 720 s | K:276 |
| Link timeout / reverse table | 900 / 480 s | K:205/417 |
| Path expiry | 7 d / 1 d / 6 h | K:158/180/183 |
| Pathfinder G / RW / PR grace / PR timeout / local PR / PR interval | 5 s / 500 ms / 400 ms, 1.5 s / 15 s / 15 s / 20 s | K:186-269 |
| Discovery timeout / retry | 30 / 5 s | K:232/236 |
| Receipts | data 30 s, retention 30 s, default 30 s, raw floor 1 s, traffic ×6 / 5 ms, response grace 10 s | K:328-447 |
| Announce dedup / queue life | 2 s / 24 h | K:345/400 |
| Ingress control | new 2 h; hold 15 s, penalty 15 s, release 5 s; freq decay 10 s; AR target 3600 s | TR:92-205 |
| Channel | min RTO 100 ms, held max 2 s, held drain 50 ms, floor epoch 120 s, default RTT 500 ms, peer evidence 100 ms; timed baseline 30 s | K:517-567; timed.rs:78 |
| Resource | sender grace 10 s, per-retry 500 ms, retry grace 250 ms, processing 1 s | lc/resource/mod.rs:189-209 |
| Direct-link session | 10/10/10/12/12/2 s/600 ms/18/10/13 s | lc/direct_link/session.rs:36-70 |
| Direct-link control | 60 s / 60-900 s / 600 s / 10 s / 120 s / 5 s | lc/node/direct_link.rs:42-90 |
| Std direct link | resolve 3 s, refresh 300 s, retry 30 s, probe 2 s ×3, … budget 300 s | ls/direct_link.rs:243-2566 |
| Direct UDP | 15 / 120 s; fast 5 / 15 s | ls/interfaces/direct_udp.rs:47-57 |
| Egress media age / poll / burst | 800 ms / 2 ms / 10 ms | EG:246/263/258 |
| Breaker | 500 ms → 300 s | ls/driver/breaker.rs:51/58 |
| Reliable hold retry / overflow marker / core stall | 20 ms / 1 s / 50, 250 ms | DRV:367/552/5079-5090 |
| TCP | user timeout 24 s, probes 5 s + 2 s×12, connect 5 s, reconnect max 20 s | ls/interfaces/tcp.rs:83-302 |
| Local reconnect | 250 ms / 8 s / 8 s | ls/interfaces/local.rs:347-367 |
| Tunnels | 8 h / 8 h | lc/tunnel.rs:22/26 |
| Ratchet | 30 d / 30 min | K:135-136 |

---

## Overlaps and seams

### (a) Same job on different traffic

1. **Capacity estimation: seven figures.**
   - EB R (delay AIMD, EB:165)
   - EgressMeter p10×0.75/30 s (PM:411)
   - CapacityEstimator, the same algorithm (CE:406)
   - ADM ceiling (ADM:1171)
   - LinkShaper λ by class (LSH:1301)
   - edge ForwardAdmission and lv ForwardMeters (relay_tier.rs:262, lc/forward_meter.rs:146)
   - lv AirtimeCredit and the resource/channel window tiers

   None feeds the shaper, and the shaper feeds none of them.
2. **Token buckets and window limiters: about twelve implementations.**
   - Edge: EB bucket and bulk floor, BudgetMeter, RF `SenderRouteLimiter`/`RouteRequestLimiter` (reused by LK), `rate_limit::RateLimiter`, LogThrottle, the path-seek and event-announce maps, the RF rebuild bucket (range_fp.rs:87), subject_pull ledgers.
   - lv: ForwardMeters Bucket, EG bucket, ls/direct_link.rs Bucket, AirtimeCredit, announce cap `allowed_at`, announce/PR frequency deques.
3. **Fragmenters: five.**
   - CFRG (FF:231)
   - tagged START/CONT (HS:287)
   - emission/fragment.rs
   - A/V frame fragments (FR:177)
   - lv Resource segmentation

   Shaped multi-body packing (LSH:1434) is a sixth packing scheme. Three reassemblers evict differently: FF evicts oldest, LS evicts oldest, rate_limit charges the largest source.
4. **Exponential backoffs: more than fifteen, each with its own jitter rule.**
   - Edge, general: outbound ±12.5%; route-fetch with no jitter; no-route with full jitter; direct-path ±25%; `rate_limit::Backoff`; direct punch flat 1 h.
   - Edge, replication and blob: refusal_backoff, courier, pull `book_retry`, FirstContactRetry, bootstrap LOOK.
   - Edge, call: CMOD `backoff_ms`, dial backoff, C3 resend, offer pacing, ADM probe `<<fails`, `PeerBackoff` (unused).
   - lv: breaker, TCP/local reconnect, direct-link `RETRY_BACKOFF_MS`, Channel 1.5^n, resource per-retry.
   - Jitter helpers: four in replication (scheduler.rs:1388/1696, runtime.rs:1724, no_route_backoff.rs:202) and one in lv (TR:11494).
5. **Fixed-count retry loops:**
   - 20×10 ms twice (DSP:863, AC:6409)
   - CAPS reply 5×10 ms (AC:5984)
   - C3 25→250 ms
   - offer 1→25 ms
6. **Liveness of a link or peer: about ten judges.**
   - lv: keepalive/stale; direct-UDP keepalive (a second pair under the link's own).
   - Edge transport: LST stall guard; Resource no-progress; pool/inbound idle reapers; asked-idle TTL; `direct_leg_stalled` (unused).
   - Call: PS PeerHealth; HEAL silence (sharing 1500 ms via CMOD:280); offer-as-life; ATTENDEE_LOST.
   - Replication: `completed_within`, `round_carriable`.
   - Blob holder silence (90 s).
7. **Reachability: three estimators plus three negative caches.**
   - ReachabilityTracker (reachability.rs)
   - peer_reach / `undialable_now` (RET:10934)
   - replication `round_carriable`
   - negative caches: no-route, route-fetch, bulk-dial
   - blob holder rank/downweight (RET:1689) is a fourth per-peer quality score
8. **RTT estimators: eight.**
   - lv: handshake, Karn SRTT, learned SRTT, RttFloor, RACK RTT
   - edge: PM RTT EWMA, blob holder EWMA, diversity RTT
   - lv resource adds three pace estimators
   - EWMA α=0.3 is written three times (ALM:170 literal, CMOD:262, blob_swarm/mod.rs:83)
9. **Jitter estimators: two RFC 3550 copies** (PM:195, LG:110). Stream rate is computed in five places (ALM:144, LG:295, PM:280, PM:477, EB).
10. **Dedupe and replay windows: about ten.**
    - Edge A/V dedupe: ReorderWindow ring 512 (AC:1556), forward dedupe 512 (ALM:128), DedupRing 1024 (HEAL:69), PM `highest`.
    - Edge seal and identity replay: E1 replay 128/lane (LS:519), hop counter resync (DSP:367), addressing.rs ReplayWindow 1024 (unused), verify.rs:1731, onion ReplaySet.
    - lv: packet hash list, PR tag ring, datagram ReplayWindow 64.
11. **Receipt and ack stores:**
    - lv: transport PacketReceipt, ReceiptTracker, Channel tx_ring
    - edge: durable `awaiting_ack` sweep (outbound.rs:818), receipts.rs ledger, custody `here`
12. **Bounded stores with identical bounds:** SAF, lxmf_serve and lxmf_propagation all use 64 MiB, 256 per destination and 7 days.
13. **Priority schemes: three.**
    - EB classes (control > audio > video > bulk, with FIRST/BULK)
    - lv EG classes, 7 of them (RET:920 maps between the two)
    - LSH lanes (contact > sync, 3:1)

    The three classifiers differ: `FIRST_PREFIXES` (replication/egress_class.rs:23), `CONTACT_MESSAGE_TYPES`/`ENVELOPE_KINDS` (LSH:642/649), lv `classify_frame` on PacketContext (lc/egress.rs:82).
14. **Parent and holder selection: four selectors.**
    - SEL (live call)
    - JOIN/LC/HEAL (older A/V)
    - blob `pick_peer` (shared by two fetch loops)
    - replication fan-out "every other peer on the plane"

    Separate rankings also exist for referrals, dial candidates, the reply link, relays and the transport index.
15. **Two blob fetch loops.** blob_swarm/mod.rs:1183-1535 and pull.rs:1039-1130 already handle a soft miss differently (pull.rs:1084 vs mod.rs:1401).
16. **Two DEK schemes** (KEY:121, MLS:1566). **Two relay forwarders** (REL:566 vs AC:6687/DSP). Epoch retention "current + previous" is implemented three times (AC:1592, AUTH:1823, ALM:1652).
17. **Announce queues: three per interface.** Held ingress (TR:1301), cap egress (TR:993) and the EG Announce class.
18. **Two lv windowing schemes and two resource threshold sets.** Channel tiers by RTT (CH:772) vs Resource tiers by rate (window.rs:149). The resource tier has two threshold sets: 50000/15000/1000 vs 6250/250.

### (b) Two or more mechanisms on the same bytes in series

1. **Identity-plane send, three pacers:** EB `wait_egress` (RET:8872) → lv EgressScheduler at 2×R (RET:8809, EG:368) → lv Channel window + pacer (CH:422/1912). The iface next-slot gate (LM:1204) is a fourth on PacingDelay. The per-interface mpsc and driver retry queue (DRV:140) re-queue after that.
2. **Shaped send:** EB `wait_egress` → LinkShaper Poisson + BudgetMeter ρ (RET:11778 → LSH:2023) → plain `.send()` (RET:19493), which skips the lv class → lv EG → Channel.
3. **Reply-path fallback pays EB twice** (RET:12128 then RET:13403 → RET:12115).
4. **The bulk floor is enforced twice.** EB's floor bucket (EB:206/297) and lv EG's floor, which edge sets from the same constants (RET:8820).
5. **Outgoing call media, four age bounds:**
   - row STALE 800 ms (AC:4527)
   - EB take (AC:4157)
   - lv EG media head-drop 800 ms (EG:246, set at RET:8832)
   - Channel timed TTL 300/400 ms (RT:1967, lv timed.rs)

   Plus the dispatcher park (DSP:977).
6. **Incoming call media, three age bounds with one constant:** C5 queue age (AC:6120) → end-to-end AGE (AC:6224) → AGE again at hand-out (AC:6946).
7. **Own-chunk leg filters, six:** stalled legs → tier audio-only → `own_exclude_on` → `layer_exclude` → DSP `policy.admits` (DSP:1088), plus the C5 shed that rewrites DSP policy (AC:5522).
8. **Seals per A/V chunk hop: three AEAD/MAC layers.** Hop outer AEAD (DSP:1093) → E1 link seal (RT:1943, LS) → lv link token (LNK:2474, 48 B). Identity frames carry E1 + token. The hop AEAD and E1 come from one `LinkTransit` (HS:251/259), each with its own counter and replay logic. SOTA P3 proposes folding the hop AEAD into E1.
9. **Per-link sequence state, four or five counters:** hop `link_seq`, E1 lane counter, edge datagram seq (SINK:220), lv Channel u16 seq, lv datagram u32 + ReplayWindow.
10. **Retransmission of one refused frame, two layers:** lv driver retry queue (DRV:140) and Channel/Resource timers.
11. **Replication send through about seven stages:** round gate (scheduler.rs:179) → sweep gate (bridge.rs:1420) → Deliver budget (session.rs:94) → reply-lane caps (reply_lane.rs:85) → EB class → (shaper) → CFRG → lv EG → Channel ARQ, with anti-entropy above all of it.
12. **Blob in-flight, four caps in series:** puller semaphore 4 + lever (pull.rs:1642/1733) → DAG K=8 + byte budget (pull.rs:1141) → per-holder lanes (pull.rs:951) → holder SERVE_PERMITS 2 (chunk_waits.rs:90).
13. **Three receipt hops in lv on one proof:** ReceiptTracker → Channel `mark_delivered` → edge reads `bytes_delivered` twice (stall guard RET:10529 and ALM RET:7486).
14. **Fragmentation stacking:**
    - CFRG sits over Channel messages that lv may also carry in Resources.
    - A/V frame fragments (FR) sit over Channel/datagram.
    - Edge has no fragmentation under a Resource. CHANNEL_FIRST_MAX_FRAGMENTS (RET:456) picks between the two.

### (c) Signals computed twice from different inputs

1. **Uplink backlog / queue: four readings.**
   - send-clock inference from proofs (ALM:522, AC:4344)
   - lv EG oldest age (RET:8843)
   - per-leg `learned_srtt − min_rtt` (AL:50)
   - PathMeter latency above floor (PM:298)

   The first two are max-folded (AC:4389). The offer word maxes the third with that (ALM:2732). EgressMeter's `queue_ms` is collected and unused (PM:421).
2. **"Congested" or "stalled": five verdicts.**
   - Stall verdict (ALM:740)
   - UplinkDrain (ALM:469, folded in at ALM:748)
   - EgressMeter `congested` (PM:498)
   - EB MD trigger (backlog over 200 ms)
   - lv breaker → `PeerCongested` → BP CongestionRegistry (RET:3594)

   Also: C5 per-leg Congested streaks (AC:5515) and LinkStall zero-send streaks (LST:133).
3. **Chunk wire cost: four formulas.**
   - meter own `plaintext+84+72` (AC:4523)
   - meter forward `inner+84` (AC:6756)
   - budget `chunk_wire_bytes` (AC:4433), applied to plaintext for own chunks and to inner ciphertext for forwards
   - wire assumptions disagree: RNS 75 (AC:4438), `OFFER_WIRE_OVERHEAD` 120 (ALM:76), `charge_control` +128 (AC:4504), budget b/7+64 for identity (RET:8878), LSH 107+83 per frame (LSH:95), SOTA ~53+24

   The forward rows overcharge, as noted at the top.
4. **transit_pps is reported to the ladder from two sites** (RET:12471, edge.rs:2458). The tier reaches the shapers from two sites too (RET:12476, edge.rs:2619).
5. **"Do less" arrives on three axes:** load ladder ServiceTier, load_levers, and replication mesh relief (scheduler.rs:1286, swarm/runtime.rs:251). There is also `SwarmRuntimeConfig::set_config`.
6. **The shaper gap is read in three places in replication:** cadence scheduler.rs:1300, per-wait timeout :1490, reply lane :109. The row bound is read for the send timeout at :2183/:2241.
7. **"Upstream late" is judged twice:** the selector offer/stamp path (SEL:1410) and RM2 readings (RX:170). The RM1 floor is kept per stream (`min_offset`) and per (stream, epoch) (`age_floor`) at ALM:327-331.
8. **The link stale bound is reused in lv** as stale threshold, Channel hold bound, srtt cap and wait share (LM:~4917, CH:1443/1470).
9. **Peer liveness evidence has two rate-limit constants** for one path: AC:5657 and K:559, both 100 ms.

### (d) Constants that encode the same bound in different places

- **800 ms:** `MEDIA_STALE_BUDGET` (AC:146), `STALE_UPSTREAM_MS` (SEL:1921), `av_queue_age_raise_ms` (LL:373), lv `DEFAULT_MEDIA_AGE_BOUND` (EG:246; overridden from AC:146 at RET:8832).
- **400 ms:** REORDER_WINDOW_MAX, VIDEO_TTL, UPLINK_STALL/DRAIN_ENTER, `latency_budget_ms` (CMOD:285), MEDIA_RAMP (DSP:559).
- **300 ms:** AUDIO_TTL, RX LATE_MS, STAMP_FROM_MS.
- **200 ms:** UPLINK_BACKLOG_MS/DRAIN_LEAVE and EB MD_ABOVE_MS (EB:62).
- **250 ms:** WATCH_TICK, OFFER_SEND_WINDOW, READING_MS, `mbb_confirm_ms`, DIRECT_CONFIRM_DWELL (LC:59), C3_RESEND_PAUSE_MAX, REPARENT_BACKOFF, EB PROBE_AFTER, EB DEPTH_MS, BOOTSTRAP_LOOK, courier and grant debounce, POLL_FLOOR, lv CORE_STALL_REPORT, lv shutdown FLUSH.
- **Confirm by 8 chunks / 250 ms:** `mbb_confirm_*` (CMOD:278) = DIRECT_CONFIRM_* (LC:55/59).
- **2 s:** UPLINK_STALL_LATCH, STALL_NONCHILD_OFFER, STREAM_LIVE, LAYERED_RECENT, PUBLISHER_ASK_EVERY, SLOW_START_BRIDGE, `failover_min_interval`, PEER_ALIVE_FOR_STALL (RET:160), VANISH_GRACE, lv CHANNEL_HELD_RETRY_MAX, lv ANNOUNCE_RATE_LIMIT_MS, lv NOMINATION_GRACE.
- **5 s:** ATTENDEE_LOST_AFTER (documented equal to `down_silence_ms`), `down_silence_ms`, `recover_clean_ms`, STALE_ONLY_EXCUSE, NO_PATH_ESTABLISH, ATTRIBUTION_HOLD, RESUME_CONNECT, relay establish budget, BOOTSTRAP_HOLD, route-fetch backoff base, lv LINK_STALE_GRACE, lv ASK_HOST, lv discovery retry, lv TCP connect.
- **10 s:** HELLO_BUDGET, HANDSHAKE = KEYING_BUDGET, BINDING_REANNOUNCE, PROVISIONAL, STALL_PROBE_HOLD, `min_dwell`, OFFER_ANSWER_BUDGET, ROUTE_REQUEST_WINDOW, EVENT_ANNOUNCE, RESUME_ANNOUNCE, PERSISTED_STANDING_BOOT, PASS_BUDGET, DEFAULT_ROUND_TIMEOUT, RELAY_VERDICT_TTL, send-set memo, emission reassembly, lv SENDER_GRACE, lv FALLBACK_GRACE, lv direct-link phase timeouts, lv FREQ_DECAY.
- **30 s:** C3_RESEND_BUDGET = LATE_ANSWER_MS (documented pair), UPLINK_SPAN, CE FLOOR_WINDOW, FLOOR_REANCHOR, TG NEGATIVE_VERDICT_TTL, CAP STALE_AFTER, LINK_ESTABLISH, BOOTSTRAP_LINK_KEEPALIVE, DIAL_NO_PROGRESS = INBOUND_TRANSFER_STALL, STALL_BOUND, ROUTE_FETCH_BUDGET, GLARE_WAIT, dispatcher claim, HTTP timeout, ephemeral response, SEAT_ROSTER_REFRESH, NO_ROUTE_BACKOFF_INITIAL, ladder host lease, replication CADENCE, KEEP_ON_RACE, blob `per_request_timeout`, relief TTL, owner memo, BUNDLE_PULL_MIN_SPACING, swarm observe, lv DATA_RECEIPT / RECEIPT_RETENTION / RECEIPT_TIMEOUT_DEFAULT / DISCOVERY_TIMEOUT / LINK_PENDING (tests only) / AgeEstimator window.
- **60 s:** ADM CEILING_STALE, CE CEILING_STALE and DECAY_SPAN, CAP MEASUREMENT_WINDOW, ladder cooldown, ROW_LEAVE_MAX, lv PROPOSAL_COOLDOWN, lv SHARED_INSTANCE_FIRST_HOP_TTL.
- **10 min:** UNPROVEN-adjacent STALE_AFTER, ASKED_IDLE_TTL, UPGRADE_RECORD_TTL, UNATTRIBUTED_TTL, key-plane MEMO_TTL, OBSERVED_CLAIM_TTL, RF_SALT_MIN_AGE, BUNDLE_PULL_INTERVAL, persisted SWEEP_EVERY, lv UNSUPPORTED_RETRY.
- **1 h:** onion PERIOD and LIVENESS_WINDOW, DIRECT_PUNCH_FAILED_BACKOFF, outbound backoff cap, HolderDownweight window, MAX_PULL_RETRY_AFTER.
- **Ratios:** 0.75 safety (PM:368 = CE:108 = ADM `MEASURED_MARGIN`); p10 (PM:366 = CE:101); 0.65 commit (CMOD:263 = relay_tier.rs:126 = ladder relay_commit_raise and transit); 0.5 reachability (JOIN:90 = RAV:907; also LSH ρ 0.5 and SEAT_RHO 0.5); 3 hold windows (CE:125 = CMOD:271 = ladder sustain); α 0.3 three times; 10% floor (EB:85 = EG:242). The floor minimum disagrees: 8000 at EB:87 vs 4000 at EG:244, and edge's value wins.
- **Sizes:**
  - 512 KiB: MAX_DELIVER_ENVELOPE (session.rs:94) = CURSOR_PAGE_BUDGET (bridge.rs:2722) = reply lane unit.
  - 64 MiB: SAF = LXMF serve = lxmf_propagation = lv assembled resource max.
  - 1024: many queue caps (RET:276 data channel, edge.rs inbound mpsc, AC:2659, RT control, SINK links, LK standing queue, lv RETRY_QUEUE_CAP, lv relay destinations, RouteRequest senders, registry unattributed).
  - 4096: MAX_PEERS, route-fetch backoff entries, first-contact tracked, refusal keys, MAX_FRAME_FRAGMENTS, lv LINK_HINTS.
  - 256: many queue caps.
  - 8: inbox depth = reply lane jobs = Pull exchanges = MAX_CONCURRENT_DIALS (4×2) = lv OUTBOX.
  - 15%: eject margin twice (swarm/runtime.rs:146 config field unread; swarm_rarity.rs:478 used).
- **Same concept encoded twice in lv:** link MDU (LNK:127 vs `STANDARD_LINK_MDU`); `RESOURCE_ADV_OVERHEAD` (K:470 and resource/mod.rs:64); stale time (K:276 unreferenced vs LNK:639); announce grace and penalty (K:348/351 unused vs TR:203); first-hop MTU×8/bitrate three times (LNK:1237, TR:11007, announce cap); held-drain wake 50 ms (K:517) vs 20 ms (DRV:367).
- **Plane lists defined three times:** bootstrap planes (scheduler.rs:521, protocol.rs:420, runtime.rs:1023).
- **Doc vs code:**
  - `CHANNEL_MAX_TRIES` 8 in FSD vs 5 in code.
  - TRANSPORT_TIERS_MODEL F=16,272 B / 18.1 GB vs code 1400 B / 20.9 GB (LSH:89/446).
  - FSD_RATE_LIMIT names log throttle as a caller; it is not.
  - Stale line refs in docs: AUTHD:600 (budget now AC:2843), AUTHD:605 (now RAV:848), CALMD:39 (now WIRE:79).

### (e) Call-only mechanisms with a general counterpart, or the reverse

| Call-only | General counterpart that exists or is missing |
|---|---|
| Delivery-based capacity: EgressMeter/ADM ceiling (p10 of proved bytes) | The general plane only has EB delay-AIMD, which is fed **only** by the call's backlog. With no call, no capacity signal feeds R (EB observe exists only at AC:4395). The shaper's λ is negotiated, not measured. |
| Uplink backlog from proof age (SendClock) | lv already exposes `oldest_unacked_seq` per link (LinkSeqStats). Identity links don't read it; only LST counts zero-delivery sends. |
| Source age bounds (STALE / TTL / AGE) | General deadlines are coarse transfer timeouts (3 s / 15 s / 45 s / 2 min, RET:443-985) and durable TTLs. No age-based drop exists for chat or contact rows; shaped rows have ROW_LEAVE_MAX. |
| C3 must-arrive resend (30 s) and binding re-announce | Durable outbound queue (1 s→1 h) and replication anti-entropy do the same job for envelopes. |
| ALM tree / ParentSelector (relay fan-out with admission) | Replication fan-out is flat: every peer on the plane. Blob swarm `pick_peer` and onion `pick_route` are each separate selectors. |
| Offer-as-life, PeerHealth suspect/down | General: LST stall guard + lv keepalive + peer_reach. No suspect/down hysteresis in general. |
| Per-leg C5 shed/restore streaks (3/50) | LST stall streak (3 zero sends); lv breaker trip (3). The "3" appears three times. |
| Keyframe/VideoUnavailable source adaptation; `media_budget_bps` pull | General plane has `service_tier`, levers and `shaping_status`, but no per-flow rate target. No `TargetBitrate` event anywhere. |
| Hop outer AEAD + `link_seq` (per-link A/V) | E1 link seal covers every frame; the hop AEAD is a second seal only on A/V (SOTA P3). |
| A/V frame fragments (FR) | CFRG (FF) covers identity frames. Two fragment formats on the same links. |
| `AvLinkQueue` (drop newest, control-biased) | Identity inbound: edge.rs dispatch slots 256, RET:17209 blocking send. Different overflow policies. |
| ADM probe / stall probe hold | EB PROBE_FACTOR 1.1 / LIFT_AFTER 3 s does the same job in the general budget. |
| Older-stack DEL (delivered accounting to the scores plane) | receipts.rs (files) and custody `here` (blobs). Three receipt ledgers. |
| **General-only, no call counterpart:** `rate_limit.rs` fair eviction; durable queue; ReachabilityTracker; shaper cover traffic; store-and-forward | A/V uses none of these: call admission runs on ADM only, and reachability on SEL/PS. |
| **General-only:** FF CNAK ARQ (sim only) | Call has no NACK either (proposed at SOTA:276). Neither plane has transport FEC; FTN exists unwired, and fountain coding lives only in persist durability. |
