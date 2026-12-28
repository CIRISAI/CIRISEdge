# A group call under uplink congestion: the closed model

`CallCongestion.tla` is one closed state model of a call room whose publisher's uplink is capped below its fan-out. It covers edge's ALM fan-out and selector code, leviculum's Channel and its proofs, leg redial, and the publisher's uplink queue. Each fix is a constant switch in the same spec. The model answers three questions: which failures today's code can reach, which switch removes which failure, and what is still missing with every switch on.

- **Files.** `CallCongestion.tla` (the spec), `MCCallCongestion.tla` (sequence-valued constants), `base.cfg.tmpl` (the cfg every scenario is generated from), `run_matrix.py` (the runner), `trace_check.py` (trace conformance).
- **How to run.** `python3 docs/design/call_congestion/run_matrix.py OUTDIR`; one scenario with `--only NAME`. For a counterexample's compact history: `--trace NAME PROPERTY`.
- **The scheduler.** TLC runs through the host scheduler: `GRACE_SCHED_*` + `cargo_guard.sh`, nice 19, idle I/O class, `-Xmx3g`, 2 workers, one run at a time.
- **Prior models.** The conventions are those of leviculum `docs/direct_link/DirectLinkPunch.tla` and `run_matrix.py`. The Channel's hold and learned timeout are those of leviculum `docs/channel/ChannelHold.tla`. That model proves the per-message rules in isolation; this one puts them in the room.

Results: [Results](#results). The table the code should implement: [Decision table](#decision-table).

## The system, as modelled

The room is P (the publisher) and the listeners L (A, B, C at N=4; A, B at N=3). Every listener relays (`relay = true`, the host's member default).

- **Legs.** There is one link per direction. Leg `x>y` is the link x dialled to y. x sends its media (datagrams) and its control (Channel messages) on it. y sends back only the proofs of x's Channel messages. So the proof of a message on `A>P` returns through P's uplink.
- **P's uplink.** It is ONE FIFO, drained at `RCap` units a tick while capped and `RFree` otherwise. Media, control, proofs and closes queue in the order they were handed to it. Nothing is refused locally (the bottleneck is past the process). Every other node's uplink is uncapped. What an uncapped node sends arrives within the same tick, and so does whatever that provokes.
- **Control messages.** These are offers (each node, on every out-leg, every `OfferEvery`; P every `StallOfferEvery` while stalled), subscribe, admit, refuse, shed and unsubscribe.
- **Media.** One batch per tick from P to its children (and to the drained). A relay forwards each new tick of P's media to its own children.

## Scale

At the scale the cfgs use, **1 tick = 100 ms**. The values below are those of `run_matrix.py` BASE. A value marked (s) is scaled down from the code's, to keep the horizon exhaustible; what that hides is listed under each.

| Constant | Model | Code | Note |
|---|---|---|---|
| copy of P's stream | `M` = 3 units/tick | ~190 kbit/s | |
| P's capped uplink | `RCap` = 4 units/tick | 250 kbit/s ≈ 1.3 copies | 3 copies = 2.25× (matrix: 2.3×) |
| uncapped | `RFree` = 40 | - | backlog drains within a few ticks |
| control message / close | 1 unit | ~200 B | proofs cost 0 units (they keep their place in the FIFO) |
| Channel waits | 1,2,2,3,5 ticks at SRTT ≈ 0 | `calculate_timeout`: 100,150,225,337,506 ms | `Wait(k,b)` = b·1.5^(k−1) rounded; base = max(1, ⌈2.5·SRTT⌉) |
| `MaxTries` | 5 | `CHANNEL_MAX_TRIES` = 5 | |
| `HeldCap` | 20 | `CHANNEL_HELD_RETRY_MAX_MS` = 2 s | |
| `Stale` | 100 (40 in the dead-peer runs) | `stale_time_ms` = 2 × keepalive (5 s min) = 10 s | |
| `SrttCap8` | 17 eighths = 2.1 ticks (6 with Stale 40) | `srtt_cap_ms` = 216.7 ms at a 10 s bound | the span at the cap stays within the stale bound |
| `WatchEvery` | 2 | `WATCH_TICK` = 250 ms | 3 is one scenario |
| `StallTicks`, `StallLegs` | 4, 2 | `UPLINK_STALL_MS` = 400, `UPLINK_STALL_LEGS` = 2 | |
| `Latch` | 20 | `UPLINK_STALL_LATCH_MS` = 2 s (calls2 WIP) | |
| `WindowTicks` | 10 | `meter_window_ms` = 1 s | |
| `OfferEvery`, `StallOfferEvery` | 10, 50 | 1 s, 5 s | |
| `RelaySlots` | 1 | a relay's cold-start trial slot (one stream) | it doubles after 2 clean windows in code; held at 1 here |
| `DrainTicks` | 50 | `down_silence_ms` = 5 s | |
| `RxDelayTicks` | 3 | - (proposed: 300 ms of media delay seen by a child) | ReceiverMoves |
| `QTarget` | 5 | - (500 ms) | EndQueueDrained; RFC 8298's target is 50–100 ms, this bound is looser on purpose |
| `Horizon` | 230 (200 for the conformance runs) | - | the cap holds 10..49 unless stated |
| `Dwell` (s) | 20 | `min_dwell_ms` = 10 s | hides: a voluntary move back to P is 5× sooner than in code |
| `CeilingStale` (s) | 20 | `CEILING_STALE_MS` = 60 s | hides: full fan-out returns 30× sooner than in code |
| `DialMin`/`DialMax` | 10/80 | 1 s / 8 s | |
| re-punch time | {10, 30} ticks | 1–3 s (brief) | |
| `Backoff` | 5 | `backoff_base_ms` = 500 ms (×4 after a shed) | |

## Abstractions, and what each can hide

1. **Synchronous ticks, a fixed phase order.** *Known race this hides* (found in code, RM2b): two listeners making late moves toward each other at the same instant. In the model one completes before the other evaluates, so no loop forms. Each tick runs, in order: Channel timers; stale; redial; watch (P, then each listener); the egress window; offers; publish; drain. Delivery from the FIFO is at the end of the tick, and its answers are handled in the same tick.
   - *Sound because* every timer in the code is at least 50 ms (`CHANNEL_HELD_DRAIN_POLL_MS`) and the decisions under test are 100 ms or longer apart.
   - *Hides:* races inside 100 ms. Two examples: a shed and a teardown in the same 100 ms run in phase order; so do a proof and its timer at the same instant (the proof wins, as delivery precedes the next tick's timers).
2. **Uncapped hops take zero time.** On loopback and LAN the RTT is milliseconds, below the 100 ms RTO floor.
   - *Hides:* RTT growth on the listeners' own uplinks (none is capped in the measured runs).
3. **No loss, no reordering.** Only delay. That is the measured case.
   - *Hides:* the loss path of the retry budget. A lost message's retries are exactly the ones modelled; they just never get a late proof.
4. **The Channel window is not modelled; it is never full.** At an RTT below `CHANNEL_RTT_FAST_MS` (180 ms) the window floor is 16 (`update_window_for_rtt`). Control at ~1 Hz per leg never reaches it.
   - *Hides:* `Busy` refusals (the mechanism of F8). It also hides the window's own dynamics: the decrement per timeout, and the give-back of the decrements a spurious retransmit cost.
   - The review's rule is that the give-back is clamped to the window before the loss, so a link that just drained is not re-flooded. That rule is NOT checked here. A model with the window would need it as a state variable per leg, with the clamp as a guard on the give-back.
5. **Link setup is instant.** A redial that is due and whose path is up succeeds in the same tick, with a fresh Channel (SRTT 0, no authenticated inbound).
   - *Hides:* a handshake that itself queues behind P's backlog (F6's "no route to peer" is folded into the re-punch time).
6. **One stream.** Only P publishes, as in `a_capped_publisher_sheds_to_one_child_and_the_rest_are_relayed`. So P relays nothing and has no shares or standbys.
   - *Consequence:* the code's "room eaten by other commitments" cannot arise from state here. It is modelled as a choice instead (abstraction 7).
7. **The room left by a shed (RoomKeepsOne off) is a choice of 0 or 1.** In code the own stream's limit is `committable − reserve − external` (`admission.rs:456`). `external` is everything else this node committed (relayed streams, shares, standbys; `alm.rs:1149`), so the room can be zero.
   - *Sound as* an over-approximation: it allows the measured zero-children outcome (F4) and the one-child outcome.
8. **Selector scoring is abstracted.** It is P first (`direct_first`); otherwise any viable relay, chosen among the first `NPick` in a fixed order. Viable means: offered within `DownSilence` with forwarding and room, both legs up, not backed off, and not a descendant. That is an over-approximation of the scored pick within `PICK_BAND`.
   - *Silence failover is not modelled.* With `idle_aware_silence` a listener that hears nothing on any path treats the stream as idle, not its parent as dead (`selector.rs` tick). So a listener whose only parent went silent waits for a shed notice or a link close. That is exactly what the model does.
   - *Voluntary switches.* The model keeps only the move back to P after the dwell, when P's offer shows room. The 1.2× hysteresis over `hysteresis_hold_windows` is folded into "P has room".
9. **The egress meter is blind on datagram legs** (`path_meter.rs:402`). A window is congested iff the stall verdict holds. The only growth signals are demand (a refused subscribe) and a ceiling gone stale.
10. **Heard counts distinct publish ticks per listener, published WHILE CAPPED** (`[CapAt, min(CapUntil, Horizon − TailTicks)]`), deduplicated like the frame stream (a tick older than the newest one heard is dropped).
    - With a 4 s cap, a 1.4 s gap costs ~35 % of heard. The edge test caps for 30 s. So heard figures are reported both for the 4 s cap and with the cap held (20 s), and the held figure is the one to compare with the test's 70 %.
    - *Hides:* the reorder window's own drops (CIRISEdge#931).
11. **Media granularity.** One FIFO item carries one tick (100 ms, ~3 frames) of P's media for its children. A child's media therefore leaves the queue in tick-sized pieces.
    - At 2.25× those pieces are ~2.25 ticks apart per child, so a silence threshold of 3 ticks can be crossed by lateness alone. Real frames interleave ~75 ms apart.
    - *Hides / distorts:* silence-based rules with thresholds of 300 ms or less. That is why the SilenceFailover result at 300 ms and 2.25× is set aside as an artifact (see Results).
12. **Adversaries.** `ReplayAttack`: after the dead node dies, an on-path party replays a recorded Channel frame (seq 0) and a media tick on every leg from it. They decrypt; the link has no replay protection. `DelayProofs`: an on-path party withholds every proof `DelayVictim` emits during `[AdvFrom, AdvTo)`. Withholding for longer than the retry ladder is, for timing, the same as delaying.
    - *Not modelled:* forging (all frames are authentic) and dropping media.
13. **Liveness on a bounded run.** Time stops at `Horizon`, and the last state stutters. So "eventually" means "by the horizon", and each liveness property is also stated as a terminal-state check with its bound (`End*`).
    - *Hides:* anything after the horizon. Every bound is stated with its property.

## The switches

All switches are FALSE in the baseline, which is the code before any of today's fixes. The pins measured today are:

- `pin-c8699c3d6`: Hold113 on.
- `pin-c75fdeb01`: Hold113 and ReceiptsPerAttempt on.
- `pin-c75fdeb01+edge-wip`: also ShedOnVerdict and RoomKeepsOne, as calls2's uncommitted `alm.rs` does them.

| Switch | What it changes in the model | Code (where it is or will be) |
|---|---|---|
| `ReceiptsPerAttempt` | A proof for any attempt of an outstanding message confirms it. Off: only the latest attempt's receipt exists, and an earlier attempt's proof is dropped unauthenticated. | leviculum c75fdeb01: `ReceiptTracker::register` link_management.rs:198 keeps every attempt (was: replace) |
| `RtoLearnsDelay` | Every valid proof is an RTT sample against the send time of the attempt it names: EWMA 1/8, capped at `SrttCap8`. Off: Karn, a sample only from a first-try message. | leviculum WIP (lev2, uncommitted): `Channel::mark_delivered_attempt` channel/mod.rs ~984, `srtt_cap_ms` ~1054; today Karn at `mark_delivered` channel/mod.rs:887 |
| `Hold113` | At the 5th timeout the leg is held while an authenticated packet arrived after the message's first send, up to `Stale` from that first send. | leviculum 206734977: `poll_with_inbound` channel/mod.rs:1034-1036 |
| `ShedOnVerdict` | Shed at once on the verdict's rise, with the verdict latched `Latch` past its last detection. Off: the verdict only sets a flag, and the next egress window sheds. | calls2 WIP `alm.rs` `set_uplink_stall` / `fold_egress_window`; today `alm.rs:382` (flag) + `alm.rs:1588-1596` (window) |
| `RoomKeepsOne` | A shed keeps exactly one direct child. Off: 0 or 1 (abstraction 7). | calls2 WIP: own room = one + reserve + external; today `alm.rs:1591-1611` + `admission.rs:456` |
| `SlowStart` | P's first room is `InitFanout` (1). After two clean windows since the last congestion and the last widening, it widens by one stream (the probe is the widening; a stall or a late move takes it back). One stream a window at most. Off: the room is the whole room (`PUBLISHER_INITIAL_FANOUT` = 8), and it grows only on demand or when the ceiling goes stale. | missing; today `alm.rs:322-323` |
| `RedialOnPathUp` | A torn leg redials the tick its path is back. Off: on the 1→8 s doubling backoff. | missing on the leg; today `av_call.rs:4276-4283`; the path release is `direct_path.rs:913` |
| `ShedDrains` | A shed child is fed for `DrainTicks` or until it unsubscribes (make-before-break). Off: the stall shed removes it from the ledger and P stops at once. | missing for the stall shed: `admission.rs:905-914` removes without a drain; `shed_all_draining` `admission.rs:396` is the drained form (relay-off, tier 2) |
| `PeerLiveness` | The hold (C3) counts an authenticated packet from the same peer on any leg: the peer's own leg's frames and datagrams, which decrypt under that leg's key, as well as this leg's proofs. | missing in leviculum (#113 option (a)); today the per-link `last_authenticated_inbound_ms` (channel/mod.rs:1034) |
| `ReceiverMoves` | A child of P that is not P's first child, and that sees P's media arrive `RxDelayTicks` (300 ms) or more after it was sent, moves itself to a relay, keeping P until the relay admits. Its unsubscribe says "late" (`unsub_late`). P reads that as congestion: room = its current children, `lastCong` = now, and the probe backoff steps up. Any widening (P6's demand step, or the SlowStart probe) waits 2 windows × 2^fails, fails ≤ 2, stepping down after each widening that held. | missing in edge. The delay is readable: `on_chunk` carries `source_ms` (alm.rs). The rank of P's first child is a wire addition to the Admit. |
| `ProbeBackoff` | Any widening (the demand step P6, the SlowStart probe) waits 2 windows × 2^fails since the last congestion or widening. `fails` counts late moves (N3), at most 2, and steps down after each widening that held. | missing (admission.rs:854-875 widens on demand with no backoff) |
| `HashRank` | P keeps, and the receivers spare, the lowest-ranked child by an order every member computes (hash of stream id and child key: `RankSeq`, deliberately unlike the join order). This replaces "oldest admitted" plus a rank in the Admit. | missing; no wire change |
| `SerialRedial` | While P's verdict holds: one P leg's setup per `SetupGap`; a listener heard through a relay defers its legs with P. | missing (av_call.rs:4253 dials every member at once) |
| `StaggeredSetup`, `SetupUnits` | P's side of a leg's setup costs `SetupUnits` of P's queue (40 ≈ 1 s at the cap: F11), at the start and on every redial. Staggered: one P leg per 3 ticks at the start. | the cost is real today (F11); staggering is missing |
| `ProbeTwoLegs` | Every 200 ms P sends a small control frame on at most two live legs with nothing unproved, so the verdict never waits for an offer (F10). | missing |
| `SilenceFailover`, `SilentTicks` | A child whose primary delivered nothing for 300 / 500 ms moves to a member that offers. | the code's silence suspicion is idle-aware (selector.rs tick); evaluated here as proposed |
| `StallDrain`, `DrainPct` | While the verdict holds, P's copies are 25 / 50 / 75 % of a copy (a base layer, or audio). | `legs_shed_to_base` (C5) exists for other causes; not wired to the stall |
| `FreshEvidence` | Evidence is only a packet that advances state: a Channel frame with a new sequence, a proof for an outstanding receipt, a new media tick. | leviculum review (being built) |
| `ConditionalRto` | The learned SRTT sets the waits of a message only if fresh evidence arrived after its first send; otherwise the cold ladder. | leviculum review (being built) |
| `ReplayAttack`, `DelayProofs` (adversary) | See abstraction 12. | - |
| `CloseLost` (environment) | A LINKCLOSE never reaches the peer, which learns only by the stale bound. | CIRISEdge#1030 |

## Properties

The safety properties are checked at every state. The model folds them into `bad`, which is read at the terminal states.

| Property | Statement |
|---|---|
| `NoSpuriousTeardown` | No leg is torn down `exhausted` (or goes `stale`) while its peer is alive. Every peer here is reachable. |
| `KeepsOneChild` | No shed leaves P with zero direct children when it had any. |
| `NeverTwoParents` | A listener sits in two forwarders' ledgers for at most 2 ticks plus P's queue delay. The parent variable is single-valued by construction. This is the ledger form. |
| `MakeBeforeBreak` (voluntary) | A child P shed, while its leg is up, is still fed by P until it has moved. **It applies to a voluntary shed** (relaying turned off, a window rebalance), where P has headroom to keep feeding. The model has no voluntary shed: relay-off and rebalancing are not modelled, so for every configuration here the property only ever meets stall sheds. Its "violations" in the results are stall sheds and are read as such. |
| `StallShedGap` | A child a STALL shed removed has a parent again within `GapBound` (1.5 s). **Why the split:** a stall shed exists to cut load now. Feeding the shed children until they move is the load that kills the links, and their media was already late. So the obligation is a bounded gap, not continuity. |
| `NoIdleWithOffer` | No listener sits with no parent and nothing pending while a viable member offers, for more than two watch ticks (a refused subscribe costs one watch tick before the next candidate is tried). |
| `NothingWaitsForever` | Every Channel message is proved, or its leg torn, within `Stale + HeldCap + Wait(5, cap)`. |
| `ReparentBound` | At most `MaxReparents` re-parentings per listener: the join, the move to a relay, the move back after a lift, and two per probe. With the probe backoff at most ⌊log₂(H/2W)⌋+1 probes fit in a horizon H, so the bound is 3 + 2·(⌊log₂(H/20)⌋+1) (11 at H = 230). A bound logarithmic in the call's length is what "no oscillation" means here. |
| `EndParented` | At the horizon every live listener has a parent. |
| `EndHeard` | At the horizon every live listener heard at least 70 % of what P published in the window. |
| `EndFullFanOut` | `RecoverBy` ticks after the cap lifts, every live listener's parent is P. `RecoverBy` is stated per configuration: the latch (20) + a window (10) + the dwell (20) + a window (10) + the widenings. With SlowStart and the backoff, the widenings are 2W·4 + 2W·2 = 120; without SlowStart, the ceiling staleness (20). That gives 180 or 80 ticks at N=4. In code scale: about 2 + 1 + 10 + 1 + 8 + 4 ≈ 26 s with SlowStart, and about 60 + 10 + 4 ≈ 74 s without (the real dwell and staleness). |
| `EndQueueDrained` | At the end, P's queue delay is at most `QTarget` (500 ms), unless a widening is less than `Dwell` + 4 windows old (a probe still playing out). |
| `DeadDetected` | After a node dies, every leg toward it is down at the live dialer within `DialerDeadBound`, and every leg from it is down at the live receiver within the stale bound (+2). `DialerDeadBound` is the cold ladder when `ConditionalRto` is on: an offer period + 13 ticks + a watch tick, today's time (#1030). Without it, the ladder at the learned SRTT cap. The scenarios kill the node right after a queueing episode, with SRTT at its cap. |

Terminal outcomes (the `Outcome` probe):

| Outcome | Meaning | Acceptable? |
|---|---|---|
| `FullFanOut` | Everyone on P | yes |
| `Relayed(direct=k)` | k ≥ 1 on P, the rest on relays, everyone heard ≥ 70 % | yes while the cap holds; after a lift only within `RecoverBy` |
| `Starved` | Everyone has a parent, but someone heard < 70 % | no |
| `Stranded` | Someone has no parent at the end | no |
| `Collapsed` | A live peer's leg was torn down `exhausted` | no |

There is no TLC deadlock: `Tick` is enabled until the horizon. A halting state in the protocol sense would show up as `Stranded` (a listener with no candidate and nothing pending), or as a violation of `NothingWaitsForever` (a message waiting forever).

## Results

The final run is in `results/` (`matrix.json`, `matrix.md`, `quality.md`). The tables below are generated from those files: `run_matrix.py OUTDIR --reparse` and `summarise.py OUTDIR`.

- **Reachability, not likelihood.** Every figure is over all reachable behaviours of the scenario: every offer phase of P (10), the listeners' phase, the window phase, the room a shed leaves, the tie-break and the re-punch time.
- **Tick and run length.** A tick is 100 ms. The cap holds 1–5 s (ticks 10–49) unless a row says "cap held"; the horizon is 26 s.

### The findings, in the order they were found

- **R1 — the baseline reproduces F1 and F2 (and F9).** The cap lands at t=10. P's offer of t=13 is retried at 14, 16, 18 and 21. Without per-attempt receipts every proof answers a replaced receipt and is dropped. P's three legs are torn `exhausted` at t=26, 1.6 s after the cap, with P alive. The listeners' legs toward P die at 2.3 s: their proofs leave through P's queue (F9).
  - Over all phases (summarise): the verdict at 0.6 / 1.0 / 1.6 s; the window shed at 1.0 / 1.5 / 2.0 s, with 1.5 / 2.1 / 2.9 s of queue at the shed (F10's 0.9–2.2 s).
  - With setup cost (`baseline-setup`), teardowns add redials whose setups refill the queue (F11): peak queue up to 8.2 s against 3.3 s without. The reachable cycle is teardown → redial → deeper queue → more teardowns.
- **R2 — a late shed cannot save the links by itself.** After a shed to one child, a 1.33-copy uplink drains at only cap − one copy (− control). A backlog past ~1.2 s therefore outlives the retry ladder for seconds.
- **R3 — the #113 hold rarely fires on call legs.** Legs are one-way. The only authenticated inbound on P>A is proofs. At ~1 Hz control, the proof of the previous message has come back before the stuck one is sent, unless the queue is already longer than the offer interval.
- **R4 — the six switches of the brief are not enough** (six-on: Collapsed or Starved). The proofs that RTO learning and the hold need ride the queue they should measure. When the cap lands just after P's offer timer, no sample arrives before the 1.3 s ladder runs out, and the shed notice and the drain ride the same queue.
- **R5 — what the model found missing:**
  1. **PeerLiveness** (leviculum PeerEvidenceHold): evidence from the same peer on any leg.
  2. **ReceiverMoves**: a late child moves itself; its unsubscribe beats P's queue.
  3. **The late departure as a congestion signal.**
  4. **ProbeBackoff**: without it the model oscillates (probe → return → late → leave).
  - With these, every property holds (`all-on`, `cap-stays-all-on`).
- **R6 — SlowStart helps only a call that starts capped.** It costs recovery time after a lift (bounded by the backoff, stated in EndFullFanOut).
- **R7 — the minimum safety set.** PeerLiveness + ShedOnVerdict + RoomKeepsOne + ProbeBackoff + SerialRedial, plus FreshEvidence + ConditionalRto and the receipts and hold already in leviculum, has no spurious teardown and never loses its last child. Its leave-one-outs show which switch carries each property.
  - It misses the stall-shed gap and the quality bound: the shed notice rides P's queue, and after the shed one copy plus control and held retransmits nearly fill the cap.
- **R8 — the stall-shed gap tracks the queue at the shed.** Gap ≈ q_at_shed + the kept child's next offer + a subscribe round trip. On the minimum set that is 1.2 / 2.1 / 3.2 s at 2.25×.
  - SilenceFailover gives nothing. In a FIFO the media queued for a victim before the shed is ahead of its notice, so silence starts when the notice comes out.
  - StallDrain clears the queue faster but does not shorten the gap.
  - ProbeTwoLegs bounds the verdict (0.6 s) and meets the bound at 1.8×, but not at 2.25×.
  - Only ReceiverMoves on the hash rank meets gap < 1.5 s and heard > 70 % at 2.25×, 1.8× and 1.5×.
- **R9 — FreshEvidence requires per-attempt receipts.** Without them, a shed child's leg toward P has no fresh evidence (P sends it no media, P's offers are held to 5 s, retransmits don't count), and the collapse is back (`min-without-receipts`, `cap-stays-min-without-receipts`).
- **R10 — dead-peer detection = the longest gap between this node's Channel messages on the leg + the cold ladder.** With the stall hold-back on P's offers that gap is 5 s, so P's legs to a peer that died during a latched verdict are detected later than the tight bound (`dead-after-queue-min`). The shipping set mostly never latches the verdict and holds the bound.
  - Replay cannot hold a link under FreshEvidence (`replay-dead-B-min`); it can without (`replay-dead-B-min-stale-evidence`).
  - Withholding proofs cannot tear down a link whose peer is visibly alive under PeerLiveness (`delay-proofs-A-ship`); it can without (`delay-proofs-A-no-peer`).
- **R11 — the shipping set** is the minimum set + ReceiverMoves on the hash rank (scope from offers) + DepartureHolds + OwnDownlinkGuard + SlowStart (probe 2, 10 s hold).
  - Heard ≥ 99 % with the cap held at 2.25×, 1.8× and 1.5×; peak queue ≤ 0.6 s; no teardown; no oscillation.
  - Full fan-out after a lift within the stated bound: un-scaled, latch 2 s + window 1 s + the climb from one stream (max(10 s hold, 8 s backoff) + 4 s) + dwell 10 s + window 1 s ≈ 28 s.
- **R12 — RM4 scopes.** Neither variant ever drained P to zero at N=4. Sparing the lowest-ranked MEMBER is safe here only by timing: the first mover's unsubscribe shrinks P's queue before the next one judges. Sparing the lowest-ranked of P's direct children as the members' offers show them (`offer`) is safe by construction, and needs no wire change.
- **R14 — F12: a standby fed a full copy keeps P at two copies after a stall shed.** Standby feeding is `none` / `full` (today's contract, alm.rs:31-32) / `fix` (under a latched verdict a standby gets nothing, a stall shed leaves no standby, a shed never takes the last primary) / `fix2` (`fix`, and a LATE move never leaves P a standby).
  - `full` reproduces F12 in the test configuration: the queue never drains (13–26 s), every state collapses, and P ends with no primary while a standby remains.
  - `fix` restores the test configuration but not the shipping set: a late mover keeps P as its standby, and the verdict rarely latches there.
  - `fix2` restores the shipping set exactly.
  - Cost when the kept child dies mid-stall: `full` reaches 5 % heard and a 19.6 s parent gap; `fix`/`fix2` reach 67 / 82 / 91 % heard and a 1.4 / 2.4 / 6.6 s gap. The tail is D1: P's offers held to 5 s.
- **R15 — F13: a periodic control burst is a congestion source of its own.** The 10 s re-announce reproduces F13's growth: peak 17–39 s, heard 43 %, collapse.
  - Skipping backlogged legs does not help: the first burst lands on a clear uplink, and that one burst (≈ 3 s at the cap) is in front of everything P sends.
  - Expiry alone does not help either.
  - Pacing the parts at 0.5–0.9 s, with expiry and the skip, keeps every leg up with heard 100 % and a peak of 0.9–1.8 s.
  - Rule B1: no periodic burst may add more than about one ladder of queue. Every per-leg periodic control message not modelled (keepalives, CAPS, MTU probes, attendance, identity-link traffic) has the same shape.
- **R16 — F14: a leg must never carry nothing periodic.**
  - Under FreshEvidence + ConditionalRto, a silent listener's leg toward P carries none of its own traffic. When P also holds its control back (latched verdict), P's next message on its leg to that listener has no evidence after its first send and runs the cold ladder into the queue. In the test configuration that collapses 16/112.
  - KeepFresh (≥ 1 fresh message per second on each leg, both sides) removes every teardown.
  - After the kept child is lost, the plain failover (own leg torn ⇒ parent lost) recovers in every state.
  - The literal "no new media on any path ⇒ re-subscribe" rule strands a listener in 80/160. Its mechanism is not fully traced; an orphan relay commitment was tested and ruled out.
- **R17 — the last queue term is control.**
  - **The budget.** With one copy at a 1.33-copy cap, P's other control must stay below about ¼ of the leftover for the queue to drain (B2).
  - **The kill of P's only direct child.** It recovers in 0.6–1.2 s in the shipping configuration: the child fails over on its own torn leg (T1), and a grandchild recovers through it.
  - **UpstreamShed makes recovery slower** (0.4–2.8 s) and is not recommended.
  - **A relay without a parent sends its children nothing**, so D1b must cover relays too.
  - **Moves in flight at the horizon** are not strands; EndParented allows a move begun within the gap bound.
- **R18 — ProbeAfterDrain** (dwell 10 s and ceiling 60 s at the code's values; 2.25×; all phases).
  - **Without it** the lift misses the 35 s come-back bound in 160/160: the stale ceiling reopens only after 60 s.
  - **With it** (`DrainHold` 0.2, 1, 5 or 15 s): the cap lifting gives FullFanOut 160/160, and the cap held gives the capped fan-out (direct = 1, or 2 while a probe is in flight).
  - Every property holds: ParentedThroughout, OneJoinAtATime, ReparentBound, NoSpuriousTeardown, EndQueueDrained; no stall shed in either.
  - **No minimum hold relative to the dwell is needed** for these properties. The hold only adds to the come-back time (bound = latch + window + hold + (n−1)·max(dwell, backoff) + dwell + window).
  - **Without the backoff** (cap held) probes cause stall sheds (up to 2 in 46 s) at the dwell's rate.
  - **Probes are not geometrically rarer** once the backoff (2 windows × 2^fails, fails ≤ 2 = 8 s) is shorter than the dwell (10 s). Then the dwell sets a CONSTANT probe rate under a permanent cap: one probe per ~10 s, each costing one listener two moves, so re-parentings grow linearly with the call's length. Raise the fails cap so that 2W·2^fails can pass the dwell (e.g. ≤ 6 → 128 s) if geometric rarity is wanted.
- **R19 — ADMITs set aside, and the brief parentless spell.**
  - No ignored ADMIT is reachable in the model in any configuration checked (`admits_ignored` = 0 throughout).
  - The brief parentless spell during the cap is reachable (0.3–1.3 s, under the 1.5 s gap bound): it is the stall-shed notice gap (R8).
  - Rules in the code that could set an ADMIT aside and are NOT modelled:
    1. the selector's down hold (`down_hold_ms` 15 s) on a candidate that answers after being marked Down;
    2. the descendant guard reading a stale offer's ancestry (offer loss, RM4b);
    3. a subscribe timeout shorter than the admitting parent's queue delay. In the model a subscribe to a congested P is refused, not admitted, so this never fired.
- **R20 — S3 narrowed, and re-opening after congestion** (no ReceiverMoves so that sheds occur; uncapped headroom 80 units; 2.25×; all phases).
  - **S3.** "Ask after loss" gives FullFanOut 160/160 when the cap lifts, every listener parented throughout, and kill recovery in 0.4 / 0.8 / 1.2 s with heard ≥ 94 %. "Ask after shed" starves 128/160 when the cap lifts (worst listener heard 37 %) and breaks ParentedThroughout with the cap held.
  - **The post-lift over-growth shed (NoShedAfterLift) was NOT reproduced** under either variant. Growth in the model is bounded by the room (≤ N) and by the backoff, so refusals counted as demand never grow P past the uncapped capacity.
  - **Refusal as demand.** With nobody relaying, the first-refusal fast path admits the third child at 0.6 / 1.4 / 1.6 s with every property holding, but it starves 60/160 in the mid-call cap case. The repeat-ask trigger keeps the cap case whole (160/160) but admits the third child only at 1.8 / 2.6 / 3.6 s, parentless up to 3.5 s.
  - **Why the repeat ask arrives late:** a member with no candidate never asks P again in the model. The code's 2 s bridge renewal (or an R3-style ask) is not modelled.
  - **The guard's three conditions changed nothing measurable here.** Demand growth in the model already waits out the backoff and the stall hold. In code, demand growth has no backoff (N4 missing), which is where the guard earns its keep.
  - **Unexplained:** in the kill case EgressOneCopy and NeverDrained fire after the kill (no teardown, every listener parented). Not traced.
- **R21 — SU, the silence drop, the bridge, and the after-kill invariants.**
  - **The tree.** C on P; A and B on C, each the other's standby. P starves C silently for 3 s with the cap on from the start, and A and B lose C by silence at the same watch tick.
  - **Without SU** they promote each other: a loop (LoopFree violated). With SU the loop is impossible.
  - **Both variants first stranded listeners** (48–56/160, parentless up to 18.5 s). The cause is not SU: a silence drop did not unsubscribe the old parent, so P kept the starved C as its only child and refused everyone. With SD:
    - SU off: still loops, no strand;
    - SU on: no loop, every listener parented at the end, parentless up to 1.7 s;
    - SU on + the 2 s bridge: parentless 0.1 / 0.7 / 1.3 s, within the bound.
  - **SU strands no one** once someone re-offers; the 1 Hz offers end every exclusion within a second.
  - **RO (i) with the bridge.** When nobody relays, the third child is in at 0.8 / 1.6 / 2.0 s (parentless up to 1.9 s). In the mid-call cap case the bridge's repeat asks trigger the never-congested fast path before the cap lands, and 34/160 starve. Keeping (i) and the mid-call cap case both needs the fast path to stop once any relay exists, or a start-up phase the cap can't overlap.
  - **The after-kill EgressOneCopy / NeverDrained were model gaps.** The verdict's rise clamped the room only when something was shed, so a later subscribe was admitted under a latched verdict; the window fold in code reads one stream at the rise. And NeverDrained did not exempt the kill. Both are fixed; the kill case now holds them.
- **R22 — the combined re-open rule with several admissions on one uplink.** P relays two other streams' copies from 6 s (the cap lifts at 5 s); 2.25×; dwell 10 s and ceiling 60 s at the code's values; all phases.
  - **Today's paths:** demand set on every refusal and never ageing; the over-committed shed with no verdict; the clean-window raise; fails ≤ 2. The post-lift shed with no cap reproduces: a shed at 17.5 s with no cap, P left with no direct child (KeepsOneChild, NoShedAfterLift, NeverDrained violated). The same configuration without the relayed streams holds them, so the cause is the external commitment, as found in code.
  - **The combined rule holds** NoShedAfterLift, KeepsOneChild, ParentedThroughout and NoSpuriousTeardown.
    - Full fan-out returns at 17.6 / 23.6 / 25.0 s from the start, i.e. 12.6–20 s after the lift. Without the clean-window raise it is 23.4 / 24.6 / 25.0 s.
    - With the raise, OneJoinAtATime fails: it reopens room for several children in one tick.
  - **(6) alone** (no relayed load, no over-commit shed) raises the ceiling to what the drain carried (6 copies, the uncapped capacity) and causes no shed. In the model it cannot over-grow past capacity, because a window can only carry what the uplink drains. It would over-grow only where a drain burst exceeds the sustained rate (a router token bucket), which is not modelled. Its real cost here is the simultaneous rejoin.
  - **Nobody relays, under the combined rule:** the third child is in at 2.2 / 3.0 / 3.6 s, parentless up to 3.5 s. The never-congested two-clean-window path misses the 1.5 s gap bound.
  - **Capped with relays (cap held 46 s):** direct = 1, heard ≥ 99 %, parentless ≤ 1.1 s, no teardown, ≤ 3 stall sheds.
  - **Geometrically rarer probes are NOT demonstrated within 46 s.** The verdict rises (≤ 9) are identical with fails ≤ 2 and fails ≤ 6, and fails reached 3. So the rises in that window are not probe-driven.
  - **The cap held with relayed load could not be checked:** the relayed copies are a fixed load in the model (not shed under a verdict), so the queue grows without bound and TLC ran out of memory.
- **R23 — the ruled fail count.** Reduced configuration: three people, one phase, a cap 0.05 copy below the two-copy step, 260 s.
  - **The model does not reproduce the code's slow-failing step.** Its steps fail in 0.6 s, with ReceiverMoves (the 300 ms lateness) and with the stall verdict alone. The 1→2→1→0 forgiveness cycle (a step forgiven at the dwell because it fails after ~35 s) therefore does not arise. Under a held cap, the old rule and FR then give the same geometric probes: 17, 23, 39, 71 s; ≤ 6 sheds in 260 s; heard ≥ 98 %; parentless ≤ 0.1 s. No oscillation.
  - **The factor in rule (2).** k = 0 (forgive after the backoff alone) gives a constant 17 s probe rate for 260 s (15 sheds, ReparentBound violated). k = 1, 2, 4 are identical here, because the time-to-fail (0.6 s) is far below the backoff. Whether "2 ×" matters, as against any k > 1, depends on steps that fail slower than the dwell, which the model has not produced.
  - **Lift with drain evidence** (backlog 27 units at the lift): FR resets the count, and full fan-out returns at once (0 s).
  - **Lift without drain evidence** (nothing queued): the return inherits the count and takes 6.4–57.4 s depending on where in the backoff the lift lands, for the old rule and FR alike (FR's count is one lower).
  - The step fix (no compounding on unused room) changed nothing visible here.
- **R13 — an overshoot at 1.5×.** With one sample per watch tick, a second child still reads late 200 ms after the first one left, before the queue has drained. So two leave where one would do, and the climb back costs one more widening. The rule should judge on a sustained, non-falling reading (decision row RM2).

## The 45.3 rules (R24–R29)

The 45.3 call-reliability rules as built on `work/45.3` (edge 6392b0a) are each checked by their own small spec in `rules_453/`, not folded into `CallCongestion.tla`. Each spec carries the code lines it models in its header.

- **Files.** `OfferAsLife.tla` and `RelayAdvert.tla` (R29), `PunchTrust.tla` (R30), `RoomStamps.tla` (R31), `RoomBuilt.tla` (R32), `BulkPacers.tla` (R33), `ShedMovers.tla` (R34), `budget_sim.py` (R35), `SendClock.tla` (R24), `UplinkBacklog.tla` (R25), `StaleAtSender.tla` (R26), `AgeFloor.tla` (R27), `EgressBudget.tla` (R28). `run_rules.py` is the runner and `rows_453.py` holds the R24–R28 scenarios.
- **How to run.** `python3 docs/design/call_congestion/rules_453/run_rules.py OUTDIR --split [--only REGEX]`. `--split` runs each invariant alone, because with `-continue` a state that breaks two invariants is reported under the first only.
- **The scheduler.** The same convention as `run_matrix.py`: `GRACE_SCHED_*` + `cargo_guard.sh` at priority low, nice 19, idle I/O class, `-Xmx2g`, 2 workers, declared peak 3 GB. Grace measured peaks of 0.78–1.7 GB.
- **Tick.** One step is one watch tick (250 ms) unless a row says otherwise. Every timer is an age in ticks, capped, so most specs need no horizon.

In the tables, "states / distinct / depth" are TLC's figures for that run. A failing run's figures are those at the first violation.

### R29 OFFER-AS-LIFE

**Rule.** A child does not charge a parent's silence while that parent's offer is < 2.5 s old, it is forwarding, and its upstream latency is > 800 ms. Excused time is nobody's silence: once the excuse ends, the parent owes chunks under the unchanged silence bound. A relay advertises ≥ its parent's latency + RTT/2, and ≥ the age of the chunks it dropped as stale in the last 2.5 s.

**The model.** One publisher, one relay under test, one child. Life = 10 ticks; down_silence = 20; suspect = 6. The relay is at depth 1, so 9 ticks of silence make it Suspected (`selector.rs:1390`, `peer_state.rs:127-133`), and a Suspected primary is failed over (`selector.rs:1500-1503`). The publisher's backlog runs 0–12 ticks (3 s) and moves at most one tick a tick. Its backlog stamps wait in its own uplink FIFO, so a stamp reaches the relay as old as the backlog it declares. One offer in a row may be lost.

There are four relay kinds:
- **honest:** forwards fresh media and claims late exactly when the publisher's last word is late;
- **liar:** offers every second claiming late, and sends nothing;
- **black hole:** offers on time and sends nothing;
- **gone:** its offers and media stop at some point.

There are three rules for the excuse:
- **current:** `selector.rs:1342-1344`, the relay's own unsigned claim;
- **signed_pubage:** the excuse needs the publisher's signed backlog stamp, relayed unaltered, no older than 2.5 s;
- **signed:** as signed_pubage, but the stamp's age is judged net of the backlog it declares (age − b ≤ 2.5 s).

`gs` means the first-chunk grace (`selector.rs:1382-1389`) also comes from the stamp.

| Run | Checks | States / distinct / depth | Result |
|---|---|---|---|
| liar-ontime-current | LiarFailsOver (◇ failover), publisher never late | 951 / 339 / – | **FAIL** (lasso) |
| liar-ontime-current | LiarHeldTotal (held < down_silence) | 394 / 149 / 21 | **FAIL** |
| liar-late-current | LiarAfterCalm (held ≤ Life + down after the publisher's last real backlog) | 64,721 / 22,675 / 32 | **FAIL** |
| liar-late-current | LiarWithinDown | 223,123 / 72,062 / 56 | pass (vacuous: the liar is never unexcused) |
| liar-ontime-signed | LiarFailsOver | 621 / 227 / 30 | pass |
| liar-ontime-signed | LiarHeldTotal | 394 / 149 / 21 | **FAIL** |
| liar-late-signed | LiarWithinDown, LiarAfterCalm | 106,633 / 38,057 / 37; 121,167 / 41,453 / 38 | **FAIL**, **FAIL** |
| liar-ontime-signed-gs | LiarHeldTotal, LiarFailsOver | 171 / 67 / 10 | pass, pass |
| liar-late-signed-gs | LiarWithinDown, LiarAfterCalm | 140,956 / 47,468 / 44 | pass, pass |
| honest-current | NeverFailsOver, NotChargedAtOnce | 252,837 / 83,463 / 49 | pass |
| honest-signed-gs | NeverFailsOver, NotChargedAtOnce | 252,837 / 83,463 / 49 | pass |
| honest-signed_pubage-gs | NeverFailsOver | 614,349 / 207,717 / 53 | **FAIL** |
| honest-signed_pubage-gs, backlog ≤ 2 s | NeverFailsOver | 539,444 / 179,622 / 53 | pass |
| gone-current / -signed_pubage-gs / -signed-gs | OffersStopBound (≤ 2.5 s + down_silence), NotChargedAtOnce | 14.79 M / 5.24 M / 49; 15.18 M / 5.45 M / 53; 14.79 M / 5.24 M / 49 | pass |
| blackhole-current | BlackHoleBound (on time ⇒ failed over within down_silence), NotChargedAtOnce | 1,134 / 429 / 10 | pass |
| blackhole-signed_pubage-gs / -signed-gs | BlackHoleBound, NotChargedAtOnce | 216,987 / 83,826 / 44; 99,307 / 37,080 / 44 | pass |
| advert-last (R29b, as built) | AdvOverParent, AdvOverDrops, AdvStillLate | see below | see below |

**Counterexamples, in plain words.**
- **The lying relay holds a child forever under the current rule.** The liar offers once a second with `forwarding` set and an upstream latency of 900 ms, and sends no media. Every offer is fresh and claims late, so the excuse holds on every tick and the child's silence stays 0. TLC's lasso repeats one offer period for ever, with the child still attached and no chunk ever arrived.
  - Nothing in the failover path moves it. Failover needs Suspected, Down, depth, membership or eligibility (`selector.rs:1500-1503`). Lateness gives at most Degraded, and that needs a meter window of chunks.
  - The only exit is the voluntary switch (`selector.rs:1646-1698`). It needs a warm standby with at least 2 windows of its own media, room, and a better score held for `hysteresis_hold_windows`. With no such standby, the child is held.
- **Signing the excuse is not enough while the grace is unsigned.** The liar never delivers, so `first_owed` stays true for ever. The grace is `min(offer.upstream_latency_ms, down_silence)` = 5 s, taken from the liar's unsigned claim. A liar whose excuse is grounded is therefore still held 5 s plus the silence bound past it: 29 ticks = 7.25 s when the publisher was never late.
- **Judging a stamp's age raw fails honest relays.** Once the publisher's backlog passes about 2.5 s, every stamp reaches the relay already older than 2.5 s, because it waited in the very queue it reports. No honest relay is excused, and the child fails over a parent that is dropping stale media correctly. Judging age net of the declared backlog removes this: 252,837 states pass.
- **With the fix (signed, net of backlog, grace from the stamp):**
  - A liar on a publisher that was never late is failed over within 12 ticks (3 s) < down_silence.
  - A liar that saved a real late stamp is failed over within down_silence of that stamp expiring, and within Life + down_silence of the publisher's last real backlog.
  - Any relay that holds a real, recent late stamp is excused, honest or not. That is correct: nothing fresh exists then.
- **NotChargedAtOnce holds under every rule.** No failover happens before 9 ticks of silence have passed since both the last chunk and the last excused tick.

**R29 against the CC-accepted wire shape** (Rule `wire`). The STAMP is its own C3 frame kind, 0x08:

> stream_id[32] ‖ u64 epoch ‖ u64 sent_ms ‖ u32 backlog_ms ‖ u64 last_sealed_chunk_seq ‖ Ed25519 sig[64], signed by the bound chunk key of (stream, epoch).

How each rule of the shape is modelled:
- **Sending.** The publisher sends it only while its backlog is over 800 ms. A relay forwards its latest verified stamp byte for byte and never mints one.
- **Sequence check.** A child takes the stamp only if `last_sealed_chunk_seq` ≥ its highest verified seq for (stream, epoch). Modelled as: the stamp left the publisher no earlier than the child's newest chunk was sealed, which is its arrival less the queue it waited in. A first draft compared against arrival time, and it rejected honest stamps, so judge the seq, not arrival.
- **Freshness.** (now − sent_ms − AGE floor offset) − backlog_ms ≤ 2.5 s.
- **Excuse.** A valid fresh late stamp while the parent forwards.
- **Grace.** The valid stamp's backlog, capped at down_silence; otherwise 0.
- **Clock error.** `ClockErr` ticks of floor error model a publisher clock that stepped back and stayed (R27).
- **First chunk.** `FloorAtStart = FALSE` is the stamp before any chunk, with no AGE floor yet. `DrainOnly` admits the child into a draining queue (the kill witness), and the first chunk after the publisher resumes waits out the queue it joins.

| Run | Checks | States / distinct / depth | Result |
|---|---|---|---|
| wire, liar | LiarWithinDown, LiarAfterCalm | 103,072 / 35,863 / 44 | pass |
| wire, liar, publisher never late | LiarHeldTotal, LiarFailsOver | 171 / 67 / 10 | pass |
| wire, honest | NeverFailsOver, NotChargedAtOnce | 1,018,191 / 325,934 / 56 | pass |
| wire, offers stop | OffersStopBound, NotChargedAtOnce | 57,446,402 / 21,871,085 / 56 | pass |
| wire, black hole | BlackHoleBound, NotChargedAtOnce | 103,072 / 35,863 / 44 | pass |
| wire, honest, floor 1.5 / 2.0 / 2.5 s under the publisher's clock | NeverFailsOver | 1,065,507 / 341,110 / 56; 835,468 / 266,860 / 56; 413,297 / 131,887 / 56 | pass |
| wire, honest, floor 2.75 s under | NeverFailsOver | 2,738 / 1,219 / 14 | **FAIL** |
| first chunk, no floor, "plan" (no excuse, no grace), honest, depth 0 | NeverFailsOver | 371 / 246 / 7 | **FAIL** |
| first chunk, "plan", honest, depth 1 | NeverFailsOver | 4,843 / 2,532 / 48 | pass |
| first chunk, "graceraw" (no excuse; grace from a signed late stamp that passes the seq check), honest, depth 0 / 1 | NeverFailsOver | 4,843 / 2,532 / 48 | pass |
| first chunk, plan / graceraw, liar, depth 0 / 1 | LiarAfterCalm | 2,752–22,113 states, depth 7–22 | pass |

- **The wire shape holds every R29 case:** the liar, the honest relay, offers stopping, and the black hole.
- **The floor's clock error is a stated limit.** If the AGE floor under-reads the publisher's clock by more than 2.5 s (R27: a clock stepped back and stayed, until the roll), every stamp is stale on arrival, and honest relays are failed over. Up to 2.5 s, each fresh stamp still excuses the tick it arrives on, and that resets the silence.
- **The stamp before any chunk.** "plan" gives no excuse and no grace without a floor, which brings back the kill witness at depth 0.
  - A direct child admitted into a 2.25 s queue is Suspected at 1.5 s, before its first chunk (7 states).
  - "graceraw" passes, and the liar's gain stays bounded: one grace of at most down_silence, before any chunk.

**R29b, the advertised latency.** The as-built relay keeps only its LATEST stale drop (`alm.rs:1722-1726`, `stale_seen.insert` overwrites), not the largest drop of the last 2.5 s. So "advertised ≥ every recent drop's age" can fail: a 2.0 s drop followed by a 0.9 s drop advertises 0.9 s. Each recorded drop is already past 800 ms, so the excuse (> 800 ms) still holds (AdvStillLate). Result: see the R29b rows in the R24–R28 table below.

### R24–R28

| Row | Run | Checks | States / distinct / depth | Result |
|---|---|---|---|---|
| R24 SENDCLOCK | sendclock (240 marks, seq mod 16, window 3) | SendClockExact (backlog = oldest unproved message's age from its send, to the tick); NeverOverReads | 295,675 / 98,589 / 9 | pass, pass |
| R24 | sendclock-marks3 | SendClockExact, SendClockBounded, NeverOverReads | 295,675 / 98,589 / 9 | pass |
| R24 | sendclock-seqmod8 (window 3 < 8/2) | SendClockExact, NeverOverReads | 295,675 / 98,589 / 9 | pass |
| R24 | oldest-since (the G8 verdict's own age, `av_call.rs:7071-7081`) | SendClockExact | 33 / 28 / 4 | **FAIL** |
| R25 BACKLOG | backlog-n1 (two-person call) | OwnQueueSeen, OwnStaleSeen | 38 / 20 / 3; 46 / 26 / 3 | **FAIL**, **FAIL** |
| R25 | backlog-n1 | OnePeerIsNotOwn, BackloggedStalled, DrainStalled, NoRelayOfferStalled | 1,153 / 37 / 3 | pass |
| R25 | backlog-n2 | OwnQueueSeen, OwnStaleSeen | 98 / 50 / 3; 106 / 56 / 3 | **FAIL**, **FAIL** |
| R25 | backlog-n2 | OnePeerIsNotOwn, BackloggedStalled, DrainStalled, NoRelayOfferStalled | 324,253 / 1,802 / 14 | pass |
| R25 | backlog-n3 | OwnQueueSeen, OwnStaleSeen | 278 / 140 / 3; 286 / 146 / 3 | **FAIL**, **FAIL** |
| R25 | backlog-n3 | OnePeerIsNotOwn, BackloggedStalled, DrainStalled, NoRelayOfferStalled | 9,401,185 / 9,029 / 14 | pass |
| R25 | backlog-n3-slowkept (only the kept child's peer queues) | DrainEnds (uplink clear for good ⇝ drain ends) | 128,401 / 1,125 / – | **FAIL** (lasso) |
| R26 STALE | stale (C = 2/tick, FIFO 14, stale = > 3 ticks) | ControlNeverHeld; Drains (□◇ backlog ≤ budget) | 278,991 / 27,899 / 19 | pass, pass |
| R26 | none (no STALE rule) | Drains | 70,191 / 17,916 / – | **FAIL** (lasso) |
| R26 | stale-bound3 / -bound5 | ArrivalBound (media arrives ≤ N ticks old) | 14,168 / 3,944 / 8; 106,848 / 11,840 / 11 | **FAIL**, **FAIL** |
| R26 | stale-bound6 / -bound7 | ArrivalBound | 278,991 / 27,899 / 19 | pass |
| R27 AGE | age-confirm, **the rule** (a new minimum replaces the floor only when the next chunk confirms it within FLOOR_NEAR_MS); one stepped chunk, one roll | NoFalseStale | 16,000 / 4,843 / 4 | **FAIL** (stepped first chunk of an epoch) |
| R27 | age-confirm | NoFalseStaleHandout, StaleCaught, NeverForwardStale, HandedFresh | 7,825,442 / 37,383 / 7 | pass |
| R27 | age-confirm-nostep | NoFalseStale, StaleCaught, HandedFresh | 1,482,497 / 9,452 / 7 | pass |
| R27 | age-current, the counterexample (6392b0a: a lower offset is the floor at once) | NoFalseStale | 15,580 / 1,589 / 4 | **FAIL** (mid-epoch step poisons) |
| R27 | age-current | NoFalseStaleHandout, StaleCaught, NeverForwardStale, HandedFresh | 4,960,512 / 26,343 / 7 | pass |
| R27 | age-current-nostep | NoFalseStale, StaleCaught, HandedFresh | 817,842 / 5,242 / 7 | pass |
| R27 | age-confirm0 (the rule, and the epoch's first floor needs its pair too) | all five | 6,101,342 / 28,983 / 7 | pass |
| R27 | age-confirm0-nostep | NoFalseStale, StaleCaught, HandedFresh | 1,526,702 / 9,662 / 6 | pass |
| R27 | shift-ahead (clock 2 s ahead, stays), confirm / current / confirm0, no roll | LivesAtOnce, LivesAfterShift (12 chunks) | 150,781 / 15,086 / 28; 49,621 / 4,791 / 17; 151,801 / 15,183 / 29 | pass |
| R27 | shift-back (clock 2 s back, stays), confirm / current / confirm0, no roll, up to 12 re-anchors | LivesAtOnce | 43 / 25 / 3; 43 / 24 / 3; 143 / 35 / 4 | **FAIL** |
| R27 | shift-back, same | LivesAfterShift (12 chunks after) | 59,124 / 6,503 / 14; 51,844 / 5,810 / 14; 66,134 / 6,853 / 15 | **FAIL** |
| R27 | shift-ahead / shift-back, one roll after the shift, each rule | LivesAfterRoll (from the new epoch's second chunk) | 3,036–7,475 states, depth 7–9 | pass |
| R28 BUDGET | budget-all (as built) | AudioBeforeVideo, VideoBeforeBulk, WithinRate, QueueBounded | 4,308,761 / 107,719 / 22–23 | pass |
| R28 | budget-all | BulkServed (bulk waiting ⇝ served) | 4,308,761 / 107,719 / 23 | pass |
| R28 | budget-all | BulkWaitBound (≤ 3 ticks), FloorDebtBounded | 2,192,547 / 64,721 / 13; 1,764,764 / 54,731 / 13 | **FAIL**, **FAIL** |
| R28 | budget-all, budget-floor_only | FirstWireWait ≤ 3 ticks | 33,487 / 2,365 / 7; 33,487 / 2,205 / 7 | **FAIL** |
| R28 | firstwait-k4 / -k5 | FirstWireWait ≤ 4 / ≤ 5 ticks | 799,567 / 29,333 / 10; 4,308,761 / 107,719 / 22 | **FAIL**, pass |
| R28 | budget-floor_only (fix: only floor-path bulk debits the floor) | AudioBeforeVideo, VideoBeforeBulk, BulkWaitBound, FloorDebtBounded, WithinRate, QueueBounded, BulkServed | 1,688,041 / 42,201 / 17–18 | pass |
| R28 | budget-nofloor (strict priority, before the CC review) | BulkWaitBound; BulkServed | 140,931 / 8,145 / 9; 438,841 / 17,378 / – | **FAIL**, **FAIL** (lasso) |
| R29b | advert-last (as built) | AdvOverParent, AdvStillLate | 177,154 / 59,051 / 12 | pass |
| R29b | advert-last | AdvOverDrops | 11 / 10 / 4 | **FAIL** |
| R29b | advert-max (the max over 2.5 s) | all three | 177,154 / 59,051 / 12 | pass |

**R24 SENDCLOCK.** The send clock ages the oldest unproved message from its send, to within a tick, and never over-reads. This holds across the sequence wrap and with only 3 marks, as long as the unproved messages fit in less than half the sequence space: the code has 65,536 sequences against a Channel window of a few dozen.
- A first draft without the window constraint let the oldest jump by ≥ half the modulus in one tick, and the wrap comparison then kept a stale mark. That is a modelling artefact at 16 bits.
- The verdict's age (oldest_since) under-reads in 3 states. One message is unproved since tick 1. When the older one is proved, its age restarts at 0. This is why DR moved to the send clock.

**R25 BACKLOG.** One slow peer never reads as this uplink (OnePeerIsNotOwn). Backlogged ⇒ draining ⇒ stalled holds in the same tick, because the drain is folded before `set_uplink_stall` (`av_call.rs:7097-7108`). No relay offer goes out while stalled. Two failures:
- **This uplink's own queue goes unseen while fewer than two legs have something outstanding** (before a drain starts). In a two-person call (n1) it is never seen: `uplink_backlog` returns None for ever (`av_call.rs:4209-4213`). So the drain, STALE (`sends_stale` reads the drain's reading) and the egress budget (`budget.observe(None)` reads clear) never engage. The constant's doc (`alm.rs:386-388`) says a one-child publisher "has nothing to shed". That covers G8, but not STALE or the budget. At n2 and n3 the same happens on any tick where only one leg is outstanding: 3 steps.
- **A drain can outlive the queue that caused it.** Once draining, the kept leg's reading counts alone (`av_call.rs:4209-4211`). A kept child whose own uplink queues makes its proofs return late, so the reading stays ≥ 200 ms and resets the 1 s clear count. The other legs, outstanding only now and then, pull the minimum down for a tick but never for four in a row.
  - The lasso: this uplink is clear for ever, and the kept leg reads 250–500 ms on every tick it is alone. The drain never ends, so media stays withheld.

**R26 STALE.** Control is never held, and with STALE the FIFO keeps returning under the budget. Without STALE, media can hold it above the budget for ever (lasso).
- **STALE does not bound arrival age by itself.** Its reading is the age of the head of the FIFO. A burst handed while the head is young waits behind the queue it builds.
  - The worst case found: media handed at a reading ≤ 3 ticks arrives 6 ticks (1.5 s) old. That is the FIFO's depth over its drain rate.
  - Only the egress budget (R28) keeps that depth short.

**R27 AGE, the 47 receive stage.** `rules_479_agefloor/AgeFloorFollow.tla` (CIRISEdge#1244) ends the limit stated below for a line that becomes slower and stays so, for the stage that drops: after R late chunks in a row the floor goes up to them, and it is the least of the last windows, not of the epoch. A delay counts as the greater of a pair, so one stamp ahead moves nothing. `run_agefloor.py` checks the rule and two counterexamples: the least ever seen (recv.rs of 47.8.0: HeardAgain fails after 5 steps) and the same rule without the pair (AheadHarmless fails after 3). The relay tree's floor does not follow, for there lateness is the sign to change the path.

**R27 AGE, from 47.11.0 on.** `rules_4711_agefloor/AgeFloorMost.tla` (CIRISEdge#1271). Over two full lines most chunks are late and now and then one is not. There are never R late in a row then, the floor stays where it is, and only the quick ones are heard: 6 of 150 sounds in three seconds. So from a late chunk on R chunks are counted, and where more than half are late the floor goes up to the least of these. It goes down only after Q quicker ones in a row. `run_agefloor.py` checks the rule and two counterexamples: 47.10.1 (HeardAgain fails after 14 steps), and the new rule with the old way down, by a pair (fails after 14, with a quick chunk next to one whose stamp is ahead). The model also found that a new window must not start lower than the floor is. In the call simulation, four people over six lines of 150 to 200 kbit/s each in 300 layouts: somebody loses a speaker in 59 of them by the old rule and in none by this one.

**R27 AGE.** The rule is confirm-by-second-chunk, as ruled. The as-built floor (current, 6392b0a) is kept as the counterexample variant. Relays never forward a chunk judged stale (NeverForwardStale), and the host is never handed one (HandedFresh, the hand-out re-judgement), under every variant.
- **The clock-step hole, in the counterexample.** One chunk from a publisher clock 2 s ahead lowers the (stream, epoch) floor by 2 s at once (`rxmove.rs:51-58`). Every on-time chunk after it reads 2 s late and is dropped, on receipt and at hand-out.
  - The drift re-anchor cannot repair it: it needs a sample within 50 ms of the floor, and none comes.
  - The hole lasts until the epoch rolls (3 steps).
- **The rule closes it mid-epoch.** A lone stepped chunk is only a candidate, and the next on-time chunk is 2 s away from it, so it never confirms.
  - The one hole left is the epoch's first chunk, which still sets the floor alone. A stepped first chunk poisons the epoch (age-confirm NoFalseStale, 3 steps).
  - confirm0 (the first floor also waits for its pair; media passes unjudged until then, as before any chunk today) closes that and passes every property.
- **The confirmed floor takes the lower of the pair.** A first draft that took the higher one missed a chunk 100 ms past the budget once a drift re-anchor added to it (7 steps).
- **Clock steps AHEAD and stays.** The offsets drop by 2 s. Under the rule the first shifted chunk is a candidate and reads 0 above the old floor (not stale); the second confirms it, and the floor follows. The stream lives from the first chunk after the step, under every variant.
- **Clock steps BACK and stays.** The offsets rise by 2 s, and every chunk reads 2 s above the old floor, so all of them are dropped as stale.
  - The re-anchor (`FLOOR_REANCHOR_MS` 30 s) never fires. It needs a sample within 50 ms of the floor, and after the step no sample comes within 2 s of it. The model lets it fire on any chunk, up to 12 times, standing for any number of 30 s spans; TLC's trace still shows zero re-anchors.
  - So **the stream does not recover without a roll, however long it runs**, under the rule and the counterexample alike. The RM1 floor (`min_offset`, the same `LatencyFloor`) is stuck the same way, so ReceiverMoves also reads this publisher as 2 s late.
  - After a roll, the new epoch's floor is learnt again and the stream lives from the new epoch's first chunk (second chunk under confirm0).
  - The ambiguity is fundamental to this rule. A clock that stepped back and stays looks exactly like a standing 2 s queue, which the re-anchor is built never to absorb (`rxmove.rs:26-29`). Recovering without a roll needs a signal the receiver can tell apart from queueing, such as the publisher announcing the step in a signed frame, or a fresh floor on the step.
- **Abstractions.** The one-chunk step and the drift re-anchor are limited to one per epoch in the step runs, a 30 s floor age. Unlimited re-anchors creep the floor 50 ms each, which the code allows once per 30 s by design.

**R28 BUDGET.** FIRST is never held by the budget: `take(Control)` is always true. Audio goes before video, and video before main-bucket bulk. What goes besides FIRST stays within R plus the buckets' depth, and the FIFO stays bounded. Three findings:
- **The bulk floor runs into unbounded debt.** Every bulk take debits `floor_tokens`, including one served from the main bucket's room (`egress_budget.rs:228-233`). The floor's refill has no lower clamp.
  - So while there is room, bulk drives the floor into debt. When media later takes the main bucket, bulk waits for that debt to repay at the floor rate (10 % of R).
  - The trace shows bulk waiting ≥ 4 ticks behind video with the floor at −4, still repaying. In the code the debt grows with every second of room-served bulk.
  - Bulk is still served eventually (BulkServed passes, with the model's debt clamped at 8), but the wait is not bounded.
  - floor_only, debiting the floor only for floor-path sends, passes every property. Clamping the debt to one send would also do it.
- **Strict priority starves bulk (the pre-review rule).** budget-nofloor has a lasso where bulk is never served. The floor is what fixes that.
- **FIRST is never queued behind media in edge, but it is at the uplink.** Before the first cut, nothing is held, and the FIFO fills until the backlog reads over 400 ms. The first cut starts from 0.7 of what was handed, which can still exceed the uplink, and the next cut waits up to 1 s.
  - FIRST sent then waits behind up to 5 ticks (1.25 s) of queued media in this model: k4 fails and k5 passes.
  - "Never queued behind media" holds for edge's own hold only.
- **Abstractions.** One unit is 64 kbit/s, so RMin = 2 units. The 8 kbit/s floor minimum rounds up to one unit. The backlog reading is the FIFO's wait, q div C, assumed exact with ≥ 2 legs (R24 and R25 check that separately). FAST-after and lift timers are scaled (8 and 12 ticks).

**R29b.** As built, the advertised latency can be below a stale drop of the last 2.5 s (3 steps: a 1.0 s drop, then a 0.9 s drop). It is still always > 800 ms while any drop is recent, so the excuse is unaffected. Keeping the window's max passes.


### R30 PUNCH-TRUST (the edge policy layer)

**Rule, as built at 3d0c95c (work/45.3-nat).** One address predicate is read on both sides: P(s) = s is not anonymous, and s sees standing for the peer (a shared room or a named contact) (`reticulum.rs:15932-15944`).
- Every proposal reads it (`reticulum.rs:15860-15879`, which also sets the link's escalation to true).
- Every answer reads it (`reticulum.rs:20751-20787`, where the escalation takes the answer).
- IdentifiedOnly follows it (`direct_path.rs:490, 658`).
- Each link's escalation is re-read from it by `reconcile_direct_standing` (`reticulum.rs:10907-10979`). That pass sets the gate, retires a link that no longer passes, and toggles leviculum's retry on a loss or a change of want.
- The re-read runs on `notify_standing`, on the 5 s `DIRECT_STANDING_RECHECK` (`reticulum.rs:12154, 12714-12726`) and on the scope table's generation.

Leviculum is abstract here: one gate per side, read when a punch is planned, plus the retry table (`direct_link.rs:503, 608-616, 684-705`) and `retire_direct_link` (`direct_link.rs:1519-1540`). The counterexample variant is as built at 6392b0a:
- no reconcile;
- leviculum's default gate rule (`direct_link.rs:580-596`);
- IdentifiedOnly accepts any identified peer (`direct_path.rs:630`);
- retry on for ever while proposing (`reticulum.rs:4269-4270`);
- no retire.

One Tick is 1 s. A proposes and B answers. The event loop serves a notify, and the 5 s slot, before the next second. The "settled" properties excuse only the race before it does: leviculum's tick runs in its own task, so that window exists whatever edge does.

| Run | GatesEqual (same inputs) | GatesEqualAlways | DirectBound / DirectSettled | NoEscalationWhileFalse / Settled | NoProposalWhileAnonymous / ProposalSettled | RetryStops / RetrySettled | States / distinct / depth (full space) |
|---|---|---|---|---|---|---|---|
| fixed, room_peers | pass | FAIL (anonymity is one side's) | FAIL / **FAIL** | FAIL (race) / pass | FAIL (race) / pass | FAIL / **FAIL** | 102,778 / 24,038 / 35 |
| fixed, identified_only | pass | FAIL | FAIL / **FAIL** | FAIL / pass | FAIL / pass | FAIL / **FAIL** | 102,778 / 24,038 / 35 |
| fixed, room only (no anonymity, no contacts) | pass | pass | pass / pass | FAIL (race) / pass | pass / pass | FAIL / **FAIL** | 9,454 / 2,597 / 29 |
| fixed, one-way contacts | pass | FAIL (inherent) | FAIL / **FAIL** | FAIL / pass | pass / pass | FAIL / **FAIL** | 298,479 / 51,061 / 44 |
| fixed, tier switched silently | pass | FAIL | FAIL / **FAIL** | FAIL / **FAIL** | FAIL / **FAIL** | FAIL / **FAIL** | 179,761 / 34,764 / 36 |
| fixed + direct-up is a standing event | pass | FAIL | FAIL / pass | FAIL / pass | FAIL / pass | FAIL / **FAIL** | 100,744 / 23,399 / 35 |
| fix: a reconcile on DirectLinkFailed, retry cleared level-triggered (silent tier, contacts in play) | FAIL (silent tier) | FAIL | FAIL / **FAIL** | FAIL / **FAIL** | FAIL / **FAIL** | FAIL / **FAIL** (silent tier) | 185,380 / 34,800 / 13 (first failure) |
| fix: every may_reveal_address change notifies (same) | pass | FAIL | FAIL / **FAIL** | FAIL / pass | FAIL / pass | FAIL / **FAIL** | 1,726,988 / 222,537 / 44 |
| fix: direct-up is a standing event (same) | FAIL (silent tier) | FAIL | FAIL / **FAIL** | FAIL / **FAIL** | FAIL / **FAIL** | FAIL / **FAIL** | 663,362 / 97,472 / 18 (first failure) |
| **all three fixes** (same) | pass | FAIL (stated limits) | FAIL (race) / pass | FAIL (race) / pass | FAIL (race) / pass | FAIL (race) / pass | 1,550,379 / 197,824 / 44 |
| as built, room_peers | pass | pass | FAIL / FAIL | FAIL / FAIL | FAIL / FAIL | FAIL / FAIL | 9,632 / 2,443 / 22 |
| as built, identified_only | pass | **FAIL in the initial state** | FAIL / FAIL | FAIL / FAIL | FAIL / FAIL | FAIL / FAIL | 10,542 / 2,575 / 22 |

The counterexamples are 3 to 16 states long. **Bold** marks a structural failure, one the settled property does not excuse.

- **Bug 1 (3d0c95c): the retry re-arms after a standing loss.** RetrySettled fails in 8 states. The sequence:
  1. A proposes, so leviculum's retry entry exists.
  2. B leaves the room.
  3. The reconcile sets the gate to false, toggles the retry off and on, and does not retire, because the link is not direct.
  4. The session still in flight fails. `set_direct_link_retry(false)` only cleared due times and kept the entries, so `schedule_direct_link_retry` re-arms the entry.
  5. A tick later leviculum re-proposes to a peer without standing.

  Later reconciles never toggle again, because `lost` needs the gate to have been true. This fails under every fixed configuration.
- **Bug 2 (3d0c95c): going direct is not a standing event** (`reticulum.rs:12856-12868`: LinkEstablished, LinkIdentified, LinkClosed). A session in flight when A's predicate fails, with B still accepting (A turned anonymous, or a one-way contact withdrawn), reaches Direct and lives until the next 5 s tick: DirectSettled fails.
  - Counting direct-up as a standing event (the `directnotify` variant) passes.
  - With room-only standing it cannot happen: B refuses too.
- **Bug 3 (3d0c95c): a silent tier switch.** The Anonymous Tier follows relay availability (`onion/runtime.rs:185-187`) without `onion_refresh`, so nothing notifies. For up to 5 s:
  - leviculum's background retry can propose while A is anonymous;
  - A's gate stays true, so a punch in flight can escalate.

  Edge's own proposals and answers read the tier fresh, so they are clean.
- **The gates.** With equal inputs, both gates are equal after a re-read. GatesEqual passes everywhere except where a silent tier switch has left A's gate stale (bug 3).
- **Stated limits, not failures.** GatesEqualAlways fails for two reasons, and these are inherent in the inputs, not defects:
  - **a one-way contact:** A names B, and B does not name A;
  - **anonymous against non-anonymous:** the tier is one side's own state, and it is never on the wire.

  In both, each side's gate is right for its own predicate, and the gates differ only because the inputs do. With room-only standing and no anonymity, GatesEqualAlways passes.
- **The three fixes sent to nat-reach,** modelled ahead of their SHAs (switches `FailNotify`, `TierNotify`, `DirectNotify`):
  - Together they pass RetrySettled, DirectSettled, ProposalSettled and EscalationSettled with the silent tier and one-way contacts in play: 1,550,379 states, 197,824 distinct, depth 44.
  - Each alone fixes only its own hole. The strict forms still fail only on the notify race.
  - To be re-checked against the SHAs when they come.
- **As built (6392b0a)** fails both earlier findings:
  - the gates differ from the initial state under identified_only (A: the default rule's true; B: false);
  - nothing retires the link (DirectBound);
  - retry is on for ever (RetryStops, NoProposalWhileAnonymous).

### R31 ROOM-STAMPS (composed: the FIFO, its estimate, the stamp, the relay, two listeners)

`rules_453/RoomStamps.tla`, against CIRISEdge-453 e356535f plus its working edits. One step is 250 ms, and the horizon is 22.5 s. TLC ran at grace priority critical.

What it models:
- P's real FIFO, growing 2× or 3× while P hands it media under the cap, and draining a tick a tick while STALE holds media back.
- P's estimate (`own_queue_word_ms`), which lags 0–1 s while the queue grows and reads 0–0.75 s low while it drains. STALE and the stamp read the estimate.
- Stamps sent with P's offers while max(estimate over 3.3 s) > 800 ms, riding the same FIFO.
- The kept relay, which drops chunks older than 800 ms end to end and re-forwards its latest verified stamp with each 1 s offer.
- The relay's child C (depth 1): Suspected at 2.25 s, then failed over.
- Listener L2, which moved to the relay and keeps P as its standby. Under the stall P sends standbys nothing, and offers to non-children only every 2–3.5 s. A standby is dropped at Down (5 s).

The phases, the lag, the under-read, the growth and the non-child interval are all nondeterministic.

| Rule | ChildKeepsRelay | RelayKeepsP | LiarBounded | StandbyKept | States (depth 91) |
|---|---|---|---|---|---|
| e356 (as built: signed stamps only) | **FAIL** (8,333 states, depth 14) | pass | pass | **FAIL** at a 2–3.5 s offer interval; pass at 1 s | 58,240 / 174,720 |
| c1545 (the relay's own advertised latency) | pass | pass | **FAIL** (the liar held for ever) | **FAIL** | 58,240 |
| stale chunk as evidence | pass | pass | pass | **FAIL** (no relay in that path) | 58,240 |
| stale chunk + stamp | pass | pass | pass | **FAIL** | 58,240 |
| stamp + SelfStamp (P stamps while it withholds; stamps to its standbys every 1 s) | – | – | – | pass | 174,720 |
| stale chunk + stamp + SelfStamp | pass | pass | – | pass | 174,720 |

- **The onset gap (e356).** The stamp rides the very FIFO whose stale media it excuses, and it starts only once the lagging estimate passes 800 ms.
  - At 3× overload with a 750 ms lag, the last fresh chunk reaches C at 0.75 s.
  - P's first stamp leaves at 2.0 s, declaring 2.25 s, and waits 1.75 s in the FIFO, reaching the relay at 3.75 s.
  - C goes Suspected at 3.0 s and fails the relay over at 3.25 s, before any stamp exists at the relay. That is the field's "listener parentless at about cap + 3.5 s".
- **"A stale chunk is a stamp."** The relay forwards one publisher-signed chunk it dropped as stale each offer period. Its seq must be above the child's highest, so each chunk is usable once, and its age must be no more than ChunkCap.
  - This closes the onset gap locally and at once, as 1545ee18's relay-side excuse did.
  - It keeps the liar bounded: the liar can forward only real stale chunks, each once, and each expires after ChunkCap.
- **The standby (the come-back).** Under the stall P sends its standbys no media at all, and offers (with its stamp) to non-children only every 2–3.5 s, through the FIFO. The moved listener's standby P is silent for 5 s and dropped at Down before a stamp lands. Once P is dropped, its failure count and backoff stand in the way of the come-back.
  - At a 1 s offer cadence the stamp keeps the standby alive.
  - SelfStamp passes:
    - P stamps while it withholds anything (stalled or STALE);
    - its stamps go to its standbys every offer period;
    - it declares max(estimate, 801 ms).

    Only the publisher can sign these, so they only bear on the publisher's own stream.

### R32 ROOM-BUILT (the post-R31 rules as built)

`rules_453/RoomBuilt.tla`, against CIRISEdge-453's working tree. TLC ran at grace priority critical. Four rules are modelled:
1. A stale chunk is a witness, never an arrival.
2. Stale witnesses alone excuse for at most `STALE_ONLY_EXCUSE_MS` = 5 s per run (`selector.rs:552-562`, 1426-1433). A delivered chunk ends the run (`selector.rs:585`).
3. One witness is forwarded per period, each new by seq and no more than 6 s late (`alm.rs:56`, 1825-1855).
4. P stamps from 300 ms. The first-chunk grace is the declared backlog; the excuse needs more than 800 ms.

In the model, C starts as P's direct child and moves to R when it first reads P 300 ms late (RM2). The manufactured-stale liar holds fresh chunks and forwards them as witnesses on a pattern of its choosing.

| Run | Checks | States / depth | Result |
|---|---|---|---|
| honest move, stamp from 300 ms / 250 ms | MovedKeepsRelay, RelayKeepsP | 51,840 / ~78 | pass |
| honest move, stamps disabled (sanity) | MovedKeepsRelay | 21,329 | **FAIL**: the 5 s run lapses, so rule (2) bites |
| honest move, stale-only cap 2.0 s / 2.5 s and up | MovedKeepsRelay | 51,840 | **FAIL** / pass: the first stamp over 800 ms lands within 2.0–2.5 s of the first witness |
| honest move, growth 4× / 5× / 7× overload | MovedKeepsRelay | – | pass / pass / **FAIL** |
| liar the only candidate, as built | LiarOnlyBound, LiarGone | 64,288 / 186,596 | **FAIL**, **FAIL**: held for ever |
| liar the only candidate, the run restarted only by a delivered chunk | LiarOnlyBound, LiarGone | 189,728 / 121 | pass |
| honest move with that fix | MovedKeepsRelay, RelayKeepsP | 51,840 / 81 | pass |

- **The lapse restarts the run.** The liar sends one witness every 3.5 s (depth 1):
  - each witness excuses it for 2.5 s;
  - the 0.75 s gap after that is under the 2.25 s Suspected bound;
  - the next witness arrives after the 2.5 s lapse, so `on_stale_witness` starts a new 5 s run.

  The cap never bites. **Fix:** set `stale_since` only when it is None, so that only a delivered chunk restarts the budget.
- **(a) A liar with a better candidate.** ReceiverMoves moves only the publisher's direct children. A relay child leaves through the voluntary score switch, and that switch is gated:
  - the standby must have at least 2 windows (`selector.rs:1757`);
  - the better score must hold for 3 windows (`selector.rs:1766`);
  - the dwell is `min_dwell_ms` << k, that is 10, 20, 40 or 80 s, with k the switches in the last 120 s (`selector.rs:1785`).

  So the lateness rule cannot leave the liar inside the 5 s excuse. With the fix, the silence rule leaves it at no more than 5 s plus the Suspected bound after its first witness. This is derived from the code; the voluntary switch is not modelled.
- **(d) The come-back.** RM3 unsubscribes P once R admits C, so the come-back is a fresh standby pick of P plus the `to_direct` switch, gated by the dwell (at least 10 s after the move). That path is the same as at 1545ee18.
  - The two gaps that broke it in the field are closed in R31/R32: the relay failed over, and the standby starved by the stall cadence.
  - The compact models do not model P's headroom returning after the lift. That piece is CallCongestion.tla's.

**R32 against squash/45.3 as built (A + B + C).** What was built:
- A: stale chunks count as stamps; a stale chunk is not an arrival; the stale-only run lasts at most 5 s and is restarted only by a delivered chunk (`selector.rs:552-563`).
- B: SelfStamp. While withholding, P stamps max(word, 801).
- C: the floor-debit fix.

| Run | Checks | States / depth | Result |
|---|---|---|---|
| honest move, 2× / 3× overload | MovedKeepsRelay, RelayKeepsP | 51,840 / 81 | pass |
| honest move, 4× / 5× overload | MovedKeepsRelay, RelayKeepsP | 51,840 / 81 | pass |
| honest move, 7× overload | MovedKeepsRelay | – | **FAIL** (the stated limit) |
| honest move, stale-only cap 2.0 s / 2.5 s | MovedKeepsRelay | – | **FAIL** / pass: the margin is unchanged |
| manufactured-stale liar, only candidate, every witness pattern, depth 1 and 2 | LiarOnlyBound, LiarGone | 189,728 / 121 | pass |

### R33 BULK-PACERS (two pacers in series)

`rules_453/BulkPacers.tla`, with an exact Python replica for the table. It models:
- edge's single bulk FIFO, served by the floor (max(0.1 R, 8 kbit/s)) with the floor-debit fix;
- leviculum ciris.5's low-tier floor credit: 10/90 of the high-class bytes sent, plus 4 kbit/s, with announces ahead of bulk;
- one transfer at a time, serial, which is the worst case of one Resource per link.

Media saturates both pacers' high tiers. Ten envelopes are queued ahead of one 1 KB chat row.

| R (kbit/s) | envelope | chat row arrives, FIFO (as built) | chat row first |
|---|---|---|---|
| 128 | 2.2 KB | 17.75 s | 0.75 s |
| 128 | 8.2 KB | 62.75 s | 0.75 s |
| 256 | 2.2 KB | 9.0 s | 0.5 s |
| 256 | 8.2 KB | **32.75 s** | 0.5 s |
| 256 | 16.3 KB | 62.75 s | 0.5 s |
| 512 | 8.2 KB | 16.5 s | 0.25 s |

TLC: ChatWithin 30 s **FAILS** for FIFO (800 states, depth 122) and passes for chat first (27 states).

- **Bulk is live.** Every envelope arrives, because edge's floor and leviculum's credit both accrue for as long as anything is queued.
- **The bound is (the bytes queued ahead) / (0.1 R).** Edge's floor governs: leviculum's credit is about 0.11 R + 4 kbit/s, so leviculum is never the bottleneck.
- **The field's "a chat row behind bulk never arrives within 30 s" is this bound, not a liveness bug.** Ten 8 KB envelopes at R = 256 kbit/s give 32.75 s.
- **The fix is ordering, not rate.** Serve a chat row (or any small interactive bulk row) ahead of queued transfers: its own FIFO, served first by the same floor. It then arrives in under 1 s at every rate.
- **Starvation condition at leviculum.** Within the low tiers, announces outrank bulk. With announce load at or above leviculum's floor credit (about 0.11 R + 4 kbit/s), bulk starves. At 12 kbit/s of announces, R = 128 kbit/s gives 190 s (ChatArrives fails at its 100 s horizon).

### R34 SHED-MOVERS (P sheds the relay its movers chose)

`rules_453/ShedMovers.tla`, against CIRISEdge-453 release/45.3.0 (b5097907). The model is the shed decision alone, with every rank permutation, every relay-visibility pattern, applied or pending mover unsubscribes, and room for 1 or 2 primaries.

| Rule | MoversParented | States / depth |
|---|---|---|
| as built | **FAIL** | 1,730 / 2 |
| P sheds the movers first | **FAIL** | 1,730 / 2 |
| P sheds the spared child last (the lowest-ranked primary whose fresh offer shows P at depth 1, the RM4 set) | pass | 3,456 / 2 |

- **The counterexample.** Both sides rank by the same hash (`rxmove.rs:193`, `alm.rs:590`), but over different sets:
  - The movers rank only the children visible in offers (`alm.rs:2773`), and move to the lowest of those (`alm.rs:2783-2792`).
  - P ranks its whole ledger (`admission.rs:1325-1372`).
  - A lower-ranked primary that offers no relay (not relay-capable, not forwarding, or its own uplink stalled, `alm.rs:2372`) is invisible to the movers but kept by P.
  - With room for one, P sheds the movers and then their chosen relay, and keeps the invisible member.
- **The gap.** This is reasoned from the code; the model has no timing.
  - P sends the shed relay nothing from the shed on. The relay learns only when the shed crosses P's capped FIFO (+2.3 s in the field).
  - It has no stale chunks to witness. P's stamps still reach it each second, but during an over-commit shed they declare under 800 ms: grace, but no excuse.
  - Its children fail it over about 2.25 s after their last chunk.
- **"A shed relay tells its children at once" does not help.** The relay cannot know before the shed arrives, which takes about the same time.
- **"P sheds the movers first" does not help.** With room for one, P still sheds past the movers onto their target.
- **The fix:** P sheds the RM4-spared child last, computed the way the movers compute it.

### R35 BUDGET (the egress budget for the best capped and lifted behaviour)

`rules_453/budget_sim.py`, a discrete-time simulation, because TLC does not optimise. Run `python3 budget_sim.py [--sweep] [--signal=delivered|slope]`.

The setup:
- 10 ms steps. P's uplink is one FIFO at the cap.
- P sends one copy (30 Hz × 12 kbit on the wire, 360 kbit/s) to its kept child, plus N × 3.2 kbit/s of control that is never held.
- The budget is egress_budget.rs as at 851909ee, observed once per watch tick.
- The reading is the kept leg's oldest unproved control message, less the RTT floor. A message is proved one return path after delivery.
- STALE applies above 800 ms.
- The phases are 45 s baseline, 90 s capped, 60 s lifted.

"Heard" is the fraction of one copy's frames delivered within 800 ms. Its ceiling is about cap / 360 kbit/s.

| Controller | 300 kbit, N=4 | 300 kbit, N=6 | 250 kbit, N=4 | 250 kbit, N=6 | Lift to demand |
|---|---|---|---|---|---|
| as built (45.3.1) | 0.71 (goodput 0.86) | 0.69 (0.83) | 0.56 (0.81), 1.0 % late | 0.51 (0.73), 4.3 % late | ≤ 1.5 s |
| as built, no 1 s forced lift | 0.68 | 0.66 | 0.53, 2.2 % late | 0.53, 1.0 % late | 0.75–5.5 s |
| **best (needs a delivered-rate signal)** | **0.80 (0.96)** | **0.78 (0.94)** | **0.66 (0.95)** | **0.63 (0.91)** | ≤ 0.75 s, 0 late |
| best with no new signal (C estimated from the backlog slope) | 0.79 (0.95) | 0.77 (0.93) | 0.63 (0.91), 0.1 % late | 0.62 (0.89) | 0–1.5 s |

- **As built, the 1 s forced lift fires during a held cap.** The budget sits below C, the queue drains, the reading stays clear, and the budget lifts. The queue then rebuilds, and the next cut starts from 0.7 × what was used. The budget is lifted for 33–49 % of the capped time, and its rate is 187 ± 47 kbit/s at a 300 kbit/s cap: the field's sawtooth.
- **The best set:**
  - Cut when the backlog reads over 200 ms, to 0.9 × the rate delivered over the last second.
  - No forced lift.
  - After 250 ms clear, multiply the rate by 1.5 each observe, capped at 1.1 × the delivered rate.

  The rate holds at the cap (307 ± 29 kbit/s at 300). Goodput is 0.91–0.96 of the cap, nothing is delivered late after the cap's first 5 s, and the rate reaches demand within 0.75 s of the lift.
- **The dependency.** Media datagrams prove nothing, so this needs the kept child's received rate, or C estimated from the backlog's slope. The slope estimate, cutting by 0.85 at 200 ms with a ×1.1 probe after 250 ms, gets within 0.02–0.04 of the best set but lifts in up to 1.5 s.
- **The estimators edge already has** (`compare_estimators.py`). Each runs under the best shape, with the probe capped at 1.2 × the estimate. Each cell is heard / goodput / late / time to lift:

  | Estimator | 300/N4 | 250/N6 |
  |---|---|---|
  | leviculum `bytes_delivered` on the kept leg | 0.80 / 0.96 / 0 / 0.5 s | 0.63 / 0.91 / 0 / 0.75 s |
  | `EgressWindow.capacity_bps` | 0.72 / 0.86 / 0 / 14 s | 0.52 / 0.75 / 2.9 % / 8.3 s |
  | slope of the send-clock reading | 0.78 / 0.94 / 0 / 4.8 s | 0.62 / 0.89 / 0 / 4.8 s |

  - `bytes_delivered` matches the ideal. It is a true delivered rate only on a timed-Channel leg; on a datagram leg edge counts accepted bytes as delivered.
  - `capacity_bps` exists only after 3 or more refusing windows, and it is 0.75 × the p10.
- **TLC** (`EgressBudget.tla`, Ctl):
  - `asbuilt451`, with the 1 s forced lift:
    - NeverLiftedUnderCap **FAILS** (684,844 states, depth 10): the budget lifts during the held cap.
    - AgeBound **FAILS** when the budget first engages (18,477 states, depth 6): the first cut waits for 400 ms.
    - FirstWireWait, AudioBeforeVideo, VideoBeforeBulk, BulkWaitBound, WithinRate, QueueBounded and BulkServed pass (1,662,441 states, depth 17).
  - `best`: FirstWireWait, AudioBeforeVideo and VideoBeforeBulk pass (801,641 states). The other invariants were stopped before they finished.
- **Onset lateness (0.1–1.9 %)** is the cap's first seconds, before any budget is in force. STALE and AGE handle it at the receivers.

### R35b BUDGET, calibrated to the field (45.3.1 server matrix)

The field heard×within-800 was 0.46 / 0.22 / 0.17 / 0.09 (N4/300, N6/300, N4/250, N6/250), against 0.71–0.51 in the first sim. The t4531 report.json files (qdisc series, snapshots) and node logs give three causes the first sim lacked:
1. **P's other uplink load.** During the drain (2–13 s), with no own media sent, netem still took 83–147 kbit/s. Its parts:
   - relayed copies of other members' streams (1.5–5.1 chunks/s);
   - C3 (9–14 frames/s);
   - FIRST identity rows (13–25 kbit/s, 22 of them `unknown_dimension` at N6).
2. **The onset burst.** P uploads 0.9–2.0 Mbit/s for 1.2 s before G8 sheds, so the netem queue reaches 209–486 KB (6–15 s) and every listener hears nothing for about 12 s. At N6/250 the budget then cuts by ×0.7 per second down from 3.1 Mbit/s.
3. **The leviculum scheduler at 2 R**, see below.

With these as room mode (N−1 + N−2 copies until G8, a copy regrown after 5 s drained, other load 60 kbit/s at N4 and 100 kbit/s at N6), the sim gives 0.47 / 0.24 / 0.27 / 0.12. With the scheduler stage it gives 0.46 / 0.28 / 0.29 / 0.10. The ceiling is (cap − other) / 360 kbit/s.

**Relayed stamps.** Every node counts hundreds of `av_backlog_stamp_refused` as `forged`. `check_stamp` (`av_chunk_auth.rs:1923-1940`) returns "does not verify", and counts it as forged, for a stamp that is only behind the highest chunk. Relays re-forward their last stamp while chunks flow, which produces these. Split Behind from Forged.

**Child report** (`child_report.py`, best shape, probe cap 2 × delivered, means over 6 phase seeds; the second number is the worst seed's lifted-phase heard):

| Controller | 4/300 | 6/300 | 4/250 | 6/250 |
|---|---|---|---|---|
| as built | 0.47 / 0.983 | 0.24 / 0.987 | 0.27 / 0.984 | 0.12 / 0.986 |
| ideal | 0.59 / 0.996 | 0.43 / 0.992 | 0.45 / 0.992 | 0.28 / 0.989 |
| report 1 s, kept child | 0.54 / 0.991 | 0.37 / 0.979 | 0.40 / 0.986 | 0.17 / 0.944 |
| report 250 ms, kept child | 0.56 / 0.992 | 0.38 / 0.991 | 0.42 / 0.981 | 0.24 / 0.989 |
| report 250 ms, lower-only | 0.53 / 0.987 | 0.37 / 0.989 | 0.40 / 0.990 | 0.22 / 0.980 |

- **The liar.** With MAX, and with kept-only when the kept child lies, the liar steers the budget up (2–4 % late). MIN is steered by a sole liar. Lower-only is never steered above the delay signal: its late share stays 0.6–2.5 %, held by the delay cut.
- **Cadence.** A 1 s report fails the lifted bar at N6, so the report needs a 250 ms frame.

**N6/250's lifted phase (0.842).** For 26 s after the lift, P's admission ceiling stays "congested" at 21–40 kbit/s. It re-opens ("drained", 360 kbit/s) only at +26 s.
- The ceiling is the meter's verdict: 0.75 × the p10 of delivered over refusing windows in a 30 s span.
- The refusals are leviculum's own Congested. Its scheduler is paced at 2 R, with R left at 97–117 kbit/s from the cap, while P's unbudgeted load and its media all pass through it.
- The backlog reading is aged from the Channel send, so the scheduler's queue also reads as uplink backlog, and the budget's 1 s clear never comes.

**The scheduler at R or 2 R** (sim stage: control first, media head-dropped past 800 ms):
- Aged from the Channel send, as built, every N6 case collapses, even at 2 R. At 1 R every case collapses.
- Aged from the wire (the scheduler's hand-off to the kernel), at 2 R, as built gives 0.46 / 0.28 / 0.29 / 0.10, the field's numbers. At 1 R it loses 0.07–0.13 of heard, and at 1.25 R it loses 0.02–0.04.
- **So keep 2 R or more.** Age the backlog from the wire. Pace at 2 × (R + the unbudgeted load), or leave it unpaced while the reading is clear. Do not count scheduler refusals as uplink refusals in the verdict. Judge the child report against bytes sent on the wire.

**R35b, the pick.** The full combination below (`budget_sim.py`, room mode, 6 phase seeds) gives capped heard×within-800 of 0.62 / 0.53 / 0.49 / 0.40 at 4/300, 6/300, 4/250 and 6/250. The worst seed's lifted-phase heard is 0.997 / 0.996 / 0.994 / 0.990, and the late share is ≤ 0.7 %. The same fixes with an ideal signal reach 0.67 / 0.58 / 0.53 / 0.43.

The combination:
1. Age the backlog from the wire.
2. Pace at 2 × (R + the unbudgeted load), unpaced while clear.
3. Scheduler refusals stay out of the verdict.
4. The child report, lower-only, every 250 ms, judged against wire-sent bytes. The cut is to 0.95 × the reported delivered rate. The probe is ×1.5 after 250 ms clear, capped at 2 × delivered.
5. No forced lift.
6. P sheds all relay work under its own cap.

The proposed capped bar is 0.59 / 0.50 / 0.47 / 0.38, and lifted ≥ 0.99.

TLC on `EgressBudget.tla` with `Ctl = "pick"`, at grace priority low: FirstWireWait, AudioBeforeVideo, VideoBeforeBulk, BulkWaitBound, WithinRate, QueueBounded, AgeBound, NeverLiftedUnderCap and BulkServed all pass (1,163,241 states, 29,081 distinct, depth 21–22).

## Prior art (2026-11-29)

Web research for `FSD/CALLS_SOTA.md` and `FSD/TRANSPORT_PRIMITIVES.md`. Every query was generic.

Tags:
- **[P]**: read in the primary source (paper, RFC, official docs or code).
- **[Pa]**: primary abstract or excerpt only.
- **[S]**: secondhand (survey, forum, press).
- **[M]**: background knowledge, not rechecked.
- **[calc]**: our own arithmetic.

Verdicts are for this design. Each item gives the source, the mechanism and published numbers, then the verdict.

### 1. Peer-relayed group delivery (P-TREE)

- **End System Multicast, live deployment** (Chu et al., USENIX ATC 2004) [P]
  - Single-source tree, bandwidth first and delay second; a joining node probes about 30 members.
  - Capacity was self-reported, and only about half were truthful.
  - Groups of 10–280. Spare-capacity index about 4 at a conference, falling to about 1 once NAT is counted (76 % of hosts were behind NAT).
  - A leaving parent keeps forwarding for 5 s.
  - **ADAPT:** measure capacity rather than trusting a report, count NAT reachability as capacity, and keep the parent forwarding through a hand-off.
- **SplitStream** (Castro et al., SOSP 2003) [P]
  - The stream is split into k stripes, each with its own tree. A node is interior in only one stripe tree.
  - At 40,000 nodes and k = 16: average link stress 20.5, against 16 for IP multicast.
  - After 25 % of nodes failed, everyone had all 16 stripes within 60 s.
  - The same forest carries erasure-coded files.
  - **ADAPT:** striping fixes a single tree's load concentration and single point of failure.
- **Narada** [Pa], **Scribe** [P], **NICE** [Pa]: **AVOID.** They pay O(N²) mesh cost, ignore capacity, or pick forwarders by position.
- **Overcast** (OSDI 2000) [Pa]: a joiner descends the tree while bandwidth to the root holds. **ADAPT** the join-by-measurement rule.
- **Bullet** (SOSP 2003) [Pa]: a tree plus a mesh, with up to 2× a tree's bandwidth. **ADAPT for blobs:** push along the tree, pull to repair.
- **Liu, Zhang-Shen, Jiang, Rexford, Chiang** (SIGMETRICS 2008) [P]
  - The maximum rate is min(S, (S + ΣU)/N).
  - The minimum source load is max(r, N·r − ΣU), achieved by depth-2 trees.
  - With bounded fan-out, depth trades against source load.
  - **ADOPT as the feasibility test:** a publisher sends one copy if and only if the relays' summed spare uplink is at least (N−1)·r. With every member publishing, that budget is shared across all the trees.
- **Mutualcast** (MSR 2004) [Pa] and **Celerity** (JSAC 2013) [P]
  - Each source packs several delay-bounded 2-hop trees, with per-link congestion control.
  - Celerity: about 2× Simulcast on a 4-node testbed, a 200 ms bound met, about 50 s to 95 % of optimum.
  - After a link failure Celerity lost half its rate, because its 2-hop limit forbade the 3-hop path it needed.
  - **ADOPT** per-link rate control and joint tree packing. Celerity's failure supports depth 3.
- **Shi & Turner** (INFOCOM 2002) [Pa]: degree-bounded minimum-diameter trees are NP-hard. **ADOPT** the heuristic that keeps spare degree free; it suits a warm-standby slot.
- **CoolStreaming** [Pa], **PPLive** [Pa], **mTreebone** [Pa]
  - CoolStreaming's pure pull was replaced by parent push, because pulling every block cost too much delay.
  - Mesh quality rests on a few stable nodes, so mTreebone builds a push tree over the stable ones.
  - **AVOID pure pull for live media. ADOPT** stability, alongside capacity, as a relay criterion.
- **Group A/V without a server, in practice**
  - WebRTC full mesh: about 4–6 [S].
  - Element Call full mesh: "about eight, the absolute maximum" before it moved to a server [P].
  - Jami: a host mixes the streams, up to 25 recommended [P].
  - Briar, Berty, Quiet: no group calls [S/M].
  - Session: one-to-one only [Pa].
  - Keet: topology unpublished [S].
  - **No published serverless peer-relayed group A/V exceeds about 8–25 members.** The 50 and 1000 targets have no precedent.
- **Recovery after failure** (published systems): 5–30 s to detect, then a rejoin through a pool of spare capacity. **None keeps a pre-arranged warm standby.**

### 2. Real-time congestion control (P-EST, P-FEED)

- **GCC** (draft-ietf-rmcat-gcc) [P]
  - The delay change between 5 ms bursts goes through a Kalman filter, with an adaptive threshold (12.5 ms, clamped 6–600 ms).
  - Increase is up to 8 %/s. Decrease is to 0.85 × the *measured incoming* rate. The estimate is capped at 1.5 × incoming.
  - Carlucci et al. (MMSys 2016) [P]: capacity steps every 50 s; 84 % utilisation; queuing delay median 20 ms and p95 195 ms; **about 25 s to reach a raised capacity.**
  - **ADAPT:** cut from the measured received rate; use additive increase near the last cut.
- **Transport-wide feedback** (draft-holmer) and **RFC 8888** [P]
  - Per-packet arrival times go back to the sender at a 50–200 ms cadence.
  - RFC 8888 notes that a receiver can lie, and suggests checking it by dropping a packet on purpose.
  - **ADAPT:** the report should carry arrival times, not only a rate.
- **NADA** (RFC 8698) [P]
  - Ramps the received rate by up to 1.5× while every delay sample in the last 500 ms is under 10 ms.
  - ns-3 [P, arXiv 1809.00304]: 80–99 % utilisation, against GCC 57–89 % and SCReAM 43–88 %. At 5 % loss it falls to 14 %.
  - **ADAPT** the ramp-up when the queue is empty.
- **SCReAM** (RFC 8298) [P]: keeps the **sender queue's delay separate** from the network's (queue size ÷ rate; above 20 ms the target rate is scaled by 0.95). **ADOPT** the split.
- **BBR v3** (draft-ietf-ccwg-bbr) [P]: a sample taken while application-limited may only raise the estimate. **ADOPT that rule. AVOID** its ProbeRTT and its 1.25× probing inside a 400 ms budget.
- **libwebrtc's probe controller** [P, source]
  - Probes at 3× and then 6× at start-up.
  - Probes at 2× the estimate every 5 s while application-limited.
  - After a drop, probes at 85 % of the pre-drop rate.
  - **ADOPT:** step-up recovery needs probes; plain increase takes about 25 s.
- **Salsify** (NSDI 2018) [P]
  - A "grace period" field keeps the sender's own idle time out of the capacity reading. Each frame is sized to keep the queue under about 100 ms.
  - LTE trace: p95 end-to-end 449 ms, where WebRTC is 10.5× worse.
  - **ADAPT** both rules.
- **Sprout** [P], **Copa** [P]
  - Sprout sets a delay-quantile target.
  - Copa's test "did my queue empty in the last 5 RTTs" separates self-congestion from a competitor.
  - **ADAPT** the test.
- **RFC 8867 / RFC 8868** [P]: the step shapes are 1.0 → 2.5 → 0.6 → 1.0 times a reference rate, at 40, 60 and 80 s. **The RFCs set no numeric thresholds.** Numbers exist only in papers.
- **Relays (SFUs)** [S/M; LiveKit docs P]
  - Every SFU terminates congestion control per hop.
  - The hops couple only through layer selection driven by each subscriber's estimate.
  - LiveKit has no pacer at the relay.
  - **ADOPT** per-hop control coupled by layers.

### 3. One controller for media and bulk (P-EST, P-PACE)

- **Coupled CC** (RFC 8699) [P]: one aggregate rate, split by priority. Only the conservative variant (a proportional cut, then a 2-RTT freeze) lowers delay. **ADAPT.**
- **LEDBAT** (RFC 6817) [P] and **LEDBAT++** [P]
  - LEDBAT targets 100 ms of extra delay, has a latecomer advantage, and may not yield to VoIP.
  - LEDBAT++: 60 ms target, slower increase, and a periodic slowdown that re-reads the base delay.
  - **ADAPT** for bulk inside the one pacer.
- **Lower-effort class** (RFC 8622) [P]: bulk may starve. **ADOPT** the semantics.
- **Who runs one controller** [M]
  - libwebrtc: one estimate and one pacer for RTP, but the data channel (SCTP) keeps its own controller. Hence RFC 8699.
  - QUIC: one controller per connection.
  - **The literature merges P-EST across all flows on a path. It regrets keeping the data channel separate.**

### 4. Lying receivers (P-FEED, Feedback × Estimate)

- **Savage et al.** (CCR 1999) [P]: ACK division, duplicate ACKs and optimistic ACKs, fixed with a nonce the receiver must echo.
- **Optimistic ACK as denial of service** (CCS 2005) [S]: amplification up to about 3×10⁷.
- **ECN nonce**: moved to Historic (RFC 8311) [P].
- **QUIC** (RFC 9000 §21.4) [P]: skipped packet numbers detect a lying acknowledger.
- **TFMCC** (RFC 4654) [P]
  - The sender follows the slowest receiver.
  - An inflating liar affects the rate only when it is the sole receiver.
  - An under-reporter cannot hurt the network but can make the session useless.
  - **ADOPT, applied per branch:** a child's report should steer only that child's branch (its layers), not the uplink estimate every child shares.

### 5. Source authentication and the packet (P-AUTH, P-CTX, P-SEAL)

- **TESLA** (RFC 4082; SRTP profile RFC 4383) [P]
  - A per-interval MAC, with the key disclosed d intervals later; a lost key is recoverable from a later one.
  - 38 B in the RFC 4383 profile, about 25 B lean [calc]. Tolerates any loss.
  - The delay is at least 2 intervals plus path latency plus clock skew, and relays must forward before verifying.
  - **ADAPT** only where relay paths stay under about 60 ms.
- **Gennaro–Rohatgi** [S], **EMSS** [P/S], **augmented chain / piggybacking** [S]
  - Gennaro–Rohatgi breaks on one loss.
  - EMSS: about 22 B at 98.7 %, but 1–3 s of delay at 50 packets/s.
  - **AVOID.**
- **SAIDA** (Park et al.) [P]
  - An IDA-coded signature over a block.
  - At n = 5, m = 4: about 36 B, a 0.977 decode at 5 % independent loss, 100–167 ms of delay [calc].
  - One forged piece poisons the block.
  - **ADAPT with caution.**
- **Wong–Lam Merkle** [P]: about 99 B at n = 4. **AVOID.**
- **SFrame early draft's amortised signature** [P]: signed truncated tags, which Isobe–Ito–Minematsu (ESORICS 2021) broke [S]. **AVOID** signing short tags.
- **Ed25519 per packet** [P, SUPERCOP Pi 5]
  - Verify takes about 100 µs on a Cortex-A76.
  - 10 senders × 50 packets/s cost about 5 % of a core [calc].
  - **ADOPT as the baseline; its cost is bytes, not CPU.**
- **SFrame** (RFC 9605) [P]
  - Header 1–6 B; tag 4, 8, 10 or 16 B.
  - §7.2: any member can forge.
  - **ADOPT** the header shape. Keep tags of 8 B or more (short tags are attackable [S]).
- **MoQ secure objects** [P]: the nonce is derived from object IDs, so no counter goes on the wire. **ADAPT.**
- **Discord DAVE** [P]: a trailer of at least about 12 B; any member can forge; the server gates by transport identity. **AVOID** as an authentication model.
- **Zoom E2EE** [P]: impersonation inside a meeting is out of scope. **Signal group calls** [P]: per-sender keys that every member holds. **PERC** (RFC 8723) [P]: double encryption, +32–36 B, no sender authentication.
- **No deployed group-media system authenticates the sender per frame against other members. Per-chunk signatures go beyond the state of the art.**
- **Leanest honest packet** [calc]
  - 1–2 B handle, 2–3 B sequence (nonce derived from it), 8–16 B end-to-end tag, plus source authentication of 64 B Ed25519, about 25 B TESLA, or 30–40 B for small-block signing.
  - Drop the per-hop tag where the link already seals.
  - That gives **about 75–85 B with Ed25519, or 37–45 B with TESLA**, against 258 B today.

### 6. Post-quantum for real-time media

- Signal PQXDH/SPQR [S], Apple PQ3 [P], Zoom (Kyber-768) [S], MLS PQ suites with X-Wing [S]: PQ appears **only in the key agreement**. Packets are symmetric only, and authentication stays classical (PQ3 signs with P-256).
- No PQ signatures per packet anywhere: ML-DSA-44 is about 2.4 KB [S].
- **ADOPT:** a hybrid or PQ signature on the binding record only.

### 7. Formal models

- **CCAC** (SIGCOMM 2021) [P]
  - A "path server" that keeps the average rate but may delay any packet up to D.
  - Under it, Z3 found AIMD halving twice (about 50 % utilisation), Copa near zero over a **chain** of jittery elements, and a BBR probe that never finds spare capacity.
  - **ADOPT the jittery path element as the network in our TLA+**, since a relay tree is that chain.
- **Starvation** (SIGCOMM 2022) [S]: delay-convergent controllers can starve when delay variation not caused by congestion exceeds twice their equilibrium delay range. **The one estimate needs a non-delay fallback.**
- **CCmatic** (NSDI 2024) [S]: synthesis plus impossibility results. **ADAPT.**
- **MaceMC** (NSDI 2007) [P]
  - 52 bugs, 31 of them liveness. 12 were in an overlay tree, including **a reset node becoming the child of two parents**.
  - A stale SYN resynced a reopened connection; the fix was a monotonic connection ID.
  - **ADOPT** "eventually exactly one parent" and epoch IDs as properties.
- **Ivy QUIC** [S]: spec-driven wire testing. **ADAPT.**
- **Google's TLA+ for routing** (CAV 2026) [Pa]: state projection to measure coverage. **ADOPT.**
- **ICE / NAT traversal**: no formal model found beyond an SDL study [S]. **A gap: ours would be new.**

### 8. Audio under loss (P-LOSS)

- **Opus LBRR**
  - Covers one frame, at about 2/3 of the main rate, and is reactive [P/S].
  - Needs at least 19 kbit/s at 10 % loss [S].
  - **AVOID as the main tool.**
- **RED** (RFC 2198, Chrome) [S]
  - At 20 % random loss, concealment falls from 18 % to 4 % with one copy and 0.7 % with two.
  - A relay can strip copies per receiver.
  - **ADOPT** distance 1–2, chosen by loss.
- **DRED** (draft-ietf-mlcodec-opus-dred) [P]: up to about 1 s of history at about 1/50 of the bitrate, best for bursts. **ADOPT behind a flag.**
- **NACK/RTX**: only while the time left exceeds an RTT, and per hop. **ADAPT.**
- **Microsoft Satin, Meta MLow** [S]: cheap codecs that pay for their own redundancy.
- **Frame size** [calc]
  - 40 B of IPv4/UDP/RTP headers cost 16 kbit/s at 20 ms and 5.3 kbit/s at 60 ms.
  - On our ~258 B, 20 ms framing spends about 103 kbit/s on overhead.
  - 40–60 ms framing with RED-1 costs about the same as bare 20 ms.

### 9. Real-time events (P-FLOW, P-LOSS)

- **Snapshot interpolation and delta-to-acknowledged-baseline** (Fiedler) [S]: newest wins, with deltas against what the receiver acknowledged. **ADOPT.** It needs per-receiver acknowledgement state at each relay.
- **GameNetworkingSockets lanes** [S]: strict priority, then weighted fair queueing within a priority. **ADOPT** for P-PACE.
- **SCTP partial reliability / WebRTC data channels** (RFC 3758, 8831) [S]: a lifetime *or* a retransmit limit, set per channel. **ADAPT:** we want both, per message.
- **DTP** (draft-shi-quic-dtp, expired) [S]: drops by finish time against deadline. **ADAPT** for the pacer.
- **MoQ transport** (draft 20) [P]
  - Track, group, subgroup and object.
  - Priority by subscriber, then publisher, then group order.
  - An object timeout and a subgroup timeout. The smaller nonzero value wins.
  - **Relays enforce the timeouts and do not pass them upstream.**
  - **ADOPT nearly as written.**
- **Latency targets**
  - ITU-T G.114: 150 ms one-way for most applications; 400 ms is a planning ceiling, not a quality target [P summary].
  - Haptics: 1–10 ms. VR motion-to-photon: 10–20 ms [S].
  - Cloud gaming input-to-display: 75–180 ms [S].

### 10. A per-flow QoS vocabulary (P-FLOW)

- **Deadline**
  - TAPS `msgLifetime` (RFC 9622) [P] is only a hint.
  - MoQ timeouts are enforced at relays [P].
  - DDS `LIFESPAN` matches [S]. DDS's `DEADLINE` means an update period, a trap.
- **Delivery**
  - TAPS reliability + ordering covers in order and any order.
  - DDS KEEP_LAST depth 1 is the cleanest "newest wins".
- **Adaptivity**: only TAPS's capacity profile (scavenger, low-latency, constant-rate, capacity-seeking) comes near.
- **Fan-out**: TAPS multicast, MoQ relays and DDS publish-subscribe.
- **Missing everywhere**
  - "Target-following" adaptivity.
  - One record holding all four needs.
  - How a deadline divides across relay hops.
- **ADOPT** our four-need record, with MoQ's enforcement and DDS's newest-wins meaning.

### 11. Group distribution of blobs (P-TREE, P-LOSS)

- **Kumar–Ross bound** [S]: T ≥ max(F/u_s, F/d_min, NF/(u_s + Σu_i)). The origin uploads F once only when peers cover the rest; this is the same condition as Liu et al.
- **Avalanche** [Pa]: network coding gives 20–30 % over coding only at the server, and 2–3× over uncoded blocks. **ADAPT:** a fountain code at the origin only.
- **SplitStream for files** [P]: 13.5× less peak load than a server.
- **IPFS Bitswap** [S/P]: median about 8 s, with a 1 s wait before the DHT. **AVOID** as a latency model.
- **Hypercore** [P docs]: a sparse, signed, append-only log; no published time-to-all. **ADAPT.**
- **BitTorrent** [M]: rarest-first, plus super-seeding (each piece once from the origin).
- **One distribution mechanism, two modes**
  - SplitStream, Overcast and Bullet carry media and bulk on one overlay [P/Pa].
  - LiveKit carries data and files on its media path, chunked [P].
  - The literature's regret is single-mode systems that went hybrid (CoolStreaming).
  - **Recommendation:** one P-TREE (topology, estimate, pacer) with two delivery modes: push for media and events, pull for blobs (content-addressed, from any holder, at LEDBAT-like priority).

### 12. Merge or split, per primitive

| Primitive | Literature says | Why |
|---|---|---|
| P-EST | **Merge** across all flows on a path. Split the **sender-queue reading** from the **network reading**. | QUIC and libwebrtc use one controller; SCReAM keeps the two readings apart; the field showed the pacer queue read as backlog. |
| P-PACE | **Merge**: strict classes, weighted fair queueing within a class, deadline drops. | GameNetworkingSockets, DTP, MoQ |
| P-FEED | One format (per-packet arrival times), direct hop only. | Transport-wide CC, RFC 8888 |
| P-LIVE / P-FEED | **Keep separate**: liveness reads feedback but owns the excuse logic. | No source merges them. |
| P-LOSS | **Split by delivery kind** under one interface: redundancy (RED/DRED) for deadline flows, resend for reliable flows. | Audio practice; SCTP partial reliability |
| P-TREE | **One topology, two delivery modes** (push, pull). | SplitStream, Bullet, CoolStreaming's regret |
| P-AUTH / P-SEAL | Keep apart: the seal is symmetric per hop and end to end; authentication is the source's signature. Drop the per-hop tag where the link already seals. | PERC's double tag is the overhead to avoid. |
| P-CTX | **Adopt as its own primitive.** | SFrame and MoQ both derive the nonce and context from IDs. |
| P-ADMIT | Gains the **Liu et al. feasibility test** (Σ spare ≥ (N−1)·r) for the tree. | |

## Calls at the state of the art (S1–S8)

The method follows the 2026-11-29 ruling: every piece gets a formal TLA+ spec with TLC-checked properties before any code, and the simulation stays for the numbers. The specs follow the primitives of `FSD/TRANSPORT_PRIMITIVES.md`:

| row | spec | primitive |
|---|---|---|
| M1 | `Receive.tla` | P-RECV |
| M2 | `LinkPath.tla` | P-PATH |
| M3 | `Tree.tla` | P-TREE |
| M4 + M5 reading | `Estimate.tla` | P-EST |
| M5 pacer | `Pacer.tla` | P-PACE |
| M6 | `Feedback.tla` | P-FEED × P-EST |
| M7 | `Classes.tla` | P-PACE's classifier |
| M8 | `Liveness.tla` | P-LIVE |

Every spec:
- takes the flow's declared needs (deadline, delivery, adaptivity, fan-out) as parameters, never "audio" or "video";
- flags any call-only state;
- ends with (a) its interface, (b) its named invariants, (c) the as-built variant failing where the field failed, and (d) a code contract.

Constants and variables in the contract are named 1:1 with the Rust they become, and property names double as witness names. A later disagreement between code and model comes back as a trace, and is reproduced in the spec first.

All runs used TLC 2.19 through the grace scheduler at priority low with a 1 GB declared peak, one job at a time, one invariant per run (`run_rules.py --split`, rows in `rows_453.py`). Step = 250 ms unless stated.

### Level 0 primitive specs (M1–M8)

#### M1 Receive.tla (P-RECV): the receive loop's attribution gate

**Spec.** One link, one flow, the attribution gate on its receive path. The flow's needs enter as `Hold`:
- `Hold = TRUE`: units may wait (delivery ordered or any, with no deadline shorter than a check). They are held while the verdict is pending and replayed in order.
- `Hold = FALSE`: a short deadline and newest-wins delivery. Units are dropped and counted while pending.

Read latency (0.25–1.5 s) and loss (a check that never lands) are nondeterministic, and the store revokes the peer at a chosen tick. Call-only state: none.

**Variants.**
- `asbuilt` (v45.3.1): a cache miss awaits the store read inside the loop (`deliver_av_frame → gate_attribution → binding_exists_cached`).
- `spec` (rx 286179e5, `av_attribution.rs.draft`): the verdict is (peer | refused, read_at = when the read started).
  - age < REFRESH_AFTER (1 s): serve.
  - Up to SERVE_MAX (3 s): serve stale and start one refresh.
  - Past that, or none: Wait.
  - `start_check` refuses while a check started less than CHECK_RETRY (5 s) ago is in flight, and `land()` clears it.
  - Land rules: only the newest check for the current key applies, never one older than the verdict. Attributed → replay. Refused → drop the held units. Refused after attributed → revocation (the link closes).
- `fixed`: `spec`, except that a check is presumed lost after RetryAfterFail = 1 s, not 5 s.

| property | asbuilt | spec | fixed |
|---|---|---|---|
| LoopNeverBlocks (no loop turn longer than one tick) | **FAIL**, depth 2 | pass | pass |
| NoDeliveryPastRevocation (nothing served at or after R + SERVE_MAX) | pass | pass | pass |
| InOrder (each unit once, in order) | pass | pass | pass |
| HoldBounded | pass | pass | pass |
| NoWaitWithoutFailure (all checks land → never in Wait past SERVE_MAX + one read) | pass | pass | pass |
| NoCheckStarvation (one lost refresh → Wait at most until max(REFRESH_AFTER, read) + max(retry, read) + read) | pass | **FAIL**, depth 20 | pass |

States: asbuilt 18,593 / 73,301 distinct (Hold true / false); spec 78,010 / 298,910; fixed 134,980 / 1,431,494. Depth 29 (7 s).

**The spec's trace (NoCheckStarvation).**
1. The first check lands at 0.25 s.
2. The refresh at 1 s is lost.
3. The verdict stops being served at 3 s.
4. The next check may start only at 1 + 5 = 6 s.

So one lost read costs **at least 3 s of Wait** on a healthy link. Channel units fill the 256-unit hold (video at about 100 parts/s fills it in about 2.5 s), and datagrams are dropped. The hole is CHECK_RETRY > SERVE_MAX − REFRESH_AFTER (5 s > 2 s).

**Fix.** Presume a check lost after `SERVE_MAX − REFRESH_AFTER − (a typical read)` (1 s at most; the model uses 1 s).

**Second hazard, and the fix's precondition.** With the retry under the longest read (about 2 s on the iOS receiver), the rule "only the newest generation applies" lets every slow check be superseded before it lands, so the link starves. `land()` must instead accept any check for the current key whose `read_at` is not older than the verdict's. The revocation bound is unchanged: it runs from read start either way. The model has one check in flight at a time, so this hazard is argued here rather than checked.

**The two named exceptions in the loop turn (can they stall?).**
1. **First-frame candidate resolve** (`link_attribution_now`, reticulum.rs:17789). It takes `link_to_peer_key_id.lock().await` and `peers.lock().await`, both tokio mutexes; 40 sites take `peers`, the announce worker among them. A turn waits as long as any holder keeps the guard. It stalls the loop only if some holder keeps `peers` across an await; that is not checked here and needs a grep of the 40 sites.
2. **Tie read** (`choose_attribution`, :17892). With more than one candidate (#888), it awaits `registered_identity_type(k)`, **a store read per candidate, inside the loop**. This is exactly the as-built failure (LoopNeverBlocks, 0.3–2 s on iOS), once per link at its first frame, when two keys bind one identity. It can stall. Fix: move the tie into the spawned check, so that the first frame takes `Wait` like any other miss.

**FIX 4 (the envelope-path hold: 32 frames, 5 s budget)** [calc on link_seal.rs:161, 213]. The hold refuses the link at whichever comes first: 32 held frames, the bytes cap (8 MiB + seal), or 5 s.
- The control frames that make a link attributable (`CANN`, `CBND`) are consumed before the hold, so the binding's own parts do not occupy it. That holds only if the binding arrives as those control frames. If it arrives as replication envelopes, the parts are held behind the attribution they would create, and the link is refused at the bound whatever its timing.
- With the parts not held, at about 10 frames/s of hello and control, 32 frames trip at 3.2 s, before the 5 s budget.
- If the about 19 parts of v1 + v2 bindings (about 3.4 KB each, in about 400 B parts) did count, 32 trips at about 1.3 s of lag.

Recommendation: bound this hold by bytes and time only. The frame cap becomes rate × budget + parts + margin (about 80), and a test pins which frames the binding rides.

**The unconfirmed hypothesis** (receiver stall → data-plane overflow → proofs withheld → sender ChannelExhausted) is a composition of M1 with leviculum's Channel window. It is kept for Level 1 (M1 ∘ the Channel) and not claimed here. This level shows only its first link: the as-built loop is blocked for a whole read.

**(a) Interface.** Reads: the store's binding (via the spawned check) and the clock. Offers: `deliver(unit)` in order, a drop count by name, and `closed` (revocation).

**(d) Code contract.**

| model | Rust |
|---|---|
| `RefreshAfter`, `ServeMax`, `CheckRetry` | `AV_VERDICT_REFRESH_AFTER`, `AV_VERDICT_SERVE_MAX`, `AV_VERDICT_CHECK_RETRY` |
| `RetryAfterFail` | the new lost-check bound |
| `HoldMax` | `AV_PENDING_FRAMES_MAX` (bytes: `AV_PENDING_BYTES_MAX`) |
| `verdict` / `readAt` | `Entry::verdict = (Option<SourceKeyId>, Instant)` |
| `check` | `Entry::check` (generation, start) |
| `lastCheck` | `Entry::check`'s start (cleared by `land`) |
| `held` | `Entry::pending` |
| `everAttr` | `Entry::ever_attributed` |
| `serve` / `stale` / `wait` | `Lookup::Serve { stale }` / `Lookup::Wait` |
| `lands` (newest, not older) | `AvVerdicts::land` |
| `blocked` | must stay 0: no await on the loop |
| witnesses | `LoopNeverBlocks`, `NoDeliveryPastRevocation`, `InOrder`, `HoldBounded`, `NoWaitWithoutFailure`, `NoCheckStarvation` |

#### M2 LinkPath.tla (P-PATH): the dial race

**Spec.** One ordered member pair (A's out leg to B), A's first dial, and the second dial a race may start. A dial opens its link when it starts. When it completes (KEX and hello), it installs the out leg if none exists; otherwise its link closes with no hello (wasted). A dial aimed at the old epoch's address (after a roll) never completes. A dial with no path waits out the 5 s timeout. The flow's needs do not enter, because a leg carries every flow. Call-only state: the roll (an epoch change of the member's call address).

**Variants.**
- `asbuilt` (av_call.rs:4914): an inbound races at any age, and `dial_leg` opens without a re-check.
- `spec` (rx fix3): RACE_ON_INBOUND races only when the own dial is at least RACE_AFTER_IN_FLIGHT (1 s) old; RACE_ON_ROLL races at any age; `dial_leg` re-checks `out_legs` before opening.
- `fixed`: `spec`, plus an inbound seen while the dial was young is remembered (`owed`) and races when the dial turns 1 s.

| property | asbuilt | spec | fixed |
|---|---|---|---|
| AtMostOneLeg | pass | pass | pass |
| OneLegAtEnd | pass | pass | pass |
| NoWastedLink (no link opened and closed with no hello, except under a roll) | **FAIL**, depth 4 | pass | pass |
| StuckIsRaced (a stuck dial is raced by an inbound at age ≥ 1 s) | pass | pass | pass |
| StuckAlwaysRaced (… by an inbound at any age) | pass | **FAIL**, depth 21 | pass |
| NoWastedLink, slow path (a standing path that takes 1.5 s) | **FAIL** d4 | **FAIL** d8 | **FAIL** d8 |

About 20,000 distinct states each, depth 27 (6.5 s).

**Traces.**
- **asbuilt.** Two members join together: B dials A at t = 0 while A's dial is in flight. The race opens a second link, both complete at 0.5 s, and one closes with no hello. That is the iOS QA run's "the link named no stream".
- **spec.** A's dial has no path (it will time out at 5 s), and B dials in at t = 0, while A's dial is young. The draft skips the race, and nothing reminds it later, so A waits out the full 5 s. That is the failure fix 3 was written for, reached by the early-joiner case.

**The fixed rule.** Remember the young-inbound trigger and race when the dial reaches 1 s. Then both properties hold. In Rust: `racing_owed: HashSet<member>`, set when `young` skips; the dial driver's 250 ms tick races it once `dial_started` is 1 s old and the dial is still in flight.

**The slow path (a design limit, not a draft bug).** Age cannot tell a stuck dial from a slow one. On a standing path that takes 1.5 s (a phone's cellular uplink at its worst), the 1 s race opens a second link and one is wasted, in every variant. **Recommendation:** race on the dial's own state ("no path yet": the dial is still waiting on a path request), not on its age. With that signal the age rule is unnecessary, and the slow case passes by construction. Until leviculum exposes it, 1 s is the right trade: one wasted link on a slow path, against a 5 s stall on a stuck one.

**(a) Interface.** Reads: `out_legs`, `dial_started`, the inbound and roll triggers. Offers: at most one out leg per ordered pair; `wasted` is a counter (`AV_LEG_RACE_SKIPPED_YOUNG` and the wasted-link count).

**(d) Code contract.**

| model | Rust |
|---|---|
| `RaceAfter` | `RACE_AFTER_IN_FLIGHT` |
| `NoPath` | the leviculum establish timeout (5 s) |
| `d1` / `d2` | the dial in flight / the racing dial (`racing_dial` set) |
| `d.start` | `dial_started[m]` |
| `Young` | `young` |
| `opens == race ∧ l2 = 0` | the `out_legs` re-check at the top of `dial_leg` |
| `owed` | `racing_owed` (new) |
| witnesses | `AtMostOneLeg`, `OneLegAtEnd`, `NoWastedLink`, `StuckIsRaced`, `StuckAlwaysRaced` |

#### M3 Tree.tla (P-TREE, the relay-duty part): relay hold under the node's own cap

**Spec.** One member N with K relay children of other members' group flows. The flow's needs enter only as fan-out = group; the rule is the same for media, events and blobs. The uplink is one FIFO drained at the cap. Under the budget, N's own flows fit the cap with no relay load, and each relay child adds one copy. The stall verdict is a reading of 400 ms or more, latched for 2 s. The budget comes into force at the first reading over 200 ms and lifts only after 3 s clear while under-used, so it never lifts while the cap binds. Re-admission is one child per second while admission is open. Call-only state: none.

**Variants.** `asbuilt` (v45.3.1): the verdict sheds when it rises, and admission reopens as soon as the latch lapses. `spec` (tx 6abcd1c3, `update_relay_hold`): `hold' = stall ∨ (hold ∧ budget_in_force)`. While held, every relay child is shed, none is admitted and no relay offer goes out.

| property | asbuilt | spec |
|---|---|---|
| NoRelayUnderHeldCap (a member found constrained holds no relay child for the rest of the cap) | **FAIL**, depth 14 | pass |
| NoThrash (one shed episode per cap) | **FAIL**, depth 20 | pass |
| ReleaseBounded (all K children back within lift + latch + K·Admit after the cap ends) | pass | pass |
| QueueBounded (q ≤ 2K + 4) | pass | pass |

83 distinct states, depth 83. Cap from t = 0.5 s to t = 10 s; horizon 20.5 s.

**Answers.**
- *Does the as-built verdict lapse and re-admit under a held cap?* Yes. The TLC trace: the shed at 0.75 s drains the queue by 1.75 s, and the latch lapses at 3.25 s with the cap still on. One child is re-admitted at 3.25 s and a second at 4.25 s. The queue reaches 500 ms at 4.75 s and everything is shed again. That is a cycle of about 4 s for as long as the cap holds, and it is the field's relay flapping.
- *Does the hold stop it without thrashing?* Yes. While the budget is in force there is one shed episode per cap, and release comes within 3 s (lift) + 2 s (latch) + K·1 s after the cap ends.
- **Open item (the lift rule).** The hold's release inherits the budget's lift rule, which is "3 s clear **and under-used**". With target-following own flows (a source that fills whatever rate it is given), the budget is never under-used, so it never lifts and the relay duty never comes back. The model gets "under-used" from an oracle (`~Capped`). Before code, the lift rule needs a probe that can see the cap is gone; the M6 probe is the candidate. Until then, ReleaseBounded holds only for app-limited own flows.

**(a) Interface.** Reads: `stall` (P-EST's latched verdict) and `budget_in_force` (P-EST). Offers: `hold` and the relay-child count, to P-ADMIT (no admission while held) and to the offer path (no relay offer while held).

**(d) Code contract.**

| model | Rust |
|---|---|
| `hold` | `Alm::relay_hold` (alm.rs `update_relay_hold`) |
| `Stall` / `latchAge`, `Latch = 8` | the stall verdict and its 2 s latch |
| `bif` | `budget_in_force` |
| `kids` | the relay children count in the ALM table |
| `Admit` | the re-admission spacing (1 s) |
| `NoRelayUnderHeldCap`, `NoThrash`, `ReleaseBounded` | witness names |

#### M4 + M5 reading Estimate.tla (P-EST): onset probe, the first cut, the wire-aged reading

**Spec.** One uplink: the scheduler's queue (in process), then the kernel FIFO the path drains at the cap.
- The reading is the age of the oldest unproved timed message, less the RTT floor.
- The estimate is per uplink and fed by every unit on it. No flow is named, so it exists with no call up.
- Units are about 90 kbit/s. Before the first cut the node sends 35 + 1 units against a cap of 3 (the field's 3.15 Mbit/s into 250 kbit/s, 12× over).
- One copy of the own flow plus control is 5 units.
- The scheduler's control queue (0..0.75 s) is chosen freely each tick.
- A reading of 400 ms or more cuts, and each tick still over cuts again by ×10/19.

Call-only state: none.

**Variants.**
- `Mode`:
  - `asbuilt`: an offer once a second and no proof for datagram media, so a reading exists only from the offers, and the scheduler's wait is part of it.
  - `spec` (tx 63eac7dc + a4afb865): a timed message to the first two children every tick (the onset probe), and reading = age − the scheduler's Control-class oldest age **now**.
  - `exact`: age − the measured message's **own** scheduler wait, stamped at its hand-off to the socket.
- `FirstCut`:
  - `slope` (R35b: C_est = used / (1 + g), g saturating at 1, × 0.95);
  - `onecopy` (straight to one copy + control);
  - `report` (the first child report: the cap).

| property | asbuilt | spec | exact |
|---|---|---|---|
| DetectWithin1s (onset) | pass | pass | pass |
| UnderCapWithin2s | pass | pass | pass |
| UnderCapInTwoCuts | slope **FAIL** (d4); onecopy, report pass | same | same |
| NoFalseBacklog, onset (the kernel queue is there) | pass | pass | pass |
| **NoFalseBacklog, calm uplink** (no cap binds; only the scheduler swings) | **FAIL** (d3–4) | **FAIL** (d3) | pass |
| Onset peak (kernel FIFO, units) | — | — | slope > 85 (still rising at 87 at 1 s); onecopy and report ≤ 70 (65 fails, 70 passes) |

245 distinct states, depth 17 (4 s).

**Answers.**
- **M4: which first cut gets under the cap in one or two cuts?** `report` gets there in one cut, because the child report *is* the cap, and `onecopy` in two (5 → 2). `slope` needs four (36 → 18 → 9 → 4 → 2): ×10/19 per cut is the saturated slope's theory, and the field saw about 7 because g < 1 below saturation. **Recommendation:** first cut to one copy + control at the verdict's rise, then the first report's bound replaces it as soon as it lands.
- **The flood before the first cut dominates the queue.** Both onecopy and report peak at about 66–70 units, which is 5.5 s of queue at the cap. At 12× over, each 250 ms tick before the first cut adds 33 units (2.75 s). The probe's value is the tick it saves. The first-cut rule changes the peak only by the tail: slope adds 20 or more units more.
- **M5: can the "now" approximation mis-read?** **Yes**, in both directions, by the scheduler's swing over one message's life. The TLC trace on a calm uplink: a message leaves with 0.5 s of scheduler wait, and by the time it is read the scheduler has drained. The reading is 500 ms with an empty kernel queue, and the node cuts to 1 unit for nothing (C2 broken). The reverse swing under-reads and delays detection. `exact` passes everything. **Recommendation:** stamp each timed message's scheduler wait at hand-off (`sent_at_socket − enqueued_at`) and subtract that message's own figure. That costs one `Instant` per timed message.

**(a) Interface.** Reads: every unit's `charge(wire_len)` (M5 pacer, Envelope) and each timed message's proof or ack time with its own scheduler wait. Offers one **reading** and one **rate R** per uplink, readable with no call up, as the single figure behind the budget, the relay hold (M3), the pacer (M5) and the report bound (M6). The inventory's seven capacity figures and four backlog readings collapse to these two.

**(d) Code contract.**

| model | Rust |
|---|---|
| `kq` | the kernel queue (unobserved; the witness reads it from the harness) |
| `rate` | the egress budget R |
| `Reading(...)` | `wire_age = age − own_sched_wait` (per timed message) |
| `probeOn` | the onset probe (tx 63eac7dc), every tick while fanned out to ≥ 2 own primary children on datagram legs |
| `estC` (onecopy) | the first-cut target `one_copy + control` |
| witnesses | `DetectWithin1s`, `UnderCapInTwoCuts`, `NoFalseBacklog`, `OnsetQueueBounded` |

#### M5 Pacer.tla (P-PACE): the pacer is never the bottleneck; charged once

**Spec.** Units of every flow pass one pacer. Budgeted units arrive at rate R and unbudgeted units at rate U (control, proofs, link setup, and the paths the budget never sees). The EWMA moves halfway each tick. Classes leave strictly in order, control first; the classifier is M7. Each unit takes one path out of own, forwarded, replyFallback, shaper, onion, scopedLease and http, and is charged on that path. Call-only state: none.

**Variants.** `asbuilt` (v45.3.1, reticulum.rs:936, 8813, av_call.rs:5515): pace = 2·R while a budget is in force, and every Congested refusal feeds the meter. Charges are own 1, forwarded 2, replyFallback 2, and shaper, onion, scopedLease and http 0. `spec` (tx a4afb865 plus the inventory): no pace when the reading is clear, else pace = 2·(R + EWMA(U)). A refusal by the pacer itself is not fed to the meter, and every path is charged exactly once.

| property | asbuilt | spec |
|---|---|---|
| PacerNotBottleneck (the pacer queue ≤ PQB = 6 units) | **FAIL**, depth 3 (R = 2, U = 6: 8 units arrive against a pace of 4) | pass, 4,452 distinct |
| RefusalsNotFed | **FAIL**, depth 2 | pass |
| ControlFirst | pass (strict classes by construction) | pass |
| ChargedOnce | **FAIL** at init (forwarded, replyFallback = 2; shaper, onion, scopedLease, http = 0) | pass |

**Answers.**
- 2·R paces unbudgeted traffic as if it were budgeted. Once U > R the pacer is the bottleneck, and its refusals read as the uplink's.
- The draft's 2·(R + EWMA(U)) passes. The EWMA lags one step, and the slack factor 2 covers a halving.
- **Charged once.** Every path must reach the meter through one call at its wire size; Envelope.tla (S5) will own that function. The as-built extra charge on forwarded chunks and reply fallback overstates usage, so the budget cuts early. The uncharged paths understate it, so the estimate never sees them.

**(a) Interface.** Reads: R (P-EST), the reading-clear flag (P-EST) and the unit's class (M7). Offers: the pace, plus a refusal that is tagged as the pacer's own and never fed to the meter. It also feeds one `charge(wire_len)` per unit to P-EST.

**(d) Code contract.**

| model | Rust |
|---|---|
| `Pace(r, e, clr)` | the pace computed in the scheduler (reticulum.rs:936) |
| `ewma` | the unbudgeted-class EWMA |
| `readingClear` | the reading < 100 ms |
| `fedRefusals` | the Congested arm at av_call.rs:5515 (must not feed a pacer refusal) |
| `Charge(p) = 1` | one `meter.charge(wire_len)` call per unit per path, from Envelope's wire-cost function |
| `PacerNotBottleneck`, `RefusalsNotFed`, `ChargedOnce` | witnesses |

#### M6 Feedback.tla (P-FEED × P-EST): child report REPORT 0x09, lower-only

**Spec.** One sender, its uplink FIFO drained at Cap, and one direct child that reports every 250 ms what it received of the sender's own flows. The source is either target-following or app-limited (it wants 10 or 40). The delay rule cuts by ×0.7 at a reading of 200 ms or more. The probe is ×1.5 after 250 ms clear, capped at 2× delivered. Call-only state: none. The report is per hop and per flow, keyed by the sender's own flows.

**Variants.**
- `Apply`: `none` (the delay rule alone; this is the liar yardstick), `continuous` (R ← min(R, bound) every tick), `cut` (the bound applies only at a delay cut; the draft) or `gcc` (the bound at cuts and always R ≤ 1.5× delivered; app-limited samples may only raise).
- `Units`: `same` or `frame` (the child counts frame bytes, the parent wire bytes; framing is 55 % of wire).
- `Liar`: the child reports f = 1.

| Apply / Units / Liar | NoSpuriousCut | NoAppLimitedCollapse | QueueWithin 40 |
|---|---|---|---|
| none / same / honest | pass | pass | pass (worst queue is between 30 and 40: 30 fails, 40 passes) |
| continuous / same / honest | **FAIL** d2 | **FAIL** d2 | pass |
| continuous / any / liar | **FAIL** d2 | **FAIL** d2 | pass |
| cut / same / honest | pass | pass | pass |
| cut / same / liar | pass | pass | pass |
| cut / frame / honest | **FAIL** d9 | **FAIL** d2 | pass |
| gcc / same / honest | pass | pass | pass |
| gcc / same / liar | pass | pass | pass |
| gcc / frame / honest | **FAIL** d3 | **FAIL** d2 | pass |

18 ticks (4.5 s); up to 4,369 distinct states per run.

**Answers.**
- **(a) Continuous min or at-cut-only?** At-cut-only. Continuous min fails on the first tick: an app-limited phase (want 10 under R = 40) bounds R to 0.95 × 10, so the idle or audio-only phase drags the rate down, and the next burst is held for no reason.
- **(b) Probe ×1.5 up to 2× delivered, or lower-only?** The `gcc` variant (the bound at cuts, R ≤ 1.5× delivered otherwise, app-limited samples only raise) passes everything the draft passes. It also caps how far R can float above what the path proved. Recommendation: adopt it. It is what GCC and BBR do (prior art §2).
- **(b) The liar limit, stated truthfully.** A child that reports f = 1 never makes the queue worse than no report at all: every variant stays within the delay rule's own worst. It also never causes a spurious cut. What a liar removes is the report's help (cutting to what was actually delivered); it adds no harm. The limit holds only because the report is lower-only at cuts. Under `continuous` the liar is no worse either, but `continuous` fails on its own.
- **(c) Pro-rating by node media drop share.** Not modelled here, because it needs two children. Error bound [calc]: pro-rating a node-wide drop share s onto one child, whose true share is s_i, misstates that child's f by s − s_i. That error is bounded by the largest share difference between children, and it is zero only when drops are uniform. A per-link API (a drop count per child link, from the pacer's per-link queue) removes it, and the cost is one counter per link. Recommendation: the per-link counter.
- **(d) Units: frame length vs wire length?** **Wire length on both ends.** With frame bytes at the child, the per-packet overhead reads as 45 % loss. The 2× delivered probe ceiling then becomes a cut on a clear uplink (NoSpuriousCut fails at depth 3 under gcc and depth 9 under cut), and app-limited collapse follows. The child must add back the per-packet overhead from Envelope's wire-cost function, the same function the pacer charges with (S5).

**(a) Interface.** Reads: the REPORT (f per own flow, wire units) and P-EST's reading. Offers: the bound on R at a cut, and the ceiling R ≤ 1.5× delivered.

**(d) Code contract.**

| model | Rust |
|---|---|
| `f100`, `dEst` | the REPORT 0x09 fraction × wire bytes sent to that child |
| `bound` | `0.95 · f · used` |
| `rDelay` | the delay rule (×0.7 at ≥ 200 ms; ×1.5 probe after 250 ms clear) |
| `Apply = "gcc"` | the bound at cuts, and `R ≤ 1.5 · delivered` outside them unless app-limited |
| `Units = "same"` | both ends count `wire_len` (Envelope) |
| `NoSpuriousCut`, `NoAppLimitedCollapse`, `QueueWithin` | witnesses |

#### M7 Classes.tla (P-PACE's classifier): class lists and the label

**Spec.** The lists are generated from tx 45d5a637 `egress_class.rs`: 20 FIRST prefixes and 28 BULK prefixes, split at ':' into tokens. Call-only state: `chat:call:` (it is a family, not a flow kind).

| property | as specified | fixed |
|---|---|---|
| OrdersAgree (FIRST-first equals longest-prefix on every listed dimension, plus one unknown) | pass | pass |
| Pairs (chat:call FIRST, chat:msg BULK, identity:occurrence_revocation FIRST, identity:occurrence BULK, unknown FIRST) | pass | pass |
| LabelNamesFamily (a message that carries a FIRST row is labelled by its family) | **FAIL** | pass |

**Answers.**
- *FIRST checked first?* Yes, and it is safe. FIRST-first and longest-prefix agree on every entry. The only pair where the order matters is `chat:call:` under BULK `chat:`, and FIRST-first gets it right.
- `identity:occurrence_revocation:` vs `identity:occurrence:` is safe only because both carry a trailing ':'.
- Two FIRST entries have no trailing ':' (`recants`, `withdraws`), and one BULK entry has none (`supersedes`). With `starts_with` they also match a longer word (`recantsX`). That is harmless today (no such dimension exists), but each should gain its ':'. The model's token matching cannot see this case.
- *The label quirk.* `family_of` returns at the first row it cannot parse ("unknown") or the first unplaced row ("stem"), even when a FIRST row follows. The message's bytes are then counted under the wrong label. The class is unaffected: an unplaced row is FIRST anyway. Fixed rule: the first FIRST row anywhere in the message names the label; otherwise the first unplaced stem; otherwise unknown.

**(d) Code contract.** `ClassAsSpecified` is `class_of_dimension` (egress_class.rs:211-219). `Label` (fixed) is `family_of` (296-318), with the loop split into two passes: FIRST families first, then stems. `OrdersAgree`, `Pairs` and `LabelNamesFamily` are the unit-test names.

#### M8 Liveness.tla (P-LIVE): stamp behind ≠ forged

**Spec.** A publisher emits units (epoch, seq) and a signed stamp (epoch, last_sealed_seq). A relay forwards units and re-forwards its latest verified stamp each period. A child checks the signature first, then "behind". An attacker may inject one stamp with a bad signature. Call-only state: none (any group flow with a liveness excuse).

| property | asbuilt (av_chunk_auth.rs:1923-1940) | spec (tx dec1b4bc) |
|---|---|---|
| ForgedMeansBadSignature (the forged count equals the bad signatures) | **FAIL**, depth 5: a stamp re-forwarded after units overtook it is counted forged | pass (750 distinct) |
| NoOvertakenForward (the relay never forwards a stamp its own forwarded units passed, comparing (epoch, last_sealed_seq) lexicographically) | **FAIL**, depth 4 | pass |

**Answers.**
- Signature first, then behind → `StampBehind`; that rule makes the forged counter mean "bad signature" exactly.
- The relay rule "forward iff fresh and not overtaken" stops the counter's main as-built source. It loses no excuse, because a stamp that is overtaken is superseded by the units themselves.
- A roll compares lexicographically: a new epoch's stamp (e+1, 0) is never overtaken by units of epoch e.

**(d) Code contract.**

| model | Rust |
|---|---|
| `rStamp` | the relay's latest verified stamp |
| `rFwd` | the (epoch, seq) of the last unit it forwarded |
| `Lt` | the lexicographic compare |
| `behindCnt` | `StampBehind` |
| `forgedCnt` | the forged counter, bumped on a bad signature only |
| `ForgedMeansBadSignature`, `NoOvertakenForward` | witnesses |

### Level 0, second set: the R35 pick restated, the shipped controller, and P-HOLD / P-ROUTE (E1–E4)

The external review of `EgressBudget.tla` (`rules_453/reviews/2026-11-29-egress-budget-external-review.md`) found that no variant of that spec was the controller shipped in v45.3.1, and that four of its invariants could not fail. `EgressBudget.tla` and its R28–R35b rows stay as history. They are superseded here by two specs, one per half of the budget:
- `EstimateRate.tla` (P-EST, the rate) contains a variant that **is** the shipped code (`asbuilt4531`), the R35b pick as first written, and the revised pick.
- `PacerBucket.tla` (P-PACE, the bucket) lets callers arrive in any order within a tick, as `take()` is called concurrently in the code.

The reading half of P-EST stays in `Estimate.tla` (M4/M5), and the pace half of P-PACE stays in `Pacer.tla` (M5). The split keeps the M runs reproducible; at Level 1 the halves compose through one variable each, the reading and R.

Every invariant below fails for at least one variant, so none of them is true by construction.

#### E1 EstimateRate.tla (P-EST, the rate): the shipped controller fails; the revised pick passes

**Spec.** One uplink, one budget for the node. Every unit draws on R: a target-following source up to Want (480 kbit/s, about twice the cap; 64 kbit/s during a pause), plus control, which is never held (one unit a tick, or 0–3 with `Jitter`). The cap is 256 kbit/s from 0.5 s or 1.5 s (both are explored: inside and after the first closed second) until 16 s, then 1 Mbit/s. An optional pause of 4 s (muted video) starts at 6 s or 10 s. The reading is the wait of the unit sent one tick before (one step of lag).

Scale: 1 unit a tick = 16 kbit/s.
- MIN_BPS = 4 units, the cap = 16.
- AI's 8 kbit/s floor rounds up to one unit (2× the code's).
- The 1 s window, the slope over the last second's readings and every timer are in milliseconds, as in the code.

**Variants.**
- `asbuilt4531`: `egress_budget.rs` at v45.3.1, line for line.
  - The order is refill, then observe.
  - Over 200 ms it cuts at most once per clamp(b, 500 ms, 1 s), to max(MIN, min(from, 0.95 × slope estimate)), or from × 0.7 without history. `from` is the last closed second's use. The cut stamps its time even when it is a no-op.
  - Under 100 ms, `clear_since` is set at the first clear reading. It lifts after 3 s clear while use < 0.6 × `used_against`; otherwise it probes ×1.1 after 250 ms clear, and below that adds max(AI, R/32).
- `pick35b`: the pick as first written, with its delivered rate made real. That rate is the children's reports of their own copies: per child, lagged 0.5 s, and 0 once a child stops reporting (the `alm.rs` stub). The cut is ×0.7, bounded by 0.95 × reported. When clear, R is set to min(1.5 R, 2 × reported). It has no lift.
- `pick`: the code's slope cut (the sender's own estimate: reports steer the branch, never the uplink), with five changes:
  1. A no-op cut does not stamp.
  2. `from` and the slope use the most recent use (the last tick, the open window or the closed one).
  3. The cut drains the standing queue: 0.95 × delivered less the queued backlog spread over 1 s.
  4. Clear never lowers R; there is one probe per 250 ms of time.
  5. The lift is the code's, except that it never fires while the last tick's sends are back at 0.6 R or more.

| property | asbuilt4531 | pick35b | pick |
|---|---|---|---|
| FirstCutFromUse (the first cut is not to the floor for want of a closed window) | **FAIL** d5 | **FAIL** d5 | pass |
| NoOpCutNoStamp (a cut that changes nothing does not delay the next) | **FAIL** d13 | pass | pass |
| NoFallWhileClear (R never falls while the backlog reads clear) | pass | **FAIL** d8 | pass |
| NotPinned (under the cap, clear, source wanting more: R not under half the cap for 3 s) | pass | **FAIL** d17 | pass |
| NoLiftWhileBinding (no lift once the source wants more than the cap again) | pass | pass | pass |
| LiftsAfterCap (R = None by 10 s after the cap ends) | pass | **FAIL** d105 (never lifts) | pass |
| AgeBound (settled under the cap, outside 4 s after an onset or a pause, the wait < 400 ms) | **FAIL** d24 (with jitter) | pass | pass |

`pick` holds across 276,894 distinct states with jitter (depth 107, 26.5 s). The runs without jitter are deterministic up to the onset and pause choices (214–642 distinct).

**What the failures are.**
- **asbuilt4531, FirstCutFromUse.** An onset inside the first second, before any window has closed, cuts from MIN_BPS, because `used_bps` is 0 (review claim 7).
- **asbuilt4531, NoOpCutNoStamp.** With the backlog over 200 ms but falling, the slope estimate returns up to 2 × used. The cut changes nothing but stamps `last_md_ms`, so the next real cut waits 0.5–1 s (claim 9).
- **asbuilt4531, AgeBound, the new finding.** A cut to 0.95 × delivered lands the rate at the cap and leaves the standing queue where it was. With control jitter the trace sits at 640 ms of queue, draining 1 unit a tick (5 %), about 13 s to clear. The pick's drain term (BBR's drain phase in one line) clears it in about 1 s, and the probe climbs back within 2.5 s.
- **pick35b, NoFallWhileClear and NotPinned.** These are the review's claim 2, formally. A quiet or silent child makes "2 × reported" a cut while clear, and a child that stops reporting pins the node near MIN.
- **pick35b, LiftsAfterCap.** It never lifts (claim 3).

**NeverLiftedUnderCap is dropped, by design.** With the source app-limited under a held cap, nothing distinguishes the cap from no cap, so both `asbuilt4531` and `pick` lift. That is right while demand is below the cap. What must hold instead is NoLiftWhileBinding (no lift once demand has come back), and that passes. When demand returns after a lift, the cost is one re-onset (M4's flood, small at 2× the cap).

**The review's other points, against E1.**
- Refill and observe order (claim 6): E1 refills first, as the code does.
- AgeBound read after the drain (claim 11): E1 measures the wait the last unit sent each tick will see, so the error is at most one tick (250 ms) on the short side.
- Not modelled: several calls calling `observe` on the one budget (claim 9's open part). E1 has one reading a tick. A second caller doubles the ×1.1 per tick; the pick's probe spacing in time removes that.

**(a) Interface.** Reads: the reading (from `Estimate.tla`, one per uplink) and every unit's charge (from `Pacer.tla`'s charged-once rule). Offers: R or None, one per node.

**(d) Code contract** (`egress_budget.rs`):

| model | Rust |
|---|---|
| `rate` | `BudgetCore::rate` |
| `readings` | `readings` |
| `lastMd` | `last_md_ms` |
| `clearSince` | `clear_since` |
| `winStart` / `winBits` / `usedBps` / `winRate` / `usedAgainst` | the same names |
| `lastProbe` | new: `last_probe_ms` |
| `lastSent` | new: the last reading interval's bits |
| `Est` | `delivered_estimate` |
| `cutTo` (pick) | `(d × CUT_TO_DELIVERED − backlog × d / DRAIN_MS).min(from).max(MIN_BPS)`, new `DRAIN_MS = 1000` |
| `noop` | no stamp when `cut >= rate` |
| `refilled` | no lift while the last interval's use ≥ `LIFT_USE_RATIO × R` |
| witnesses | `FirstCutFromUse`, `NoOpCutNoStamp`, `NoFallWhileClear`, `NotPinned`, `NoLiftWhileBinding`, `LiftsAfterCap`, `AgeBound` |

#### E2 PacerBucket.tla (P-PACE, the bucket): arrival order breaks the reserves; strict order plus small bulk units holds them

**Spec.** The take rules of `egress_budget.rs` (282–315) and its refill (189–207), at an exact scale: 1 unit = 100 bit, and R = 64 kbit/s, so the 40 ms and 120 ms reserves and the 20 ms audio borrow are all non-zero (review claim 8).

The classes are named by their needs:
- control: never held;
- audio: a deadline flow, small units, newest-wins;
- video: a deadline flow, larger units;
- bulk: reliable, waits, served in order, with a floor.

The budget comes into force at 0.25 s, lifts at 1.5 s and comes back at 2 s.

Each tick: control 0 or 8 kbit, audio 0 or 1 frame (2 kbit), video 0 or 1 unit (1,200 B), and a new bulk transfer of 4 or 32 kbit when none waits.

The two "not starved by" properties are **counterfactual**. A shadow bucket takes the same refills and the same higher-class takes, but none of the lower classes'. A unit refused for real but served in the shadow was refused because of a lower class. So the properties cannot be true by construction (review claims 4 and 10).

**Variants.**
- `Order`: `arrival` (the code: callers in any order within a tick) | `strict` (classes leave in priority order: Pacer.tla's strict classes).
- `Lift`: `frozen` (the code: on a lift the floor debt is kept and not refilled) | `reset`.
- `FragMax`: the bulk unit handed over: whole (the code) or at most 4 kbit.

| property | asbuilt (arrival, frozen, whole) | strict, frozen, whole | **spec** (strict, reset, 4 kbit) | arrival, reset, 4 kbit |
|---|---|---|---|---|
| AudioNotStarvedByLower | **FAIL** d4 | **FAIL** d5 | pass | **FAIL** d4 |
| VideoNotStarvedByBulk | **FAIL** d4 | **FAIL** d4 | pass | **FAIL** d4 |
| FreshBudgetClean (a budget that comes into force starts with no floor debt) | **FAIL** d10 | **FAIL** d10 | pass | pass |
| WithinRate (beyond control: R plus the bucket plus one bulk unit) | pass | pass | pass | pass |
| BulkWaitBound (the head waiter goes within 2 s) | pass* | pass* | pass | pass |

Distinct states: asbuilt 106,490; arrival/reset 43,218; strict 7,434; spec 625 (strict order removes the permutations). Depth 12 (3 s).

*Within the 3 s horizon. A 32 kbit floor send leaves 32 kbit of floor debt, which takes 4 s to repay at 8 kbit/s, so the next waiter's wait is past this horizon. The arithmetic stands in for the check: with whole transfers, BulkWaitBound would fail at a 5 s horizon.

**The traces.**
- **Arrival order** (claim 4, formal). Video takes first and leaves its 40 ms reserve. Control (never held) then drives the bucket to −1.6 kbit, and the audio frame behind them is refused. The shadow without the video serves it.
- **Strict order with whole transfers** (cross-tick). A 32 kbit bulk transfer goes via the floor and drives the main bucket to −16 kbit. The next tick's refill (16 kbit) does not cover it, so audio (and, separately, video) is refused although media never touched that room.
- **Frozen floor debt** (claim 6). The debt from before a lift is still there when the budget comes back, so the first bulk send after re-engage waits for an old debt.

**What the spec needs.**
1. **Strict classes at the take, not arrival order.** This is Pacer.tla's strict-class rule; the take must sit behind the pacer's class queues, not be called by each sender.
2. **Bulk handed over in units of at most 4 kbit** (500 B at 64 kbit/s, about 60 ms of R). This is the "sizes passed to `wait_bulk`" item the review left open. The 4 kbit figure is the model's; the rule is a floor unit ≤ 20 ms of R plus one tick of refill.
3. **Reset the floor bucket on a lift.**

WithinRate passes in all variants: the floor's debt is bounded by one unit, as the code's comment says.

**(a) Interface.** Reads: R (E1), each unit's class (Classes.tla) and its wire size (Envelope, S5). Offers: served or refused per unit; a bulk waiter queue in order.

**(d) Code contract.**

| model | Rust |
|---|---|
| `tok` | `tokens` |
| `ftok` | `floor_tokens` |
| `Per` / `Depth` / `VRes` / `BRes` / `ABor` | `DEPTH_MS`, `VIDEO_RESERVE_MS`, `BULK_RESERVE_MS`, the 20 ms borrow |
| `FloorPer` / `FloorDepth` | `floor_of`, `FLOOR_DEPTH_MS` |
| `Frag` | the new bulk unit bound in `wait_bulk` |
| `Lift = "reset"` | `floor_tokens = 0.0` on lift |
| `Order = "strict"` | the take is done by the pacer's class scheduler |
| witnesses | `AudioNotStarvedByLower`, `VideoNotStarvedByBulk`, `FreshBudgetClean`, `WithinRate`, `BulkWaitBound` |

#### E3 Hold.tla (P-HOLD): holding a sealed unit for an absent recipient

**Spec.** A node N holds units for one sleeping recipient O and hands them over when O wakes. Each deposit carries its flow's needs (deadline `none` | `short`) and its depositor (`granted` with the owner's replication grant, or a `stranger`). The sender of each unit keeps a status: pending, held, refused(name), delivered. Delivered means O fetched it. Cap = 2 units, 4 deposits.

**Variants.**
- `onionExit` (src/onion/runtime.rs:328): evicts the oldest at the bound. No grant or deadline check.
- `saf` (store_and_forward.rs + outbound.rs:592): newest wins (evict oldest). The sender marks the row delivered on `Queued`, and nothing drains.
- `lxmfServe`: refuses when full, but the roster, the upload and the requester are keyed on three hashes, so a fetch finds nothing. **Assumed** from the audit (FSD §7.1): no grant or deadline check, not read in code.
- `spec`: the P-HOLD row. Refuse by name when full, never trim; refuse a short-deadline unit by name; deposit only with the grant; delivered only on fetch; drain on wake, oldest first.

| property | onionExit | saf | lxmfServe | spec |
|---|---|---|---|---|
| NeverTrims | **FAIL** d4 | **FAIL** d4 | pass | pass |
| RefusedByName | pass | pass | pass | pass |
| NoLiveHeld | **FAIL** d3 | **FAIL** d3 | **FAIL** d3 | pass |
| GrantGated | **FAIL** d3 | **FAIL** d3 | **FAIL** d3 | pass |
| DeliveredMeansFetched | pass | **FAIL** d2 | pass | pass |
| DrainOnWake | pass | **FAIL** d5 | **FAIL** d5 | pass |
| InOrderDrain | pass | pass | pass | pass |

13,318 distinct states each, depth 12.

**Answers.**
- The three stores break the row in three different ways. Their bounds are the same and their full rules are opposite, so neither full rule can be kept as it is.
- `saf`'s DeliveredMeansFetched failure is the "Queued reported delivered" defect, at depth 2.
- The `spec` row is what a mailbox (a member's own always-on node, under the 2026-11-01 ruling) must do. Deposits arrive by ordinary replication, which already carries the grant, so GrantGated costs no new check there.

**(a) Interface.** Reads: the owner's replication grant (persist P5 mailbox placement) and each unit's deadline (P-FLOW). Offers: held, or refused(name), to the sender; delivered only after the fetch; a drain on wake.

**(d) Code contract.**

| model | Rust |
|---|---|
| `held` | the mailbox queue per recipient |
| `reason` | the refusal token names: `hold_full`, `deadline_flow_not_held`, `no_grant` |
| `status = "delivered"` | set only from the fetch's ack (not from `TransportSendOutcome::Queued`) |
| `Fetch` | the pull on wake, oldest first |
| witnesses | `NeverTrims`, `RefusedByName`, `NoLiveHeld`, `GrantGated`, `DeliveredMeansFetched`, `DrainOnWake`, `InOrderDrain` |

The exit queue's `push_exit` must refuse by name at `EXIT_QUEUE_BOUND`, not `pop_front`.

#### E4 Route.tla (P-ROUTE): relay accept order and the walk with a sticky guard

**(A) The relay's accept order.** Packets on one link: fresh ones, an exact resend of one refused at the hold, a true replay, a stale period, and frames on an unshaped link. The hold frees a slot nondeterministically, and the receiver's rate window rolls.
- `asbuilt` (relay.rs accept): shaped → peel → period → replay **insert** (:281) → hold (:297). There is no rate check before the peel.
- `spec`: shaped → receiver rates → peel → period → replay **check** → hold → replay **commit** once accepted.

| property | asbuilt | spec |
|---|---|---|
| ResendAfterHold (a packet refused at the hold, resent when there is room, is not refused as a replay) | **FAIL** d5 | pass |
| ReplayRefused | pass | pass |
| ShapedOnly | pass | pass |
| RatesBeforeDecap (no peel past the receiver's rate) | **FAIL** d4 | pass |

302,344 / 126,464 distinct states, depth 16. ShapedOnly and ReplayRefused pass in both; they guard checks the code already has.

**(B) The sender's route choice** (rulings on CIRISConstitution#202, ONION_ROOMS_MODEL.md 1143–1153). Five relays in three owners, two consented contacts, one relay inside a room the sender serves. Relays go down at a period roll.
- `walk`: the ruling.
- `deal`: reduced to what differs here: a fresh hop 1 each period, and hop 2 not kept out of the rooms.
- `cache`: the walk, reusing the route until it fails.

| property | deal | cache | walk |
|---|---|---|---|
| GuardSticky (hop 1 changes only when it stops standing) | **FAIL** d4 | pass | pass |
| NoReuseAcrossPeriods | pass | **FAIL** d4 | pass |
| Hop2OutsideRooms | **FAIL** d2 | pass | pass |
| OneRelayPerOwner | pass | pass | pass |

Up to 503,120 distinct states, depth 16. OneRelayPerOwner is enforced in the choice itself in all three variants, so it is a contract assertion, not a falsifiable check.

**Answers.**
- Commit the replay tag only on accept, so a deferred packet can be resent.
- Put a per-link receiver rate before the peel. One X-Wing decapsulation per packet is the expensive step, and an unshaped flood reaches it as built.
- The walk keeps hop 1 across periods, and re-chooses hops 2 and 3 each period.

**(a) Interface.** (A) reads `link_shaped`, the receiver's per-link rate (P-ADMIT) and the period. It offers Forward / Store / Mailbox or a named refusal. (B) reads the standing shaped links (P-LIVE, own probes), the consented contacts, the rooms served and owners (the fold's relay read, persist P6). It offers one route per period.

**(d) Code contract.**

| model | Rust |
|---|---|
| `seen` | the replay set (`self.replay`) |
| `commitEarly` | must be gone: `insert` moves after the hold check |
| `rateOK` | a new per-link onion rate check at the top of `accept` |
| `held` / `HoldCap` | `self.held` / `hold_bound` |
| `guard` / `route` / `routePeriod` | the sender's route state, new |
| witnesses | `ResendAfterHold`, `ReplayRefused`, `ShapedOnly`, `RatesBeforeDecap`, `GuardSticky`, `NoReuseAcrossPeriods`, `Hop2OutsideRooms` |

### Level 0 restated: Step + Env + paired properties (FSD sections 8.3 and 9.5)

Every spec in this section follows the same three-part shape:

1. **`Step(s, e)`**: a pure operator from the core's own state record and one event to `[s |-> new state, out |-> commands]`. It has no primed variables and does not read the world. Each variant is its own operator (`StepShipped4531`, `StepDraft`, `StepSpec`). Where the variants share code, the operator takes the variant's rule set as a constant argument (`StepWith(s, e, "spec")`); the code implements one variant, so there is no switch in Rust.
2. **`Env`**: one action per kind of logged event. All nondeterminism lives here, including arrival order within an instant.
3. **Properties of the composition.** Each one can fail, and each is paired with a reachability invariant `Reach*` that TLC is **expected to violate**. That violation is the proof that the state the property guards was reached, so a pass is not vacuous.

Time is in milliseconds, and each event carries its `now`. That maps onto the `handle_<input>(now, input)` / `poll_*` / `handle_timeout(now)` interface: one `Step` call is one `handle_*` call, its `out` is what `poll_transmit` and `poll_output` drain, and `Tick` is `handle_timeout`.

The M-row scenario models are kept, renamed (`EstimateScn`, `PacerScn`, `ReceiveScn`, `TreeScn`, `LinkPathScn`, `FeedbackScn`), so every earlier row still reproduces.

#### Estimate.tla (P-EST): restated, TLC-checked

**Core state** (the Rust struct): `rate, readings, lastMd, clearSince, lastProbe, winStart, winBits, usedBps, winRate, usedAgainst, tickBits, lastBits, outq (unproved timed units: id, start), floor, rep (per child: f, w, at), lastCap`.

**Events in.**
- `Tick(now)`
- `UnitOffered(now, id, cls, len)`
- `UnitHandedOff(now, id, cls, len)`
- `UnitProved(now, id)`
- `ReportArrived(now, child, wire, expected)`

**Commands out.** `SetRate(r)`.

The core is per node and is fed by every unit handed off, so the reading and the rate exist with no call up.

**Env.**
- The world clock drains the kernel FIFO at the cap and stamps each timed unit's proof with the instant inside the tick at which it drained. That world step is not a logged event.
- The other actions each produce one event:
  - the core's `Tick`;
  - a control unit entering the scheduler (`UnitOffered`), then leaving it after its scheduler wait (`UnitHandedOff`);
  - media handed off;
  - a proof;
  - a child's report, 0.5 s late. Child 3 is honest, silent, or a false denier that reports 0.
- The cap is 256 kbit/s from 0.5 s or 1.5 s to 8 s; demand is about twice the cap. The run lasts 19 s.

**Variants.**
- `StepShipped4531`: `egress_budget.rs` line for line, with the reading as built: it ages a timed unit from the send clock, which includes the scheduler's wait.
- `StepPick35b`: the R35b pick, its delivered rate the sum of the children's fresh reports.
- `StepSpec`: the revised pick.
  - It ages from the hand-off to the socket.
  - A no-op cut does not stamp. There is no cut while the backlog has been falling over the last second.
  - The cut is 0.95 × the slope estimate, less the standing queue spread over 1 s, bounded by 0.95 × f × use. Here f is the **second-highest** fresh reported fraction, so a denial counts only across two distinct children.
  - Once the reading is clear again, R returns at once to 0.95 × the delivery rate the cut measured. It then probes ×1.1 a reading below that rate and +max(1, R/32) above it.
  - The lift comes after 3 s clear, either when app-limited or when R has probed to 2 × the delivery rate the cut measured (a probe that sees the cap is gone). This answers M3's open item.

| property (reach pair) | shipped4531 | pick35b | spec |
|---|---|---|---|
| FirstCutFromUse (ReachFirstCut) | pass; **FAIL** with free FIFO order | pass; **FAIL** free order | pass |
| NoOpCutNoStamp (ReachOverInForce) | **FAIL** | pass; **FAIL** free order | pass |
| NoFallWhileClear (ReachClearInForce) | pass | **FAIL** | pass |
| NotPinned, a child silent or denying (ReachDenial) | pass | **FAIL** | pass |
| LiftsAfterCap (ReachLift) | pass | **FAIL** (never lifts; its ReachLift is not violated) | pass |
| NoLiftUnderCap (ReachLift) | pass | pass | pass |
| AgeBound: settled, wait < 2 ticks (ReachSettled) | **FAIL** | **FAIL** (honest children) | pass |
| NoFalseBacklog: the reading counts no scheduler wait (ReachSchedWait) | **FAIL** (scheduler wait 0.5 s) | (see run) | pass |
| DetectWithin1s (ReachCut) | pass; **FAIL** free order | pass; **FAIL** free order | pass; **FAIL** free order |

The `spec` column passes in every Env (honest, silent, denying), with 4,176–5,639,171 distinct states and depth up to 682 events. Every reach pair the spec's properties need is violated (reached) in the spec's own runs. ReachDenial is reached only where a child denies, and ReachSchedWait only in the scheduler-wait rows.

**Findings.**
- **Control ahead of media at the socket is a requirement, not an optimisation.** With control and media free to enter the kernel FIFO in either order, the timed unit can sit behind the tick's media, and detection takes more than 1 s in every variant. The spec gets its 1 s only with control first. That is Pacer.tla's strict class order, so DetectWithin1s holds only in the Level 1 composition with the Pacer, not in this spec alone.
- **The 0.95 × delivered cut leaves a standing queue** (shipped: 4 s of queue that drains a few percent a second). The drain term and the restore-to-delivered rule fix it. Probing ×1.1 above the cap overshoots by 40 % before the reading sees it, so above the measured rate the spec probes additively.
- **The reading's resolution.** Units are handed off at ticks, so an age moves in 250 ms steps. AgeBound is therefore two ticks (500 ms), not 400 ms; a finer bound needs a finer clock in Env.

**Code contract** (`egress_budget.rs` + the reading):

| model | Rust |
|---|---|
| `TickWith` | `BudgetCore::observe(now, reading)` |
| `HandOff` | `charge(len)` at the socket hand-off |
| `Offered` (shipped only) | the send clock as built |
| `Proved` | the proof path's RTT sample |
| `Report` | REPORT 0x09 |
| `lastCap` | new `last_delivered_bps` |
| `SecondF` | the second-highest fresh child fraction |
| `restore` | `R = CUT_TO_DELIVERED × last_delivered_bps` on clear |
| witnesses | the property names; the reach pairs are the witnesses' "reached" assertions |

#### Written in this shape, not yet TLC-checked

| spec | variants | properties (each with its reach pair) |
|---|---|---|
| `Pacer.tla` | shipped4531 (take at arrival, 2R pace after it, per-path charge table, frozen floor debt), spec (one pacer, class queues served strictly at the tick, deadline at dequeue, bulk in 4 kbit units, floor reset, charged once) | AudioNotStarvedByLower and VideoNotStarvedByBulk (counterfactual shadow cores), FreshBudgetClean, PacerNotBottleneck, ChargedOnce, NoLateTransmit, WithinRate |
| `Receive.tla` | shipped4531 (inline store read), draft (rx 286179e5), spec (lost after 1 s, any not-older landing, versioned verdicts, StandingChanged stops units in flight) | LoopNeverBlocks, NoDeliveryPastRevocation, RevocationStopsInFlight, InOrder, HoldBounded, NoWaitWithoutFailure, NoCheckStarvation |
| `Tree.tla` | shipped4531, spec (relay hold; StandingChanged sheds; a denial counts once per reporter, and two distinct owners move the parent) | NoRelayUnderHeldCap, NoThrash, RevocationStopsForwarding, HonestParentKept (a reporter files false denials), DeadParentLeft, ReleaseBounded |
| `LinkPath.tla` | shipped4531, draft, spec (owed race) | AtMostOneLeg, NoWastedLink, StuckAlwaysRaced, OneLegAtEnd |
| `Feedback.tla` (child side) | frame, spec (wire units) | NoPhantomLoss |
| `Liveness.tla` | shipped4531, seqonly (a plausible slip), spec | ForgedMeansBadSignature, NoOvertakenForward, ExcuseNotWithheld (no longer TRUE: seqonly fails it after a roll) |

#### S5 ENVELOPE: the arithmetic (exact enumeration, `rules_453/envelope_calc.py`)

Layer bytes are FSD 4.1's, with P1's header at 7 B. A 20 ms audio packet with a 60 B payload is:

| packet | bytes | rate |
|---|---|---|
| today | 318 B | 127 kbit/s |
| P1 | 273 B | 109 kbit/s |
| P1+P2 | 220 B | 88 kbit/s |
| P1–P3 | 204 B | 82 kbit/s |

**P4's chain under loss.** Packet 1 of each span is the anchor and carries the signature over the head of the chain. Every packet carries L links forward. A packet verifies only if a chain of packets that arrived links it to the anchor. The table gives delivery at 5 % independent loss:

| shape | span 2 | span 5 | span 10 |
|---|---|---|---|
| L = 1, no redundancy | 0.926 | 0.860 | 0.762 |
| L = 2, no redundancy | 0.926 | 0.911 | 0.901 |
| L = 1, RED | 0.973 | 0.903 | 0.801 |
| L = 2, RED | 0.973 | 0.956 | 0.946 |

**No P4 shape meets A3 (0.98 at 5 % loss), even with RED.** The anchor's own loss takes the whole span, and the chain multiplies the rest.

**A3 and A4 together at 20 ms framing: nothing fits.** At 20 ms, A4 allows 160 B a packet. P1–P3 leave 75 B of non-payload overhead before any authentication. Any redundancy that A3 needs then leaves at most about 5–25 B for authentication, and no scheme fits in that: not a per-chunk signature, not a chain, not a doubled hash list.

**At 40 ms framing it fits without P4.** P1–P3, a per-chunk signature, an 80 B (16 kbit/s) payload and a half-rate in-band redundant copy (LBRR) give 264 B per 40 ms: 52.8 kbit/s, with delivery 0.9975 at 5 % loss and no hold. With a 120 B (24 kbit/s) payload, only a doubled hash list (the anchor carries the span's hashes, sent twice) fits. That costs a 120–360 ms hold at the publisher, which eats most of A3's 400 ms.

This is the FSD's fallback case: A4 must be restated at 40 ms framing or the bitrate budget raised. P4 as ruled-on does not rescue it. **This goes back to the steward.** The model's recommendation is P1–P3 plus a per-chunk signature plus LBRR at 40 ms. That keeps per-chunk verification, so a relay still forwards nothing it has not verified.

*Corrected by S5.5 below:* the 264 B figure assumed P1's 7 B header. Under the 52 B header CC fixed, the same shape is 260 B of plaintext and does not fit 244 B. The complete set at 40 ms is 12 kbit/s voice with the half-rate copy inside the chunk.

`Envelope.tla` (the Step form: one wire-cost function for the Pacer and the Estimate, fragmenter and reassembly safety, "a relay forwards nothing unverified") is not yet written.

#### S5.5 Audio framing sweep under CC 5.3.3 as ruled (2026-11-29) [calc]

**Fixed by CC.**
- The 52 B chunk header (so no P1).
- One chunk per link payload.
- The 72 B trailer (timestamp and signature) on every chunk, verified by every relay.
- The chunk's plaintext at most the channel limit less 156 B: 244 B at MTU 500.

So authentication is the per-chunk signature in every row. The chain and TESLA rows are dropped, and "what a relay verifies" is every chunk throughout.

**Plaintext and wire.**
- Plaintext = header 52 + end-to-end tag 16 + payload + in-chunk redundancy + trailer 72.
- Wire = plaintext + E1 25 + framing 24 (the "P2+P3" column), or also + token 53 + old hop seal 16 (the "today" column). CC did not rule P2 or P3.

**Assumptions** (inputs, not results):
- voice payload 16 kbit/s (table a) or 12 kbit/s (table b) is acceptable voice;
- loss is 5 % independent, or bursty (Gilbert, mean burst 3 packets, 5 % mean);
- one-way latency 50 ms a hop;
- per-hop repair = one link retransmit costing a 100 ms RTT (it escapes a burst with probability 1/3);
- DRED adds 24 B a chunk and recovers from any later chunk inside the deadline.

**Column meanings.**
- Delivery = the fraction of chunks heard within 400 or 200 ms of capture: from the chunk's own packet, or from a later packet carrying its copy, if that packet arrives within the deadline.
- Added delay = framing − 20 ms + the look-back the recovery needs (the playout buffer).
- One-way = framing + look-back + one hop.

**Answers to the two CC conditions.**
1. **The 264 B was the whole packet,** with P1's 7 B header. Under the ruled 52 B header, 40 ms at 16 kbit/s with an in-chunk half-rate copy is **260 B of plaintext: it does not fit 244 B.** Each framing's plaintext is in the tables below.
2. **Placement.** In-chunk (codec-level: Opus LBRR/RED/DRED inside the plaintext) costs only the copy's bytes. As a chunk of its own (its own `chunk_seq`, header and trailer) every copy pays 52 + 16 + 72 = 140 B again. That roughly doubles the rate: 40 ms, 16 kbit/s, half-rate copy is 99.6 kbit/s with P2+P3, against 61.8 in-chunk (which does not fit). The own-chunk placement meets A4 nowhere with redundancy.

**Best legal shape per framing** (16 kbit/s unless stated; fits 244 B; P2+P3 wire):

| framing | shape | plaintext | kbit/s | 5 % iid within 400 ms (and 200 ms) | 5 % bursty, 400 ms | 2 hops iid, no repair / repair | one-way |
|---|---|---|---|---|---|---|---|
| 20 ms | LBRR in-chunk | 200 B | 99.6 | 0.9975 (0.9975) | 0.967 | 0.9905 / 1.000 | 90 ms |
| 30 ms | 12 kbit/s, LBRR in-chunk | 207 B | 68.3 | 0.9975 (0.9975) | 0.967 | 0.9905 / 1.000 | 110 ms |
| 40 ms | **12 kbit/s, LBRR in-chunk** | 230 B | **55.8** | 0.9975 (0.9975) | 0.967 | 0.9905 / 1.000 | 130 ms |
| 40 ms | 16 kbit/s, DRED in-chunk (if 24 B) | 244 B | 58.6 | 1.000 (0.9999) | 0.997 | 1.000 / 1.000 | 130–370 ms (look-back) |
| 60 ms | 12 kbit/s, no redundancy (nothing else fits) | 230 B | 37.2 | 0.950 | 0.950 | 0.9025 / 0.995 | 110 ms |

**Which targets hold** (A1/A2's 0.99 within 400 ms is read here as a per-link loss budget; their cells need S3):
- **20 ms.** A3 holds (0.9975). A4 fails everywhere: at least 87.6 kbit/s even with no redundancy. Smallest change: A4 at 20 ms raised to about 100 kbit/s with P2+P3 (about 128 without).
- **30 ms.** A3 holds. A4 fails by 4 kbit/s (68.3 at 12 kbit/s). Smallest change: A4 to 70 kbit/s, or accept 12 kbit/s voice.
- **40 ms (the restated A4).** A3 and A4 both hold only at 12 kbit/s voice with an in-chunk half-rate copy and P2+P3: 230 B, 55.8 kbit/s. At 16 kbit/s the in-chunk copy overflows 244 B. Without P2+P3 it is 69.6 kbit/s, so **A4 at 40 ms needs P2+P3** (or A4 at about 70 kbit/s). DRED at 16 kbit/s fits exactly at 244 B and holds A3 even under bursty loss, but only on the 24 B assumption and with a deep playout buffer.
- **60 ms.** 16 kbit/s does not fit even bare (260 B). At 12 kbit/s there is no room for redundancy, so A3 fails (0.95).
- **Bursty loss.** Bursty 5 % (mean burst 3) breaks A3 for every one-copy scheme (0.967). Only distance 1 and 2, or DRED, reach 0.98, and at 40 ms none of those fits in-chunk except DRED.
- **Two relay hops.** Two hops at 5 % each, without per-hop repair, give 0.9905 with one copy. A retransmit per hop restores 1.000 at iid but costs 100 ms a hop.

**The 150 ms conversational figure** (ITU-T G.114's one-way preference).
- 20 and 30 ms rows: one-way 90–110 ms on one hop, inside 150.
- 40 ms with one copy: 130 ms on one hop. A second hop (+50) takes it to 180 ms, and per-hop repair to about 380 ms.
- So at 40 ms, 150 ms holds for one hop, no repair. DRED's depth and any repair are incompatible with it.

A 150 ms staleness ruling would therefore favour 20–30 ms framing and push the cost onto A4. A 400 ms ruling leaves 40 ms with one in-chunk copy as the leanest complete set.

**Table S5.5a, 16 kbit/s voice**, every chunk signed (CC 5.3.3), relay verifies every chunk
| framing | redundancy | placement | plaintext per chunk (hdr+tag+payload+red+trailer) | fits 244 | wire kbit/s P2+P3 / today | 1 hop iid 400/200 | 1 hop burst 400/200 | 2 hops iid 400 (no repair / repair) | 2 hops burst 400 (no repair / repair) | added delay vs 20 ms | one-way est. |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 20 | none | - | 180 (52+16+40+0+72) | yes | 91.6 / 119.2 | 0.9500 / 0.9500 | 0.9500 / 0.9500 | 0.9025 / 0.9950 | 0.9025 / 0.9344 | 0 ms | 70 ms |
| 20 | RED d1 | in-chunk | 220 (52+16+40+40+72) | yes | 107.6 / 135.2 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 20 ms | 90 ms |
| 20 | RED d1 | own-chunk | 180 + 180 (52+16+40+40+72) | yes | 183.2 / 238.4 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 20 ms | 90 ms |
| 20 | RED d1+d2 | in-chunk | 260 (52+16+40+80+72) | **no** | 123.6 / 151.2 | 0.9999 / 0.9999 | 0.9778 / 0.9778 | 0.9991 / 1.0000 | 0.9567 / 0.9709 | 40 ms | 110 ms |
| 20 | RED d1+d2 | own-chunk | 180 + 180 + 180 (52+16+40+80+72) | yes | 274.8 / 357.6 | 0.9999 / 0.9999 | 0.9778 / 0.9778 | 0.9991 / 1.0000 | 0.9567 / 0.9709 | 40 ms | 110 ms |
| 20 | LBRR d1 | in-chunk | 200 (52+16+40+20+72) | yes | 99.6 / 127.2 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 20 ms | 90 ms |
| 20 | LBRR d1 | own-chunk | 180 + 160 (52+16+40+20+72) | yes | 175.2 / 230.4 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 20 ms | 90 ms |
| 20 | DRED | in-chunk | 204 (52+16+40+24+72) | yes | 101.2 / 128.8 | 1.0000 / 1.0000 | 0.9999 / 0.9956 | 1.0000 / 1.0000 | 0.9997 / 0.9871 | 320 ms | 390 ms |
| 30 | none | - | 200 (52+16+60+0+72) | yes | 66.4 / 84.8 | 0.9500 / 0.9500 | 0.9500 / 0.9500 | 0.9025 / 0.9950 | 0.9025 / 0.9344 | 10 ms | 80 ms |
| 30 | RED d1 | in-chunk | 260 (52+16+60+60+72) | **no** | 82.4 / 100.8 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 40 ms | 110 ms |
| 30 | RED d1 | own-chunk | 200 + 200 (52+16+60+60+72) | yes | 132.8 / 169.6 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 40 ms | 110 ms |
| 30 | RED d1+d2 | in-chunk | 320 (52+16+60+120+72) | **no** | 98.4 / 116.8 | 0.9999 / 0.9999 | 0.9778 / 0.9778 | 0.9991 / 1.0000 | 0.9567 / 0.9709 | 70 ms | 140 ms |
| 30 | RED d1+d2 | own-chunk | 200 + 200 + 200 (52+16+60+120+72) | yes | 199.2 / 254.4 | 0.9999 / 0.9999 | 0.9778 / 0.9778 | 0.9991 / 1.0000 | 0.9567 / 0.9709 | 70 ms | 140 ms |
| 30 | LBRR d1 | in-chunk | 230 (52+16+60+30+72) | yes | 74.4 / 92.8 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 40 ms | 110 ms |
| 30 | LBRR d1 | own-chunk | 200 + 170 (52+16+60+30+72) | yes | 124.8 / 161.6 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 40 ms | 110 ms |
| 30 | DRED | in-chunk | 224 (52+16+60+24+72) | yes | 72.8 / 91.2 | 1.0000 / 1.0000 | 0.9991 / 0.9901 | 1.0000 / 1.0000 | 0.9975 / 0.9709 | 310 ms | 380 ms |
| 40 | none | - | 220 (52+16+80+0+72) | yes | 53.8 / 67.6 | 0.9500 / 0.9500 | 0.9500 / 0.9500 | 0.9025 / 0.9950 | 0.9025 / 0.9344 | 20 ms | 90 ms |
| 40 | RED d1 | in-chunk | 300 (52+16+80+80+72) | **no** | 69.8 / 83.6 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 60 ms | 130 ms |
| 40 | RED d1 | own-chunk | 220 + 220 (52+16+80+80+72) | yes | 107.6 / 135.2 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 60 ms | 130 ms |
| 40 | RED d1+d2 | in-chunk | 380 (52+16+80+160+72) | **no** | 85.8 / 99.6 | 0.9999 / 0.9999 | 0.9778 / 0.9778 | 0.9991 / 1.0000 | 0.9567 / 0.9563 | 100 ms | 170 ms |
| 40 | RED d1+d2 | own-chunk | 220 + 220 + 220 (52+16+80+160+72) | yes | 161.4 / 202.8 | 0.9999 / 0.9999 | 0.9778 / 0.9778 | 0.9991 / 1.0000 | 0.9567 / 0.9563 | 100 ms | 170 ms |
| 40 | LBRR d1 | in-chunk | 260 (52+16+80+40+72) | **no** | 61.8 / 75.6 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 60 ms | 130 ms |
| 40 | LBRR d1 | own-chunk | 220 + 180 (52+16+80+40+72) | yes | 99.6 / 127.2 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 60 ms | 130 ms |
| 40 | DRED | in-chunk | 244 (52+16+80+24+72) | yes | 58.6 / 72.4 | 1.0000 / 0.9999 | 0.9971 / 0.9778 | 1.0000 / 1.0000 | 0.9914 / 0.9563 | 300 ms | 370 ms |
| 60 | none | - | 260 (52+16+120+0+72) | **no** | 41.2 / 50.4 | 0.9500 / 0.9500 | 0.9500 / 0.9500 | 0.9025 / 0.9950 | 0.9025 / 0.9344 | 40 ms | 110 ms |
| 60 | RED d1 | in-chunk | 380 (52+16+120+120+72) | **no** | 57.2 / 66.4 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 0.9950 | 0.9350 / 0.9344 | 100 ms | 170 ms |
| 60 | RED d1 | own-chunk | 260 + 260 (52+16+120+120+72) | **no** | 82.4 / 100.8 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 0.9950 | 0.9350 / 0.9344 | 100 ms | 170 ms |
| 60 | RED d1+d2 | in-chunk | 500 (52+16+120+240+72) | **no** | 73.2 / 82.4 | 0.9999 / 0.9975 | 0.9778 / 0.9667 | 0.9991 / 0.9950 | 0.9567 / 0.9344 | 160 ms | 230 ms |
| 60 | RED d1+d2 | own-chunk | 260 + 260 + 260 (52+16+120+240+72) | **no** | 123.6 / 151.2 | 0.9999 / 0.9975 | 0.9778 / 0.9667 | 0.9991 / 0.9950 | 0.9567 / 0.9344 | 160 ms | 230 ms |
| 60 | LBRR d1 | in-chunk | 320 (52+16+120+60+72) | **no** | 49.2 / 58.4 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 0.9950 | 0.9350 / 0.9344 | 100 ms | 170 ms |
| 60 | LBRR d1 | own-chunk | 260 + 200 (52+16+120+60+72) | **no** | 74.4 / 92.8 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 0.9950 | 0.9350 / 0.9344 | 100 ms | 170 ms |
| 60 | DRED | in-chunk | 284 (52+16+120+24+72) | **no** | 44.4 / 53.6 | 1.0000 / 0.9975 | 0.9901 / 0.9667 | 1.0000 / 0.9950 | 0.9807 / 0.9344 | 280 ms | 350 ms |

**Table S5.5b, 12 kbit/s voice**, every chunk signed (CC 5.3.3), relay verifies every chunk
| framing | redundancy | placement | plaintext per chunk (hdr+tag+payload+red+trailer) | fits 244 | wire kbit/s P2+P3 / today | 1 hop iid 400/200 | 1 hop burst 400/200 | 2 hops iid 400 (no repair / repair) | 2 hops burst 400 (no repair / repair) | added delay vs 20 ms | one-way est. |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 20 | none | - | 170 (52+16+30+0+72) | yes | 87.6 / 115.2 | 0.9500 / 0.9500 | 0.9500 / 0.9500 | 0.9025 / 0.9950 | 0.9025 / 0.9344 | 0 ms | 70 ms |
| 20 | RED d1 | in-chunk | 200 (52+16+30+30+72) | yes | 99.6 / 127.2 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 20 ms | 90 ms |
| 20 | RED d1 | own-chunk | 170 + 170 (52+16+30+30+72) | yes | 175.2 / 230.4 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 20 ms | 90 ms |
| 20 | RED d1+d2 | in-chunk | 230 (52+16+30+60+72) | yes | 111.6 / 139.2 | 0.9999 / 0.9999 | 0.9778 / 0.9778 | 0.9991 / 1.0000 | 0.9567 / 0.9709 | 40 ms | 110 ms |
| 20 | RED d1+d2 | own-chunk | 170 + 170 + 170 (52+16+30+60+72) | yes | 262.8 / 345.6 | 0.9999 / 0.9999 | 0.9778 / 0.9778 | 0.9991 / 1.0000 | 0.9567 / 0.9709 | 40 ms | 110 ms |
| 20 | LBRR d1 | in-chunk | 185 (52+16+30+15+72) | yes | 93.6 / 121.2 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 20 ms | 90 ms |
| 20 | LBRR d1 | own-chunk | 170 + 155 (52+16+30+15+72) | yes | 169.2 / 224.4 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 20 ms | 90 ms |
| 20 | DRED | in-chunk | 194 (52+16+30+24+72) | yes | 97.2 / 124.8 | 1.0000 / 1.0000 | 0.9999 / 0.9956 | 1.0000 / 1.0000 | 0.9997 / 0.9871 | 320 ms | 390 ms |
| 30 | none | - | 185 (52+16+45+0+72) | yes | 62.4 / 80.8 | 0.9500 / 0.9500 | 0.9500 / 0.9500 | 0.9025 / 0.9950 | 0.9025 / 0.9344 | 10 ms | 80 ms |
| 30 | RED d1 | in-chunk | 230 (52+16+45+45+72) | yes | 74.4 / 92.8 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 40 ms | 110 ms |
| 30 | RED d1 | own-chunk | 185 + 185 (52+16+45+45+72) | yes | 124.8 / 161.6 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 40 ms | 110 ms |
| 30 | RED d1+d2 | in-chunk | 275 (52+16+45+90+72) | **no** | 86.4 / 104.8 | 0.9999 / 0.9999 | 0.9778 / 0.9778 | 0.9991 / 1.0000 | 0.9567 / 0.9709 | 70 ms | 140 ms |
| 30 | RED d1+d2 | own-chunk | 185 + 185 + 185 (52+16+45+90+72) | yes | 187.2 / 242.4 | 0.9999 / 0.9999 | 0.9778 / 0.9778 | 0.9991 / 1.0000 | 0.9567 / 0.9709 | 70 ms | 140 ms |
| 30 | LBRR d1 | in-chunk | 207 (52+16+45+22+72) | yes | 68.3 / 86.7 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 40 ms | 110 ms |
| 30 | LBRR d1 | own-chunk | 185 + 162 (52+16+45+22+72) | yes | 118.7 / 155.5 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 40 ms | 110 ms |
| 30 | DRED | in-chunk | 209 (52+16+45+24+72) | yes | 68.8 / 87.2 | 1.0000 / 1.0000 | 0.9991 / 0.9901 | 1.0000 / 1.0000 | 0.9975 / 0.9709 | 310 ms | 380 ms |
| 40 | none | - | 200 (52+16+60+0+72) | yes | 49.8 / 63.6 | 0.9500 / 0.9500 | 0.9500 / 0.9500 | 0.9025 / 0.9950 | 0.9025 / 0.9344 | 20 ms | 90 ms |
| 40 | RED d1 | in-chunk | 260 (52+16+60+60+72) | **no** | 61.8 / 75.6 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 60 ms | 130 ms |
| 40 | RED d1 | own-chunk | 200 + 200 (52+16+60+60+72) | yes | 99.6 / 127.2 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 60 ms | 130 ms |
| 40 | RED d1+d2 | in-chunk | 320 (52+16+60+120+72) | **no** | 73.8 / 87.6 | 0.9999 / 0.9999 | 0.9778 / 0.9778 | 0.9991 / 1.0000 | 0.9567 / 0.9563 | 100 ms | 170 ms |
| 40 | RED d1+d2 | own-chunk | 200 + 200 + 200 (52+16+60+120+72) | yes | 149.4 / 190.8 | 0.9999 / 0.9999 | 0.9778 / 0.9778 | 0.9991 / 1.0000 | 0.9567 / 0.9563 | 100 ms | 170 ms |
| 40 | LBRR d1 | in-chunk | 230 (52+16+60+30+72) | yes | 55.8 / 69.6 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 60 ms | 130 ms |
| 40 | LBRR d1 | own-chunk | 200 + 170 (52+16+60+30+72) | yes | 93.6 / 121.2 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 1.0000 | 0.9350 / 0.9563 | 60 ms | 130 ms |
| 40 | DRED | in-chunk | 224 (52+16+60+24+72) | yes | 54.6 / 68.4 | 1.0000 / 0.9999 | 0.9971 / 0.9778 | 1.0000 / 1.0000 | 0.9914 / 0.9563 | 300 ms | 370 ms |
| 60 | none | - | 230 (52+16+90+0+72) | yes | 37.2 / 46.4 | 0.9500 / 0.9500 | 0.9500 / 0.9500 | 0.9025 / 0.9950 | 0.9025 / 0.9344 | 40 ms | 110 ms |
| 60 | RED d1 | in-chunk | 320 (52+16+90+90+72) | **no** | 49.2 / 58.4 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 0.9950 | 0.9350 / 0.9344 | 100 ms | 170 ms |
| 60 | RED d1 | own-chunk | 230 + 230 (52+16+90+90+72) | yes | 74.4 / 92.8 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 0.9950 | 0.9350 / 0.9344 | 100 ms | 170 ms |
| 60 | RED d1+d2 | in-chunk | 410 (52+16+90+180+72) | **no** | 61.2 / 70.4 | 0.9999 / 0.9975 | 0.9778 / 0.9667 | 0.9991 / 0.9950 | 0.9567 / 0.9344 | 160 ms | 230 ms |
| 60 | RED d1+d2 | own-chunk | 230 + 230 + 230 (52+16+90+180+72) | yes | 111.6 / 139.2 | 0.9999 / 0.9975 | 0.9778 / 0.9667 | 0.9991 / 0.9950 | 0.9567 / 0.9344 | 160 ms | 230 ms |
| 60 | LBRR d1 | in-chunk | 275 (52+16+90+45+72) | **no** | 43.2 / 52.4 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 0.9950 | 0.9350 / 0.9344 | 100 ms | 170 ms |
| 60 | LBRR d1 | own-chunk | 230 + 185 (52+16+90+45+72) | yes | 68.4 / 86.8 | 0.9975 / 0.9975 | 0.9667 / 0.9667 | 0.9905 / 0.9950 | 0.9350 / 0.9344 | 100 ms | 170 ms |
| 60 | DRED | in-chunk | 254 (52+16+90+24+72) | **no** | 40.4 / 49.6 | 1.0000 / 0.9975 | 0.9901 / 0.9667 | 1.0000 / 0.9950 | 0.9807 / 0.9344 | 280 ms | 350 ms |

#### S5.6 P1 as a link encoding (CC 4.4): the rebuild rule, the handle, the refusals, and the bytes

The spec is `Envelope.tla`, in Step + Env form, with variants `lowbits`, `nearest`, `arrival` and `spec`. It is written, and **not yet TLC-checked**; its rows (SX-*) are queued. The earlier framing/cost spec moved to `EnvelopeCost.tla`.

**(1) The `chunk_seq` rebuild rule** (exact).
- A compact chunk carries the low K bits of `chunk_seq`.
- The receiving end rebuilds the value congruent to those bits (mod 2^K) that is nearest to *last + 1*, where *last* is the highest `chunk_seq` it has accepted for that stream and epoch. This is RFC 9000's packet-number rule.
- The rule is exact whenever the true value lies within 2^(K−1) − 1 of last + 1.
- **The clock guard** makes that hold under any loss. The binding fixes the frame duration, so a stream sends at most one chunk a frame. If more than StaleT has passed since *last* was accepted, a compact chunk is refused (`compact_seq_stale`), and the sender's next full header resynchronises.
- With StaleT + Reorder < 2^(K−1) frames, no loss burst and no reordering within Reorder can mis-rebuild.
- The sender sends a full header for the first chunk of an epoch, after any pause, and at least every FullEvery chunks.
- **Window stated** [calc]. At 40 ms, StaleT 2 s (50 frames) plus 200 ms of reordering (5 frames) needs K = 7 (64 > 55). At 20 and 30 ms it needs K = 8.
- **The variants that mis-rebuild:**
  - `lowbits` (replace the low bits of *last*) is wrong at a wrap with reordering.
  - `nearest` without the clock guard is wrong after a loss burst of 2^(K−1) or more chunks.

**(2) Where the handle is fixed.**
- It is **derived, not assigned**: handle = H(binding_id, link_id) mod 2^8, computed by both ends from records both already hold. So it needs no control frame and no row beside the binding.
- A binding re-announced unchanged keeps its handle. A changed binding is a new binding_id, so it gets a new handle.
- If two held bindings collide on one link, neither travels compact there. Both ends see the collision, so there is nothing to negotiate.
- An epoch roll does not change the handle. One parity bit selects the current or the previous epoch, both held for the overlap.
- The `arrival` variant (each end numbers handles in the order it learned the bindings) is the one that can disagree, and it should fail RebuildIsIdentity and NoGuess.

**(3) Refusal names:** `handle_unresolved`, `handle_collides`, `epoch_not_held`, `compact_seq_stale`, `header_malformed`. Each is refused by name and never guessed. A link without the handle always takes the full 52 B header (FullHeaderAlwaysAccepted).

**Properties, each with a reach pair:**
- RebuildIsIdentity (ReachWrap, ReachReorder, ReachLongLoss)
- NoGuess (ReachUnresolved)
- NonceNeverReused
- FullHeaderAlwaysAccepted (ReachFull)
- the epoch roll (ReachRoll)

**The bytes** [calc].
- The compact header on the link is a form byte (so that length never selects a layout), a 1 B handle, and 1 B of parity plus 7 seq bits: **3 B in place of 52**.
- The trailer, the end-to-end tag and what the signature covers are unchanged. The receiver signs nothing new; it rebuilds the 52 B before any check.
- At 40 ms the compact encoding admits **16 kbit/s voice with a half-rate in-chunk copy: 211 B of plaintext, 52.0 kbit/s with P2+P3** (65.8 without). With DRED it admits up to 24 kbit/s (235 B, 56.8 kbit/s).
- At 30 ms, 12–16 kbit/s with one copy meets A4 (55–61 kbit/s); the 2 B seq field is then 8 bits (+1 B).
- At 20 ms A4 still fails (at least 74 kbit/s).

| framing | K bits needed | voice kbit/s | redundancy | plaintext | wire kbit/s P2+P3 / today | A4 (<=64, P2+P3) |
|---|---|---|---|---|---|---|
| 20 | 8 | 12 | LBRR d1 | 136 B | 74.0 / 101.6 | no |
| 30 | 8 | 12 | LBRR d1 | 158 B | 55.2 / 73.6 | yes |
| 40 | 7 | 12 | LBRR d1 | 181 B | 46.0 / 59.8 | yes |
| 40 | 7 | 12 | RED d1 | 211 B | 52.0 / 65.8 | yes |
| 40 | 7 | 12 | DRED | 175 B | 44.8 / 58.6 | yes |
| 40 | 7 | 16 | LBRR d1 | 211 B | 52.0 / 65.8 | yes |
| 40 | 7 | 16 | DRED | 195 B | 48.8 / 62.6 | yes |
| 40 | 7 | 20 | LBRR d1 | 241 B | 58.0 / 71.8 | yes |
| 40 | 7 | 20 | DRED | 215 B | 52.8 / 66.6 | yes |
| 40 | 7 | 24 | DRED | 235 B | 56.8 / 70.6 | yes |
| 60 | 7 | 12 | LBRR d1 | 226 B | 36.7 / 45.9 | yes |


#### ShedLiveness.tla: a shed relay child's view of the shedder (46.0) [TLC]

**Question.** After the relay hold sheds S's relay children, S's offers reach them at the non-child cadence: 2 s, up to 3.5 s. Offer-as-life is 2.5 s. Does a former child C, still receiving S's own stream through another parent P2, ever judge S, or P2, dead? And how long until C knows when S really dies?

**Spec.**
- `Step` is C's selector core, as coded on work/46.0 (`selector.rs`).
  - S stays a candidate while its last offer is within `down_silence` (5 s).
  - P2, subscribed, goes Suspected after 1.5 s of media silence and Down after 5 s, unless its silence is excused. Excused means P2's offer is within 2.5 s and carries S's stamp verified within 2.5 s.
- `Env` contains S (capped: its media is late or dropped, nondeterministically), P2 (S's own child, so S's stamps reach it each second, and its offers reach C each second carrying the latest stamp), and S's death at a chosen time or never.
- Variants:
  - `coded`: 2–3.5 s from the shed, `alm.rs` `update_relay_hold` and the offer loop.
  - `grace`: 1 s for 5 s after the shed.
  - `prehold`: 1 s, the baseline.

**Results** (up to 170,225 distinct states, depth 45, i.e. 11 s):

| property (reach pair) | coded | grace | prehold |
|---|---|---|---|
| NoFalseDeathAfterShed (ReachShedLong) | pass | pass | pass |
| ReachGapPastLife: S's offer gap exceeds 2.5 s | **violated (reached)** | violated (after the grace) | not reached |
| DeadDetectedWithin 4 s (ReachDeath) | **FAIL** | **FAIL** | **FAIL** |
| DeadDetectedWithin 5 s | pass | pass | pass |

**(a) The as-coded variant does not fail.** No false death is judged, although the offer gap past 2.5 s is reached. The 2.5 s window applies only to the offers of a *subscribed* parent, as the excuse for its media silence. A shed child is no longer subscribed to S. Its own-stream parent P2's excuse rides P2's own 1 s offers, carrying S's stamp, which reaches P2 at 1 s because P2 is S's own child. S's own offers to the shed child matter only for candidacy, and that window is 5 s, longer than the 3.5 s maximum gap.

The candidate is not blocked on this count. **The condition it rests on:** every node S receives from, or forwards S's own stream to, keeps the 1 s cadence. That is the F14a set in the offer loop. If an own-stream child were ever counted as a non-child, (a) would fail.

**(b) Detection by the selector is unchanged:** within 5 s of S's death in every variant, and not within 4 s in any. The leg-level detection is a different matter. It is the gap between Channel messages plus the retry ladder, and is not modelled here. On a shed child's leg it is up to 3.5 s plus the ladder, against 1 s plus the ladder before the hold: **at most 2.5 s later** [calc]. The grace variant buys back that 2.5 s only for its grace period.

#### The onion tier for 46: Route.tla, RouteWalk.tla, RouteProbe.tla, RoutePublish.tla

These are built to the Constitution's reading of 2026-11-29 (`FSD/TRANSPORT_PRIMITIVES.md` 7.3) in Step + Env form. Every property is paired with a reach invariant that is expected to be violated. **TLC status (2026-11-29).**
- **Route.tla is checked.** The spec passes all eight properties (117,611 distinct states, depth 15). The shipped variant fails six:
  - ResendAfterHold, depth 5;
  - RatesBeforeDecap, depth 4;
  - ExitNeverTrims, depth 4;
  - ExitHoldsNothing, depth 3;
  - NoMailboxIn46, depth 3;
  - AnonymousNeverRelays, depth 4.

  It passes ReplayRefused and RefusalsCounted. Every reach pair is violated in both variants.
- **RouteProbe.tla is checked.** `cover` passes both properties. `echo` and `returnh3` fail NoRelayBothEnds (depth 3) and OnlyGuardSeesSource (depth 2).
- **RoutePublish.tla is checked for two variants.** `fireforget` fails PublishDelivers and SenderLearns. `sameroute` fails FreshRoutePerRetry. The `spec` row is to be rerun after the no-route fix.
- **RouteWalk.tla is not yet checked;** it is queued.

**Route.tla: the relay accept order, the exit, and the anonymous node.**
- Accept order, step by step:
  1. shaped link;
  2. receiver rate per link;
  3. peel;
  4. period;
  5. replay CHECK;
  6. forward to the hold, or the exit for a final packet;
  7. replay COMMIT on accept.
- Exit:
  - a final packet: check the zero bytes and the bound, hand to the store's ordinary door, hold nothing;
  - mailbox and fetch: refused by name;
  - every refusal and every door answer is counted.
- Anonymous node: refuses every relay packet by name.
- As-built variant:
  - relay.rs inserts the replay tag before the hold and checks no rate before the peel;
  - runtime.rs:328 queues exits and evicts the oldest;
  - relay_decision lets a tier-active node relay;
  - RelayAction::Mailbox is accepted.
- Properties: ResendAfterHold, ReplayRefused, RatesBeforeDecap, ExitNeverTrims, ExitHoldsNothing, RefusalsCounted, NoMailboxIn46, AnonymousNeverRelays.

**RouteWalk.tla: who relays, the hop key, the walk, the floor.**
- Who relays is decided by held rows only: an announced transport_destination, owner-bound, and a valid hop key. An unowned node is never placed. A node keyed by its transit pair carries no valid hop key, and the `transitkey` variant shows it excluded.
- The walk:
  - guard: sticky, from the sender's own consented relay contacts, not under the floor;
  - hop 2: outside the rooms served, a seat only as last resort;
  - hop 3: from the fold;
  - one relay per owner, never the sender;
  - re-chosen each period, except the guard, which changes only when it stops answering.
- Floor: ≥ 3 answering relays at positions 2 and 3, counted before the choice. Below it the sender gets `onion_no_guard`, `onion_floor_hop2` or `onion_floor_hop3`, never a non-anonymous send.
- Variants: `deal` (pick_route over the layer deal), `transitkey`, `walk`.
- **Smallest population** [arithmetic, to be confirmed by the population rows]: the sender's guard (one answering consented contact) plus three answering relays of three further distinct owners. At least two of those three must sit outside the rooms the sender serves; the seat can be the third, as last resort. One seat plus k relay-offering contacts suffices when k ≥ 3 and at least two of the other contacts serve no room the sender serves. One seat plus three contacts that all share the sender's rooms does not: hop 2 then has only the seat.
- **The properties the layer deal should fail**, for CC: GuardSticky (the deal re-deals hop 1 each period) and GuardFromOwnContacts (hop 1 comes from a hashed layer, not the sender's own contacts). Hop2OutsideRooms also fails, since the deal has no room rule. Traces to follow from TLC.

**RouteProbe.tla: liveness from the sender's own probes.**
- The probe is the ruled default cover packet: a route that returns through the guard to the sender.
- A hop learns only its route neighbours.
- Properties: NoRelayBothEnds, OnlyGuardSeesSource.
- Variants:
  - `echo` (the sender dials each hop) should fail both properties;
  - `returnh3` (the cover comes home from h3) should fail both;
  - `cover` should pass.
- What a probe reveals:
  - to the guard, the sender (which it already knows);
  - to h2, the guard and h3;
  - to h3, h2 and the guard: nothing about either end.

**RoutePublish.tla: PublishDelivers.**
- A unit reaches the exit's hand-off, or the sender is told `onion_publish_failed`, within MaxTries × AckWait.
- The acknowledgement is the door's answer, sent back along a reply block for the sender's own return route.
- Each retry takes a fresh route.
- Properties: PublishDelivers, SenderLearns, ToldTruthfully, RetriesBounded, FreshRoutePerRetry.
- Variants: `fireforget` (as built) should fail PublishDelivers; `sameroute` should fail FreshRoutePerRetry; `spec` should pass.

**Proposed refusal tokens** (edge's to choose; for registration):

| where | tokens |
|---|---|
| accept order | `onion_unshaped_link`, `onion_rate_limited`, `onion_header_open_failed`, `onion_period_mismatch`, `onion_replay`, `onion_hold_deferred` |
| exit | `onion_exit_malformed`, `onion_exit_store_refused`, `onion_mailbox_unsupported`, `onion_fetch_unsupported`; counter `onion_exit_handed` |
| anonymous node | `onion_anonymous_not_relay` |
| route source | `onion_no_guard`, `onion_floor_hop2`, `onion_floor_hop3`; `onion_no_valid_hop_key` and `onion_unowned` as the reasons a candidate is not placed |
| publish | `onion_publish_failed` |

**Code contract.**

| model | Rust |
|---|---|
| `Route.StepSpec` | `OnionRelay::accept` (relay.rs:261) in the ruled order: a per-link onion rate check before `packet::peel`; `replay.contains` before the hold; `replay.insert` only on `RelayAction::Forward` or `Store` |
| `HoldCap` | `hold_bound` |
| exit | `OnionRuntime::push_exit` (runtime.rs:328) replaced by a hand-off to the store door that returns its answer; no `exits` queue and no `EXIT_QUEUE_BOUND` |
| mailbox / fetch | `RelayAction::Mailbox` becomes a refusal |
| anonymous node | `policy::relay_decision` returns `onion_anonymous_not_relay` when `OnionPolicy::enabled` |
| `RouteWalk.StepWalk` | replaces `sender::pick_route` with a walk over the relay set built from held rows (`onion_layers::is_relay` reading the `transport_destination` row, owner binding and hop key, persist#1181) and the sender's guard state; the layer deal (`LayerDeal`, `cap_factor`) is retired |
| `LAYER_FLOOR` | per drawn position |
| `RouteProbe` | `onion_liveness::LivenessFold::observe(relay, ProbeHome)` fed only by cover packets that come home through the guard; no hop echo |
| `RoutePublish.StepSpec` | a publish state machine beside `sender::build_publication` (reply block, AckWait, MaxTries, a fresh route per retry), told by `onion_publish_failed` |

## Decision table

Each row is one input a node actually has. It gives the state the row applies in, the action, the model action that does it, and where the code does it, or should. Paths are relative to the worktrees in the brief:

- **lev** = leviculum `Leviculum-punchdiag2` at c75fdeb01 (committed). "lev WIP" is that tree's uncommitted RTO-learning change.
- **edge** = `CIRISEdge-relay` at 5be3874 (committed). "edge WIP" is calls2's uncommitted `alm.rs` / `av_call.rs`.

The status column says one of three things:

- **implemented**: the code does what the model's all-on configuration does;
- **implemented differently**: the code does it, but differently (the difference is stated);
- **missing**: the code does not do it yet.

### The Channel (per leg, at the dialer)

| # | Input | State | Action | Model | Code | Status |
|---|---|---|---|---|---|---|
| C1 | a message's retransmit timer fires, tries < 5 | leg up | retransmit with a new attempt (a new packet, a new receipt); the wait is base·1.5^(tries−1), base = max(2.5·SRTT, 100 ms) | `TimerMsgs` retransmit branch | lev channel/mod.rs:1008-1075 `poll_with_inbound`, :935 `retransmit_due_ms`, :98 `calculate_timeout` | implemented |
| C2 | the timer fires at try 5 | no authenticated inbound since the first send, or the stale bound passed | tear the leg down `ChannelExhausted`; send LINKCLOSE | `TimerMsgs` → `TearDown(…, "exhausted")` | lev channel/mod.rs:1036; link_management.rs:4782-4805 | implemented |
| C3 | the timer fires at try ≥ 5 | an authenticated packet arrived after the first send, and now < first send + stale | hold: retransmit, each wait capped at 2 s | `Held`, the switch `Hold113` | lev channel/mod.rs:1034-1035 | implemented. **The model shows it rarely fires on call legs** (results R3): the only authenticated inbound on P>A is proofs, and at 1 Hz control the proof of the previous message has come back before the stuck one is sent, unless the queue is already longer than the offer interval. |
| C4 | a proof for the LATEST attempt | message outstanding | confirm, record authenticated inbound; a Karn sample only if it was the first try | `RecvProof` (valid, sample = −1 unless tries = 1) | lev link_management.rs:1729-1747, channel/mod.rs:878-934 | implemented |
| C5 | a proof for an EARLIER attempt | message outstanding | confirm it (the earlier copy was queued, not lost); record authenticated inbound; the later retransmits were spurious | `RecvProof` with `ReceiptsPerAttempt` | lev link_management.rs:198 `register` keeps every attempt (c75fdeb01); `confirm_delivery` :281 | implemented (c75fdeb01) |
| C6 | a proof that names its attempt k | message outstanding | an RTT sample = now − send time of attempt k; SRTT ← 7/8·SRTT + 1/8·sample, capped so the 5-try span ≤ the stale bound (RFC 6298 §2, §5; the Eifel/F-RTO detection of RFC 3522 §3.1 / RFC 5682 §2.1 gives the spurious count) | `RecvProof` with `RtoLearnsDelay` | lev WIP channel/mod.rs ~984 `mark_delivered_attempt`, ~1054 `srtt_cap_ms`; link_management.rs `confirm_delivery_attempt` :326 (WIP) | missing (uncommitted WIP) |
| C7 | a proof for a message already confirmed (another attempt's) | - | drop it, unauthenticated (its receipt was cleared on the confirm) | `RecvProof`: no idx | lev `confirm_delivery` clears the sequence's receipts | implemented. **Model note:** this also discards a valid RTT sample and an authenticated-inbound mark. A late duplicate proof is evidence the leg is alive; R5 asks whether it matters. |
| C8 | a first-try proof with a growing RTT | - | today: a Karn sample (EWMA) | `RecvProof` sample when tries = 1 | lev channel/mod.rs:887-899 | implemented |
| C9 | a LINKCLOSE arrives | leg up at the receiver | close it, `peer_closed` | `RecvClose` | lev link close path | implemented, but **#1030: on a direct path it may never arrive** (`CloseLost`) |
| C10 | nothing from the dialer for the stale bound (it is dead, or it tore down and its close was lost) | leg up at the receiver | close it, `stale` | `StaleLegs` | lev link.rs stale check (`stale_time_ms`, 2 × keepalive) | implemented; the bound is ~10 s at a short RTT (31 s measured in #1030 was a channel exhaustion, not stale) |

### The publisher (fan-out controller)

| # | Input | State | Action | Model | Code | Status |
|---|---|---|---|---|---|---|
| P1 | per watch tick, per out-leg: age of the oldest unproved Channel message (age measured from the first watch tick that saw that sequence) | - | the leg is stalled if age ≥ 400 ms; the uplink is stalled if ≥ 2 legs are | `PWatch` (`obs`, `stalled`, `det`) | edge av_call.rs:5788-5815 | implemented. The age is sampled every 250 ms, so the verdict is 0–250 ms late, and it resets when the oldest sequence is confirmed. edge WIP adds "every leg with something unproved is backlogged" (a veto) and the leg's own `min_rtt`. |
| P2 | the stall verdict rises | children > 1 | shed now to one child (LIFO); latch the verdict 2 s past its last detection | `PWatch` with `ShedOnVerdict` | edge WIP `set_uplink_stall` → `fold_egress_window`; today alm.rs:382-386 only sets a flag | implemented in edge WIP (uncommitted) |
| P3 | the egress window closes | the stall flag holds | read the window congested at one stream's room and shed LIFO to the room | `Window` congested branch | edge alm.rs:1588-1636; admission.rs:806-920 | implemented: the room can be zero (F4); edge WIP gives the own stream one + reserve + external |
| P4 | a shed's victims | - | notify each (`Shed{OverCommitted}`) and **keep feeding it until it moved** (make-before-break) | `ShedTo` with `ShedDrains` | admission.rs:905-914 removes the victim from the ledger at once, with no drain; `shed_all_draining` admission.rs:396 is the drained form (relay-off, tier 2) | **missing** for the stall/over-commit shed |
| P5 | the shed notice itself | P's uplink is the congested queue | it rides the same FIFO: it arrives a queue delay later | `SendEach(… "shed")` into the FIFO | edge alm.rs:1622-1634 → the leg's Channel | implemented as the only path. **Model note:** no faster path exists. A kept child could tell the others (it is uncapped). |
| P6 | the egress window closes | no stall, someone was refused since the last window (demand) | room + 1 stream | `Window` clean branch | admission.rs:854-875 (additive increase) | implemented |
| P7 | the egress window closes | no stall for `CEILING_STALE_MS` | forget the ceiling (back to the probe allowance) | `Window`, `CeilingStale` | admission.rs:877-886 | implemented (60 s → 120 s doubling in code; scaled in the model) |
| P8 | call start | - | room = InitFanout (1); widen by P6 as clean windows prove capacity | `Init` room with `SlowStart` | today alm.rs:322-323 `set_probe_streams(min(N−1, 8))` | **missing** |
| P9 | offer timer | stalled | offer only every 5 s (an offer only queues behind the backlog) | `OffersOver` (`StallOfferEvery`) | edge alm.rs:1716-1721 | implemented. **Model note:** fewer messages on P's legs also means fewer proofs, so the #113 hold has less evidence and RTO learning gets fewer samples (R3). |
| P10 | a subscribe from a listener | room > children | admit, and append to the admission order | `PAdmit` | admission.rs `request` | implemented |
| P11 | a subscribe | no room | refuse; set demand | `PAdmit` refuse branch | admission.rs `request` (capacity refusal → demand) | implemented |
| P12 | an unsubscribe | - | drop the child and any drain | `Handle` "unsub" | admission.rs:798 `release` | implemented |
| P13 | a leg of P's goes down | - | release the child (`on_child_link_down`) | `ChildDown` | edge alm.rs:756-767 | implemented |

### The listener (selector)

| # | Input | State | Action | Model | Code | Status |
|---|---|---|---|---|---|---|
| S1 | a Shed from its parent | that parent is its primary | drop it; back the parent off 2 s; remember it drains (to unsubscribe once moved) | `OnShed` | edge alm.rs:1363-1369; selector.rs:540-570 `on_shed` | implemented |
| S2 | its parent's media leg closed (it sees the close) | parent set | fail over | `LWatch1` first branch | selector.rs:515 `on_link_down` (+ the next tick's failover) | implemented |
| S3n | the primary is LOST (its link down, or silence) | - | ask P at once (backoff and P's offered room ignored); P with no primary admits whatever its room | ask P at once after P SHED this node: in the model "ask after shed" starves 128/160 after a lift and leaves listeners parentless past the bound with the cap held; the narrowed rule gives FullFanOut 160/160 | `AskAfterLoss` vs `AskAfterShed`; `PrimarylessAdmit` | edge release 67529ad | implemented (narrowed) |
| SU | this node lost its primary X (link down or silence) | choosing a new primary or promoting its standby | a member whose LAST offer names X as its own upstream is no candidate until a fresh offer after the loss shows another, healthy upstream; if every candidate is excluded, wait (S3n: ask P) | promote a standby that shares the lost upstream: in the model, A and B on a starved C, each the other's standby, promote each other and loop (LoopFree violated without SU, holds with it) | `SUExcluded` in `Viable` and in the promotion; offers carry `up` | selector promotion + offer ancestry | **missing** (ruled) |
| SD | this node drops its parent for SILENCE (nothing new on any path) | - | unsubscribe the old parent as it drops it | keep the old parent's commitment: P keeps a starved child it cannot reach in its ledger, so its room stays full and it is not primary-less, refuses everyone, and listeners strand (model: Stranded 48–56/160, parentless up to 18.5 s, with or without SU) | `SilenceUnsub` | selector silence failover | **missing** |
| BR | a parentless member with nothing pending and no candidate | - | ask P every 2 s (the bridge renewal) | — | `BridgeEvery` | edge bridge renewal | implemented |
| S3 | no parent, nothing pending | a viable candidate: an offer within 5 s with forwarding and room, both legs up, not backed off, not a descendant | subscribe: P first (direct_first), else a relay | `LWatch1` → `Subscribe` | selector.rs:960 tick (join, failover, R3) | implemented differently: the code scores candidates within a 10 % band and adds a join jitter |
| S4 | an Admit | the subscribe is pending to that node | that node is now the parent; unsubscribe the old one; unsubscribe a draining P | `OnAdmit` | selector.rs `on_decision`; alm.rs:1663-1700 (told_publisher, draining_parent) | implemented |
| S5 | a Refuse | the subscribe is pending | back that node off | `Handle` "refuse" | selector.rs `on_decision` | implemented |
| S6 | a subscribe with no answer | pending past `SubTimeout` | give up; back off | `LWatch1` second branch | selector.rs request timeout | implemented differently (the code's timeout is in the selector's link state) |
| S7 | P's offer shows room | on a relay; the dwell has passed | move back to P (make-before-break: keep the relay until P admits) | `LWatch1` voluntary branch | selector.rs:1256-1300 (hysteresis + dwell) | implemented differently (the code compares scores with 1.2× hysteresis) |
| S8 | a parent's silence | no other path delivers either | nothing (the stream is idle, not the parent dead) | not modelled (see abstraction 8) | selector.rs tick `idle_aware` | implemented. **Model note:** a listener shed without a drain hears nothing until the shed notice arrives, a queue delay later. |
| S9 | a relay's offer | - | remember it (candidacy for 5 s) | `Handle` "offer" | alm.rs:1371-1400 | implemented |

### Legs (lifecycle)

| # | Input | State | Action | Model | Code | Status |
|---|---|---|---|---|---|---|
| L1 | a leg torn down at its dialer | - | release the direct path (one free re-punch per base period); schedule the redial | `TearDown` (pathAt, dialAt) | edge direct_path.rs:913 `link_closed`; av_call.rs:3978-3986, :4805-4809 | implemented |
| L2 | a redial is due | the path is not back yet | the dial fails; the backoff doubles 1→8 s | `RedialOver` failure branch | edge av_call.rs:4253-4285 | implemented (F6: 15.5 s to recover) |
| L3 | the path is back (re-punched) | the leg is down | **dial now** | `DialDue` with `RedialOnPathUp` | none | **missing** |
| L4 | a new leg is up | - | a fresh Channel (SRTT unknown) | `RedialOver` success | lev link establish | implemented. **Model note:** the learned delay is lost with the old link: the new leg starts at the 100 ms floor, into a queue that may still be long. |

### Rows the model added (missing in code)

| # | Input | State | Action | Model | Code | Status |
|---|---|---|---|---|---|---|
| N1 | the timer fires at try ≥ 5 | an authenticated packet from the same PEER on any leg arrived after the first send | hold, as C3 | `Held` with `PeerLiveness` (`peerAuth`) | lev: extend `poll_with_inbound`'s `authenticated_inbound_ms` to the peer's newest authenticated time across its links (link_management.rs:4692-4715 passes per-link today) | **missing** |
| N2 | a chunk of P's stream arrives directly from P, `now − source_ms ≥ 300 ms` | this node is P's child and not P's first child; a relay offers room | subscribe to the relay; keep P until it admits; then unsubscribe P with reason "late" | `LWatch1` ReceiverMoves branch, `OnAdmit` (`unsub_late`) | edge alm.rs `on_chunk` (has `source_ms`) → selector; a `late` unsubscribe code in C3 (wire.rs) | **missing** |
| N3 | a "late" unsubscribe | - | drop the child; room = current children; congested now; probe backoff + 1 (max 2) | `Handle` "unsub_late" | admission.rs (a new input beside `on_egress_window`) | **missing** |
| N4 | the egress window closes, no stall | the room may widen (demand, or the SlowStart probe) | widen by at most one stream, and only after 2 windows × 2^fails since the last congestion or widening; a widening after one that held steps fails down | `Window` (`calm`, `probeFails`) | admission.rs:854-875 (demand additive increase has no backoff today) | **missing** |
| N5 | P's first child | - | P tells each child its admission rank (or "first") in the Admit, so only the others move on N2 | `first` read from P's order | wire.rs Admit; selector | **missing** (wire addition) |

### The shipping set for 45.2.0: ReceiverMoves on the hash rank (RM), the review's rules (F)

Each row also states what the code must never do. Code refs are edge at 5be3874 unless marked.

| # | Input | State | Action | Must never | Model | Code | Status |
|---|---|---|---|---|---|---|---|
| RM1 | a chunk of P's stream: its signed `source_ts_ms` vs the local wall clock | any | latency = (wall − source) − floor, where floor = the per-stream minimum offset | use an unsigned or relay-supplied time; **re-anchor the floor while the stream is late** (today the floor is replaced once it is 30 s old: after 30 s of queueing the late signal reads 0) | `Media1` (`rxDelay`; the model has no clock skew) | alm.rs:1086-1112 (`on_chunk`, `min_offset`) | implemented; the floor rule is **missing** |
| RM2 | latency of P's stream delivered directly by P ≥ 300 ms, **sustained** (two readings, not falling: one sample made two children leave at 1.5× where one would do, R13) | primary = P, nothing pending, not spared (RM4), a member other than P offers the stream with room and is not a descendant | subscribe to it; keep P until it admits | move when every source is late (RM6); move when spared; move to a stale offer (> 5 s) or to one without room; move twice in one late episode | `LWatch1` ReceiverMoves branch | beside the selector tick (selector.rs:960) or alm.rs tick C4/C6 | **missing** |
| RM2b | (the target of a late move) | - | ask only the spared direct child of P, or a member at depth ≥ 2 | ask a direct child of P that may itself move: two late movers can ask each other at the same moment, both admit, and they form a loop P's stream reaches neither (found in edge feat/receiver-moves 2ed5236). **The model cannot show this race:** listeners are evaluated in a fixed order within a tick (abstraction 1) | `LWatch1` (the model's `Chain` check only works sequentially) | edge feat/receiver-moves 2ed5236 | implemented there |
| RM2c | (the sustained reading) | a queued child | judge lateness over a COUNT of chunks (e.g. the last N), not a clock window | judge over 250 ms windows: a queued child receives only its share (~13 chunks/s at 3 copies into 1.3), so windows are often empty | not modelled (one reading per watch tick) | edge feat/receiver-moves | implemented there |
| RM4b | (the spare's knowledge) | the relays' periodic offers are lossy (≈25 % of periodic C3 sends failed on loopback; the relay offers went last in each burst) | rotate the send order; spare only on offers fresher than the down-silence | spare on missing offers: two children each believe they are the kept one | not modelled (no offer loss) | edge (order rotated) | implemented there; **model owes an offer-loss action** |
| RM3 | the Admit from the new parent | pending, a late move | switch primary, then unsubscribe P fully (the departure is the congestion signal, RM5) | unsubscribe P before the admit; **keep P as a (fed) warm standby after a late move**: the selector's make-before-break demotes the old primary to standby, and a standby of an opaque or audio stream gets every chunk (alm.rs:31-32), so the load P was shedding stays (F12; the shipping set collapses 144/144 with it) | `OnAdmit` | selector `on_decision`; alm.rs:1180-1200 | **missing** |
| RM4 | the room's members, P's stream id | any | rank = order of hash(stream id ‖ member key). P's stall shed keeps its lowest-ranked direct child. A receiver is spared if it is the lowest-ranked of the members it believes are P's direct children: itself, and every member whose latest offer for the stream shows P as its parent (offers carry depth and ancestry) | let P keep a different child than the receivers spare; leave P with zero direct children; spare on a stale offer | `ShedTo` with `HashRank`; `LWatch1` `spared` (`RankScope`) | admission.rs:905-914 (LIFO today); selector (offer ancestry) | **missing** (no wire change; the scope variants are reported in Results) |
| RM5 | an unsubscribe from a direct child while the stream is live | - | treat it as a late departure (no reason on the wire): drop the child; room = current children; congested now; probe backoff + 1 (max 2) | widen sooner than 2 windows × 2^fails after it | `Handle` "unsub_late" / `DepartureHolds` | alm.rs:1341-1346 → admission.rs (a new congestion input) | **missing** |
| RM6 | latency ≥ 300 ms from P, AND latency ≥ 150 ms from every other source this node hears | - | no move (it is this node's downlink) | move. In a one-publisher room there is no other source, so allow the move: RM2 requires primary = P, so it does not repeat | `OwnDownlinkGuard` | - | **missing** |
| RM7 | P's offer shows room | on a relay, the dwell has passed | move back to P, make-before-break | return while P's offer has no room | `LWatch1` voluntary branch | selector.rs:1256-1300 | implemented |
| SS1 | the live publisher's start | - | room = 2 (probe 2); after a stall, no widening for 10 s, restarting from one stream; then one stream per 2 windows × 2^fails | widen twice in one window | `Window` with `SlowStart`, `InitFanout` = 2, `StallHold` = 100 | committed by the implementer (per the lead) | implemented (not read here) |
| E1 | P's media egress for a stream | the stall verdict is latched, or a late departure is less than a window old | at most ONE copy: the primaries P kept; a standby gets nothing; a stall shed leaves no standby | feed a standby a full copy of an opaque or audio stream under congestion | `Publish` with `StandbyFeed` = "fix2"; `EgressOneCopy` | edge av_call.rs ~4661 (standby feed), alm.rs:31-32 (the contract) | **missing** (the lead's fix + the late-move rule) |
| E2 | a shed | P has any subscriber | keep ≥ 1 primary: a second shed never takes the last primary, whatever standbys the first left | let a standby's commitment eat the one-stream room | `ShedTo` (`room1`); `OnePrimary` | admission.rs:905-914; alm.rs fold | **missing** |
| B1 | a periodic control burst is due (the 10 s binding re-announce: ~10 hybrid-signed parts per leg) | any | send it so that the round never adds more than about one retry ladder (≲ 1 s) of queue at the current capacity: pace the parts across the period (≈ 1 s per part, not REANNOUNCE_PART_GAP = 50 ms); a repeat part is never retransmitted (it gets a deadline, leviculum#94); skip a backlogged leg, a bounded number of rounds. Better: receiver pull instead of a periodic repeat | let one burst put more than the ladder in front of the media and proofs: every listener's leg toward P then sees no fresh evidence and is torn, even with PeerEvidenceHold (F13: the model collapses 156/156); let a held part's retries re-enter the queue at full size | `Reannounce` (`BindEvery`, `BindPace`, `BindExpire`, `BindSkip`) | av_call.rs `reannounce` / `send_binding_paced`; av_chunk_auth.rs:493 `BINDING_REANNOUNCE` | **partly**: the skip exists in calls2's tree (av_call.rs:5290-5310), unbounded; pacing at 1 s and expiry are missing |
| D1b | (both sides of a leg) any node that receives from a peer, **and a relay toward each of its children** | its own leg to that peer | ≥ 1 fresh Channel message per second on it, a SILENT listener included (no own stream to offer) | let a leg carry nothing periodic: under FreshEvidence + ConditionalRto the other side's next message then runs the cold ladder into the queue (F14a) | `OffersOver` with `KeepFresh` (`SilentListener` models the gap) | edge alm.rs offers (1 Hz, own stream only) | **missing** |
| T1 | this node's OWN leg toward its parent is torn | parent set | the parent is lost: fail over (as when the parent's media leg closes) | wait for the parent's media leg to close or go stale (10 s) | `LWatch1` (parent lost on `~up[<<l, parent>>]`) | selector.rs:515 `on_link_down`; its callers in av_call.rs (leg close → alm) | **check** (F14b) |
| T2 | a primary that delivers nothing new while no path delivers | - | re-subscribe ONLY if a viable candidate exists; P directly if P has no primary, whatever its last offer said | drop the parent with nowhere to go: the model's literal rule (`TreeRepair`) strands a listener in 80/160 where the plain failover recovers 160/160 | `TreeRepair` | selector.rs tick (idle-aware silence) | **missing (and the naive form is harmful)** |
| E3 | a new leg, under a latched verdict | the leg has no datagram capability yet | send it no media until it has; media is datagrams only | carry media on the reliable Channel (seen: 140–250 kbit/s with zero datagrams) | not modelled (media is always datagrams here) | edge av dispatcher fallback | **missing** |
| B2 | P's non-media control egress | the verdict is latched | at most about ¼ of (cap − one copy). At a 250 kbit uplink with a ~190 kbit copy that is ≈ 15 kbit/s; everything else waits, except answers and the D1/D1b keep-fresh message | exceed it: at ½ of the leftover the model has teardowns (3–8 %) and a 1.4–2.9 s queue at the end of the cap; at ¾ or more the queue never drains (edge measured 10–60 kbit/s) | `CtrlBg` sweep | edge A/V control (offers, bindings, caps, acks) | **missing** |
| FR | (the probe backoff's fail count) a congestion; a widening that survives; a clean window that carried more than the congestion ceiling; the staleness | - | (1) congestion while the latest change was a widening: fails + 1, recording that step's time-to-fail; (2) fails − 1 only when a widening has survived max(its backoff wait, k × the longest time-to-fail since the last reset); (3) the clean over-carry resets fails and the time-to-fail (the raise itself stays + 1 stream per dwell); (4) so does the staleness; (5) fails ≤ 6; steps = committed + reserve + external + one stream; an over-committed shed counts as a failed probe | forgive a step at the dwell when steps fail slower than the dwell (the code's 1→2→1→0 cycle); with k = 0 the model's probes run at a constant 17 s for 260 s | `FailRule`, `TtfFactor` (k), `StepUp`, `FailBump` | admission.rs N4 | **being built** |
| RO2 | (the combined re-open rule, as built: supersedes RO + PAD) a Capacity refusal; a window; an admission | P's uplink also carries relayed streams | demand only if no verdict is latched, the asker was not shed by this admission within the dwell, and (no congestion-learned ceiling or drained); demand lapses after a dwell. "Drained" means every out-leg queue < 150 ms and nothing outstanding, for 2 clean windows. Then one stream per dwell under N4 (fails ≤ 6, 128 s); the never-congested path is unchanged (two clean windows); staleness 60 s is the backstop. Admission only if it fits beside everything committed (own + relayed); never shed an existing child without a congestion verdict or a named preemption | today's over-committed shed with no verdict (relay admissions grow, the own stream's limit falls): in the model it sheds after the lift and leaves P with no child (KeepsOneChild, NoShedAfterLift violated); let the clean-window raise reopen several children in one tick (OneJoinAtATime violated with it, holds without) | `Reopen`, `OverCommitShed`, `CleanRaise`, `ExtCopies`, `ProbeFailsMax` | admission.rs:974 (demand), ~1064 (clean raise), hard_limit | **being built** |
| RO | (how a publisher re-opens after congestion: PAD + refusal as demand) a Capacity refusal | - | the refusal counts as demand only if no verdict is latched, the asker was not shed by P within the last dwell, and either no ceiling was learned from congestion or the uplink has been drained for the hold. Demand is served under the N4 backoff (one stream per dwell after congestion, PAD), EXCEPT the fast path: a REPEAT ask (the same member refused within 4 s) to a publisher that has never learned congestion is served at the next window | grow while latched, toward a member P just shed, or on an undrained congestion ceiling; serve every first refusal at once (in the model that widens to full fan-out before a mid-call cap and starves 60/160 when it lands) | `DemandGuard` (`counts`, `repeatDemand`); `ProbeAfterDrain` | admission.rs demand (capacity refusal → demand) | **missing** (proposed) |
| PAD | P's uplink measurably drained (no queue, nothing outstanding on its legs) continuously for `DrainHold` | a congestion-learned ceiling holds the room; no stall verdict latched | stop capping the probe by that ceiling: widen one direct child per dwell, each step under the N4 backoff (a stall after a step is a failed probe and doubles the wait); keep the 60 s staleness as a backstop | widen while the verdict is latched; widen more than one child per dwell; let the stale ceiling reopen the whole room at once (the minimum set without it violates OneJoinAtATime: children rejoin together) | `Window` (`ProbeAfterDrain`, `drainedSince`, `DrainHold`); `OneJoinAtATime`, `ParentedThroughout` | edge admission.rs ceiling + CEILING_STALE_MS | **missing** (ruled 11-25) |
| D1 | P's offer timer while the verdict is latched | a leg with nothing unproved | still send something fresh on that leg at ≤ 1 s (the offer, or a small frame) | hold every leg's control to 5 s: dead-peer detection on P's legs then stretches to ≈ 5 s + the cold ladder (R10) | `OffersOver` (`StallOfferEvery`) | alm.rs:1716-1721 | **missing** |
| F1 | a packet on a leg | - | it is evidence of the peer only if it advances state: a Channel frame with a new sequence; a proof for an outstanding receipt; a new chunk | count a replayed frame, a duplicate attempt or a retransmit of an old sequence | `FreshEvidence` (`RecvCtrl`, `RecvProof`, `Media1`) | leviculum (review, being built) | being built |
| F2 | (a coupling) | FreshEvidence is on | per-attempt receipts MUST be on | ship F1 without per-attempt receipts: a shed child's leg toward P then has no fresh evidence, and the collapse is back (Results) | `ReceiptsPerAttempt` | leviculum c75fdeb01 | implemented |
| F3 | a message's timer | no fresh evidence since its first send | the cold ladder (100 ms floor, ≈1.3 s) | use the learned SRTT for a peer that has shown nothing since the message was sent | `ConditionalRto` | leviculum (review, being built) | being built |
| F4 | (an adversary) an on-path party replays recorded frames of a dead peer | - | nothing: replays are not fresh | hold a link on a replay | `ReplayAttack` | - | checked (Results) |
| F5 | (an adversary) an on-path party withholds one node's proofs | the peer is alive and sends fresh traffic | the hold rests on that traffic | tear down a link whose peer is visibly alive; hold one past the stale bound | `DelayProofs` | - | checked (Results) |

### Not in the model, but on this path

| # | Input | Action owed | Code | Status |
|---|---|---|---|---|
| X1 | `publish()` blocked 45–60 ms per call under the cap (retries of refused sends under the publisher lock) | never hold the publisher lock across a settle/ramp retry | edge av_call.rs:2934 (lock), `send_pieces` :3894; dispatcher MEDIA_RAMP / CONTROL_SETTLE / C3_SETTLE (realtime_av_dispatcher.rs:548-556) | missing (F8, calls2 owns it) |
| X2 | a receiver-side delivery report (arrival times per chunk) | would give the publisher a delay signal on datagram legs (RFC 8888-style) without waiting for Channel ages | path_meter.rs:402 "Limit: datagram legs"; CIRISEdge#975 | missing |

## Trace conformance

A recorded run conforms when the model, configured with that run's pins, can reach a terminal state that makes the same observations.

**What a run records.** These are the observables edge already prints:

- the `ciris_edge::link_close` lines, each with its node, direction, plane, peer and reason, timed from the `G8 cap on` line;
- the witness's context line `[G8] capped publisher: …`: first teardown per node, parents, P's children, the ALM counters `shed` and `alm_uplink_stall`, and frames heard.

**What the model prints.** Every terminal state prints `Observed` beside its outcome. `run_matrix.py` writes each distinct observation to `OUTDIR/<scenario>.observed.txt`. The fields:

| Field | What it holds | Edge counterpart |
|---|---|---|
| `first_torn[n]` | the first tick a leg was torn down at node n (exhausted as dialer, stale as receiver) | the witness's `torn_down` (channel_exhausted, timeout, stale) |
| `exhausted` | legs torn by retry exhaustion | `channel_exhausted` |
| `direct`, `relayed` | P's direct children and the listeners on a relay, at the end | — |
| `sheds`, `verdicts` | sheds made and verdict rises | `shed`, `alm_uplink_stall` |
| `heard_pct` | per listener, heard as a percent of what P published | — |

**The check.** `trace_check.py OBSERVED RUN.json` reports CONFORMS with a witness observation, or the nearest observation and the fields that differ. Times match within ±3 ticks, which covers the witness's 100 ms sampler and the model's rounding. `--log EDGE.log` reads `first_torn` and `exhausted` straight from the test's stderr: the link_close lines, minus the cap line's time.

- **A run that does not conform is a finding.** Either the code does something the model does not have, or the run was not the configuration it claims.
- **Why this check and not a TLA+ trace spec.** A full trace spec (each logged event as an action constraint) would need every Channel event to be logged. Edge logs only closes and counters, so the projection check above is the strongest one the logs support.
- **What would make it stronger.** Log leviculum's `channel: max retries exceeded` with seq and tries, plus each leg's last authenticated inbound before its teardown (the instrumentation asked for in leviculum#113). Then per-leg traces could be checked event by event.

**The first two traces** are in `recorded_runs/`; results are in [Results](#results).

- `run1_c8699c3d6.json`: from the leviculum#113 comment of 2026-11-24 01:23Z. Per node, the first teardowns were P 1.82 s, A 2.13 s, B 2.13 s, C 1.72 s. 6 exhausted, P had 0 direct children, all 3 listeners were on relays, shed 0, alm_uplink_stall 1, heard ~21 %.
- `run2_c75fdeb01.json`: only the brief's ranges were available. First teardown at 2.17–2.73 s, the listeners' legs toward P first, P sheds to one child. No per-node file was available to this model (asked calls2; see the report).

**Results of the check** (scenarios `pin-c8699c3d6`, `pin-c75fdeb01`, and `conf-run1` / `conf-run2` with the cap held to the end):

- **Run 2 conforms.** A reachable observation has every listener's first teardown inside 2.17–2.73 s and the listeners' legs toward P torn first (`conf-run2`).
- **Run 1 does not conform.** C's first teardown at 1.72 s is earlier than any listener teardown the model reaches (≥ 2.3 s): a listener's message needs more than the 1.3 s ladder of queue delay, and the queue grows 1.25 s per second. Two candidates:
  - P's uplink carried more than three copies plus control in that run (bindings, attendance re-announces);
  - C's teardown was on a link the model lacks (its identity link through T).
  - Run 1 predates per-link logging, so the lead classed it as under-instrumented rather than a model gap. It stays open until an instrumented run shows the same early teardown.
- **The per-link logs** of the later runs were requested from the calls agent and had not arrived when this was written. `trace_check.py --log` reads them directly once they do.

## References

Each reference below was fetched from rfc-editor.org on 2026-11-23 and read for the claim it is cited for. Where the fetch showed only a summary of a section, not its text, the citation is marked **[summary]**: treat it as less certain. Anything not fetched is marked **unverified**.

| Ref | Section | What it says | Where it applies here |
|---|---|---|---|
| RFC 6298 | §3 | Karn: "RTT samples MUST NOT be made using segments that were retransmitted", except "when the TCP timestamp option is employed" | C4/C8 (today's Karn sample); C6 is the timestamp exception: an attempt-tagged proof is unambiguous |
| RFC 6298 | §2 (2.4), (2.5) | RTO SHOULD be rounded up to 1 s; a maximum MAY be placed, at least 60 s | leviculum's 100 ms floor is far below 2.4, which is why a 1.3 s queue exhausts 5 tries; the SRTT cap (C6) is a maximum in the 2.5 sense, tied to the stale bound |
| RFC 6298 | §5 (5.5) and the note after 5.7 | back off the timer (doubling); a new sample after backoff may collapse RTO back down | leviculum backs off ×1.5 (C1); C6's samples are what lets the timeout follow the queue up and back down |
| RFC 3522 | §3.1, §3.2 step 4 | Eifel: if the first acceptable ACK after a retransmit echoes a timestamp older than the retransmit's, the retransmit was spurious | C5/C6: a proof naming an earlier attempt is that detection |
| RFC 5682 | §2.1 | F-RTO: after an RTO, send new data; if the next ACKs acknowledge data that was not retransmitted, the timeout was spurious | the same detection by other means (C6's spurious count) |
| RFC 7323 | §4.1; App. H **[summary]** | timestamps measure "the RTT of virtually every packet acknowledged"; with timestamps the retransmission ambiguity is removed | why every attempt-tagged proof may be a sample (C6) |
| RFC 9002 | §3, §4.2, §5.1 | QUIC packet numbers never repeat; retransmitted data goes in a new packet with a new number, "removing ambiguity about which packet is acknowledged"; an RTT sample when the largest acknowledged is newly acknowledged | the per-attempt receipt (C5) is exactly a fresh packet number per attempt, so the ACK names the transmission |
| RFC 9002 | §6.2 | a PTO expiration "does not indicate packet loss"; PTO = srtt + max(4·rttvar, granularity) + max_ack_delay, doubling | the Channel tears a link down on timer expiry alone; a timeout is not evidence of a dead peer (NoSpuriousTeardown) |
| RFC 9000 | §12.3, §13.3 **[summary]** | a packet number is never reused; lost frames go in new packets | as above |
| RFC 8085 | §3.1, §3.1.3, §3.1.5 | a UDP application SHOULD control its rate; low-volume traffic SHOULD NOT send more than one datagram per RTT on average; "SHOULD implement a congestion control scheme that provides a prompt reaction to signals indicating congestion", taking into account "both the loss rate and the response time" | the media plane's obligation: P5/P2 (prompt shed) and X2 (a delay signal for datagram legs) |
| RFC 8085 | §3.1.1 | "Latency samples MUST NOT be derived from ambiguous transactions"; timer expiry "MUST be interpreted as an indication of congestion" | C6 removes the ambiguity, so the samples are allowed; P1 reads the Channel's expiries as congestion |
| RFC 8085 | §3.1.10; RFC 8084 §1, §3.1 item 5, §4 req. 6 | a circuit breaker terminates or "significantly reduces" a flow under persistent congestion, over several measurement intervals, and "MUST be constructed so that it does not trigger under light or intermittent congestion" | the Channel's exhaustion teardown acts as a circuit breaker on ONE interval (1.3 s), which is the defect; the shed to one child (P2) is the "significantly reduce" response |
| RFC 8298 | §3.1, §4.1.1.1 | SCReAM: the window grows while qdelay < a target (typically 50–100 ms; QDELAY_TARGET_LO 0.1 s) and decreases otherwise | the kind of signal P1 approximates: P1's 400 ms "unproved" age is a qdelay above target, measured late |
| RFC 8698 | §3, §4.2 | NADA: an aggregate congestion signal from queuing delay (d_fwd − d_base), ECN and loss | as above; a receiver-side report (X2) would give d_queue directly |
| RFC 8888 | §3, §3.1 | per-packet feedback: sequence, arrival time, ECN | X2, the receiver-side delivery report (CIRISEdge#975) |
| RFC 8836 | §2 req. 1, 1.c, 4, 4.a, 10 | as-low-as-possible delay; react to congestion "on the order of a few RTTs … likely within a second"; adapt quickly at the start of a flow, slow-start or history or probing allowed; treat missing feedback as possible overuse | P2 (shed within a second: the model's bound), P8 (slow start), P1 (unproved = missing feedback) |
| RFC 8445 | §2.3; §8.1.1, §7.1.2 **[summary]** | the controlling agent nominates one valid pair | the direct path's nomination (leviculum punch) under L1/L3; the model abstracts the punch to a delay |
| RFC 7675 | §5.1 | consent expires after 30 s without a binding response | a comparison point for C10/#1030: an endpoint stops sending to a silent peer on a bounded clock, never on a timeout alone |
| Chu, Rao, Zhang, "A Case for End System Multicast" (SIGMETRICS 2000) | - | application-layer multicast: end systems form the tree; the overlay adapts to the network | the ALM relay tree (S3, S4); **unverified** (not fetched) |

The model's own conventions follow leviculum `docs/channel/ChannelHold.tla` (the hold and the learned timeout, per message) and `docs/direct_link/DirectLinkPunch.tla` / `run_matrix.py` (the switch-matrix runner).

## What the model does not cover

Each item below is outside the model, or held fixed in it. Every property's "holds" is limited to what is modelled.

- **F8, publish blocking.** It is not modelled at mechanism level, because the Channel window is never full here (abstraction 4). In code it lowers P's media rate, which lowers the load: it cannot cause a teardown in this model's terms. But it starves the capture loop, which is a defect of its own (X1).
- **Loss.** Nothing is lost, so the loss half of the retry budget, FEC and the reorder window (#931) are untouched.
- **More than one publisher, shares and standbys.** Only P publishes (abstraction 6). The room left after a shed is an explicit choice, not derived from P's other commitments.
- **Scoring, jitter, hysteresis.** The selector's score is abstracted to "viable, P first" (abstraction 8). A herding or flapping result that depends on the scores is out of reach. The re-parent bound (`ReparentBound`) covers only the moves the model makes.
- **The relay's own admission growth.** `RelaySlots` is fixed at the cold-start slot. In code it doubles after 2 clean windows. A third listener here may wait for a chain (A → B → C) where the code would let A take both.
- **Link establishment and announces.** These are instant here (abstraction 5). The redial's own queueing, path re-learning and `no route to peer` are folded into the re-punch time.
- **Two of the timers are scaled.** The dwell (10 s → 2 s) and the ceiling staleness (60 s → 2 s) are scaled. So `EndFullFanOut` holds in the model with `RecoverBy` = 4.5 s. In code the same sequence takes about 60 s (stale) + 10 s (dwell) + a window. The bound to state for the code is that sum, not 4.5 s.
- **The listeners' own uplinks, and CPU.** These are uncapped and instant. #996 (the relayed leg losing chunks under CPU contention) is out of scope.
- **Security.** Who may send a shed or an offer is not modelled. Every message here is authentic.
- **The canonical (T in the edge test).** It is not a room member, and it relays nothing on 45.x (`CANONICAL_AV_FALLBACK = false`), so it is not modelled.
- **Standbys** are modelled only as P's (the publisher's): a stall-shed child, or a late mover, keeps P as a warm standby under `StandbyFeed` = full/fix. A relay's standbys are not modelled.
- **Background control** (`CtrlBg`) is load only: it is not a Channel message, so it creates no retries and no evidence.
- **Silent listeners** are modelled by `SilentListener`: no offers to P. A relay always offers to the other listeners, because the model's candidacy needs it.
- **TreeRepair's stranding** (80/160) is not traced to its end.
- **`f13-ship-pace5`** (pacing without expiry) throws a TLC exception that was not diagnosed.
- **What is unverified.**
  - The second recorded run's per-node numbers. Only the brief's ranges were available (see [Trace conformance](#trace-conformance)).
  - The [summary] citations.
  - The ALM paper.

## Who lets a joiner in (`rules_479_joinfork/`, #1245)

People who join a call close together forked its keys: the member second in turn made its own Commit
after 2 s, while the first one's took 6 s to arrive. `JoinFork.tla` has three members, one joiner, late
Commits, pairs without a link yet and a first member that is gone, from the start or right after its Commit.

| Rule | A Commit takes up to 6 s | 11 s | The first is gone | Some pairs unlinked |
|---|---|---|---|---|
| `step2`: 2 s a place (up to 47.8.0) | forks | forks | forks | forks |
| `back3`: 3 s, then 1 s a place (47.8.0, removals) | forks | forks | forks | forks |
| `back8`: 8 s, then 1 s a place | one Commit | forks | forks | forks |
| `turn4` | one Commit | one Commit | one Commit | one Commit |

`turn4`: 4 s for every place before this one; whoever hears in a linked member's hello that it holds the
key of a later epoch waits for its Commit, 12 s at most; whoever moves up a place waits anew from there; an
attendee before this one without a link yet is waited for 12 s. The joiner is let in with 6 s to spare
under every rule, and at once while the first member is there. `turn4` still forks where the hello itself
takes 4 s, or 3 s with the first member gone right after it said it was ahead.

Run: `python3 -I run_joinfork.py <tla2tools.jar> [rule ...]`.

### Making the Commit takes time (`JoinWork.tla`)

`turn4` was measured by CIRISServer on five machines: 3 of 20 calls still forked, where 8 of 12 had. The
first member needed six seconds from its turn to its Commit, and said that it was ahead only then; the
second had begun its own by that time and did not listen again. `JoinWork.tla` has a member BEGIN and be
DONE up to six seconds later.

| Rule | 3 s of work | 6 s | 6 s, asked up to 3 s apart | the first is gone after it began |
|---|---|---|---|---|
| `turn4` | forks | forks | forks | forks |
| `look`: looks once more before it is done | forks | one Commit | forks | forks |
| `claim` | one Commit | one Commit | one Commit | one Commit |

`claim`: a member says in its hello that it has begun. Who has not begun waits for it, whatever their
places. Who has begun looks once more just before it is done, and gives way to a Commit that is made and to
a member before it that has begun. It still forks where the first hears of the joiner five seconds after
the second and both make their Commit in no time.

Run: `python3 -I run_joinwork.py <tla2tools.jar> [rule ...]`.
