# Calls design: digest of the docs, models and revised controller (fork DOCS)

Read-only. Paths: FSD = /home/emoore/CIRISEdge-453/FSD/; CM = /home/emoore/CIRISEdge-callmodel/docs/design/call_congestion/;
R453 = CM/rules_453/; SP = this session's scratchpad (TLC result dirs). Old tree = `git show 138f5afa:` in /home/emoore/CIRISEdge-saf.

## (a) The 52-byte chunk header (fixed by the Constitution 5.3.3; unchanged since #128)

Source: `138f5afa:src/transport/realtime_av.rs:355-364` (`SealedAvChunk::to_bytes` doc), `138f5afa:docs/av_chunk_auth_wire.md:561-566`, FSD/CALLS_SOTA.md:149.

| Offset | Len | Field | Encoding |
|---|---|---|---|
| 0..32 | 32 | `stream_id` | SHA-256("ciris-edge:call-stream:v2" ‖ room ‖ publisher node key id ‖ join_nonce[32]) (AV_CALL_API.md §3.1) |
| 32..40 | 8 | `epoch` | u64 BE |
| 40..48 | 8 | `chunk_seq` | u64 BE (epoch-local; sender rolls epoch before u32::MAX, realtime_av.rs:157-160) |
| 48 | 1 | `codec_id` | layer CLASS only (0x01 SVC, 0x04 temporal-layered h264/VP8, 0xFF opaque/opus...) |
| 49 | 1 | `spatial` | |
| 50 | 1 | `temporal` | |
| 51 | 1 | `quality` | (opaque codec MUST be 0,0,0) |
| 52.. | | outer hop AEAD over (inner AEAD ‖ 72 B trailer) | |

Trailer (av_chunk_auth_wire.md:526-552, domain `ciris-edge:av-chunk-sig:v2`): `u64_be(source_ms) ‖ Ed25519.sign(chunk_key[stream,epoch], msg)`, msg = domain ‖ stream_id ‖ epoch ‖ chunk_seq ‖ codec_id ‖ s‖t‖q ‖ source_ms ‖ inner_aead(incl. 16 B tag). Chunk key = ephemeral Ed25519 per (stream, epoch), bound by the publisher's hybrid-signed `StreamKeyBinding` (~3.5 KB, sent in 15 B-header parts `CSKB`, ≤8192 B). Relay verifies with the bound key only (no DEK, no store read); `verify_strict`. Refusal tokens: av_chunk_auth_wire.md §4 (the `av_binding_publisher_not_member` one reads the MLS group: must become the store's roster answer).

Plaintext budget (av_chunk_auth_wire.md:600-615): channel_limit = min(link_mdu − 6, 65535) − 25 (E1); max plaintext = channel_limit − 156 (156 = 52 header + 16 inner tag + 16 outer hop tag + 72 trailer; `AV_CHUNK_WIRE_OVERHEAD` = 84 = 52 + 2×16). MTU 500: MDU 431, channel limit 400, **plaintext 244**, framed fragment media 236. Punched direct MTU 1400: MDU 1327, limit 1296, plaintext 1140. (Inventory: "a 246 B frame costs 532 B on the wire", TRANSPORT_INVENTORY.md:291; the CC figure is 244 B plaintext, CALLS_SOTA.md:241.)

**P1 short-handle link encoding (model-checked, see d):** on a link where both ends hold the binding, a chunk MAY travel as: form byte ‖ 1 B handle ‖ 1 B (epoch parity bit + 7 low bits of chunk_seq) = **3 B in place of 52** (CM/CallCongestion.md:1846). Handle = H(binding_id, link_id) mod 2^8, DERIVED by both ends, no control frame, no extra row; collision on a link means neither travels compact; epoch roll keeps the handle (parity selects current/previous). Rebuild: value ≡ carried bits mod 2^K nearest last+1 (RFC 9000 rule), refused `compact_seq_stale` if more than StaleT frames since `last`; full header on first chunk of an epoch, after any pause, at least every FullEvery. At 40 ms: StaleT 2 s (50 frames) + 200 ms reorder (5) needs K = 7. Refusals: `handle_unresolved`, `handle_collides`, `epoch_not_held`, `compact_seq_stale`, `header_malformed`. Receiver rebuilds the identical 52 B before any check; signature coverage unchanged; per link, never per stream (a relay to a link without the handle sends full header) (R453/Envelope.tla:1-48; FSD/CALLS_SOTA.md:218-238). The CC text change is still owed ("Until then the header is 52 B on the wire", CALLS_SOTA.md:236-238).

## (b) 40 ms framing (FSD/CALLS_SOTA.md 4.4, lines 198-252; 7, lines 327-334)

- P4 (hash-chained anchors) DROPPED: no chain meets A3 (0.76-0.93 at 5 % loss). Every chunk carries its signature; a relay verifies every chunk (CC 5.3.3.5).
- Audio framed at **40 ms** by default; 20 ms fails A4 in every shape, 30 ms misses by ~4 kbit/s under full header, 60 ms leaves no room for redundancy and "is not the answer".
- Under the 52 B header: 12 kbit/s voice + half-rate copy INSIDE the chunk, 230 B plaintext, 55.8 kbit/s with P2+P3, 0.9975 at 5 % independent loss; without P2+P3 69.6 kbit/s (A4 needs them). With the 3 B link encoding: 16 kbit/s + in-chunk half-rate copy, 211 B, 52.0 kbit/s (65.8 without P2/P3) (CallCongestion.md:1849-1866).
- Redundancy: either inside the chunk plaintext (codec level) or its own chunk with its own chunk_seq and trailer; never a second chunk under a used chunk_seq (inner nonce derives from it, CC 5.3.3.7). A redundant copy as its own chunk meets A4 nowhere.
- Frame plaintext ≤ 244 B at base MTU; one chunk per link payload.
- Frame duration is the transport's choice (CC fixes header, one chunk per payload, 72 B trailer, budget = channel limit − 156).
- One-way delay at 40 ms with one copy: ~130 ms one hop, ~180 ms two hops. Audio stale bound 400 ms vs 800 ms all-media is an OPEN RULING (CALLS_SOTA.md:250-252, 308-309, 353).
- Pacer stale drops: 400 ms audio (needs ruling), 800 ms video (6.2).

## (c) Hot path stages and sans-I/O cores (FSD/TRANSPORT_PRIMITIVES.md)

Sans-I/O interface (§8.2, :365-386; §9.5 item 1, :550-555): per primitive one pure function set, no I/O, no clock, no crypto, bounded allocation:
`handle_<input>(now, input)`, `poll_transmit(buf) -> Option<..>` (caller-owned buffer), `poll_output() -> Option<Command>`, `poll_timeout() -> Option<Instant>`, `handle_timeout(now)`. Shell drains outputs after every input until a timeout is returned; randomness seeded from the event log. In specs: `Step(s,e) -> [s, out]`; each variant its own operator, no switch in Rust (§8.3, :388-403). `BudgetCore` already has this shape; receive gate, selector and pacer did not (:381-382).

Typed stages (§9.2, :473-490). IN:
0. Link (leviculum): frames on a link in its delivery mode; must not seal again what 1 seals.
1. Hop seal: open the one hop seal, reject replay -> `Opened {link, bytes}`.
2. Frame: reassemble -> `Unit {handle, seq, bytes}`; no verify/attribute.
3. Context: handle -> flow from the kernel's held view IN MEMORY -> `Bound {flow, needs, publisher key}`; never reads storage or waits.
4. Authenticate: publisher key over the unit (media/event) or composite sig once per statement id (row) -> `Authentic {unit}` | `Row {statement id}`; never decrypts what it only forwards.
5. Deliver: deadline + order by flow needs; then host / store door / next hop -> `Deliver | Admit | Forward`; never re-checks age, sig, membership.
A relay branches after 4: forwards byte for byte under the next hop's seal, never opens end-to-end.
OUT (mirror): declared needs, E2E seal + source signature (once), frame, pacer (ONE charge at wire size), hop seal, link.
Rules (§9.1, :455-471): parse once (proof in the type), seal once per trust boundary, verify once, one deadline checked at source / pacer / hand-out, one fragmenter / pacer / charge, context by handle. Kernel answers reach the hot path as versioned tables swapped whole, revocation (`StandingChanged`) stops what is in flight (§9.5 item 5, :567-571).

Primitive list (§2, :20-39): P-FLOW (deadline, delivery {in-order, any-order, newest-wins}, adaptivity {fixed, target, elastic}, fan-out {one, group}), P-CTX, P-SEAL, P-AUTH, P-FEED, P-EST, P-PACE, P-SRC, P-RECV, P-LOSS, P-TREE, P-LIVE, P-PATH, P-ADMIT; plus P-HOLD, P-ROUTE (§7, :230-237). Shared parts under them: `Bucket`, `Backoff`, `Window` (replay/dedupe), `Fragmenter`, `Smoother` (§5.1, :155-159). Rule: nothing call-only; a primitive is admitted only if two traffic kinds use it in a passing model (§1.1 of SOTA; §10).
Event/command vocabulary first draft: §8.4, :412-448 (Tick, UnitOffered, UnitHandedOff, UnitProved, SendRefused, UnitArrived, ReportArrived, OfferArrived, StampArrived, Dial*/Link*, EpochRolled, VerdictLanded/CheckLost, StandingChanged; commands Deliver/Hold/Drop, StartCheck, Dial/CloseLink, SetRate/SetPace/Charge, Admit/Shed/Move, SendReport/SendStamp/Forward, Target/Resync, Refuse/Count, Observe).
Deletions before modelling (§5.2, :172-182): the older A/V stack (spine, relay forwarder, leg choice, heal, join, capacity, capacity estimator, delivered, transit gate), `PeerBackoff`, the fragmenter's own resend, the addressing replay window, direct-leg stall fns, fountain codec and concealment on the call path.
Defects that the model must show (§5.3, :184-192): reply-path double charge; shaper/onion/lease/HTTP never charged; forwarded chunk overcharged 16-88 B (four wire-cost formulas); no budget reading without a call; bulk floor enforced twice.

## (d) Formal models: purpose, properties, checked status, code binding

"Checked" = TLC results found in SP/*/out*/rules.{md,json} or run.out (all dated 2026-11-29). Reach* invariants are expected to be VIOLATED ("FAIL: Reach*" = reached = non-vacuous). CallCongestion.md:1643-1652 and :1815 still say several of these are "not yet TLC-checked": for Envelope that text is STALE (r47c ran it 21:24); for Pacer/Receive/Tree/LinkPath/Liveness/Feedback-child (the restated forms) I found NO results anywhere (searched SP and all rules.json on the host), so they remain unchecked.

| Module (rows) | Purpose | Key properties | Checked? | Binds |
|---|---|---|---|---|
| **Envelope** (SX-seq-*, SX-handle-*) | P1 link encoding: derived handle, seq rebuild, refusals | RebuildIsIdentity, NoGuess, NonceNeverReused, FullHeaderAlwaysAccepted | **YES**: SX-seq-spec passes RebuildIsIdentity/NonceNeverReused/FullHeader (3.39 M states, depth 29); lowbits and nearest FAIL both (SP/r47c/run.out); SX-handle-spec passes RebuildIsIdentity/NoGuess (37.1 M states, depth 22), arrival FAILS both. **Gap: ReachReorder "pass" in every SX-seq run = reordering never reached at K=3, Reorder=1, so the reorder half of RebuildIsIdentity is vacuous at those bounds.** Checked only at K=3 (production K=7) | the frame codec's compact form; rebuild in stage 2/3 |
| EnvelopeCost (SN-*) | one wire-cost function for every unit/path; no unverified forward | ChargedIsWire, GenuineNotDropped, NoUnverifiedForward | no results found | pacer charge; relay forward |
| **EstimateRate** (E1, E1j, E1trace) | P-EST rate half: asbuilt4531 vs pick35b vs pick | FirstCutFromUse, NoOpCutNoStamp, NoFallWhileClear, NotPinned, NoLiftWhileBinding, LiftsAfterCap, AgeBound<400ms | **YES**: pick passes all (SP/e1/fin 12:02; with jitter 276,894 states depth 107); asbuilt fails FirstCut/NoOp/AgeBound(jitter); pick35b fails 4 | `BudgetCore::observe` (bc1aaefa) |
| Estimate (SE-*) | P-EST restated Step+Env: reading (aged from hand-off) + rate + child reports | above + NoLiftUnderCap, NoFalseBacklog, DetectWithin1s | **YES**: SE-spec passes all in honest/silent/deny Envs (SP/se/all); DetectWithin1s only with control first at the socket (Level 1 with Pacer) | reading + `observe` + REPORT 0x09; NOT what bc1aaefa implements (see below) |
| EstimateScn (M45*) | onset probe / first cut scenarios | DetectWithin1s, UnderCapWithin2s, OnsetQueueBounded | yes (m2run); spec variants FAIL OnsetQueueBounded below oqb90 | history |
| **PacerBucket** (E2) | P-PACE bucket: class draws on one R | AudioNotStarvedByLower, VideoNotStarvedByBulk (counterfactual shadow), FreshBudgetClean, WithinRate, BulkWaitBound | **YES**: only E2-spec (strict order + floor reset + bulk ≤4 kbit units) passes all; asbuilt/strict/specarrival fail | `BudgetCore::take`, `wait_bulk`, the pacer's class scheduler |
| Pacer (SP-*) | P-PACE restated: one pacer, class queues, deadline at dequeue, charged once, never the bottleneck | ChargedOnce, ControlFirst, PacerNotBottleneck, NoLateTransmit, RefusalsNotFed | **no results found** (CallCongestion.md:1647 "not yet TLC-checked") | the call pacer |
| PacerScn (M5) | scenario form | ChargedOnce, ControlFirst, PacerNotBottleneck, RefusalsNotFed | listed; results not located | history |
| Classes (M7, SC) | send class from family prefix; `chat:call` is FIRST | OrdersAgree, LabelNamesFamily | yes: M7-fixed passes, asspecified fails Label (SP) | egress_class / Flow class |
| Feedback (M6-*) + FeedbackScn | child reports bytes received of parent's own stream, wire units, lower-only | NoSpuriousCut, NoAppLimitedCollapse, QueueWithin, NoPhantomLoss | M6 scenario rows yes (cut/gcc "same" pass, "frame" counting fails); restated child StepSpec (NoPhantomLoss) no results found | REPORT frame + parent's use in Estimate StepSpec |
| Tree (ST-*) | P-TREE: relay duty + parent choice, any group flow; relay hold `hold' = stall ∨ (hold ∧ budget_in_force)`; StandingChanged sheds; parent moves only on denials from 2 distinct owners | NoRelayUnderHeldCap, NoThrash, RevocationStopsForwarding, HonestParentKept, DeadParentLeft, ReleaseBounded | **restated: no results found.** Scenario form M3 (TreeScn): spec passes NoRelayUnderHeldCap/NoThrash/QueueBounded/ReleaseBounded; asbuilt fails 2 | ALM relay hold (`alm.rs update_relay_hold`), selector |
| ShedLiveness (SS-*) | shed relay child's view of the shedder (46.0) | NoFalseDeathAfterShed, DeadDetectedWithin | **YES**: no false death in coded/grace/prehold; death detected within 5 s, never within 4 s (SP/ss). Rests on: every node S receives from or forwards S's own stream to keeps the 1 s offer cadence | selector.rs + alm.rs offer loop |
| Liveness (SV-*) + LivenessScn (M8) | stamp behind ≠ forged; relay forwards latest verified stamp iff not overtaken, (epoch,seq) lexicographic | ForgedMeansBadSignature, NoOvertakenForward, ExcuseNotWithheld | M8 yes (spec passes, asbuilt fails both); restated SV no results found | stamp check (av_chunk_auth.rs:1923-1940 class) |
| Receive (SR-*) + ReceiveScn (M1) | attribution gate; loop never waits on store; versioned verdicts; revocation stops in flight | LoopNeverBlocks, NoDeliveryPastRevocation, RevocationStopsInFlight, InOrder, HoldBounded, NoCheckStarvation | M1 yes: spec/fixed pass LoopNeverBlocks etc. but **FAIL NoCheckStarvation** (all non-asbuilt variants, SP/m1, m3run); restated SR no results found | `av_attribution.rs` verdict cache / receive stage 3 |
| LinkPath (SL-*) + LinkPathScn (M2) | dial race: one leg per member pair | AtMostOneLeg, NoWastedLink, StuckAlwaysRaced, OneLegAtEnd, LegsUpWithin1s | M2 yes: "fixed" passes all; spec fails StuckAlwaysRaced; slow variants fail NoWastedLink; restated SL no results found. Note: in 47 there is ONE link per peer (Group 3), so the A/V dial race largely disappears | old av_call.rs:4914 dial race; new dialer |
| DirectStanding (SD-*) | retry flag swapped before retire | RetryOffBeforeRetire, NoReproposeWithheld | YES: spec passes, shipped fails (SP/s3). Moot in 47: D6 turns leviculum retry off permanently | Group 3 D6/D9 |
| PunchTrust (R30) | one address predicate both sides | GatesEqual, NoProposalWhileAnonymous, ... | reported in CallCongestion.md:440-505 (45.3) | Group 3 D1 |
| OfferAsLife (R29), RelayAdvert (R29b) | offer excuses media silence; advertised latency ≥ parent + RTT/2 and ≥ dropped-stale ages | AdvOverParent, AdvOverDrops | reported checked (CallCongestion.md:267-352) | selector offer-as-life, offer contents |
| RoomStamps (R31), RoomBuilt (R32) | publisher FIFO + signed backlog stamp + stale-dropping relay + child | ChildKeepsRelay, RelayKeepsP, LiarBounded, StandbyKept, LiarGone | reported (CallCongestion.md:506-593) | stamp + stale-only excuse (5 s) |
| ShedMovers (R34) | over-commit shed keeps the relay movers chose | MoversParented | reported (:620-642) | alm.rs:2773 |
| SendClock (R24), UplinkBacklog (R25), StaleAtSender (R26), AgeFloor (R27) | backlog = oldest unproved Channel msg age from send; least over ≥2 legs; no media while backlog > 800 ms; end-to-end age above per-(stream,epoch) floor | SendClockExact, OwnQueueSeen, ControlNeverHeld, NoFalseStale, NeverForwardStale | reported (:353-439); superseded in part by Estimate.tla's hand-off aging | old ALM SendClock; AgeFloor = deadline checks |
| EgressBudget (R28), BulkPacers (R33) | history: superseded by EstimateRate + PacerBucket after the external review (R453/reviews/2026-11-29-egress-budget-external-review.md; CallCongestion.md:1340) | | history | — |
| Hold (SH) / HoldScn (E3) | P-HOLD (deferred delivery for an absent recipient), NOT relay hold | NeverTrims, NoLiveHeld, GrantGated, DeliveredMeansFetched | E3 yes (spec passes all) ; SH restated no results found | mailbox; **calls: NoLiveHeld = live media is never held** |
| CallCongestion.tla / MCCallCongestion | the original closed room model (P capped, listeners direct or via each other) | CM/CallCongestion.md:117-255 | results in CM/results/matrix*.md | history / calibration |
| Route*, RowCarrier, Replication, Dialer, LinkBringUp, RequestDoor | onion, row carrier, replication, dialler, bring-up, request door | — | various; not call-specific | mesh |

Not modelled at all (searched R453 for headers): Flow.tla, Context.tla, Source.tla (P-SRC / TargetBitrate), Loss.tla, Admit.tla named in TRANSPORT_PRIMITIVES §4 (:84-97) do not exist. Level 1 compositions (§4, :100-114) do not exist (DetectWithin1s explicitly needs Estimate × Pacer). The calibrated Level 2 room simulation for the S-rows of CALLS_SOTA §11 (S1 tree, S3 audio, S4 loss, S6 scale, S8 slow receiver, S9 classes, S10 events, S11 group blob) was not found beyond `closed_loop_sim.rs` in the old tree and CM/results/matrix.

### The revised controller at bc1aaefa (`src/transport/egress_budget.rs`, 835 lines; commit msg "wip(budget): the revised controller, to EstimateRate.tla pick (not yet compiled)")

Public API:
```rust
pub const MD_ABOVE_MS: u64 = 200;  AI_BELOW_MS: u64 = 100;  MD_FACTOR: f64 = 0.7;
MD_EVERY_MS: u64 = 500;  MD_SPACING_MAX_MS: u64 = 1_000;  AI_FLOOR_BPS: f64 = 8_000.0;
AI_DIVISOR: f64 = 32.0;  MIN_BPS: f64 = 64_000.0;  DEPTH_MS: f64 = 250.0;
VIDEO_RESERVE_MS: f64 = 40.0;  BULK_RESERVE_MS: f64 = 120.0;  FLOOR_SHARE: f64 = 0.10;
FLOOR_MIN_BPS: f64 = 8_000.0;  FLOOR_DEPTH_MS: f64 = 100.0;  LIFT_AFTER_MS: u64 = 3_000;
LIFT_USE_RATIO: f64 = 0.6;  CUT_TO_DELIVERED: f64 = 0.95;  PROBE_AFTER_MS: u64 = 250;
PROBE_FACTOR: f64 = 1.1;  DRAIN_MS: f64 = 1_000.0;          // new in 46.0
pub enum Class { Control, Audio, Video, Bulk }
pub enum SendClass { First, Bulk }
pub async fn sending_as<F: Future>(class: SendClass, send: F) -> F::Output;          // tokio task_local
pub async fn sending_as_family<F: Future>(class: SendClass, family: &'static str, send: F) -> F::Output;
pub fn current_send_family() -> Option<&'static str>;
pub fn current_send_class() -> SendClass;
#[derive(Clone, Default)] pub struct BudgetCore { /* rate, tokens, at_ms, last_md_ms, clear_since, win_*, used_bps, control_bps, win_rate, used_against, floor_tokens, readings: VecDeque<(u64,u64)>, last_probe_ms, tick_bits, last_observe_ms, last_sent_bps */ }
impl BudgetCore {
  pub fn observe(&mut self, now_ms: u64, backlog_ms: Option<u64>);
  pub fn take(&mut self, now_ms: u64, class: Class, bits: f64) -> bool;
  pub fn rate_bps(&self) -> Option<f64>;
  pub fn floor_of(r: f64) -> f64;
  pub fn media_bps(&self) -> Option<f64>;
}
pub struct EgressBudget { t0: Instant, core: std::sync::Mutex<BudgetCore>, bulk_queue: tokio::sync::Mutex<()> }
impl EgressBudget { pub fn observe(&self, backlog_ms: Option<u64>); pub fn take(&self, class: Class, bytes: usize) -> bool;
  pub async fn wait_bulk(&self, bytes: usize) -> bool /* polls take every 20 ms */; pub fn rate_bps(&self) -> Option<f64>; pub fn media_bps(&self) -> Option<f64>; }
```
Witness tests in the file: `a_first_cut_inside_the_first_second_starts_from_use_not_the_floor`, `a_cut_that_would_not_lower_the_rate_does_not_put_off_the_next`, `the_probe_is_spaced_in_time_not_per_reading`, `no_lift_while_the_source_is_back_and_a_lift_clears_the_floor_debt`, `a_cut_lands_just_under_what_the_uplink_delivers`, `control_always_then_audio_then_video_then_bulk`, `bulk_gets_its_floor_under_full_media_and_never_bursts`, `bulk_waits_one_floor_refill_after_a_long_burst_not_its_debt`, `no_budget_until_the_backlog_reads_over_the_bound`, `the_rate_falls_while_backlogged_climbs_when_clear_and_lifts_when_unused`.

Against EstimateRate.tla `pick` (R453/EstimateRate.tla:31-44): all five changes are in `observe` and match: use_now = max(closed, open window, last interval) (change 1); no stamp when cut ≥ rate (2); cut = d·0.95 − b·d/DRAIN_MS, min(from), max(MIN) (3); clear branch only raises, probe ×1.1 once per 250 ms of time, AI below 250 ms (4); lift needs 3 s clear ∧ used < 0.6·used_against ∧ ¬(last_sent ≥ 0.6R) (5); lift resets floor_tokens (PacerBucket FreshBudgetClean). Model scale MIN 4 units = 64 kbit/s matches MIN_BPS; the model's AI floor is 2× the code's (rounding, :46-49).

Disagreements (model wins):
1. **The signal.** `observe(backlog_ms)` is fed "the call's uplink backlog (av_call::uplink_backlog: oldest unproved Channel message's age FROM ITS SEND)" (egress_budget.rs:11-12). Estimate.tla StepSpec ages from the hand-off to the socket (NoFalseBacklog FAILS shipped4531 with 0.5 s scheduler wait) and requires the reading be fed by ALL traffic, with a call up or not (TRANSPORT_PRIMITIVES §5.1 item 3, §5.3). The new tree has no call-owned backlog: the reading must come from the link layer (leviculum `LinkSeqStats.oldest_unacked_seq`, TRANSPORT_INVENTORY.md:701) at hand-off.
2. **The newer restated spec goes further than `pick`.** Estimate.tla StepSpec (CallCongestion.md:1597-1604) adds: restore-to-delivered on clear (`R = 0.95 × last_delivered_bps`), additive probing above the measured rate (×1.1 overshoots 40 %), no cut while the backlog has been falling over the last second, the cut bounded by 0.95 × f × use with f the SECOND-highest fresh child fraction, and a lift when R has probed to 2 × measured delivery. None of these is in bc1aaefa. The code targets `pick` (EstimateRate), which is checked; Estimate.tla's spec is also checked (SE-spec all pass). Which one is the build target needs one sentence from the lead; the newer one subsumes child feedback.
3. **`take()` is called by each sender in arrival order** and `wait_bulk` takes whole sizes: that is E2-specarrival/asbuilt, which FAIL AudioNotStarvedByLower and VideoNotStarvedByBulk. PacerBucket spec requires the take to sit behind the pacer's strict class queues and bulk handed over in ≤4 kbit (~20 ms of R + one refill) units.
4. `sending_as` / `current_send_class` are tokio task-locals: not a pure core input; in 47 the class comes from the unit's declared P-FLOW, not ambient context.
5. Not compiled (commit message).
(An earlier E1-pick-pause1 NotPinned FAIL at 11:48 was superseded by pass at 11:49/11:58/12:02; SP/e1/fin.)

## (e) Direct links (EDGE_47_RETURN_DESIGN.md Group 3, lines 1489-1872) and what matters for media

1. A direct link is the SAME Reticulum link moved by leviculum onto a punched point-to-point UDP interface; it keeps LinkId, link keys, Channel; edge's LinkHandle, LinkSeal and attribution ride it unchanged (:1493-1501).
2. No second path per peer, no plain UDPInterface, no edge control frame for the punch: leviculum's Channel system msgs 0xFE00-04 carry it (:1499-1501, :1793-1794).
3. Edge owns policy only: pure core `mesh::direct::DirectLinks` (`on(DirectEvent) -> Vec<DirectAction>`, :1705-1785), driver fed by `run_links` hub.
4. LinkLayer gains `path_of -> PathKind {Neighbour, Forwarded{hops}, Direct, Unknown}`, `propose_direct`, `answer_direct`, `retire_direct`, `set_escalation`, `set_upgrade_guard`; events DirectRequested/Up{part_size}/Failed/Down; errors Unsupported, PathChanged (:1616-1681).
5. Predicate D1 `may_show_address` = !anonymous ∧ (shares_room ∨ consented contact), a store-port verb (Waiting, never No, on Unavailable).
6. Initiator proposes; responder yields 30 s ±25 %; backoffs D5; leviculum background retry OFF (D6).
7. Upgrade guard D10: 54 s, cut messages at the direct Channel MDU (~1321), PathChanged resent once (re-sealed).
8. MTU only goes down: 1400 on move (Channel ~1321), never raised; `DirectUp.part_size` re-read (D13).
9. Stall guard D11: 3 zero-landing sends or 30 s; a direct link is retired to relay first, else closed.
10. One link per peer, direct beats relayed in the dialler tie-break (D16).

For media:
- The old A/V leg dialled a member's DERIVED call address (announce-suppressed), so an A/V link was always one hop; NAT crossing worked by upgrading the identity link so the two nodes became one-hop neighbours and the leg's broadcast reached over the punched interface (:1505-1509; `av_call_nat_805.rs:617`, `direct_links_805.rs:1196`). In 47 with one link per peer, media rides the identity link itself; the direct move carries it for free.
- **Datagrams are not covered by Group 3.** Group 3 never mentions a datagram lane. Group 2 c.6 (:1352-1355) says "Unshaped lanes coexist by being other links ... av (47.x)", requires the dialler keyed by (destination, plane), and "A shaped link never carries a non-Channel lane; Datagram stays on the av plane". Section 0 item 2 (:15-19): build one plane until Group 2 e.1/e.2 are ruled. So: either media datagrams ride the one identity link (contradicts Group 2 if that link is shaped) or calls need the plane byte (CLNK v2, `(destination, plane)` dialler) on day one. This is an open conflict the calls design must settle.
- "Calls only, later" items Group 3 deferred to calls (:1808-1813, :1592-1602): dial waits on a direct path (20 s DIRECT_PATH_BUDGET), reaper exemption for a punched link under a live call (`punched_links_under_a_call`), legs born on a punched interface, budget change on MTU drop (`BudgetChanged`), media-path facts, leg-level stall (2 s or 8 congested), DirectPathGuard anchors. They return "on this core's `state(peer)`".
- Plaintext budget jumps 244 -> 1140 B on a direct path and drops back on DirectDown: the call must re-read the budget per link on `DirectUp/DirectDown` (D13).
- Dependency: T1 (types, mem.rs scripted direct) -> T3 (rns.rs) and T6 (dialler); T2 (core), T4 (store verb) at once; T5 (driver in run_links hub, Group 1 H-T9) needs T1, T2, T4; T7 host facilitator config after T3; T8 witnesses last; T9 stall-guard retire and T10 shaper consume PathIs/Retire/StalledDirect (:1858-1872).

## (f) EDGE_47_CLEAN_MESH on calls / day one

- §3 (:47-73, written earlier the same day): "Not day one: calls ... rooms, chat and small files are in 47.0; calls are not." Calls row: "Kept compiling if cheap; candidate A's fixes are in the tree; the budget controller fix follows 47.0".
- **§5.1a (:216-236) supersedes it, "Rulings of the night of 2026-11-29": "Calls are day one ... The call plane returns in 47.0: bindings, chunks, per-chunk signatures, pacing and the revised budget controller, the relay tree, and an unreliable datagram path on the link layer."** Also: no MLS anywhere on day one; room key = 32 random bytes named (community, minter, epoch), delivered as `key_grant:epoch:v1`, host supplies the epoch, mint on every roster change; **"A call stands on the room key: stream key = HKDF(room key, `CEG-stream-dek/1`, room group id, minter, epoch, stream id). The binding's bytes do not change. The member check is the store's roster answer."**; edge carries four things: rows, the device-join request, the sealed envelope (mailbox bounded to the hour), and a call's realtime plane; edge owns room crypto (`rooms`: mint, grant, install, seal, open, stream key) and builds no row; two known answers owed to the CC for genesis: chat body suite and stream key.
- §5.2 (:238-260) still lists "5. Calls and the budget controller (after the tag unless they are ready)" after hardening, shaping, NAT, interfaces: inconsistent with 5.1a; 5.1a is the later ruling.
- §2 rules (:27-43): zero JSON/JCS; row = ceg-row/2 bytes, never parsed; hop-to-hop control binary under the link seal, not a row, not signed again; edge decides nothing about who may have a row; waits retried; compatibility code deleted.
- §5.1 (:196-214): new modules share no code with the old; `mesh::frame` has seven frames (CHLO, CHAV, CWNT, CROW, CMIS, CREQ, CRSP); calls would add frames there or beside.
- §6 done criteria contain nothing about calls.
- Note for the stream-key question: 5.1a already states the derivation with the minter and epoch as inputs, i.e. "from the room key" is ruled in this document; the parent brief says it is still being decided tonight.

## (g) The old host-facing call API (138f5afa:FSD/AV_CALL_API.md)

- Model (§2): a call is the set of live streams in one room; CC has no call object; `CallId` = SHA-256("ciris-edge:call:v1" ‖ community_key_id) is an API handle only, never key input; each publishing node owns ONE stream; `StreamId` per §3.1 with a fresh 32 B join_nonce per join (never reuse a stream id even after crash: nonce safety).
- Superseded in part 2026-10-15 (§7): each attendee writes one `chat:call:v1` row at the room's scope on joining (`write_call_row`); attendance = union over a call_id; a leaver's row stands; no row marks the end. In-room call needs no ring: accept = joining, decline = not joining. `Edge::ring` (ad-hoc ephemeral community via membership:proposal/acceptance/decline) was design, NOT in code. Presence is local (reachable set), never a row.
- Surface (§4):
  - `Edge::join_call(&self, room: &str, opts: CallOptions) -> Result<Call, CallError>`; `Edge::ring(&self, invitees: &[&str], valid_until, opts) -> Result<Call, CallError>` (design only).
  - `CallOptions { keep: AvKeep /*Unkept|Kept, per stream*/, relay: bool, default_policy: ReceiverLayerPolicy, codecs: Option<CodecMap> }`.
  - `Call::id() -> CallId`, `room() -> &str`, `epoch() -> Epoch`, `chunk_plaintext_budget() -> Option<usize>`, `async publish(Frame) -> Result<PublishReport, CallError>` (refuses over-budget BEFORE seal; no chunk_seq consumed), `frames() -> FrameStream` (per-stream reorder window keyed on (epoch, chunk_seq), dedup across legs, skip-and-count past deadline), `set_layer_policy(subscriber, ReceiverLayerPolicy)`, `async leave() -> CallSummary`, `async leave_with(SignedEnd /*Left|Backgrounded*/)`, `async replace_stream(Option<CodecMap>) -> StreamId` (make-before-break, binding says `replaces`), `state() -> CallState {Live, Degraded(StrandedEpoch), Ended(EndCause)}`, `events() -> CallEventStream`.
  - `Frame { codec_id: u8, layer: ChunkLayer, bytes: Vec<u8> }`; `ReceivedFrame { publisher, stream, epoch, chunk_seq, codec_id, layer, bytes }`.
  - Events: `KeepRefused{epoch, reason}`, `EpochRolled`, `MemberJoined/Left`, `Stranded`, `AttendeeLeft{key_id, stream, cause: Left|Backgrounded|Removed|Lost}` (once per attendee×stream), `StreamReplaced{publisher, old, new}`, `KeyframeWanted`; planned in SOTA 6.3: `TargetBitrate{stream, bps}` (≥10 % move, ≤4/s, audio never targeted).
  - Errors (§8): NotARoomMember, ConsentMissing, RoomGroupUnavailable (MLS: delete), FrameTooLarge{bytes,budget}, NoBudget (no link reports a Channel limit yet), Congested (per leg, in PublishReport, frame dropped never queued), EpochRollFailed, RecordingRootMismatch, Stranded, CallEnded(Revoked|Expired|HungUp).
  - Keep/recording (§5-6): per stream Unkept default / Kept through `KeptAvPublisher<R: StreamDekRegistrar>` and STHs; ties to persist's stream registrar.
  - PyO3 twin: retired in 47 (no Python binding).

## (h) Stated sizes and thresholds

- CALLS_SOTA.md:17, :28: targets measured at 4 and 6 members; **Scale: a room of at least 6, everyone publishing video, on 2 Mbit/s uplinks**; S6 row is the 6-way video room (:380). No full-mesh-vs-tree threshold: the tree is "capacity-first" for every room: publisher fans out to floor((estimate − audio − control − relay commitments)/copy rate) children, at least 1, unknown estimate starts at 1 (:261-263); `direct_first` retired (:270); depth ≤ 3 (:274); warm standby per listener, audio only (:278).
- Old realtime_av.rs:11-17 (138f5afa): "The mesh is infeasible above N_mesh_max(uplink, codec, layer) ... For 720p30 on a typical consumer connection this is ~13; for the BLINKING_DOT receiver-layer policy it is >200. Above the mesh cap a stream crosses over to the SFU relay" (the older stack's RelayNode, slated for deletion).
- CallCongestion.md Scale (:21-51): one copy ~190 kbit/s; capped uplink 250 kbit/s ≈ 1.3 copies; RelaySlots cold start 1, doubling after 2 clean windows.
- CALLS_SOTA.md:107-110: the field failure mode of "full mesh from the publisher" (star then shed): 4 members at 300 kbit/s cap on time 0.46, 6 at 250 kbit/s 0.09.
- EDGE_47_CLEAN_MESH.md: no N stated. EDGE_47_RETURN_DESIGN: no N for calls; direct core bounds max_peers 4,096, max_links 1,024, held requests 64.
- AV_ALM_DESIGN.md:314: "the criteria suite will pin the N-peer threshold" (leviculum#29 single-mutex ceiling) — never pinned in what I read.
