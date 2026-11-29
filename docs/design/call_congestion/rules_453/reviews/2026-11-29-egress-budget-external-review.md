# External review of `EgressBudget.tla` against `egress_budget.rs`, 2026-11-29

An independent read by an outside model through a local read-only file agent, one run, at the
steward's go. It read the spec, `rows_453.py`, `child_report.py`, the Rust module and its call
sites in `av_call.rs`, `av_call/alm.rs` and `reticulum.rs` (source at v45.3.1). It wrote nothing
and ran nothing. 219,938 tokens in one printed total. Its reasoning between steps was not kept by
the tool at the time and cannot be recovered; what follows is everything it printed.

Its output is a set of claims. Section 1 is the lead session's verdict on each; section 2 is the
output verbatim; section 3 is the step log.

## 1. Verdicts on all twelve

"Holds" means the lead read the cited spec and Rust lines and agrees. "Scale" means the difference
is an abstraction of the model's small integer scale, real but not a mismatch of rules.

| # | Claim, short | Verdict | Why |
|---|---|---|---|
| 1 | No spec variant is the shipped 45.3.1 controller | **Holds** | `asbuilt451` has a forced lift at `ca >= 4` and a flat 0.7 cut at `b >= 2` ticks. The code cuts above 200 ms to 0.95 of the slope estimate, has no forced lift, probes at 1.1 after 250 ms clear, lifts after 3 s clear and under 0.6 use (`egress_budget.rs:227-259`). The floor debit in code is floor-only (`:297-307`). So "as built fails" was shown against an earlier candidate. |
| 2 | `dlv` does not exist in the code, is node-wide in the spec, and the clear-time rule collapses the rate | **Holds** (one part not re-read) | `observe` takes a backlog reading only (`:213`). The budget is node-wide (`:337`). The pick's clear branch `Min(RMax, Min(rate + rate/2, Max(RMin, dlv*2)))` lowers the rate to `RMin` whenever `dlv` is small while clear. Not re-read: the `alm.rs:777` stub it cites. An under-reporting child pinning the node to the floor is the lower-only rule's known cost. |
| 3 | The pick never lifts; `RMax` has no counterpart | **Holds** | No branch of `best` or `pick` sets `rate' = None`. The code lifts and unpaces the transport on it. With claim 2 the pick would hold a node at the floor after its first cut and a quiet spell. |
| 4 | Concurrent `take` in arrival order breaks `AudioBeforeVideo` and `VideoBeforeBulk` | **Holds as a gap** | The code serves callers in arrival order and guarantees reserves, not strict priority within an instant (`:288-300`). The spec's single ordered step cannot show this. Whether the two worked examples occur at real sizes is not shown. |
| 5 | Unbounded control, large bulk sends and many waiters break six invariants | **Holds in part** | True by reading: control is always taken (`:289`), a floor send of any size is taken when the floor is not in debt and there is no lower clamp (`:297`, `:306`), waiters queue without bound. Then the next floor send waits `bits / floor`. Not shown: the sizes callers actually pass to `wait_bulk`; that decides how bad it is. To check in code before it is modelled. |
| 6 | Refill and observe run in the other order; `floor_tokens` keeps its debt across a lift | **Holds** | The code refills first, then cuts and clamps tokens to zero or below (`:214`, `:239`); the spec refills after. On lift the code zeroes `tokens` only (`:249-250`), and the floor is refilled only while a rate is in force (`:203-206`), so a floor debt is frozen across the lift. |
| 7 | `used` is a 1 s closed window lagging up to 2 s; `clearAge` is off by one | **Holds** | `:192-201`. In the first second `used_bps` is zero, so a first cut starts from `MIN_BPS`. The clear-age difference is one reading: scale. |
| 8 | Constants quantise away from the code | **Scale, with two real losses** | `RMin`, the floor, the AI step and `RMax` are artefacts of the unit (64 kbit/s). But the audio borrow is identically zero and the video reserve is zero at `r <= 6`, so those two rules are not exercised by the model at all. |
| 9 | A falling backlog makes the cut a no-op that still stamps the cut time; probing has no spacing and no ceiling; the unused lift fires under a held cap | **Holds** (one part flagged unverified by the reviewer) | `delivered_estimate` clamps growth at -0.5, so it returns up to twice `used`; `cut.min(from)` then leaves the rate and stamps `last_md_ms` (`:234-238`, `:269-278`). The probe multiplies per `observe` call with no spacing (`:255`). The lift after 3 s under 0.6 use is in the code by design (`:248`); it does mean a held cap with low demand is unpaced until demand returns. Unverified, as the reviewer said: whether several calls call `observe` on one budget. |
| 10 | Five invariants are vacuous or true by construction | **Holds** | `FirstNeverHeld == TRUE`. `NeverLiftedUnderCap` cannot fail for `best` or `pick` (claim 3). The algebra given for `AudioBeforeVideo`, `VideoBeforeBulk` and `WithinRate` follows from the single ordered step; not re-derived line by line. |
| 11 | Five invariants are weaker than their names | **Holds on the spec text; constants not re-read** | `AgeBound` exempts the onset, checks the queue after the drain, and `C \div 5` is zero at `C = 4`. `TypeOK` types two variables. The `DebtMax`, `LMax` and `KWire` values are from `rows_453.py`, which the lead did not re-read. |
| 12 | Fixed 500 ms cut spacing and a per-tick 1.5 probe need a design change | **Holds as a caution** | The code spaces cuts by depth, 500 ms to 1 s (`:230`), and its header says why. A probe per reading depends on the caller's cadence in the code too (claim 9). |

**What this changes.** The pick is not ready to code. Owed in the model: a variant that is the
shipped code; a lift rule for the pick and an invariant that can fail; no fall in rate while the
backlog reads clear; falsifiable priority invariants with arrival order free within a tick; the
report as a lagged, per-child, possibly missing input; floor debt across a lift; probe spacing in
time, not per reading; and a scale at which the audio borrow and the video reserve are non-zero.
Owed in the code, after the model: the frozen floor debt, the no-op cut that stamps its time, and
the sizes passed to `wait_bulk`.

## 2. The reviewer's output, verbatim

No `.cfg` files exist in `/home/emoore/CIRISEdge-callmodel/docs/design/call_congestion/rules_453`; TLC configurations are generated from `rows_453.py` (which I also read, along with `EgressBudget.tla`, `/home/emoore/CIRISEdge-453/src/transport/egress_budget.rs`, and direct call sites in `av_call.rs`, `av_call/alm.rs`, and `reticulum.rs`). Findings are ordered most important first and tagged by review question `(1)–(4)`.

1. **(1) As-built mismatch — `egress_budget.rs` already implements a 45.3.1/R35 slope-based controller, not `Ctl = "asbuilt451"` (nor `"r28"`).**
   - **Cut threshold:** `EgressBudget.tla:8, 64` triggers MD at `b >= 2` ticks (`>= 500 ms` at 250 ms/tick; comment says `> 400 ms`). `egress_budget.rs:62, 227` triggers at `b > MD_ABOVE_MS` (`200 ms`).
   - **Cut formula:** `EgressBudget.tla:78` always cuts to `0.7 * from`. `egress_budget.rs:98, 234-237, 269-278` estimates delivery rate `used_bps / (1.0 + growth.max(-0.5))` from the 1 s `readings` deque (when `span >= 500 ms` and `used_bps > 0.0`) and sets `(delivered * 0.95).min(from).max(MIN_BPS)`, falling back to `0.7 * from` only with insufficient history/use.
   - **Clear-time lift & climb:** `EgressBudget.tla:79` (`asbuilt451`) unconditionally lifts (`rate' = None`) at `ca >= 4` (~1 s clear), rendering lines `80-83` (`LiftT = 12` unused lift and `FastT = 8` `r + r/8` climb) dead code in `asbuilt451`. `egress_budget.rs:91-93, 100-103, 241-259` has **no forced lift**; it lifts only when `clear_for >= 3_000 ms` and `used_bps < used_against * 0.6`, and otherwise runs AI `r + max(8_000, r / 32)` for `< 250 ms` clear and multiplicative probing `r * 1.1` per reading at `>= 250 ms` clear (no `r / 8` tier).
   - **Floor debit:** `EgressBudget.tla:18-19, 40` states `"all"` (debit `floor_tokens` on both bulk paths) is as-built, whereas `egress_budget.rs:288, 297, 305-307` only debits `floor_tokens` when `via_floor` is true (`"floor_only"`, matching `rows_453.py:153` rather than the spec comments).

2. **(4) `'pick'` implementability — `dlv` ("child-reported delivered rate") does not exist in `egress_budget.rs`, mismatches node-wide scope, and contains a clear-time rate-collapse bug.**
   - `EgressBudget.tla:37-39, 69, 71, 112` assumes an exact, zero-lag, whole-uplink delivery oracle `dlv' = Min(q + sent, C)` every tick. `egress_budget.rs:213, 368` takes only `(now_ms, backlog_ms: Option<u64>)` and explicitly notes at line 218 that media lacks a delivery signal (I verified `av_call.rs:4395` only passes `reading: Option<u64>` and `av_call/alm.rs:777` stubs `delivered_bps: 0.0` on stall).
   - Even if `observe` added a `delivered_bps` parameter from child reports, `EgressBudget` paces the **entire node** (FIRST/control, bulk, replication, and all calls/legs, `egress_budget.rs:1-3, 337`), whereas a child only observes media delivered to that child. Using child-reported media rate as `dlv` under-counts non-media and multi-leg traffic, fails when there are no children or reports lag/drop during congestion, and lets a single slow or **under-reporting** malicious child pin the node's egress to `MIN_BPS` ("lower-only" only resists over-reporting).
   - **Spec rule defect (`EgressBudget.tla:71`):** When traffic is quiet or application-limited (`dlv < rate / 2`, e.g., `dlv = 0`), the clear-time "probe upward" expression `Min(rate + Max(1, rate \div 2), Max(RMin, dlv * 2))` actually **cuts `rate` down to `2 * dlv` (or `RMin`)**.

3. **(4) `'pick'` implementability — No lift transition and hardcoded `RMax` conflict with `egress_budget.rs` and leviculum pacing.**
   - `EgressBudget.tla:67-72` never transitions `rate` back to `None` once engaged and relies on `RMax = 8` (`512 kbit/s`) to bound probing.
   - `egress_budget.rs:27-31, 248-250` and `reticulum.rs:8809-8818` require lifting back to `None` to unpace the transport scheduler (`set_egress_rate(None)`), and `egress_budget.rs` has no `RMax` (uncapped uplinks vary widely). Implementing `'pick'` as specified would leave the node permanently paced after its first congestion event—and idle periods (`dlv = 0`) would collapse `rate` to `MIN_BPS` (`64 kbit/s`) via line 71, throttling subsequent calls/bulk from the start.

4. **(2) Unmodeled Rust behaviour — Concurrent, out-of-priority `take()` calls break `AudioBeforeVideo` and `VideoBeforeBulk`.**
   - `EgressBudget.tla:89-105` evaluates sends strictly in `Control -> Audio -> Video -> Bulk` order once per 250 ms tick. `egress_budget.rs:282-315, 384-392` serves concurrent callers in arrival order (`wait_bulk` polls every 20 ms).
   - **Breaks `VideoBeforeBulk`:** Bulk arriving early passes `tokens - bits >= r * 120ms` (`bMain`), draining `tokens` to `120 ms` of `R`; a Video frame arriving next in the same tick needing `> 80 ms` of `R` fails `tokens - bits >= r * 40ms`.
   - **Breaks `AudioBeforeVideo`:** Video succeeds, then a `Control` burst or `Bulk` floor send (`via_floor`) drives `tokens` negative (`egress_budget.rs:304`); a subsequent Audio frame in the same tick is rejected (`tokens < 0 && tokens + r * 0.02 < bits`).

5. **(2) Unmodeled Rust behaviour — Unbounded `Control`/FIRST traffic, variable/large `Bulk` sends, and queued `bulk_queue` waiters break `FloorDebtBounded`, `BulkWaitBound`, `WithinRate`, `FirstWireWait`, `AgeBound`, and `QueueBounded`.**
   - `EgressBudget.tla:60, 99, 107` fixes `k \in 0..1` (`<= 64 kbit/s`), constant bulk size `S = 2` (`4 kB`), a single boolean waiter `bwait`, and clamps `ftok >= -DebtMax`.
   - `egress_budget.rs:49-51, 159-161, 290, 304-306, 343, 384-392` admits arbitrary `Control` (including all unclassed `SendClass::First` traffic) with no limit, allows arbitrarily large `bytes` through the bulk floor whenever `floor_tokens >= 0.0` with **no lower clamp**, and queues arbitrary `N` bulk callers behind `bulk_queue`.
   - One large bulk send (e.g., 32 kB) drives `floor_tokens` to `-256_000` bits (breaking `FloorDebtBounded`), injects far more than `R + S + 1` in one tick (breaking `WithinRate`), and blocks the next waiter for `bits / floor_of(r)` (32 s at `8 kbit/s`, multiplied by `N` queued waiters, breaking `BulkWaitBound`). Unbounded FIRST bursts directly overflow the FIFO (`FirstWireWait`, `AgeBound`, `QueueBounded`).

6. **(1) As-built mismatch & (2) unmodeled bug — Reversed `refill`/`observe` order and un-reset `floor_tokens` across lift.**
   - **Refill order:** `EgressBudget.tla:61-88` runs `observe` first (clamping `t0 = Min(tok, 0)` on `md`) and then refills `t1 = Min(t0 + r1, r1)`, immediately granting a full 250 ms bucket on a cut tick. `egress_budget.rs:213-214, 239` calls `refill(now_ms)` first (at the old rate, setting `at_ms = now_ms`), then updates `rate` and sets `self.tokens = self.tokens.min(0.0)`, leaving an **empty** (`<= 0`) bucket immediately after a cut until time advances.
   - **Stale `floor_tokens` across lift:** `EgressBudget.tla:88` resets `f1 = 0` whenever `r1 = None`. `egress_budget.rs:202, 249-250` zeroes `tokens` on lift but **never resets `floor_tokens`** and stops refilling it while `rate == None`. Any negative `floor_tokens` debt present at lift stays frozen indefinitely and immediately stalls bulk via floor when a later budget engages (threatening `BulkWaitBound`).

7. **(1) As-built mismatch — 1-second lagged `used_bps`/`used_against` vs 1-tick `used`, and off-by-one `clearAge`.**
   - `EgressBudget.tla:78, 81, 111` uses the prior 250 ms tick's `sent` as `used` and compares against current `rate`. `egress_budget.rs:192-201, 233, 245-247` updates `used_bps` and `used_against` only when `now_ms - win_start_ms >= 1_000`: during the first second of uptime `used_bps == 0.0` (so an early cut starts at `MIN_BPS` regardless of real load), and `used_against` is the rate at the start of the previous closed 1 s window (lagging up to ~2 s).
   - `EgressBudget.tla:66` sets `ca = 1` on the first clear tick (`ca >= 4` fires on the 4th clear reading = 750 ms elapsed). `egress_budget.rs:242-244` initializes `clear_since = Some(now_ms)` so `clear_for = 0` on the first clear reading (`PROBE_AFTER_MS = 250` fires on the 2nd reading; `LIFT_AFTER_MS = 3_000` after 3,000 ms elapsed).

8. **(1) As-built mismatch — Coarse quantization/constants distort floors, AI step, reserves, audio borrow, and `RMax`.**
   - `RMin = 2` (`128 kbit/s`, `EgressBudget.tla:25`, `rows_453.py:54`) is 2× `MIN_BPS = 64_000.0` (`egress_budget.rs:77`).
   - `FloorOf(r) = Max(r \div 10, 1)` (`64 kbit/s` min, always `1` for `r <= RMax = 8`, `EgressBudget.tla:49`) is 8× `FLOOR_MIN_BPS = 8_000.0` (`egress_budget.rs:87`); floor depth `Max(1, (FloorOf(r1) * 2) \div 5) = 1` unit (`250 ms` at `64 kbit/s`, `EgressBudget.tla:88`) is 2.5×–20× `FLOOR_DEPTH_MS = 100.0` (`egress_budget.rs:89`).
   - Audio 20 ms borrow `(r1 * 2) \div 25` (`EgressBudget.tla:92`) is **identically `0`** for `r1 <= RMax = 8` (dead code vs `tokens + r * 0.02 >= bits`, `egress_budget.rs:291`).
   - Video/bulk reserves `vr = (r1 * 4) \div 25`, `br = (r1 * 12) \div 25` (`EgressBudget.tla:95, 100`) truncate to `vr = 0` for `r1 <= 6` (`<= 384 kbit/s`) and `br = 0` at `r1 = 2`, vs exact `f64` 40 ms / 120 ms reserves (`egress_budget.rs:81, 83, 292, 294`).
   - AI floor `Max(1, rate \div 32)` (`EgressBudget.tla:83`) is `64 kbit/s` (8× `AI_FLOOR_BPS = 8_000.0`, `egress_budget.rs:73`), and `RMax = 8` (`512 kbit/s`, `EgressBudget.tla:122`) has no counterpart in `egress_budget.rs`.

9. **(2) Unmodeled Rust behaviour — Slope-estimator non-cut on falling backlog, unbounded/un-gated probing, and unused-lift under a held cap break `NeverLiftedUnderCap`, `TypeOK`, `AgeBound`, and `QueueBounded`.**
   - In `egress_budget.rs:234-237, 269-278`, when backlog is still `> 200 ms` but falling (`b1 < b0`, e.g., `growth = -0.5`), `delivered_estimate()` returns `2 * used_bps`; `cut.min(from)` holds `rate` unchanged while still setting `last_md_ms = Some(now_ms)` (suppressing cuts for 500–1,000 ms). Coupled with RTT-lagged `backlog_ms` (vs exact zero-lag `q \div C` in `EgressBudget.tla:50`), this can violate `AgeBound` / `QueueBounded`.
   - `egress_budget.rs:255` has no `RMax` ceiling (breaking `TypeOK`'s `rate <= RMax`) and no minimum interval between probes; because `EgressBudget` is shared across calls (`egress_budget.rs:337`), `N` concurrent calls invoking `observe()` multiply probing to `1.1^N` per tick and interleave distinct calls' backlog readings into `self.readings`, corrupting `delivered_estimate()`. *(Unsure whether CIRISEdge currently allows multiple concurrent `av_call` instances; I did not check call-concurrency guards outside `av_call.rs:4395`.)*
   - Under a held uplink cap, if demand falls below `0.6 * used_against` for `>= 3 s` (e.g., muted/paused video), `egress_budget.rs:248-250` sets `rate = None`, violating `NeverLiftedUnderCap`.

10. **(3) Vacuous / tautological invariants — `FirstNeverHeld`, `NeverLiftedUnderCap` (for `best`/`pick`), `AudioBeforeVideo`, `VideoBeforeBulk`, and `WithinRate`.**
    - `FirstNeverHeld == TRUE` (`EgressBudget.tla:125`): literally `TRUE`, and never listed in `rows_453.py`.
    - `NeverLiftedUnderCap == ~onset => rate /= None` (`EgressBudget.tla:145`): **vacuously true for `best` and `pick`** (`rows_453.py:152-157`) because `EgressBudget.tla:67-77` has no branch that ever sets `rate' = None`.
    - `AudioBeforeVideo` (`EgressBudget.tla:131`) and `VideoBeforeBulk` (`EgressBudget.tla:132`): algebraically impossible to falsify under `Tick`'s fixed sequential evaluation (`t2 -> t3 -> t4`, `vr <= br`, `S > 0`): if audio fails then `t3 < 0` so `vOK = 0`; if video is short then `t4 <= vr` so `t4 - S < br` and `bMain` is false.
    - `WithinRate == ev.r /= None => ev.sent <= ev.r + S + 1` (`EgressBudget.tla:138`): both **algebraically tautological** (since `t1 <= r1`, audio + video `<= r1` when `t3 >= 0` or `<= 1` when `t3 < 0`, and bulk `<= S`, so `ev.sent <= r1 + S < r1 + S + 1` always) and **weaker than its name**: `ev.sent = sent - k` (`EgressBudget.tla:118`) **excludes Control (`k`)**, allows `250%` of `R` at `RMin = 2, S = 2`, and never checks multi-tick average rate.

11. **(3) Weak / misleading invariants — `FloorDebtBounded`, `AgeBound`, `QueueBounded`, `TypeOK`, and `FirstWireWait`.**
    - `FloorDebtBounded == ftok > -DebtMax` (`EgressBudget.tla:147`): comment claims "stays within one bulk send" (`-S = -2`), but with `DebtMax = 8` (`rows_453.py:55`) it permits `-7` (**3.5 sends**) and only checks that the artificial state clamp wasn't hit; omitted entirely from R35 (`rows_453.py:155-157`).
    - `AgeBound == ~onset => q < 3 * C + C \div 5` (`EgressBudget.tla:143`): exempts `onset = TRUE` structurally, checks post-drain `q'` rather than peak wait `q + sent` (up to `C` = 250 ms higher, so `q' = 11` already means `15 / 4 = 937 ms > 800 ms`), and truncates `C \div 5 = 0` at `C = 4`.
    - `QueueBounded == q < LMax` (`EgressBudget.tla:140`): with `LMax = 24, C = 4`, only checks `< 6 s` of FIFO (state-truncation guard, not "keeps the queue short").
    - `TypeOK == rate \in 0..RMax /\ q \in 0..LMax` (`EgressBudget.tla:122`): checks only 2 of 12 state variables (`tok`, `ftok`, `mdAge`, `clearAge`, `used`, `bwait`, `bage`, `ev`, `dlv`, `onset` unchecked).
    - `FirstWireWait` (`EgressBudget.tla:128`): in R35 (`rows_453.py:154`), `KWire = 5` (`1,250 ms`), weaker than `AgeBound` once `~onset`, and checks start-of-tick `q` rather than in-tick queue behind media/bulk.

12. **(4) `'pick'` implementability — Fixed 500 ms MD spacing and tick-coupled `×1.5` probing require design/cadence changes.**
    - `EgressBudget.tla:63` drops depth-clamped MD spacing (`b.clamp(500, 1000)` at `egress_budget.rs:230`) for fixed `mdAge >= 2` (500 ms). While trivial to code, `egress_budget.rs:17-20` documents that fixed 500 ms cuts oscillated deep queues (`0 -> 3.4 s -> 0`) on the bench.
    - `EgressBudget.tla:71`'s `×1.5` per clear reading assumes a fixed single-caller 250 ms `observe()` cadence; `BudgetCore` would need an explicit probe-spacing timer (unlike the current un-gated `PROBE_FACTOR` at `egress_budget.rs:255`) to avoid cadence-dependent exponential blowup.

**What I did not check:** I did not run TLC or `cargo test`, did not read `budget_sim.py` or `compare_estimators.py`, did not inspect `leviculum_std`'s internal egress scheduler, and did not verify whether CIRISEdge allows multiple simultaneous active `av_call` instances to call `EgressBudget::observe`.


## 3. Step log (stderr), verbatim

```
  · list_dir /home/emoore/CIRISEdge-callmodel/docs/design/call_congestion/rules_453
  · read_file /home/emoore/CIRISEdge-453/src/transport/egress_budget.rs
  · read_file /home/emoore/CIRISEdge-453/src/transport/egress_budget.rs
  · read_file /home/emoore/CIRISEdge-callmodel/docs/design/call_congestion/rules_453/EgressBudget.tla
  · search /home/emoore/CIRISEdge-callmodel/docs/design/call_congestion/rules_453 /EgressBudget/
  · read_file /home/emoore/CIRISEdge-callmodel/docs/design/call_congestion/rules_453/rows_453.py
  · search /home/emoore/CIRISEdge-453/src /EgressBudget|egress_budget|observe\(/
  · read_file /home/emoore/CIRISEdge-453/src/transport/av_call.rs
  · read_file /home/emoore/CIRISEdge-453/src/transport/reticulum.rs
  · read_file /home/emoore/CIRISEdge-callmodel/docs/design/call_congestion/rules_453/child_report.py
  · search /home/emoore/CIRISEdge-453/src /delivered_rate|received_rate|child_report|delivered_bps|report_every/
  · read_file /home/emoore/CIRISEdge-453/src/transport/av_call/alm.rs
[219938 tokens]
```
