----------------------------- MODULE EstimateRate -----------------------------
(* P-EST, the RATE half (Level 0): the R35 pick restated in general form, and
   the controller shipped in v45.3.1, against one uplink. The READING half is
   Estimate.tla (M4/M5); this module takes the reading as given: the wait of
   the unit sent one tick ago (one step of lag).

   One budget for the node: every unit on the uplink draws on it, whatever
   its flow (the source here is "target-following up to Want", plus one unit
   of control a tick, or 0..3 with Jitter: control is never held). No flow is named; the estimate exists with no call up.

   Variants (Ctl):
     "asbuilt4531"  egress_budget.rs at v45.3.1, line for line:
                    observe() refills first, then
                    b > 200 ms: cut at most once per clamp(b, 500 ms, 1 s) to
                      max(MIN, min(from, 0.95 x delivered_estimate)) or
                      from x 0.7 with < 500 ms of readings or no use; from =
                      R, or the last closed second's use (0 in the first
                      second); the cut stamps last_md even when it is a no-op;
                    b < 100 ms: clear_since set at the FIRST clear reading;
                      clear >= 3 s and use < 0.6 x the rate the last closed
                      window opened at: lift (None); else clear >= 250 ms:
                      R x 1.1 a reading; else R + max(8 kbit/s, R/32);
                    between: hold.
                    delivered_estimate = used / (1 + max(growth, -0.5)) over
                    the last second's readings; used = the last CLOSED 1 s
                    window.
     "pick35b"      the R35b pick as first written (EgressBudget.tla Ctl
                    "pick"), with its delivered rate made real: the sum of
                    the children's reports of their own copies, lagged
                    ReportLag ticks, and 0 when missing (alm.rs stubs
                    delivered_bps 0.0). Cut x0.7 bounded by 0.95 x reported;
                    clear: min(R x 1.5, 2 x reported); no lift.
     "pick"         the revised pick: the code's slope cut (the sender's own
                    estimate; reports steer the branch, not the uplink), plus
                      a no-op cut does not stamp (the next reading may cut);
                      the cut drains the standing queue: 0.95 x delivered less
                      the queue the reading shows, spread over 1 s (cutting to
                      0.95 x delivered alone left a 640 ms queue draining at
                      5 % a second);
                      the first cut (and the slope estimate) start from the
                      most recent use (last tick, open window, closed window);
                      clear never lowers R; one probe per 250 ms of time;
                      lift after 3 s clear while app-limited, but never at a
                      reading whose window the source has just refilled.

   Scale: one step = 250 ms. 1 unit = 4 kbit, so 1 unit a tick = 16 kbit/s.
   MIN_BPS 64 kbit/s = 4; the cap 256 kbit/s = 16; Want 480 kbit/s = 30 (the
   source, near 2x the cap) or 64 kbit/s = 4 (a pause: muted video). AI's
   8 kbit/s floor rounds up to 1 unit (16 kbit/s, 2x the code's).          *)
EXTENDS Integers, Sequences

CONSTANTS Ctl, Jitter, MinR, CapU, Big, WantHi, WantLo, CapTo, Pause, PauseLen,
          ReportLag, LiftBy, SettleT, PinT, H

VARIABLES t, rate, q, bPrev, readings, lastMd, clearSince, lastProbe,
          winStart, winBits, usedBps, winRate, usedAgainst,
          capFrom, pauseAt, want, lastSent, repHist, missing,
          firstCut, noopStamp, fellClear, liftBinding, pinnedFor, maxWait

vars == <<t, rate, q, bPrev, readings, lastMd, clearSince, lastProbe,
          winStart, winBits, usedBps, winRate, usedAgainst,
          capFrom, pauseAt, want, lastSent, repHist, missing,
          firstCut, noopStamp, fellClear, liftBinding, pinnedFor, maxWait>>

None == 0
NoTime == -1
Max(a, b) == IF a > b THEN a ELSE b
Min(a, b) == IF a < b THEN a ELSE b
Clamp(x, lo, hi) == Max(lo, Min(x, hi))
Now == t * 250
Capped == capFrom <= t /\ t < CapTo
CapNow == IF Capped THEN CapU ELSE Big
Paused == pauseAt > 0 /\ pauseAt <= t /\ t < pauseAt + PauseLen
WantNow == IF Paused THEN WantLo ELSE WantHi

Init == /\ t = 0 /\ rate = None /\ q = 0 /\ bPrev = 0 /\ readings = <<>>
        /\ lastMd = NoTime /\ clearSince = NoTime /\ lastProbe = NoTime
        /\ winStart = 0 /\ winBits = 0 /\ usedBps = 0 /\ winRate = None /\ usedAgainst = NoTime
        /\ capFrom \in {2, 6}                       \* onset inside / after the first second
        /\ pauseAt \in IF Pause THEN {0, 24, 40} ELSE {0}
        /\ want = WantHi /\ lastSent = 0
        /\ repHist = [i \in 1..ReportLag |-> 0] /\ missing = FALSE
        /\ firstCut = NoTime /\ noopStamp = FALSE /\ fellClear = FALSE
        /\ liftBinding = FALSE /\ pinnedFor = 0 /\ maxWait = 0

\* the slope estimate (code: delivered_estimate), units a tick; NoTime if none
Est(rd, used) ==
    IF Len(rd) < 3 \/ used <= 0 THEN NoTime
    ELSE LET span == 250 * (Len(rd) - 1)
             g    == Max(rd[Len(rd)] - rd[1], -(span \div 2))
         IN (used * span) \div (span + g)

Tick ==
  /\ t < H
  /\ \E miss \in (IF Ctl = "pick35b" THEN BOOLEAN ELSE {FALSE}),
        k \in (IF Jitter THEN {0, 1, 2, 3} ELSE {1}) :      \* control units this tick
     LET \* ---- refill(): close the 1 s window
         closes  == Now - winStart >= 1000
         used1   == IF closes THEN (winBits * 250) \div (Now - winStart) ELSE usedBps
         ua1     == IF closes THEN winRate ELSE usedAgainst
         ws1     == IF closes THEN Now ELSE winStart
         wb1     == IF closes THEN 0 ELSE winBits
         wr1     == IF closes THEN rate ELSE winRate
         \* ---- observe(b)
         b       == bPrev
         rdAll   == Append(readings, b)
         rd1     == IF Len(rdAll) > 5 THEN Tail(rdAll) ELSE rdAll
         over    == b > 200
         clr     == b < 100
         due     == lastMd = NoTime \/ Now - lastMd >= Clamp(b, 500, 1000)
         partial == IF Now - ws1 > 0 THEN (wb1 * 250) \div (Now - ws1) ELSE 0
         \* pick: use is the most recent figure (the last tick, the open window,
         \* the closed one), not a window that lags the source by up to 2 s
         useNow  == IF Ctl = "pick" THEN Max(used1, Max(partial, lastSent)) ELSE used1
         from    == IF rate /= None THEN rate ELSE Max(useNow, MinR)
         est     == Est(rd1, useNow)
         dlvRep  == IF missing THEN 0 ELSE repHist[1]
         cutTo   == IF Ctl = "pick35b"
                      THEN Max(MinR, Min((from * 7) \div 10, (Max(dlvRep, 1) * 19) \div 20))
                    ELSE IF Ctl = "pick" /\ est /= NoTime
                      \* pick: 0.95 x delivered LESS the standing queue drained over
                      \* 1 s (b ms of queue at est is b x est / 250 units; / 4 ticks)
                      THEN Max(MinR, Min(from, (est * 19) \div 20 - (b * est) \div 1000))
                    ELSE Max(MinR, Min(from, IF est = NoTime THEN (from * 7) \div 10
                                              ELSE (est * 19) \div 20))
         noop    == rate /= None /\ cutTo >= rate
         doCut   == over /\ due
         stamp   == doCut /\ (Ctl /= "pick" \/ ~noop)
         since   == IF clearSince = NoTime THEN Now ELSE clearSince
         clearFor == Now - since
         unused  == ua1 /= NoTime /\ ua1 /= None /\ used1 * 10 < ua1 * 6
         \* pick: no lift while the last tick's sends are back near R (the closed
         \* window's use lags the source by up to 2 s)
         refilled == Ctl = "pick" /\ lastSent * 10 >= rate * 6
         lift    == Ctl /= "pick35b" /\ clr /\ rate /= None /\ clearFor >= 3000 /\ unused /\ ~refilled
         probeOK == Ctl /= "pick" \/ lastProbe = NoTime \/ Now - lastProbe >= 250
         rClear  == CASE Ctl = "pick35b" ->
                           IF clearFor >= 250
                           THEN Min(rate + rate \div 2, Max(MinR, dlvRep * 2)) ELSE rate
                      [] clearFor >= 250 /\ probeOK -> rate + Max(1, rate \div 10)
                      [] clearFor >= 250            -> rate
                      [] OTHER                      -> rate + Max(1, rate \div 32)
         r1      == IF doCut THEN (IF Ctl = "pick" /\ noop THEN rate ELSE cutTo)
                    ELSE IF clr /\ rate /= None THEN (IF lift THEN None ELSE rClear)
                    ELSE rate
         \* ---- the sends: control 1 unit; the source fills what R leaves, up to Want
         w       == WantNow
         media   == IF r1 = None THEN w ELSE Min(w, Max(0, r1 - k))
         sent    == k + media
         c       == CapNow
         q2      == Max(0, q + sent - c)
         out     == Min(q + sent, c)
         waitMs  == (q2 * 250) \div c
         \* what the children see of their own copies (the media share of out)
         dlvNow  == IF sent = 0 THEN 0 ELSE (out * media) \div sent
     IN /\ rate' = r1 /\ q' = q2 /\ bPrev' = waitMs /\ readings' = rd1
        /\ lastMd' = IF stamp THEN Now ELSE lastMd
        /\ clearSince' = IF clr THEN since ELSE NoTime
        /\ lastProbe' = IF clr /\ rate /= None /\ ~lift /\ clearFor >= 250 /\ probeOK THEN Now ELSE lastProbe
        /\ winStart' = ws1 /\ winBits' = wb1 + sent /\ usedBps' = used1
        /\ winRate' = wr1 /\ usedAgainst' = ua1
        /\ want' = w /\ lastSent' = sent
        \* a child that stops reporting stays silent (missing is sticky)
        /\ repHist' = Append(Tail(repHist), dlvNow) /\ missing' = (missing \/ miss)
        /\ firstCut' = IF firstCut = NoTime /\ doCut /\ rate = None THEN r1 ELSE firstCut
        /\ noopStamp' = (noopStamp \/ (stamp /\ noop))
        /\ fellClear' = (fellClear \/ (clr /\ r1 /= None /\ rate /= None /\ r1 < rate))
        \* the source has wanted more than the cap since the previous tick
        /\ liftBinding' = (liftBinding \/ (lift /\ want + 1 > c))
        \* pinned: under the cap, clear, the source wanting more, R under half the cap
        \* (the climb after a cap ends is LiftsAfterCap's, not this)
        /\ pinnedFor' = IF Capped /\ r1 /= None /\ clr /\ r1 + 1 < w /\ r1 * 2 < c THEN pinnedFor + 1 ELSE 0
        /\ maxWait' = IF Capped /\ t >= capFrom + SettleT /\ ~Paused
                          /\ ~(pauseAt > 0 /\ t >= pauseAt + PauseLen /\ t < pauseAt + PauseLen + SettleT)
                      THEN Max(maxWait, waitMs) ELSE maxWait
        /\ capFrom' = capFrom /\ pauseAt' = pauseAt
        /\ t' = t + 1

Spec == Init /\ [][Tick]_vars

TypeOK == rate \in 0..(4 * Big) /\ q \in Nat
\* the first cut is not to the floor for want of a closed window (claim 7)
FirstCutFromUse == firstCut = NoTime \/ firstCut * 2 >= CapU
\* a cut that changes nothing does not stop the next one (claim 9)
NoOpCutNoStamp == ~noopStamp
\* R never falls while the backlog reads clear (an app-limited sample may only raise)
NoFallWhileClear == ~fellClear
\* a child that does not report (or under-reports) cannot pin the node low
NotPinned == pinnedFor < PinT
\* a lift never fires at a reading where the source wants more than the cap
NoLiftWhileBinding == ~liftBinding
\* the budget lifts after the cap: the pick can lift (claim 2/3)
LiftsAfterCap == (t >= CapTo + LiftBy) => rate = None
\* settled under the cap (4 s after an onset or a pause's end): the wait < 400 ms
AgeBound == maxWait < 400
\* (not a property) fails at the horizon so TLC prints one whole behaviour
EndTrace == t < H
=============================================================================
