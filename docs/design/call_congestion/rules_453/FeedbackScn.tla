------------------------------ MODULE FeedbackScn ------------------------------
(* P-FEED x P-EST, M6 CHILD REPORT, LOWER-ONLY (Level 0). One sender, its
   uplink (a FIFO drained at Cap), one direct child that reports what it
   received of the sender's own flows every tick (250 ms). The flow is
   "target-following" (the source fills what the rate allows) or
   app-limited (it wants less: an idle or audio-only phase).

   As specified (CIRISEdge work/45.4-tx 8131e68b): REPORT 0x09, 52 B, every
   250 ms; f = reported / wire bytes sent to that child; bound = 0.95 x f x
   used; the delay rule cuts x0.7 at >= 200 ms; the probe is x1.5 a tick
   after 250 ms clear, capped at 2 x delivered.
   The questions, as variants:
     Apply  = "none" (no report: the delay rule alone, the liar's yardstick) |
              "continuous" (R <- min(R, bound) every tick) | "cut" (only at
              a delay cut, the draft) | "gcc" (always R <= 1.5 x delivered,
              the bound at cuts; GCC's cap, BBR's app-limited rule)
     Units  = "same" (both ends count wire units) | "frame" (the child counts
              frame bytes, the parent wire bytes: the per-packet overhead
              reads as loss)
     Liar   = the child reports f = 1 whatever arrived

   Rates in units of 10 kbit/s per tick; per-packet overhead makes frame
   bytes OverPct % of wire bytes.                                         *)
EXTENDS Naturals

CONSTANTS Apply, Units, Liar, Cap, Demand, RMin, RMax, OverPct, QB, H

VARIABLES t, rate, q, clear, deliv, used, spurious, maxRate, collapsed, capOn

vars == <<t, rate, q, clear, deliv, used, spurious, maxRate, collapsed, capOn>>
Min(a, b) == IF a < b THEN a ELSE b
Max(a, b) == IF a > b THEN a ELSE b

Init == /\ t = 0 /\ rate = RMax /\ q = 0 /\ clear = 0 /\ deliv = 0 /\ used = 0
        /\ spurious = FALSE /\ maxRate = 0 /\ collapsed = FALSE /\ capOn = FALSE

Tick ==
  /\ t < H
  /\ \E want \in Demand, cap2 \in BOOLEAN :          \* the source's want; the cap on or off
     LET c      == IF cap2 THEN Cap ELSE RMax * 2
         sent   == Min(rate, want)                   \* app-limited when want < rate
         q2     == IF q + sent > c THEN q + sent - c ELSE 0
         out    == Min(q + sent, c)                  \* what the wire carried this tick
         \* the child's report: honest in the same units, honest in frame bytes, or a liar
         rx     == IF Liar THEN sent
                   ELSE IF Units = "frame" THEN (out * OverPct) \div 100 ELSE out
         f100   == IF sent = 0 THEN 100 ELSE Min((rx * 100) \div sent, 100)
         dEst   == (f100 * sent) \div 100            \* delivered, as the report says
         bound  == Max((95 * dEst) \div 100, RMin)
         over   == q2 >= 1 * c                        \* the delay reading past ~200 ms (a tick of wait)
         cl2    == IF q2 = 0 THEN clear + 1 ELSE 0
         \* the delay rule
         rDelay == IF over THEN Max((rate * 7) \div 10, RMin)
                   ELSE IF cl2 >= 1 THEN Min(RMax, Min(rate + rate \div 2, Max(RMin, 2 * Max(dEst, 1))))
                   ELSE rate
         r2     == CASE Apply = "continuous" -> Min(rDelay, bound)
                     [] Apply = "cut"        -> IF over THEN Min(rDelay, bound) ELSE rDelay
                     [] Apply = "none"       -> rDelay
                     [] OTHER                -> IF over THEN Min(rDelay, bound)
                                                ELSE IF sent < rate THEN rDelay   \* app-limited: may only raise
                                                ELSE Min(rDelay, Max(RMin, (3 * dEst) \div 2))
     IN /\ rate' = r2 /\ q' = q2 /\ clear' = cl2 /\ deliv' = dEst /\ used' = sent
        /\ capOn' = cap2
        \* a cut while the uplink is clear is spurious (C2)
        /\ spurious' = (spurious \/ (~cap2 /\ q2 = 0 /\ r2 < rate /\ r2 < want))
        /\ maxRate' = Max(maxRate, r2)
        \* app-limited collapse: with the uplink clear and the source using less
        \* than the rate, the rate is LOWERED below half of what the source may
        \* want next (a slow climb back after a real cap is not counted)
        /\ collapsed' = (collapsed \/ (~cap2 /\ q2 = 0 /\ sent < rate /\ r2 < rate /\ r2 < RMax \div 2))
        /\ t' = t + 1

Spec == Init /\ [][Tick]_vars

TypeOK == rate \in 0..(RMax * 2)
\* C2: no cut while the uplink is clear (no false backlog from the report)
NoSpuriousCut == ~spurious
\* an idle or app-limited phase does not drag the rate down to usage
NoAppLimitedCollapse == ~collapsed
\* the queue stays within QB (QB = the delay rule alone's worst, found by TLC):
\* a liar is no worse than no report at all
QueueWithin == q <= QB
=============================================================================
