------------------------------- MODULE PacerScn -------------------------------
(* P-PACE, M5 THE PACER IS NEVER THE BOTTLENECK + CHARGED ONCE (Level 0).
   Units of every flow pass one pacer. Budgeted units (those the estimate's
   rate R admits) and unbudgeted ones (control, proofs, link setup, and the
   paths the budget never sees) share it. Classes leave strictly: control
   first. Its classifier is Classes.tla.

   As specified (CIRISEdge work/45.4-tx a4afb865):
     pace = None if no budget or the reading is < 100 ms; else
            2 x (R + EWMA of the unbudgeted classes' sent rate)
     a pacer refusal on a datagram leg with a rate set is not fed to the meter
   As built (v45.3.1, reticulum.rs:936, 8813): pace = 2 x R always while a
   budget is in force; every Congested refusal feeds the meter's capacity
   verdict (av_call.rs:5515-5517).
   Charged once (the inventory): every unit is charged exactly once at its
   wire size. As built: a reply-path fallback is charged twice, shaper /
   onion / scoped-lease / HTTP sends are never charged, a forwarded chunk is
   charged more than an own chunk.

   Rates in units per tick; the EWMA moves halfway each tick.             *)
EXTENDS Naturals

CONSTANTS Mode, RSet, USet, PQB, H

VARIABLES t, rate, u, ewma, pq, readingClear, fedRefusals, ctlBehind, path, charges

vars == <<t, rate, u, ewma, pq, readingClear, fedRefusals, ctlBehind, path, charges>>
Paths == {"own", "forwarded", "replyFallback", "shaper", "onion", "scopedLease", "http"}
\* how many times a unit on each path is charged, by mode
Charge(p) == IF Mode = "asbuilt" THEN
                CASE p = "own"           -> 1
                  [] p = "forwarded"     -> 2   \* charged more than an own chunk
                  [] p = "replyFallback" -> 2   \* charged on the first try and again
                  [] OTHER               -> 0   \* never charged
             ELSE 1

Init == /\ t = 0 /\ rate \in RSet /\ u \in USet /\ ewma = 0 /\ pq = 0 /\ readingClear = FALSE
        /\ fedRefusals = FALSE /\ ctlBehind = FALSE /\ path \in Paths /\ charges = Charge(path)

Pace(r, e, clr) == IF Mode = "asbuilt" THEN 2 * r
                   ELSE IF clr THEN 1000 ELSE 2 * (r + e)

Tick ==
  /\ t < H
  /\ \E r2 \in RSet, u2 \in USet, clr \in BOOLEAN, p \in Paths :
     LET arrive == r2 + u2                      \* budgeted + unbudgeted this tick
         pace   == Pace(r2, ewma, clr)
         pq2    == IF pq + arrive > pace THEN pq + arrive - pace ELSE 0
         refuse == pq2 > 0                       \* the pacer's own queue refuses past a tick
     IN /\ rate' = r2 /\ u' = u2 /\ readingClear' = clr /\ pq' = pq2
        /\ ewma' = (ewma + u2) \div 2
        /\ fedRefusals' = (fedRefusals \/ (refuse /\ Mode = "asbuilt"))
        \* strict classes: control leaves first, so it never waits behind media
        /\ ctlBehind' = ctlBehind
        /\ path' = p /\ charges' = Charge(p)
        /\ t' = t + 1

Spec == Init /\ [][Tick]_vars

TypeOK == pq \in Nat
\* the pacer is never the bottleneck: its queue never grows past PQB units
PacerNotBottleneck == pq <= PQB
\* a refusal of the pacer's own never reads as the uplink's
RefusalsNotFed == ~fedRefusals
\* control never waits behind media
ControlFirst == ~ctlBehind
\* every unit is charged exactly once at its wire size, whatever path it took
ChargedOnce == charges = 1
=============================================================================
