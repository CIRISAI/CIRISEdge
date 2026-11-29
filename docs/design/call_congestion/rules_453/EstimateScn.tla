------------------------------ MODULE EstimateScn ------------------------------
(* P-EST, M4 ONSET PROBE + M5 WIRE-AGED READING (Level 0). One uplink: the
   pacer's queue (in-process), then the kernel FIFO the path drains at the
   cap. The reading is the age of the oldest unproved timed message less the
   RTT floor, min over the legs that have one, with at least two such legs.
   Flows are not named: the estimate is per uplink, fed by every unit on it.

   As specified (CIRISEdge work/45.4-tx):
     63eac7dc ONSET PROBE  while not stalled and fanned out to >= 2 own
                           primary children on datagram legs, the own OFFER
                           (a timed message) goes to the first two every tick
     a4afb865 WIRE AGE     reading = send-clock age - the scheduler's
                           Control-class oldest age NOW (an approximation of
                           the measured message's own wait in the scheduler)
     R35b first cut        R <- 0.95 x C_est, C_est = used / (1 + g), g the
                           reading's growth per second (saturates at 1)
   As built (v45.3.1): offers once a second per leg; media on datagrams (no
   proof) so most ticks have no timed message out: no reading; the
   scheduler's queue is in the reading.

   Units: ticks of 250 ms; rates in units of ~90 kbit/s (the field: 3.15
   Mbit/s sent before the first cut = 35, a 250 kbit/s cap = 3, one copy of
   the own flow + control = 5). The kernel FIFO's wait is its depth / Cap.                                          *)
EXTENDS Naturals

CONSTANTS Mode,       \* "asbuilt" | "spec" | "exact" (the message's own wire hand-off time)
          OneCopy,    \* one copy of the own flow + control, in units
          FirstCut,   \* "slope" (R35b) | "onecopy" (cut straight to one copy + control) | "report"
          Fan, Cap,   \* copies per tick sent before the cut; the cap in copies per tick
          SchedMax,   \* the most the scheduler's control queue holds (ticks of wait)
          OQB,        \* the onset queue bound under test (kernel FIFO, units)
          H

VARIABLES t, kq, rate, outAge, wPrev, schedNow, schedAtSend, cuts, detectedAt, underAt,
          falseRead, peak

vars == <<t, kq, rate, outAge, wPrev, schedNow, schedAtSend, cuts, detectedAt, underAt,
          falseRead, peak>>
None == 99

Init == /\ t = 0 /\ kq = 0 /\ rate = None /\ outAge = None /\ wPrev = None
        /\ schedNow = 0 /\ schedAtSend = 0 /\ cuts = 0
        /\ detectedAt = None /\ underAt = None /\ falseRead = FALSE /\ peak = 0

Max(a, b) == IF a > b THEN a ELSE b

Tick ==
  /\ t < H
  /\ \E sq \in 0..SchedMax :                      \* the scheduler's control queue now (env)
     LET sent    == IF rate = None THEN Fan + 1 ELSE rate      \* copies + control
         kq2     == IF kq + sent > Cap THEN kq + sent - Cap ELSE 0
         wait    == kq2 \div Cap                  \* the kernel FIFO's wait for a unit sent now
         \* as built: one offer a second; the oldest unproved one keeps ageing.
         \* spec / exact: a timed message every tick (the onset probe); the one
         \* measured now left last tick, with its own scheduler wait schedAtSend
         \* and its own kernel wait wPrev; the scheduler's queue NOW is sq.
         ageAB   == IF wPrev /= None /\ (t - 1) % 4 = 0 THEN wPrev + schedAtSend   \* the offer sent last tick
                    ELSE (IF outAge /= None THEN outAge + 1 ELSE None)
         ageP    == IF wPrev = None THEN None ELSE wPrev + schedAtSend
         rd      == CASE Mode = "asbuilt" -> ageAB                                  \* scheduler wait included
                      [] Mode = "spec"    -> IF ageP = None THEN None
                                             ELSE IF ageP > sq THEN ageP - sq ELSE 0   \* minus the queue NOW
                      [] OTHER            -> IF ageP = None THEN None ELSE wPrev       \* minus its own wait
         \* the kernel-queue part of what is read (the measured message's own)
         wire    == IF wPrev = None THEN 0 ELSE wPrev
         over    == rd /= None /\ rd >= 2                 \* >= 400 ms (two ticks)
         estC    == CASE FirstCut = "slope"   -> (sent * 10) \div 19   \* used/(1+g), g saturates at 1; x0.95
                      [] FirstCut = "onecopy" -> OneCopy                  \* one copy + control
                      [] OTHER                -> Cap                      \* the first child report
         r2      == IF over THEN (IF rate = None THEN estC ELSE (rate * 10) \div 19)
                    ELSE rate
     IN /\ kq' = kq2 /\ rate' = r2 /\ outAge' = ageAB /\ wPrev' = wait
        /\ schedNow' = sq /\ schedAtSend' = sq
        /\ cuts' = cuts + (IF over /\ r2 /= rate THEN 1 ELSE 0)
        /\ detectedAt' = IF detectedAt = None /\ over THEN t ELSE detectedAt
        /\ underAt' = IF underAt = None /\ r2 /= None /\ r2 <= Cap THEN t ELSE underAt
        /\ falseRead' = (falseRead \/ (over /\ wire < 2))
        /\ peak' = Max(peak, kq2)
        /\ t' = t + 1

Spec == Init /\ [][Tick]_vars

TypeOK == kq \in Nat
\* C1: congestion is detected within 1 s (4 ticks) of the onset
DetectWithin1s == (t >= 5) => detectedAt <= 4
\* the budget is under the cap within 2 cuts of the detection
UnderCapInTwoCuts == (underAt /= None) \/ cuts < 2
UnderCapWithin2s == (t >= 9) => underAt <= 8
\* C2: no false backlog: a reading over 400 ms only with the kernel queue there
NoFalseBacklog == ~falseRead
\* the onset flood the kernel holds stays under 1 s of the cap
OnsetQueueBounded == kq <= OQB
=============================================================================
