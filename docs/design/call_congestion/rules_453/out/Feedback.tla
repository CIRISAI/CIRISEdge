------------------------------- MODULE Feedback -------------------------------
(* P-FEED, the CHILD's side, restated in the shape of FSD section 8.3: Step
   per variant, Env with one action per kind of event, properties each paired
   with a reachability check (Reach*: expected to be VIOLATED).

   The parent's side (what a report may do to R: lower-only, at cuts, the
   second-highest of the fresh reports so one reporter cannot lower it) is in
   Estimate.tla's StepSpec, with a child that files false denials in its Env.
   Level 1 composes the two through ReportArrived = SendReport.

   A direct child receives the units of its parent's own flows and reports,
   every span, the bytes it received of them, in WIRE units (the same unit
   the parent counted when it handed them off).

   Events in:     Tick(now)
                  UnitArrived(now, seq, wire, frame)   (its wire and frame lengths)
   Commands out:  SendReport(seq_hi, bytes, span)

   Variants:
     StepFrame  the draft's counting as read in M6 (d): frame bytes, so the
                per-packet overhead reads at the parent as loss
     StepSpec   wire bytes (Envelope.tla's wire-cost function)

   One step = 250 ms; a report every tick.                                  *)
EXTENDS Integers, Sequences

CONSTANTS Variant, Overhead, H

Init0 == [bytes |-> 0, hi |-> 0]

StepFrame(s, e) ==
  CASE e.k = "UnitArrived" -> [s |-> [s EXCEPT !.bytes = s.bytes + e.frame, !.hi = e.seq], out |-> <<>>]
    [] e.k = "Tick"        -> [s |-> [s EXCEPT !.bytes = 0],
                               out |-> <<[k |-> "SendReport", hi |-> s.hi, bytes |-> s.bytes, span |-> 250]>>]
    [] OTHER -> [s |-> s, out |-> <<>>]
StepSpec(s, e) ==
  CASE e.k = "UnitArrived" -> [s |-> [s EXCEPT !.bytes = s.bytes + e.wire, !.hi = e.seq], out |-> <<>>]
    [] e.k = "Tick"        -> [s |-> [s EXCEPT !.bytes = 0],
                               out |-> <<[k |-> "SendReport", hi |-> s.hi, bytes |-> s.bytes, span |-> 250]>>]
    [] OTHER -> [s |-> s, out |-> <<>>]
Step(s, e) == IF Variant = "frame" THEN StepFrame(s, e) ELSE StepSpec(s, e)

\* ================================================================ the world
VARIABLES core, t, sentWire, recvWire, lost, arrPend, obs
vars == <<core, t, sentWire, recvWire, lost, arrPend, obs>>

Init == /\ core = Init0 /\ t = 0 /\ sentWire = 0 /\ recvWire = 0 /\ lost = FALSE /\ arrPend = TRUE
        /\ obs = [reportLow |-> FALSE, reported |-> FALSE, lossSeen |-> FALSE]

\* the parent sends one unit a tick (frame 100, wire 100 + Overhead); the
\* path may lose it
EnvArrive == /\ arrPend
             /\ \E drop \in BOOLEAN :
                  /\ IF drop THEN UNCHANGED <<core, recvWire>>
                     ELSE /\ core' = Step(core, [k |-> "UnitArrived", now |-> t * 250, seq |-> t,
                                                 wire |-> 100 + Overhead, frame |-> 100]).s
                          /\ recvWire' = recvWire + 100 + Overhead
                  /\ lost' = drop
                  /\ obs' = [obs EXCEPT !.lossSeen = obs.lossSeen \/ drop]
             /\ sentWire' = sentWire + 100 + Overhead
             /\ arrPend' = FALSE /\ UNCHANGED t

EnvTick == /\ ~arrPend /\ t < H
           /\ LET r == Step(core, [k |-> "Tick", now |-> (t + 1) * 250])
                  rep == r.out[1]
              IN /\ core' = r.s
                 \* the parent reads the report against what it handed off for that span
                 /\ obs' = [obs EXCEPT !.reported = TRUE,
                              !.reportLow = obs.reportLow \/ (~lost /\ rep.bytes < 100 + Overhead)]
           /\ t' = t + 1 /\ arrPend' = TRUE
           /\ UNCHANGED <<sentWire, recvWire, lost>>

Next == EnvArrive \/ EnvTick
Spec == Init /\ [][Next]_vars

TypeOK == core.bytes >= 0
\* a span with no loss is never reported as a loss (C2 at the parent)
NoPhantomLoss  == ~obs.reportLow
ReachReport    == ~obs.reported
\* a lost unit is reported (the report is not blind): a reachability pair
ReachLoss      == ~obs.lossSeen
=============================================================================
