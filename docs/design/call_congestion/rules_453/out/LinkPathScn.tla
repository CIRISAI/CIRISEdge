------------------------------ MODULE LinkPathScn ------------------------------
(* P-PATH, M2 DIAL RACE (Level 0). One ORDERED member pair (A's out leg to
   B): A's first dial, and the second dial a race may start. No call-only
   state; the flow's needs do not enter (a leg carries every flow).

   As specified (CIRISEdge work/45.4-rx 286179e5, drafts/45.4-rx/fix3_av_call.py):
     dial_started[m]  set when a dial goes in flight, cleared when it ends
     RACE_ON_INBOUND  the member dialled this node: race only if the own dial
                      is >= RACE_AFTER_IN_FLIGHT (1 s) old
     RACE_ON_ROLL     the call rolled: race at any age (the dial in flight
                      aims at the old epoch's address)
     racing_dial      at most one race per member at a time
     dial_leg         re-checks out_legs before opening a link
   As built (v45.3.1, av_call.rs:4914): an inbound races at any age; dial_leg
   opens without the re-check.

   One step = 250 ms. A dial opens its link when it starts, and when it
   completes (its KEX and hello done) it installs the out leg if none exists,
   else its link closes with no hello. A dial aimed at the old epoch's
   address never completes; with no path it waits out a 5 s timeout.     *)
EXTENDS Naturals

CONSTANTS Mode,       \* "asbuilt" | "spec" | "fixed" (spec + an inbound seen while the
                      \* dial was young is remembered and races when it turns 1 s)
          RaceAfter,  \* 4  (1 s)
          NoPath,     \* 20 (5 s): a dial with no path ends unestablished after this
          Setups,     \* how long a dial on a standing path takes (ticks)
          H

VARIABLES t, d1, d2, inboundAt, rollAt, legs, wasted, raced, stuckRaced, owed

vars == <<t, d1, d2, inboundAt, rollAt, legs, wasted, raced, stuckRaced, owed>>
\* a dial: [st |-> "none"|"flight"|"done", start, doneAt, opened, stale]
NoDial == [st |-> "none", start |-> 0, doneAt |-> 0, opened |-> FALSE, stale |-> FALSE]
Never == 99

Init == /\ t = 0
        /\ \E setup \in Setups \cup {NoPath} :         \* NoPath: the first dial finds no path
              d1 = [st |-> "flight", start |-> 0, doneAt |-> setup, opened |-> TRUE,
                    stale |-> FALSE]
        /\ d2 = NoDial
        /\ inboundAt \in 0..10 \cup {Never}
        /\ rollAt \in 1..10 \cup {Never}
        /\ legs = 0 /\ wasted = 0 /\ raced = FALSE /\ stuckRaced = FALSE /\ owed = FALSE

Young == d1.st = "flight" /\ t - d1.start < RaceAfter
\* the trigger this tick
Trigger == (t = inboundAt) \/ (t = rollAt) \/ (Mode = "fixed" /\ owed)
RaceAllowed ==
    /\ Trigger /\ d1.st = "flight" /\ d2.st = "none" /\ ~raced
    /\ IF Mode \in {"spec", "fixed"} THEN (t = rollAt \/ ~Young) ELSE TRUE

\* a dial with no path never completes: it ends unestablished at the timeout
Complete(d) == d.st = "flight" /\ t >= d.doneAt /\ ~d.stale /\ d.doneAt /= NoPath

Tick ==
  /\ t < H
  /\ \E setup2 \in {2, 3} :
     LET \* a roll makes the first dial's address stale: it can no longer complete
         d1a   == IF t = rollAt /\ d1.st = "flight" THEN [d1 EXCEPT !.stale = TRUE] ELSE d1
         c1    == Complete(d1a)
         c2    == Complete(d2)
         \* completions install the leg, or close their link with no hello
         l1    == legs + (IF c1 /\ legs = 0 THEN 1 ELSE 0)
         w1    == wasted + (IF c1 /\ legs > 0 /\ d1a.opened THEN 1 ELSE 0)
         l2    == l1 + (IF c2 /\ l1 = 0 THEN 1 ELSE 0)
         w2    == w1 + (IF c2 /\ l1 > 0 /\ d2.opened THEN 1 ELSE 0)
         race  == RaceAllowed
         \* the spec re-checks out_legs before opening
         opens == race /\ (Mode = "asbuilt" \/ l2 = 0)
     IN /\ d1' = IF c1 \/ (d1a.st = "flight" /\ t - d1a.start >= NoPath) THEN [d1a EXCEPT !.st = "done"] ELSE d1a
        /\ d2' = IF race THEN [st |-> IF opens THEN "flight" ELSE "done", start |-> t,
                               doneAt |-> t + setup2, opened |-> opens, stale |-> FALSE]
                 ELSE IF c2 THEN [d2 EXCEPT !.st = "done"] ELSE d2
        /\ legs' = l2 /\ wasted' = w2
        /\ raced' = (raced \/ race)
        /\ owed' = (Mode = "fixed" /\ ~race /\ d1.st = "flight" /\ (owed \/ (t = inboundAt /\ Young)))
        /\ stuckRaced' = (stuckRaced \/ (race /\ d1a.doneAt = NoPath))
        /\ t' = t + 1
        /\ UNCHANGED <<inboundAt, rollAt>>

Spec == Init /\ [][Tick]_vars

TypeOK == legs \in 0..2
\* exactly one out leg per ordered pair, never two
AtMostOneLeg == legs <= 1
\* once the dials are done, there is a leg (when any dial could complete)
OneLegAtEnd == (t = H /\ ~(d1.doneAt = NoPath /\ ~raced)) => legs = 1
\* no link opened and then closed with no hello, except after a roll
NoWastedLink == wasted > 0 => rollAt <= H
\* ... and whenever the member dialled in while it was stuck, even early
StuckAlwaysRaced == (d1.doneAt = NoPath /\ inboundAt < NoPath /\ t >= NoPath /\ rollAt = Never) => raced
\* a dial stuck waiting out the no-path timeout is raced when the member dials in
StuckIsRaced == (d1.doneAt = NoPath /\ inboundAt >= RaceAfter /\ inboundAt < NoPath /\ t > inboundAt
                 /\ rollAt = Never) => raced
=============================================================================
