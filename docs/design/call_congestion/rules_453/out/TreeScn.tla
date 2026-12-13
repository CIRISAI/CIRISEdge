-------------------------------- MODULE TreeScn --------------------------------
(* P-TREE, M3 RELAY SHED UNDER OWN CAP (Level 0, the relay-duty part). One
   member N with K possible relay children of other members' group flows
   (any flow with fan-out "group": media, events or blobs alike).

   As specified (CIRISEdge work/45.4-tx 6abcd1c3, alm.rs update_relay_hold):
     hold' = stall \/ (hold /\ budget_in_force)
     while held: every relay child shed at once, none admitted, no relay offer
   As built (v45.3.1): the stall verdict sheds the relay children when it rises
   (G8), and re-admits as soon as it lapses (the drain leaves after 1 s clear,
   the latch 2 s later) — mid-cap, while the cap is still there.

   The uplink: one FIFO q (ticks of wait) drained at the cap. N's own flows
   are held to the budget's rate while it is in force (they fit the cap with
   no relay load); every relay child adds one copy. The verdict: q >= 2
   (>= 500 ms, the 400 ms bound in whole ticks), latched Latch ticks.
   The budget: in force from the first reading over 200 ms (q >= 1), lifted
   after LiftT ticks clear AND under-used — under a held cap it is binding,
   so it never lifts while capped. Re-admission: one relay child per Admit
   ticks while admission is open. One step = 250 ms.                       *)
EXTENDS Naturals

CONSTANTS Mode,      \* "asbuilt" | "spec"
          K,         \* relay children the members would place here
          Latch,     \* 8  (2 s)
          LiftT,     \* 12 (3 s)
          Admit,     \* ticks between re-admissions
          CapFrom, CapTo, H

VARIABLES t, q, kids, latchAge, bif, clearFor, hold, admitClock, sheds, everVerdict

vars == <<t, q, kids, latchAge, bif, clearFor, hold, admitClock, sheds, everVerdict>>
Capped == CapFrom <= t /\ t < CapTo
Stall == latchAge < Latch

Init == /\ t = 0 /\ q = 0 /\ kids = K /\ latchAge = Latch /\ bif = FALSE /\ clearFor = 0
        /\ hold = FALSE /\ admitClock = 0 /\ sheds = 0 /\ everVerdict = FALSE

Tick ==
  /\ t < H
  /\ LET \* the load this tick, in ticks of queue it adds over the cap
         over    == IF ~Capped THEN 0
                    ELSE (IF bif THEN 0 ELSE 2) + kids     \* own flows fit only under the budget
         drain   == IF Capped THEN 1 ELSE 4
         q2      == IF q + over >= drain THEN q + over - drain ELSE 0
         detect  == q2 >= 2
         la2     == IF detect THEN 0 ELSE IF latchAge < Latch THEN latchAge + 1 ELSE Latch
         stall2  == la2 < Latch
         \* the budget: in force from the first reading past 200 ms; lifted only
         \* after LiftT ticks clear while under-used (never while the cap binds)
         cf2     == IF q2 = 0 THEN clearFor + 1 ELSE 0
         bif2    == IF q2 >= 1 THEN TRUE
                    ELSE IF bif /\ cf2 >= LiftT /\ ~Capped THEN FALSE ELSE bif
         \* the relay hold
         hold2   == IF Mode = "spec" THEN stall2 \/ (hold /\ bif2) ELSE stall2
         rose    == stall2 /\ ~Stall
         shedNow == IF Mode = "spec" THEN hold2 /\ kids > 0 ELSE rose /\ kids > 0
         open    == ~hold2
         readmit == open /\ kids < K /\ admitClock + 1 >= Admit
         kids2   == IF shedNow THEN 0 ELSE IF readmit THEN kids + 1 ELSE kids
     IN /\ q' = q2 /\ latchAge' = la2 /\ clearFor' = cf2 /\ bif' = bif2 /\ hold' = hold2
        /\ kids' = kids2
        /\ admitClock' = IF readmit \/ shedNow THEN 0 ELSE admitClock + 1
        /\ sheds' = sheds + (IF shedNow THEN 1 ELSE 0)
        /\ everVerdict' = (everVerdict \/ (Capped /\ stall2))
        /\ t' = t + 1

Spec == Init /\ [][Tick]_vars

TypeOK == kids \in 0..K /\ q \in Nat
\* a member whose own uplink was found constrained holds no relay children
\* for the rest of the cap
NoRelayUnderHeldCap == (Capped /\ everVerdict /\ t > CapFrom + 4) => kids = 0
\* no thrash: one shed episode per cap
NoThrash == sheds <= 1 + (IF t >= CapTo THEN 1 ELSE 0)
\* hysteretic release: relay duty returns within the budget's lift + the latch
\* + re-admission after the cap ends
ReleaseBounded == (t >= CapTo + LiftT + Latch + K * Admit + 4 /\ t <= H) => kids = K
\* the queue stays bounded once the cap's first verdict acted
QueueBounded == q <= 2 * K + 4
=============================================================================
