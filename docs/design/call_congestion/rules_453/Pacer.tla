-------------------------------- MODULE Pacer --------------------------------
(* P-PACE, restated in the shape of FSD/TRANSPORT_PRIMITIVES.md section 8.3:
   Step(s, e) per variant, Env with one action per kind of event, and
   properties each paired with a reachability check (Reach*: expected to be
   VIOLATED, so a pass is not vacuous).

   Events in:     Tick(now)
                  UnitOffered(now, id, cls, len, deadline, path)
                  RateSet(now, r)              (P-EST's SetRate; r = 0: none)
   Commands out:  Transmit(id, cls, len)       (the hand-off; P-EST's UnitHandedOff)
                  Charge(len)                  (what the budget is debited)
                  Drop(id, name)               (a unit past its deadline, or refused)
                  SendRefused(id, "pacer")     (the second pacer's own refusal)

   Classes by need (Classes.tla names the families): ctl never held; aud a
   deadline flow with small units; vid a deadline flow with larger units;
   bulk reliable, waits, in order, with a floor.

   StepShipped4531 (egress_budget.rs take(), v45.3.1; reticulum.rs:936):
     a unit is judged at its arrival (take() is called by each sender, in
     arrival order): aud/vid served or dropped there; bulk waits whole and
     is retried; served units then pass leviculum's pace at 2 x R, which
     refuses past one tick of it (and the refusal is fed back as
     congestion). On a lift, floor_tokens keeps its debt and is not
     refilled. Charge per path: own 1, forwarded 2, replyFallback 2, shaper /
     onion / scopedLease / http 0.
   StepSpec:
     ONE pacer: aud/vid/bulk wait in class queues; at each Tick the queues
     are served in strict class order, the deadline checked at dequeue
     (one deadline, one point); bulk handed over in units of FragMax; on a
     lift the floor resets; every path charged once at its wire size.

   Scale: one tick = 250 ms; 1 unit = 100 bit; R = 64 kbit/s = 160 a tick.
   aud 20 (2 kbit), vid 96 (1,200 B), bulk 40 or 320, ctl 0 or 80.        *)
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS Variant,  \* "shipped4531" | "spec"
          R, FragMax, BulkSizes, CtlSizes, EngageAt, LiftAt, ReengageAt, H

None == 0
Max(a, b) == IF a > b THEN a ELSE b
Min(a, b) == IF a < b THEN a ELSE b
Per(r)   == (r * 10) \div 4
VRes(r)  == (Per(r) * 4) \div 25
BRes(r)  == (Per(r) * 12) \div 25
ABor(r)  == (Per(r) * 2) \div 25
FloorPer(r) == Max(Per(r) \div 10, 20)
FloorDepth(r) == (FloorPer(r) * 2) \div 5
\* what the budget is debited per unit, by path: shipped's table, or once
ChargeShipped(p) == CASE p = "own" -> 1 [] p = "forwarded" -> 2 [] p = "replyFallback" -> 2 [] OTHER -> 0

\* ================================================================ the core
Init0 == [rate |-> None, tok |-> 0, ftok |-> 0, at |-> 0,
          qa |-> <<>>, qv |-> <<>>, qb |-> <<>>,     \* class queues (spec) / bulk waiters (shipped)
          pq |-> 0]                                  \* shipped: leviculum's 2R pace queue (units)

Tx(u, p, mult) == <<[k |-> "Transmit", id |-> u.id, cls |-> u.cls, len |-> u.len],
                    [k |-> "Charge", len |-> u.len * mult]>>

\* one take (the code's rule) on <<tok, ftok>>
TakeOK(cls, len, tk, fk, r) ==
  CASE r = None      -> <<TRUE, tk, fk>>
    [] cls = "ctl"   -> <<TRUE, tk - len, fk>>
    [] cls = "aud"   -> IF tk >= 0 \/ tk + ABor(r) >= len THEN <<TRUE, tk - len, fk>> ELSE <<FALSE, tk, fk>>
    [] cls = "vid"   -> IF tk - len >= VRes(r) THEN <<TRUE, tk - len, fk>> ELSE <<FALSE, tk, fk>>
    [] OTHER         -> IF tk - len >= BRes(r) THEN <<TRUE, tk - len, fk>>
                        ELSE IF fk >= 0 THEN <<TRUE, tk - len, fk - len>> ELSE <<FALSE, tk, fk>>

Refill(s, r) == IF r = None THEN [s EXCEPT !.tok = 0]
                ELSE [s EXCEPT !.tok = Min(s.tok + Per(r), Per(r)),
                               !.ftok = Min(s.ftok + FloorPer(r), FloorDepth(r))]

\* ---- shipped: the 2R pace after the budget
Pace2R(s, u, p) ==
  IF s.rate = None \/ s.pq + u.len <= 2 * Per(s.rate)
  THEN [s |-> [s EXCEPT !.pq = s.pq + u.len], out |-> Tx(u, p, ChargeShipped(p))]
  ELSE [s |-> s, out |-> <<[k |-> "SendRefused", id |-> u.id, by |-> "pacer"],
                           [k |-> "Drop", id |-> u.id, name |-> "pacer_refused"]>>]

\* retry the head bulk waiter (shipped)
RetryBulk(s) ==
  IF s.qb = <<>> THEN [s |-> s, out |-> <<>>]
  ELSE LET u == Head(s.qb) tk == TakeOK("bulk", u.len, s.tok, s.ftok, s.rate) IN
       IF tk[1] THEN LET s1 == [s EXCEPT !.tok = tk[2], !.ftok = tk[3], !.qb = Tail(s.qb)]
                     IN Pace2R(s1, u, "own")
       ELSE [s |-> s, out |-> <<>>]

StepShipped4531(s, e) ==
  CASE e.k = "Tick" ->
         LET s1 == [Refill(s, s.rate) EXCEPT !.pq = Max(0, s.pq - 2 * Per(Max(s.rate, 1)))]
         IN RetryBulk(s1)
    [] e.k = "RateSet" ->
         [s |-> [s EXCEPT !.rate = e.r,
                          !.tok = IF e.r = None THEN 0 ELSE Min(s.tok, Per(e.r))],   \* ftok kept
          out |-> <<>>]
    [] e.k = "UnitOffered" /\ e.cls = "bulk" ->
         RetryBulk([s EXCEPT !.qb = Append(s.qb, [id |-> e.id, cls |-> "bulk", len |-> e.len])])
    [] e.k = "UnitOffered" ->
         LET tk == TakeOK(e.cls, e.len, s.tok, s.ftok, s.rate)
             u  == [id |-> e.id, cls |-> e.cls, len |-> e.len]
         IN IF tk[1] THEN Pace2R([s EXCEPT !.tok = tk[2], !.ftok = tk[3]], u, e.path)
            ELSE [s |-> s, out |-> <<[k |-> "Drop", id |-> e.id, name |-> "budget"]>>]
    [] OTHER -> [s |-> s, out |-> <<>>]

\* ---- spec: serve the class queues in strict order at the Tick
RECURSIVE Serve(_, _, _, _)
\* serve queue q of class cls; returns <<tok, ftok, remaining q, cmds>>
Serve(q, st, now, cmds) ==
  IF q = <<>> THEN <<st[1], st[2], q, cmds>>
  ELSE LET u == Head(q) IN
       IF now > u.deadline
       THEN Serve(Tail(q), st, now, cmds \o <<[k |-> "Drop", id |-> u.id, name |-> "deadline"]>>)
       ELSE LET tk == TakeOK(u.cls, u.len, st[1], st[2], st[3]) IN
            IF tk[1] THEN Serve(Tail(q), <<tk[2], tk[3], st[3]>>, now, cmds \o Tx(u, "own", 1))
            ELSE <<st[1], st[2], q, cmds>>                          \* head of line waits

Frag(id, n, dl) == [i \in 1..((n + FragMax - 1) \div FragMax) |->
                      [id |-> id, cls |-> "bulk", len |-> Min(FragMax, n - (i - 1) * FragMax), deadline |-> dl]]

StepSpec(s, e) ==
  CASE e.k = "Tick" ->
         LET s1 == Refill(s, s.rate)
             a  == Serve(s1.qa, <<s1.tok, s1.ftok, s.rate>>, e.now, <<>>)
             v  == Serve(s1.qv, <<a[1], a[2], s.rate>>, e.now, a[4])
             b  == Serve(s1.qb, <<v[1], v[2], s.rate>>, e.now, v[4])
         IN [s |-> [s1 EXCEPT !.tok = b[1], !.ftok = b[2], !.qa = a[3], !.qv = v[3], !.qb = b[3]],
             out |-> b[4]]
    [] e.k = "RateSet" ->
         [s |-> [s EXCEPT !.rate = e.r,
                          !.tok = IF e.r = None THEN 0 ELSE Min(s.tok, Per(e.r)),
                          !.ftok = IF e.r = None THEN 0
                                   ELSE IF s.rate = None THEN FloorDepth(e.r) ELSE s.ftok],
          out |-> <<>>]
    [] e.k = "UnitOffered" /\ e.cls = "ctl" ->
         [s |-> [s EXCEPT !.tok = IF s.rate = None THEN 0 ELSE s.tok - e.len],
          out |-> Tx([id |-> e.id, cls |-> "ctl", len |-> e.len], e.path, 1)]
    [] e.k = "UnitOffered" ->
         LET u == [id |-> e.id, cls |-> e.cls, len |-> e.len, deadline |-> e.deadline] IN
         [s |-> CASE e.cls = "aud" -> [s EXCEPT !.qa = Append(s.qa, u)]
                  [] e.cls = "vid" -> [s EXCEPT !.qv = Append(s.qv, u)]
                  [] OTHER         -> [s EXCEPT !.qb = s.qb \o Frag(e.id, e.len, e.deadline)],
          out |-> <<>>]
    [] OTHER -> [s |-> s, out |-> <<>>]

Step(s, e) == IF Variant = "shipped4531" THEN StepShipped4531(s, e) ELSE StepSpec(s, e)

\* ================================================================ the world
VARIABLES core, shA, shV,   \* the core, and two shadows fed the same events minus the lower classes
          t, now, offers,   \* offers still to make this instant: set of classes
          rateDone,         \* the RateSet of this instant delivered
          nextId, sentNC, inForce, charged, txLen, late, deadlines,
          clsOf, txReal, dropReal, txA, txV, obs

vars == <<core, shA, shV, t, now, offers, rateDone, nextId, sentNC, inForce, charged, txLen, late,
          deadlines, clsOf, txReal, dropReal, txA, txV, obs>>

RateAt(tt) == IF tt >= ReengageAt THEN R ELSE IF tt >= LiftAt THEN None
              ELSE IF tt >= EngageAt THEN R ELSE None

Obs0 == [freshDirty |-> FALSE, reengaged |-> FALSE, budgetBinds |-> FALSE, refusedByPacer |-> FALSE,
         ctlHeavy |-> FALSE, fwdSent |-> FALSE, queued |-> FALSE]

Init == /\ core = Init0 /\ shA = Init0 /\ shV = Init0 /\ t = 0 /\ now = 0
        /\ offers = {"ctl", "aud", "vid", "bulk"} /\ rateDone = TRUE /\ nextId = 1
        /\ sentNC = 0 /\ inForce = 0 /\ charged = 0 /\ txLen = 0 /\ late = FALSE
        /\ deadlines = [i \in {} |-> 0] /\ clsOf = [i \in {} |-> "none"]
        /\ txReal = {} /\ dropReal = {} /\ txA = {} /\ txV = {} /\ obs = Obs0

Has(out, kind, id) == \E i \in 1..Len(out) : out[i].k = kind /\ out[i].id = id
SumLen(out, kind) == LET RECURSIVE S(_) S(i) == IF i > Len(out) THEN 0
                         ELSE (IF out[i].k = kind THEN out[i].len ELSE 0) + S(i + 1) IN S(1)
NonCtlTx(out) == LET RECURSIVE S(_) S(i) == IF i > Len(out) THEN 0
                     ELSE (IF out[i].k = "Transmit" /\ out[i].cls /= "ctl" THEN out[i].len ELSE 0) + S(i + 1)
                 IN S(1)
LateIn(out, n) == \E i \in 1..Len(out) : out[i].k = "Transmit" /\ out[i].id \in DOMAIN deadlines
                                        /\ n > deadlines[out[i].id]
TxIds(out) == {out[i].id : i \in {j \in 1..Len(out) : out[j].k = "Transmit"}}
DropIds(out) == {out[i].id : i \in {j \in 1..Len(out) : out[j].k = "Drop"}}

\* feed one event to the core and the shadows; account its commands
Feed(e, lower) ==
  LET r  == Step(core, e)
      ra == IF lower \in {"vid", "bulk"} THEN [s |-> shA, out |-> <<>>] ELSE Step(shA, e)
      rv == IF lower = "bulk" THEN [s |-> shV, out |-> <<>>] ELSE Step(shV, e)
  IN /\ core' = r.s /\ shA' = ra.s /\ shV' = rv.s
     /\ sentNC' = sentNC + (IF core.rate /= None THEN NonCtlTx(r.out) ELSE 0)
     /\ charged' = charged + SumLen(r.out, "Charge")
     /\ txLen' = txLen + SumLen(r.out, "Transmit")
     /\ late' = (late \/ LateIn(r.out, e.now))
     /\ txReal' = txReal \cup TxIds(r.out) /\ dropReal' = dropReal \cup DropIds(r.out)
     /\ txA' = txA \cup TxIds(ra.out) /\ txV' = txV \cup TxIds(rv.out)
     /\ obs' = [obs EXCEPT
          !.refusedByPacer = obs.refusedByPacer \/ (\E i \in 1..Len(r.out) : r.out[i].k = "SendRefused"),
          !.fwdSent = obs.fwdSent \/ (e.k = "UnitOffered" /\ e.path = "forwarded"),
          !.budgetBinds = obs.budgetBinds \/ (\E i \in 1..Len(r.out) : r.out[i].k = "Drop"),
          !.freshDirty = obs.freshDirty \/ (e.k = "RateSet" /\ core.rate = None /\ e.r /= None
                                            /\ r.s.ftok < 0),
          !.reengaged = obs.reengaged \/ (e.k = "RateSet" /\ core.rate = None /\ e.r /= None /\ t > EngageAt)]

\* ---- one Env action per kind of event
EnvTick ==
  /\ t < H /\ offers = {} /\ rateDone
  /\ Feed([k |-> "Tick", now |-> now + 250], "none")
  /\ t' = t + 1 /\ now' = now + 250
  /\ inForce' = inForce + (IF core.rate /= None THEN 1 ELSE 0)
  /\ offers' = {"ctl", "aud", "vid", "bulk"}
  /\ rateDone' = (RateAt(t + 1) = RateAt(t))
  /\ UNCHANGED <<nextId, deadlines, clsOf>>

EnvRate ==
  /\ ~rateDone
  /\ Feed([k |-> "RateSet", now |-> now, r |-> RateAt(t)], "none")
  /\ rateDone' = TRUE
  /\ UNCHANGED <<t, now, offers, nextId, deadlines, inForce, clsOf>>

\* one offer per class per instant, in any order; sizes and paths chosen here
EnvOffer ==
  \E cls \in offers :
    \E len \in (CASE cls = "ctl" -> CtlSizes [] cls = "aud" -> {0, 20} [] cls = "vid" -> {0, 96}
                  [] OTHER -> {0} \cup BulkSizes),
       path \in (IF cls = "ctl" THEN {"own", "forwarded"} ELSE {"own"}) :
      LET dl == now + (CASE cls = "aud" -> 250 [] cls = "vid" -> 500 [] OTHER -> 100000)
          e  == [k |-> "UnitOffered", now |-> now, id |-> nextId, cls |-> cls, len |-> len,
                 deadline |-> dl, path |-> path]
      IN /\ IF len = 0 \/ (cls = "bulk" /\ core.qb /= <<>>)    \* nothing, or one transfer at a time
            THEN UNCHANGED <<core, shA, shV, sentNC, charged, txLen, late, obs, nextId, deadlines,
                             clsOf, txReal, dropReal, txA, txV>>
            ELSE /\ Feed(e, cls)
                 /\ nextId' = nextId + 1
                 /\ deadlines' = [i \in DOMAIN deadlines \cup {nextId} |->
                                    IF i = nextId THEN dl ELSE deadlines[i]]
                 /\ clsOf' = [i \in DOMAIN clsOf \cup {nextId} |->
                                IF i = nextId THEN cls ELSE clsOf[i]]
         /\ offers' = offers \ {cls}
         /\ UNCHANGED <<t, now, rateDone, inForce>>

Next == EnvTick \/ EnvRate \/ EnvOffer
Spec == Init /\ [][Next]_vars

\* ================================================================ properties
TypeOK == Len(core.qb) <= 64
\* audio is never refused because a lower class took the room (shadow without vid/bulk)
AudioNotStarvedByLower == \A i \in txA \cap dropReal : clsOf[i] /= "aud"
ReachAudioContention   == ~(core.rate /= None /\ Len(core.qb) + Len(core.qv) > 0 /\ t > EngageAt)
\* video is never refused because bulk took the room
VideoNotStarvedByBulk  == \A i \in txV \cap dropReal : clsOf[i] /= "vid"
\* a budget that comes into force starts with no floor debt
FreshBudgetClean       == ~obs.freshDirty
ReachReengage          == ~obs.reengaged
\* the second pace never refuses what the budget admitted
PacerNotBottleneck     == ~obs.refusedByPacer
ReachBudgetBinds       == ~obs.budgetBinds
\* every unit charged once at its wire size, on every path
ChargedOnce            == charged = txLen
ReachForwarded         == ~obs.fwdSent
\* nothing is handed off past its deadline (checked at the dequeue)
NoLateTransmit         == ~late
\* beyond control, what leaves stays within R, the bucket and one bulk unit
WithinRate             == sentNC <= inForce * Per(R) + 2 * Per(R) + 320
=============================================================================
