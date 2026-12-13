--------------------------------- MODULE Tree ---------------------------------
(* P-TREE, restated in the shape of FSD/TRANSPORT_PRIMITIVES.md section 8.3:
   Step(s, e) per variant, Env with one action per kind of event, properties
   each paired with a reachability check (Reach*: expected to be VIOLATED).

   One member N: its relay duty for other members' group flows (any flow
   with fan-out "group": media, events or blobs alike) and its choice of
   parent. No call-only state.

   Events in:     Tick(now)
                  BacklogRead(now, ms)          (P-EST's reading: its Backlog command)
                  RateSet(now, r)               (P-EST: a budget in force, or none)
                  ChildAsked(now, child)
                  StandingChanged(now, child, stands, version)   (relay consent / membership)
                  (ChildAsked carries `consented`: the shipped shell's read at admission)
                  UnitArrived(now, seq)         (a group unit N relays)
                  DenialArrived(now, reporter, owner)   (testimony: N's parent failed)
   Commands out:  Admit(child), Shed(child), Forward(child, seq), Move(name)

   Variants:
     StepShipped4531  sheds every relay child when the stall verdict rises
                      (>= 400 ms, latched 2 s), re-admits as soon as it
                      lapses; reads no StandingChanged (consent is checked at
                      admission only); one denial moves the parent.
     StepSpec         hold' = stall \/ (hold /\ budget_in_force) (tx
                      6abcd1c3); no admission while held; a StandingChanged
                      (stands = FALSE) sheds that child at once and nothing
                      more is forwarded to it; a denial counts once per
                      reporter per window, and the parent moves only on
                      denials from two distinct owners.
                      47.0 (s47/tree e5243591, admission.rs CEILING_STALE_MS):
                      a shed leaves a learned admission ceiling (here: the
                      relay children N can carry, 0 at the shed). After the
                      hold ends an ask is refused for ROOM (never as a closed
                      relay) while the children are at the ceiling; a clean
                      window with a refused ask waiting raises it by one; it
                      is forgotten CeilStale ticks after the last congested
                      verdict. A child that was shed waits its own HoldDown
                      ticks before it asks the shedder again.

   Scale: one tick = 250 ms. The uplink is one FIFO of q ticks of wait,
   drained one tick a tick under the cap: N's own flows fit under the
   budget, each relay child adds a copy.                                   *)
EXTENDS Integers, FiniteSets, Sequences

CONSTANTS Variant, K, Latch, Admit, CapFrom, CapTo, LiftAfter, CeilStale, HoldDown, H
NoCeil == -1

Kids == 1..K
Max(a, b) == IF a > b THEN a ELSE b

\* ================================================================ the core
Init0 == [kids |-> {}, latchUntil |-> -1, bif |-> FALSE, hold |-> FALSE, lastAdmit |-> -100,
          revoked |-> {}, version |-> 0, denials |-> {}, deniedBy |-> {}, parent |-> "p1",
          ceil |-> NoCeil, congAt |-> -100, waiting |-> FALSE]

Stalled(s, now) == now < s.latchUntil

TickS(s, e, v) ==
  LET stall == Stalled(s, e.now)
      hold2 == IF v = "spec" THEN stall \/ (s.hold /\ s.bif) ELSE stall
      shed  == IF v = "spec" THEN hold2 /\ s.kids /= {} ELSE (stall /\ ~s.hold /\ s.kids /= {})
      sp    == v = "spec"
      \* the ceiling: learned at the shed, raised by one on a clean window (1 s)
      \* with an ask refused for room, forgotten CeilStale ticks after congestion
      congAt2 == IF sp /\ stall THEN e.now ELSE s.congAt
      ceil1 == IF sp /\ shed THEN 0
               ELSE IF sp /\ s.ceil /= NoCeil /\ e.now - congAt2 >= CeilStale * 250 THEN NoCeil
               ELSE IF sp /\ s.ceil /= NoCeil /\ e.now % 1000 = 0 /\ ~stall /\ s.waiting THEN s.ceil + 1
               ELSE s.ceil
  IN [s |-> [s EXCEPT !.hold = hold2, !.kids = IF shed THEN {} ELSE s.kids,
                      !.ceil = ceil1, !.congAt = congAt2,
                      !.waiting = IF e.now % 1000 = 0 THEN FALSE ELSE s.waiting,
                      \* the denial window rolls each second
                      !.denials = IF e.now % 1000 = 0 THEN {} ELSE s.denials,
                      !.deniedBy = IF e.now % 1000 = 0 THEN {} ELSE s.deniedBy],
      out |-> IF shed THEN [i \in 1..Cardinality(s.kids) |-> [k |-> "Shed", child |-> 0]] ELSE <<>>]

Backlog(s, e) ==
  [s |-> [s EXCEPT !.latchUntil = IF e.ms >= 400 THEN e.now + Latch * 250 ELSE s.latchUntil],
   out |-> <<>>]

RateS(s, e) == [s |-> [s EXCEPT !.bif = (e.r /= 0)], out |-> <<>>]

Asked(s, e, v) ==
  LET closed == s.hold \/ Stalled(s, e.now)
      room   == v = "spec" /\ s.ceil /= NoCeil /\ Cardinality(s.kids) >= s.ceil
      open == ~closed /\ ~room /\ e.now - s.lastAdmit >= Admit * 250
              /\ e.child \notin s.kids
              /\ (IF v = "spec" THEN e.child \notin s.revoked ELSE e.consented)
  IN IF open THEN [s |-> [s EXCEPT !.kids = s.kids \cup {e.child}, !.lastAdmit = e.now],
                   out |-> <<[k |-> "Admit", child |-> e.child]>>]
     ELSE IF closed THEN [s |-> s, out |-> <<[k |-> "Refuse", child |-> e.child, why |-> "closed"]>>]
     ELSE IF room THEN [s |-> [s EXCEPT !.waiting = TRUE], out |-> <<[k |-> "Refuse", child |-> e.child, why |-> "room"]>>]
     ELSE [s |-> s, out |-> <<>>]

Standing(s, e, v) ==
  IF v /= "spec" \/ e.stands \/ e.version < s.version THEN [s |-> s, out |-> <<>>]
  ELSE [s |-> [s EXCEPT !.kids = s.kids \ {e.child}, !.revoked = s.revoked \cup {e.child},
                        !.version = e.version],
        out |-> IF e.child \in s.kids THEN <<[k |-> "Shed", child |-> e.child]>> ELSE <<>>]

Unit(s, e) ==
  LET ks == s.kids IN
  [s |-> s, out |-> [i \in 1..Cardinality(ks) |->
                       [k |-> "Forward", child |-> (CHOOSE f \in [1..Cardinality(ks) -> ks] :
                                                     \A a, b \in 1..Cardinality(ks) : a < b => f[a] < f[b])[i],
                        seq |-> e.seq]]]

Denial(s, e, v) ==
  IF v = "spec"
  THEN IF e.reporter \in s.deniedBy THEN [s |-> s, out |-> <<>>]          \* one per reporter per window
       ELSE LET d2 == s.denials \cup {e.owner} IN
            IF Cardinality(d2) >= 2
            THEN [s |-> [s EXCEPT !.parent = IF s.parent = "p1" THEN "p2" ELSE "p1",
                                  !.denials = {}, !.deniedBy = {}],
                  out |-> <<[k |-> "Move", name |-> IF s.parent = "p1" THEN "p2" ELSE "p1"]>>]
            ELSE [s |-> [s EXCEPT !.denials = d2, !.deniedBy = s.deniedBy \cup {e.reporter}], out |-> <<>>]
  ELSE [s |-> [s EXCEPT !.parent = IF s.parent = "p1" THEN "p2" ELSE "p1"],
        out |-> <<[k |-> "Move", name |-> IF s.parent = "p1" THEN "p2" ELSE "p1"]>>]

StepWith(s, e, v) ==
  CASE e.k = "Tick"            -> TickS(s, e, v)
    [] e.k = "BacklogRead"     -> Backlog(s, e)
    [] e.k = "RateSet"         -> RateS(s, e)
    [] e.k = "ChildAsked"      -> Asked(s, e, v)
    [] e.k = "StandingChanged" -> Standing(s, e, v)
    [] e.k = "UnitArrived"     -> Unit(s, e)
    [] e.k = "DenialArrived"   -> Denial(s, e, v)
    [] OTHER                   -> [s |-> s, out |-> <<>>]
StepShipped4531(s, e) == StepWith(s, e, "shipped4531")
StepSpec(s, e)        == StepWith(s, e, "spec")
Step(s, e) == IF Variant = "shipped4531" THEN StepShipped4531(s, e) ELSE StepSpec(s, e)

\* ================================================================ the world
VARIABLES core, t, q, revokeAt, failAt, pend, budget, parentAt, liarSpoke, obs, shedT

vars == <<core, t, q, revokeAt, failAt, pend, budget, parentAt, liarSpoke, obs, shedT>>
Capped == CapFrom <= t /\ t < CapTo
\* the budget P-EST would hold: in force from the first reading past 200 ms,
\* lifted LiftAfter ticks after the cap ends (Estimate.tla's lift)
InForce(tt, was) == IF tt >= CapTo + LiftAfter THEN FALSE ELSE was \/ (tt >= CapFrom /\ q >= 1)

Obs0 == [verdict |-> FALSE, sheds |-> 0, shedSeen |-> FALSE, fwdRevoked |-> FALSE,
         movedHonest |-> FALSE, closedAfterHold |-> FALSE, roomRefused |-> FALSE]

Init == /\ core = Init0 /\ t = 0 /\ q = 0 /\ revokeAt \in {6, 30, H + 1} /\ failAt \in {20, H + 1}
        /\ pend = {"backlog", "rate", "ask", "standing", "unit", "deny"} /\ obs = Obs0
        /\ budget = FALSE /\ parentAt = "p1" /\ liarSpoke = FALSE /\ shedT = -100

Feed(e) == LET r == Step(core, e) IN
  /\ core' = r.s
  /\ obs' = [obs EXCEPT
       !.sheds = obs.sheds + (IF core.kids /= {} /\ r.s.kids = {} /\ e.k = "Tick" THEN 1 ELSE 0),
       !.shedSeen = obs.shedSeen \/ (core.kids /= {} /\ r.s.kids = {}),
       !.fwdRevoked = obs.fwdRevoked \/ (\E i \in 1..Len(r.out) : r.out[i].k = "Forward"
                                           /\ r.out[i].child = 1 /\ t >= revokeAt + 1),
       !.movedHonest = obs.movedHonest \/ ((\E i \in 1..Len(r.out) : r.out[i].k = "Move")
                                           /\ core.parent = "p1" /\ t < failAt),
       !.verdict = obs.verdict \/ (Capped /\ Stalled(r.s, t * 250)),
       !.closedAfterHold = obs.closedAfterHold \/ (\E i \in 1..Len(r.out) : r.out[i].k = "Refuse"
                               /\ r.out[i].why = "closed" /\ t >= CapTo + LiftAfter + Latch + 2),
       !.roomRefused = obs.roomRefused \/ (\E i \in 1..Len(r.out) : r.out[i].k = "Refuse" /\ r.out[i].why = "room")]
  /\ shedT' = IF core.kids /= {} /\ r.s.kids = {} /\ e.k = "Tick" THEN t ELSE shedT

\* ---- one Env action per kind of event (all of an instant's, in any order)
EnvTick ==
  /\ t < H /\ pend = {}
  /\ LET load == IF ~Capped THEN 0 ELSE (IF budget THEN 0 ELSE 2) + Cardinality(core.kids)
         drain == IF Capped THEN 1 ELSE 4
     IN q' = Max(0, q + load - drain)
  /\ t' = t + 1
  /\ pend' = {"backlog", "rate", "ask", "standing", "unit", "deny"}
  /\ Feed([k |-> "Tick", now |-> (t + 1) * 250])
  /\ UNCHANGED <<revokeAt, failAt, budget, parentAt, liarSpoke>>

EnvBacklog == /\ "backlog" \in pend
              /\ Feed([k |-> "BacklogRead", now |-> t * 250, ms |-> q * 250])
              /\ pend' = pend \ {"backlog"} /\ UNCHANGED <<t, q, revokeAt, failAt, budget, parentAt, liarSpoke>>

EnvRate == /\ "rate" \in pend
           /\ LET b == InForce(t, budget) IN
              /\ Feed([k |-> "RateSet", now |-> t * 250, r |-> IF b THEN 1 ELSE 0])
              /\ budget' = b
           /\ pend' = pend \ {"rate"} /\ UNCHANGED <<t, q, revokeAt, failAt, parentAt, liarSpoke>>

EnvAsk == /\ "ask" \in pend
          \* the shell's admission reads the store: consent as it stands now
          \* a shed child holds down HoldDown ticks before it asks the shedder again
          /\ t >= shedT + HoldDown
          /\ \E c \in Kids \ core.kids :
               Feed([k |-> "ChildAsked", now |-> t * 250, child |-> c,
                     consented |-> ~(c = 1 /\ t >= revokeAt)])
          /\ pend' = pend \ {"ask"} /\ UNCHANGED <<t, q, revokeAt, failAt, budget, parentAt, liarSpoke>>
EnvNoAsk == /\ "ask" \in pend /\ pend' = pend \ {"ask"}
            /\ UNCHANGED <<core, t, q, revokeAt, failAt, obs, budget, parentAt, liarSpoke, shedT>>

EnvStanding == /\ "standing" \in pend
               /\ IF t = revokeAt
                  THEN Feed([k |-> "StandingChanged", now |-> t * 250, child |-> 1, stands |-> FALSE,
                             version |-> 1])
                  ELSE UNCHANGED <<core, obs, shedT>>
               /\ pend' = pend \ {"standing"} /\ UNCHANGED <<t, q, revokeAt, failAt, budget, parentAt, liarSpoke>>

EnvUnit == /\ "unit" \in pend
           /\ Feed([k |-> "UnitArrived", now |-> t * 250, seq |-> t])
           /\ pend' = pend \ {"unit"} /\ UNCHANGED <<t, q, revokeAt, failAt, budget, parentAt, liarSpoke>>

\* reporters: r1 (owner A) and r2 (owner B) deny once N's parent has failed;
\* r3 (owner C) files false denials at any time
EnvDeny == /\ "deny" \in pend
           /\ \E rep \in {"r1", "r2", "r3", "none"} :
                /\ CASE rep = "none" -> UNCHANGED <<core, obs, shedT>>
                     [] rep = "r3"   -> Feed([k |-> "DenialArrived", now |-> t * 250, reporter |-> "r3", owner |-> "C"])
                     \* the honest deny only while N's parent is the one that failed
                     [] t >= failAt /\ core.parent = "p1" ->
                                        Feed([k |-> "DenialArrived", now |-> t * 250, reporter |-> rep,
                                              owner |-> IF rep = "r1" THEN "A" ELSE "B"])
                     [] OTHER        -> UNCHANGED <<core, obs, shedT>>
                /\ liarSpoke' = (liarSpoke \/ rep = "r3")
           /\ pend' = pend \ {"deny"} /\ UNCHANGED <<t, q, revokeAt, failAt, budget, parentAt>>

Next == EnvTick \/ EnvBacklog \/ EnvRate \/ EnvAsk \/ EnvNoAsk \/ EnvStanding \/ EnvUnit \/ EnvDeny
Spec == Init /\ [][Next]_vars

\* ================================================================ properties
TypeOK == core.kids \subseteq Kids
\* a member found constrained holds no relay child for the rest of the cap
NoRelayUnderHeldCap == (Capped /\ obs.verdict /\ t > CapFrom + 6) => core.kids = {}
ReachVerdict        == ~obs.verdict
\* one shed episode per cap
NoThrash            == obs.sheds <= 1
ReachShed           == ~obs.shedSeen
\* a revocation stops forwarding: nothing to child 1 after its consent ended
RevocationStopsForwarding == ~obs.fwdRevoked
ReachRevokedChild   == ~(t > revokeAt /\ revokeAt < H)
\* one false reporter cannot move N off an honest parent
HonestParentKept    == ~obs.movedHonest
ReachFalseDenial    == ~liarSpoke
\* a parent that really failed (two owners deny) is left within 2 s
DeadParentLeft      == (t >= failAt + 8) => core.parent /= "p1"
ReachFail           == ~(t >= failAt + 8)
\* relay duty comes back after the cap, the budget's lift, the ceiling's life
\* (47.0: the learned ceiling stands CeilStale after the last congestion) and
\* the shed children's own hold-down
Back == CapTo + LiftAfter + Latch + CeilStale + HoldDown + K * Admit + 4
ReleaseBounded      == (t >= Back) => core.kids /= {}
ReachRelease        == ~(t >= Back)
\* after the hold, an ask is refused for room, never as a closed relay
NoClosedRefusalAfterHold == ~obs.closedAfterHold
ReachRoomRefusal    == ~obs.roomRefused
=============================================================================
