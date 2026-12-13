------------------------------ MODULE RoutePublish ------------------------------
(* PublishDelivers, end to end (Level 0), in the shape of FSD section 8.3.

   A unit handed to publish either reaches the exit's hand-off to the store's
   door, or the sender is told it did not, within a bound; retries are
   bounded and each retry takes a fresh route (a route that lost a packet
   may be the cause; reusing it also links the attempts at its hops).

   The acknowledgement: the exit cannot know the sender, so the sender sends
   with the publication a reply block for a return route it chose (the
   cover-as-probe route home, RouteProbe.tla); the exit sends the door's
   answer (handed / refused by name) back along it. Either leg may be lost.

   Sender core.  Events: PublishWanted(now, unit), RouteGiven(now, route),
                         AckArrived(now, unit, attempt, outcome), Tick(now)
                 Commands: Send(unit, attempt, route), Told(unit, outcome)
   Variants:
     StepFireForget  as built: send once, nothing comes back, nothing is told
     StepSameRoute   acknowledgement and retries, but a retry reuses the route
     StepSpec        acknowledgement; on timeout a retry over a fresh route, at
                     most MaxTries attempts; then Told(unit, "onion_publish_failed")

   One step = one event; AckWait in Ticks.                                   *)
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS Variant, MaxTries, AckWait, Bound, Routes, H

\* ---------------------------------------------------------------- the core
Init0 == [unit |-> 0, attempt |-> 0, sentAt |-> 0, wantedAt |-> 0, route |-> "none", used |-> {}, done |-> FALSE]

SendOn(s, now, rt) ==
  [s |-> [s EXCEPT !.attempt = s.attempt + 1, !.sentAt = now, !.route = rt, !.used = s.used \cup {rt}],
   out |-> <<[k |-> "Send", unit |-> s.unit, attempt |-> s.attempt + 1, route |-> rt]>>]

StepWith(s, e, v) ==
  CASE e.k = "PublishWanted" -> [s |-> [s EXCEPT !.unit = e.unit, !.wantedAt = e.now], out |-> <<[k |-> "NeedRoute"]>>]
    \* no route came within AckWait of the request (the route source is below its floor)
    [] e.k = "Tick" /\ ~s.done /\ v /= "fireforget" /\ s.unit /= 0 /\ s.attempt = 0 /\ e.now - s.wantedAt >= AckWait ->
         [s |-> [s EXCEPT !.done = TRUE],
          out |-> <<[k |-> "Told", unit |-> s.unit, outcome |-> "onion_publish_failed"]>>]
    [] e.k = "RouteGiven" /\ ~s.done /\ s.attempt = 0 -> SendOn(s, e.now, e.route)
    [] e.k = "AckArrived" /\ ~s.done /\ v /= "fireforget" ->
         [s |-> [s EXCEPT !.done = TRUE], out |-> <<[k |-> "Told", unit |-> s.unit, outcome |-> e.outcome]>>]
    [] e.k = "Tick" /\ ~s.done /\ v /= "fireforget" /\ s.attempt > 0 /\ e.now - s.sentAt >= AckWait ->
         IF s.attempt >= MaxTries
         THEN [s |-> [s EXCEPT !.done = TRUE],
               out |-> <<[k |-> "Told", unit |-> s.unit, outcome |-> "onion_publish_failed"]>>]
         ELSE IF v = "sameroute" THEN SendOn(s, e.now, s.route)
         ELSE [s |-> s, out |-> <<[k |-> "NeedRoute"]>>]
    [] e.k = "RouteGiven" /\ ~s.done /\ s.attempt > 0 /\ v = "spec" /\ e.route \notin s.used /\ e.now - s.sentAt >= AckWait ->
         SendOn(s, e.now, e.route)
    [] OTHER -> [s |-> s, out |-> <<>>]
Step(s, e) == CASE Variant = "fireforget" -> StepWith(s, e, "fireforget")
                [] Variant = "sameroute"  -> StepWith(s, e, "sameroute")
                [] OTHER                  -> StepWith(s, e, "spec")

\* ================================================================ the world
VARIABLES core, t, needRoute, inflight, acks, handed, told, sends, obs
vars == <<core, t, needRoute, inflight, acks, handed, told, sends, obs>>
Init == /\ core = Init0 /\ t = 0 /\ needRoute = FALSE /\ inflight = {} /\ acks = {} /\ handed = FALSE
        /\ told = "none" /\ sends = <<>> /\ obs = [lostSeen |-> FALSE, reusedRoute |-> FALSE, retried |-> FALSE]

Carry(r) ==
  /\ core' = r.s
  /\ needRoute' = (needRoute \/ (\E i \in 1..Len(r.out) : r.out[i].k = "NeedRoute"))
  /\ inflight' = inflight \cup {[a |-> r.out[i].attempt, rt |-> r.out[i].route] :
                                  i \in {j \in 1..Len(r.out) : r.out[j].k = "Send"}}
  /\ sends' = sends \o [i \in 1..Cardinality({j \in 1..Len(r.out) : r.out[j].k = "Send"}) |->
                          (CHOOSE j \in 1..Len(r.out) : r.out[j].k = "Send")]
  /\ told' = IF \E i \in 1..Len(r.out) : r.out[i].k = "Told"
             THEN r.out[CHOOSE i \in 1..Len(r.out) : r.out[i].k = "Told"].outcome ELSE told
  /\ obs' = [obs EXCEPT !.reusedRoute = obs.reusedRoute \/ (\E i \in 1..Len(r.out) :
                          r.out[i].k = "Send" /\ r.out[i].route \in core.used),
                        !.retried = obs.retried \/ (\E i \in 1..Len(r.out) : r.out[i].k = "Send" /\ r.out[i].attempt > 1)]

EnvPublish == /\ core.unit = 0 /\ Carry(Step(core, [k |-> "PublishWanted", now |-> t, unit |-> 1]))
              /\ UNCHANGED <<t, acks, handed>>
EnvRoute == /\ needRoute
            \* the route source (RouteWalk.tla) offers a route this unit has not used
            /\ \E rt \in Routes \ core.used :
                 /\ Carry(Step(core, [k |-> "RouteGiven", now |-> t, route |-> rt]))
            /\ UNCHANGED <<t, acks, handed>>
\* the route carries the publication to the exit (the door takes it) or loses it;
\* the exit's answer comes home, or is lost
EnvDeliver == \E p \in inflight, ok \in BOOLEAN, ackOK \in BOOLEAN :
                /\ inflight' = inflight \ {p}
                /\ handed' = (handed \/ ok)
                /\ acks' = IF ok /\ ackOK THEN acks \cup {p.a} ELSE acks
                /\ obs' = [obs EXCEPT !.lostSeen = obs.lostSeen \/ ~ok \/ ~ackOK]
                /\ UNCHANGED <<core, t, needRoute, told, sends>>
EnvAck == \E a \in acks :
            /\ Carry(Step(core, [k |-> "AckArrived", now |-> t, unit |-> 1, attempt |-> a, outcome |-> "onion_exit_handed"]))
            /\ acks' = acks \ {a}
            /\ UNCHANGED <<t, handed>>
EnvTick == /\ t < H
           /\ Carry(Step(core, [k |-> "Tick", now |-> t + 1]))
           /\ t' = t + 1 /\ UNCHANGED <<acks, handed>>

Next == EnvPublish \/ EnvRoute \/ EnvDeliver \/ EnvAck \/ EnvTick
Spec == Init /\ [][Next]_vars

TypeOK == core.attempt <= MaxTries + 1
\* reached the exit's hand-off, or the sender was told (by the bound)
PublishDelivers   == (core.unit /= 0 /\ t >= Bound) => (handed \/ told = "onion_publish_failed")
\* ... and the sender always learns the outcome (the stronger form the spec meets)
SenderLearns      == (core.unit /= 0 /\ t >= Bound) => told /= "none"
\* the sender is never told "handed" when it was not
ToldTruthfully    == told = "onion_exit_handed" => handed
RetriesBounded    == core.attempt <= MaxTries
FreshRoutePerRetry == ~obs.reusedRoute
ReachLoss         == ~obs.lostSeen
ReachRetry        == ~obs.retried
=============================================================================
