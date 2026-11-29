------------------------------- MODULE RouteWalk -------------------------------
(* P-ROUTE, the SENDER's route choice (Level 0), in the shape of FSD section
   8.3, built to the rulings (FSD/TRANSPORT_PRIMITIVES.md 7.3, items 2-4; the
   rulings on CIRISConstitution#202, FSD/ONION_ROOMS_MODEL.md 1143-1153).

   Who may relay is a function of held rows: a node whose signed
   transport_destination row is live and announced, whose identity is
   owner-bound under an accepted lineage (seats included), and which carries
   a valid hop key (distinct from its transit pair and every other key on its
   row, CC 3.3.6.2). An unowned node never. Whether it answers this period is
   the sender's own probes (RouteProbe.tla); an opted-out node answers no
   probe, so it is never placed.

   The walk: hop 1 a sticky guard from the sender's own consented relay
   contacts (not under the floor); hop 2 outside every room the sender
   serves, a seat as last resort; hop 3 from the fold; one relay per owner;
   never the sender; re-chosen each period except the guard, which changes
   only when it stops answering. Floor: at least three answering relays at
   each drawn position (2 and 3), counted before the choice. Below it the
   sender is told a named unavailable; it never falls back to a
   non-anonymous send.

   Sender core.  Events: PeriodRolled(now, p), Answering(now, node, yes),
                         SendWanted(now)
                 Commands: Route(g, h2, h3) | Unavailable(name)
   Variants:
     StepDeal       src/onion/sender.rs pick_route over the layer deal
                    (src/transport/onion_layers.rs): the relays dealt into
                    three layers per period; one from each layer; three
                    answering per layer including the first
     StepTransitKey the walk, but a node keyed by its transit pair counts as
                    holding a hop key (the as-built stand-in)
     StepWalk       the ruling

   Proposed tokens: onion_no_guard, onion_floor_hop2, onion_floor_hop3,
   onion_deal_floor (deal only).                                            *)
EXTENDS Integers, FiniteSets, Sequences

CONSTANTS Variant, Pop, Periods, MaxSends

\* ---- the population (held rows), by configuration
Nodes == CASE Pop = "seat+2" -> {"s", "c1", "c2", "u1"}
           [] Pop = "seat+3in" -> {"s", "c1", "c2", "c3", "u1"}
           [] Pop = "large" -> {"s", "c1", "c2", "c3", "r1", "r2", "r3", "r4", "r5", "r6", "t1"}
           [] OTHER -> {"s", "c1", "c2", "c3", "r1", "u1", "t1"}
Idx(x) == CASE x = "s" -> 0 [] x = "c1" -> 1 [] x = "c2" -> 2 [] x = "c3" -> 3 [] x = "r1" -> 4
             [] x = "r2" -> 5 [] x = "r3" -> 6 [] x = "r4" -> 7 [] x = "r5" -> 8 [] x = "r6" -> 9
             [] x = "t1" -> 10 [] OTHER -> 11
Owner(x)    == CASE x = "c1" -> "o1" [] x = "c2" -> "o2" [] x = "c3" -> "o3" [] x = "r1" -> "o3"
                 [] x = "s" -> "seat" [] x = "u1" -> "none" [] x = "t1" -> "o4" [] OTHER -> x
Seat(x)     == x = "s"
Contact(x)  == x \in {"c1", "c2", "c3"}
OwnerBound(x) == x /= "u1"                        \* u1: unowned
HopKeyValid(x) == x /= "t1"                       \* t1: keyed by its transit pair
InRoom(x)   == IF Pop = "seat+3in" THEN x \in {"c1", "c2", "c3"} ELSE x \in {"c2"}
Me == "me"

IsRelay(x, v) == OwnerBound(x) /\ (HopKeyValid(x) \/ v = "transitkey") /\ x /= Me

\* ---------------------------------------------------------------- the core
Init0 == [period |-> 1, guard |-> "none", routePeriod |-> 0, route |-> <<>>,
          answering |-> [x \in Nodes |-> TRUE]]
\* the layer deal: a hash of the period deals each relay into one of three layers
Deal(x, p) == ((Idx(x) + p) % 3) + 1

Least(S) == CHOOSE x \in S : \A y \in S : Idx(x) <= Idx(y)   \* (the code draws at random,
                                                        \* seeded from the log)
WalkWith(s, v) ==
  LET R     == {x \in Nodes : IsRelay(x, v) /\ s.answering[x]}
      gOK   == s.guard \in R
      gs    == {x \in R : Contact(x)}
      g     == IF gOK THEN s.guard ELSE IF gs = {} THEN "none" ELSE Least(gs)
      rest  == {x \in R : x /= g /\ Owner(x) /= Owner(g)}
      c2n   == {x \in rest : ~InRoom(x) /\ ~Seat(x)}
      c2    == IF Cardinality(c2n) >= 3 THEN c2n ELSE c2n \cup {x \in rest : Seat(x)}
      h2    == IF c2 = {} THEN "none" ELSE Least(c2)
      c3    == rest
      h3s   == {x \in c3 : x /= h2 /\ Owner(x) /= Owner(h2)}
      h3    == IF h3s = {} THEN "none" ELSE Least(h3s)
  IN CASE g = "none"            -> [s |-> s, out |-> <<[k |-> "Unavailable", name |-> "onion_no_guard"]>>]
       [] Cardinality(c2) < 3   -> [s |-> [s EXCEPT !.guard = g], out |-> <<[k |-> "Unavailable", name |-> "onion_floor_hop2"]>>]
       [] Cardinality(c3) < 3 \/ h3 = "none" ->
                                   [s |-> [s EXCEPT !.guard = g], out |-> <<[k |-> "Unavailable", name |-> "onion_floor_hop3"]>>]
       [] OTHER -> [s |-> [s EXCEPT !.guard = g, !.route = <<g, h2, h3>>, !.routePeriod = s.period],
                    out |-> <<[k |-> "Route", r |-> <<g, h2, h3>>]>>]

DealWith(s) ==
  LET R     == {x \in Nodes : IsRelay(x, "deal") /\ s.answering[x]}
      L(i)  == {x \in R : Deal(x, s.period) = i}
  IN IF \E i \in 1..3 : Cardinality(L(i)) < 3
     THEN [s |-> s, out |-> <<[k |-> "Unavailable", name |-> "onion_deal_floor"]>>]
     ELSE LET r == <<Least(L(1)), Least(L(2)), Least(L(3))>> IN
          [s |-> [s EXCEPT !.guard = r[1], !.route = r, !.routePeriod = s.period],
           out |-> <<[k |-> "Route", r |-> r]>>]

StepWith(s, e, v) ==
  CASE e.k = "PeriodRolled" -> [s |-> [s EXCEPT !.period = e.p], out |-> <<>>]
    [] e.k = "Answering"    -> [s |-> [s EXCEPT !.answering[e.node] = e.yes], out |-> <<>>]
    [] e.k = "SendWanted"   ->
         IF s.route /= <<>> /\ s.routePeriod = s.period /\ \A i \in 1..3 : s.answering[s.route[i]]
         THEN [s |-> s, out |-> <<[k |-> "Route", r |-> s.route]>>]
         ELSE IF v = "deal" THEN DealWith(s) ELSE WalkWith(s, v)
    [] OTHER -> [s |-> s, out |-> <<>>]
StepDeal(s, e)       == StepWith(s, e, "deal")
StepTransitKey(s, e) == StepWith(s, e, "transitkey")
StepWalk(s, e)       == StepWith(s, e, "walk")
Step(s, e) == CASE Variant = "deal" -> StepDeal(s, e)
                [] Variant = "transitkey" -> StepTransitKey(s, e)
                [] OTHER -> StepWalk(s, e)

\* ================================================================ the world
VARIABLES core, n, obs
vars == <<core, n, obs>>
Obs0 == [routes |-> 0, unavailable |-> 0, perOwner |-> FALSE, me |-> FALSE, badKey |-> FALSE, unowned |-> FALSE,
         guardNotContact |-> FALSE, guardMoved |-> FALSE, guardWasUp |-> FALSE, hop2InRoom |-> FALSE,
         reused |-> FALSE, rolled |-> FALSE, silentFallback |-> FALSE, seatUsed |-> FALSE]
Init == /\ core = Init0 /\ n = 0 /\ obs = Obs0

EnvRoll == /\ core.period < Periods
           /\ core' = Step(core, [k |-> "PeriodRolled", now |-> n, p |-> core.period + 1]).s
           /\ obs' = [obs EXCEPT !.rolled = TRUE] /\ UNCHANGED n
\* the sender's own probes: a node answers this period, or does not
EnvAnswering == /\ n < MaxSends
                /\ \E x \in Nodes, yes \in BOOLEAN :
                     core' = Step(core, [k |-> "Answering", now |-> n, node |-> x, yes |-> yes]).s
                /\ n' = n + 1 /\ UNCHANGED obs
EnvSend == /\ n < MaxSends
           /\ LET r == Step(core, [k |-> "SendWanted", now |-> n]) IN
              /\ core' = r.s
              /\ obs' = IF r.out[1].k = "Unavailable"
                        THEN [obs EXCEPT !.unavailable = obs.unavailable + 1]
                        ELSE LET rt == r.out[1].r IN
                        [obs EXCEPT
                          !.routes = obs.routes + 1,
                          !.perOwner = obs.perOwner \/ Cardinality({Owner(rt[1]), Owner(rt[2]), Owner(rt[3])}) < 3,
                          !.me = obs.me \/ Me \in {rt[1], rt[2], rt[3]},
                          !.badKey = obs.badKey \/ \E i \in 1..3 : ~HopKeyValid(rt[i]),
                          !.unowned = obs.unowned \/ \E i \in 1..3 : ~OwnerBound(rt[i]),
                          !.guardNotContact = obs.guardNotContact \/ ~Contact(rt[1]),
                          !.guardWasUp = obs.guardWasUp \/ (core.guard /= "none" /\ core.answering[core.guard]
                                                            /\ core.routePeriod /= core.period),
                          !.guardMoved = obs.guardMoved \/ (core.guard /= "none" /\ core.answering[core.guard]
                                                            /\ IsRelay(core.guard, Variant) /\ rt[1] /= core.guard),
                          !.hop2InRoom = obs.hop2InRoom \/ (InRoom(rt[2]) /\ ~Seat(rt[2])),
                          !.seatUsed = obs.seatUsed \/ Seat(rt[2]),
                          !.reused = obs.reused \/ (core.routePeriod /= 0 /\ core.routePeriod /= core.period
                                                    /\ rt = core.route /\ r.s.routePeriod /= core.period)]
           /\ n' = n + 1

Next == EnvRoll \/ EnvAnswering \/ EnvSend
Spec == Init /\ [][Next]_vars

TypeOK == n <= MaxSends
OneRelayPerOwner     == ~obs.perOwner
NeverTheSender       == ~obs.me
NoInvalidHopKeyPlaced == ~obs.badKey
NoUnownedRelay       == ~obs.unowned
GuardFromOwnContacts == ~obs.guardNotContact
GuardSticky          == ~obs.guardMoved
ReachGuardUpAcrossRoll == ~obs.guardWasUp
Hop2OutsideRooms     == ~obs.hop2InRoom
NoReuseAcrossPeriods == ~obs.reused
ReachRoll            == ~obs.rolled
\* availability at this population: a route exists (expected violated where one can)
ReachRouted          == obs.routes = 0
ReachUnavailable     == obs.unavailable = 0
ReachSeatLastResort  == ~obs.seatUsed
=============================================================================
