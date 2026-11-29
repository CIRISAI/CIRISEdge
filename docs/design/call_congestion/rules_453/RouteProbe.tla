------------------------------- MODULE RouteProbe -------------------------------
(* P-LIVE for the anonymous tier (Level 0), in the shape of FSD section 8.3:
   what a probe is, what it shows each hop, and whether probing plus traffic
   gives any relay both ends of a sender's traffic.

   The ruling (FSD/TRANSPORT_PRIMITIVES.md 7.3, item 7): liveness is local
   evidence only, never a row. An anonymous node never dials or echoes a hop
   other than its guard, so its only probe is a packet through a route. The
   default cover packet IS the probe: a cover packet whose route returns to
   the sender (guard -> h2 -> h3 -> back through the guard), so probing
   costs no budget beyond cover. An answer is the cover packet coming home.

   A hop learns only its neighbours on the route: who handed it the packet
   and whom it hands it to. "The source" is the sender's own address (only
   a neighbour of the sender learns it); "the destination" is the store's
   door (only the exit learns it). Knowledge accumulates across periods (a
   relay can be h3 in one period and something else in another).

   Sender core.  Events: PeriodRolled(now, route), ProbeHome(now, route), SendWanted(now)
                 Commands: SendCover(route), SendPublication(route), Answering(node, yes)
   Variants (how the sender probes):
     StepEcho      a hop echo: the sender dials each candidate directly (the
                   probe the anonymous rule forbids)
     StepReturnH3  cover through the route, returned by h3 straight to the
                   sender (not through the guard)
     StepCover     the ruling: cover returned through the guard              *)
EXTENDS Integers, FiniteSets, Sequences

CONSTANTS Variant, Relays, Guard, Periods

\* ---------------------------------------------------------------- the core
Init0 == [period |-> 1]
\* the hops a packet visits, each with its two neighbours on the route
Visits(route, kind, v) ==
  LET g == Guard h2 == route[1] h3 == route[2] IN
  CASE kind = "pub" ->
         {[hop |-> g, prev |-> "SRC", next |-> h2], [hop |-> h2, prev |-> g, next |-> h3],
          [hop |-> h3, prev |-> h2, next |-> "DST"]}
    [] v = "echo" ->
         {[hop |-> x, prev |-> "SRC", next |-> "SRC"] : x \in {g, h2, h3}}
    [] v = "returnh3" ->
         {[hop |-> g, prev |-> "SRC", next |-> h2], [hop |-> h2, prev |-> g, next |-> h3],
          [hop |-> h3, prev |-> h2, next |-> "SRC"]}
    [] OTHER ->
         {[hop |-> g, prev |-> "SRC", next |-> h2], [hop |-> h2, prev |-> g, next |-> h3],
          [hop |-> h3, prev |-> h2, next |-> g], [hop |-> g, prev |-> h3, next |-> "SRC"]}

Step(s, e) ==
  CASE e.k = "PeriodRolled" -> [s |-> [s EXCEPT !.period = e.p], out |-> <<>>]
    [] e.k = "ProbeWanted"  -> [s |-> s, out |-> <<[k |-> "SendCover", route |-> e.route]>>]
    [] e.k = "SendWanted"   -> [s |-> s, out |-> <<[k |-> "SendPublication", route |-> e.route]>>]
    [] OTHER -> [s |-> s, out |-> <<>>]

\* ================================================================ the world
VARIABLES core, period, route, knows, sent, obs
vars == <<core, period, route, knows, sent, obs>>
Init == /\ core = Init0 /\ period = 1 /\ sent = 0
        /\ route \in {<<a, b>> : a \in Relays, b \in Relays} \ {<<a, a>> : a \in Relays}
        /\ knows = [x \in Relays \cup {Guard} |-> {}]
        /\ obs = [probed |-> FALSE, published |-> FALSE]

Learn(vs) == [x \in DOMAIN knows |->
                knows[x] \cup UNION {({v.prev, v.next} \cap {"SRC", "DST"}) : v \in {w \in vs : w.hop = x}}]

EnvProbe == /\ sent < 6
            /\ LET r == Step(core, [k |-> "ProbeWanted", now |-> sent, route |-> route]) IN
               /\ core' = r.s
               /\ knows' = Learn(Visits(route, "cover", Variant))
            /\ obs' = [obs EXCEPT !.probed = TRUE] /\ sent' = sent + 1 /\ UNCHANGED <<period, route>>
EnvSend == /\ sent < 6
           /\ LET r == Step(core, [k |-> "SendWanted", now |-> sent, route |-> route]) IN
              /\ core' = r.s
              /\ knows' = Learn(Visits(route, "pub", Variant))
           /\ obs' = [obs EXCEPT !.published = TRUE] /\ sent' = sent + 1 /\ UNCHANGED <<period, route>>
\* a new period: hops 2 and 3 are re-chosen (the guard stays)
EnvRoll == /\ period < Periods
           /\ \E r2 \in {<<a, b>> : a \in Relays, b \in Relays} \ {<<a, a>> : a \in Relays} :
                /\ route' = r2
                /\ core' = Step(core, [k |-> "PeriodRolled", now |-> sent, p |-> period + 1]).s
           /\ period' = period + 1 /\ UNCHANGED <<knows, sent, obs>>

Next == EnvProbe \/ EnvSend \/ EnvRoll
Spec == Init /\ [][Next]_vars

TypeOK == period <= Periods
\* no relay other than the guard learns the source; no relay learns both ends
NoRelayBothEnds   == \A x \in DOMAIN knows : ~({"SRC", "DST"} \subseteq knows[x])
OnlyGuardSeesSource == \A x \in Relays : "SRC" \notin knows[x]
ReachProbed       == ~(obs.probed /\ obs.published)
ReachExitKnowsDst == \A x \in Relays : "DST" \notin knows[x]
=============================================================================
