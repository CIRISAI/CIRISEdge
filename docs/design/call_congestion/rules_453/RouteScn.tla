--------------------------------- MODULE RouteScn ---------------------------------
(* P-ROUTE (Level 0): a multi-hop one-way route. Two parts, one module:

   (A) THE RELAY'S ACCEPT ORDER, one relay, packets from one link.
       Spec order (FSD/TRANSPORT_PRIMITIVES.md section 7, 597b89ac):
         shaped-link check -> receiver rates -> decapsulate -> period ->
         replay CHECK -> hold -> replay COMMIT (only once accepted)
       As built (src/onion/relay.rs accept, 260-310): shaped -> decapsulate
         (peel, X-Wing) -> period -> replay INSERT (:281) -> hold (:297);
         nothing onion-specific limits the rate before the peel.
       Packets: fresh ones, an exact resend of one refused at the hold (the
       same bytes, the same replay tag), a true replay of one accepted, a
       stale period, and frames on an unshaped link. The hold frees a slot
       nondeterministically (a forwarded packet's delay ends).

   (B) THE SENDER'S ROUTE CHOICE (the rulings on CIRISConstitution#202,
       FSD/ONION_ROOMS_MODEL.md 1143-1153): a walk over standing shaped
       links. Hop 1 is a sticky guard from the sender's own consented relay
       contacts; hop 2 is outside every room the sender serves; one relay
       per owner; a route decision is not reused across periods.
       Variants: "walk" (the ruling) | "deal" (the superseded layer deal,
       reduced to what differs here: a fresh hop 1 each period, and hop 2
       not kept out of the sender's rooms, a rule the ruling added) |
       "cache" (the walk, but the route is reused until it fails).

   The flow's needs enter only as a parameter of (A): a unit that may wait
   (deadline "none") may sit in the hold; that is all the relay reads.      *)
EXTENDS Naturals, FiniteSets

CONSTANTS Accept,     \* "asbuilt" | "spec"
          Choose,     \* "walk" | "deal" | "cache"
          HoldCap, RateCap, MaxPkts, Periods

VARIABLES \* (A) the relay
          step, seen, held, inLink, decaps, admittedNow, resendRefused, replayAccepted,
          unshapedAccepted, overRateDecap, refusedAtHold,
          \* (B) the sender
          period, guard, route, routePeriod, guardChanges, reusedAcross, sameOwner, hop2InRoom,
          standing

vars == <<step, seen, held, inLink, decaps, admittedNow, resendRefused, replayAccepted,
          unshapedAccepted, overRateDecap, refusedAtHold,
          period, guard, route, routePeriod, guardChanges, reusedAcross, sameOwner, hop2InRoom,
          standing>>

\* ---- (B) the relay population: name -> owner; room membership; contacts
Relays   == {"g1", "g2", "r1", "r2", "r3"}
Owner(x) == CASE x = "g1" -> "o1" [] x = "g2" -> "o2" [] x = "r1" -> "o3"
              [] x = "r2" -> "o3" [] OTHER -> "o4"          \* r1 and r2 share an owner
Contacts == {"g1", "g2"}                                    \* the sender's consented relay contacts
InRoom   == {"r3"}                                          \* r3 sits in a room the sender serves
None == "none"

Init == /\ step = 0 /\ seen = {} /\ held = 0 /\ inLink = 0 /\ decaps = 0 /\ admittedNow = 0
        /\ resendRefused = FALSE /\ replayAccepted = FALSE /\ unshapedAccepted = FALSE
        /\ overRateDecap = FALSE /\ refusedAtHold = {}
        /\ period = 1 /\ guard = None /\ route = <<>> /\ routePeriod = 0 /\ guardChanges = 0
        /\ reusedAcross = FALSE /\ sameOwner = FALSE /\ hop2InRoom = FALSE
        /\ standing \in {Relays, Relays \ {"g1"}}           \* the first guard may be down

\* ------------------------------------------------------------ (A) the relay
\* one packet: tag = its replay tag (a fresh id, or one seen before)
Arrive ==
  /\ step < MaxPkts
  /\ \E kind \in {"fresh", "resend", "replay", "stale", "unshaped"} :
     LET fresh  == step + 1
         tag    == CASE kind = "resend" /\ refusedAtHold /= {} -> CHOOSE x \in refusedAtHold : TRUE
                     [] kind = "replay" /\ seen /= {}         -> CHOOSE x \in seen : TRUE
                     [] OTHER                                  -> fresh
         shaped == kind /= "unshaped"
         rateOK == admittedNow < RateCap                       \* the receiver's rate for this link
         rates  == Accept = "spec"
         \* the stages in order; each later stage runs only if all before passed
         s1     == shaped
         s2     == s1 /\ (~rates \/ rateOK)
         dec    == s2                                         \* the peel runs
         s3     == dec /\ kind /= "stale"
         isRep  == tag \in seen
         commitEarly == Accept = "asbuilt" /\ s3 /\ ~isRep     \* :281 inserts before the hold
         s4     == s3 /\ ~isRep
         s5     == s4 /\ held < HoldCap
     IN /\ decaps' = decaps + (IF dec THEN 1 ELSE 0)
        /\ admittedNow' = admittedNow + (IF s1 THEN 1 ELSE 0)
        /\ overRateDecap' = (overRateDecap \/ (dec /\ ~rateOK))
        /\ seen' = IF s5 \/ commitEarly THEN seen \cup {tag} ELSE seen
        /\ held' = IF s5 THEN held + 1 ELSE held
        /\ refusedAtHold' = IF s4 /\ ~s5 THEN refusedAtHold \cup {tag}
                            ELSE IF s5 THEN refusedAtHold \ {tag} ELSE refusedAtHold
        \* a resend of a packet refused at the hold, refused as a replay
        /\ resendRefused' = (resendRefused \/ (kind = "resend" /\ tag \in refusedAtHold
                                                /\ s3 /\ isRep /\ held < HoldCap))
        /\ replayAccepted' = (replayAccepted \/ (kind = "replay" /\ tag \in seen /\ s5))
        /\ unshapedAccepted' = (unshapedAccepted \/ (~shaped /\ s5))
        /\ step' = step + 1
        /\ UNCHANGED <<inLink, period, guard, route, routePeriod, guardChanges, reusedAcross,
                       sameOwner, hop2InRoom, standing>>

\* a held packet's delay ends (a slot frees); the rate window rolls
Free == /\ held > 0 /\ held' = held - 1
        /\ UNCHANGED <<step, seen, inLink, decaps, admittedNow, resendRefused, replayAccepted,
                       unshapedAccepted, overRateDecap, refusedAtHold,
                       period, guard, route, routePeriod, guardChanges, reusedAcross,
                       sameOwner, hop2InRoom, standing>>
RollRate == /\ admittedNow > 0 /\ admittedNow' = 0
            /\ UNCHANGED <<step, seen, held, inLink, decaps, resendRefused, replayAccepted,
                           unshapedAccepted, overRateDecap, refusedAtHold,
                           period, guard, route, routePeriod, guardChanges, reusedAcross,
                           sameOwner, hop2InRoom, standing>>

\* ------------------------------------------------------------ (B) the sender
Eligible2 == {x \in Relays : x \in standing /\ x \notin InRoom}
Send ==
  /\ step < MaxPkts
  /\ LET reuse   == route /= <<>> /\ (Choose = "cache" \/ routePeriod = period)
         gOK     == guard /= None /\ guard \in standing
         newG    == IF Choose = "deal" /\ routePeriod /= period THEN {x \in Contacts : x \in standing}
                    ELSE IF gOK THEN {guard} ELSE {x \in Contacts : x \in standing}
     IN IF reuse THEN
          /\ reusedAcross' = (reusedAcross \/ routePeriod /= period)
          /\ UNCHANGED <<guard, route, routePeriod, guardChanges, sameOwner, hop2InRoom>>
        ELSE \E g \in newG, h2 \in (IF Choose = "deal" THEN standing ELSE Eligible2), h3 \in Relays :
          /\ h3 \in standing /\ h2 /= g /\ h3 /= g /\ h3 /= h2
          \* one relay per owner (all variants)
          /\ Cardinality({Owner(g), Owner(h2), Owner(h3)}) = 3
          /\ route' = <<g, h2, h3>> /\ routePeriod' = period
          /\ guard' = g
          /\ guardChanges' = guardChanges + (IF guard /= None /\ g /= guard /\ guard \in standing THEN 1 ELSE 0)
          /\ sameOwner' = (sameOwner \/ Cardinality({Owner(g), Owner(h2), Owner(h3)}) < 3)
          /\ hop2InRoom' = (hop2InRoom \/ h2 \in InRoom)
          /\ UNCHANGED reusedAcross
  /\ step' = step + 1
  /\ UNCHANGED <<seen, held, inLink, decaps, admittedNow, resendRefused, replayAccepted,
                 unshapedAccepted, overRateDecap, refusedAtHold, period, standing>>

Roll == /\ period < Periods /\ period' = period + 1
        /\ \E st \in {Relays, Relays \ {"g1"}} : standing' = st     \* a relay may go down
        /\ UNCHANGED <<step, seen, held, inLink, decaps, admittedNow, resendRefused, replayAccepted,
                       unshapedAccepted, overRateDecap, refusedAtHold,
                       guard, route, routePeriod, guardChanges, reusedAcross, sameOwner, hop2InRoom>>

Next == Arrive \/ Free \/ RollRate \/ Send \/ Roll
Spec == Init /\ [][Next]_vars

TypeOK == held <= HoldCap
\* (A) a packet refused at the hold can be resent and is not refused as a replay
ResendAfterHold == ~resendRefused
\* (A) a true replay is never accepted
ReplayRefused == ~replayAccepted
\* (A) nothing is accepted on an unshaped link
ShapedOnly == ~unshapedAccepted
\* (A) the receiver's rates run before the peel: no decapsulation past the rate
RatesBeforeDecap == ~overRateDecap
\* (B) the guard changes only when it is no longer standing
GuardSticky == guardChanges = 0
\* (B) a route decision is not reused across periods
NoReuseAcrossPeriods == ~reusedAcross
\* (B) one relay per owner; hop 2 outside every room the sender serves
OneRelayPerOwner == ~sameOwner
Hop2OutsideRooms == ~hop2InRoom
=============================================================================
