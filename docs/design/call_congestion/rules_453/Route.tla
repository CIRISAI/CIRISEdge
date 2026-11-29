--------------------------------- MODULE Route ---------------------------------
(* P-ROUTE in the shape of FSD section 8.3: two cores (the relay's accept
   order, the sender's route choice), each a Step per variant; Env with one
   action per kind of event; properties each paired with a reachability
   check (Reach*: expected to be VIOLATED).

   Relay core.   Events: PacketArrived(now, tag, shaped, period, kind), HoldFreed(now),
                         Tick(now) (the receiver's rate window rolls)
                 Commands: Accept(tag) / Refuse(tag, name); Peel(tag) marks the
                 expensive decapsulation
     StepShipped  src/onion/relay.rs accept: shaped -> peel -> period ->
                  replay INSERT (:281) -> hold (:297); no rate check
     StepSpec     shaped -> receiver rate -> peel -> period -> replay CHECK
                  -> hold -> replay COMMIT on accept
   Sender core.  Events: PeriodRolled(now, p), StandingChanged(now, relay, stands, version),
                         SendWanted(now)
                 Commands: Route(g, h2, h3)
     StepDeal     the superseded layer deal, reduced to what differs: a fresh
                  hop 1 each period; hop 2 not kept out of the rooms
     StepCache    the walk, the route reused until it fails
     StepWalk     the rulings on CIRISConstitution#202: sticky guard from the
                  sender's consented contacts; hop 2 outside the rooms served;
                  one relay per owner; re-chosen each period              *)
EXTENDS Integers, FiniteSets, Sequences

CONSTANTS Accept, Choose, HoldCap, RateCap, MaxPkts, Periods

\* ---------------------------------------------------------------- relay core
RelayInit == [seen |-> {}, held |-> 0, admitted |-> 0]
RelayWith(s, e, v) ==
  CASE e.k = "Tick"      -> [s |-> [s EXCEPT !.admitted = 0], out |-> <<>>]
    [] e.k = "HoldFreed" -> [s |-> [s EXCEPT !.held = IF s.held > 0 THEN s.held - 1 ELSE 0], out |-> <<>>]
    [] e.k = "PacketArrived" ->
       LET rateOK == v = "shipped" \/ s.admitted < RateCap
           peel   == e.shaped /\ rateOK
           pOK    == peel /\ e.period
           isRep  == e.tag \in s.seen
           early  == v = "shipped" /\ pOK /\ ~isRep             \* :281, before the hold
           holdOK == pOK /\ ~isRep /\ s.held < HoldCap
           why    == CASE ~e.shaped -> "unshaped_link" [] ~rateOK -> "rate"
                        [] ~e.period -> "period_mismatch" [] isRep -> "replay" [] OTHER -> "hold_deferred"
       IN [s |-> [s EXCEPT !.seen = IF holdOK \/ early THEN s.seen \cup {e.tag} ELSE s.seen,
                           !.held = IF holdOK THEN s.held + 1 ELSE s.held,
                           !.admitted = IF e.shaped THEN s.admitted + 1 ELSE s.admitted],
           out |-> (IF peel THEN <<[k |-> "Peel", tag |-> e.tag]>> ELSE <<>>)
                   \o <<IF holdOK THEN [k |-> "Accept", tag |-> e.tag]
                        ELSE [k |-> "Refuse", tag |-> e.tag, name |-> why]>>]
    [] OTHER -> [s |-> s, out |-> <<>>]

\* ---------------------------------------------------------------- sender core
Relays   == {"g1", "g2", "r1", "r2", "r3"}
Owner(x) == CASE x = "g1" -> "o1" [] x = "g2" -> "o2" [] x = "r1" -> "o3" [] x = "r2" -> "o3" [] OTHER -> "o4"
Contacts == {"g1", "g2"}
InRoom   == {"r3"}
SendInit == [period |-> 1, guard |-> "none", route |-> <<>>, routePeriod |-> 0, standing |-> Relays, version |-> 0]

SenderWith(s, e, v) ==
  CASE e.k = "PeriodRolled" -> [s |-> [s EXCEPT !.period = e.p], out |-> <<>>]
    [] e.k = "StandingChanged" ->
         IF e.version < s.version THEN [s |-> s, out |-> <<>>]
         ELSE [s |-> [s EXCEPT !.standing = IF e.stands THEN s.standing \cup {e.relay} ELSE s.standing \ {e.relay},
                               !.version = e.version], out |-> <<>>]
    [] e.k = "SendWanted" ->
         LET reuse == s.route /= <<>> /\ (v = "cache" \/ s.routePeriod = s.period)
                      /\ \A x \in {s.route[1], s.route[2], s.route[3]} : x \in s.standing
             gOK   == s.guard \in s.standing
             gs    == IF v = "deal" /\ s.routePeriod /= s.period THEN {x \in Contacts : x \in s.standing}
                      ELSE IF gOK THEN {s.guard} ELSE {x \in Contacts : x \in s.standing}
             h2s   == IF v = "deal" THEN s.standing ELSE s.standing \ InRoom
             \* deterministic choice (the core is a function): the least eligible
             ch    == {<<g, h2, h3>> \in gs \X h2s \X s.standing :
                         Cardinality({g, h2, h3}) = 3 /\ Cardinality({Owner(g), Owner(h2), Owner(h3)}) = 3}
             pick  == IF ch = {} THEN <<>>
                      ELSE CHOOSE c \in ch : \A d \in ch : c[1] <= d[1] /\ (c[1] = d[1] => c[2] <= d[2])
         IN IF reuse THEN [s |-> s, out |-> <<[k |-> "Route", r |-> s.route, fresh |-> FALSE]>>]
            ELSE IF pick = <<>> THEN [s |-> s, out |-> <<>>]
            ELSE [s |-> [s EXCEPT !.route = pick, !.routePeriod = s.period, !.guard = pick[1]],
                  out |-> <<[k |-> "Route", r |-> pick, fresh |-> TRUE]>>]
    [] OTHER -> [s |-> s, out |-> <<>>]

RelayStep(s, e)  == RelayWith(s, e, Accept)
SenderStep(s, e) == SenderWith(s, e, Choose)

\* ================================================================ the world
VARIABLES relay, sender, n, refusedAtHold, obs
vars == <<relay, sender, n, refusedAtHold, obs>>

Obs0 == [resendRefused |-> FALSE, resendSeen |-> FALSE, replayAccepted |-> FALSE, replaySeen |-> FALSE,
         overRatePeel |-> FALSE, floodSeen |-> FALSE, unshapedAccepted |-> FALSE,
         guardChanged |-> FALSE, guardStanding |-> FALSE, reusedAcross |-> FALSE, rolledSeen |-> FALSE,
         hop2InRoom |-> FALSE, routed |-> FALSE]

Init == /\ relay = RelayInit /\ sender = SendInit /\ n = 0 /\ refusedAtHold = {} /\ obs = Obs0

Has(out, kind) == \E i \in 1..Len(out) : out[i].k = kind

\* (A) one action per kind of relay event
EnvPacket ==
  /\ n < MaxPkts
  /\ \E kind \in {"fresh", "resend", "replay", "stale", "unshaped"} :
     LET tag == CASE kind = "resend" /\ refusedAtHold /= {} -> CHOOSE x \in refusedAtHold : TRUE
                  [] kind = "replay" /\ relay.seen /= {}  -> CHOOSE x \in relay.seen : TRUE
                  [] OTHER                                 -> n + 1
         e   == [k |-> "PacketArrived", now |-> n, tag |-> tag, shaped |-> kind /= "unshaped",
                 period |-> kind /= "stale", kind |-> kind]
         r   == RelayStep(relay, e)
         acc == Has(r.out, "Accept")
         ref == IF r.out[Len(r.out)].k = "Refuse" THEN r.out[Len(r.out)].name ELSE "none"
     IN /\ relay' = r.s
        /\ refusedAtHold' = IF ref = "hold_deferred" THEN refusedAtHold \cup {tag}
                            ELSE IF acc THEN refusedAtHold \ {tag} ELSE refusedAtHold
        /\ obs' = [obs EXCEPT
             !.resendSeen = obs.resendSeen \/ (kind = "resend" /\ tag \in refusedAtHold),
             !.resendRefused = obs.resendRefused \/ (kind = "resend" /\ tag \in refusedAtHold /\ ref = "replay"
                                                    /\ relay.held < HoldCap),
             !.replaySeen = obs.replaySeen \/ (kind = "replay" /\ tag \in relay.seen),
             !.replayAccepted = obs.replayAccepted \/ (kind = "replay" /\ tag \in relay.seen /\ acc),
             !.floodSeen = obs.floodSeen \/ relay.admitted >= RateCap,
             !.overRatePeel = obs.overRatePeel \/ (Has(r.out, "Peel") /\ relay.admitted >= RateCap),
             !.unshapedAccepted = obs.unshapedAccepted \/ (kind = "unshaped" /\ acc)]
  /\ n' = n + 1
  /\ UNCHANGED sender
EnvHoldFreed == /\ relay.held > 0
                /\ relay' = RelayStep(relay, [k |-> "HoldFreed", now |-> n]).s
                /\ UNCHANGED <<sender, n, refusedAtHold, obs>>
EnvRateTick == /\ relay.admitted > 0
               /\ relay' = RelayStep(relay, [k |-> "Tick", now |-> n]).s
               /\ UNCHANGED <<sender, n, refusedAtHold, obs>>

\* (B) one action per kind of sender event
EnvRoll == /\ sender.period < Periods
           /\ sender' = SenderStep(sender, [k |-> "PeriodRolled", now |-> n, p |-> sender.period + 1]).s
           /\ obs' = [obs EXCEPT !.rolledSeen = TRUE]
           /\ UNCHANGED <<relay, n, refusedAtHold>>
EnvStanding == /\ sender.version < 2
               /\ \E st \in BOOLEAN :
                    sender' = SenderStep(sender, [k |-> "StandingChanged", now |-> n, relay |-> "g1",
                                                  stands |-> st, version |-> sender.version + 1]).s
               /\ UNCHANGED <<relay, n, refusedAtHold, obs>>
EnvSend == /\ n < MaxPkts
           /\ LET r == SenderStep(sender, [k |-> "SendWanted", now |-> n]) IN
              /\ sender' = r.s
              /\ obs' = IF r.out = <<>> THEN obs ELSE
                        LET rt == r.out[1].r IN
                        [obs EXCEPT
                          !.routed = TRUE,
                          !.guardStanding = obs.guardStanding \/ (sender.guard /= "none" /\ sender.guard \in sender.standing
                                                                 /\ sender.routePeriod /= sender.period),
                          !.guardChanged = obs.guardChanged \/ (sender.guard /= "none" /\ sender.guard \in sender.standing
                                                               /\ rt[1] /= sender.guard),
                          !.reusedAcross = obs.reusedAcross \/ (~r.out[1].fresh /\ sender.routePeriod /= sender.period),
                          !.hop2InRoom = obs.hop2InRoom \/ rt[2] \in InRoom]
           /\ n' = n + 1
           /\ UNCHANGED <<relay, refusedAtHold>>

Next == EnvPacket \/ EnvHoldFreed \/ EnvRateTick \/ EnvRoll \/ EnvStanding \/ EnvSend
Spec == Init /\ [][Next]_vars

TypeOK == relay.held <= HoldCap
ResendAfterHold   == ~obs.resendRefused
ReachResend       == ~obs.resendSeen
ReplayRefused     == ~obs.replayAccepted
ReachReplay       == ~obs.replaySeen
RatesBeforeDecap  == ~obs.overRatePeel
ReachFlood        == ~obs.floodSeen
GuardSticky       == ~obs.guardChanged
ReachGuardStanding == ~obs.guardStanding
NoReuseAcrossPeriods == ~obs.reusedAcross
ReachRoll         == ~obs.rolledSeen
Hop2OutsideRooms  == ~obs.hop2InRoom
ReachRouted       == ~obs.routed
=============================================================================
