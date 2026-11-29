--------------------------------- MODULE Hold ---------------------------------
(* P-HOLD in the shape of FSD section 8.3: Step per variant, Env with one
   action per kind of event, properties each paired with a reachability
   check (Reach*: expected to be VIOLATED).

   A holder N keeps sealed units for one absent owner O. The flow's needs
   are a parameter of each deposit (deadline "none" | "short").

   Events in:   DepositArrived(now, id, depositor, deadline)
                StandingChanged(now, depositor, stands, version)  (the owner's replication grant)
                OwnerWoke(now)
                FetchAcked(now, id)                             (O received it)
   Commands:    Held(id), Refuse(id, name), Hand(id) (to O), Delivered(id) (to the sender)

   Variants:
     StepOnionExit  src/onion/runtime.rs:328: at the bound the oldest is
                    popped; no grant or deadline check; drains on wake
     StepSaf        store_and_forward.rs + outbound.rs:592: newest wins;
                    Delivered reported at the deposit; no drain on wake
     StepLxmf       lxmf_serve.rs: refuses when full; the fetch is keyed on
                    a different hash, so the wake finds nothing (grant and
                    deadline checks ASSUMED absent, from the FSD audit)
     StepSpec       refuse by name when full, never trim; refuse a short-
                    deadline unit; deposits only under a standing grant (the
                    kernel's versioned push); Hand on wake, oldest first;
                    Delivered only on FetchAcked                          *)
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS Variant, Cap, MaxDep, DrainBy

Init0 == [held |-> <<>>, granted |-> {"g"}, version |-> 0, awake |-> FALSE]

Without(q, id) == SelectSeq(q, LAMBDA x : x /= id)

DepositWith(s, e, v) ==
  LET full   == Len(s.held) >= Cap
      evict  == full /\ v \in {"onionexit", "saf"}
      noGrant == v = "spec" /\ e.depositor \notin s.granted
      live   == v = "spec" /\ e.deadline = "short"
      refuse == noGrant \/ live \/ (full /\ ~evict)
      why    == IF noGrant THEN "no_grant" ELSE IF live THEN "deadline_flow_not_held" ELSE "hold_full"
      base   == IF evict THEN Tail(s.held) ELSE s.held
  IN IF refuse THEN [s |-> s, out |-> <<[k |-> "Refuse", id |-> e.id, name |-> why]>>]
     ELSE [s |-> [s EXCEPT !.held = Append(base, e.id)],
           out |-> <<[k |-> "Held", id |-> e.id]>>
                   \o (IF v = "saf" THEN <<[k |-> "Delivered", id |-> e.id]>> ELSE <<>>)]

StandingWith(s, e, v) ==
  IF e.version < s.version THEN [s |-> s, out |-> <<>>]
  ELSE [s |-> [s EXCEPT !.granted = IF e.stands THEN s.granted \cup {e.depositor}
                                    ELSE s.granted \ {e.depositor},
                        !.version = e.version], out |-> <<>>]

WokeWith(s, e, v) ==
  [s |-> [s EXCEPT !.awake = TRUE],
   out |-> IF v \in {"onionexit", "spec"} /\ s.held /= <<>>
           THEN <<[k |-> "Hand", id |-> Head(s.held)]>> ELSE <<>>]

AckWith(s, e, v) ==
  IF \E i \in 1..Len(s.held) : s.held[i] = e.id
  THEN LET h2 == Without(s.held, e.id) IN
       [s |-> [s EXCEPT !.held = h2],
        out |-> <<[k |-> "Delivered", id |-> e.id]>>
                \o (IF h2 /= <<>> THEN <<[k |-> "Hand", id |-> Head(h2)]>> ELSE <<>>)]
  ELSE [s |-> s, out |-> <<>>]

StepWith(s, e, v) ==
  CASE e.k = "DepositArrived"  -> DepositWith(s, e, v)
    [] e.k = "StandingChanged" -> StandingWith(s, e, v)
    [] e.k = "OwnerWoke"       -> WokeWith(s, e, v)
    [] e.k = "FetchAcked"      -> AckWith(s, e, v)
    [] OTHER                   -> [s |-> s, out |-> <<>>]
StepOnionExit(s, e) == StepWith(s, e, "onionexit")
StepSaf(s, e)       == StepWith(s, e, "saf")
StepLxmf(s, e)      == StepWith(s, e, "lxmf")
StepSpec(s, e)      == StepWith(s, e, "spec")
Step(s, e) == CASE Variant = "onionexit" -> StepOnionExit(s, e)
                [] Variant = "saf"       -> StepSaf(s, e)
                [] Variant = "lxmf"      -> StepLxmf(s, e)
                [] OTHER                 -> StepSpec(s, e)

\* ================================================================ the world
VARIABLES core, steps, nDep, dep, handed, fetched, delivered, wokeAt, revokedAt, obs
vars == <<core, steps, nDep, dep, handed, fetched, delivered, wokeAt, revokedAt, obs>>

Obs0 == [trimmed |-> FALSE, liveHeld |-> FALSE, strangerHeld |-> FALSE, fullSeen |-> FALSE,
         liveOffered |-> FALSE, strangerOffered |-> FALSE, revokedHeld |-> FALSE, revokedSeen |-> FALSE]

Init == /\ core = Init0 /\ steps = 0 /\ nDep = 0 /\ dep = [i \in {} |-> [who |-> "g", dl |-> "none"]]
        /\ handed = {} /\ fetched = <<>> /\ delivered = {} /\ wokeAt = -1 /\ revokedAt = -1 /\ obs = Obs0

Ids(out, kind) == {out[i].id : i \in {j \in 1..Len(out) : out[j].k = kind}}

Carry(r, e) ==
  /\ core' = r.s
  /\ handed' = handed \cup Ids(r.out, "Hand")
  /\ delivered' = delivered \cup Ids(r.out, "Delivered")
  /\ obs' = [obs EXCEPT
       !.trimmed = obs.trimmed \/ (\E i \in 1..Len(core.held) : \A j \in 1..Len(r.s.held) : r.s.held[j] /= core.held[i])
                                   /\ e.k = "DepositArrived",
       !.fullSeen = obs.fullSeen \/ Len(core.held) >= Cap,
       !.liveHeld = obs.liveHeld \/ (e.k = "DepositArrived" /\ e.deadline = "short" /\ Ids(r.out, "Held") /= {}),
       !.liveOffered = obs.liveOffered \/ (e.k = "DepositArrived" /\ e.deadline = "short"),
       !.strangerHeld = obs.strangerHeld \/ (e.k = "DepositArrived" /\ e.depositor = "x" /\ Ids(r.out, "Held") /= {}),
       !.strangerOffered = obs.strangerOffered \/ (e.k = "DepositArrived" /\ e.depositor = "x"),
       !.revokedHeld = obs.revokedHeld \/ (e.k = "DepositArrived" /\ e.depositor = "g" /\ revokedAt >= 0
                                           /\ Ids(r.out, "Held") /= {}),
       !.revokedSeen = obs.revokedSeen \/ revokedAt >= 0]

\* ---- one Env action per kind of event
EnvDeposit == /\ nDep < MaxDep /\ wokeAt < 0
              /\ \E who \in {"g", "x"}, dl \in {"none", "short"} :
                   LET e == [k |-> "DepositArrived", now |-> steps, id |-> nDep + 1, depositor |-> who, deadline |-> dl] IN
                   /\ Carry(Step(core, e), e)
                   /\ dep' = [i \in DOMAIN dep \cup {nDep + 1} |-> IF i = nDep + 1 THEN [who |-> who, dl |-> dl] ELSE dep[i]]
              /\ nDep' = nDep + 1 /\ steps' = steps + 1
              /\ UNCHANGED <<fetched, wokeAt, revokedAt>>
EnvRevoke == /\ revokedAt < 0 /\ wokeAt < 0
             /\ LET e == [k |-> "StandingChanged", now |-> steps, depositor |-> "g", stands |-> FALSE, version |-> 1] IN
                Carry(Step(core, e), e)
             /\ revokedAt' = steps /\ steps' = steps + 1
             /\ UNCHANGED <<nDep, dep, fetched, wokeAt>>
EnvWake == /\ wokeAt < 0
           /\ LET e == [k |-> "OwnerWoke", now |-> steps] IN Carry(Step(core, e), e)
           /\ wokeAt' = steps /\ steps' = steps + 1
           /\ UNCHANGED <<nDep, dep, fetched, revokedAt>>
\* O fetches what was handed to it and acknowledges
EnvAck == /\ \E id \in handed \ {fetched[i] : i \in 1..Len(fetched)} :
               LET e == [k |-> "FetchAcked", now |-> steps, id |-> id] IN
               /\ Carry(Step(core, e), e)
               /\ fetched' = Append(fetched, id)
          /\ steps' = steps + 1
          /\ UNCHANGED <<nDep, dep, wokeAt, revokedAt>>

Next == EnvDeposit \/ EnvRevoke \/ EnvWake \/ EnvAck
Spec == Init /\ [][Next]_vars

Fetched == {fetched[i] : i \in 1..Len(fetched)}
TypeOK == Len(core.held) <= Cap
NeverTrims            == ~obs.trimmed
ReachFull             == ~obs.fullSeen
NoLiveHeld            == ~obs.liveHeld
ReachLiveOffered      == ~obs.liveOffered
GrantGated            == ~obs.strangerHeld
ReachStranger         == ~obs.strangerOffered
\* a revoked grant stops deposits from that depositor at once
RevocationStopsDeposits == ~obs.revokedHeld
ReachRevoked          == ~obs.revokedSeen
DeliveredMeansFetched == delivered \subseteq Fetched
\* drain on wake: once O is awake and has acknowledged all it was handed,
\* nothing is left held for it
DrainOnWake == (wokeAt >= 0 /\ handed \subseteq Fetched) => core.held = <<>>
ReachWake             == wokeAt < 0
InOrderDrain == \A a, b \in 1..Len(fetched) : a < b => fetched[a] < fetched[b]
=============================================================================
