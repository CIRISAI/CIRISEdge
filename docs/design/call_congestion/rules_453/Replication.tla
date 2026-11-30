------------------------------- MODULE Replication -------------------------------
(* The REPLICATION EXCHANGE on the clean wire (47.0; Level 0), in the shape of
   FSD section 8.3: two cores (A, which holds rows; B, its peer), each a Step
   per variant; Env with one action per kind of event (the wire with loss and
   reordering, A's store, B's store door); properties each paired with a
   reachability check (Reach*: expected to be VIOLATED).

   The exchange: A advertises row ids to B; B wants what it lacks; A sends a
   wanted row; B hands it to its store's door. The door answers:
     Admitted            the row is in
     Waiting(reason)     not yet (a missing dependency, a key not held yet):
                         RETRYABLE, never booked as a refusal
     Refused(name)       booked by name, not retried
   The audience: whether B may receive a row is A's STORE's answer (an event
   AudienceAnswered); the transport never re-derives it. A advertises and
   sends only what the store said B may receive.

   A core.  Events: Tick(now), AudienceAnswered(now, id, may), WantArrived(now, id)
            Commands: SendAdvert(ids), SendRow(id), AskAudience(id)
   B core.  Events: Tick(now), AdvertArrived(now, ids), RowArrived(now, id),
                    DoorAnswered(now, id, outcome)
            Commands: SendWant(id), HandToDoor(id), Book(id, name)
   Variants:
     "bookwait"  B books a Waiting answer as a refusal and does not retry
     "derive"    A decides the audience from its own cached view (a member
                 list it holds), not from the store's answer
     "spec"      the exchange above
   One step = one event; Retry ticks between B's re-wants of a waiting row. *)
EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS Variant, Rows, Retry, MaxLoss, H

\* ---------------------------------------------------------------- A's core
AInit == [may |-> [r \in Rows |-> FALSE], asked |-> {}, cached |-> Rows]
AStep(s, e) ==
  CASE e.k = "Tick" ->
         LET ok == IF Variant = "derive" THEN s.cached ELSE {r \in Rows : s.may[r]}
             ask == Rows \ s.asked
         IN [s |-> [s EXCEPT !.asked = IF Variant = "derive" THEN {} ELSE Rows],
             out |-> (IF ok /= {} THEN <<[k |-> "SendAdvert", ids |-> ok]>> ELSE <<>>)
                     \o (IF ask /= {} /\ Variant /= "derive" THEN <<[k |-> "AskAudience", ids |-> ask]>> ELSE <<>>)]
    [] e.k = "AudienceAnswered" -> [s |-> [s EXCEPT !.may[e.id] = e.may], out |-> <<>>]
    [] e.k = "WantArrived" ->
         IF (Variant = "derive" /\ e.id \in s.cached) \/ (Variant /= "derive" /\ s.may[e.id])
         THEN [s |-> s, out |-> <<[k |-> "SendRow", id |-> e.id]>>]
         ELSE [s |-> s, out |-> <<>>]
    [] OTHER -> [s |-> s, out |-> <<>>]

\* ---------------------------------------------------------------- B's core
BInit == [have |-> {}, booked |-> {}, waiting |-> [r \in {} |-> 0], wanted |-> [r \in {} |-> 0]]
BStep(s, e) ==
  CASE e.k = "AdvertArrived" ->
         LET need == {r \in e.ids : r \notin s.have /\ r \notin s.booked /\ r \notin DOMAIN s.wanted
                                    /\ r \notin DOMAIN s.waiting}
         IN [s |-> [s EXCEPT !.wanted = [r \in DOMAIN s.wanted \cup need |->
                                           IF r \in need THEN e.now ELSE s.wanted[r]]],
             out |-> [i \in 1..Cardinality(need) |->
                        [k |-> "SendWant", id |-> (CHOOSE f \in [1..Cardinality(need) -> need] :
                                                     \A a, b \in 1..Cardinality(need) : a /= b => f[a] /= f[b])[i]]]]
    [] e.k = "RowArrived" -> [s |-> s, out |-> <<[k |-> "HandToDoor", id |-> e.id]>>]
    [] e.k = "DoorAnswered" /\ e.outcome = "admitted" ->
         [s |-> [s EXCEPT !.have = s.have \cup {e.id},
                          !.wanted = [r \in DOMAIN s.wanted \ {e.id} |-> s.wanted[r]],
                          !.waiting = [r \in DOMAIN s.waiting \ {e.id} |-> s.waiting[r]]], out |-> <<>>]
    [] e.k = "DoorAnswered" /\ e.outcome = "waiting" ->
         IF Variant = "bookwait"
         THEN [s |-> [s EXCEPT !.booked = s.booked \cup {e.id},
                               !.wanted = [r \in DOMAIN s.wanted \ {e.id} |-> s.wanted[r]]],
               out |-> <<[k |-> "Book", id |-> e.id, name |-> "waiting_booked"]>>]
         ELSE [s |-> [s EXCEPT !.waiting = [r \in DOMAIN s.waiting \cup {e.id} |->
                                               IF r = e.id THEN e.now ELSE s.waiting[r]],
                               !.wanted = [r \in DOMAIN s.wanted \ {e.id} |-> s.wanted[r]]], out |-> <<>>]
    [] e.k = "DoorAnswered" ->     \* refused by name: booked, not retried
         [s |-> [s EXCEPT !.booked = s.booked \cup {e.id},
                          !.wanted = [r \in DOMAIN s.wanted \ {e.id} |-> s.wanted[r]]],
          out |-> <<[k |-> "Book", id |-> e.id, name |-> e.outcome]>>]
    [] e.k = "Tick" ->
         \* a waiting row, or a wanted one with no answer, is wanted again after Retry
         LET due == {r \in DOMAIN s.waiting : e.now - s.waiting[r] >= Retry}
                    \cup {r \in DOMAIN s.wanted : e.now - s.wanted[r] >= Retry}
         IN [s |-> [s EXCEPT !.waiting = [r \in DOMAIN s.waiting \ due |-> s.waiting[r]],
                             !.wanted = [r \in DOMAIN s.wanted \cup due |->
                                           IF r \in due THEN e.now ELSE s.wanted[r]]],
             out |-> [i \in 1..Cardinality(due) |->
                        [k |-> "SendWant", id |-> (CHOOSE f \in [1..Cardinality(due) -> due] :
                                                     \A a, b \in 1..Cardinality(due) : a /= b => f[a] /= f[b])[i]]]]
    [] OTHER -> [s |-> s, out |-> <<>>]

\* ================================================================ the world
VARIABLES a, b, t, toB, toA, door, revoked, losses, waitAns, answered, obs
vars == <<a, b, t, toB, toA, door, revoked, losses, waitAns, answered, obs>>

\* A's store: B may receive "r1" until it is revoked; never "r2"; "r3" is
\* refused at B's door by name
Audience(r) == (r = "r1" /\ ~revoked) \/ r = "r3"
\* B's door: "r1" answers Waiting the first time (a missing dependency), then Admitted
DoorOutcome(r) == CASE r = "r3" -> "refused_bad_row" [] r = "r1" /\ ~waitAns -> "waiting" [] OTHER -> "admitted"

Obs0 == [outside |-> FALSE, waitSeen |-> FALSE, waitBooked |-> FALSE, sentSeen |-> FALSE]
Init == /\ a = AInit /\ b = BInit /\ t = 0 /\ toB = {} /\ toA = {} /\ door = {}
        /\ revoked = FALSE /\ losses = 0 /\ waitAns = FALSE /\ answered = {} /\ obs = Obs0

Msgs(out, kinds) == {out[i] : i \in {j \in 1..Len(out) : out[j].k \in kinds}}
\* a row on the wire carries (for the property only) whether the store's
\* audience allowed it when A sent it
Tag(ms) == {IF m.k = "SendRow" THEN [m EXCEPT !.ids = Audience(m.id)] ELSE m : m \in ms}
Rowify(out) == [i \in 1..Len(out) |-> IF out[i].k = "SendRow" THEN out[i] @@ [ids |-> FALSE] ELSE out[i]]

\* a tick closes the instant: every message delivered or lost, the store's
\* answers given, the door's answers given
EnvTick == /\ t < H /\ toA = {} /\ toB = {} /\ door = {} /\ a.asked \subseteq answered
           /\ LET ra == AStep(a, [k |-> "Tick", now |-> t + 1])
                  rb == BStep(b, [k |-> "Tick", now |-> t + 1])
              IN /\ a' = ra.s /\ b' = rb.s
                 /\ toB' = toB \cup Tag(Msgs(Rowify(ra.out), {"SendAdvert", "SendRow"}))
                 /\ toA' = toA \cup Msgs(rb.out, {"SendWant"})
           /\ t' = t + 1
           /\ UNCHANGED <<door, revoked, losses, waitAns, answered, obs>>
\* A's store answers the audience question (and may revoke r1 at any time)
EnvAudience == \E r \in a.asked \ answered :
                 /\ a' = AStep(a, [k |-> "AudienceAnswered", now |-> t, id |-> r, may |-> Audience(r)]).s
                 /\ answered' = answered \cup {r}
                 /\ UNCHANGED <<b, t, toB, toA, door, revoked, losses, waitAns, obs>>
\* the store revokes B's audience for r1; its new answer is pushed to A (an
\* AudienceAnswered event follows before the next tick)
EnvRevoke == /\ ~revoked /\ revoked' = TRUE /\ answered' = answered \ {"r1"}
             /\ UNCHANGED <<a, b, t, toB, toA, door, losses, waitAns, obs>>
\* the wire delivers a message to A or to B, in any order, or loses it (at most MaxLoss)
EnvToA == \E m \in toA :
            /\ toA' = toA \ {m}
            /\ LET r == AStep(a, [k |-> "WantArrived", now |-> t, id |-> m.id]) IN
               /\ a' = r.s /\ toB' = toB \cup Tag(Msgs(Rowify(r.out), {"SendRow"}))
            /\ UNCHANGED <<b, t, door, revoked, losses, waitAns, answered, obs>>
EnvToB == \E m \in toB :
            /\ toB' = toB \ {m}
            /\ LET ev == IF m.k = "SendAdvert" THEN [k |-> "AdvertArrived", now |-> t, ids |-> m.ids]
                         ELSE [k |-> "RowArrived", now |-> t, id |-> m.id]
                   r  == BStep(b, ev)
               IN /\ b' = r.s
                  /\ toA' = toA \cup Msgs(r.out, {"SendWant"})
                  /\ door' = door \cup {o.id : o \in Msgs(r.out, {"HandToDoor"})}
                  /\ obs' = [obs EXCEPT !.sentSeen = obs.sentSeen \/ m.k = "SendRow",
                                        !.outside = obs.outside \/ (m.k = "SendRow" /\ ~m.ids)]
            /\ UNCHANGED <<a, t, revoked, losses, waitAns, answered>>
EnvLose == /\ losses < MaxLoss
           /\ \E m \in toA \cup toB : toA' = toA \ {m} /\ toB' = toB \ {m}
           /\ losses' = losses + 1
           /\ UNCHANGED <<a, b, t, door, revoked, waitAns, answered, obs>>
\* B's store door answers a row it was handed
EnvDoor == \E r \in door :
             LET o == DoorOutcome(r) IN
             /\ b' = BStep(b, [k |-> "DoorAnswered", now |-> t, id |-> r, outcome |-> o]).s
             /\ door' = door \ {r}
             /\ waitAns' = (waitAns \/ (r = "r1" /\ o = "waiting"))
             /\ obs' = [obs EXCEPT !.waitSeen = obs.waitSeen \/ o = "waiting",
                                   !.waitBooked = obs.waitBooked \/ (o = "waiting" /\ r \in b'.booked)]
             /\ UNCHANGED <<a, t, toB, toA, revoked, losses, answered>>

Next == EnvTick \/ EnvAudience \/ EnvRevoke \/ EnvToA \/ EnvToB \/ EnvLose \/ EnvDoor
Spec == Init /\ [][Next]_vars

TypeOK == t <= H
\* no row reaches B outside the audience A's store gave (at the time it arrives)
NoRowSentOutsideItsAudience == ~obs.outside
ReachRowSent       == ~obs.sentSeen
\* a Waiting answer is never booked as a refusal
NoRefusalBookedForAWait == ~obs.waitBooked
ReachWaiting       == ~obs.waitSeen
\* every waiting row is wanted again (it is waiting or wanted, never forgotten)
EveryWaitingIsRetried == \A r \in Rows : (waitAns /\ r = "r1" /\ r \notin b.have) =>
                           (r \in DOMAIN b.waiting \/ r \in DOMAIN b.wanted \/ r \in door
                            \/ \E m \in toB : m.k = "SendRow" /\ m.id = r)
\* converges: by the horizon, B holds r1 unless it was revoked
Converges == (t >= H /\ ~revoked) => "r1" \in b.have
=============================================================================
