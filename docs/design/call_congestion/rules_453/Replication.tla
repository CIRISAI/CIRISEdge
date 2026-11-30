------------------------------- MODULE Replication -------------------------------
(* Models src/mesh/replicate.rs on s47/replicate at e445fd74 (CIRISEdge-saf):
   the replication exchange on the clean wire, in the shape of FSD section
   8.3: two cores, A (serves) and B (wants), each a Step per variant; Env with
   one action per kind of event (the wire with loss and reordering, the two
   stores, the link); properties each paired with a reachability check
   (Reach*: expected to be VIOLATED).

   The exchange (replicate.rs module docs, rules 1-6):
     A advertises ids B may receive (asked of A's store; Waiting is retried,
     never a No); B wants what it lacks; A serves a Want only after asking
     the audience AGAIN at serve time: Yes and found -> Row, anything else ->
     one Miss that never says why; B hands a wanted Row to its store's door
     untouched; an unwanted Row is dropped (counted). The door's FOUR answers:
       Admitted      in
       Held          kept; the store admits it itself later (nothing booked)
       Waiting       NOT kept: owed, wanted again with backoff, NO CAP, never booked
       Refused(r)    retryable -> wanted again after backoff up to MaxRetries,
                     then given up for the session; final -> booked
     A Miss: wanted again after the hint, up to MaxRetries, then given up.
     A Want with no answer: sent once more, then dropped from the session.
     A re-advertises a fresh page once after Readv; LinkDown keeps the cursor
     (rewinds it to the oldest page not re-advertised) and B's owed set.

   Variants:
     "code"      as above (re-advertise once; a twice-unanswered Want is
                 dropped; a given-up id is skipped by later Haves)
     "giveupwait" Waiting given up after MaxRetries (the wrong rule)
     "bookwait"  Waiting booked as a refusal (the wrong rule)
     "applyany"  an unsolicited Row is applied (the wrong rule)
     "derive"    A serves from the audience as it was at Have time (no
                 second ask at serve time) (the wrong rule)
     "spec"      the code, plus: A re-advertises every Readv while B may
                 lack the row (not once), and a given-up id is forgotten when
                 it is advertised again
   Rows: "r1" (B may receive it; A's store may narrow it at any time), "r2"
   (withheld from B), "r3" (B's door refuses it, final). B's door answers
   Waiting for r1 the first WaitTimes times.                                *)
EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS Variant, Readv, Retry, MaxRetries, WaitTimes, MaxLoss, H

Rows == {"r1", "r2", "r3"}

\* ---------------------------------------------------------------- A: serve + advertise
AInit == [advAt |-> -1, readvDone |-> FALSE, haveMay |-> [r \in Rows |-> FALSE], serving |-> {}]

AStep(s, e) ==
  CASE e.k = "LinkUp" -> [s |-> [s EXCEPT !.advAt = -1], out |-> <<>>]
    [] e.k = "Advertise" ->       \* the feed page, with the store's audience answers
         LET ids == {r \in Rows : e.may[r]} IN
         [s |-> [s EXCEPT !.advAt = e.now, !.haveMay = e.may, !.readvDone = FALSE],
          out |-> IF ids /= {} THEN <<[k |-> "Have", ids |-> ids]>> ELSE <<>>]
    [] e.k = "Tick" ->
         LET due == s.advAt >= 0 /\ e.now - s.advAt >= Readv /\ (Variant = "spec" \/ ~s.readvDone)
             ids == {r \in Rows : s.haveMay[r]}
         IN IF due /\ ids /= {}
            THEN [s |-> [s EXCEPT !.readvDone = TRUE, !.advAt = e.now], out |-> <<[k |-> "Have", ids |-> ids]>>]
            ELSE [s |-> s, out |-> <<>>]
    [] e.k = "WantArrived" ->
         \* the audience at serve time (code) or as at the Have (derive)
         LET ok == IF Variant = "derive" THEN s.haveMay[e.id] ELSE e.mayNow IN
         [s |-> s, out |-> IF ok THEN <<[k |-> "Row", id |-> e.id]>> ELSE <<[k |-> "Miss", id |-> e.id]>>]
    [] OTHER -> [s |-> s, out |-> <<>>]

\* ---------------------------------------------------------------- B: want + receive
BInit == [have |-> {}, booked |-> {}, givenUp |-> {}, wanted |-> [r \in {} |-> [at |-> 0, att |-> 0, retried |-> FALSE]],
          owed |-> [r \in {} |-> [due |-> 0, att |-> 0]], retryW |-> [r \in {} |-> [due |-> 0, att |-> 0]]]

Known(s, r) == r \in s.have \/ r \in s.booked \/ r \in DOMAIN s.wanted \/ r \in DOMAIN s.owed
               \/ r \in DOMAIN s.retryW \/ (r \in s.givenUp /\ Variant /= "spec")
Del(f, r) == [x \in DOMAIN f \ {r} |-> f[x]]
Put(f, r, v) == [x \in DOMAIN f \cup {r} |-> IF x = r THEN v ELSE f[x]]
Back(att) == Retry * (IF att > 2 THEN 4 ELSE att)        \* backoff, capped

BStep(s, e) ==
  CASE e.k = "HaveArrived" ->
         LET need == {r \in e.ids : ~Known(s, r)} IN
         [s |-> [s EXCEPT !.wanted = [x \in DOMAIN s.wanted \cup need |->
                                        IF x \in need THEN [at |-> e.now, att |-> 0, retried |-> FALSE] ELSE s.wanted[x]],
                          !.givenUp = s.givenUp \ need],
          out |-> [i \in 1..Cardinality(need) |-> [k |-> "Want", id |-> (CHOOSE f \in [1..Cardinality(need) -> need] :
                                                     \A a, b \in 1..Cardinality(need) : a /= b => f[a] /= f[b])[i]]]]
    [] e.k = "RowArrived" ->
         IF e.id \in DOMAIN s.wanted \/ Variant = "applyany"
         THEN [s |-> s, out |-> <<[k |-> "Apply", id |-> e.id]>>]
         ELSE [s |-> s, out |-> <<[k |-> "Count", name |-> "mesh_row_unsolicited"]>>]
    [] e.k = "MissArrived" ->
         IF e.id \notin DOMAIN s.wanted THEN [s |-> s, out |-> <<>>]
         ELSE LET att == s.wanted[e.id].att + 1 IN
              IF att > MaxRetries
              THEN [s |-> [s EXCEPT !.wanted = Del(s.wanted, e.id), !.givenUp = s.givenUp \cup {e.id}], out |-> <<>>]
              ELSE [s |-> [s EXCEPT !.wanted = Del(s.wanted, e.id),
                                    !.retryW = Put(s.retryW, e.id, [due |-> e.now + Retry, att |-> att])], out |-> <<>>]
    [] e.k = "Applied" ->
         LET r == e.id
             att == IF r \in DOMAIN s.wanted THEN s.wanted[r].att ELSE 0
             s0 == [s EXCEPT !.wanted = Del(s.wanted, r)]
         IN CASE e.outcome \in {"admitted", "held"} -> [s |-> [s0 EXCEPT !.have = s.have \cup {r}], out |-> <<>>]
              [] e.outcome = "waiting" /\ Variant = "bookwait" ->
                   [s |-> [s0 EXCEPT !.booked = s.booked \cup {r}], out |-> <<[k |-> "Book", id |-> r]>>]
              [] e.outcome = "waiting" /\ Variant = "giveupwait" /\ att + 1 > MaxRetries ->
                   [s |-> [s0 EXCEPT !.givenUp = s.givenUp \cup {r}], out |-> <<>>]
              [] e.outcome = "waiting" ->
                   [s |-> [s0 EXCEPT !.owed = Put(s.owed, r, [due |-> e.now + Back(att + 1), att |-> att + 1])], out |-> <<>>]
              [] e.outcome = "refused_final" -> [s |-> [s0 EXCEPT !.booked = s.booked \cup {r}], out |-> <<[k |-> "Book", id |-> r]>>]
              [] OTHER -> [s |-> s0, out |-> <<>>]
    [] e.k = "Tick" ->
         LET dueO == {r \in DOMAIN s.owed : s.owed[r].due <= e.now}
             dueR == {r \in DOMAIN s.retryW : s.retryW[r].due <= e.now}
             late == {r \in DOMAIN s.wanted : e.now - s.wanted[r].at > Retry}
             drop == {r \in late : s.wanted[r].retried}
             again == late \ drop
             fresh == dueO \cup dueR
             w1 == [x \in (DOMAIN s.wanted \ drop) \cup fresh |->
                      CASE x \in again -> [s.wanted[x] EXCEPT !.at = e.now, !.retried = TRUE]
                        [] x \in dueO  -> [at |-> e.now, att |-> s.owed[x].att, retried |-> FALSE]
                        [] x \in dueR  -> [at |-> e.now, att |-> s.retryW[x].att, retried |-> FALSE]
                        [] OTHER -> s.wanted[x]]
             send == again \cup fresh
         IN [s |-> [s EXCEPT !.wanted = w1,
                             !.owed = [x \in DOMAIN s.owed \ dueO |-> s.owed[x]],
                             !.retryW = [x \in DOMAIN s.retryW \ dueR |-> s.retryW[x]]],
             out |-> [i \in 1..Cardinality(send) |-> [k |-> "Want", id |-> (CHOOSE f \in [1..Cardinality(send) -> send] :
                                                       \A a, b \in 1..Cardinality(send) : a /= b => f[a] /= f[b])[i]]]]
    [] e.k = "LinkDown" -> [s |-> [s EXCEPT !.wanted = [x \in {} |-> s.wanted[x]]], out |-> <<>>]
    [] OTHER -> [s |-> s, out |-> <<>>]

\* ================================================================ the world
VARIABLES a, b, t, toA, toB, applying, narrowed, waitsLeft, losses, up, obs
vars == <<a, b, t, toA, toB, applying, narrowed, waitsLeft, losses, up, obs>>

May(r) == (r = "r1" /\ ~narrowed) \/ r = "r3"
Outcome(r) == CASE r = "r3" -> "refused_final" [] waitsLeft > 0 -> "waiting" [] OTHER -> "admitted"

Obs0 == [outside |-> FALSE, sent |-> FALSE, waitSeen |-> FALSE, waitBooked |-> FALSE, waitDropped |-> FALSE,
         unsolApplied |-> FALSE, unsolSeen |-> FALSE, lost |-> 0, narrowSeen |-> FALSE, downSeen |-> FALSE]
Init == /\ a = AInit /\ b = BInit /\ t = 0 /\ toA = {} /\ toB = {} /\ applying = {}
        /\ narrowed = FALSE /\ waitsLeft = WaitTimes /\ losses = 0 /\ up = TRUE /\ obs = Obs0

Frames(out, ks) == {out[i] : i \in {j \in 1..Len(out) : out[j].k \in ks}}

\* a tick closes the instant: messages delivered or lost, the door answered
EnvTick == /\ t < H /\ toA = {} /\ toB = {} /\ applying = {}
           /\ LET ra == AStep(a, [k |-> "Tick", now |-> t + 1])
                  rb == BStep(b, [k |-> "Tick", now |-> t + 1])
              IN /\ a' = ra.s /\ b' = rb.s
                 /\ toB' = IF up THEN Frames(ra.out, {"Have"}) ELSE {}
                 /\ toA' = IF up THEN Frames(rb.out, {"Want"}) ELSE {}
           /\ t' = t + 1 /\ UNCHANGED <<applying, narrowed, waitsLeft, losses, up, obs>>
\* A's feed page with its store's audience answers (at link up, and when the store changes)
EnvAdvertise == /\ up /\ a.advAt < 0
                /\ LET r == AStep(a, [k |-> "Advertise", now |-> t, may |-> [x \in Rows |-> May(x)]]) IN
                   /\ a' = r.s /\ toB' = toB \cup Frames(r.out, {"Have"})
                /\ UNCHANGED <<b, t, toA, applying, narrowed, waitsLeft, losses, up, obs>>
\* A's store narrows r1's audience (between a Have and a Want, or any time)
EnvNarrow == /\ ~narrowed /\ narrowed' = TRUE /\ obs' = [obs EXCEPT !.narrowSeen = TRUE]
             /\ UNCHANGED <<a, b, t, toA, toB, applying, waitsLeft, losses, up>>
EnvToA == \E m \in toA :
            /\ toA' = toA \ {m}
            /\ LET r == AStep(a, [k |-> "WantArrived", now |-> t, id |-> m.id, mayNow |-> May(m.id)]) IN
               /\ a' = r.s
               /\ toB' = toB \cup Frames(r.out, {"Row", "Miss"})
               /\ obs' = [obs EXCEPT !.outside = obs.outside \/ (\E i \in 1..Len(r.out) : r.out[i].k = "Row" /\ ~May(m.id)),
                                     !.sent = obs.sent \/ (\E i \in 1..Len(r.out) : r.out[i].k = "Row")]
            /\ UNCHANGED <<b, t, applying, narrowed, waitsLeft, losses, up>>
EnvToB == \E m \in toB :
            /\ toB' = toB \ {m}
            /\ LET ev == CASE m.k = "Have" -> [k |-> "HaveArrived", now |-> t, ids |-> m.ids]
                           [] m.k = "Row"  -> [k |-> "RowArrived", now |-> t, id |-> m.id]
                           [] OTHER        -> [k |-> "MissArrived", now |-> t, id |-> m.id]
                   r  == BStep(b, ev)
               IN /\ b' = r.s
                  /\ toA' = toA \cup Frames(r.out, {"Want"})
                  /\ applying' = applying \cup {o.id : o \in Frames(r.out, {"Apply"})}
                  /\ obs' = [obs EXCEPT !.unsolSeen = obs.unsolSeen \/ (m.k = "Row" /\ m.id \notin DOMAIN b.wanted),
                                        !.unsolApplied = obs.unsolApplied \/ (m.k = "Row" /\ m.id \notin DOMAIN b.wanted
                                                                             /\ Frames(r.out, {"Apply"}) /= {})]
            /\ UNCHANGED <<a, t, narrowed, waitsLeft, losses, up>>
\* an unsolicited Row arrives (a peer sends a row B never wanted)
EnvUnsolicited == /\ ~obs.unsolSeen /\ up
                  /\ toB' = toB \cup {[k |-> "Row", id |-> "r2"]}
                  /\ UNCHANGED <<a, b, t, toA, applying, narrowed, waitsLeft, losses, up, obs>>
EnvLose == /\ losses < MaxLoss
           /\ \E m \in toA \cup toB : /\ toA' = toA \ {m} /\ toB' = toB \ {m}
           /\ losses' = losses + 1
           /\ UNCHANGED <<a, b, t, applying, narrowed, waitsLeft, up, obs>>
\* B's store door answers
EnvDoor == \E r \in applying :
             LET o == Outcome(r) IN
             /\ b' = BStep(b, [k |-> "Applied", now |-> t, id |-> r, outcome |-> o]).s
             /\ applying' = applying \ {r}
             /\ waitsLeft' = IF o = "waiting" THEN waitsLeft - 1 ELSE waitsLeft
             /\ obs' = [obs EXCEPT !.waitSeen = obs.waitSeen \/ o = "waiting",
                                   !.waitBooked = obs.waitBooked \/ (o = "waiting" /\ r \in b'.booked),
                                   !.waitDropped = obs.waitDropped \/ (o = "waiting" /\ r \in b'.givenUp)]
             /\ UNCHANGED <<a, t, toA, toB, narrowed, losses, up>>
\* the link goes down (what is on the wire is gone) and comes back
EnvLinkDown == /\ up /\ ~obs.downSeen
               /\ up' = FALSE /\ toA' = {} /\ toB' = {}
               /\ b' = BStep(b, [k |-> "LinkDown", now |-> t]).s
               /\ obs' = [obs EXCEPT !.downSeen = TRUE]
               /\ UNCHANGED <<a, t, applying, narrowed, waitsLeft, losses>>
EnvLinkUp == /\ ~up /\ up' = TRUE
             /\ a' = AStep(a, [k |-> "LinkUp", now |-> t]).s
             /\ UNCHANGED <<b, t, toA, toB, applying, narrowed, waitsLeft, losses, obs>>

Next == EnvTick \/ EnvAdvertise \/ EnvNarrow \/ EnvToA \/ EnvToB \/ EnvUnsolicited \/ EnvLose \/ EnvDoor
        \/ EnvLinkDown \/ EnvLinkUp
Spec == Init /\ [][Next]_vars

TypeOK == t <= H
\* no Row leaves A outside the audience its store gives at SERVE time
NoRowSentOutsideItsAudience == ~obs.outside
ReachRowSent    == ~obs.sent
ReachNarrowed   == ~obs.narrowSeen
\* Waiting is never booked as a refusal, and never given up
NoRefusalBookedForAWait == ~obs.waitBooked
EveryWaitingIsRetried   == ~obs.waitDropped /\
     \A r \in Rows : (obs.waitSeen /\ r = "r1" /\ r \notin b.have /\ ~narrowed) =>
        (r \in DOMAIN b.owed \/ r \in DOMAIN b.wanted \/ r \in applying)
ReachWaiting    == ~obs.waitSeen
\* an unsolicited Row is never applied
NoUnsolicitedApply == ~obs.unsolApplied
ReachUnsolicited   == ~obs.unsolSeen
\* converges: by the horizon B holds r1, unless its audience narrowed
Converges == (t >= H /\ ~narrowed /\ up) => "r1" \in b.have
ReachLinkDown   == ~obs.downSeen
=============================================================================
