------------------------------- MODULE Replication -------------------------------
(* Models src/mesh/replicate.rs (+ driver.rs) on s47/replicate at e445fd74
   (CIRISEdge-saf), with the lead's rulings of 2026-11-29 as the `spec`
   variant. Shape of FSD section 8.3: two cores, A (advertises and serves)
   and B (wants and receives), each a Step per variant; Env with one action
   per kind of event; every property paired with a reachability check
   (Reach*: expected to be VIOLATED).

   A advertises from its store's feed through a cursor, asking its store
   whether B may receive each item: Yes -> into a Have; No -> skipped
   silently; Waiting -> into a bounded retry set, asked again later. A serves
   a Want only after asking the audience AGAIN: Yes -> Row, else one Miss
   that never says why. B wants what it lacks, hands a wanted Row to its
   door untouched, drops an unwanted one. The door: Admitted | Held (kept) |
   Waiting (NOT kept: owed, wanted again with backoff, never booked) |
   Refused final (booked) | Refused retryable.

   Variants:
     "code"       the code: a want unanswered twice is dropped; a Miss and a
                  retryable refusal are given up after MaxRetries for the
                  session (and a given-up id is skipped by later Haves); a
                  fresh page is re-advertised once; the feed stops while the
                  retry set is full
     "giveupwait" the code, and Waiting given up after MaxRetries (wrong)
     "bookwait"   the code, and Waiting booked as a refusal (wrong)
     "applyany"   the code, and an unsolicited Row applied (wrong)
     "derive"     the code, and A serves from the audience as at the Have (wrong)
     "spec"       ruled: a timed-out want and a Miss are never given up (after
                  the fast retries they continue at the maximum backoff); only
                  a final Refused ends an id; the feed keeps advancing when the
                  retry set is full and records the earliest skipped cursor to
                  rescan from (bounded set + rewind cursor); re-advertise every
                  Readv; first wants are not held behind owed rows that wait
                  forever (owed rows count against MaxOwed only while due)

   Configurations (Cfg): "core" rows r1 (B may receive; A's store may narrow
   it), r2 (withheld), r3 (B's door refuses it, final); "stall" rows r4 (A's
   store answers Waiting, forever) then r5 (Yes), retry set of 1; "owed" rows
   r6 (B's door answers Waiting, forever) then r5, MaxOwed 1.              *)
EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS Variant, Cfg, Readv, Retry, MaxBack, MaxRetries, WaitTimes, MaxLoss, RetryCap, MaxOwed, H

Feed == CASE Cfg = "stall" -> <<"r4", "r5">> [] Cfg = "owed" -> <<"r6", "r5">> [] OTHER -> <<"r1", "r2", "r3">>
Rows == {Feed[i] : i \in 1..Len(Feed)}
Code == Variant /= "spec"

\* ---------------------------------------------------------------- A
AInit == [cursor |-> 1, retry |-> {}, rewind |-> 0, passAt |-> -1, readvDone |-> FALSE, advertised |-> {}]
AStep(s, e) ==
  CASE e.k = "FeedItem" ->          \* the store's audience answer for the item at the cursor
         LET r == Feed[s.cursor]
             full == Cardinality(s.retry) >= RetryCap
             s1 == [s EXCEPT !.cursor = s.cursor + 1]
         IN CASE e.ans = "yes" -> [s |-> [s1 EXCEPT !.advertised = s.advertised \cup {r}],
                                   out |-> <<[k |-> "Have", ids |-> {r}]>>]
              [] e.ans = "waiting" /\ ~full -> [s |-> [s1 EXCEPT !.retry = s.retry \cup {r}], out |-> <<>>]
              [] e.ans = "waiting" ->       \* spec only reaches here (code stops reading when full)
                   [s |-> [s1 EXCEPT !.rewind = IF s.rewind = 0 THEN s.cursor ELSE s.rewind], out |-> <<>>]
              [] OTHER -> [s |-> s1, out |-> <<>>]
    [] e.k = "RetryAnswer" ->        \* a waiting item asked again
         IF e.ans = "yes" THEN [s |-> [s EXCEPT !.retry = s.retry \ {e.id}, !.advertised = s.advertised \cup {e.id}],
                                out |-> <<[k |-> "Have", ids |-> {e.id}]>>]
         ELSE IF e.ans = "no" THEN [s |-> [s EXCEPT !.retry = s.retry \ {e.id}], out |-> <<>>]
         ELSE [s |-> s, out |-> <<>>]
    [] e.k = "Tick" ->
         LET done == s.cursor > Len(Feed)
             s0 == IF done /\ s.passAt < 0 THEN [s EXCEPT !.passAt = e.now] ELSE s
             due == done /\ s0.passAt >= 0 /\ e.now - s0.passAt >= Readv /\ (~Code \/ ~s0.readvDone)
             back == IF ~Code /\ s0.rewind > 0 THEN s0.rewind ELSE 1
         IN IF due THEN [s |-> [s0 EXCEPT !.cursor = back, !.rewind = 0, !.passAt = -1, !.readvDone = TRUE], out |-> <<>>]
            ELSE [s |-> s0, out |-> <<>>]
    [] e.k = "WantArrived" ->
         LET ok == IF Variant = "derive" THEN e.id \in s.advertised ELSE e.mayNow IN
         [s |-> s, out |-> IF ok THEN <<[k |-> "Row", id |-> e.id]>> ELSE <<[k |-> "Miss", id |-> e.id]>>]
    [] OTHER -> [s |-> s, out |-> <<>>]
AMayRead(s) == s.cursor <= Len(Feed) /\ (~Code \/ Cardinality(s.retry) < RetryCap)

\* ---------------------------------------------------------------- B
BInit == [have |-> {}, booked |-> {}, givenUp |-> {}, wanted |-> [r \in {} |-> [at |-> 0, att |-> 0, retried |-> FALSE]],
          owed |-> [r \in {} |-> [due |-> 0, att |-> 0]], retryW |-> [r \in {} |-> [due |-> 0, att |-> 0]],
          held |-> {}]                 \* first wants held back at MaxOwed
Known(s, r) == r \in s.have \/ r \in s.booked \/ r \in DOMAIN s.wanted \/ r \in DOMAIN s.owed
               \/ r \in DOMAIN s.retryW \/ r \in s.held \/ (r \in s.givenUp /\ Code)
Del(f, r) == [x \in DOMAIN f \ {r} |-> f[x]]
Put(f, r, v) == [x \in DOMAIN f \cup {r} |-> IF x = r THEN v ELSE f[x]]
Back(att) == IF att > 2 THEN MaxBack ELSE Retry * att
\* how many owed rows block a first want: all of them (code), only those due (spec)
OwedLoad(s, now) == IF Code THEN Cardinality(DOMAIN s.owed)
                    ELSE Cardinality({r \in DOMAIN s.owed : s.owed[r].due <= now})
Seq1(S) == [i \in 1..Cardinality(S) |-> (CHOOSE f \in [1..Cardinality(S) -> S] :
                                           \A a, b \in 1..Cardinality(S) : a /= b => f[a] /= f[b])[i]]
Wants(S) == [i \in 1..Cardinality(S) |-> [k |-> "Want", id |-> Seq1(S)[i]]]

GiveUpOrRetry(s, r, att, now) ==
  IF att > MaxRetries /\ Code THEN [s EXCEPT !.givenUp = s.givenUp \cup {r}]
  ELSE [s EXCEPT !.retryW = Put(s.retryW, r, [due |-> now + (IF att > MaxRetries THEN MaxBack ELSE Retry), att |-> att])]

BStep(s, e) ==
  CASE e.k = "HaveArrived" ->
         LET need == {r \in e.ids : ~Known(s, r)}
             room == Cardinality(DOMAIN s.wanted) + OwedLoad(s, e.now) < MaxOwed
             go   == IF room THEN need ELSE {}
         IN [s |-> [s EXCEPT !.wanted = [x \in DOMAIN s.wanted \cup go |->
                                           IF x \in go THEN [at |-> e.now, att |-> 0, retried |-> FALSE] ELSE s.wanted[x]],
                             !.held = s.held \cup (need \ go)],
             out |-> Wants(go)]
    [] e.k = "RowArrived" ->
         IF e.id \in DOMAIN s.wanted \/ Variant = "applyany"
         THEN [s |-> s, out |-> <<[k |-> "Apply", id |-> e.id]>>]
         ELSE [s |-> s, out |-> <<[k |-> "Count", name |-> "mesh_row_unsolicited"]>>]
    [] e.k = "MissArrived" ->
         IF e.id \notin DOMAIN s.wanted THEN [s |-> s, out |-> <<>>]
         ELSE [s |-> GiveUpOrRetry([s EXCEPT !.wanted = Del(s.wanted, e.id)], e.id, s.wanted[e.id].att + 1, e.now),
               out |-> <<>>]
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
              [] OTHER -> [s |-> GiveUpOrRetry(s0, r, att + 1, e.now), out |-> <<>>]   \* retryable
    [] e.k = "Tick" ->
         LET dueO == {r \in DOMAIN s.owed : s.owed[r].due <= e.now}
             dueR == {r \in DOMAIN s.retryW : s.retryW[r].due <= e.now}
             late == {r \in DOMAIN s.wanted : e.now - s.wanted[r].at > Retry}
             drop == IF Code THEN {r \in late : s.wanted[r].retried} ELSE {}
             again == late \ drop
             room == Cardinality(DOMAIN s.wanted) + OwedLoad(s, e.now) < MaxOwed
             rel  == IF room /\ s.held /= {} THEN {CHOOSE x \in s.held : TRUE} ELSE {}
             fresh == dueO \cup dueR \cup rel
             w1 == [x \in (DOMAIN s.wanted \ drop) \cup fresh |->
                      CASE x \in again -> [s.wanted[x] EXCEPT !.at = e.now, !.retried = TRUE]
                        [] x \in dueO  -> [at |-> e.now, att |-> s.owed[x].att, retried |-> FALSE]
                        [] x \in dueR  -> [at |-> e.now, att |-> s.retryW[x].att, retried |-> FALSE]
                        [] x \in rel   -> [at |-> e.now, att |-> 0, retried |-> FALSE]
                        [] OTHER -> s.wanted[x]]
         IN [s |-> [s EXCEPT !.wanted = w1, !.held = s.held \ rel,
                             !.owed = [x \in DOMAIN s.owed \ dueO |-> s.owed[x]],
                             !.retryW = [x \in DOMAIN s.retryW \ dueR |-> s.retryW[x]]],
             out |-> Wants(again \cup fresh)]
    [] e.k = "LinkDown" -> [s |-> [s EXCEPT !.wanted = [x \in {} |-> s.wanted[x]]], out |-> <<>>]
    [] OTHER -> [s |-> s, out |-> <<>>]

\* ================================================================ the world
VARIABLES a, b, t, toA, toB, applying, narrowed, waitsLeft, losses, up, downAt, obs
vars == <<a, b, t, toA, toB, applying, narrowed, waitsLeft, losses, up, downAt, obs>>

Aud(r) == CASE r = "r1" -> IF narrowed THEN "no" ELSE "yes" [] r = "r2" -> "no"
            [] r = "r4" -> "waiting" [] OTHER -> "yes"
May(r) == Aud(r) = "yes"
Outcome(r) == CASE r = "r3" -> "refused_final" [] r = "r6" -> "waiting"
                [] r = "r1" /\ waitsLeft > 0 -> "waiting" [] OTHER -> "admitted"

Obs0 == [outside |-> FALSE, sent |-> FALSE, waitSeen |-> FALSE, waitBooked |-> FALSE, waitDropped |-> FALSE,
         unsolApplied |-> FALSE, unsolSeen |-> FALSE, narrowSeen |-> FALSE, downSeen |-> FALSE, fullSeen |-> FALSE]
Init == /\ a = AInit /\ b = BInit /\ t = 0 /\ toA = {} /\ toB = {} /\ applying = {}
        /\ narrowed = FALSE /\ waitsLeft = WaitTimes /\ losses = 0 /\ up = TRUE /\ downAt = -1 /\ obs = Obs0

Frames(out, ks) == {out[i] : i \in {j \in 1..Len(out) : out[j].k \in ks}}

\* a tick closes the instant: the wire drained (delivered or lost), the doors answered
\* (fair link: a link that went down is up again within 2 ticks)
EnvTick == /\ t < H /\ toA = {} /\ toB = {} /\ applying = {} /\ ~(up /\ AMayRead(a))
           /\ (up \/ t < downAt + 2)
           /\ LET ra == AStep(a, [k |-> "Tick", now |-> t + 1])
                  rb == BStep(b, [k |-> "Tick", now |-> t + 1])
              IN /\ a' = ra.s /\ b' = rb.s
                 /\ toA' = IF up THEN Frames(rb.out, {"Want"}) ELSE {}
           /\ t' = t + 1 /\ UNCHANGED <<toB, applying, narrowed, waitsLeft, losses, up, obs, downAt>>
\* A reads the next feed item (with its store's audience answer)
EnvFeed == /\ up /\ AMayRead(a)
           /\ LET r == AStep(a, [k |-> "FeedItem", ans |-> Aud(Feed[a.cursor])]) IN
              /\ a' = r.s /\ toB' = toB \cup Frames(r.out, {"Have"})
              /\ obs' = [obs EXCEPT !.fullSeen = obs.fullSeen \/ (Aud(Feed[a.cursor]) = "waiting"
                                                                 /\ Cardinality(a.retry) >= RetryCap)]
           /\ UNCHANGED <<b, t, toA, applying, narrowed, waitsLeft, losses, up, downAt>>
\* A asks again about a waiting item
EnvRetryAsk == \E r \in a.retry :
                 /\ up /\ Aud(r) /= "waiting"
                 /\ LET x == AStep(a, [k |-> "RetryAnswer", id |-> r, ans |-> Aud(r)]) IN
                    /\ a' = x.s /\ toB' = toB \cup Frames(x.out, {"Have"})
                 /\ UNCHANGED <<b, t, toA, applying, narrowed, waitsLeft, losses, up, obs, downAt>>
EnvNarrow == /\ Cfg = "core" /\ ~narrowed /\ narrowed' = TRUE /\ obs' = [obs EXCEPT !.narrowSeen = TRUE]
             /\ UNCHANGED <<a, b, t, toA, toB, applying, waitsLeft, losses, up, downAt>>
EnvToA == \E m \in toA :
            /\ toA' = toA \ {m}
            /\ LET r == AStep(a, [k |-> "WantArrived", now |-> t, id |-> m.id, mayNow |-> May(m.id)]) IN
               /\ a' = r.s
               /\ toB' = toB \cup Frames(r.out, {"Row", "Miss"})
               /\ obs' = [obs EXCEPT !.outside = obs.outside \/ (\E i \in 1..Len(r.out) : r.out[i].k = "Row" /\ ~May(m.id)),
                                     !.sent = obs.sent \/ (\E i \in 1..Len(r.out) : r.out[i].k = "Row")]
            /\ UNCHANGED <<b, t, applying, narrowed, waitsLeft, losses, up, downAt>>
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
            /\ UNCHANGED <<a, t, narrowed, waitsLeft, losses, up, downAt>>
EnvUnsolicited == /\ Cfg = "core" /\ ~obs.unsolSeen /\ up
                  /\ toB' = toB \cup {[k |-> "Row", id |-> "r2"]}
                  /\ UNCHANGED <<a, b, t, toA, applying, narrowed, waitsLeft, losses, up, obs, downAt>>
EnvLose == /\ losses < MaxLoss
           /\ \E m \in toA \cup toB : /\ toA' = toA \ {m} /\ toB' = toB \ {m}
           /\ losses' = losses + 1
           /\ UNCHANGED <<a, b, t, applying, narrowed, waitsLeft, up, obs, downAt>>
EnvDoor == \E r \in applying :
             LET o == Outcome(r) IN
             /\ b' = BStep(b, [k |-> "Applied", now |-> t, id |-> r, outcome |-> o]).s
             /\ applying' = applying \ {r}
             /\ waitsLeft' = IF o = "waiting" /\ r = "r1" THEN waitsLeft - 1 ELSE waitsLeft
             /\ obs' = [obs EXCEPT !.waitSeen = obs.waitSeen \/ o = "waiting",
                                   !.waitBooked = obs.waitBooked \/ (o = "waiting" /\ r \in b'.booked),
                                   !.waitDropped = obs.waitDropped \/ (o = "waiting" /\ r \in b'.givenUp)]
             /\ UNCHANGED <<a, t, toA, toB, narrowed, losses, up, downAt>>
EnvLinkDown == /\ up /\ ~obs.downSeen /\ Cfg = "core" /\ t <= 4
               /\ up' = FALSE /\ toA' = {} /\ toB' = {} /\ downAt' = t
               /\ b' = BStep(b, [k |-> "LinkDown", now |-> t]).s
               /\ obs' = [obs EXCEPT !.downSeen = TRUE]
               /\ UNCHANGED <<a, t, applying, narrowed, waitsLeft, losses>>
EnvLinkUp == /\ ~up /\ up' = TRUE
             \* a new link: the cursor is rewound to re-advertise (LinkDown keeps the session)
             /\ a' = [a EXCEPT !.cursor = 1, !.passAt = -1]
             /\ UNCHANGED <<b, t, toA, toB, applying, narrowed, waitsLeft, losses, obs, downAt>>

Next == EnvTick \/ EnvFeed \/ EnvRetryAsk \/ EnvNarrow \/ EnvToA \/ EnvToB \/ EnvUnsolicited \/ EnvLose
        \/ EnvDoor \/ EnvLinkDown \/ EnvLinkUp
Spec == Init /\ [][Next]_vars

TypeOK == t <= H
NoRowSentOutsideItsAudience == ~obs.outside
ReachRowSent    == ~obs.sent
ReachNarrowed   == ~obs.narrowSeen
NoRefusalBookedForAWait == ~obs.waitBooked
EveryWaitingIsRetried   == ~obs.waitDropped
ReachWaiting    == ~obs.waitSeen
\* outside the accord window (#1039). This model has no window: every unasked Row
\* here is outside it. The window itself (unasked accord Row and Object frames
\* applied from link keying to the peer's first Have/Want/Miss, bounded) is
\* AccordWindow.tla: NoUnsolicitedApplyOutsideWindow, WindowBounded,
\* AccordReachesAStranger, WindowClosesOnce.
NoUnsolicitedApply == ~obs.unsolApplied
ReachUnsolicited   == ~obs.unsolSeen
ReachLinkDown   == ~obs.downSeen
\* (ruled) under fair (bounded) loss, every row A advertised and still may send
\* has arrived at B (admitted or held) or been refused by B's door, by the horizon
EveryAdvertisedRowEventuallyArrivesOrIsRefused ==
  (t >= H /\ up) => \A r \in a.advertised : (May(r) /\ Outcome(r) /= "waiting") => (r \in b.have \/ r \in b.booked)
\* horizon-safe form: at the bound no advertised row is abandoned -- it arrived, was
\* refused, or its want is still alive (wanted, owed or in the retry set) and not given up
Live(r) == r \in DOMAIN b.wanted \/ r \in DOMAIN b.owed \/ r \in DOMAIN b.retryW \/ r \in applying
NoAdvertisedRowAbandoned ==
  (t >= H /\ up) => \A r \in a.advertised : (May(r) /\ Outcome(r) /= "waiting") =>
      (r \in b.have \/ r \in b.booked \/ (Live(r) /\ r \notin b.givenUp))
\* the advertise side never stalls: every item past a forever-waiting one is advertised
AdvertisingNeverStalls == (t >= H /\ Cfg = "stall") => "r5" \in a.advertised
ReachRetrySetFull == ~obs.fullSeen
\* back-pressure cannot starve a first want behind rows that wait forever
FirstWantsNotStarved == (t >= H /\ Cfg = "owed") => ("r5" \in b.have \/ "r5" \in DOMAIN b.wanted \/ "r5" \in applying)
=============================================================================
