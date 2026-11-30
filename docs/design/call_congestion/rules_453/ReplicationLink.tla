--------------------------- MODULE ReplicationLink ---------------------------
(* Replication.tla, the advertise side under link death and link switch.
   (The A core of Replication.tla abstracts the cursor as a feed position with
   a one-shot readvertise; this module adds the state the field fault lives
   in: the un-repeated page mark `unrefreshed`, the growing pass interval, and
   the link events the driver may or may not feed. B here only learns what a
   Have delivered on a live link tells it; wants, owed and the door are
   Replication.tla's and unchanged.)

   Code: s47/replicate src/mesh/replicate.rs, the fix at 319efe32.
     advertise a page: cursor moves past it; a page past the high water marks
       `unrefreshed` = (when it went out, the oldest such page)
     rewind(before): cursor back to `before`; clears `unrefreshed` when
       before <= its page
     LinkDown: link_up off; rewind to `unrefreshed` if any
     LinkUp:   link_up on; pass interval back to its base, due one base away;
               (319efe32) rewind to `unrefreshed` if any
     Tick (link_up only):
       (319efe32) a fresh page is repeated once, `readvertise_ms` after it
         went out, whatever the pass interval has grown to
       pass: once due, rewind to the first page, the interval doubles (capped)
   Variant: "old" (before 319efe32) | "fixed" (319efe32)
   Switch:  how the session moves to a new link after its link dies:
     "both"   LinkDown when it dies, LinkUp on the new link
     "uponly" LinkUp on the new link only
     "silent" neither: the session runs on, its sends go on the new link
   Time is relative (countdowns) so the state space is finite and liveness
   can be checked under fairness. R = readvertise_ms in ticks; the interval
   doubles R, 2R, 4R (= readvertise_max_ms here).                          *)
EXTENDS Integers, FiniteSets

CONSTANTS Variant, Switch, N, R, MaxDeaths, Bound

Pages == 1..N
IMax == 4 * R
NoUnref == [has |-> FALSE, age |-> 0, before |-> 0]

\* ---------------------------------------------------------------- A's core
A0 == [cur |-> 1, hw |-> 0, unref |-> NoUnref, started |-> FALSE, ival |-> R, dueIn |-> R, up |-> TRUE]

Rewind(s, before) ==
  [s EXCEPT !.cur = IF before < s.cur THEN before ELSE s.cur,
            !.unref = IF s.unref.has /\ before <= s.unref.before THEN NoUnref ELSE s.unref]

\* send the page at the cursor
Adv(s) ==
  LET p == s.cur
      fresh == p > s.hw
  IN [s EXCEPT !.cur = p + 1, !.hw = IF fresh THEN p ELSE s.hw,
               !.unref = IF ~fresh THEN s.unref
                         ELSE IF s.unref.has THEN [s.unref EXCEPT !.before = IF p < @ THEN p ELSE @]
                         ELSE [has |-> TRUE, age |-> 0, before |-> p],
               !.started = TRUE,
               !.dueIn = IF s.started THEN s.dueIn ELSE R]

Tick(s) ==
  IF ~s.up THEN [s EXCEPT !.unref.age = IF s.unref.has /\ @ < R THEN @ + 1 ELSE @]
  ELSE
  LET s1 == [s EXCEPT !.unref.age = IF s.unref.has /\ @ < R THEN @ + 1 ELSE @,
                      !.dueIn = IF s.started /\ @ > 0 THEN @ - 1 ELSE @]
      \* 319efe32: the fresh page's one early repeat
      s2 == IF Variant = "fixed" /\ s1.unref.has /\ s1.unref.age >= R THEN Rewind(s1, s1.unref.before) ELSE s1
      \* the pass
      s3 == IF s2.started /\ s2.dueIn = 0
            THEN [Rewind(s2, 1) EXCEPT !.ival = IF 2 * s2.ival > IMax THEN IMax ELSE 2 * s2.ival,
                                       !.dueIn = IF 2 * s2.ival > IMax THEN IMax ELSE 2 * s2.ival]
            ELSE s2
  IN s3

LinkDown(s) == LET s1 == [s EXCEPT !.up = FALSE] IN
               IF s1.unref.has THEN Rewind(s1, s1.unref.before) ELSE s1
LinkUp(s) == LET s1 == [s EXCEPT !.up = TRUE, !.ival = R, !.dueIn = R] IN
             IF Variant = "fixed" /\ s1.unref.has THEN Rewind(s1, s1.unref.before) ELSE s1

\* ================================================================ the world
VARIABLES a, fed, alive, onLink, learned, deaths, waitFresh, waitAny, lostFresh, obs
vars == <<a, fed, alive, onLink, learned, deaths, waitFresh, waitAny, lostFresh, obs>>

Init == /\ a = A0 /\ fed = 0 /\ alive = TRUE /\ onLink = {} /\ learned = {} /\ deaths = 0
        /\ waitFresh = 0 /\ waitAny = 0 /\ lostFresh = {}
        /\ obs = [died |-> FALSE, freshLate |-> FALSE, anyLate |-> FALSE, maxFresh |-> 0, maxAny |-> 0]

Advertised == {p \in Pages : p <= a.hw}
\* rows lost: advertised, not learned, no copy in flight on a live link
Lost == {p \in Advertised : p \notin learned /\ ~(alive /\ p \in onLink)}

\* the store's feed grows a page at a time
EnvFeed == /\ fed < N /\ fed' = fed + 1
           /\ UNCHANGED <<a, alive, onLink, learned, deaths, waitFresh, waitAny, lostFresh, obs>>

EnvAdvertise == /\ a.up /\ a.cur <= fed
                /\ a' = Adv(a)
                \* a send on a dead link is lost at once
                /\ onLink' = IF alive THEN onLink \cup {a.cur} ELSE onLink
                /\ lostFresh' = IF alive THEN lostFresh \ {a.cur}
                                ELSE IF a.cur > a.hw THEN lostFresh \cup {a.cur} ELSE lostFresh
                /\ UNCHANGED <<fed, alive, learned, deaths, waitFresh, waitAny, obs>>

EnvDeliver == /\ alive /\ onLink /= {}
              /\ \E p \in onLink : learned' = learned \cup {p} /\ onLink' = onLink \ {p}
              /\ UNCHANGED <<a, fed, alive, deaths, waitFresh, waitAny, lostFresh, obs>>

\* the link dies after a Have and before any answer: frames in flight are lost
EnvDie == /\ alive /\ deaths < MaxDeaths
          /\ alive' = FALSE /\ onLink' = {} /\ deaths' = deaths + 1
          \* fresh pages whose only copy went into this link
          /\ lostFresh' = lostFresh \cup {p \in onLink : p \notin learned /\ a.unref.has /\ p >= a.unref.before}
          /\ a' = IF Switch = "both" THEN LinkDown(a) ELSE a
          /\ obs' = [obs EXCEPT !.died = TRUE]
          /\ UNCHANGED <<fed, learned, waitFresh, waitAny>>

\* the session is moved to a new link
EnvNewLink == /\ ~alive /\ alive' = TRUE
              /\ a' = IF Switch \in {"both", "uponly"} THEN LinkUp(a) ELSE a
              /\ waitFresh' = 0 /\ waitAny' = 0
              /\ UNCHANGED <<fed, onLink, learned, deaths, lostFresh, obs>>

\* time: the delay clocks run while a lost row waits on a live link
EnvTick == /\ a' = Tick(a)
           /\ LET wf == IF alive /\ lostFresh /= {} THEN waitFresh + 1 ELSE 0
                  wa == IF alive /\ Lost /= {} THEN waitAny + 1 ELSE 0
              IN /\ waitFresh' = IF wf > Bound + 1 THEN Bound + 1 ELSE wf
                 /\ waitAny' = IF wa > Bound + 1 THEN Bound + 1 ELSE wa
                 /\ obs' = [obs EXCEPT !.freshLate = @ \/ wf > Bound, !.anyLate = @ \/ wa > Bound]
           /\ UNCHANGED <<fed, alive, onLink, learned, deaths, lostFresh>>

Next == EnvFeed \/ EnvAdvertise \/ EnvDeliver \/ EnvDie \/ EnvNewLink \/ EnvTick
Fair == WF_vars(EnvFeed) /\ WF_vars(EnvAdvertise) /\ WF_vars(EnvDeliver) /\ WF_vars(EnvNewLink)
        /\ WF_vars(EnvTick)
Spec == Init /\ [][Next]_vars /\ Fair

TypeOK == a.cur \in 1..N + 1
\* liveness: every advertised row is eventually re-advertised on a live link and arrives
EveryAdvertisedRowEventuallyArrives == \A p \in Pages : (p <= a.hw) ~> (p \in learned)
\* bounded delay: a fresh page lost with its link is sent again within Bound ticks
\* of the new link (with LinkUp fed: within one readvertise step, Bound = R)
FreshLostResentWithinBound == ~obs.freshLate
\* the same for any lost row (a page lost twice, or after its one early repeat)
AnyLostResentWithinBound == ~obs.anyLate
ReachDied == ~obs.died
ReachFreshLost == lostFresh = {}
=============================================================================
