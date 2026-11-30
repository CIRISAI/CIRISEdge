----------------------------- MODULE AccordIntake -----------------------------
(* AccordIntakeBounded (#1039, unbuilt, as the lead states it): a node-wide
   budget for accord intake from UNATTRIBUTED links: at most A not-held
   statements reach the store's door per 10 s window, at most B bytes sit in
   object buffers across all unattributed sessions, and an already-held item
   never reaches the door. Each session keeps its own window rule
   (AccordWindow.tla, the 452a64ba shape: a waiter is re-offered whenever a
   row of its session is admitted).

   Many concurrent sessions, each a hostile peer: it sends fresh rows (kept
   by the store), rows the node already holds, and objects that wait for
   ever (they are re-offered after every admitted row of their session).
   A door call is one statement offered to the store (first offer or
   re-offer). Scaled: K sessions, A statements a window, B buffer units (one
   unit an object), PerSess objects buffered per session, objects of OS
   statements.
   Variants:
     "nobudget"   only the per-session window
     "firstonly"  the budget charges first offers; re-offers are free
     "charged"    every door call, re-offers included, is charged; a re-offer
                  with no budget left waits for the next window          *)
EXTENDS Integers, FiniteSets

CONSTANTS Variant, K, A, B, PerSess, OS, MaxSends, Bound

Sess == 1..K

VARIABLES door, bufObjs, deferred, sends, held, obs
vars == <<door, bufObjs, deferred, sends, held, obs>>

\* door: statements to the door this window; bufObjs[s]: waiting objects of
\* session s; deferred[s]: re-offers owed (charged variant)
Init == /\ door = 0 /\ bufObjs = [s \in Sess |-> 0] /\ deferred = [s \in Sess |-> 0]
        /\ sends = 0 /\ held = 0
        /\ obs = [heldAtDoor |-> FALSE, maxDoor |-> 0, overBuf |-> FALSE, reoffered |-> FALSE]

Budget(n) == Variant = "nobudget" \/ door + n <= A
TotalBuf == LET RECURSIVE Sum(_) Sum(S) == IF S = {} THEN 0 ELSE LET x == CHOOSE y \in S : TRUE IN bufObjs[x] + Sum(S \ {x})
            IN Sum(Sess)

Note(d) == [obs EXCEPT !.maxDoor = IF d > @ THEN d ELSE @]

\* a fresh row arrives on session s: offered if the budget allows; admitted;
\* its admission re-offers every waiting object of s
FreshRow == /\ sends < MaxSends
            /\ \E s \in Sess :
                 /\ Budget(1)
                 /\ LET re == bufObjs[s] * OS
                        free == Variant \in {"nobudget", "firstonly"}
                        reNow == IF free THEN re ELSE IF door + 1 + re <= A THEN re ELSE 0
                        d == door + 1 + reNow
                    IN /\ door' = d
                       /\ deferred' = IF free \/ reNow = re THEN deferred ELSE [deferred EXCEPT ![s] = bufObjs[s]]
                       /\ obs' = [Note(d) EXCEPT !.reoffered = @ \/ reNow > 0]
            /\ sends' = sends + 1 /\ held' = held + 1
            /\ UNCHANGED bufObjs

\* a row the node already holds: never reaches the door (the "has" check first)
HeldRow == /\ sends < MaxSends
           /\ sends' = sends + 1
           /\ UNCHANGED <<door, bufObjs, deferred, held, obs>>

\* an object that waits for ever: offered once, then buffered (bounded)
WaitObj == /\ sends < MaxSends
           /\ \E s \in Sess :
                /\ bufObjs[s] < PerSess
                /\ (Variant = "nobudget" \/ TotalBuf + 1 <= B)
                /\ Budget(OS)
                /\ door' = door + OS /\ bufObjs' = [bufObjs EXCEPT ![s] = @ + 1]
                /\ obs' = [Note(door + OS) EXCEPT !.overBuf = @ \/ TotalBuf + 1 > B]
           /\ sends' = sends + 1
           /\ UNCHANGED <<deferred, held>>

\* the 10 s window turns: the budget is fresh; owed re-offers go first
Owed == LET RECURSIVE Sum(_) Sum(S) == IF S = {} THEN 0 ELSE
                 LET x == CHOOSE y \in S : TRUE IN deferred[x] * OS + Sum(S \ {x}) IN Sum(Sess)
\* (charged: the owed re-offers go first in the new window, within its budget)
Window == /\ door' = IF Owed > A THEN A ELSE Owed
          /\ deferred' = [s \in Sess |-> 0]
          /\ UNCHANGED <<bufObjs, sends, held, obs>>

Next == FreshRow \/ HeldRow \/ WaitObj \/ Window
Spec == Init /\ [][Next]_vars

TypeOK == door >= 0
\* the node's accord door calls per window, and its buffers, within the budget
AccordIntakeBounded == door <= A /\ (Variant = "nobudget" \/ TotalBuf <= B) /\ ~obs.heldAtDoor
\* the worst case actually reached, against a swept bound
DoorWithinBound == door <= Bound
ReachReoffer == ~obs.reoffered
=============================================================================
