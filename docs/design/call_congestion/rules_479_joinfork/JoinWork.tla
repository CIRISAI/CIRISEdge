------------------------------ MODULE JoinWork ------------------------------
(* Who lets a joiner into a call, where making the Commit takes time         *)
(* (CIRISEdge#1245, second reading).                                         *)
(*                                                                          *)
(* JoinFork.tla made a Commit in no time. CIRISServer measured six seconds   *)
(* between the asking and the first member's Commit; the second member's     *)
(* turn came after four, with nothing to hear yet, and it did not listen     *)
(* again while it worked: three of twenty calls still forked.                *)
(*                                                                          *)
(* Members 1..3 in leaf order, every pair linked. A member BEGINS and is     *)
(* DONE some seconds later. Its hello says which epoch it holds the key of,  *)
(* and with "claim" also that it has begun. One step is one second.          *)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS
  Rule,      \* "turn4":  hears only a Commit that is made, looks when it begins
             \* "look":   as turn4, and looks again just before it is done
             \* "claim":  says that it begins; who has not begun waits for it;
             \*           who has begun looks again and gives way to a Commit
             \*           that is made, and to a member before it that has begun
  WorkMax,   \* the longest time a Commit takes to make
  HelloMax,  \* the longest way of a hello
  LateMax,   \* how much later than another a member may hear of the joiner,
             \* or get to it
  MayGo      \* member 1 may be gone right after it began

M == 1..3
Never == 99
RowWay == 6
HoldMax == 12
Dead == 5
End == 60

VARIABLES now, asked, begun, work, made, claim, off, real, row, gone
vars == <<now, asked, begun, work, made, claim, off, real, row, gone>>

Reach(k) == now < gone[k] + Dead
Alive(m) == now < gone[m]
None == [k \in M |-> [m \in M |-> Never]]

\* m heard that k has begun, and not that it gave up.
Claims(k, m) == Reach(k) /\ claim[k][m] <= now /\ off[k][m] > now
\* m heard that k's Commit is made.
Ahead(k, m) == Reach(k) /\ real[k][m] <= now
Fresh(t) == now < t + HoldMax

Held(m) ==
  \E k \in M \ {m} :
    \/ Ahead(k, m) /\ Fresh(real[k][m])
    \/ Rule = "claim" /\ Claims(k, m) /\ Fresh(claim[k][m])

Place(m) == Cardinality({k \in M : k < m /\ Reach(k)})
MovedUp(m) == IF m > 1 /\ now >= gone[1] + Dead THEN gone[1] + Dead ELSE 0
Since(m) == IF MovedUp(m) > asked[m] THEN MovedUp(m) ELSE asked[m]
Holds(m) == \E k \in M : row[k][m] <= now

MayBegin(m) ==
  /\ Alive(m) /\ begun[m] = Never /\ made[m] = Never /\ ~Holds(m)
  /\ now >= Since(m) + 4 * Place(m)
  /\ ~Held(m)
Due(m) == Alive(m) /\ begun[m] # Never /\ made[m] = Never /\ now >= begun[m] + work[m]

GivesWay(m) ==
  \/ Holds(m)
  \/ Rule \in {"look", "claim"} /\ \E k \in M \ {m} : Ahead(k, m)
  \/ Rule = "claim" /\ \E k \in M : k < m /\ Claims(k, m)

Init ==
  /\ now = 0
  /\ asked \in [M -> 0..LateMax]
  /\ begun = [m \in M |-> Never] /\ work = [m \in M |-> 0]
  /\ made = [m \in M |-> Never]
  /\ claim = None /\ off = None /\ real = None /\ row = None
  /\ gone = [m \in M |-> Never]

To(m, f) == [k \in M |-> IF k = m THEN Never ELSE now + f[k]]

Begin(m) ==
  /\ MayBegin(m)
  /\ begun' = [begun EXCEPT ![m] = now]
  /\ \E w \in {0, WorkMax} : work' = [work EXCEPT ![m] = w]
  /\ \E h \in [M -> {0, HelloMax}] : claim' = [claim EXCEPT ![m] = To(m, h)]
  /\ off' = [off EXCEPT ![m] = [k \in M |-> Never]]
  /\ gone' \in ({gone} \cup (IF MayGo /\ m = 1 THEN {[gone EXCEPT ![1] = now + 1]} ELSE {}))
  /\ UNCHANGED <<now, asked, made, real, row>>

Done(m) ==
  /\ Due(m)
  /\ IF GivesWay(m)
     THEN /\ begun' = [begun EXCEPT ![m] = Never]
          /\ \E h \in [M -> {0, HelloMax}] : off' = [off EXCEPT ![m] = To(m, h)]
          /\ UNCHANGED <<made, real, row>>
     ELSE /\ made' = [made EXCEPT ![m] = now]
          /\ \E h \in [M -> {0, HelloMax}] : real' = [real EXCEPT ![m] = To(m, h)]
          /\ row' = [row EXCEPT ![m] = [k \in M |-> IF k = m THEN now ELSE now + RowWay]]
          /\ UNCHANGED <<begun, off>>
  /\ UNCHANGED <<now, asked, work, claim, gone>>

Tick ==
  /\ now < End
  /\ \A m \in M : ~MayBegin(m) /\ ~Due(m)
  /\ now' = now + 1
  /\ UNCHANGED <<asked, begun, work, made, claim, off, real, row, gone>>

Next == Tick \/ \E m \in M : Begin(m) \/ Done(m)
Spec == Init /\ [][Next]_vars

NoFork == Cardinality({m \in M : made[m] # Never}) <= 1
LetInInTime == now >= 40 => \E m \in M : made[m] # Never
=============================================================================
