----------------------------- MODULE RotatingSlice -----------------------------
(* The rotating re-advertisement slice (#1060; s47/replicate 11593834,
   src/mesh/replicate.rs plan_slices :837, finish_slice_page :872). A
   repeating pass re-advertises class 0 whole, the YOUNG range of classes 1
   and 2 whole (rows past the floor the previous pass set), and ONE slice of
   at most S rows of the OLD range, the class taking the slice alternating
   (the other class takes it when the turn's class has no old range). The
   slice position survives LinkUp, which restarts only the pass interval.

   Abstraction: rows are numbered per class in feed order; a pass is one
   step; new rows may appear between passes (bounded); LinkUp may come
   between any two passes (a link that flaps every pass). Ages count passes
   since a row was last sent.
   Variants:
     "code"      as read: position kept across LinkUp
     "resetpos"  the slice position (and the turn) reset on LinkUp
     "slice0"    class 0 sliced like the others
     "single"    the single-feed fallback (11593834): reads the whole feed but
                 asks and sends only class 0, the young range and one slice;
                 the same sets as code, so the same bounds hold           *)
EXTENDS Integers, FiniteSets

CONSTANTS Variant, C0, Start, S, MaxNew, Bound

Classes == {1, 2}
Min(a, b) == IF a < b THEN a ELSE b

VARIABLES cnt, floor, pos, turn, age0, age, passes, newRows, lastIds, obs
vars == <<cnt, floor, pos, turn, age0, age, passes, newRows, lastIds, obs>>

\* rows of class c: 1..cnt[c]; age[c][r] for r in 1..cnt[c] (rows added keep age 0 until sent)
MaxRows == Start + MaxNew
Init == /\ cnt = [c \in Classes |-> Start] /\ floor = [c \in Classes |-> Start]
        /\ pos = [c \in Classes |-> 0] /\ turn = 1
        /\ age0 = [r \in 1..C0 |-> 0] /\ age = [c \in Classes |-> [r \in 1..MaxRows |-> 0]]
        /\ passes = 0 /\ newRows = 0 /\ lastIds = 0
        /\ obs = [late |-> FALSE, missed0 |-> FALSE, overIds |-> FALSE, flapped |-> FALSE, wrapped |-> FALSE]

\* the slice of class c this pass: old rows pos+1 .. min(pos + S, floor)
SliceOf(c) == {r \in 1..floor[c] : r > pos[c] /\ r <= pos[c] + S}
HasOld(c) == floor[c] > 0
SliceClass == IF HasOld(turn) THEN turn ELSE IF HasOld(3 - turn) THEN 3 - turn ELSE 0

EnvPass ==
  LET sc == SliceClass
      young(c) == {r \in 1..cnt[c] : r > floor[c]}
      sent(c) == young(c) \cup (IF c = sc THEN SliceOf(c) ELSE {})
      \* class 0: whole, or (slice0) one slice of it
      off0 == (passes * S) % C0
      sent0 == IF Variant = "slice0" THEN {r \in 1..C0 : r > off0 /\ r <= off0 + 1}
               ELSE 1..C0
      ids == Cardinality(sent0) + Cardinality(sent(1)) + Cardinality(sent(2))
      youngN == Cardinality(young(1)) + Cardinality(young(2))
      reached == sc /= 0 /\ pos[sc] + S >= floor[sc]
  IN /\ age0' = [r \in 1..C0 |-> IF r \in sent0 THEN 0 ELSE age0[r] + 1]
     /\ age' = [c \in Classes |-> [r \in 1..MaxRows |->
                  IF r \in sent(c) THEN 0 ELSE IF r <= cnt[c] THEN Min(age[c][r] + 1, Bound + 1) ELSE 0]]
     /\ pos' = IF sc = 0 THEN pos ELSE [pos EXCEPT ![sc] = IF reached THEN 0 ELSE pos[sc] + S]
     /\ turn' = IF sc = 0 THEN turn ELSE 3 - sc
     /\ floor' = cnt                       \* rows up to now are old from the next pass on
     /\ passes' = Min(passes + 1, 20)
     /\ lastIds' = ids
     /\ obs' = [obs EXCEPT
          !.late = @ \/ \E c \in Classes, r \in 1..MaxRows : r <= cnt[c] /\ r \notin sent(c) /\ age[c][r] + 1 > Bound,
          !.missed0 = @ \/ sent0 /= 1..C0,
          !.overIds = @ \/ ids > S + youngN + C0,
          !.wrapped = @ \/ reached]
     /\ UNCHANGED <<cnt, newRows>>

\* a new row appears in a class (it is young at the next pass)
EnvNew == /\ newRows < MaxNew
          /\ \E c \in Classes : cnt' = [cnt EXCEPT ![c] = @ + 1]
          /\ newRows' = newRows + 1
          /\ UNCHANGED <<floor, pos, turn, age0, age, passes, lastIds, obs>>

\* the link flaps: LinkUp restarts the interval; the position survives (resetpos: not)
EnvLinkUp == /\ pos' = IF Variant = "resetpos" THEN [c \in Classes |-> 0] ELSE pos
             /\ turn' = IF Variant = "resetpos" THEN 1 ELSE turn
             /\ obs' = [obs EXCEPT !.flapped = TRUE]
             /\ UNCHANGED <<cnt, floor, age0, age, passes, newRows, lastIds>>

Next == EnvPass \/ EnvNew \/ EnvLinkUp
Spec == Init /\ [][Next]_vars

TypeOK == passes <= 20
\* every old row is re-advertised within Bound passes (the bound in passes: 2 * ceil(old / S))
EveryRowWithinCycle == ~obs.late
\* class 0 is in every pass, whole
Class0EveryPass == ~obs.missed0
\* the ids a pass sends are at most the slice, the young range and class 0
IdsPerPassBounded == ~obs.overIds
ReachFlap  == ~obs.flapped
ReachWrap  == ~obs.wrapped
=============================================================================
