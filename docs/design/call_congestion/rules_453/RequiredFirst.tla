---------------------------- MODULE RequiredFirst ----------------------------
(* RequiredBeforeAnyWalk (47.0 replication): a class 0 row (the accord's,
   the set a node must hold before anything else) is advertised, wanted and
   served before any class 1 or 2 row, and is never held behind bounds that
   are full of lower classes.

   Each row goes through four stages, each a bounded table:
     1 known at A   -> 2 advertised (A's advertise window, Cap)
                    -> 3 wanted     (B's owed table, Cap)
                    -> 4 served     (A's serve queue, Cap) -> 5 delivered
   A row leaves stage k for k + 1 when the stage k + 1 table has room. The
   environment chooses which stage moves and when rows become known (a
   class 0 row may become known after lower rows are already in flight).

   Step form: Step(s, e), e.k = "Move"(stage) picks the row and applies the
   bound by variant:
     "fifo"     the oldest row in the stage, one shared bound
     "classed"  the lowest (class, arrival) row, one shared bound: a class 0
                row that arrives while lower rows fill the next table waits
     "spec"     the lowest (class, arrival) row; the last slot of every table
                is kept for class 0 (lower classes use at most Cap - 1)  *)
EXTENDS Integers, FiniteSets, Sequences

CONSTANTS Variant, Cap, H

\* the rows in the order they become known by default: two class 1, a class 2, and the class 0 last
Classes == <<1, 2, 1, 0>>

Rows == 1..Len(Classes)
Cls(r) == Classes[r]

\* ---------------------------------------------------------------- the core
Init0 == [st |-> [r \in Rows |-> 0]]

At(s, k) == {r \in Rows : s.st[r] = k}
Better(a, b) == IF Variant = "fifo" THEN a < b
                ELSE Cls(a) < Cls(b) \/ (Cls(a) = Cls(b) /\ a < b)
Pick(S) == CHOOSE r \in S : \A o \in S \ {r} : Better(r, o)
Room(s, k, r) ==
  LET n == Cardinality(At(s, k)) IN
  IF Variant = "spec" THEN (IF Cls(r) = 0 THEN n < Cap ELSE n < Cap - 1) ELSE n < Cap

\* the row that moves out of stage k, or 0 when none may
Mover(s, k) ==
  LET S == At(s, k) IN
  IF S = {} THEN 0
  ELSE LET r == Pick(S) IN
       IF k = 4 \/ Room(s, k + 1, r) THEN r ELSE 0

Step(s, e) ==
  CASE e.k = "Known" -> [s |-> [s EXCEPT !.st[e.row] = 1], out |-> 0]
    [] e.k = "Move" ->
         LET r == Mover(s, e.stage) IN
         IF r = 0 THEN [s |-> s, out |-> 0]
         ELSE [s |-> [s EXCEPT !.st[r] = e.stage + 1], out |-> r]
    [] OTHER -> [s |-> s, out |-> 0]

\* ================================================================ the world
VARIABLES core, t, obs
vars == <<core, t, obs>>

Init == /\ core = Init0 /\ t = 0
        /\ obs = [early |-> FALSE, held |-> FALSE, lateZero |-> FALSE, fullLower |-> FALSE]

\* a class 0 row is pending at stage k (it could move on now if it were picked)
ZeroAt(s, k) == \E r \in At(s, k) : Cls(r) = 0

EnvKnown == /\ t < H
            /\ \E r \in Rows : core.st[r] = 0
                 /\ core' = Step(core, [k |-> "Known", row |-> r]).s
                 /\ obs' = [obs EXCEPT !.lateZero = obs.lateZero \/
                                       (Cls(r) = 0 /\ \E o \in Rows : core.st[o] >= 2)]
            /\ t' = t + 1

EnvMove == /\ t < H
           /\ \E k \in 1..4 :
                LET x == Step(core, [k |-> "Move", stage |-> k]) r == x.out
                    \* the next table full of lower classes while a class 0 row waits
                    blocked == ZeroAt(core, k) /\ k < 4 /\ r = 0
                               /\ \E z \in At(core, k) : Cls(z) = 0 /\ ~Room(core, k + 1, z)
                    lowerOnly == \A o \in At(core, k + 1) : Cls(o) > 0
                IN /\ core' = x.s
                   /\ obs' = [obs EXCEPT
                        !.early = obs.early \/ (r /= 0 /\ Cls(r) > 0 /\ ZeroAt(core, k)),
                        !.held = obs.held \/ (blocked /\ lowerOnly),
                        !.fullLower = obs.fullLower \/ (k < 4 /\ Cardinality(At(core, k + 1)) >= Cap - 1
                                                        /\ lowerOnly /\ At(core, k + 1) /= {})]
           /\ t' = t + 1

Next == EnvKnown \/ EnvMove
Spec == Init /\ [][Next]_vars

TypeOK == \A r \in Rows : core.st[r] \in 0..5
\* no class 1 or 2 row moves past a stage while a class 0 row waits in it
RequiredBeforeAnyWalk == ~obs.early
\* a class 0 row is never held because the next table is full of lower classes
NeverHeldBehindLower == ~obs.held
ReachLateZero   == ~obs.lateZero
ReachFullLower  == ~obs.fullLower
ReachDelivered  == ~(\A r \in Rows : core.st[r] = 5)
=============================================================================
