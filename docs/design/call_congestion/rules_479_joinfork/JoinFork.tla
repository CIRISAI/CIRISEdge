------------------------------ MODULE JoinFork ------------------------------
(* Who lets a joiner into a call (CIRISEdge#1245).                          *)
(*                                                                          *)
(* Members 1..3 are in the call, in leaf order. Somebody asks all of them   *)
(* to be let in. Each may make the Commit that adds the joiner; two of them *)
(* fork the call and somebody hears nobody. A Commit travels as a row and   *)
(* arrives late. The hello on a live call link says at once which epoch its *)
(* sender holds the key of.                                                 *)
(*                                                                          *)
(* One time step is one second. A member that is due commits before time    *)
(* goes on. Member 1 may be gone, from the start or right after its Commit; *)
(* its link is then given up 4 to 6 s later, by each member in its own time. *)
(* A pair may have no link yet.                                             *)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS
  Rule,       \* "step2": 2 s a place, among those linked (up to 47.8.0)
              \* "back3": 3 s, then 1 s a place, among those linked (removals)
              \* "back8": 8 s, then 1 s a place, among those linked
              \* "hear":  3 s, then 1 s a place, and whoever hears that a
              \*          linked member is ahead waits for its Commit
              \* "hear4": as "hear", with 4 s for every place, and 8 s more
              \*          where an attendee before this one has no link yet
              \* "turn4": as "hear4", and whoever moves up a place because
              \*          somebody before it is gone waits anew from there;
              \*          and 12 s for an attendee without a link yet
  RowMax,     \* the longest way of a Commit
  HelloMax,   \* the longest way of a hello
  Full,       \* every pair has a link
  MayGo       \* member 1 may be gone

M == 1..3
Never == 99
HoldMax == 12     \* the longest wait for a Commit that was heard of
End == 20         \* the joiner gives up (LET_IN_WITHIN)

VARIABLES now, asked, made, hello, row, link, gone, lost,
          dead  \* how long after it is gone a member gives up its link to 1
vars == <<now, asked, made, hello, row, link, gone, lost, dead>>

Linked(a, b) == {a, b} \in link
\* m still reaches k.
Reach(m, k) == Linked(m, k) /\ now < gone[k] + dead[m]
Alive(m) == now < gone[m]

Place(m) == Cardinality({k \in M : k < m /\ Reach(m, k)})
\* When m last moved up a place.
MovedUp(m) == IF m > 1 /\ Linked(m, 1) /\ now >= gone[1] + dead[m] THEN gone[1] + dead[m] ELSE 0
Since(m) == IF Rule = "turn4" /\ MovedUp(m) > asked[m] THEN MovedUp(m) ELSE asked[m]
Unlinked == IF Rule = "turn4" THEN 12 ELSE 8
Back(base, p) == IF p = 0 THEN 0 ELSE base + (p - 1)

Wait(m) ==
  CASE Rule = "step2" -> 2 * Place(m)
    [] Rule = "back3" -> Back(3, Place(m))
    [] Rule = "back8" -> Back(8, Place(m))
    [] Rule = "hear"  -> Back(3, Place(m))
    [] Rule \in {"hear4", "turn4"} ->
         4 * Place(m) + (IF \E k \in M : k < m /\ ~Linked(m, k) THEN Unlinked ELSE 0)

Held(m) ==
  /\ Rule \in {"hear", "hear4", "turn4"}
  /\ \E k \in M \ {m} :
       /\ Reach(m, k)
       /\ hello[k][m] <= now
       /\ now < hello[k][m] + HoldMax

Ready(m) ==
  /\ Alive(m)
  /\ made[m] = Never
  /\ asked[m] <= now
  /\ \A k \in M : row[k][m] > now
  /\ now >= Since(m) + Wait(m)
  /\ ~Held(m)

Pairs == {{1, 2}, {1, 3}, {2, 3}}
None == [k \in M |-> [m \in M |-> Never]]

Init ==
  /\ now = 0
  /\ asked \in [M -> 0..1]
  /\ made = [m \in M |-> Never]
  /\ hello = None
  /\ row = None
  \* Everybody has a link to somebody: that is how it was let in.
  /\ link \in (IF Full THEN {Pairs} ELSE {l \in SUBSET Pairs : Cardinality(l) >= 2})
  /\ gone \in (IF MayGo THEN {[m \in M |-> Never], [m \in M |-> IF m = 1 THEN 0 ELSE Never]}
                        ELSE {[m \in M |-> Never]})
  /\ lost = {}
  /\ dead \in (IF MayGo THEN [M -> 4..6] ELSE {[m \in M |-> 5]})

Commit(m) ==
  /\ Ready(m)
  /\ made' = [made EXCEPT ![m] = now]
  /\ \/ \E h \in [M -> {0, HelloMax}], r \in [M -> {1, RowMax}] :
          /\ hello' = [hello EXCEPT ![m] =
                         [k \in M |-> IF k # m /\ Linked(m, k) THEN now + h[k] ELSE Never]]
          /\ row' = [row EXCEPT ![m] = [k \in M |-> IF k = m THEN now ELSE now + r[k]]]
          /\ UNCHANGED <<gone, lost>>
     \* It said it is ahead and is gone, and its Commit with it.
     \/ /\ MayGo /\ m = 1
        /\ hello' = [hello EXCEPT ![m] = [k \in M |-> IF k # m /\ Linked(m, k) THEN now ELSE Never]]
        /\ gone' = [gone EXCEPT ![m] = now]
        /\ lost' = lost \cup {m}
        /\ UNCHANGED row
  /\ UNCHANGED <<now, asked, link, dead>>

Tick ==
  /\ now < End
  /\ \A m \in M : ~Ready(m)
  /\ now' = now + 1
  /\ UNCHANGED <<asked, made, hello, row, link, gone, lost, dead>>

Next == Tick \/ \E m \in M : Commit(m)
Spec == Init /\ [][Next]_vars

Good == {m \in M : made[m] # Never /\ m \notin lost}

\* Two Commits that both arrive somewhere: the call is forked.
NoFork == Cardinality(Good) <= 1
\* Somebody lets the joiner in with room for the Commit's own way.
LetInInTime == now >= End - 6 => Good # {}
\* With everybody there nobody waits at all.
AtOnce == (gone[1] = Never /\ now >= 2) => Good # {}
=============================================================================
