--------------------------- MODULE AgeFloorMost ---------------------------
(* Row R27 AGE for the receive stage of 47.11.0 (CIRISEdge#1271),
   src/call/recv.rs `AgeFloor`.

   rules_479_agefloor/AgeFloorFollow.tla lets the floor go up where R chunks in
   a row are late. Over two full lines most are late and now and then one is
   not: no R in a row, the floor stays, and only that one is heard. This module
   has such a line, and the rule that ends it.

   Units as there. A chunk of a slow line may be quick: as if the line were
   what it was. Between two quick ones there are Apart others at least.

   Rule = "row"  : the counterexample, 47.9.0 to 47.10.1: up after R late in a
                   row, down with a pair.
   Rule = "most" : from a late chunk on R chunks are counted; where more than
                   one in Share is late the floor goes up to the least of
                   these. Down only after Q quicker ones in a row.
                   Share = 2 (more than half) is the counterexample where a
                   voice comes over two ways, one much quicker: every second
                   chunk is late, and that half is dropped for good. recv.rs has
                   Share = 5.
   Rule = "pair" : "most", but down with a pair as before: a quick one and one
                   whose stamp is ahead, next to each other, take it down.
   Q has to be more than can come quicker in a row on a slow line. In recv.rs it
   is 200 ms of sound, ten chunks.                                           *)
EXTENDS Integers

CONSTANTS Rule, Share, Budget, Jitter, Lone, Step, Slow, W, R, Q, Apart, Cap

VARIABLES now, before, cnt, last,      \* the floor: windows of W chunks
          all, late, least,            \* since a late chunk came
          quick, most,                 \* quicker than the floor, in a row
          base, since, plain, stepped, lone, ev
vars == <<now, before, cnt, last, all, late, least, quick, most, base, since, plain, stepped,
          lone, ev>>

None == -1000
Max(a, b) == IF a > b THEN a ELSE b
Min(a, b) == IF a < b THEN a ELSE b

Init == /\ now = None /\ before = None /\ cnt = 0 /\ last = None
        /\ all = 0 /\ late = 0 /\ least = 0 /\ quick = 0 /\ most = 0
        /\ base = 0 /\ since = 0 /\ plain = 0 /\ stepped = 0 /\ lone = 0
        /\ ev = <<"none", FALSE>>

Chunk(kind) ==
    \E d \in 0..Jitter, sh \in {base, Slow} :
      /\ kind = "ahead" => stepped < 1 /\ last /= None
      /\ kind = "lone"  => plain >= Apart /\ lone < Cap /\ sh = 0
      /\ kind = "quick" => plain >= Apart /\ sh = Slow
      /\ LET off  == d + (CASE kind = "ahead" -> sh - Step
                            [] kind = "lone"  -> Lone
                            [] kind = "quick" -> 0
                            [] OTHER          -> sh)
             seen == IF last = None THEN off ELSE Max(off, last)
             turn == cnt = W
             b1   == IF now = None THEN seen ELSE IF turn THEN now ELSE before
             \* "most": a new window starts no lower than the floor is.
             n1   == IF now = None THEN seen
                     ELSE IF turn THEN (IF Rule = "most" THEN Max(seen, Min(now, before)) ELSE seen)
                     ELSE now
             below == off < Min(b1, n1)
             q1   == IF below THEN quick + 1 ELSE 0
             m1   == IF quick = 0 THEN off ELSE Max(most, off)
             falls == Rule = "most" /\ below /\ q1 >= Q
             n2   == IF Rule = "most" /\ below THEN (IF falls THEN m1 ELSE n1)
                     ELSE Min(n1, seen)
             age  == off - Min(b1, n2)
             isLate == age > Budget
             a1   == IF all > 0 \/ isLate THEN all + 1 ELSE 0
             l1   == IF isLate THEN late + 1 ELSE late
             low  == IF ~isLate THEN least ELSE IF late = 0 THEN off ELSE Min(least, off)
             \* "row": one that is not late ends the count.
             ends == Rule = "row" /\ ~isLate
             full == a1 >= R
             raise == full /\ ~ends /\ (IF Rule = "most" THEN Share ELSE 2) * l1 > a1
             drop == IF raise THEN off - low > Budget ELSE isLate
         IN /\ now' = IF raise THEN low ELSE n2
            /\ before' = IF raise THEN low ELSE b1
            /\ cnt' = IF now = None \/ turn \/ raise THEN 1 ELSE cnt + 1
            /\ last' = off
            /\ all' = IF full \/ ends THEN 0 ELSE a1
            /\ late' = IF full \/ ends THEN 0 ELSE l1
            /\ least' = IF full \/ ends THEN 0 ELSE low
            /\ quick' = IF falls \/ raise THEN 0 ELSE Min(q1, Q)
            /\ most' = IF falls \/ raise \/ ~below THEN 0 ELSE m1
            /\ base' = sh
            /\ since' = IF sh = 0 THEN 0 ELSE Min(since + 1, 2 * R + 3)
            /\ plain' = IF kind = "plain" /\ (sh = base \/ last = None)
                        THEN Min(plain + 1, Apart) ELSE 0
            /\ stepped' = IF kind = "ahead" THEN stepped + 1 ELSE stepped
            /\ lone' = IF kind = "lone" THEN lone + 1 ELSE lone
            /\ ev' = <<kind, drop>>

Next == Chunk("plain") \/ Chunk("ahead") \/ Chunk("lone") \/ Chunk("quick")
Spec == Init /\ [][Next]_vars

\* A chunk in time on a line that has not changed is never dropped, also where
\* one whose stamp was ahead came before it.
NoFalseDrop == (base = 0 /\ ev[1] = "plain") => ~ev[2]
\* One late chunk among others is dropped still, on the line as it was (Apart + 1 not
\* below Share: they are single ones).
LoneDropped == (base = 0 /\ ev[1] = "lone" /\ stepped = 0) => ev[2]
\* The line became slower, and now and then a chunk is not: after two counts of
\* R at the most the others are heard again, for good.
HeardAgain == (since > 2 * R + 2 /\ ev[1] = "plain") => ~ev[2]
\* What comes in time is never dropped, on either line.
QuickHeard == (ev[1] = "quick") => ~ev[2]
=============================================================================
