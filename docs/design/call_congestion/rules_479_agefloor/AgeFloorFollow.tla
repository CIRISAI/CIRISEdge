-------------------------- MODULE AgeFloorFollow --------------------------
(* Row R27 AGE for the receive stage of the 47 call core (CIRISEdge#1244),
   src/call/recv.rs `AgeFloor`.

   rules_453/AgeFloor.tla states a limit: a line that becomes slower, or a
   clock that steps back, and stays so, reads late until the epoch rolls. In a
   call that is silence with no end. This module has the rule that ends it, and
   says what it gives up.

   Units: Budget (the most a chunk may be late), Step (a stamp ahead), Slow
   (how much slower the line becomes). d is a chunk's jitter, or Lone for one
   late chunk among others.

   Rule = "least"  : the counterexample, recv.rs of 47.8.0: the least delay
                     ever seen, taken at once.
   Rule = "follow" : the least of the last one to two windows of W chunks,
                     where a delay counts as the greater of it and the one
                     before; and after R late chunks in a row the least among
                     those is the floor.
   Rule = "alone"  : "follow" without the pair: a delay counts at once.      *)
EXTENDS Integers

CONSTANTS Rule, Budget, Jitter, Lone, Step, Slow, W, R, Cap

VARIABLES settled, now, before, cnt, last, run, least, base, stepped, lone, since, firstAhead, plain,
          ev
vars == <<settled, now, before, cnt, last, run, least, base, stepped, lone, since, firstAhead, plain,
          ev>>

None == -1000
Max(a, b) == IF a > b THEN a ELSE b
Min(a, b) == IF a < b THEN a ELSE b

\* ev: <<kind, the chunk's lateness over the line as it is, dropped>>
Init == /\ settled = FALSE /\ now = None /\ before = None /\ cnt = 0 /\ last = None
        /\ run = 0 /\ least = 0 /\ base = 0
        /\ stepped = 0 /\ lone = 0 /\ since = 0 /\ firstAhead = FALSE /\ plain = 0
        /\ ev = <<"none", 0, FALSE>>

Chunk(kind) ==
    \E d \in 0..Jitter, sh \in {base, Slow} :
      /\ kind = "ahead" => stepped < 1
      \* Late chunks among others: two in time at least between any two.
      /\ kind = "lone" => (plain >= 2 \/ last = None) /\ lone < Cap
      /\ LET off  == sh + d + (CASE kind = "ahead" -> -Step
                                 [] kind = "lone"  -> Lone
                                 [] OTHER          -> 0)
             seen == IF last = None \/ Rule /= "follow" THEN off ELSE Max(off, last)
             turn == Rule /= "least" /\ cnt = W
             b1   == IF now = None THEN seen ELSE IF turn THEN now ELSE before
             n1   == IF now = None \/ turn THEN seen ELSE Min(now, seen)
             age  == off - Min(b1, n1)
             late == age > Budget
             low  == IF run = 0 THEN off ELSE Min(least, off)
             raise == Rule /= "least" /\ late /\ run + 1 >= R
             drop == IF raise THEN off - low > Budget ELSE late
         IN /\ now' = IF raise THEN low ELSE n1
            /\ before' = IF raise THEN low ELSE b1
            /\ cnt' = IF now = None \/ turn \/ raise THEN 1
                      ELSE IF Rule = "least" THEN 1 ELSE cnt + 1
            /\ last' = off
            /\ settled' = (settled \/ plain >= 2)
            /\ run' = IF late /\ ~raise THEN Min(run + 1, R) ELSE 0
            /\ least' = IF late /\ ~raise THEN low ELSE 0
            /\ base' = sh
            /\ stepped' = IF kind = "ahead" THEN stepped + 1 ELSE stepped
            /\ firstAhead' = (firstAhead \/ (last = None /\ kind = "ahead"))
            /\ plain' = IF kind = "plain" /\ sh = base THEN Min(plain + 1, 2) ELSE 0
            /\ lone' = IF kind = "lone" THEN lone + 1 ELSE lone
            /\ since' = IF sh = 0 THEN 0 ELSE Min(since + 1, 2 * W + R + 2)
            /\ ev' = <<kind, off - sh, drop>>

Next == Chunk("plain") \/ Chunk("ahead") \/ Chunk("lone")
Spec == Init /\ [][Next]_vars

\* A chunk in time on a line that has not changed is never dropped, but for the
\* R chunks after a first chunk whose stamp was ahead.
NoFalseDrop == (base = 0 /\ ev[1] = "plain" /\ stepped = 0) => ~ev[3]
\* The same with a stamp ahead anywhere but at the start.
AheadHarmless == (base = 0 /\ ev[1] = "plain") => ~ev[3]
\* ... and with a stamp ahead at the very start, for no more than R chunks and a
\* window: checked as "not once the floor has a pair in time in it".
AheadHarmlessLater ==
    (base = 0 /\ ev[1] = "plain" /\ ~firstAhead) => ~ev[3]
\* The line became slower: after R chunks (and the pair) it is heard again, for
\* good.
HeardAgain == (base = Slow /\ since > R + 1 /\ ev[1] = "plain") => ~ev[3]
\* One late chunk among others is dropped still, on the line as it was. (Before
\* the first two in time nothing says what late is.)
LoneDropped == (base = 0 /\ ev[1] = "lone" /\ stepped = 0 /\ since = 0 /\ settled)
                   => ev[3]
=============================================================================
