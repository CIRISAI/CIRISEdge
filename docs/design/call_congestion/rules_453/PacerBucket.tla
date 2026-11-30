------------------------------ MODULE PacerBucket ------------------------------
(* P-PACE, the BUCKET half (Level 0): how units of every class draw on the one
   rate R. The PACE half (2R vs 2(R + EWMA), refusals not fed, charged once)
   is Pacer.tla (M5). Classes are named by their needs, not by media kind:
     control  never held (the node's own signalling; charged, counted)
     audio    a deadline flow, the smallest units, newest-wins (refused =
              dropped)
     video    a deadline flow with larger units, newest-wins
     bulk     reliable, no deadline: waits, served in order, with a floor
   (the R35 classes; Classes.tla says which family is which class).

   Code (egress_budget.rs at v45.3.1, take() 282-315, refill 189-207):
     refill: tokens += R dt, <= 250 ms of R; floor_tokens += floor dt,
             <= 100 ms of floor (only while a rate is in force)
     control: always taken (may drive tokens negative)
     audio:   tokens >= 0, or tokens + 20 ms of R >= bits
     video:   tokens - bits >= 40 ms of R
     bulk:    tokens - bits >= 120 ms of R, else (via the floor) floor_tokens
              >= 0, any size; the bits leave the main bucket either way, and
              the floor bucket when via the floor
     lift:    tokens = 0; floor_tokens is NOT reset and NOT refilled while
              no rate is in force (its debt is frozen across the lift)
     callers are served in ARRIVAL order (take() is called concurrently).

   Variants:
     Order = "arrival" (the code: any order within a tick) | "strict" (classes
             leave in priority order within a tick: the pacer of Pacer.tla)
     Lift  = "frozen" (the code) | "reset" (a fresh budget starts clean)
     FragMax: bulk transfers are handed over in units of at most this
             (code: whole, FragMax >= the largest transfer; the spec: small)

   47.0 blob class (s47/budget b4fff343, pace.rs): a fifth, lowest class for
   file pieces, taken by the same rule as bulk (the bulk reserve or the
   floor). Bulk rows, then blob pieces; but once RunMax bulk units have gone
   in a row while a piece waits, the piece goes first; a refused first
   choice does not hold up the other (work-conserving).
     Blob = FALSE: no blob class (the rows above)
     BlobRule = "run" (the code) | "bulkfirst" (rows always first)

   Scale: one step = 250 ms; 1 unit = 100 bit. R = 64 kbit/s is 160 units a
   tick; audio 20 units (a 60 ms frame, 2 kbit); video 96 (1,200 B); bulk 40
   (4 kbit) or 320 (32 kbit); control 0 or 80 (8 kbit). The reserves and the
   20 ms borrow are exact at this scale (R / 25, 3R / 25, R / 50 a second).

   The two "not starved by" properties are counterfactual: a shadow bucket
   sees the same refills, control and audio (and video, for the second) but
   none of the lower classes' takes. A unit refused for real but served in
   the shadow was refused because of a lower class.                         *)
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS Order, Lift, FragMax, R, BulkSizes, EngageAt, LiftAt, ReengageAt, WMax, H,
          Blob, BlobRule, RunMax, BlobSizes

VARIABLES t, rate, tok, ftok, shA, shV, bq, bage, sentDebt, freshDirty,
          audStarved, vidStarved, pq, page, run, runBroken

vars == <<t, rate, tok, ftok, shA, shV, bq, bage, sentDebt, freshDirty, audStarved, vidStarved,
          pq, page, run, runBroken>>

None == 0
Max(a, b) == IF a > b THEN a ELSE b
Min(a, b) == IF a < b THEN a ELSE b
Per(r)   == (r * 10) \div 4                \* units a tick at r kbit/s (1 unit = 100 bit)
Depth(r) == Per(r)                        \* 250 ms
VRes(r)  == (Per(r) * 4) \div 25          \* 40 ms
BRes(r)  == (Per(r) * 12) \div 25         \* 120 ms
ABor(r)  == (Per(r) * 2) \div 25          \* 20 ms
FloorPer(r) == Max(Per(r) \div 10, 20)    \* max(10 % of R, 8 kbit/s) a tick
FloorDepth(r) == (FloorPer(r) * 2) \div 5 \* 100 ms
AudBits == 20
VidBits == 96
CtlBits == 80
\* a bulk transfer of n units, as the units it is handed over in (FragMax each)
Frag(n) == [i \in 1..((n + FragMax - 1) \div FragMax) |-> Min(FragMax, n - (i - 1) * FragMax)]
RateAt(tt) == IF tt >= ReengageAt THEN R ELSE IF tt >= LiftAt THEN None
              ELSE IF tt >= EngageAt THEN R ELSE None

Init == /\ t = 0 /\ rate = None /\ tok = 0 /\ ftok = 0 /\ shA = 0 /\ shV = 0
        /\ bq = <<>> /\ bage = 0 /\ sentDebt = 0 /\ freshDirty = FALSE
        /\ audStarved = FALSE /\ vidStarved = FALSE
        /\ pq = <<>> /\ page = 0 /\ run = 0 /\ runBroken = FALSE

\* one take on bucket state <<tok, ftok>> at rate r; returns <<ok, tok', ftok'>>
Take(cls, bits, st, r) ==
  LET tk == st[1] fk == st[2] IN
  IF r = None THEN <<TRUE, tk, fk>>
  ELSE CASE cls = "ctl" -> <<TRUE, tk - bits, fk>>
         [] cls = "aud" -> IF tk >= 0 \/ tk + ABor(r) >= bits THEN <<TRUE, tk - bits, fk>>
                           ELSE <<FALSE, tk, fk>>
         [] cls = "vid" -> IF tk - bits >= VRes(r) THEN <<TRUE, tk - bits, fk>>
                           ELSE <<FALSE, tk, fk>>
         [] OTHER       -> IF tk - bits >= BRes(r) THEN <<TRUE, tk - bits, fk>>
                           ELSE IF fk >= 0 THEN <<TRUE, tk - bits, fk - bits>>
                           ELSE <<FALSE, tk, fk>>

\* run a sequence of takes; returns <<tok, ftok, served set of positions>>
RECURSIVE RunSeq(_, _, _, _)
RunSeq(seq, st, r, served) ==
  IF seq = <<>> THEN <<st[1], st[2], served>>
  ELSE LET u   == Head(seq)
           res == Take(u[1], u[2], st, r)
       IN RunSeq(Tail(seq), <<res[2], res[3]>>, r,
                 IF res[1] THEN served \cup {u[3]} ELSE served)

Rank(c) == CASE c = "ctl" -> 0 [] c = "aud" -> 1 [] c = "vid" -> 2 [] c = "bulk" -> 3 [] OTHER -> 4
Perms(S) == { f \in [1..Cardinality(S) -> S] : \A i, j \in 1..Cardinality(S) : i /= j => f[i] /= f[j] }
Strict(S) == CHOOSE f \in Perms(S) : \A i, j \in 1..Cardinality(S) : i < j => Rank(f[i][1]) <= Rank(f[j][1])

Tick ==
  /\ t < H
  /\ \E c \in {0, 1}, a \in {0, 1}, v \in {0, 1}, nb \in {0} \cup BulkSizes,
       np \in (IF Blob THEN {0} \cup BlobSizes ELSE {0}) :
     LET r      == RateAt(t)
         engage == rate = None /\ r /= None
         \* ---- refill (only while a rate is in force); lift and engage
         tk0    == IF r = None THEN 0 ELSE Min(tok + Per(r), Depth(r))
         fk0    == IF r = None THEN (IF Lift = "reset" THEN 0 ELSE ftok)
                   ELSE IF engage /\ Lift = "reset" THEN FloorDepth(r)
                   ELSE Min(ftok + FloorPer(r), FloorDepth(r))
         sA0    == IF r = None THEN 0 ELSE Min(shA + Per(r), Depth(r))
         sV0    == IF r = None THEN 0 ELSE Min(shV + Per(r), Depth(r))
         \* one bulk transfer at a time: a new one arrives only when none waits
         bq1    == IF nb > 0 /\ bq = <<>> THEN Frag(nb) ELSE bq
         \* this tick's takes: <<class, bits, id>>; bulk: the head waiter only (in order)
         pq1    == IF np > 0 /\ pq = <<>> THEN Frag(np) ELSE pq
         U      == (IF c = 1 THEN {<<"ctl", CtlBits, 1>>} ELSE {})
                   \cup (IF a = 1 THEN {<<"aud", AudBits, 2>>} ELSE {})
                   \cup (IF v = 1 THEN {<<"vid", VidBits, 3>>} ELSE {})
         \* the run rule: the piece goes before the rows once RunMax rows went in a row
         pieceDue == BlobRule = "run" /\ pq1 /= <<>> /\ run >= RunMax
         Low    == (IF bq1 /= <<>> THEN <<<<"bulk", Head(bq1), 4>>>> ELSE <<>>)
         LowP   == (IF pq1 /= <<>> THEN <<<<"blob", Head(pq1), 5>>>> ELSE <<>>)
         Tail2  == IF pieceDue THEN LowP \o Low ELSE Low \o LowP
     IN \E ord \in (IF Order = "arrival" THEN Perms(U \cup {Tail2[i] : i \in 1..Len(Tail2)})
                    ELSE {Strict(U)}) :
        LET seq  == IF Order = "arrival" THEN [i \in 1..Cardinality(U \cup {Tail2[i] : i \in 1..Len(Tail2)}) |-> ord[i]]
                    ELSE [i \in 1..Cardinality(U) |-> ord[i]] \o Tail2
            real == RunSeq(seq, <<tk0, fk0>>, r, {})
            \* shadows: the same takes without the lower classes
            seqA == SelectSeq(seq, LAMBDA u : u[1] \in {"ctl", "aud"})
            seqV == SelectSeq(seq, LAMBDA u : u[1] \in {"ctl", "aud", "vid"})
            shAr == RunSeq(seqA, <<sA0, 0>>, r, {})
            shVr == RunSeq(seqV, <<sV0, 0>>, r, {})
            srv  == real[3]
            bulkGone == 4 \in srv
            blobGone == 5 \in srv
            nonCtl == (IF 2 \in srv THEN AudBits ELSE 0) + (IF 3 \in srv THEN VidBits ELSE 0)
                      + (IF bulkGone THEN Head(bq1) ELSE 0) + (IF blobGone THEN Head(pq1) ELSE 0)
        IN /\ rate' = r /\ tok' = real[1] /\ ftok' = real[2]
           /\ shA' = shAr[1] /\ shV' = shVr[1]
           /\ bq' = IF bulkGone THEN Tail(bq1) ELSE bq1
           /\ bage' = IF bq1 /= <<>> /\ ~bulkGone THEN bage + 1 ELSE 0
           \* what left beyond control, against what R refilled (only while in force)
           /\ sentDebt' = IF r = None THEN 0 ELSE Max(0, sentDebt + nonCtl - Per(r))
           /\ freshDirty' = (freshDirty \/ (engage /\ fk0 < 0))
           /\ audStarved' = (audStarved \/ (a = 1 /\ r /= None /\ 2 \notin srv /\ 2 \in shAr[3]))
           /\ vidStarved' = (vidStarved \/ (v = 1 /\ r /= None /\ 3 \notin srv /\ 3 \in shVr[3]))
           /\ pq' = IF blobGone THEN Tail(pq1) ELSE pq1
           /\ page' = IF pq1 /= <<>> /\ ~blobGone THEN page + 1 ELSE 0
           \* bulk units in a row while a piece waited
           /\ run' = IF blobGone \/ pq1 = <<>> THEN 0 ELSE IF bulkGone THEN run + 1 ELSE run
           \* counterfactual: had the piece been tried first, would it have gone?
           /\ runBroken' = (runBroken \/ (bulkGone /\ ~blobGone /\ pq1 /= <<>> /\ run >= RunMax /\ r /= None
                              /\ 5 \in RunSeq([i \in 1..Cardinality(U) |-> Strict(U)[i]] \o LowP \o Low,
                                              <<tk0, fk0>>, r, {})[3]))
           /\ t' = t + 1

Spec == Init /\ [][Tick]_vars

TypeOK == Len(bq) <= H
\* audio is never refused because a lower class took the room (claim 4)
AudioNotStarvedByLower == ~audStarved
\* video is never refused because bulk took the room
VideoNotStarvedByBulk == ~vidStarved
\* a budget that comes into force starts with no floor debt (claim 6)
FreshBudgetClean == ~freshDirty
\* beyond control, what leaves stays within R plus the bucket and one bulk unit
WithinRate == sentDebt <= Depth(R) + 320
\* a bulk waiter at the head goes within WMax ticks
BulkWaitBound == bage <= WMax
\* rows cannot starve pieces: with a piece waiting that the budget could take,
\* at most RunMax bulk units go in a row before it
BlobNotStarvedByRows == ~runBroken
ReachBlobWaits == ~(page >= 2)
=============================================================================
