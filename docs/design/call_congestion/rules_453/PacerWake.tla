------------------------------ MODULE PacerWake ------------------------------
(* The 47.0 node pacer (EDGE_47_CALLS_DESIGN.md C.5, `mesh::pace`) as its
   driver sees it: offer / poll / observe, and the one question a poll-driven
   core must always answer. A poll on a non-empty pacer either releases a
   unit (Send), drops one by name (Drop), or names a wake time strictly
   after now (Wake(at)); and a wake it names is one at which, with nothing
   new offered or observed, it will release or drop. A poll that answers
   Wake(now) spins the driver (the test that spun forever); one that answers
   nothing while a unit waits stalls it until some other event.

   Step form (TRANSPORT_PRIMITIVES 8.3): Step(s, e), e.k in
     Offer(now, cls, bits)   a unit for a class queue (ctl is never held)
     Observe(now, r)          the budget's rate (0 = no rate in force)
     Poll(now)                -> Send(cls) | Drop(cls, "pace_stale") | Wake(at) | Idle
   The take rule is PacerBucket's `spec` (strict class order, floor reset on
   a lift, bulk in units of at most 4 kbit), in continuous time:
     refill  tok  += r per ms, <= 250 ms of r; ftok += max(r/10, 8) per ms,
             <= 100 ms of it (only while a rate is in force)
     audio   tok >= 0, or tok + 20 ms of r >= bits
     video   tok - bits >= 40 ms of r
     bulk    tok - bits >= 120 ms of r, else ftok >= 0 (any size)
     a head past its deadline is dropped at the dequeue (audio 400 ms,
     video 800 ms; control and bulk have none)

   Variants (how the wake is named when the head cannot go yet):
     "spec"      the poll tries every class in order (as PacerBucket's spec
                 serves a, then v, then b): the first class whose head is
                 past its deadline (Drop) or fits (Send) is served; else the
                 wake is the MINIMUM over all heads of each head's earliest
                 of: the time it fits (ceiling division; never, when the
                 bucket's depth cannot hold it), the floor's time (bulk), and
                 its deadline drop (the code on s47 after its 20 ms cap fix)
     "toponly"   the same rule for the top class's head only (the first
                 PacerWake spec)
     "cap20"     spec, but every wake capped at now + 20 ms (the code before
                 its fix)
     "floordiv"  the same with floor division: a deficit under one ms of
                 refill names Wake(now)
     "mainonly"  the main bucket's time only: no depth cap, no floor, no
                 deadline (a head that cannot fit is woken again and again)
     "idle"      answers Idle when the head cannot go (no wake named)

   Scale: 1 token = 1 bit, time in ms; r in {64, 16} bit/ms (64 and
   16 kbit/s). Audio 2,000 bit (a 40 ms chunk of 245 B), video 9,600
   (1,200 B), bulk 4,000 (the 4 kbit unit), control 8,000.               *)
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS Variant, Rates, MaxOffers, MaxObs, QCap, Steps, H

Inf == 1000000
Max(a, b) == IF a > b THEN a ELSE b
Min(a, b) == IF a < b THEN a ELSE b
CeilDiv(a, b) == IF a <= 0 THEN 0 ELSE (a + b - 1) \div b
Div(a, b) == IF Variant = "floordiv" THEN (IF a <= 0 THEN 0 ELSE a \div b) ELSE CeilDiv(a, b)

Classes == <<"ctl", "aud", "vid", "bulk">>
Bits(c) == CASE c = "ctl" -> 8000 [] c = "aud" -> 2000 [] c = "vid" -> 9600 [] OTHER -> 4000
Life(c) == CASE c = "aud" -> 400 [] c = "vid" -> 800 [] OTHER -> Inf
Depth(r) == 250 * r
VRes(r)  == 40 * r
BRes(r)  == 120 * r
ABor(r)  == 20 * r
FlR(r)   == Max(r \div 10, 8)
FlDepth(r) == 100 * FlR(r)

\* ================================================================ the core
Init0 == [rate |-> 0, tok |-> 0, ftok |-> 0, last |-> 0,
          q |-> [c \in {"aud", "vid", "bulk"} |-> <<>>]]

Refill(s, now) ==
  IF s.rate = 0 THEN [s EXCEPT !.last = now, !.tok = 0]
  ELSE [s EXCEPT !.last = now,
                 !.tok = Min(s.tok + s.rate * (now - s.last), Depth(s.rate)),
                 !.ftok = Min(s.ftok + FlR(s.rate) * (now - s.last), FlDepth(s.rate))]

\* can the head (class c, bits b) go now? <<ok, tok', ftok'>>
Take(c, b, tk, fk, r) ==
  CASE r = 0      -> <<TRUE, tk, fk>>
    [] c = "aud"  -> IF tk >= 0 \/ tk + ABor(r) >= b THEN <<TRUE, tk - b, fk>> ELSE <<FALSE, tk, fk>>
    [] c = "vid"  -> IF tk - b >= VRes(r) THEN <<TRUE, tk - b, fk>> ELSE <<FALSE, tk, fk>>
    [] OTHER      -> IF tk - b >= BRes(r) THEN <<TRUE, tk - b, fk>>
                     ELSE IF fk >= 0 THEN <<TRUE, tk - b, fk - b>> ELSE <<FALSE, tk, fk>>

\* the main bucket's level the head needs
Need(c, b, r) == CASE c = "aud" -> Min(0, b - ABor(r)) [] c = "vid" -> b + VRes(r) [] OTHER -> b + BRes(r)

\* ms until the head can go, by variant (Inf: never, by this route)
MainWait(c, b, s) ==
  LET n == Need(c, b, s.rate) IN
  IF Variant /= "mainonly" /\ n > Depth(s.rate) THEN Inf ELSE Div(n - s.tok, s.rate)
FloorWait(s) == IF Variant = "mainonly" THEN Inf ELSE Div(-s.ftok, FlR(s.rate))
WaitFor(u, s, now) ==
  LET m  == MainWait(u.c, u.b, s)
      f  == IF u.c = "bulk" THEN FloorWait(s) ELSE Inf
      dl == IF Variant = "mainonly" \/ u.dl >= Inf THEN Inf ELSE u.dl + 1 - now
  IN Min(m, Min(f, dl))

Top(s) == IF s.q["aud"] /= <<>> THEN "aud" ELSE IF s.q["vid"] /= <<>> THEN "vid"
          ELSE IF s.q["bulk"] /= <<>> THEN "bulk" ELSE "none"

\* spec: the first class (in order) whose head is stale or fits; "none" if none
Ready(s1, now) ==
  LET ok(c) == s1.q[c] /= <<>> /\ (now > Head(s1.q[c]).dl
                                   \/ Take(c, Head(s1.q[c]).b, s1.tok, s1.ftok, s1.rate)[1])
  IN IF ok("aud") THEN "aud" ELSE IF ok("vid") THEN "vid" ELSE IF ok("bulk") THEN "bulk" ELSE "none"
HeadWait(s1, c, now) == IF s1.q[c] = <<>> THEN Inf ELSE WaitFor(Head(s1.q[c]), s1, now)
AllWait(s1, now) == Min(HeadWait(s1, "aud", now), Min(HeadWait(s1, "vid", now), HeadWait(s1, "bulk", now)))
Cap(w) == IF Variant = "cap20" THEN Min(w, 20) ELSE w
Serve(s1, c, now) ==
  LET u == Head(s1.q[c]) IN
  IF now > u.dl
  THEN [s |-> [s1 EXCEPT !.q[c] = Tail(s1.q[c])], out |-> [k |-> "Drop", cls |-> c, why |-> "pace_stale"]]
  ELSE LET tk == Take(c, u.b, s1.tok, s1.ftok, s1.rate) IN
       [s |-> [s1 EXCEPT !.tok = tk[2], !.ftok = tk[3], !.q[c] = Tail(s1.q[c])], out |-> [k |-> "Send", cls |-> c]]
PollAll(s, now) ==
  LET s1 == Refill(s, now) c == Ready(s1, now) IN
  IF c /= "none" THEN Serve(s1, c, now)
  ELSE IF Top(s1) = "none" THEN [s |-> s1, out |-> [k |-> "Idle"]]
  ELSE LET w == Cap(AllWait(s1, now)) IN
       [s |-> s1, out |-> [k |-> "Wake", at |-> IF w >= Inf THEN Inf ELSE now + w]]

Step(s, e) ==
  IF e.k = "Poll" /\ Variant \in {"spec", "cap20"} THEN PollAll(s, e.now) ELSE
  CASE e.k = "Offer" /\ e.cls = "ctl" ->            \* never held: out at once, charged
         LET s1 == Refill(s, e.now) IN
         [s |-> [s1 EXCEPT !.tok = IF s1.rate = 0 THEN 0 ELSE s1.tok - Bits("ctl")],
          out |-> [k |-> "Send", cls |-> "ctl"]]
    [] e.k = "Offer" ->
         IF Len(s.q[e.cls]) >= QCap
         THEN [s |-> s, out |-> [k |-> "Drop", cls |-> e.cls, why |-> "pace_overflow"]]
         ELSE [s |-> [s EXCEPT !.q[e.cls] = Append(s.q[e.cls],
                                  [c |-> e.cls, b |-> Bits(e.cls), dl |-> IF Life(e.cls) >= Inf THEN Inf
                                                                          ELSE e.now + Life(e.cls)])],
               out |-> [k |-> "None"]]
    [] e.k = "Observe" ->
         LET s1 == Refill(s, e.now) IN
         [s |-> [s1 EXCEPT !.rate = e.r,
                           !.tok = IF e.r = 0 THEN 0 ELSE Min(s1.tok, Depth(e.r)),
                           \* the floor resets on a lift (a fresh budget starts clean)
                           !.ftok = IF e.r = 0 THEN 0 ELSE IF s1.rate = 0 THEN FlDepth(e.r)
                                    ELSE Min(s1.ftok, FlDepth(e.r))],
          out |-> [k |-> "None"]]
    [] e.k = "Poll" ->
         LET s1 == Refill(s, e.now) c == Top(s1) IN
         IF c = "none" THEN [s |-> s1, out |-> [k |-> "Idle"]]
         ELSE LET u == Head(s1.q[c]) IN
              IF e.now > u.dl
              THEN [s |-> [s1 EXCEPT !.q[c] = Tail(s1.q[c])], out |-> [k |-> "Drop", cls |-> c, why |-> "pace_stale"]]
              ELSE LET tk == Take(c, u.b, s1.tok, s1.ftok, s1.rate) IN
                   IF tk[1] THEN [s |-> [s1 EXCEPT !.tok = tk[2], !.ftok = tk[3], !.q[c] = Tail(s1.q[c])],
                                  out |-> [k |-> "Send", cls |-> c]]
                   ELSE IF Variant = "idle" THEN [s |-> s1, out |-> [k |-> "Idle"]]
                   ELSE LET w == WaitFor(u, s1, e.now) IN
                        [s |-> s1, out |-> [k |-> "Wake", at |-> IF w >= Inf THEN Inf ELSE e.now + w]]
    [] OTHER -> [s |-> s, out |-> [k |-> "None"]]

\* ================================================================ the world (the PacerTask driver)
VARIABLES core, now, mustPoll, wakeAt, woken, offers, nobs, obs
vars == <<core, now, mustPoll, wakeAt, woken, offers, nobs, obs>>

Obs0 == [spun |-> FALSE, silent |-> FALSE, idleWake |-> FALSE, waked |-> FALSE, staleDrop |-> FALSE,
         floorSend |-> FALSE, lowRate |-> FALSE, timerFired |-> FALSE, neverWake |-> FALSE]

Empty(s) == \A c \in {"aud", "vid", "bulk"} : s.q[c] = <<>>

Init == /\ core = Init0 /\ now = 0 /\ mustPoll = FALSE /\ wakeAt = -1 /\ woken = FALSE
        /\ offers = 0 /\ nobs = 0 /\ obs = Obs0

\* the driver polls after every event, and again after every Send or Drop
EnvPoll ==
  /\ mustPoll
  /\ LET r == Step(core, [k |-> "Poll", now |-> now]) o == r.out IN
     /\ core' = r.s
     /\ mustPoll' = (o.k \in {"Send", "Drop"})
     /\ wakeAt' = IF o.k = "Wake" THEN o.at ELSE -1
     /\ woken' = FALSE
     /\ obs' = [obs EXCEPT
          !.spun = obs.spun \/ (o.k = "Wake" /\ o.at <= now),
          !.silent = obs.silent \/ (o.k = "Idle" /\ ~Empty(core)),
          !.idleWake = obs.idleWake \/ (woken /\ o.k \notin {"Send", "Drop"}),
          !.neverWake = obs.neverWake \/ (o.k = "Wake" /\ o.at >= Inf),
          !.waked = obs.waked \/ o.k = "Wake",
          !.staleDrop = obs.staleDrop \/ (o.k = "Drop" /\ o.why = "pace_stale"),
          !.floorSend = obs.floorSend \/ (o.k = "Send" /\ o.cls = "bulk" /\ core.rate > 0
                                          /\ r.s.ftok < core.ftok)]
     /\ UNCHANGED <<now, offers, nobs>>

Event(e) ==
  /\ ~mustPoll
  /\ LET r == Step(core, e) IN core' = r.s
  /\ mustPoll' = TRUE /\ woken' = FALSE

EnvOffer ==
  /\ offers < MaxOffers
  /\ \E c \in {"ctl", "aud", "vid", "bulk"} :
       /\ Event([k |-> "Offer", now |-> now, cls |-> c])
       /\ offers' = offers + 1
       /\ UNCHANGED <<now, wakeAt, obs, nobs>>

EnvObserve ==
  /\ nobs < MaxObs
  /\ \E r \in Rates \cup {0} :
       /\ r /= core.rate /\ nobs' = nobs + 1
       /\ Event([k |-> "Observe", now |-> now, r |-> r])
       /\ obs' = [obs EXCEPT !.lowRate = obs.lowRate \/ (r > 0 /\ r < 64)]
       /\ UNCHANGED <<now, offers, wakeAt>>

\* time passes without the timer firing (an event may come next)
EnvAdvance ==
  /\ ~mustPoll
  /\ \E d \in Steps :
       /\ now + d <= H
       /\ (wakeAt < 0 \/ now + d < wakeAt)
       /\ now' = now + d
       /\ UNCHANGED <<core, mustPoll, wakeAt, woken, offers, nobs, obs>>

\* the timer fires at the named wake
EnvTimer ==
  /\ ~mustPoll /\ wakeAt >= 0 /\ wakeAt <= H
  /\ now' = Max(now, wakeAt)
  /\ mustPoll' = TRUE /\ woken' = TRUE /\ wakeAt' = -1
  /\ obs' = [obs EXCEPT !.timerFired = TRUE]
  /\ UNCHANGED <<core, offers, nobs>>

Next == EnvPoll \/ EnvOffer \/ EnvObserve \/ EnvAdvance \/ EnvTimer
Spec == Init /\ [][Next]_vars

\* ================================================================ properties
TypeOK == \A c \in {"aud", "vid", "bulk"} : Len(core.q[c]) <= QCap
\* a poll on a non-empty pacer releases, drops, or names a wake strictly after now
PacerAlwaysProgressesOrSleeps == ~obs.spun /\ ~obs.silent
\* a wake it names is one at which (nothing new having happened) it releases or drops
WakeIsProductive == ~obs.idleWake
\* it never sleeps for ever on a waiting unit
NoEndlessSleep == ~obs.neverWake
ReachWake        == ~obs.waked
ReachTimerFired  == ~obs.timerFired
ReachStaleDrop   == ~obs.staleDrop
ReachFloorSend   == ~obs.floorSend
ReachLowRate     == ~obs.lowRate
=============================================================================
