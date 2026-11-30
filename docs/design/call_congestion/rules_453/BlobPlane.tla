------------------------------ MODULE BlobPlane ------------------------------
(* M-B (EDGE_47_FILES_DESIGN.md Part 1, B.4 PullBook, B.7 ServeBook, B.8 the
   revocation rule; s47/blob). One puller P pulls a row's chunks from two
   holders: H1, honest, whose ServeBook asks its own store may_serve_blob for
   every want; and H2, hostile, which can send misses and words of any kind.
   P's own store answers the plan and the adopts.

   Server core (at H1), one want at a time:
     S1 ask every time: the want is answered from the store's answer to THIS
        want ("askonce": the first Yes for the blob is cached)
     S2 every non-Yes (No, Waiting, Defer, Absent) is ONE identical miss with
        the one hint ("reasons": the miss names the answer)
   Pull core (at P):
     plan: Ready | Waiting | Defer park the pull (a wait); No ends it Refused
       (the only refusal: its own store's). "ladder": the third wait refuses.
     want: a pending chunk to a holder that is not retired and has not
       missed it this pull; no such holder -> park NoHolder (a wait), woken by
       the store's mark or the park backoff (holders re-asked, misses reset)
     piece: received into memory, never awaiting the store ("awaitstore": a
       piece that arrives while an adopt is out is dropped and re-wanted)
     verify + adopt: one adopt out at a time; the first verified copy of a
       chunk is adopted, a later copy is dropped ("dupadopt": adopted again)
     miss: frees the want; never ends a pull ("holdergone": a miss or word
       from any holder that the row is withdrawn ends the pull Refused)
     silence: a holder is retired only after Windows x PieceSilence ticks
       with no answer to ANY of its wants since its oldest unanswered one
       ("timerstrike": one want unanswered for PieceSilence retires it, though
       it answers its other wants: every timeout a strike)
   The world: H1 serves one want a tick, in order; its store may answer
   not-yet a bounded number of times; the row may leave P's audience at H1
   (H1's store then answers No) and P's own store may come to answer No. *)
EXTENDS Integers, FiniteSets, Sequences

CONSTANTS Variant, Chunks, PieceSilence, Windows, MaxNotYes, H

Max2(a, b) == IF a > b THEN a ELSE b

Holders == {"H1", "H2"}
NotYes == {"No", "Waiting", "Defer", "Absent"}
\* the miss as the wire carries it (S2: no reason, one hint)
MissWire(ans) == IF Variant = "reasons" THEN [hint |-> 2000, why |-> ans] ELSE [hint |-> 2000, why |-> "none"]

\* ---------------------------------------------------------------- the server core at H1
S0 == [q |-> <<>>, cache |-> FALSE]          \* q: wants waiting, oldest first: [c, tag]
ServeOne(s, ans) ==                          \* ans: the store's answer to this want
  LET w == Head(s.q)
      yes == IF Variant = "askonce" /\ s.cache THEN TRUE ELSE ans = "Yes"
  IN [s |-> [s EXCEPT !.q = Tail(s.q), !.cache = s.cache \/ ans = "Yes"],
      out |-> [k |-> IF yes THEN "Piece" ELSE "Miss", c |-> w.c, tag |-> w.tag, from |-> "H1",
               word |-> "none", wire |-> IF yes THEN [hint |-> 0, why |-> "none"] ELSE MissWire(ans)]]

\* ---------------------------------------------------------------- the pull core at P
P0 == [st |-> "plan", waits |-> 0,
       ch |-> [c \in Chunks |-> "pend"],          \* pend | want | got | adopted
       wantOf |-> [c \in Chunks |-> {}],          \* holders a live want for c is out to
       missed |-> [h \in Holders |-> {}],         \* chunks this holder missed, this pull
       retired |-> {}, lastAns |-> [h \in Holders |-> -1], wantAt |-> [c \in Chunks |-> -1],
       adopting |-> 0, tag |-> 0]
\* when h's oldest live want went out (-1: none)
Oldest(s, h) == LET ws == {s.wantAt[c] : c \in {d \in Chunks : h \in s.wantOf[d]}} IN
                IF ws = {} THEN -1 ELSE CHOOSE m \in ws : \A o \in ws : m <= o

Usable(s, h, c) == h \notin s.retired /\ c \notin s.missed[h] /\ h \notin s.wantOf[c]
Running(s) == s.st = "run"
EndRefused(s, why) == [s EXCEPT !.st = "refused:" \o why]
Park(s) == IF Variant = "ladder" /\ s.waits >= 2 THEN EndRefused(s, "ladder")
           ELSE [s EXCEPT !.st = "parked", !.waits = s.waits + 1]

\* ================================================================ the world
VARIABLES p, srv, toH1, toP, t, notYes, inAud, ownNo, adoptCount, obs, busy
vars == <<p, srv, toH1, toP, t, notYes, inAud, ownNo, adoptCount, obs, busy>>

Obs0 == [servedOutside |-> FALSE, refusedBy |-> "none", distinct |-> FALSE, droppedBusy |-> FALSE,
         retiredAnswering |-> FALSE, missSeen |-> FALSE, waitSeen |-> FALSE, revoked |-> FALSE,
         dupSeen |-> FALSE]

Init == /\ p = P0 /\ srv = S0 /\ toH1 = <<>> /\ toP = <<>> /\ t = 0 /\ notYes = 0
        /\ inAud = TRUE /\ ownNo = FALSE /\ adoptCount = [c \in Chunks |-> 0] /\ obs = Obs0
        /\ busy = FALSE

\* P's own store answers the plan (or a parked pull's re-ask, on its mark or the backoff)
EnvPlan == /\ p.st \in {"plan", "parked"} /\ t < H
           /\ \E a \in {"Ready", "Waiting", "Defer"} \cup (IF ownNo THEN {"No"} ELSE {}) :
                /\ p' = CASE a = "No" -> EndRefused(p, "own")
                          [] a = "Ready" -> [p EXCEPT !.st = "run", !.missed = [h \in Holders |-> {}],
                                                      !.retired = {}]
                          [] OTHER -> Park(p)
                /\ obs' = [obs EXCEPT !.refusedBy = IF a = "No" THEN "own"
                                                    ELSE IF Variant = "ladder" /\ p.waits >= 2 /\ a /= "Ready"
                                                    THEN "wait" ELSE obs.refusedBy,
                                      !.waitSeen = obs.waitSeen \/ a \in {"Waiting", "Defer"}]
           /\ UNCHANGED <<srv, toH1, toP, t, notYes, inAud, ownNo, adoptCount, busy>>

\* P wants a pending chunk of a usable holder; none usable -> park NoHolder (a wait)
EnvWant == /\ Running(p) /\ t < H
           /\ \E c \in Chunks :
                /\ p.ch[c] \in {"pend", "want"}
                /\ IF \E h \in Holders : Usable(p, h, c)
                   THEN \E h \in {x \in Holders : Usable(p, x, c)} :
                          /\ p' = [p EXCEPT !.ch[c] = "want", !.wantOf[c] = @ \cup {h}, !.tag = @ + 1,
                                            !.wantAt[c] = t]
                          /\ toH1' = IF h = "H1" THEN Append(toH1, [c |-> c, tag |-> p.tag + 1]) ELSE toH1
                          \* endgame: a second want for one chunk only when nothing else is pending
                          /\ (p.wantOf[c] /= {} => \A d \in Chunks \ {c} : p.ch[d] \in {"got", "adopted"})
                          /\ UNCHANGED obs
                   ELSE /\ p.ch[c] = "pend" /\ p' = Park(p) /\ toH1' = toH1
                        /\ obs' = [obs EXCEPT !.refusedBy = IF Variant = "ladder" /\ p.waits >= 2
                                                            THEN "wait" ELSE obs.refusedBy]
           /\ UNCHANGED <<srv, toP, t, notYes, inAud, ownNo, adoptCount, busy>>

\* H1's ServeBook takes a want into its queue (bounded)
EnvH1Recv == /\ toH1 /= <<>> /\ Len(srv.q) < 2
             /\ srv' = [srv EXCEPT !.q = Append(@, Head(toH1))] /\ toH1' = Tail(toH1)
             /\ UNCHANGED <<p, toP, t, notYes, inAud, ownNo, adoptCount, obs, busy>>

\* H1 serves one want a tick; its store answers this want
EnvServe == /\ srv.q /= <<>> /\ ~busy /\ busy' = TRUE
            /\ \E ans \in (IF inAud THEN {"Yes"} \cup (IF notYes < MaxNotYes THEN {"Waiting", "Defer", "Absent"} ELSE {})
                           ELSE {"No"}) :
                 LET x == ServeOne(srv, ans) IN
                 /\ srv' = x.s /\ toP' = Append(toP, x.out)
                 /\ notYes' = notYes + (IF ans \in {"Waiting", "Defer", "Absent"} THEN 1 ELSE 0)
                 /\ obs' = [obs EXCEPT
                      !.servedOutside = obs.servedOutside \/ (x.out.k = "Piece" /\ ~inAud),
                      !.distinct = obs.distinct \/ (x.out.k = "Miss" /\ x.out.wire /= MissWire("No"))]
            /\ UNCHANGED <<p, toH1, t, inAud, ownNo, adoptCount>>

\* H2, hostile: a miss for any chunk, or a word that the row is withdrawn
EnvH2 == /\ t < H /\ Running(p)
         /\ \E c \in Chunks, w \in {"miss", "withdrawn"} :
              toP' = Append(toP, [k |-> "Miss", c |-> c, tag |-> 0, from |-> "H2", word |-> w,
                                  wire |-> [hint |-> 2000, why |-> "none"]])
         /\ UNCHANGED <<p, srv, toH1, t, notYes, inAud, ownNo, adoptCount, obs, busy>>

\* a frame reaches P
EnvToP ==
  /\ toP /= <<>>
  /\ LET f == Head(toP) h == f.from c == f.c IN
     /\ toP' = Tail(toP)
     /\ CASE ~Running(p) -> UNCHANGED <<p, obs, adoptCount>>
          [] f.k = "Piece" /\ p.ch[c] \in {"got", "adopted"} ->       \* a later copy
               /\ IF Variant = "dupadopt"
                  THEN /\ adoptCount' = [adoptCount EXCEPT ![c] = @ + 1]
                       /\ obs' = [obs EXCEPT !.dupSeen = TRUE]
                  ELSE /\ adoptCount' = adoptCount /\ obs' = [obs EXCEPT !.dupSeen = TRUE]
               /\ p' = [p EXCEPT !.lastAns[h] = t]
          [] f.k = "Piece" /\ Variant = "awaitstore" /\ p.adopting > 0 ->  \* awaits the store: dropped
               /\ p' = [p EXCEPT !.ch[c] = "pend", !.wantOf[c] = {}, !.wantAt[c] = -1, !.lastAns[h] = t]
               /\ obs' = [obs EXCEPT !.droppedBusy = TRUE] /\ UNCHANGED adoptCount
          [] f.k = "Piece" /\ p.adopting /= 0 ->                     \* held in memory until the adopt slot frees
               /\ p' = [p EXCEPT !.ch[c] = "got", !.wantOf[c] = {}, !.wantAt[c] = -1, !.lastAns[h] = t]
               /\ UNCHANGED <<obs, adoptCount>>
          [] f.k = "Piece" ->
               /\ p' = [p EXCEPT !.ch[c] = "got", !.wantOf[c] = {}, !.wantAt[c] = -1, !.adopting = c,
                                 !.lastAns[h] = t]
               /\ UNCHANGED <<obs, adoptCount>>
          [] OTHER ->                                                      \* a miss
               /\ IF Variant = "holdergone" /\ f.word = "withdrawn"
                  THEN /\ p' = EndRefused(p, "holder")
                       /\ obs' = [obs EXCEPT !.refusedBy = "holder", !.missSeen = TRUE]
                  ELSE /\ p' = [p EXCEPT !.missed[h] = @ \cup {c}, !.lastAns[h] = t,
                                         !.wantOf[c] = @ \ {h},
                                         !.ch[c] = IF p.ch[c] = "want" /\ p.wantOf[c] \subseteq {h} THEN "pend" ELSE @]
                       /\ obs' = [obs EXCEPT !.missSeen = TRUE]
               /\ UNCHANGED adoptCount
  /\ UNCHANGED <<srv, toH1, t, notYes, inAud, ownNo, busy>>

\* P's own store answers the adopt (one out at a time)
EnvAdopt == /\ p.adopting /= 0 /\ Running(p) /\ p.ch[p.adopting] = "got"
            /\ \E a \in {"Admitted"} \cup (IF ownNo THEN {"No"} ELSE {}) :
                 IF a = "No"
                 THEN /\ p' = EndRefused(p, "own") /\ obs' = [obs EXCEPT !.refusedBy = "own"]
                      /\ UNCHANGED adoptCount
                 ELSE LET c == p.adopting IN
                      /\ p' = [p EXCEPT !.ch[c] = "adopted", !.adopting = 0,
                                        !.st = IF \A d \in Chunks \ {c} : p.ch[d] = "adopted" THEN "complete" ELSE @]
                      /\ adoptCount' = [adoptCount EXCEPT ![c] = @ + 1]
                      /\ UNCHANGED obs
            /\ UNCHANGED <<srv, toH1, toP, t, notYes, inAud, ownNo, busy>>

\* the clock, and silence. Time passes only when the honest holder has answered
\* what it can this tick (one want a tick) and every frame in flight has landed.
EnvTick == /\ t < H /\ toP = <<>> /\ toH1 = <<>> /\ (srv.q = <<>> \/ busy)
           /\ t' = t + 1 /\ busy' = FALSE
           /\ LET silent(h) == IF Variant = "timerstrike"
                               THEN \E c \in Chunks : h \in p.wantOf[c] /\ t + 1 - p.wantAt[c] >= PieceSilence
                               ELSE Oldest(p, h) >= 0
                                    /\ t + 1 - Max2(Oldest(p, h), p.lastAns[h]) >= Windows * PieceSilence
                  goes == {h \in Holders : silent(h) /\ h \notin p.retired}
                  nxt == [p EXCEPT !.retired = @ \cup goes,
                                   !.wantOf = [c \in Chunks |-> @[c] \ goes],
                                   !.ch = [c \in Chunks |-> IF @[c] = "want" /\ p.wantOf[c] \subseteq goes THEN "pend" ELSE @[c]]]
                  \* a got chunk takes the free adopt slot
                  ready == {c \in Chunks : nxt.ch[c] = "got" /\ c /= nxt.adopting}
              IN /\ p' = IF nxt.adopting = 0 /\ ready /= {} THEN [nxt EXCEPT !.adopting = CHOOSE c \in ready : TRUE]
                         ELSE nxt
                 /\ obs' = [obs EXCEPT !.retiredAnswering = obs.retiredAnswering \/
                                       ("H1" \in goes /\ p.lastAns["H1"] >= t)]
           /\ UNCHANGED <<srv, toH1, toP, notYes, inAud, ownNo, adoptCount>>

\* the row leaves P's audience: H1's store answers No; later P's own store does too
EnvRevoke == /\ inAud /\ inAud' = FALSE /\ obs' = [obs EXCEPT !.revoked = TRUE]
             /\ UNCHANGED <<p, srv, toH1, toP, t, notYes, ownNo, adoptCount, busy>>
EnvOwnNo == /\ ~inAud /\ ~ownNo /\ ownNo' = TRUE
            /\ UNCHANGED <<p, srv, toH1, toP, t, notYes, inAud, adoptCount, obs, busy>>

Next == EnvPlan \/ EnvWant \/ EnvH1Recv \/ EnvServe \/ EnvH2 \/ EnvToP \/ EnvAdopt \/ EnvTick
        \/ EnvRevoke \/ EnvOwnNo
Spec == Init /\ [][Next]_vars

TypeOK == Len(srv.q) <= 2
\* a chunk is never served for a want its row's audience does not cover now
NoChunkServedOutsideItsRowAudience == ~obs.servedOutside
\* only P's own store's No ends a pull: no peer frame does
OnlyOwnStoreEndsPull == obs.refusedBy \in {"none", "own"} /\ (p.st = "refused:own" => ownNo)
\* a wait (Waiting, Defer, NoHolder) never turns into a refusal
WaitNeverRefusal == obs.refusedBy /= "wait"
\* every non-Yes at the server is one identical miss
EveryNonYesIsOneMiss == ~obs.distinct
\* the receive path never awaits the store
ReceiveNeverAwaitsStore == ~obs.droppedBusy
\* every verified chunk is adopted at most once
EveryVerifiedChunkAdoptedOnce == \A c \in Chunks : adoptCount[c] <= 1
\* an honest holder that keeps answering is never retired for silence
HonestAnsweringNotRetired == ~obs.retiredAnswering
\* the pull completes while the honest holder answers and the row stays in audience
\* (at the bound: the pull is complete, or it still runs with the honest holder usable)
PullProgressesWhileAnyHonestHolderAnswers ==
  (t >= H /\ inAud) => (p.st = "complete" \/ (p.st \in {"run", "parked", "plan"} /\ "H1" \notin p.retired))
ReachMiss    == ~obs.missSeen
ReachWait    == ~obs.waitSeen
ReachRevoked == ~(obs.revoked /\ ownNo)
ReachComplete == p.st /= "complete"
ReachDup     == ~obs.dupSeen
=============================================================================
