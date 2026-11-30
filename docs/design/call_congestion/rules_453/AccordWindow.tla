----------------------------- MODULE AccordWindow -----------------------------
(* The accord window (#1039; s47/replicate 11593834, src/mesh/replicate.rs
   on_accord_row :1653, on_accord_object :1689, the re-offers :1735-1765,
   on_accord_row_applied, on_applied_object, close_accord_window :1813,
   link_up :752). It deliberately relaxes Replication.tla's NoUnsolicitedApply:
   from link keying until the peer's first Have, Want or Miss, unasked Row and
   Object frames are handed to the store's door, bounded to MAX_ACCORD_STATEMENTS
   (64) statements and MAX_ACCORD_BYTES (256 KiB) in all, with at most
   MAX_ACCORD_BUFFERED (8) objects buffered. A waiting object is offered
   again after each kept row, a waiting row after each kept object, and
   everything still waiting once more when the window closes; what still
   waits after that is dropped.

   The honest accord set here: rows X1 (a key record), X2 (the seat binding,
   signed by X1's key: the old door keeps X2 only once X1 is held) and one
   object O of two statements that cites X1 (kept only once X1 is held). The
   sender sends it in either order (O first, or the rows first). A hostile
   peer may add rows and objects past every bound, and frames after the
   close. The store answers each offer asynchronously, in any order. The
   window closes at the peer's first Have (any time). Scaled bounds:
   MaxStmts statements (1 unit of bytes each), MaxBuf objects.

   Variants:
     "code"       as read at 11593834
     "noreoffer"  no re-offer after a kept item
     "nofinal"    no final offer at the close
     "split"      the object's statements are sent as separate rows
     "fixed"      s47/replicate 452a64ba: a waiter that answers Waiting after
                  the close stays in the buffer (no final_try); any kept row or
                  object re-offers every waiter of the other kind; a sweep drops
                  what still waits once the window is closed and nothing of it
                  is at the store
     "fixed2"     fixed, but a kept item re-offers every waiter of BOTH kinds
                  (a row that waits on a row is offered again when it lands)
     "spec"       as code, but a final answer that still waits is dropped only
                  when nothing else is in flight; a kept item re-offers the
                  waiting ones, final or not (the close never races an
                  in-flight row the object waits on)                      *)
EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS Variant, Order, MaxStmts, MaxBuf, MaxExtra, Relink

Honest == IF Variant = "split"
          THEN IF Order = "objfirst" THEN <<"O1", "O2", "X1", "X2">> ELSE <<"X1", "X2", "O1", "O2">>
          ELSE IF Order = "objfirst" THEN <<"O", "X1", "X2">> ELSE <<"X1", "X2", "O">>
Kind(i) == IF i \in {"O", "BigO"} \cup {"Ob" \o ToString(n) : n \in 1..9} THEN "obj" ELSE "row"
Stmts(i) == CASE i = "O" -> 2 [] i = "BigO" -> MaxStmts + 1 [] OTHER -> 1

\* ---------------------------------------------------------------- the store
\* keeps O once X1 is held; O1/O2 (split halves) are refused as rows; X1, X2
\* and hostile rows are kept (hostile objects wait for ever)
Answer(i, held) ==
  CASE i = "O" -> IF "X1" \in held THEN "kept" ELSE "waiting"
    [] i = "X2" -> IF "X1" \in held THEN "kept" ELSE "waiting"
    [] i \in {"O1", "O2"} -> "refused"
    [] Kind(i) = "obj" -> "waiting"
    [] OTHER -> "kept"

\* ---------------------------------------------------------------- the session
S0 == [open |-> TRUE, n |-> 0, buf |-> [i \in {} |-> [inflight |-> FALSE, final |-> FALSE]]]

InFlight(s) == {i \in DOMAIN s.buf : s.buf[i].inflight}
Objs(s) == {i \in DOMAIN s.buf : Kind(i) = "obj"}

\* an unasked frame arrives; returns <<state, offers>>
OnFrame(s, i) ==
  IF ~s.open THEN <<s, {}>>
  ELSE IF s.n + Stmts(i) > MaxStmts \/ (Kind(i) = "obj" /\ Cardinality(Objs(s)) >= MaxBuf) THEN <<s, {}>>
  ELSE <<[s EXCEPT !.n = @ + Stmts(i),
                   !.buf = [x \in DOMAIN s.buf \cup {i} |->
                              IF x = i THEN [inflight |-> TRUE, final |-> FALSE] ELSE s.buf[x]]], {i}>>

\* re-offer the waiting items of kind k (final ones too under spec)
Reoffer(s, k) ==
  LET w == {x \in DOMAIN s.buf : Kind(x) = k /\ ~s.buf[x].inflight
                                /\ (~s.buf[x].final \/ Variant \in {"spec", "fixed", "fixed2"})} IN
  <<[s EXCEPT !.buf = [x \in DOMAIN s.buf |-> IF x \in w THEN [s.buf[x] EXCEPT !.inflight = TRUE] ELSE s.buf[x]]], w>>

Drop(s, i) == [s EXCEPT !.buf = [x \in DOMAIN s.buf \ {i} |-> s.buf[x]]]

OnAnswer0(s, i, ans) ==
  IF ans = "kept"
  THEN LET s1 == Drop(s, i) IN
       IF Variant = "noreoffer" THEN <<s1, {}>>
       ELSE IF Variant \in {"fixed2", "spec"}
            THEN LET r1 == Reoffer(s1, "obj") r2 == Reoffer(r1[1], "row") IN <<r2[1], r1[2] \cup r2[2]>>
       ELSE Reoffer(s1, IF Kind(i) = "row" THEN "obj" ELSE "row")
  ELSE IF ans = "refused" THEN <<Drop(s, i), {}>>
  ELSE \* waiting
       IF ~s.buf[i].final \/ Variant \in {"fixed", "fixed2"} THEN <<[s EXCEPT !.buf[i].inflight = FALSE], {}>>
       ELSE IF Variant = "spec" /\ InFlight(s) \ {i} /= {} THEN <<[s EXCEPT !.buf[i].inflight = FALSE], {}>>
       ELSE <<Drop(s, i), {}>>

\* 452a64ba sweep_accord_window: closed and nothing at the store -> drop the waiters
Sweep(r) == IF Variant \in {"fixed", "fixed2"} /\ ~r[1].open /\ InFlight(r[1]) = {}
            THEN <<[r[1] EXCEPT !.buf = [x \in {} |-> [inflight |-> FALSE, final |-> FALSE]]], r[2]>>
            ELSE r
OnAnswer(s, i, ans) == Sweep(OnAnswer0(s, i, ans))

\* the peer's first Have, Want or Miss
OnClose(s) ==
  IF ~s.open THEN <<s, {}>>
  ELSE LET w == {x \in DOMAIN s.buf : ~s.buf[x].inflight} IN
       <<[s EXCEPT !.open = FALSE,
                   !.buf = [x \in DOMAIN s.buf |-> [final |-> TRUE,
                              inflight |-> s.buf[x].inflight \/ (x \in w /\ Variant /= "nofinal")]]],
         IF Variant = "nofinal" THEN {} ELSE w>>

\* a new link (LinkUp): the window opens again with fresh counts
OnLinkUp(s) == [open |-> TRUE, n |-> 0, buf |-> [i \in {} |-> [inflight |-> FALSE, final |-> FALSE]]]

\* ================================================================ the world
VARIABLES s, sent, extra, storeQ, held, applied, closes, links, obs
vars == <<s, sent, extra, storeQ, held, applied, closes, links, obs>>

Init == /\ s = S0 /\ sent = 0 /\ extra = 0 /\ storeQ = {} /\ held = {} /\ applied = 0
        /\ closes = 0 /\ links = 1
        /\ obs = [outside |-> FALSE, over |-> FALSE, reopenedByPeer |-> FALSE, finalDropped |-> FALSE]

Offer(off) == storeQ' = storeQ \cup off

\* the honest sender's next accord frame
EnvSendHonest == /\ sent < Len(Honest)
                 /\ LET i == Honest[sent + 1] r == OnFrame(s, i) IN
                    /\ s' = r[1] /\ Offer(r[2])
                    /\ applied' = applied + (IF r[2] /= {} THEN Stmts(i) ELSE 0)
                    /\ obs' = [obs EXCEPT !.outside = @ \/ (~s.open /\ r[2] /= {})]
                 /\ sent' = sent + 1
                 /\ UNCHANGED <<extra, held, closes, links>>

\* a hostile frame: a row, an object past the bound, more objects
EnvSendHostile == /\ extra < MaxExtra
                  /\ \E i \in {"E" \o ToString(extra + 1), "Ob" \o ToString(extra + 1), "BigO"} :
                       LET r == OnFrame(s, i) IN
                       /\ s' = r[1] /\ Offer(r[2])
                       /\ applied' = applied + (IF r[2] /= {} THEN Stmts(i) ELSE 0)
                       /\ obs' = [obs EXCEPT !.outside = @ \/ (~s.open /\ r[2] /= {})]
                  /\ extra' = extra + 1
                  /\ UNCHANGED <<sent, held, closes, links>>

EnvStore == /\ storeQ /= {}
            /\ \E i \in storeQ :
                 LET ans == Answer(i, held) r == OnAnswer(s, i, ans) IN
                 /\ s' = r[1] /\ storeQ' = (storeQ \ {i}) \cup r[2]
                 /\ held' = IF ans = "kept" THEN held \cup {i} ELSE held
                 /\ obs' = [obs EXCEPT !.finalDropped = @ \/ (ans = "waiting" /\ i \notin DOMAIN r[1].buf)]
            /\ UNCHANGED <<sent, extra, applied, closes, links>>

\* the sender's first Have follows its accord frames on the ordered link
EnvClose == /\ sent = Len(Honest)
            /\ LET r == OnClose(s) IN s' = r[1] /\ Offer(r[2])
            /\ closes' = closes + (IF s.open THEN 1 ELSE 0)
            /\ UNCHANGED <<sent, extra, held, applied, links, obs>>

\* a new link from the same peer (the driver feeds LinkUp)
EnvRelink == /\ Relink /\ links < 2 /\ ~s.open
             /\ s' = OnLinkUp(s) /\ links' = links + 1
             /\ obs' = [obs EXCEPT !.reopenedByPeer = TRUE]
             /\ UNCHANGED <<sent, extra, storeQ, held, applied, closes>>

Next == EnvSendHonest \/ EnvSendHostile \/ EnvStore \/ EnvClose \/ EnvRelink
Spec == Init /\ [][Next]_vars

TypeOK == s.n <= MaxStmts
\* (a) no unasked frame reaches the door outside the window
NoUnsolicitedApplyOutsideWindow == ~obs.outside
\* (b) applied and buffered stay inside the constants per window, whatever the peer sends
WindowBounded == s.n <= MaxStmts /\ Cardinality(Objs(s)) <= MaxBuf /\ applied <= links * MaxStmts
\* (c) the honest set within the bounds, the link up: at quiescence every item is held
Quiet == sent = Len(Honest) /\ ~s.open /\ storeQ = {} /\ links = 1 /\ extra = 0
AccordReachesAStranger == Quiet => {Honest[k] : k \in 1..Len(Honest)} \ {"O1", "O2"} \subseteq held
                                   /\ (Variant = "split" => "O" \in held)
\* (d) the window closes once per link, and nothing the peer sends on the link reopens it
WindowClosesOnce == closes <= links
ReachClosed      == closes = 0
ReachQuiet       == ~Quiet
ReachFinalDrop   == ~obs.finalDropped
ReachRelink      == ~obs.reopenedByPeer
=============================================================================
