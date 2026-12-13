------------------------------ MODULE PieceGate ------------------------------
(* The blob class's ticket gate (s47/budget b4fff343, pace.rs: PieceGate,
   PIECES_PER_LINK = 8, PIECES_PER_NODE = 32, BLOB_QUEUE = 64). A serve core
   offers a file piece to the pacer only with a ticket; a ticket is held from
   the offer until the piece is sent or dropped, released exactly once. At
   the queue bound a new piece is refused by name (pace_blob_full), never
   dropped silently and never by evicting an older piece.

   Scaled: PerLink, PerNode, QCap small. Two links.
   Step(s, e): e.k in Ask(link) | Offer(link) | Sent | Stale | Refused
   Variants:
     "spec"       a ticket is taken at Ask (if both counts allow), released
                  once on Sent, Stale or a refused offer
     "leakrefuse" a refused offer keeps its ticket (the gate shrinks)
     "evict"      a full queue drops its oldest piece (as the other classes
                  do) and releases that ticket                             *)
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS Variant, PerLink, PerNode, QCap, MaxAsks

Links == {"l1", "l2"}

Init0 == [tix |-> [l \in Links |-> 0], q |-> <<>>, held |-> {}]   \* held: asks granted, not yet offered

Total(s) == s.tix["l1"] + s.tix["l2"]

Step(s, e) ==
  CASE e.k = "Ask" ->
         IF s.tix[e.link] < PerLink /\ Total(s) < PerNode
         THEN [s |-> [s EXCEPT !.tix[e.link] = @ + 1, !.held = @ \cup {e.id}], out |-> "granted"]
         ELSE [s |-> s, out |-> "wait"]
    [] e.k = "Offer" /\ Len(s.q) < QCap ->
         [s |-> [s EXCEPT !.q = Append(@, [id |-> e.id, link |-> e.link]), !.held = @ \ {e.id}], out |-> "queued"]
    [] e.k = "Offer" /\ Variant = "evict" ->
         LET old == Head(s.q) IN
         [s |-> [s EXCEPT !.q = Append(Tail(@), [id |-> e.id, link |-> e.link]), !.held = @ \ {e.id},
                          !.tix[old.link] = @ - 1],
          out |-> "evicted"]
    [] e.k = "Offer" ->                               \* refused by name
         [s |-> [s EXCEPT !.held = @ \ {e.id},
                          !.tix[e.link] = IF Variant = "leakrefuse" THEN @ ELSE @ - 1],
          out |-> "refused"]
    [] e.k \in {"Sent", "Stale"} /\ s.q /= <<>> ->
         [s |-> [s EXCEPT !.q = Tail(@), !.tix[Head(s.q).link] = @ - 1], out |-> "released"]
    [] OTHER -> [s |-> s, out |-> "none"]

\* ================================================================ the world
VARIABLES core, asks, granted, done, obs
vars == <<core, asks, granted, done, obs>>

Init == /\ core = Init0 /\ asks = 0 /\ granted = [i \in {} |-> "l1"] /\ done = {}
        /\ obs = [evicted |-> FALSE, refused |-> FALSE, full |-> FALSE, doubleRel |-> FALSE]

EnvAsk == /\ asks < MaxAsks
          /\ \E l \in Links :
               LET x == Step(core, [k |-> "Ask", link |-> l, id |-> asks + 1]) IN
               /\ core' = x.s /\ asks' = asks + 1
               /\ granted' = IF x.out = "granted" THEN [i \in DOMAIN granted \cup {asks + 1} |->
                                                         IF i = asks + 1 THEN l ELSE granted[i]]
                             ELSE granted
               /\ obs' = [obs EXCEPT !.full = obs.full \/ (x.out = "wait")]
               /\ UNCHANGED done
EnvOffer == /\ \E i \in core.held :
                LET x == Step(core, [k |-> "Offer", link |-> granted[i], id |-> i]) IN
                /\ core' = x.s
                /\ obs' = [obs EXCEPT !.evicted = obs.evicted \/ x.out = "evicted",
                                      !.refused = obs.refused \/ x.out = "refused"]
                /\ done' = CASE x.out = "refused" -> done \cup {i}
                              [] x.out = "evicted" -> done \cup {Head(core.q).id}
                              [] OTHER -> done
            /\ UNCHANGED <<asks, granted>>
EnvSend == /\ core.q /= <<>>
           /\ \E k \in {"Sent", "Stale"} :
                LET id == Head(core.q).id x == Step(core, [k |-> k]) IN
                /\ core' = x.s /\ done' = done \cup {id}
                /\ obs' = [obs EXCEPT !.doubleRel = obs.doubleRel \/ id \in done]
           /\ UNCHANGED <<asks, granted>>

Next == EnvAsk \/ EnvOffer \/ EnvSend
Spec == Init /\ [][Next]_vars

TypeOK == Len(core.q) <= QCap
\* the counts stay within the gate
TicketsBounded == (\A l \in Links : core.tix[l] <= PerLink) /\ Total(core) <= PerNode
\* every ticket is released exactly once: what is held is exactly what is asked-for and not yet done
TicketsExact == \A l \in Links :
                  core.tix[l] = Cardinality({i \in DOMAIN granted : granted[i] = l /\ i \notin done})
NoDoubleRelease == ~obs.doubleRel
\* a piece is never evicted by a newer one (refused by name instead)
PieceNeverEvicted == ~obs.evicted
ReachRefused == ~obs.refused
ReachGateFull == ~obs.full
=============================================================================
