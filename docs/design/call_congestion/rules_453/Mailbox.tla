------------------------------- MODULE Mailbox -------------------------------
(* The sealed envelope and the mailbox (s47/mail 60c8e2ac, src/mesh/mailbox.rs).
   A forwarder F holds sealed envelopes for recipients that are asleep, as
   ciphertext, for at most MaxHold, under bounds that REFUSE new mail and never
   evict (hold(): per-recipient count, total, tracked recipients). The
   recipient's node N delivers each envelope to its host once: its `seen`
   table (on_sealed step 3) answers a duplicate as before and never delivers
   it again.

   Envelopes: y1 for recipient Y (arrives first), x1..xK for X (the flood),
   and e for recipient N's host (the at-most-once witness). Scopes: "stranger"
   and "room" (a RoomBody: never held, never accepted from a stranger).
   Fresh filler ids reach N at any time (other mail), pushing `seen`.

   Step(s, e) per node; e.k: Arrive(id, rcpt, scope, fromStranger) at F;
   Drain(link up) at F; AtN(id) at N; Ack(id, status) at F; Tick(now).
   Variants:
     "code"     F refuses at every bound; N's seen table drops its oldest id
                past SeenCap (seen_ids, oldest out)
     "keep"     as code, but N keeps an id until the longest it can still
                arrive (MaxHold past first sight); while every slot holds a
                live id, a NEW id is refused (sender retries later)
     "evict"    F, at its total bound, evicts its oldest held envelope
     "holdroom" F holds a RoomBody it cannot route                         *)
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS Variant, K, PerR, Total, SeenCap, MaxHold, MaxFill, H

Xs == {"x" \o ToString(i) : i \in 1..K}
Rcpt(id) == CASE id = "y1" -> "Y" [] id = "e" -> "N" [] OTHER -> "X"

\* ---------------------------------------------------------------- F's core
F0 == [box |-> <<>>]   \* held envelopes, oldest first: [id, rcpt, exp]

Count(s, r) == Cardinality({i \in 1..Len(s.box) : s.box[i].rcpt = r})
FStep(s, e) ==
  CASE e.k = "Arrive" ->
         IF e.scope = "room" /\ e.stranger THEN [s |-> s, out |-> "refused_room_stranger"]
         ELSE IF e.scope = "room" /\ Variant /= "holdroom" THEN [s |-> s, out |-> "refused_room_no_route"]
         ELSE IF \E i \in 1..Len(s.box) : s.box[i].id = e.id THEN [s |-> s, out |-> "duplicate"]
         ELSE IF Count(s, e.rcpt) >= PerR THEN [s |-> s, out |-> "recipient_full"]
         ELSE IF Len(s.box) >= Total
              THEN IF Variant = "evict"
                   THEN [s |-> [s EXCEPT !.box = Append(Tail(s.box), [id |-> e.id, rcpt |-> e.rcpt, exp |-> e.now + MaxHold])],
                         out |-> "evicted:" \o Head(s.box).id]
                   ELSE [s |-> s, out |-> "full"]
         ELSE [s |-> [s EXCEPT !.box = Append(s.box, [id |-> e.id, rcpt |-> e.rcpt, exp |-> e.now + MaxHold])],
               out |-> "held"]
    [] e.k = "Ack" ->           \* Delivered on the drain link: the held copy goes
         [s |-> [s EXCEPT !.box = SelectSeq(s.box, LAMBDA h : h.id /= e.id)], out |-> "acked"]
    [] e.k = "Tick" ->
         [s |-> [s EXCEPT !.box = SelectSeq(s.box, LAMBDA h : h.exp > e.now)], out |-> "tick"]
    [] OTHER -> [s |-> s, out |-> "none"]

\* ---------------------------------------------------------------- N's core
N0 == [seen |-> <<>>]   \* [id, at], oldest first
Seen(s, id) == \E i \in 1..Len(s.seen) : s.seen[i].id = id
NStep(s, e) ==
  CASE e.k = "AtN" ->
         IF Seen(s, e.id) THEN [s |-> s, out |-> "duplicate"]
         ELSE IF Variant = "keep"
              THEN LET live == SelectSeq(s.seen, LAMBDA x : e.now - x.at < MaxHold) IN
                   IF Len(live) >= SeenCap THEN [s |-> [s EXCEPT !.seen = live], out |-> "refused_busy"]
                   ELSE [s |-> [s EXCEPT !.seen = Append(live, [id |-> e.id, at |-> e.now])], out |-> "deliver"]
              ELSE LET s1 == Append(s.seen, [id |-> e.id, at |-> e.now]) IN
                   [s |-> [s EXCEPT !.seen = IF Len(s1) > SeenCap THEN Tail(s1) ELSE s1], out |-> "deliver"]
    [] OTHER -> [s |-> s, out |-> "none"]

\* ================================================================ the world
VARIABLES f, n, t, sentF, delivered, fill, obs
vars == <<f, n, t, sentF, delivered, fill, obs>>

Init == /\ f = F0 /\ n = N0 /\ t = 0 /\ sentF = {} /\ delivered = [i \in {"e"} |-> 0] /\ fill = 0
        /\ obs = [evictedOther |-> FALSE, roomHeld |-> FALSE, roomFromStranger |-> FALSE, dup |-> FALSE,
                  floodFull |-> FALSE, forgot |-> FALSE, refusedBusy |-> FALSE]

Held(id) == \E i \in 1..Len(f.box) : f.box[i].id = id

\* mail reaches F: y1 first, then X's flood, and e (for N's host); any scope, any link
EnvArrive ==
  /\ t < H
  /\ \E id \in ({"y1", "e"} \cup Xs) \ sentF, scope \in {"stranger", "room"}, stranger \in BOOLEAN :
       /\ (id \in Xs => "y1" \in sentF)
       /\ LET x == FStep(f, [k |-> "Arrive", id |-> id, rcpt |-> Rcpt(id), scope |-> scope,
                             stranger |-> stranger, now |-> t]) IN
          /\ f' = x.s /\ sentF' = sentF \cup {id}
          /\ obs' = [obs EXCEPT
               !.evictedOther = obs.evictedOther \/ (x.out = "evicted:y1" /\ Rcpt(id) /= "Y"),
               !.roomHeld = obs.roomHeld \/ (scope = "room" /\ x.out = "held"),
               !.roomFromStranger = obs.roomFromStranger \/ (scope = "room" /\ stranger /\ x.out = "held"),
               !.floodFull = obs.floodFull \/ (Rcpt(id) = "X" /\ x.out \in {"full", "recipient_full"})]
  /\ UNCHANGED <<n, t, delivered, fill>>

\* N's link is up: F drains e to it (again, after its resend gap, if the ack was lost)
EnvDrain ==
  /\ t < H /\ Held("e")
  /\ LET x == NStep(n, [k |-> "AtN", id |-> "e", now |-> t]) IN
     /\ n' = x.s
     /\ delivered' = [delivered EXCEPT !["e"] = @ + (IF x.out = "deliver" THEN 1 ELSE 0)]
     /\ \E ackLost \in BOOLEAN :
          f' = IF ackLost \/ x.out = "refused_busy" THEN f ELSE FStep(f, [k |-> "Ack", id |-> "e"]).s
     /\ obs' = [obs EXCEPT !.dup = obs.dup \/ (x.out = "deliver" /\ delivered["e"] >= 1),
                           !.forgot = obs.forgot \/ (delivered["e"] >= 1 /\ ~Seen(x.s, "e")),
                           !.refusedBusy = obs.refusedBusy \/ x.out = "refused_busy"]
  /\ UNCHANGED <<t, sentF, fill>>

\* other mail reaches N (fresh ids)
EnvFill ==
  /\ t < H /\ fill < MaxFill
  /\ n' = NStep(n, [k |-> "AtN", id |-> "f" \o ToString(fill + 1), now |-> t]).s
  /\ fill' = fill + 1
  /\ UNCHANGED <<f, t, sentF, delivered, obs>>

EnvTick == /\ t < H /\ t' = t + 1
           /\ f' = FStep(f, [k |-> "Tick", now |-> t + 1]).s
           /\ UNCHANGED <<n, sentF, delivered, fill, obs>>

Next == EnvArrive \/ EnvDrain \/ EnvFill \/ EnvTick
Spec == Init /\ [][Next]_vars

TypeOK == Len(f.box) <= Total
\* one recipient's flood never evicts another's mail (refuse-new at every bound)
FloodNeverEvictsOthers == ~obs.evictedOther
\* a room body is never held, and never accepted from a stranger
RoomBodyNeverHeld == ~obs.roomHeld
RoomBodyNeverFromStranger == ~obs.roomFromStranger
\* an envelope is delivered to its host at most once
DeliveredAtMostOnce == ~obs.dup
ReachFloodRefused == ~obs.floodFull
ReachForgotten   == ~obs.forgot
ReachBusyRefusal == ~obs.refusedBusy
ReachDelivered   == delivered["e"] = 0
=============================================================================
