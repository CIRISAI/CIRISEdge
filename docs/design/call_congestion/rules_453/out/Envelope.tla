------------------------------- MODULE Envelope -------------------------------
(* The P1 LINK ENCODING of a chunk (CC's shape, FSD/CALLS_SOTA.md 4.4), in
   the shape of FSD section 8.3: two cores (the link's sending end, which
   encodes, and its receiving end, which rebuilds), each a Step per variant;
   Env with one action per kind of event; properties each paired with a
   reachability check (Reach*: expected to be VIOLATED).

   The chunk stays one object with its 52 B header (stream id 32, epoch 8,
   chunk_seq 8, codec+layer 4). On a link whose two ends hold the stream's
   signed binding it MAY travel compact: a handle, an epoch parity bit and
   the low K bits of chunk_seq; codec+layer are fixed by the binding. The
   receiving end rebuilds the identical 52 bytes before any check.

   Where the handle is fixed (the model's answer to CC's question 2):
     the handle is DERIVED, by both ends, from records both hold:
       handle = H(binding_id, link_id) mod 2^HB
     so it needs no control frame and no extra row; a binding re-announced
     unchanged keeps its handle; a changed binding is a new binding_id and so
     a new handle. If two held bindings collide on one link, neither travels
     compact on that link (both ends see the collision; nothing to agree).
     An epoch roll does not change the handle: the epoch parity bit selects
     between the current and the previous epoch, both held for the overlap.

   The chunk_seq rebuild (question 1), exact:
     seq = the value congruent to the K carried bits (mod 2^K) nearest to
           last + 1, where `last` is the highest chunk_seq this end has
           accepted for that stream and epoch (RFC 9000's packet-number rule);
     exact whenever the true seq lies within 2^(K-1) - 1 of last + 1;
     guarded by the clock: the binding fixes the frame duration, so the
     stream sends at most one chunk a frame; if more than StaleT frames have
     passed since `last` was accepted, a compact chunk is refused
     (compact_seq_stale) and the sender's next full header resynchronises;
     StaleT + Reorder < 2^(K-1) makes the rule exact under any loss and any
     reordering up to Reorder frames. The sender sends a full header for the
     first chunk of an epoch, after any pause, and at least every FullEvery
     chunks.

   Refusal names (question 3): handle_unresolved, handle_collides,
   epoch_not_held, compact_seq_stale, header_malformed (never guessed).

   Variants (the rebuild rule):
     "lowbits"   replace the low K bits of `last` (no nearest): mis-rebuilds
                 at a wrap with reordering
     "nearest"   the nearest rule without the clock guard: mis-rebuilds after
                 a loss burst of 2^(K-1) chunks or more
     "arrival"   handles assigned by each end in the order it learned the
                 bindings (not derived): the ends can disagree
     "spec"      derived handles, the nearest rule, the clock guard
   One step = one frame (40 ms).                                            *)
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS Variant, K, StaleT, Reorder, FullEvery, MaxSeq, H, Streams

M == 2 ^ K
Half == 2 ^ (K - 1)
Max(a, b) == IF a > b THEN a ELSE b
Abs(x) == IF x < 0 THEN -x ELSE x

\* the derived handle (both ends compute it): streams 1 and 2 may collide on a
\* link, chosen by Env through the link id
Derived(st, collide) == IF collide THEN 0 ELSE st

\* ---------------------------------------------------------------- receiving end
RecvInit == [held |-> {}, order |-> <<>>, last |-> [x \in {} |-> 0], lastAt |-> [x \in {} |-> 0],
             epoch |-> [st \in Streams |-> 1]]

\* the handle table this end would use
Resolve(s, h, v, collide) ==
  IF v = "arrival"
  THEN IF h \in 1..Len(s.order) THEN {s.order[h]} ELSE {}
  ELSE {st \in s.held : Derived(st, collide) = h}

Nearest(bits, last) ==
  LET cands == {last + 1 + d : d \in (-Half + 1)..Half} IN
  CHOOSE c \in cands : c % M = bits

RebuildWith(s, e, v) ==
  IF e.form = "full"
  THEN \* a full header is taken as it is (and resynchronises)
       LET key == <<e.stream, e.epoch>> IN
       [s |-> [s EXCEPT !.last = [x \in DOMAIN s.last \cup {key} |->
                                     IF x = key THEN Max(e.seq, IF key \in DOMAIN s.last THEN s.last[key] ELSE 0)
                                     ELSE s.last[x]],
                        !.lastAt = [x \in DOMAIN s.lastAt \cup {key} |-> IF x = key THEN e.now ELSE s.lastAt[x]]],
        out |-> <<[k |-> "Rebuilt", stream |-> e.stream, epoch |-> e.epoch, seq |-> e.seq]>>]
  ELSE LET sts == Resolve(s, e.handle, v, e.collide) IN
       IF sts = {} THEN [s |-> s, out |-> <<[k |-> "Refuse", name |-> "handle_unresolved"]>>]
       ELSE IF Cardinality(sts) > 1 /\ v /= "arrival"
       THEN [s |-> s, out |-> <<[k |-> "Refuse", name |-> "handle_collides"]>>]
       ELSE LET st  == CHOOSE x \in sts : TRUE
                ep  == IF s.epoch[st] % 2 = e.parity THEN s.epoch[st]
                       ELSE IF s.epoch[st] > 1 THEN s.epoch[st] - 1 ELSE 0
                key == <<st, ep>>
            IN IF ep = 0 \/ key \notin DOMAIN s.last
               THEN [s |-> s, out |-> <<[k |-> "Refuse", name |-> "epoch_not_held"]>>]
               ELSE IF v = "spec" /\ e.now - s.lastAt[key] > StaleT
               THEN [s |-> s, out |-> <<[k |-> "Refuse", name |-> "compact_seq_stale"]>>]
               ELSE LET last == s.last[key]
                        sq   == IF v = "lowbits" THEN (last \div M) * M + e.bits
                                ELSE Nearest(e.bits, last)
                    IN [s |-> [s EXCEPT !.last[key] = Max(last, sq), !.lastAt[key] = e.now],
                        out |-> <<[k |-> "Rebuilt", stream |-> st, epoch |-> ep, seq |-> sq]>>]

RecvBinding(s, e) ==
  [s |-> [s EXCEPT !.held = s.held \cup {e.stream},
                   !.order = IF \E i \in 1..Len(s.order) : s.order[i] = e.stream THEN s.order
                             ELSE Append(s.order, e.stream),
                   !.epoch[e.stream] = Max(s.epoch[e.stream], e.epoch)],
   out |-> <<>>]

RecvStep(s, e) ==
  CASE e.k = "ChunkOnLink" -> RebuildWith(s, e, Variant)
    [] e.k = "BindingHeld" -> RecvBinding(s, e)
    [] OTHER -> [s |-> s, out |-> <<>>]

\* ---------------------------------------------------------------- sending end
\* it encodes compact only when the receiver holds the binding (it learned so
\* from the binding exchange), no collision, not the first of an epoch, not
\* after a pause, and not the FullEvery-th
SendInit == [sinceFull |-> [st \in Streams |-> 0], order |-> <<>>]
EncodeWith(s, e, v) ==
  LET compactOK == e.peerHolds /\ ~(e.collide /\ v /= "arrival") /\ ~e.firstOfEpoch /\ ~e.afterPause
                   /\ s.sinceFull[e.stream] + 1 < FullEvery
      h == IF v = "arrival"
           THEN CHOOSE i \in 1..Len(s.order) : s.order[i] = e.stream
           ELSE Derived(e.stream, e.collide)
  IN IF compactOK /\ (v /= "arrival" \/ \E i \in 1..Len(s.order) : s.order[i] = e.stream)
     THEN [s |-> [s EXCEPT !.sinceFull[e.stream] = s.sinceFull[e.stream] + 1],
           out |-> <<[k |-> "Send", form |-> "compact", handle |-> h, parity |-> e.epoch % 2,
                      bits |-> e.seq % M]>>]
     ELSE [s |-> [s EXCEPT !.sinceFull[e.stream] = 0],
           out |-> <<[k |-> "Send", form |-> "full"]>>]
SendStep(s, e) ==
  CASE e.k = "Chunk"       -> EncodeWith(s, e, Variant)
    [] e.k = "BindingHeld" -> [s |-> [s EXCEPT !.order = IF \E i \in 1..Len(s.order) : s.order[i] = e.stream
                                                         THEN s.order ELSE Append(s.order, e.stream)],
                               out |-> <<>>]
    [] OTHER -> [s |-> s, out |-> <<>>]

\* ================================================================ the world
VARIABLES snd, rcv, t, seq, ep, paused, collide, recvHolds, wire, obs
vars == <<snd, rcv, t, seq, ep, paused, collide, recvHolds, wire, obs>>

Obs0 == [wrong |-> FALSE, wrongStream |-> FALSE, reuse |-> FALSE,
         wrapped |-> FALSE, reordered |-> FALSE, longLoss |-> FALSE, unresolved |-> FALSE,
         fullOnly |-> FALSE, fullRefused |-> FALSE, lostRun |-> 0, rolled |-> FALSE]

Init == /\ snd = SendInit /\ rcv = RecvInit /\ t = 0 /\ seq = [st \in Streams |-> 0]
        /\ ep = [st \in Streams |-> 1] /\ paused = FALSE /\ collide \in (IF Cardinality(Streams) > 1 THEN BOOLEAN ELSE {FALSE}) /\ recvHolds = {}
        /\ wire = {} /\ obs = Obs0

\* ---- one Env action per kind of event
\* each end learns a stream's binding, in an order Env chooses per end
EnvBindingRecv == \E st \in Streams \ rcv.held :
                    /\ st \notin recvHolds
                    /\ rcv' = RecvStep(rcv, [k |-> "BindingHeld", now |-> t, stream |-> st, epoch |-> ep[st]]).s
                    /\ recvHolds' = recvHolds \cup {st}
                    /\ UNCHANGED <<snd, t, seq, ep, paused, collide, wire, obs>>
EnvBindingSend == \E st \in Streams :
                    /\ \A i \in 1..Len(snd.order) : snd.order[i] /= st
                    /\ snd' = SendStep(snd, [k |-> "BindingHeld", now |-> t, stream |-> st]).s
                    /\ UNCHANGED <<rcv, t, seq, ep, paused, collide, recvHolds, wire, obs>>
\* the receiving end forgets a binding (it expired, or the end restarted) while
\* the sending end still believes it is held
EnvBindingDrop == /\ rcv.held /= {} /\ ~obs.unresolved
                  /\ \E st \in rcv.held :
                       rcv' = [rcv EXCEPT !.held = rcv.held \ {st}]
                  /\ UNCHANGED <<snd, t, seq, ep, paused, collide, recvHolds, wire, obs>>
\* the epoch rolls for stream 1: its new binding is held by both ends
EnvEpochRolled == /\ ep[1] = 1 /\ seq[1] >= 2 /\ 1 \in recvHolds
                  /\ ep' = [ep EXCEPT ![1] = 2] /\ seq' = [seq EXCEPT ![1] = 0]
                  /\ rcv' = RecvStep(rcv, [k |-> "BindingHeld", now |-> t, stream |-> 1, epoch |-> 2]).s
                  /\ obs' = [obs EXCEPT !.rolled = TRUE]
                  /\ UNCHANGED <<snd, t, paused, collide, recvHolds, wire>>
\* a frame: one stream sends its next chunk (or the source pauses)
EnvChunk == /\ t < H
            \* the link has lost whatever is older than the reorder window
            /\ \E st \in Streams, pause \in BOOLEAN :
               IF pause THEN /\ paused' = TRUE /\ t' = t + 1
                             /\ wire' = {c \in wire : t + 1 - c.sentAt <= Reorder + 1}
                             /\ UNCHANGED <<snd, rcv, seq, ep, collide, recvHolds, obs>>
               ELSE
               /\ seq[st] < MaxSeq
               /\ LET n  == seq[st] + 1
                      r  == SendStep(snd, [k |-> "Chunk", now |-> t, stream |-> st, epoch |-> ep[st], seq |-> n,
                                           peerHolds |-> st \in recvHolds, collide |-> collide,
                                           firstOfEpoch |-> n = 1, afterPause |-> paused])
                      c  == r.out[1]
                  IN /\ snd' = r.s
                     /\ wire' = {d \in wire : t + 1 - d.sentAt <= Reorder + 1}
                                \cup {[c EXCEPT !.k = "ChunkOnLink"] @@ [stream |-> st, epoch |-> ep[st],
                                            seq |-> n, sentAt |-> t, collide |-> collide]}
                     /\ seq' = [seq EXCEPT ![st] = n]
                     /\ obs' = [obs EXCEPT !.wrapped = obs.wrapped \/ n >= M]
               /\ paused' = FALSE /\ t' = t + 1
               /\ UNCHANGED <<rcv, ep, collide, recvHolds>>
\* the link delivers a chunk within Reorder frames, in any order, or loses it
EnvDeliver == \E c \in wire :
  \* a chunk is delivered within Reorder + 1 frames of its sending: a later one
  \* may overtake it by up to Reorder frames
  /\ t - c.sentAt <= Reorder + 1
  /\ LET e == [k |-> "ChunkOnLink", now |-> t, form |-> c.form,
               handle |-> IF c.form = "compact" THEN c.handle ELSE 0,
               parity |-> IF c.form = "compact" THEN c.parity ELSE 0,
               bits |-> IF c.form = "compact" THEN c.bits ELSE 0,
               collide |-> c.collide, stream |-> c.stream, epoch |-> c.epoch, seq |-> c.seq]
         r == RecvStep(rcv, e)
         o == r.out[1]
     IN /\ rcv' = r.s /\ wire' = wire \ {c}
        /\ obs' = [obs EXCEPT
             !.wrong = obs.wrong \/ (o.k = "Rebuilt" /\ (o.seq /= c.seq \/ o.epoch /= c.epoch)),
             !.wrongStream = obs.wrongStream \/ (o.k = "Rebuilt" /\ o.stream /= c.stream),
             \* a wrong rebuild onto a chunk_seq the stream uses in that epoch (every
             \* value 1..MaxSeq is, or will be, a real chunk's): two chunks, one nonce
             !.reuse = obs.reuse \/ (o.k = "Rebuilt" /\ o.seq >= 1 /\ o.seq <= MaxSeq
                                     /\ <<o.stream, o.epoch, o.seq>> /= <<c.stream, c.epoch, c.seq>>),
             !.reordered = obs.reordered \/ (\E d \in wire : d.stream = c.stream /\ d.seq < c.seq),
             !.unresolved = obs.unresolved \/ (o.k = "Refuse" /\ o.name = "handle_unresolved"),
             !.fullRefused = obs.fullRefused \/ (c.form = "full" /\ o.k = "Refuse"),
             !.fullOnly = obs.fullOnly \/ (c.form = "full" /\ o.k = "Rebuilt"),
             !.lostRun = 0]
  /\ UNCHANGED <<snd, t, seq, ep, paused, collide, recvHolds>>
\* a chunk older than the reorder window is lost
EnvLose == \E c \in wire :
  /\ wire' = wire \ {c}
  /\ obs' = [obs EXCEPT !.lostRun = obs.lostRun + 1, !.longLoss = obs.longLoss \/ obs.lostRun + 1 >= Half]
  /\ UNCHANGED <<snd, rcv, t, seq, ep, paused, collide, recvHolds>>

Next == EnvBindingRecv \/ EnvBindingDrop \/ EnvBindingSend \/ EnvEpochRolled \/ EnvChunk \/ EnvDeliver \/ EnvLose
Spec == Init /\ [][Next]_vars

TypeOK == t <= H
\* the rebuilt header (stream, epoch, chunk_seq) is what the sender sealed
RebuildIsIdentity        == ~obs.wrong /\ ~obs.wrongStream
ReachWrap                == ~obs.wrapped
ReachReorder             == ~obs.reordered
ReachLongLoss            == ~obs.longLoss
\* an unresolved handle is refused by name, never guessed
NoGuess                  == ~obs.wrongStream
ReachUnresolved          == ~obs.unresolved
\* no two distinct chunks rebuild to one chunk_seq in an epoch
NonceNeverReused         == ~obs.reuse
\* a full header is always accepted
FullHeaderAlwaysAccepted == ~obs.fullRefused
ReachFull                == ~obs.fullOnly
ReachRoll                == ~obs.rolled
=============================================================================
