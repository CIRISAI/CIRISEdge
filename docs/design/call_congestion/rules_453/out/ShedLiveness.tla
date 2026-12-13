----------------------------- MODULE ShedLiveness -----------------------------
(* P-TREE x P-LIVE (Level 0), in the shape of FSD section 8.3: a shed relay
   child's view of the shedder. Step is the former child C's selector core;
   Env is the shedder S, C's own-stream parent P2, and the clock.

   After the relay hold sheds S's relay children at once, C holds no
   commitment at S, so S's offers reach C at the non-child cadence
   (STALL_NONCHILD_OFFER_MS 2 s, up to STALL_NONCHILD_OFFER_MAX_MS 3.5 s),
   not a child's 1 s. C still receives S's OWN stream through another parent
   P2 (P2 is S's own child: S's stamps reach P2 at 1 s; P2's offers reach C
   at 1 s and carry the latest verified stamp).

   C's judgements, as coded on work/46.0 (selector.rs):
     S stays a candidate while its last offer is within down_silence (5 s);
     past that C reads S as gone. "Gone" is OFFER FRESHNESS (selector.rs
     offer_fresh on s47/tree e5243591), not a peer state: C is not
     subscribed to S, so nothing silences S into Down; only a closed link
     would (peer_state.rs mark_down). sGone below is !offer_fresh;
     P2, subscribed, is Suspected after suspect_silence of media silence
     and Down after down_silence, unless its silence is excused: P2's offer
     within OFFER_IS_LIFE (2.5 s), forwarding, carrying S's stamp verified
     within OFFER_IS_LIFE (S capped: its media is late and dropped).
     IdleAware (the 47.0 code, selector.rs 1450-1460): P2's silence counts
     only while something newer arrived on another path; an idle stream is
     nobody's silence (a subscribed parent on an idle stream is not Down by
     silence).

   Variants (S's offer cadence to a shed child):
     "coded"    work/46.0 alm.rs (update_relay_hold, the offer loop in tick):
                2 s to 3.5 s from the shed on
     "grace"    1 s for Grace after the shed, then as coded
     "prehold"  the cadence before the hold (1 s): the baseline for (b)

   One step = 250 ms. Ticks: 1 s = 4, 2 s = 8, 2.5 s = 10, 3.5 s = 14,
   5 s = 20.                                                               *)
EXTENDS Integers

CONSTANTS Variant, ShedAt, Grace, Suspect, Down, Life, Bound, IdleAware, H

\* ---------------------------------------------------------------- C's core
CInit == [offerS |-> 0, offerP2 |-> 0, stampAt |-> 0, chunkAt |-> 0, activeAt |-> 0, p2 |-> "ok", sGone |-> FALSE]

CStep(s, e) ==
  CASE e.k = "OfferFromS"  -> [s EXCEPT !.offerS = e.now, !.sGone = FALSE]
    [] e.k = "OfferFromP2" -> [s EXCEPT !.offerP2 = e.now,
                                         !.stampAt = IF e.stamp THEN e.now ELSE s.stampAt]
    [] e.k = "ChunkViaP2"  -> [s EXCEPT !.chunkAt = e.now, !.activeAt = e.now, !.p2 = "ok"]
    [] e.k = "ChunkElsewhere" -> [s EXCEPT !.activeAt = e.now]
    [] e.k = "Tick" ->
         LET silent  == IF IdleAware /\ s.activeAt <= s.chunkAt THEN 0 ELSE e.now - s.chunkAt
             excused == e.now - s.offerP2 <= Life /\ e.now - s.stampAt <= Life
         IN [s EXCEPT !.sGone = (e.now - s.offerS > Down),
                      !.p2 = IF excused THEN s.p2
                             ELSE IF silent >= Down THEN "down"
                             ELSE IF silent >= Suspect THEN "suspected" ELSE s.p2]
    [] OTHER -> s

\* ================================================================ the world
VARIABLES c, t, nextS, dieAt, lastStampP2, fresh, obs
vars == <<c, t, nextS, dieAt, lastStampP2, fresh, obs>>

Alive == t < dieAt
Cadence(tt) == CASE Variant = "prehold" -> {4}
                 [] tt < ShedAt -> {4}
                 [] Variant = "grace" /\ tt < ShedAt + Grace -> {4}
                 [] OTHER -> 8..14

Init == /\ c = CInit /\ t = 0 /\ nextS = 4 /\ dieAt \in {ShedAt + 6, H + 1} /\ lastStampP2 = 0
        /\ fresh = TRUE
        /\ obs = [falseS |-> FALSE, falseP2 |-> FALSE, shedSeen |-> FALSE, gapMax |-> 0, detectedAt |-> -1,
                  died |-> FALSE]

\* one action per kind of event, a step a tick; within a tick: S's offer
\* (when due), P2's offer (each second), the chunk (S's media, fresh or late
\* and dropped while S is capped), then C's Tick
EnvTick ==
  /\ t < H
  \* activity on another path is sampled once a second (it only has to be possible)
  /\ \E gap \in Cadence(t), f \in BOOLEAN, o \in (IF IdleAware /\ (t + 1) % 4 = 0 THEN BOOLEAN ELSE {FALSE}) :
     LET t2    == t + 1
         sOff  == Alive /\ t2 >= nextS
         c1    == IF sOff THEN CStep(c, [k |-> "OfferFromS", now |-> t2]) ELSE c
         \* S stamps to P2 each second while alive (P2 is its own child)
         st    == IF Alive /\ t2 % 4 = 0 THEN t2 ELSE lastStampP2
         p2Off == t2 % 4 = 0
         c2    == IF p2Off THEN CStep(c1, [k |-> "OfferFromP2", now |-> t2, stamp |-> t2 - st <= Life /\ st > 0])
                  ELSE c1
         chunk == Alive /\ f
         c3    == IF chunk THEN CStep(c2, [k |-> "ChunkViaP2", now |-> t2]) ELSE c2
         \* the stream heard on another path (a standby's audio): activity
         c3b   == IF Alive /\ o /\ ~chunk THEN CStep(c3, [k |-> "ChunkElsewhere", now |-> t2]) ELSE c3
         c4    == CStep(c3b, [k |-> "Tick", now |-> t2])
     IN /\ c' = c4 /\ t' = t2 /\ lastStampP2' = st /\ fresh' = f
        /\ nextS' = IF sOff THEN t2 + gap ELSE nextS
        /\ obs' = [obs EXCEPT
             !.falseS = obs.falseS \/ (Alive /\ c4.sGone),
             !.falseP2 = obs.falseP2 \/ (Alive /\ c4.p2 /= "ok"),
             !.shedSeen = obs.shedSeen \/ t2 > ShedAt + 14,
             !.gapMax = IF Alive /\ t2 > ShedAt THEN (IF t2 - c4.offerS > obs.gapMax THEN t2 - c4.offerS ELSE obs.gapMax)
                        ELSE obs.gapMax,
             !.died = obs.died \/ ~Alive,
             !.detectedAt = IF obs.detectedAt < 0 /\ ~Alive /\ c4.sGone THEN t2 ELSE obs.detectedAt]
  /\ UNCHANGED dieAt

Spec == Init /\ [][EnvTick]_vars

TypeOK == t <= H
\* (a) while S lives, C never reads S as gone, nor its own-stream parent as failing
NoFalseDeathAfterShed == ~obs.falseS /\ ~obs.falseP2
ReachShedLong         == ~obs.shedSeen
\* the offer gap after the shed reaches the 2.5 s life window (the worry is real)
ReachGapPastLife      == obs.gapMax <= 10
\* (b) S's death is known within Bound ticks of it
DeadDetectedWithin    == (obs.died /\ t >= dieAt + Bound) => obs.detectedAt >= 0
ReachDeath            == ~obs.died
=============================================================================
