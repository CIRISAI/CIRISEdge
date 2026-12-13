------------------------------- MODULE Liveness -------------------------------
(* P-LIVE, restated in the shape of FSD section 8.3: two cores, the relay's
   and the child's, each a Step per variant; Env with one action per kind of
   event; properties each paired with a reachability check (Reach*: expected
   to be VIOLATED). Replaces the scenario model's ExcuseNotWithheld == TRUE.

   A publisher P emits units (epoch, seq) of a group flow and a signed stamp
   (epoch, last_sealed_seq) while it withholds. A relay R forwards units and,
   each period, its latest verified stamp. A child C checks each stamp.

   Relay core.  Events: StampArrived(now, epoch, seq, sig_ok),
                        UnitForwarded(now, epoch, seq), Tick(now)
                Commands: Forward(epoch, seq)
   Child core.  Events: StampArrived(now, epoch, seq, sig_ok),
                        UnitArrived(now, epoch, seq)
                Commands: Count("forged" | "stamp_behind" | "stamp_ok")

   Variants:
     Shipped4531  relay re-forwards its latest stamp every period; the child
                  counts a stamp behind its highest unit as forged
                  (av_chunk_auth.rs:1923-1940)
     SeqOnly      the spec's rules, but "overtaken" compares seq alone, not
                  (epoch, seq): a plausible slip, to show the excuse property
                  can fail
     Spec         tx dec1b4bc: signature first; behind -> stamp_behind; the
                  relay forwards its latest verified stamp iff no unit it
                  forwarded is past it, (epoch, seq) lexicographic
   47.0 keys (no MLS): a stream's key is a room key named (room, minter,
   epoch); the host names a newer one and every stream rolls (chunk_seq back
   to 0, the binding re-sent). Two members minting at once give two keys
   with the SAME epoch number, so with SameNum a roll may keep the number
   and change only the minter. The stamp and the chunk header carry the
   epoch NUMBER only. gen is the true order of the keys a stream used.
     KeyName      the spec's rules, ordered by the key the chunk opened with
                  and the key the stamp names: (gen, seq)               *)
EXTENDS Integers, Sequences

CONSTANTS Variant, MaxSeq, Epochs, SameNum, H

Lt(a, b) == a[1] < b[1] \/ (a[1] = b[1] /\ a[2] < b[2])
None == <<0, 0>>
\* what a core compares: the epoch number, or (keyname) the key's true order
Ord(e) == IF Variant = "keyname" THEN <<e.gen, e.seq>> ELSE <<e.epoch, e.seq>>
True(e) == <<e.gen, e.seq>>
NoneR == [epoch |-> 0, gen |-> 0, seq |-> 0]

\* ---------------------------------------------------------------- relay core
R0 == [stamp |-> NoneR, fwd |-> [epoch |-> 1, gen |-> 1, seq |-> 0]]
Overtaken(s, v) == IF v = "seqonly" THEN s.stamp.seq < s.fwd.seq ELSE Lt(Ord(s.stamp), Ord(s.fwd))
Rec(e) == [epoch |-> e.epoch, gen |-> e.gen, seq |-> e.seq]
RelayWith(s, e, v) ==
  CASE e.k = "StampArrived" /\ e.sig_ok -> [s |-> [s EXCEPT !.stamp = Rec(e)], out |-> <<>>]
    [] e.k = "UnitForwarded" -> [s |-> [s EXCEPT !.fwd = Rec(e)], out |-> <<>>]
    [] e.k = "Tick" /\ s.stamp /= NoneR /\ (v = "shipped4531" \/ ~Overtaken(s, v)) ->
         [s |-> s, out |-> <<[k |-> "Forward", epoch |-> s.stamp.epoch, gen |-> s.stamp.gen, seq |-> s.stamp.seq]>>]
    [] OTHER -> [s |-> s, out |-> <<>>]

\* ---------------------------------------------------------------- child core
C0 == [high |-> [epoch |-> 1, gen |-> 1, seq |-> 0]]
ChildWith(s, e, v) ==
  CASE e.k = "UnitArrived" -> [s |-> [s EXCEPT !.high = Rec(e)], out |-> <<>>]
    [] e.k = "StampArrived" /\ ~e.sig_ok -> [s |-> s, out |-> <<[k |-> "Count", name |-> "forged"]>>]
    [] e.k = "StampArrived" /\ Lt(Ord(e), Ord(s.high)) ->
         [s |-> s, out |-> <<[k |-> "Count", name |-> IF v = "shipped4531" THEN "forged" ELSE "stamp_behind"]>>]
    [] e.k = "StampArrived" -> [s |-> s, out |-> <<[k |-> "Count", name |-> "stamp_ok"]>>]
    [] OTHER -> [s |-> s, out |-> <<>>]

RelayStep(s, e) == RelayWith(s, e, Variant)
ChildStep(s, e) == ChildWith(s, e, Variant)

\* ---------------------------------------------------------------- the world
VARIABLES relay, child, t, ep, sq, pStamp, forged, badSigs,
          silentSince,   \* when the last stamp was made
          excused, overFwd,
          injected, obs,
          gen, misjudged
vars == <<relay, child, t, ep, sq, pStamp, forged, badSigs, silentSince, excused, overFwd, injected, obs,
          gen, misjudged>>

Init == /\ relay = R0 /\ child = C0 /\ t = 0 /\ ep = 1 /\ sq = 0 /\ pStamp = NoneR
        /\ forged = 0 /\ badSigs = 0 /\ silentSince = 0 /\ excused = TRUE /\ overFwd = FALSE
        /\ injected = FALSE /\ obs = [behindSeen |-> FALSE, rolled |-> FALSE, silentSeen |-> FALSE, sameNum |-> FALSE]
        /\ gen = 1 /\ misjudged = FALSE

Counted(out) == IF out /= <<>> /\ out[1].k = "Count" /\ out[1].name = "forged" THEN 1 ELSE 0

\* P seals a unit; R forwards it; C verifies it (three events, one per core and kind)
U(k, n) == [k |-> k, now |-> t, epoch |-> ep, gen |-> gen, seq |-> n]
US(n, ok) == [k |-> "StampArrived", now |-> t, epoch |-> ep, gen |-> gen, seq |-> n, sig_ok |-> ok]
EnvUnit == /\ t < H /\ t % 2 = 0 /\ sq < MaxSeq
           /\ relay' = RelayStep(relay, U("UnitForwarded", sq + 1)).s
           /\ child' = ChildStep(child, U("UnitArrived", sq + 1)).s
           /\ sq' = sq + 1 /\ excused' = TRUE /\ t' = t + 1
           /\ UNCHANGED <<ep, pStamp, forged, badSigs, silentSince, overFwd, injected, obs, gen, misjudged>>
\* P stamps its last sealed unit (it is going silent); R verifies and keeps it
EnvStamp == /\ t < H /\ t % 2 = 0
            /\ relay' = RelayStep(relay, US(sq, TRUE)).s
            /\ pStamp' = [epoch |-> ep, gen |-> gen, seq |-> sq] /\ excused' = FALSE /\ silentSince' = t /\ t' = t + 1
            /\ UNCHANGED <<child, ep, sq, forged, badSigs, overFwd, injected, obs, gen, misjudged>>
\* the host names a newer key: every stream rolls (chunk_seq to 0). With SameNum the
\* newer key may carry the same epoch number (another minter, minted at once)
EnvRoll == /\ t < H /\ t % 2 = 0 /\ gen < Epochs
           /\ \E same \in (IF SameNum THEN {FALSE, TRUE} ELSE {FALSE}) :
                /\ ep' = IF same THEN ep ELSE ep + 1
                /\ obs' = [obs EXCEPT !.rolled = TRUE, !.sameNum = obs.sameNum \/ same]
           /\ gen' = gen + 1 /\ sq' = 0 /\ t' = t + 1
           /\ UNCHANGED <<relay, child, pStamp, forged, badSigs, silentSince, excused, overFwd, injected, misjudged>>
\* the relay's period: what it forwards reaches C
\* (every other step is the relay's period: the world's clock)
EnvPeriod ==
  /\ t < H /\ t % 2 = 1
  /\ LET r == RelayStep(relay, [k |-> "Tick", now |-> t]) IN
     /\ relay' = r.s
     /\ IF r.out = <<>> THEN UNCHANGED <<child, forged, overFwd, excused, obs, misjudged>>
        ELSE LET st == [epoch |-> r.out[1].epoch, gen |-> r.out[1].gen, seq |-> r.out[1].seq]
                 c  == ChildStep(child, [k |-> "StampArrived", now |-> t, epoch |-> st.epoch, gen |-> st.gen,
                                         seq |-> st.seq, sig_ok |-> TRUE])
                 behind == Lt(True(st), True(child.high))
                 said   == c.out /= <<>> /\ c.out[1].name \in {"stamp_behind", "forged"}
             IN /\ child' = c.s /\ forged' = forged + Counted(c.out)
                /\ overFwd' = (overFwd \/ Lt(True(st), True(relay.fwd)))
                /\ excused' = (excused \/ st = pStamp)
                /\ misjudged' = (misjudged \/ (Variant /= "shipped4531" /\ said /= behind))
                /\ obs' = [obs EXCEPT !.behindSeen = obs.behindSeen \/ behind]
  /\ t' = t + 1
  /\ UNCHANGED <<ep, sq, pStamp, badSigs, silentSince, injected, gen>>
\* the publisher, the attacker and the roll may also do nothing on their step
EnvIdle == /\ t < H /\ t % 2 = 0 /\ t' = t + 1
           /\ UNCHANGED <<relay, child, ep, sq, pStamp, forged, badSigs, silentSince, excused, overFwd, injected, obs,
                          gen, misjudged>>
\* an attacker injects one stamp with a bad signature at C
EnvForge == /\ t < H /\ t % 2 = 0 /\ ~injected
            /\ LET c == ChildStep(child, US(sq, FALSE)) IN
               /\ child' = c.s /\ forged' = forged + Counted(c.out)
            /\ badSigs' = badSigs + 1 /\ injected' = TRUE /\ t' = t + 1
            /\ UNCHANGED <<relay, ep, sq, pStamp, silentSince, excused, overFwd, obs, gen, misjudged>>

Next == EnvUnit \/ EnvStamp \/ EnvRoll \/ EnvPeriod \/ EnvForge \/ EnvIdle
Spec == Init /\ [][Next]_vars

TypeOK == forged >= 0
\* the forged count is exactly the bad signatures
ForgedMeansBadSignature == forged = badSigs
ReachBehind             == ~obs.behindSeen
\* a relay never forwards a stamp its own forwarded units passed
NoOvertakenForward      == ~overFwd
\* a silent publisher's stamp reaches C within two relay periods (the excuse
\* is not withheld), unless a unit came since (then it needs none)
ExcuseNotWithheld == ~(~excused /\ t >= silentSince + 4)
ReachSilent       == ~(pStamp /= NoneR /\ ~excused)
ReachRoll               == ~obs.rolled
\* the child names a stamp behind exactly when it is behind in the keys' true order
StampJudgedByTrueOrder  == ~misjudged
ReachSameNumberRoll     == ~obs.sameNum
=============================================================================
