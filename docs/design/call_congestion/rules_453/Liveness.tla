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
                  forwarded is past it, (epoch, seq) lexicographic         *)
EXTENDS Integers, Sequences

CONSTANTS Variant, MaxSeq, Epochs, H

Lt(a, b) == a[1] < b[1] \/ (a[1] = b[1] /\ a[2] < b[2])
None == <<0, 0>>

\* ---------------------------------------------------------------- relay core
R0 == [stamp |-> None, fwd |-> <<1, 0>>]
Overtaken(s, v) == IF v = "seqonly" THEN s.stamp[2] < s.fwd[2] ELSE Lt(s.stamp, s.fwd)
RelayWith(s, e, v) ==
  CASE e.k = "StampArrived" /\ e.sig_ok -> [s |-> [s EXCEPT !.stamp = <<e.epoch, e.seq>>], out |-> <<>>]
    [] e.k = "UnitForwarded" -> [s |-> [s EXCEPT !.fwd = <<e.epoch, e.seq>>], out |-> <<>>]
    [] e.k = "Tick" /\ s.stamp /= None /\ (v = "shipped4531" \/ ~Overtaken(s, v)) ->
         [s |-> s, out |-> <<[k |-> "Forward", epoch |-> s.stamp[1], seq |-> s.stamp[2]]>>]
    [] OTHER -> [s |-> s, out |-> <<>>]

\* ---------------------------------------------------------------- child core
C0 == [high |-> <<1, 0>>]
ChildWith(s, e, v) ==
  CASE e.k = "UnitArrived" -> [s |-> [s EXCEPT !.high = <<e.epoch, e.seq>>], out |-> <<>>]
    [] e.k = "StampArrived" /\ ~e.sig_ok -> [s |-> s, out |-> <<[k |-> "Count", name |-> "forged"]>>]
    [] e.k = "StampArrived" /\ Lt(<<e.epoch, e.seq>>, s.high) ->
         [s |-> s, out |-> <<[k |-> "Count", name |-> IF v = "shipped4531" THEN "forged" ELSE "stamp_behind"]>>]
    [] e.k = "StampArrived" -> [s |-> s, out |-> <<[k |-> "Count", name |-> "stamp_ok"]>>]
    [] OTHER -> [s |-> s, out |-> <<>>]

RelayStep(s, e) == RelayWith(s, e, Variant)
ChildStep(s, e) == ChildWith(s, e, Variant)

\* ---------------------------------------------------------------- the world
VARIABLES relay, child, t, ep, sq, pStamp, forged, badSigs,
          silentSince,   \* when the last stamp was made
          excused, overFwd,
          injected, obs
vars == <<relay, child, t, ep, sq, pStamp, forged, badSigs, silentSince, excused, overFwd, injected, obs>>

Init == /\ relay = R0 /\ child = C0 /\ t = 0 /\ ep = 1 /\ sq = 0 /\ pStamp = None
        /\ forged = 0 /\ badSigs = 0 /\ silentSince = 0 /\ excused = TRUE /\ overFwd = FALSE
        /\ injected = FALSE /\ obs = [behindSeen |-> FALSE, rolled |-> FALSE, silentSeen |-> FALSE]

Counted(out) == IF out /= <<>> /\ out[1].k = "Count" /\ out[1].name = "forged" THEN 1 ELSE 0

\* P seals a unit; R forwards it; C verifies it (three events, one per core and kind)
EnvUnit == /\ t < H /\ t % 2 = 0 /\ sq < MaxSeq
           /\ relay' = RelayStep(relay, [k |-> "UnitForwarded", now |-> t, epoch |-> ep, seq |-> sq + 1]).s
           /\ child' = ChildStep(child, [k |-> "UnitArrived", now |-> t, epoch |-> ep, seq |-> sq + 1]).s
           /\ sq' = sq + 1 /\ excused' = TRUE /\ t' = t + 1
           /\ UNCHANGED <<ep, pStamp, forged, badSigs, silentSince, overFwd, injected, obs>>
\* P stamps its last sealed unit (it is going silent); R verifies and keeps it
EnvStamp == /\ t < H /\ t % 2 = 0
            /\ relay' = RelayStep(relay, [k |-> "StampArrived", now |-> t, epoch |-> ep, seq |-> sq, sig_ok |-> TRUE]).s
            /\ pStamp' = <<ep, sq>> /\ excused' = FALSE /\ silentSince' = t /\ t' = t + 1
            /\ UNCHANGED <<child, ep, sq, forged, badSigs, overFwd, injected, obs>>
EnvRoll == /\ t < H /\ t % 2 = 0 /\ ep < Epochs
           /\ ep' = ep + 1 /\ sq' = 0 /\ t' = t + 1
           /\ obs' = [obs EXCEPT !.rolled = TRUE]
           /\ UNCHANGED <<relay, child, pStamp, forged, badSigs, silentSince, excused, overFwd, injected>>
\* the relay's period: what it forwards reaches C
\* (every other step is the relay's period: the world's clock)
EnvPeriod ==
  /\ t < H /\ t % 2 = 1
  /\ LET r == RelayStep(relay, [k |-> "Tick", now |-> t]) IN
     /\ relay' = r.s
     /\ IF r.out = <<>> THEN UNCHANGED <<child, forged, overFwd, excused, obs>>
        ELSE LET st == <<r.out[1].epoch, r.out[1].seq>>
                 c  == ChildStep(child, [k |-> "StampArrived", now |-> t, epoch |-> st[1], seq |-> st[2], sig_ok |-> TRUE])
             IN /\ child' = c.s /\ forged' = forged + Counted(c.out)
                /\ overFwd' = (overFwd \/ Lt(st, relay.fwd))
                /\ excused' = (excused \/ st = pStamp)
                /\ obs' = [obs EXCEPT !.behindSeen = obs.behindSeen \/ Lt(st, child.high)]
  /\ t' = t + 1
  /\ UNCHANGED <<ep, sq, pStamp, badSigs, silentSince, injected>>
\* the publisher, the attacker and the roll may also do nothing on their step
EnvIdle == /\ t < H /\ t % 2 = 0 /\ t' = t + 1
           /\ UNCHANGED <<relay, child, ep, sq, pStamp, forged, badSigs, silentSince, excused, overFwd, injected, obs>>
\* an attacker injects one stamp with a bad signature at C
EnvForge == /\ t < H /\ t % 2 = 0 /\ ~injected
            /\ LET c == ChildStep(child, [k |-> "StampArrived", now |-> t, epoch |-> ep, seq |-> sq, sig_ok |-> FALSE]) IN
               /\ child' = c.s /\ forged' = forged + Counted(c.out)
            /\ badSigs' = badSigs + 1 /\ injected' = TRUE /\ t' = t + 1
            /\ UNCHANGED <<relay, ep, sq, pStamp, silentSince, excused, overFwd, obs>>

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
ReachSilent       == ~(pStamp /= None /\ ~excused)
ReachRoll               == ~obs.rolled
=============================================================================
