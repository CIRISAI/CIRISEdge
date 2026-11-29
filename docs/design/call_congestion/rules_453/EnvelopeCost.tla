------------------------------- MODULE EnvelopeCost -------------------------------
(* P-SEAL / P-AUTH framing, in the shape of FSD section 8.3: Step per variant,
   Env with one action per kind of event, properties each paired with a
   reachability check (Reach*: expected to be VIOLATED).

   ONE wire-cost function for every unit on every path, used by the Pacer's
   Charge and the Estimate's hand-off; ONE fragmenter; a relay forwards only
   what it verified. S5's numbers are envelope_calc.py; this checks safety.

   Sender core.  Event UnitOffered(now, id, len, path)
                 Commands Frame(id, part, parts, bytes), Charge(bytes)
   Relay core.   Event FrameArrived(now, id, part, parts, bytes, sig_ok)
                 Commands Forward(id, part), Drop(id, name)
   Receiver.     Event FrameArrived(...)   Commands Deliver(id, len)

   Variants:
     Shipped4531  four cost formulas: a forwarded unit is charged its wire
                  size plus a per-path surcharge (16..88 B) the link never
                  sends (the inventory: "four formulas for one chunk's wire
                  cost"); reassembly keyed by the part index only, so two
                  units in flight at once join wrongly and fail their check
     CutThrough   one cost function, keyed reassembly, but a relay forwards
                  each part as it arrives, before the unit's signature is
                  checked (a plausible latency shortcut)
     Spec         one cost function; reassembly keyed by (id, part); a
                  relay forwards a unit's parts only once the whole unit has
                  arrived and verified

   Sizes: Hdr = P1-P3 per-frame overhead (B), Sig = the per-unit signature,
   Mtu = the datagram budget for one frame's bytes.                          *)
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS Variant, Hdr, Sig, Mtu, Lens, Paths, MaxUnits

Max(a, b) == IF a > b THEN a ELSE b
Min(a, b) == IF a < b THEN a ELSE b
Room == Mtu - Hdr                                   \* payload bytes one frame carries
Parts(len) == (len + Sig + Room - 1) \div Room       \* the signature rides in the unit
PartLen(len, i) == Min(Room, len + Sig - (i - 1) * Room)
Wire(len, i) == Hdr + PartLen(len, i)                \* THE wire-cost function
Surcharge(p) == CASE p = "forwarded" -> 48 [] p = "replyFallback" -> 16 [] OTHER -> 0

\* ---------------------------------------------------------------- sender
SendWith(e, v) ==
  LET n == Parts(e.len) IN
  [s |-> 0,
   out |-> [i \in 1..(2 * n) |->
              IF i % 2 = 1
              THEN [k |-> "Frame", id |-> e.id, part |-> (i + 1) \div 2, parts |-> n,
                    bytes |-> Wire(e.len, (i + 1) \div 2)]
              ELSE [k |-> "Charge", bytes |-> Wire(e.len, i \div 2)
                                         + (IF v = "shipped4531" THEN Surcharge(e.path) ELSE 0)]]]

RECURSIVE SetToSeqR(_)
SetToSeqR(S) == IF S = {} THEN <<>> ELSE LET x == CHOOSE y \in S : TRUE IN <<x>> \o SetToSeqR(S \ {x})
SetToSeq(S) == SetToSeqR(S)

\* ---------------------------------------------------------------- relay
\* the relay holds parts keyed by (id, part), or by part only (shipped's
\* slip); once a key set is whole it checks the unit's signature over the
\* joined bytes: genuine only if every part is genuine AND from one unit
R0 == [got |-> {}]
KeyId(e, v) == IF v = "shipped4531" THEN 0 ELSE e.id
RelayWith(s, e, v) ==
  LET got2  == s.got \cup {[kid |-> KeyId(e, v), part |-> e.part, id |-> e.id, sig |-> e.sig_ok]}
      mine  == {g \in got2 : g.kid = KeyId(e, v)}
      whole == Cardinality({g.part : g \in mine}) = e.parts
      ok    == whole /\ (\A g \in mine : g.sig) /\ (\A g, h \in mine : g.id = h.id)
      fwdAll == SetToSeq(mine)
  IN CASE v = "cutthrough" ->
            [s |-> [s EXCEPT !.got = IF whole THEN got2 \ mine ELSE got2],
             out |-> <<[k |-> "Forward", id |-> e.id, part |-> e.part]>>]
       [] ok -> [s |-> [s EXCEPT !.got = got2 \ mine],
                 out |-> [i \in 1..Len(fwdAll) |-> [k |-> "Forward", id |-> fwdAll[i].id, part |-> fwdAll[i].part]]]
       [] whole -> [s |-> [s EXCEPT !.got = got2 \ mine],
                    out |-> [i \in 1..Len(fwdAll) |-> [k |-> "Drop", id |-> fwdAll[i].id, name |-> "unverified"]]]
       [] OTHER -> [s |-> [s EXCEPT !.got = got2], out |-> <<>>]

SenderStep(e) == SendWith(e, Variant)
RelayStep(s, e) == RelayWith(s, e, Variant)

\* ---------------------------------------------------------------- the world
VARIABLES relay, next, inflight,   \* frames on the wire to the relay: set of records
          charged, sentWire, fwdUnverified, mixed, forgedIds, obs
vars == <<relay, next, inflight, charged, sentWire, fwdUnverified, mixed, forgedIds, obs>>

Init == /\ relay = R0 /\ next = 1 /\ inflight = {} /\ charged = 0 /\ sentWire = 0
        /\ fwdUnverified = FALSE /\ mixed = FALSE /\ forgedIds = {}
        /\ obs = [fragmented |-> FALSE, forwarded |-> FALSE, forged |-> FALSE, overMtu |-> FALSE,
                  fwdSeen |-> FALSE]

SumBytes(out, kind) == LET RECURSIVE S(_) S(i) == IF i > Len(out) THEN 0
                           ELSE (IF out[i].k = kind THEN out[i].bytes ELSE 0) + S(i + 1) IN S(1)

\* the host offers a unit; the sender frames and charges it
EnvOffer == /\ next <= MaxUnits
            /\ \E len \in Lens, path \in Paths :
                 LET r == SenderStep([k |-> "UnitOffered", now |-> 0, id |-> next, len |-> len, path |-> path]) IN
                 /\ inflight' = inflight \cup {[id |-> next, part |-> r.out[i].part, parts |-> r.out[i].parts,
                                               bytes |-> r.out[i].bytes, sig_ok |-> TRUE] :
                                               i \in {j \in 1..Len(r.out) : r.out[j].k = "Frame"}}
                 /\ charged' = charged + SumBytes(r.out, "Charge")
                 /\ sentWire' = sentWire + SumBytes(r.out, "Frame")
                 /\ obs' = [obs EXCEPT !.fragmented = obs.fragmented \/ Parts(len) > 1,
                                       !.forwarded = obs.forwarded \/ path = "forwarded",
                                       !.overMtu = obs.overMtu \/ (\E i \in 1..Len(r.out) :
                                                     r.out[i].k = "Frame" /\ r.out[i].bytes > Mtu)]
            /\ next' = next + 1
            /\ UNCHANGED <<relay, fwdUnverified, mixed, forgedIds>>

\* an attacker alters one frame of a unit in flight (its signature then fails)
EnvForge == /\ ~obs.forged /\ inflight /= {}
            /\ \E f \in inflight :
                 /\ inflight' = (inflight \ {f}) \cup {[f EXCEPT !.sig_ok = FALSE]}
                 /\ forgedIds' = {f.id}
                 /\ obs' = [obs EXCEPT !.forged = TRUE]
            /\ UNCHANGED <<relay, next, charged, sentWire, fwdUnverified, mixed>>

\* a frame reaches the relay, in any order
EnvArrive == \E f \in inflight :
  LET r  == RelayStep(relay, [k |-> "FrameArrived", now |-> 0, id |-> f.id, part |-> f.part,
                              parts |-> f.parts, bytes |-> f.bytes, sig_ok |-> f.sig_ok])
      fw == {r.out[i].id : i \in {j \in 1..Len(r.out) : r.out[j].k = "Forward"}}
      dr == {r.out[i].id : i \in {j \in 1..Len(r.out) : r.out[j].k = "Drop"}}
  IN /\ relay' = r.s /\ inflight' = inflight \ {f}
     \* forwarded: a unit someone altered, or a unit with parts still on the wire
     /\ fwdUnverified' = (fwdUnverified \/ (\E u \in fw : u \in forgedIds)
                                         \/ (\E u \in fw : \E g \in inflight \ {f} : g.id = u))
     \* dropped as unverified although nobody altered it
     /\ mixed' = (mixed \/ (\E u \in dr : u \notin forgedIds))
     /\ obs' = [obs EXCEPT !.fwdSeen = obs.fwdSeen \/ fw /= {}]
     /\ UNCHANGED <<next, charged, sentWire, forgedIds>>

Next == EnvOffer \/ EnvForge \/ EnvArrive
Spec == Init /\ [][Next]_vars

TypeOK == charged >= 0
\* one wire-cost function: what the budget is charged is what the link sends
ChargedIsWire       == charged = sentWire
ReachForwardedPath  == ~obs.forwarded
\* (every frame fits one datagram by the construction of Wire: an assertion
\* in the contract, not a checked property)
FitsDatagram        == ~obs.overMtu
ReachFragmented     == ~obs.fragmented
\* a relay forwards nothing it has not verified whole
NoUnverifiedForward == ~fwdUnverified
ReachForge          == ~obs.forged
\* a genuine unit is never dropped as unverified (parts of two units joined)
GenuineNotDropped   == ~mixed
ReachForward        == ~obs.fwdSeen
=============================================================================
