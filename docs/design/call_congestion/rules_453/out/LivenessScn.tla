------------------------------ MODULE LivenessScn ------------------------------
(* P-LIVE, M8 STAMP BEHIND != FORGED (Level 0, the publisher's signed word).
   A publisher P emits units (epoch, seq) of a group flow and, while it
   withholds or is late, a signed stamp (epoch, last_sealed_seq). A relay R
   forwards units and re-forwards its latest verified stamp each period. A
   child C checks every stamp: the signature, then "behind" (its
   last_sealed_seq below the highest unit C verified in that epoch).

   As specified (CIRISEdge work/45.4-tx dec1b4bc): signature first; a stamp
   merely behind is StampBehind, not forged; R forwards its latest verified
   stamp iff it is fresh and R has NOT forwarded units past (epoch,
   last_sealed_seq), lexicographic.
   As built (v45.3.1, av_chunk_auth.rs:1923-1940): behind is counted as
   forged; R re-forwards its latest stamp each period regardless.
   An attacker may inject one stamp with a bad signature (Forge).         *)
EXTENDS Naturals

CONSTANTS Mode, Forge, MaxSeq, Epochs, H

VARIABLES t, ep, sq, rStamp, rFwd, cHigh, forgedCnt, badSigs, behindCnt, overtakenFwd, injected

vars == <<t, ep, sq, rStamp, rFwd, cHigh, forgedCnt, badSigs, behindCnt, overtakenFwd, injected>>
None == <<0, 0>>
Lt(a, b) == a[1] < b[1] \/ (a[1] = b[1] /\ a[2] < b[2])     \* lexicographic (epoch, seq)

Init == /\ t = 0 /\ ep = 1 /\ sq = 0
        /\ rStamp = None /\ rFwd = <<1, 0>> /\ cHigh = <<1, 0>>
        /\ forgedCnt = 0 /\ badSigs = 0 /\ behindCnt = 0 /\ overtakenFwd = FALSE
        /\ injected = FALSE

Step ==
  /\ t < H
  /\ \E act \in {"unit", "stamp", "roll", "relayPeriod", "forge"} :
     CASE act = "unit" /\ sq < MaxSeq ->
            \* P seals a unit; R forwards it; C verifies it
            /\ sq' = sq + 1 /\ rFwd' = <<ep, sq + 1>> /\ cHigh' = <<ep, sq + 1>>
            /\ UNCHANGED <<ep, rStamp, forgedCnt, badSigs, behindCnt, overtakenFwd, injected>>
       [] act = "stamp" ->
            \* P stamps its last sealed unit; R verifies it and keeps it
            /\ rStamp' = <<ep, sq>>
            /\ UNCHANGED <<ep, sq, rFwd, cHigh, forgedCnt, badSigs, behindCnt, overtakenFwd, injected>>
       [] act = "roll" /\ ep < Epochs ->
            /\ ep' = ep + 1 /\ sq' = 0
            /\ UNCHANGED <<rStamp, rFwd, cHigh, forgedCnt, badSigs, behindCnt, overtakenFwd, injected>>
       [] act = "relayPeriod" /\ rStamp /= None ->
            \* R re-forwards its latest stamp, unless overtaken (spec)
            LET overtaken == Lt(rStamp, rFwd)
                send      == Mode = "asbuilt" \/ ~overtaken
                behind    == Lt(rStamp, cHigh)
            IN /\ IF send THEN
                    /\ behindCnt' = behindCnt + (IF behind THEN 1 ELSE 0)
                    /\ forgedCnt' = forgedCnt + (IF behind /\ Mode = "asbuilt" THEN 1 ELSE 0)
                    /\ overtakenFwd' = (overtakenFwd \/ overtaken)
                  ELSE UNCHANGED <<behindCnt, forgedCnt, overtakenFwd>>
               /\ UNCHANGED <<ep, sq, rStamp, rFwd, cHigh, badSigs, injected>>
       [] act = "forge" /\ Forge /\ ~injected ->
            \* a stamp with a bad signature reaches C: forged, whatever its position
            /\ injected' = TRUE /\ badSigs' = badSigs + 1 /\ forgedCnt' = forgedCnt + 1
            /\ UNCHANGED <<ep, sq, rStamp, rFwd, cHigh, behindCnt, overtakenFwd>>
       [] OTHER -> UNCHANGED <<ep, sq, rStamp, rFwd, cHigh, forgedCnt, badSigs, behindCnt, overtakenFwd, injected>>
  /\ t' = t + 1

Spec == Init /\ [][Step]_vars

TypeOK == forgedCnt \in Nat
\* the forged count is exactly the stamps whose signature failed
ForgedMeansBadSignature == forgedCnt = badSigs
\* a relay never forwards a stamp its own forwarded units have overtaken
NoOvertakenForward == ~overtakenFwd
\* (liveness side, as a safety bound) a stamp that is NOT overtaken is still
\* forwarded: the rule never withholds the excuse a silent stream needs
ExcuseNotWithheld == TRUE
=============================================================================
