------------------------------ MODULE Renumber ------------------------------
(***************************************************************************)
(* CIRISEdge#1235: one publisher P and one listener L in a call whose room *)
(* changes. P sends its stream to L while it holds L's subscription, and   *)
(* for a while after a link came up without one (`prov`). A change of the  *)
(* room moves the members' numbers; each end learns of it at its own time. *)
(*                                                                         *)
(*   Carry  = TRUE   an end renames its entries and keeps them             *)
(*   Carry  = FALSE  an end makes its tree anew (up to 47.7.1)             *)
(*   Resay  = TRUE   a listener that gets nothing asks its parent again    *)
(*   MaxForget       how often P loses the subscription in any other way   *)
(***************************************************************************)
EXTENDS Naturals, Sequences

CONSTANTS Carry, Resay, MaxChange, MaxForget, MaxLoss

VARIABLES holds,    \* P holds L's subscription
          prov,     \* P sends to L without one: the link is new to its tree
          sub,      \* L: "none", "asked", "held"
          toP, toL, \* messages under way, in order
          talks,    \* P has something to say
          pLeft, lLeft, forgets, losses

vars == <<holds, prov, sub, toP, toL, talks, pLeft, lLeft, forgets, losses>>

Sends == talks /\ (holds \/ prov)

Init == /\ holds = FALSE /\ prov = TRUE /\ sub = "none"
        /\ toP = <<>> /\ toL = <<>> /\ talks \in BOOLEAN
        /\ pLeft = MaxChange /\ lLeft = MaxChange
        /\ forgets = MaxForget /\ losses = MaxLoss

Ask == /\ sub = "none"
       /\ sub' = "asked" /\ toP' = Append(toP, "SUBSCRIBE")
       /\ UNCHANGED <<holds, prov, toL, talks, pLeft, lLeft, forgets, losses>>

Admit == /\ toP # <<>>
         /\ toP' = Tail(toP) /\ toL' = Append(toL, "ADMIT")
         /\ holds' = TRUE /\ prov' = FALSE
         /\ UNCHANGED <<sub, talks, pLeft, lLeft, forgets, losses>>

Hear == /\ toL # <<>>
        /\ toL' = Tail(toL)
        /\ sub' = IF sub = "asked" THEN "held" ELSE sub
        /\ UNCHANGED <<holds, prov, toP, talks, pLeft, lLeft, forgets, losses>>

(* An ask with no answer is given up, and made again. *)
GiveUp == /\ sub = "asked" /\ toP = <<>> /\ toL = <<>>
          /\ sub' = "none"
          /\ UNCHANGED <<holds, prov, toP, toL, talks, pLeft, lLeft, forgets, losses>>

ProvEnds == /\ prov /\ prov' = FALSE
            /\ UNCHANGED <<holds, sub, toP, toL, talks, pLeft, lLeft, forgets, losses>>

ChangeAtP == /\ pLeft > 0 /\ pLeft' = pLeft - 1
             /\ holds' = (Carry /\ holds)
             /\ prov' = (~Carry \/ prov)
             /\ UNCHANGED <<sub, toP, toL, talks, lLeft, forgets, losses>>

ChangeAtL == /\ lLeft > 0 /\ lLeft' = lLeft - 1
             /\ sub' = IF Carry THEN sub ELSE "none"
             /\ UNCHANGED <<holds, prov, toP, toL, talks, pLeft, forgets, losses>>

Forget == /\ forgets > 0 /\ holds /\ forgets' = forgets - 1
          /\ holds' = FALSE
          /\ UNCHANGED <<prov, sub, toP, toL, talks, pLeft, lLeft, losses>>

Lose == /\ losses > 0 /\ toP # <<>> /\ losses' = losses - 1
        /\ toP' = Tail(toP)
        /\ UNCHANGED <<holds, prov, sub, toL, talks, pLeft, lLeft, forgets>>

(* L believes it is served and nothing arrives: P is mute, or has forgotten *)
(* it. L cannot tell the two apart.                                         *)
AskAgain == /\ Resay /\ sub = "held" /\ ~Sends
            /\ toP = <<>> /\ toL = <<>>
            /\ toP' = Append(toP, "SUBSCRIBE")
            /\ UNCHANGED <<holds, prov, sub, toL, talks, pLeft, lLeft, forgets, losses>>

Speak == /\ talks' = ~talks
         /\ UNCHANGED <<holds, prov, sub, toP, toL, pLeft, lLeft, forgets, losses>>

Next == Ask \/ Admit \/ Hear \/ GiveUp \/ ProvEnds \/ ChangeAtP \/ ChangeAtL
        \/ Forget \/ Lose \/ AskAgain \/ Speak

Spec == /\ Init /\ [][Next]_vars
        /\ WF_vars(Ask) /\ WF_vars(Admit) /\ WF_vars(Hear) /\ WF_vars(GiveUp)
        /\ WF_vars(ProvEnds) /\ WF_vars(AskAgain)

(* Whoever goes on talking is heard from some point on. *)
Heard == (<>[]talks) => <>[]Sends
(* A carried change alone never interrupts a subscription. *)
Unbroken == [][(ChangeAtP /\ holds) => holds']_vars
=============================================================================
