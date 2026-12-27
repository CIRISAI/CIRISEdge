----------------------------- MODULE SoundAlone -----------------------------
(* Who has no room for the picture keeps the sound (CIRISEdge#1256).        *)
(*                                                                          *)
(* One speaker, three listeners, everybody linked to the speaker. The       *)
(* speaker's line takes Cap whole streams, and Cap changes a few times. A   *)
(* primary costs one stream. The sound costs next to nothing beside it and  *)
(* is not counted. A stall may be latched for a while: then only one        *)
(* primary is kept. One listener may be a relay for the others.             *)
(*                                                                          *)
(* What is asked: once the line stops changing, everybody has the sound for *)
(* good, and everybody for whom there is room has the picture.              *)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS
  Rule,    \* "old":    without a primary there is nothing; who was thrown out
           \*           does not ask the speaker of itself
           \* "late":   who has no primary asks for the sound while it waits
           \*           after a refusal; the picture may be asked for first
           \* "ask":    who was turned down asks for the sound before all else;
           \*           the picture is asked for again after a wait
           \* "room":   as "ask", and as soon as room is offered (the code)
           \* "stall":  as "room", but a latched stall feeds no standby
  Changes, \* how often the line changes
  WaitMax  \* the longest wait after a refusal, in steps

L == 1..3
VARIABLES cap, changes, stall, role, asks, wait, shed, offered, down
vars == <<cap, changes, stall, role, asks, wait, shed, offered, down>>

Primaries == {l \in L : role[l] = "primary"}
Room == IF stall THEN 1 ELSE cap
SoundRule == Rule # "old"

\* What reaches the listener now.
Sound(l) ==
  \/ role[l] = "primary"
  \/ role[l] = "standby" /\ ~(stall /\ Rule = "stall")
Picture(l) == role[l] = "primary"

Init ==
  /\ cap \in 1..3 /\ changes = 0 /\ stall = FALSE
  /\ role = [l \in L |-> "none"] /\ asks = [l \in L |-> "no"]
  /\ wait = [l \in L |-> 0] /\ down = [l \in L |-> FALSE]
  /\ shed = [l \in L |-> FALSE] /\ offered = [l \in L |-> FALSE]

(* The line. *)
Change ==
  /\ changes < Changes /\ changes' = changes + 1
  /\ \/ \E c \in 1..3 : cap' = c /\ c # cap /\ UNCHANGED stall
     \/ stall' = ~stall /\ UNCHANGED cap
  /\ UNCHANGED <<role, asks, wait, shed, offered, down>>

(* The speaker's node throws out whom it has no room for; the last primary   *)
(* stays.                                                                    *)
Shed ==
  /\ Cardinality(Primaries) > Room /\ Cardinality(Primaries) > 1
  /\ \E l \in Primaries :
       /\ role' = [role EXCEPT ![l] = "none"]
       /\ shed' = [shed EXCEPT ![l] = TRUE]
       /\ wait' = [wait EXCEPT ![l] = WaitMax]
       /\ offered' = [offered EXCEPT ![l] = FALSE]
       /\ down' = [down EXCEPT ![l] = TRUE]
  /\ UNCHANGED <<cap, changes, stall, asks>>

(* It says how much room there is: once a step to each. *)
Offer(l) ==
  /\ role[l] # "primary" /\ Cardinality(Primaries) < Room /\ ~offered[l]
  /\ offered' = [offered EXCEPT ![l] = TRUE]
  /\ UNCHANGED <<cap, changes, stall, role, asks, wait, shed, down>>

(* A listener. *)
Wait(l) ==
  /\ wait[l] > 0 /\ wait' = [wait EXCEPT ![l] = @ - 1]
  /\ UNCHANGED <<cap, changes, stall, role, asks, shed, offered, down>>

AskSound(l) ==
  /\ SoundRule /\ role[l] = "none" /\ asks[l] = "no"
  /\ IF Rule = "late" THEN wait[l] > 0 ELSE down[l]
  /\ asks' = [asks EXCEPT ![l] = "sound"]
  /\ UNCHANGED <<cap, changes, stall, role, wait, shed, offered, down>>

AskPicture(l) ==
  /\ role[l] # "primary" /\ asks[l] = "no"
  /\ \/ wait[l] = 0
     \/ Rule \in {"room", "stall"} /\ offered[l] /\ role[l] = "standby"
  /\ Rule = "old" => (~shed[l] \/ offered[l])
  /\ Rule \in {"ask", "room", "stall"} => ~(role[l] = "none" /\ down[l])
  /\ asks' = [asks EXCEPT ![l] = "picture"]
  /\ UNCHANGED <<cap, changes, stall, role, wait, shed, offered, down>>

(* The answer. A refusal leaves the listener what it has. *)
Answer(l) ==
  /\ asks[l] # "no" /\ asks' = [asks EXCEPT ![l] = "no"]
  /\ IF asks[l] = "sound"
     THEN /\ role' = [role EXCEPT ![l] = "standby"]
          /\ down' = [down EXCEPT ![l] = FALSE]
          /\ UNCHANGED <<wait, shed, offered>>
     ELSE IF Cardinality(Primaries) < Room \/ Primaries = {}
     THEN /\ role' = [role EXCEPT ![l] = "primary"]
          /\ wait' = [wait EXCEPT ![l] = 0] /\ down' = [down EXCEPT ![l] = FALSE]
          /\ shed' = [shed EXCEPT ![l] = FALSE]
          /\ offered' = [offered EXCEPT ![l] = FALSE]
     ELSE /\ \E w \in 1..WaitMax : wait' = [wait EXCEPT ![l] = w]
          /\ down' = [down EXCEPT ![l] = (role[l] = "none")]
          /\ offered' = [offered EXCEPT ![l] = FALSE]
          /\ UNCHANGED <<role, shed>>
  /\ UNCHANGED <<cap, changes, stall>>

Next ==
  \/ Change \/ Shed
  \/ \E l \in L : Offer(l) \/ Wait(l) \/ AskSound(l) \/ AskPicture(l) \/ Answer(l)

Fair ==
  /\ WF_vars(Shed)
  /\ \A l \in L : /\ WF_vars(Offer(l)) /\ WF_vars(Wait(l)) /\ WF_vars(AskSound(l))
                  /\ SF_vars(AskPicture(l)) /\ WF_vars(Answer(l))
Spec == Init /\ [][Next]_vars /\ Fair

TypeOK ==
  /\ role \in [L -> {"none", "standby", "primary"}]
  /\ asks \in [L -> {"no", "sound", "picture"}]
  /\ wait \in [L -> 0..WaitMax]

(* The speaker is never left with standbys alone for good, and what it gives  *)
(* fits the line once it had time to throw out.                               *)
Fits == <>[](Cardinality(Primaries) <= Room \/ Cardinality(Primaries) = 1)
(* Everybody has the sound in the end, whatever the line did.                 *)
SoundForAll == \A l \in L : <>[]Sound(l)
(* As many have the picture as there is room for.                             *)
PictureWhereRoom == <>[](Cardinality(Primaries) = Room)
(* Once heard, a voice is never gone but for the moment of being thrown out:  *)
(* a listener that has nothing is about to ask or has asked.                  *)
NobodyForgotten ==
  \A l \in L : (Rule \in {"ask", "room", "stall"} /\ role[l] = "none" /\ down[l]) =>
                 (asks[l] # "no" \/ ENABLED AskSound(l))
=============================================================================
