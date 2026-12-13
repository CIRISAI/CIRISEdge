------------------------------ MODULE Classes ------------------------------
(* P-PACE's classifier, M7 CLASS LISTS (Level 0). A unit's send class from
   its declared family (the dimension of an identity-plane row), checked
   against the rule the constitution gives: FIRST is never held, BULK waits
   within the floor, a family edge cannot place is FIRST.

   As specified (CIRISEdge work/45.4-tx 45d5a637, egress_class.rs):
     class_of_dimension 211-219: FIRST_PREFIXES checked first, then
     BULK_PREFIXES, else FIRST. family_of 296-318: the label of a Deliver is
     the FIRST family of its first FIRST row, or the stem of an unplaced row
     met first (the quirk), else unknown.
   The lists below are GENERATED from that file (prefixes split at ':' into
   tokens; a prefix with no trailing ':' matches at token level here, while
   the code's starts_with also matches a longer word: "recants" vs
   "recantsX"; flagged, not modelled).                                     *)
EXTENDS Sequences, FiniteSets, Naturals

CONSTANT LabelRule   \* "asspecified" | "fixed" (a FIRST family anywhere in the message wins)

FirstP == { <<"accord">>, <<"membership">>, <<"key_grant">>, <<"key">>, <<"session">>, <<"consent">>, <<"moderation">>, <<"revocation">>, <<"recants">>, <<"withdraws">>, <<"duty">>, <<"ownership">>, <<"group", "roster">>, <<"quarantine">>, <<"key_boundary">>, <<"identity", "occurrence_revocation">>, <<"transport", "canonical_rebind">>, <<"takedown_notice">>, <<"self", "delegates_to">>, <<"chat", "call">> }
BulkP  == { <<"chat">>, <<"file">>, <<"supersedes">>, <<"scores">>, <<"trust">>, <<"capacity">>, <<"content_class">>, <<"substrate_health">>, <<"provenance", "build_manifest">>, <<"trace">>, <<"objection">>, <<"cosign">>, <<"holds_bytes">>, <<"custody", "ack">>, <<"delivery_receipt">>, <<"identity", "occurrence">>, <<"identity", "canonical_binding">>, <<"transport", "reachability">>, <<"community", "listing">>, <<"ledger">>, <<"credits">>, <<"capacity_assurance">>, <<"trace_summary">>, <<"census">>, <<"observation">>, <<"peer_reachability">>, <<"rendezvous">>, <<"device", "label">> }

IsPrefix(p, d) == Len(p) <= Len(d) /\ SubSeq(d, 1, Len(p)) = p
Matches(P, d) == {p \in P : IsPrefix(p, d)}
MaxLen(S) == IF S = {} THEN 0 ELSE CHOOSE n \in {Len(x) : x \in S} : \A x \in S : Len(x) <= n

\* as specified: FIRST first, then BULK, else FIRST
ClassAsSpecified(d) == IF Matches(FirstP, d) /= {} THEN "FIRST"
                       ELSE IF Matches(BulkP, d) /= {} THEN "BULK" ELSE "FIRST"
\* the principled rule: the longest matching prefix decides; a tie or no match is FIRST
ClassLongest(d) == LET f == MaxLen(Matches(FirstP, d)) b == MaxLen(Matches(BulkP, d))
                   IN IF b > f THEN "BULK" ELSE "FIRST"

\* every listed prefix, as a dimension and extended by one token, and an unknown one
Dims == { p \o <<"x">> : p \in FirstP \cup BulkP } \cup { <<"zzz", "x">> }

\* the two orders agree on every dimension: no BULK entry is shadowed by a
\* shorter FIRST one, and no FIRST entry needs to come first to win
OrdersAgree == \A d \in Dims : ClassAsSpecified(d) = ClassLongest(d)
\* the ruled precedence pairs
Pairs == /\ ClassAsSpecified(<<"chat", "call", "x">>) = "FIRST"
         /\ ClassAsSpecified(<<"chat", "msg">>) = "BULK"
         /\ ClassAsSpecified(<<"identity", "occurrence_revocation", "k">>) = "FIRST"
         /\ ClassAsSpecified(<<"identity", "occurrence", "k">>) = "BULK"
         /\ ClassAsSpecified(<<"zzz", "x">>) = "FIRST"

\* ---- the message label (a counter label only; the class stays FIRST)
Kinds == {"firstfam", "bulk", "unplaced", "unparsed"}
VARIABLE msg
Init == msg \in (UNION { [1..n -> Kinds] : n \in 1..3 })
Next == UNCHANGED msg
Spec == Init /\ [][Next]_msg
RECURSIVE LabelAs(_, _)
LabelAs(m, i) == IF i > Len(m) THEN "unknown"
                 ELSE IF m[i] = "unparsed" THEN "unknown"
                 ELSE IF m[i] = "firstfam" THEN "family"
                 ELSE IF m[i] = "unplaced" THEN "stem"
                 ELSE LabelAs(m, i + 1)
Label(m) == IF LabelRule = "fixed" /\ \E i \in 1..Len(m) : m[i] = "firstfam" THEN "family"
            ELSE LabelAs(m, 1)
\* the label names the FIRST family whenever the message carries one
LabelNamesFamily == (\E i \in 1..Len(msg) : msg[i] = "firstfam") => Label(msg) = "family"
TypeOK == msg \in UNION { [1..n -> Kinds] : n \in 1..3 }
\* ---- in the shape of FSD 8.3: the classifier is a pure function of one
\* event, Step(s, UnitOffered(dims)) = [s, <<Classed(class, label)>>]; it has
\* no state, so Step is ClassAsSpecified / Label applied to the event, and Env
\* is the choice of msg above (every message of up to three rows).
StepSpec(s, e)  == [s |-> s, out |-> <<[k |-> "Classed", label |-> Label(e.msg)]>>]
\* reach pairs (expected to be VIOLATED): a dimension both lists match (so the
\* order matters), and a message whose first row is not FIRST but carries one
ReachBothLists == ~(\E d \in Dims : Matches(FirstP, d) /= {} /\ Matches(BulkP, d) /= {})
ReachQuirk     == ~(Len(msg) >= 2 /\ msg[1] \in {"unparsed", "unplaced"}
                    /\ \E i \in 2..Len(msg) : msg[i] = "firstfam")
=============================================================================
