------------------------------ MODULE RequestDoor ------------------------------
(* Models src/mesh/request.rs on s47/wire at a8aad4c0 (CIRISEdge-saf): the
   request door, the one opaque request a node takes from a stranger, in the
   shape of FSD section 8.3: Step = the door (receive side); Env = an honest
   sender H on link 1, an attacker on link 2 who may send forged requests,
   carrying its own key record or H's (a key record is public), and the
   clock (rate windows); properties each paired with a reachability check
   (Reach*: expected to be VIOLATED).

   The code's order of checks (request.rs on_request): the per-sender-key
   rate (keyed by the SHA-256 of the key record bytes, before any signature
   check), the per-link rate, the node-wide pending ceiling, a repeated
   request id, and last the signature. A rate or ceiling refusal answers
   Busy; a duplicate id or a bad proof answers nothing; every refusal is
   charged to the budgets first.

   Variants:
     "code"         as above
     "verifyfirst"  the signature is checked first (the wrong order)
     "busybadproof" a bad proof is answered Busy (the wrong answer)
     "spec"         (ruled) the per-key budget is charged on the VERIFIED key,
                    after the signature; before it only the per-link rate and
                    the node-wide pending ceiling apply, and a refusal there may
                    answer Busy and nothing else                              *)
EXTENDS Integers, FiniteSets, Sequences

CONSTANTS Variant, PerKey, PerLink, MaxPending, MaxReqs

Links == {1, 2}

\* ---------------------------------------------------------------- the door
DInit == [keys |-> [k \in {} |-> 0], links |-> [l \in {} |-> 0], pending |-> {}]
Bump(f, x) == [y \in DOMAIN f \cup {x} |-> IF y = x THEN (IF x \in DOMAIN f THEN f[x] ELSE 0) + 1 ELSE f[y]]
Count(f, x) == IF x \in DOMAIN f THEN f[x] ELSE 0

\* e: [k "Request", id, link, keyrec, genuine]; returns the decision and whether the verifier ran
DoorStep(s, e) ==
  LET verify == e.genuine
      \* the code's pre-signature key charge (on the record bytes)
      keyPre  == Variant /= "spec"
      sK  == IF keyPre THEN [s EXCEPT !.keys = Bump(s.keys, e.keyrec)] ELSE s
      kOK == ~keyPre \/ Count(sK.keys, e.keyrec) <= PerKey
      sL  == [sK EXCEPT !.links = Bump(sK.links, e.link)]
      lOK == Count(sL.links, e.link) <= PerLink
      pOK == Cardinality(s.pending) < MaxPending
      dOK == e.id \notin s.pending
      busy == <<[k |-> "Busy", id |-> e.id]>>        \* a refusal before the signature may answer Busy
      \* spec: the per-key budget on the verified key, after the signature
      sV  == [sL EXCEPT !.keys = Bump(sL.keys, e.keyrec)]
      vkOK == Count(sV.keys, e.keyrec) <= PerKey
  IN IF Variant = "verifyfirst" /\ ~verify
     THEN [s |-> sL, out |-> <<[k |-> "Refused", name |-> "mesh_request_bad_proof"]>>, verified |-> TRUE]
     ELSE CASE ~kOK -> [s |-> sK, out |-> busy \o <<[k |-> "Refused", name |-> "mesh_request_rate_key"]>>, verified |-> FALSE]
            [] ~lOK -> [s |-> sL, out |-> busy \o <<[k |-> "Refused", name |-> "mesh_request_rate_link"]>>, verified |-> FALSE]
            [] ~pOK -> [s |-> sL, out |-> busy \o <<[k |-> "Refused", name |-> "mesh_request_pending_full"]>>, verified |-> FALSE]
            [] ~dOK -> [s |-> sL, out |-> <<[k |-> "Refused", name |-> "mesh_request_duplicate_id"]>>, verified |-> FALSE]
            [] ~verify -> [s |-> sL, out |-> (IF Variant = "busybadproof" THEN <<[k |-> "Busy", id |-> e.id]>> ELSE <<>>)
                                           \o <<[k |-> "Refused", name |-> "mesh_request_bad_proof"]>>, verified |-> TRUE]
            [] Variant = "spec" /\ ~vkOK ->
                  [s |-> sV, out |-> <<[k |-> "Busy", id |-> e.id], [k |-> "Refused", name |-> "mesh_request_rate_key"]>>,
                   verified |-> TRUE]
            [] OTHER -> [s |-> [(IF Variant = "spec" THEN sV ELSE sL) EXCEPT !.pending = s.pending \cup {e.id}],
                         out |-> <<[k |-> "Deliver", id |-> e.id]>>, verified |-> TRUE]

\* ================================================================ the world
VARIABLES door, n, sent, obs
vars == <<door, n, sent, obs>>
Init == /\ door = DInit /\ n = 0 /\ sent = {}
        /\ obs = [verifiedRefused |-> FALSE, forgedAnswered |-> FALSE, replaced |-> FALSE, uncharged |-> FALSE,
                  honestStarved |-> FALSE, forgedBeyondBusy |-> FALSE, forgedSeen |-> FALSE, forgedHRec |-> FALSE, refusedSeen |-> FALSE]

Has(out, kk) == \E i \in 1..Len(out) : out[i].k = kk
Name(out) == IF \E i \in 1..Len(out) : out[i].k = "Refused"
             THEN out[CHOOSE i \in 1..Len(out) : out[i].k = "Refused"].name ELSE "none"

\* one Env action per kind of event: a request arrives (honest on link 1, or
\* the attacker's on link 2, forged, with its own or H's key record, maybe
\* reusing a pending id)
EnvRequest == /\ n < MaxReqs
              /\ \E who \in {"H", "A"}, rec \in {"kH", "kA"}, reuse \in BOOLEAN :
                   /\ (who = "H" => rec = "kH" /\ ~reuse)
                   /\ (reuse => door.pending /= {})
                   /\ LET id == IF reuse THEN CHOOSE x \in door.pending : TRUE ELSE n + 1
                          e  == [k |-> "Request", id |-> id, link |-> IF who = "H" THEN 1 ELSE 2, keyrec |-> rec,
                                 genuine |-> who = "H"]
                          r  == DoorStep(door, e)
                          refusedEarly == Name(r.out) \in {"mesh_request_rate_key", "mesh_request_rate_link",
                                                          "mesh_request_pending_full", "mesh_request_duplicate_id"}
                      IN /\ door' = r.s
                         /\ sent' = sent \cup {[who |-> who, id |-> id]}
                         /\ obs' = [obs EXCEPT
                              !.verifiedRefused = obs.verifiedRefused \/ (r.verified /\ refusedEarly),
                              !.forgedAnswered = obs.forgedAnswered \/ (who = "A" /\ (Has(r.out, "Busy") \/ Has(r.out, "Deliver"))),
                              !.replaced = obs.replaced \/ (reuse /\ Has(r.out, "Deliver")),
                              !.uncharged = obs.uncharged \/ (Has(r.out, "Refused") /\ Name(r.out) /= "mesh_request_duplicate_id"
                                                              /\ Count(r.s.links, e.link) <= Count(door.links, e.link)),
                              !.forgedBeyondBusy = obs.forgedBeyondBusy \/ (who = "A" /\ (Has(r.out, "Deliver")
                                   \/ (Has(r.out, "Busy") /\ ~refusedEarly))),
                              !.honestStarved = obs.honestStarved \/
                                   (who = "H" /\ Name(r.out) = "mesh_request_rate_key"
                                    /\ Cardinality({x \in sent : x.who = "H"}) < PerKey),
                              !.forgedSeen = obs.forgedSeen \/ who = "A",
                              !.forgedHRec = obs.forgedHRec \/ (who = "A" /\ rec = "kH"),
                              !.refusedSeen = obs.refusedSeen \/ refusedEarly]
              /\ n' = n + 1

Next == EnvRequest
Spec == Init /\ [][Next]_vars

TypeOK == n <= MaxReqs
\* the verifier is never called for a request refused by an earlier check
VerifierNotCalledForRefused == ~obs.verifiedRefused
ReachRefusedEarly == ~obs.refusedSeen
\* a forged request gets no response at all
ForgedGetsNoResponse == ~obs.forgedAnswered
ReachForged == ~obs.forgedSeen
\* (ruled) a forged request gets no answer but Busy, and Busy only from a refusal
\* before the signature
ForgedGetsNoAnswerButBusy == ~obs.forgedBeyondBusy
\* a pending id is never replaced
PendingIdNeverReplaced == ~obs.replaced
\* every table bounded
TablesBounded == Cardinality(DOMAIN door.keys) <= 2 /\ Cardinality(DOMAIN door.links) <= 2
                 /\ Cardinality(door.pending) <= MaxPending
\* a refused request still costs its link budget
RefusedStillCostsBudget == ~obs.uncharged
\* forged requests carrying H's (public) key record never use up H's own budget
HonestNotStarvedByForgery == ~obs.honestStarved
ReachForgedWithHRecord == ~obs.forgedHRec
=============================================================================
