--------------------------------- MODULE HoldScn ---------------------------------
(* P-HOLD (Level 0): a node N holds sealed units for one absent recipient O
   (asleep) and hands them over when O wakes. FSD/TRANSPORT_PRIMITIVES.md
   section 7 (design/calls-sota 597b89ac).

   The flow's needs are parameters of each deposit, never a media kind:
     deadline: "none" (may wait for the wake) | "short" (live: a unit past
               its deadline is worthless; it must never be held)
   Depositors: "granted" (holds the owner's replication grant) | "stranger".
   The sender of each unit keeps a status: pending, held, refused(reason),
   delivered. "delivered" means O fetched it, nothing less.

   Variants:
     "onionExit"  src/onion/runtime.rs:328 push_exit: at EXIT_QUEUE_BOUND the
                  oldest is popped to admit the new one; no grant check, no
                  deadline check (a stored publication waits for persist).
     "saf"        src/transport/store_and_forward.rs + src/outbound.rs:592:
                  per-destination cap, newest wins (evict oldest); the sender
                  marks the row delivered on Queued; nothing drains on wake.
     "lxmfServe"  src/transport/lxmf_serve.rs: refuses when full (by name),
                  but the roster, the upload and the requester are keyed on
                  different hashes, so a fetch finds nothing.
     "spec"       refuse by name when full, never trim; refuse a short-
                  deadline unit by name; deposit only with the owner's grant;
                  fetch only by the owner; delivered only on fetch; drain on
                  wake, oldest first.

   One step = one event. Bounds are small: Cap units held, MaxDep deposits. *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Mode, Cap, MaxDep, DrainBy

VARIABLES held,      \* Seq of deposit ids, oldest first
          dep,       \* id -> [who, deadline]
          status,    \* id -> "pending" | "held" | "refused" | "delivered"
          reason,    \* id -> the refusal's name ("" if none)
          fetched,   \* Seq of ids O received, in order
          awake, wokeAt, steps, nDep, trimmed, strangerHeld, liveHeld

vars == <<held, dep, status, reason, fetched, awake, wokeAt, steps, nDep, trimmed, strangerHeld, liveHeld>>
Ids == 1..MaxDep
Never == 1000

Init == /\ held = <<>> /\ dep = [i \in Ids |-> [who |-> "none", deadline |-> "none"]]
        /\ status = [i \in Ids |-> "pending"] /\ reason = [i \in Ids |-> ""]
        /\ fetched = <<>> /\ awake = FALSE /\ wokeAt = Never /\ steps = 0 /\ nDep = 0
        /\ trimmed = FALSE /\ strangerHeld = FALSE /\ liveHeld = FALSE

Grants == Mode = "spec"                 \* only the spec checks the owner's grant
Deposit ==
  /\ nDep < MaxDep /\ ~awake
  /\ \E who \in {"granted", "stranger"}, dl \in {"none", "short"} :
     LET id     == nDep + 1
         noGrant == Grants /\ who /= "granted"
         live    == Mode = "spec" /\ dl = "short"
         full    == Len(held) >= Cap
         evict   == full /\ Mode \in {"onionExit", "saf"}
         refuse  == noGrant \/ live \/ (full /\ ~evict)
         why     == IF noGrant THEN "no_grant" ELSE IF live THEN "deadline_flow_not_held"
                    ELSE IF full THEN "hold_full" ELSE ""
         base    == IF evict THEN Tail(held) ELSE held
     IN /\ dep' = [dep EXCEPT ![id] = [who |-> who, deadline |-> dl]]
        /\ held' = IF refuse THEN held ELSE Append(base, id)
        /\ status' = [status EXCEPT ![id] = IF refuse THEN "refused"
                                           ELSE IF Mode = "saf" THEN "delivered" ELSE "held"]
        /\ reason' = [reason EXCEPT ![id] = why]
        /\ trimmed' = (trimmed \/ evict)
        /\ strangerHeld' = (strangerHeld \/ (~refuse /\ who = "stranger"))
        /\ liveHeld' = (liveHeld \/ (~refuse /\ dl = "short"))
        /\ nDep' = id
        /\ UNCHANGED <<fetched, awake, wokeAt>>

Wake == /\ ~awake /\ awake' = TRUE /\ wokeAt' = steps
        /\ UNCHANGED <<held, dep, status, reason, fetched, nDep, trimmed, strangerHeld, liveHeld>>

\* O fetches the oldest held unit (spec, onionExit: the exit door drains; the
\* lxmfServe key mismatch finds nothing; saf has no drain)
Fetch == /\ awake /\ held /= <<>> /\ Mode \in {"spec", "onionExit"}
         /\ LET id == Head(held) IN
            /\ held' = Tail(held) /\ fetched' = Append(fetched, id)
            /\ status' = [status EXCEPT ![id] = "delivered"]
         /\ UNCHANGED <<dep, reason, awake, wokeAt, nDep, trimmed, strangerHeld, liveHeld>>

Idle == UNCHANGED <<held, dep, status, reason, fetched, awake, wokeAt, nDep, trimmed, strangerHeld, liveHeld>>

Next == /\ steps < MaxDep + Cap + DrainBy + 2
        \* awake with units held and a drain that runs: the drain takes the step
        /\ IF awake /\ held /= <<>> /\ Mode \in {"spec", "onionExit"} THEN Fetch
           ELSE (Deposit \/ Wake \/ Idle)
        /\ steps' = steps + 1

Spec == Init /\ [][Next]_vars

TypeOK == Len(held) <= Cap
\* the hold never trims: a unit leaves it only by being fetched
NeverTrims == ~trimmed
\* every refusal carries its name
RefusedByName == \A i \in Ids : status[i] = "refused" => reason[i] /= ""
\* a short-deadline (live) unit is never held
NoLiveHeld == ~liveHeld
\* deposits are admitted by the owner's replication grant
GrantGated == ~strangerHeld
\* delivered means O fetched it
DeliveredMeansFetched == \A i \in Ids : status[i] = "delivered" =>
                             \E k \in 1..Len(fetched) : fetched[k] = i
\* drain on wake: DrainBy steps after the wake, nothing held is left
DrainOnWake == (awake /\ steps >= wokeAt + DrainBy) => held = <<>>
\* the drain hands units over oldest first
InOrderDrain == \A a, b \in 1..Len(fetched) : a < b => fetched[a] < fetched[b]
=============================================================================
