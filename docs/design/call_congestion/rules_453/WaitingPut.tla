------------------------------ MODULE WaitingPut ------------------------------
(* The waiting-put contract (s47/replicate 11593834, src/mesh/replicate.rs
   release_due_owed :1015, on_held :1468). A row whose put answers Waiting
   may or may not be kept by the store: the new door keeps it as held and
   admits it itself when its dependency lands ("keeps"); the old door keeps
   nothing ("drops"). The session owes the row and, when the retry comes
   due, asks `has` before wanting it again: held -> the wait is over (the
   store finishes it); not held -> one want.

   Variants:
     "code"    as read: `has` at each due retry, then at most one want
     "nohas"   wants again at each due retry without asking
     "giveup"  as code, but gives the row up after two retries        *)
EXTENDS Integers

CONSTANTS Variant, Mode, MaxRetries

VARIABLES st, store, dep, retries, wantsThisRetry, afterDep, obs
vars == <<st, store, dep, retries, wantsThisRetry, afterDep, obs>>

Init == /\ st = "want" /\ store = "none" /\ dep = FALSE /\ retries = 0 /\ wantsThisRetry = 0
        /\ afterDep = 0 /\ obs = [extraWant |-> FALSE, wantAfterHeld |-> FALSE, kept |-> FALSE]

Cap(n) == IF n > MaxRetries + 2 THEN MaxRetries + 2 ELSE n

SendWant == /\ st = "want" /\ st' = "inflight"
            /\ wantsThisRetry' = wantsThisRetry + 1
            /\ obs' = [obs EXCEPT !.extraWant = @ \/ wantsThisRetry + 1 > 1,
                                  !.wantAfterHeld = @ \/ store = "admitted"]
            /\ UNCHANGED <<store, dep, retries, afterDep>>

\* the row arrives and is put at the store's door
Put == /\ st = "inflight"
       /\ LET ok == dep \/ store = "admitted" IN
          /\ store' = IF ok THEN "admitted" ELSE IF Mode = "keeps" THEN "waiting" ELSE store
          /\ st' = IF ok THEN "done" ELSE "owed"
          /\ obs' = [obs EXCEPT !.kept = @ \/ (~ok /\ Mode = "keeps")]
       /\ UNCHANGED <<dep, retries, wantsThisRetry, afterDep>>

\* the retry comes due
Due == /\ st = "owed"
       /\ retries' = Cap(retries + 1) /\ wantsThisRetry' = 0
       /\ afterDep' = IF dep THEN Cap(afterDep + 1) ELSE afterDep
       /\ st' = CASE Variant = "giveup" /\ retries >= 2 -> "gaveup"
                  [] Variant = "nohas" -> "want"
                  [] OTHER -> "checking"
       /\ UNCHANGED <<store, dep, obs>>

\* the store answers `has`
HasAnswer == /\ st = "checking"
             /\ st' = IF store \in {"waiting", "admitted"} THEN "done" ELSE "want"
             /\ UNCHANGED <<store, dep, retries, wantsThisRetry, afterDep, obs>>

\* the dependency lands; a kept row is admitted by the store itself
DepLands == /\ ~dep /\ dep' = TRUE
            /\ store' = IF store = "waiting" THEN "admitted" ELSE store
            /\ UNCHANGED <<st, retries, wantsThisRetry, afterDep, obs>>

Next == SendWant \/ Put \/ Due \/ HasAnswer \/ DepLands
Fair == WF_vars(SendWant) /\ WF_vars(Put) /\ WF_vars(Due) /\ WF_vars(HasAnswer) /\ WF_vars(DepLands)
Spec == Init /\ [][Next]_vars /\ Fair

TypeOK == retries <= MaxRetries + 2
\* in both store modes the row ends up held once its dependency lands
EndsHeld == dep ~> (store = "admitted")
\* at most one extra want per retry
OneWantPerRetry == ~obs.extraWant
\* no unbounded retry: once the dependency has landed, at most one more retry
RetriesStopAfterDependency == afterDep <= 1
NoWantForAHeldRow == ~obs.wantAfterHeld
ReachKept == ~obs.kept
=============================================================================
