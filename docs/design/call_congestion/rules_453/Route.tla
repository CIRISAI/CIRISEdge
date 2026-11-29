--------------------------------- MODULE Route ---------------------------------
(* P-ROUTE, the RELAY side (Level 0), in the shape of FSD section 8.3, built to
   the Constitution's reading of 2026-11-29 (FSD/TRANSPORT_PRIMITIVES.md 7.3):
   Step per variant, Env with one action per kind of event, properties each
   paired with a reachability check (Reach*: expected to be VIOLATED).

   One relay node R and the packets reaching it on one link.

   Events in:   PacketArrived(now, tag, shaped, period_ok, kind, zero_ok, len_ok)
                  kind: "forward" | "final" | "mailbox" | "fetch"
                HoldFreed(now)          (a held forward's mixing delay ended)
                RateWindow(now)         (the receiver's per-link rate window rolled)
                ModeChanged(now, anonymous)
                StoreAnswered(now, tag, accepted)   (the store's ordinary door)
   Commands:    Peel(tag)  (the expensive decapsulation; counted for the property)
                Forward(tag) | HandToStore(tag) | Refuse(tag, name) | Count(name)

   The accept order, as ruled: shaped link -> receiver rate -> peel -> period
   -> replay CHECK -> (forward: hold; final: exit) -> replay COMMIT on accept.
   The exit, as ruled: for a final packet check the zero bytes and the bound,
   hand the row to the store's ordinary door, hold NOTHING, refuse anything
   else (mailbox, fetch) by name; the door verifies, not the exit.
   An anonymous node is never a relay: it refuses every relay packet by name.

   Variants:
     StepShipped  src/onion/relay.rs accept (shaped -> peel -> period -> replay
                  INSERT at :281 -> hold at :297; no rate check) and
                  src/onion/runtime.rs:328 push_exit (a queue that evicts its
                  oldest at EXIT_QUEUE_BOUND); relay_decision lets a node with
                  the tier active relay ("it still relays onion packets")
     StepSpec     the ruled order and exit above

   Proposed refusal tokens (edge's to choose, for registration with CC):
     onion_unshaped_link, onion_rate_limited, onion_header_open_failed,
     onion_period_mismatch, onion_replay, onion_hold_deferred,
     onion_exit_malformed (zero bytes or bound), onion_exit_store_refused,
     onion_mailbox_unsupported, onion_fetch_unsupported,
     onion_anonymous_not_relay                                              *)
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS Variant, HoldCap, RateCap, ExitCap, MaxPkts

\* ---------------------------------------------------------------- the core
Init0 == [seen |-> {}, held |-> 0, admitted |-> 0, anonymous |-> FALSE,
          exitq |-> <<>>,          \* shipped only: the exit queue
          atDoor |-> {}]           \* spec: rows handed to the door, awaiting its answer

Ref(tag, nm) == <<[k |-> "Refuse", tag |-> tag, name |-> nm], [k |-> "Count", name |-> nm]>>

StepWith(s, e, v) ==
  CASE e.k = "RateWindow" -> [s |-> [s EXCEPT !.admitted = 0], out |-> <<>>]
    [] e.k = "HoldFreed"  -> [s |-> [s EXCEPT !.held = IF s.held > 0 THEN s.held - 1 ELSE 0], out |-> <<>>]
    [] e.k = "ModeChanged" -> [s |-> [s EXCEPT !.anonymous = e.anonymous], out |-> <<>>]
    [] e.k = "StoreAnswered" ->
         IF v = "spec" /\ e.tag \in s.atDoor
         THEN [s |-> [s EXCEPT !.atDoor = s.atDoor \ {e.tag}],
               out |-> IF e.accepted THEN <<[k |-> "Count", name |-> "onion_exit_handed"]>>
                       ELSE <<[k |-> "Count", name |-> "onion_exit_store_refused"]>>]
         ELSE [s |-> s, out |-> <<>>]
    [] e.k = "PacketArrived" ->
       LET anonRef == v = "spec" /\ s.anonymous
           rateOK  == v = "shipped" \/ s.admitted < RateCap
           peel    == ~anonRef /\ e.shaped /\ rateOK
           pOK     == peel /\ e.period_ok
           isRep   == e.tag \in s.seen
           early   == v = "shipped" /\ pOK /\ ~isRep                 \* :281
           s1      == [s EXCEPT !.admitted = IF e.shaped THEN s.admitted + 1 ELSE s.admitted,
                                !.seen = IF early THEN s.seen \cup {e.tag} ELSE s.seen]
           pre     == CASE anonRef   -> "onion_anonymous_not_relay"
                        [] ~e.shaped -> "onion_unshaped_link"
                        [] ~rateOK   -> "onion_rate_limited"
                        [] ~e.period_ok -> "onion_period_mismatch"
                        [] isRep     -> "onion_replay"
                        [] OTHER     -> "none"
           peelOut == IF peel THEN <<[k |-> "Peel", tag |-> e.tag]>> ELSE <<>>
       IN IF pre /= "none" THEN [s |-> s1, out |-> peelOut \o Ref(e.tag, pre)]
          ELSE CASE e.kind = "forward" ->
                    IF s1.held < HoldCap
                    THEN [s |-> [s1 EXCEPT !.held = s1.held + 1, !.seen = s1.seen \cup {e.tag}],
                          out |-> peelOut \o <<[k |-> "Forward", tag |-> e.tag]>>]
                    ELSE [s |-> s1, out |-> peelOut \o Ref(e.tag, "onion_hold_deferred")]
                 [] e.kind = "final" /\ v = "shipped" ->
                    \* push_exit: a queue; at the bound the oldest is popped
                    LET q == IF Len(s1.exitq) >= ExitCap THEN Tail(s1.exitq) ELSE s1.exitq IN
                    [s |-> [s1 EXCEPT !.exitq = Append(q, e.tag), !.seen = s1.seen \cup {e.tag}],
                     out |-> peelOut \o (IF Len(s1.exitq) >= ExitCap
                                        THEN <<[k |-> "Evicted", tag |-> Head(s1.exitq)]>> ELSE <<>>)
                                    \o <<[k |-> "Count", name |-> "exit_pending_persist"]>>]
                 [] e.kind = "final" ->
                    IF ~e.zero_ok \/ ~e.len_ok THEN [s |-> s1, out |-> peelOut \o Ref(e.tag, "onion_exit_malformed")]
                    ELSE [s |-> [s1 EXCEPT !.seen = s1.seen \cup {e.tag}, !.atDoor = s1.atDoor \cup {e.tag}],
                          out |-> peelOut \o <<[k |-> "HandToStore", tag |-> e.tag]>>]
                 [] v = "shipped" ->     \* mailbox / fetch: accepted as built (RelayAction::Mailbox)
                    [s |-> [s1 EXCEPT !.seen = s1.seen \cup {e.tag}],
                     out |-> peelOut \o <<[k |-> "Mailbox", tag |-> e.tag]>>]
                 [] e.kind = "mailbox" -> [s |-> s1, out |-> peelOut \o Ref(e.tag, "onion_mailbox_unsupported")]
                 [] OTHER -> [s |-> s1, out |-> peelOut \o Ref(e.tag, "onion_fetch_unsupported")]
    [] OTHER -> [s |-> s, out |-> <<>>]

StepShipped(s, e) == StepWith(s, e, "shipped")
StepSpec(s, e)    == StepWith(s, e, "spec")
Step(s, e) == IF Variant = "shipped" THEN StepShipped(s, e) ELSE StepSpec(s, e)

\* ================================================================ the world
VARIABLES core, n, refusedAtHold, door, obs
vars == <<core, n, refusedAtHold, door, obs>>

Obs0 == [resendRefused |-> FALSE, resendSeen |-> FALSE, replayAccepted |-> FALSE, replaySeen |-> FALSE,
         overRatePeel |-> FALSE, floodSeen |-> FALSE, trimmed |-> FALSE, exitFull |-> FALSE,
         exitHeld |-> FALSE, finalSeen |-> FALSE, uncounted |-> FALSE, refusedSeen |-> FALSE,
         anonRelayed |-> FALSE, anonSeen |-> FALSE, mailboxTaken |-> FALSE, mailboxSeen |-> FALSE]

Init == /\ core = Init0 /\ n = 0 /\ refusedAtHold = {} /\ door = {} /\ obs = Obs0

Has(out, kind) == \E i \in 1..Len(out) : out[i].k = kind
Named(out) == \A i \in 1..Len(out) : out[i].k = "Refuse" =>
                 \E j \in 1..Len(out) : out[j].k = "Count" /\ out[j].name = out[i].name

\* ---- one Env action per kind of event
EnvPacket ==
  /\ n < MaxPkts
  /\ \E kind \in {"forward", "final", "mailbox", "fetch"},
        how \in {"fresh", "resend", "replay", "stale", "unshaped", "malformed"} :
     LET tag == CASE how = "resend" /\ refusedAtHold /= {} -> CHOOSE x \in refusedAtHold : TRUE
                  [] how = "replay" /\ core.seen /= {}    -> CHOOSE x \in core.seen : TRUE
                  [] OTHER                                 -> n + 1
         e   == [k |-> "PacketArrived", now |-> n, tag |-> tag, shaped |-> how /= "unshaped",
                 period_ok |-> how /= "stale", kind |-> kind,
                 zero_ok |-> how /= "malformed", len_ok |-> TRUE]
         r   == Step(core, e)
         ref == IF Has(r.out, "Refuse") THEN (CHOOSE i \in 1..Len(r.out) : r.out[i].k = "Refuse") ELSE 0
         nm  == IF ref > 0 THEN r.out[ref].name ELSE "none"
         acc == Has(r.out, "Forward") \/ Has(r.out, "HandToStore") \/ Has(r.out, "Mailbox")
                \/ (kind = "final" /\ Variant = "shipped" /\ ~Has(r.out, "Refuse"))
     IN /\ core' = r.s
        /\ refusedAtHold' = IF nm = "onion_hold_deferred" THEN refusedAtHold \cup {tag}
                            ELSE IF acc THEN refusedAtHold \ {tag} ELSE refusedAtHold
        /\ door' = door \cup (IF Has(r.out, "HandToStore") THEN {tag} ELSE {})
        /\ obs' = [obs EXCEPT
             !.resendSeen = obs.resendSeen \/ (how = "resend" /\ tag \in refusedAtHold),
             !.resendRefused = obs.resendRefused \/ (how = "resend" /\ tag \in refusedAtHold /\ nm = "onion_replay"
                                                    /\ core.held < HoldCap),
             !.replaySeen = obs.replaySeen \/ (how = "replay" /\ tag \in core.seen),
             !.replayAccepted = obs.replayAccepted \/ (how = "replay" /\ tag \in core.seen /\ acc),
             !.floodSeen = obs.floodSeen \/ core.admitted >= RateCap,
             !.overRatePeel = obs.overRatePeel \/ (Has(r.out, "Peel") /\ core.admitted >= RateCap),
             !.trimmed = obs.trimmed \/ Has(r.out, "Evicted"),
             !.exitFull = obs.exitFull \/ (kind = "final" /\ (Len(core.exitq) >= ExitCap \/ core.atDoor /= {})),
             !.exitHeld = obs.exitHeld \/ r.s.exitq /= <<>>,
             !.finalSeen = obs.finalSeen \/ kind = "final",
             !.uncounted = obs.uncounted \/ ~Named(r.out),
             !.refusedSeen = obs.refusedSeen \/ Has(r.out, "Refuse"),
             !.anonSeen = obs.anonSeen \/ core.anonymous,
             !.anonRelayed = obs.anonRelayed \/ (core.anonymous /\ acc),
             !.mailboxSeen = obs.mailboxSeen \/ kind \in {"mailbox", "fetch"},
             !.mailboxTaken = obs.mailboxTaken \/ (kind \in {"mailbox", "fetch"} /\ acc)]
  /\ n' = n + 1
EnvHoldFreed == /\ core.held > 0
                /\ core' = Step(core, [k |-> "HoldFreed", now |-> n]).s
                /\ UNCHANGED <<n, refusedAtHold, door, obs>>
EnvRateWindow == /\ core.admitted > 0
                 /\ core' = Step(core, [k |-> "RateWindow", now |-> n]).s
                 /\ UNCHANGED <<n, refusedAtHold, door, obs>>
EnvMode == /\ ~core.anonymous
           /\ core' = Step(core, [k |-> "ModeChanged", now |-> n, anonymous |-> TRUE]).s
           /\ UNCHANGED <<n, refusedAtHold, door, obs>>
EnvStore == \E tag \in door, ok \in BOOLEAN :
              /\ core' = Step(core, [k |-> "StoreAnswered", now |-> n, tag |-> tag, accepted |-> ok]).s
              /\ door' = door \ {tag}
              /\ UNCHANGED <<n, refusedAtHold, obs>>

Next == EnvPacket \/ EnvHoldFreed \/ EnvRateWindow \/ EnvMode \/ EnvStore
Spec == Init /\ [][Next]_vars

TypeOK == core.held <= HoldCap
\* 1. the accept order
ResendAfterHold   == ~obs.resendRefused
ReachResend       == ~obs.resendSeen
ReplayRefused     == ~obs.replayAccepted
ReachReplay       == ~obs.replaySeen
RatesBeforeDecap  == ~obs.overRatePeel
ReachFlood        == ~obs.floodSeen
\* 2. the exit: never trims, holds nothing, every refusal named and counted
ExitNeverTrims    == ~obs.trimmed
ReachExitBusy     == ~obs.exitFull
ExitHoldsNothing  == ~obs.exitHeld
ReachFinal        == ~obs.finalSeen
RefusalsCounted   == ~obs.uncounted
ReachRefusal      == ~obs.refusedSeen
NoMailboxIn46     == ~obs.mailboxTaken
ReachMailbox      == ~obs.mailboxSeen
\* 5. an anonymous node is never a relay
AnonymousNeverRelays == ~obs.anonRelayed
ReachAnonymous    == ~obs.anonSeen
=============================================================================
