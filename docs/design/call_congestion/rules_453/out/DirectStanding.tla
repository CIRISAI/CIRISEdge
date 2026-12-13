---------------------------- MODULE DirectStanding ----------------------------
(* P-PATH, the direct-path half (Level 0), in the shape of FSD section 8.3:
   Step per variant, Env with one action per kind of event, properties each
   paired with a reachability check (Reach*: expected to be VIOLATED).

   One link to a peer, on a direct path. The node's address predicate for it
   can turn false (the node went anonymous, or the room standing ended). Then
   the link must be retired back to its relay, and leviculum's background
   re-proposal must be OFF first: a link seen back on its relay for that
   reason with re-proposal still on can be re-proposed straight back to a
   direct path, showing the address the predicate withholds.

   Events in:   Pass(now)                      (the shell's periodic pass)
                PredicateChanged(now, shows)   (anonymity or standing, from the kernel)
                RetireDone(now)                (leviculum finished retiring: the await returns)
   Commands:    SetRetry(on), RetireLink

   Variants:
     StepShipped4531  src/transport/reticulum.rs ~11040-11085 at v45.3.1:
                      retire_direct_link(..).await first; the retry flag is
                      swapped after it returns
     StepSpec         work/46.0: the retry flag is swapped BEFORE any link is
                      retired
   47.0 (the transport's background retry is removed; the policy core owns
   the retries of a direct-link proposal). Extra events and commands:
                Answer(now, kind)   kind: "accept" | "notyet" | "refused"
                Propose             (command: offer the direct link once)
     StepCoreOwns     the core proposes only while the predicate shows, at
                      its own time; "notyet" is retried at the base delay,
                      "refused" doubles the backoff (to MaxBack); an accept
                      that comes back after the predicate turned false is
                      retired at once, never used
     "waitbackoff"    as coreowns, but "notyet" is backed off like a refusal
     "acceptlate"     as coreowns, but a late accept is used as it comes   *)
EXTENDS Integers, Sequences

CONSTANTS Variant, H, Base, MaxBack

Core == Variant \in {"coreowns", "waitbackoff", "acceptlate"}

Init0 == [shows |-> TRUE, retry |-> ~Core, retiring |-> FALSE, pendingSwap |-> FALSE,
          inflight |-> FALSE, next |-> 0, back |-> Base]

StepWith(s, e, v) ==
  CASE e.k = "PredicateChanged" -> [s |-> [s EXCEPT !.shows = e.shows], out |-> <<>>]
    [] e.k = "Pass" /\ ~s.retiring ->
         LET want == s.shows
             retire == ~s.shows
         IN IF v = "spec"
            THEN [s |-> [s EXCEPT !.retry = want, !.retiring = retire],
                  out |-> (IF want /= s.retry THEN <<[k |-> "SetRetry", on |-> want]>> ELSE <<>>)
                          \o (IF retire THEN <<[k |-> "RetireLink"]>> ELSE <<>>)]
            ELSE IF retire
                 THEN [s |-> [s EXCEPT !.retiring = TRUE, !.pendingSwap = TRUE],
                       out |-> <<[k |-> "RetireLink"]>>]
                 ELSE [s |-> [s EXCEPT !.retry = want],
                       out |-> IF want /= s.retry THEN <<[k |-> "SetRetry", on |-> want]>> ELSE <<>>]
    [] e.k = "RetireDone" ->
         IF v = "shipped4531" /\ s.pendingSwap
         THEN [s |-> [s EXCEPT !.retiring = FALSE, !.pendingSwap = FALSE, !.retry = s.shows],
               out |-> IF s.shows /= s.retry THEN <<[k |-> "SetRetry", on |-> s.shows]>> ELSE <<>>]
         ELSE [s |-> [s EXCEPT !.retiring = FALSE], out |-> <<>>]
    [] OTHER -> [s |-> s, out |-> <<>>]

\* the policy core owns the proposal and its retries (no transport retry)
StepCoreOwns(s, e) ==
  CASE e.k = "PredicateChanged" -> [s |-> [s EXCEPT !.shows = e.shows], out |-> <<>>]
    [] e.k = "Pass" /\ ~s.retiring /\ ~s.shows /\ e.path = "direct" ->
         [s |-> [s EXCEPT !.retiring = TRUE], out |-> <<[k |-> "RetireLink"]>>]
    [] e.k = "Pass" /\ s.shows /\ e.path = "relay" /\ ~s.inflight /\ e.now >= s.next ->
         [s |-> [s EXCEPT !.inflight = TRUE], out |-> <<[k |-> "Propose"]>>]
    [] e.k = "Answer" /\ s.inflight ->
         CASE e.kind = "accept" ->
                IF ~s.shows /\ Variant /= "acceptlate"
                THEN [s |-> [s EXCEPT !.inflight = FALSE, !.retiring = TRUE, !.back = Base],
                      out |-> <<[k |-> "UseDirect"], [k |-> "RetireLink"]>>]
                ELSE [s |-> [s EXCEPT !.inflight = FALSE, !.back = Base], out |-> <<[k |-> "UseDirect"]>>]
           [] e.kind = "notyet" /\ Variant /= "waitbackoff" ->
                [s |-> [s EXCEPT !.inflight = FALSE, !.next = e.now + Base], out |-> <<>>]
           [] OTHER ->       \* refused (or, under waitbackoff, notyet too)
                [s |-> [s EXCEPT !.inflight = FALSE, !.next = e.now + s.back,
                                 !.back = IF 2 * s.back > MaxBack THEN MaxBack ELSE 2 * s.back], out |-> <<>>]
    [] e.k = "RetireDone" -> [s |-> [s EXCEPT !.retiring = FALSE], out |-> <<>>]
    [] OTHER -> [s |-> s, out |-> <<>>]

StepShipped4531(s, e) == StepWith(s, e, "shipped4531")
StepSpec(s, e)        == StepWith(s, e, "spec")
Step(s, e) == IF Core THEN StepCoreOwns(s, e)
              ELSE IF Variant = "shipped4531" THEN StepShipped4531(s, e) ELSE StepSpec(s, e)

\* ================================================================ the world
VARIABLES core, t, path,       \* leviculum: "direct" | "retiring" | "relay"
          levRetry,            \* leviculum's background re-proposal flag
          shows, asked, obs
vars == <<core, t, path, levRetry, shows, asked, obs>>

Init == /\ core = Init0 /\ t = 0 /\ path = (IF Core THEN "relay" ELSE "direct") /\ levRetry = ~Core
        /\ shows = TRUE /\ asked = FALSE
        /\ obs = [badState |-> FALSE, retiredSeen |-> FALSE, reproposed |-> FALSE,
                  waitBacked |-> FALSE, notYetSeen |-> FALSE, refusedSeen |-> FALSE, usedSeen |-> FALSE]

\* the shell carries out the commands in order
Apply(out) ==
  LET sets == SelectSeq(out, LAMBDA c : c.k = "SetRetry") IN
  /\ levRetry' = IF sets = <<>> THEN levRetry ELSE sets[Len(sets)].on
  /\ path' = IF \E i \in 1..Len(out) : out[i].k = "RetireLink" THEN "retiring"
            ELSE IF \E i \in 1..Len(out) : out[i].k = "UseDirect" THEN "direct" ELSE path
  /\ asked' = IF \E i \in 1..Len(out) : out[i].k = "Propose" THEN TRUE ELSE asked

Note(p, r) == [obs EXCEPT !.badState = obs.badState \/ (p = "relay" /\ ~shows /\ r),
                          !.retiredSeen = obs.retiredSeen \/ (p = "relay" /\ ~shows),
                          !.reproposed = obs.reproposed \/ (p = "direct" /\ ~shows /\ Core)]

EnvPredicate == /\ t < H /\ shows
                /\ core' = Step(core, [k |-> "PredicateChanged", now |-> t, shows |-> FALSE]).s
                /\ shows' = FALSE /\ t' = t + 1
                /\ UNCHANGED <<path, levRetry, asked, obs>>
EnvPass == /\ t < H
           /\ LET r == Step(core, [k |-> "Pass", now |-> t, path |-> path]) IN
              /\ core' = r.s /\ Apply(r.out)
              /\ obs' = Note(IF \E i \in 1..Len(r.out) : r.out[i].k = "RetireLink" THEN "retiring" ELSE path,
                             levRetry)
           /\ t' = t + 1 /\ UNCHANGED shows
\* leviculum finishes the retire (the link is back on its relay) BEFORE the
\* shell's await returns: the world's state between the two is observable
EnvLevRetired == /\ path = "retiring" /\ path' = "relay"
                 /\ obs' = Note("relay", levRetry)
                 /\ t' = t + 1 /\ UNCHANGED <<core, levRetry, shows, asked>>
EnvRetireDone == /\ path = "relay" /\ core.retiring
                 /\ LET r == Step(core, [k |-> "RetireDone", now |-> t]) IN
                    /\ core' = r.s /\ Apply(r.out)
                 /\ obs' = obs /\ t' = t + 1 /\ UNCHANGED shows
\* leviculum's background re-proposal, while on, may bring a relayed link back direct
EnvRepropose == /\ path = "relay" /\ levRetry
                /\ path' = "direct"
                /\ obs' = [obs EXCEPT !.reproposed = obs.reproposed \/ ~shows]
                /\ t' = t + 1 /\ UNCHANGED <<core, levRetry, shows, asked>>
\* the peer answers the proposal (47.0, the core owns the retries)
EnvAnswer == /\ asked /\ t < H
             /\ \E kind \in {"accept", "notyet", "refused"} :
                LET r == Step(core, [k |-> "Answer", now |-> t, kind |-> kind]) IN
                /\ core' = r.s /\ asked' = FALSE
                /\ path' = IF \E i \in 1..Len(r.out) : r.out[i].k = "RetireLink" THEN "retiring"
                           ELSE IF \E i \in 1..Len(r.out) : r.out[i].k = "UseDirect" THEN "direct" ELSE path
                /\ LET o == Note(IF \E i \in 1..Len(r.out) : r.out[i].k = "RetireLink" THEN "retiring"
                                 ELSE IF \E i \in 1..Len(r.out) : r.out[i].k = "UseDirect" THEN "direct"
                                 ELSE path, levRetry)
                   IN obs' = [o EXCEPT
                        !.waitBacked = o.waitBacked \/ (kind = "notyet" /\ (r.s.next /= t + Base \/ r.s.back /= core.back)),
                        !.notYetSeen = o.notYetSeen \/ kind = "notyet",
                        !.refusedSeen = o.refusedSeen \/ (kind = "refused" /\ core.back > Base),
                        !.usedSeen = o.usedSeen \/ (kind = "accept" /\ ~shows)]
             /\ t' = t + 1 /\ UNCHANGED <<levRetry, shows>>

Next == EnvPredicate \/ EnvPass \/ EnvLevRetired \/ EnvRetireDone \/ EnvRepropose \/ EnvAnswer
Spec == Init /\ [][Next]_vars

TypeOK == path \in {"direct", "retiring", "relay"}
\* no state has the link back on its relay for a false predicate with re-proposal on
RetryOffBeforeRetire == ~obs.badState
ReachRetired         == ~obs.retiredSeen
\* the consequence: a withheld address is never re-proposed onto a direct path
NoReproposeWithheld  == ~obs.reproposed
\* 47.0: a "not yet" is retried at the base delay, never backed off like a refusal
WaitNotBackedOffAsRefusal == ~obs.waitBacked
ReachNotYet          == ~obs.notYetSeen
ReachRefusedTwice    == ~obs.refusedSeen
ReachLateAccept      == ~obs.usedSeen
=============================================================================
