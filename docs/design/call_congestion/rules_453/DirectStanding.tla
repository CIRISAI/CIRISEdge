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
                      retired                                              *)
EXTENDS Integers, Sequences

CONSTANTS Variant, H

Init0 == [shows |-> TRUE, retry |-> TRUE, retiring |-> FALSE, pendingSwap |-> FALSE]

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

StepShipped4531(s, e) == StepWith(s, e, "shipped4531")
StepSpec(s, e)        == StepWith(s, e, "spec")
Step(s, e) == IF Variant = "shipped4531" THEN StepShipped4531(s, e) ELSE StepSpec(s, e)

\* ================================================================ the world
VARIABLES core, t, path,       \* leviculum: "direct" | "retiring" | "relay"
          levRetry,            \* leviculum's background re-proposal flag
          shows, obs
vars == <<core, t, path, levRetry, shows, obs>>

Init == /\ core = Init0 /\ t = 0 /\ path = "direct" /\ levRetry = TRUE /\ shows = TRUE
        /\ obs = [badState |-> FALSE, retiredSeen |-> FALSE, reproposed |-> FALSE]

\* the shell carries out the commands in order
Apply(out) ==
  LET sets == SelectSeq(out, LAMBDA c : c.k = "SetRetry") IN
  /\ levRetry' = IF sets = <<>> THEN levRetry ELSE sets[Len(sets)].on
  /\ path' = IF \E i \in 1..Len(out) : out[i].k = "RetireLink" THEN "retiring" ELSE path

Note(p, r) == [obs EXCEPT !.badState = obs.badState \/ (p = "relay" /\ ~shows /\ r),
                          !.retiredSeen = obs.retiredSeen \/ (p = "relay" /\ ~shows)]

EnvPredicate == /\ t < H /\ shows
                /\ core' = Step(core, [k |-> "PredicateChanged", now |-> t, shows |-> FALSE]).s
                /\ shows' = FALSE /\ t' = t + 1
                /\ UNCHANGED <<path, levRetry, obs>>
EnvPass == /\ t < H
           /\ LET r == Step(core, [k |-> "Pass", now |-> t]) IN
              /\ core' = r.s /\ Apply(r.out)
              /\ obs' = Note(IF \E i \in 1..Len(r.out) : r.out[i].k = "RetireLink" THEN "retiring" ELSE path,
                             levRetry)
           /\ t' = t + 1 /\ UNCHANGED shows
\* leviculum finishes the retire (the link is back on its relay) BEFORE the
\* shell's await returns: the world's state between the two is observable
EnvLevRetired == /\ path = "retiring" /\ path' = "relay"
                 /\ obs' = Note("relay", levRetry)
                 /\ t' = t + 1 /\ UNCHANGED <<core, levRetry, shows>>
EnvRetireDone == /\ path = "relay" /\ core.retiring
                 /\ LET r == Step(core, [k |-> "RetireDone", now |-> t]) IN
                    /\ core' = r.s /\ Apply(r.out)
                 /\ obs' = obs /\ t' = t + 1 /\ UNCHANGED shows
\* leviculum's background re-proposal, while on, may bring a relayed link back direct
EnvRepropose == /\ path = "relay" /\ levRetry
                /\ path' = "direct"
                /\ obs' = [obs EXCEPT !.reproposed = obs.reproposed \/ ~shows]
                /\ t' = t + 1 /\ UNCHANGED <<core, levRetry, shows>>

Next == EnvPredicate \/ EnvPass \/ EnvLevRetired \/ EnvRetireDone \/ EnvRepropose
Spec == Init /\ [][Next]_vars

TypeOK == path \in {"direct", "retiring", "relay"}
\* no state has the link back on its relay for a false predicate with re-proposal on
RetryOffBeforeRetire == ~obs.badState
ReachRetired         == ~obs.retiredSeen
\* the consequence: a withheld address is never re-proposed onto a direct path
NoReproposeWithheld  == ~obs.reproposed
=============================================================================
