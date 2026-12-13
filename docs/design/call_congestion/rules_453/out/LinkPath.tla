------------------------------- MODULE LinkPath -------------------------------
(* P-PATH, restated in the shape of FSD/TRANSPORT_PRIMITIVES.md section 8.3:
   Step(s, e) per variant, Env with one action per kind of event, properties
   each paired with a reachability check (Reach*: expected to be VIOLATED).

   One ordered member pair: this node's out leg to member B. No call-only
   state except the epoch roll (an epoch change of B's call address); the
   flow's needs do not enter (a leg carries every flow).

   Events in:     Tick(now)
                  LinkOpened(now, inbound)      (B dialled this node)
                  EpochRolled(now)
                  DialOpened(now, gen)          (a dial's link keyed and named its stream)
                  DialNoPath(now, gen)          (a dial waited out the no-path timeout)
   Commands out:  Dial(gen), CloseLink(gen, name)

   Variants:
     StepShipped4531  av_call.rs:4914: an inbound races the dial in flight at
                      any age.
     StepDraft        rx fix3: an inbound races only a dial at least
                      RACE_AFTER_IN_FLIGHT (1 s) old; a roll races at any
                      age.
     StepSpec         StepDraft, plus: an inbound seen while the dial is
                      young is remembered (owed) and races when it turns 1 s.

   A completed dial installs the leg if there is none; otherwise its link
   closes with no hello (CloseLink "duplicate"). One step = 250 ms.          *)
EXTENDS Integers, FiniteSets, Sequences

CONSTANTS Variant, RaceAfter, NoPath, Setups, H

Never == -1

\* ================================================================ the core
Init0 == [leg |-> 0, inFlight |-> {}, started |-> [g \in {} |-> 0], nextGen |-> 1,
          raced |-> FALSE, owed |-> FALSE, rolled |-> FALSE]

StartDial(s, now) ==
  [s |-> [s EXCEPT !.inFlight = s.inFlight \cup {s.nextGen},
                   !.started = [g \in DOMAIN s.started \cup {s.nextGen} |->
                                  IF g = s.nextGen THEN now ELSE s.started[g]],
                   !.nextGen = s.nextGen + 1],
   out |-> <<[k |-> "Dial", gen |-> s.nextGen]>>]

Oldest(s) == CHOOSE g \in s.inFlight : \A h \in s.inFlight : g <= h
Young(s, now) == s.inFlight /= {} /\ now - s.started[Oldest(s)] < RaceAfter * 250

OnTick(s, e, v) ==
  CASE s.leg = 0 /\ s.inFlight = {} -> StartDial(s, e.now)
    [] v = "spec" /\ s.owed /\ s.leg = 0 /\ ~s.raced /\ s.inFlight /= {} /\ ~Young(s, e.now) ->
         LET r == StartDial(s, e.now) IN [s |-> [r.s EXCEPT !.raced = TRUE, !.owed = FALSE], out |-> r.out]
    [] OTHER -> [s |-> s, out |-> <<>>]

OnInbound(s, e, v) ==
  IF s.leg /= 0 \/ s.inFlight = {} \/ s.raced THEN [s |-> s, out |-> <<>>]
  ELSE IF v = "shipped4531" \/ ~Young(s, e.now)
       THEN LET r == StartDial(s, e.now) IN [s |-> [r.s EXCEPT !.raced = TRUE], out |-> r.out]
       ELSE [s |-> [s EXCEPT !.owed = (v = "spec")], out |-> <<>>]

OnRoll(s, e) ==
  IF s.leg /= 0 \/ s.inFlight = {} \/ s.raced THEN [s |-> [s EXCEPT !.rolled = TRUE], out |-> <<>>]
  ELSE LET r == StartDial(s, e.now) IN [s |-> [r.s EXCEPT !.raced = TRUE, !.rolled = TRUE], out |-> r.out]

OnOpened(s, e) ==
  IF e.gen \notin s.inFlight THEN [s |-> s, out |-> <<>>]
  ELSE IF s.leg = 0 THEN [s |-> [s EXCEPT !.leg = e.gen, !.inFlight = s.inFlight \ {e.gen}], out |-> <<>>]
  ELSE [s |-> [s EXCEPT !.inFlight = s.inFlight \ {e.gen}],
        out |-> <<[k |-> "CloseLink", gen |-> e.gen, name |-> "duplicate"]>>]

OnNoPath(s, e) == [s |-> [s EXCEPT !.inFlight = s.inFlight \ {e.gen}], out |-> <<>>]

StepWith(s, e, v) ==
  CASE e.k = "Tick"        -> OnTick(s, e, v)
    [] e.k = "LinkOpened"  -> OnInbound(s, e, v)
    [] e.k = "EpochRolled" -> OnRoll(s, e)
    [] e.k = "DialOpened"  -> OnOpened(s, e)
    [] e.k = "DialNoPath"  -> OnNoPath(s, e)
    [] OTHER               -> [s |-> s, out |-> <<>>]
StepShipped4531(s, e) == StepWith(s, e, "shipped4531")
StepDraft(s, e)       == StepWith(s, e, "draft")
StepSpec(s, e)        == StepWith(s, e, "spec")
Step(s, e) == CASE Variant = "shipped4531" -> StepShipped4531(s, e)
                [] Variant = "draft"       -> StepDraft(s, e)
                [] OTHER                   -> StepSpec(s, e)

\* ================================================================ the world
VARIABLES core, t, dials,    \* leviculum's dials: gen -> [doneAt, fate "open" | "nopath", start]
          inboundAt, rollAt, pend, obs

vars == <<core, t, dials, inboundAt, rollAt, pend, obs>>

Obs0 == [wasted |-> 0, legs |-> 0, twoInFlight |-> FALSE, stuckSeen |-> FALSE]

Init == /\ core = Init0 /\ t = 0 /\ dials = [g \in {} |-> [doneAt |-> 0, fate |-> "open", start |-> 0]]
        /\ inboundAt \in 0..10 \cup {H + 1} /\ rollAt \in {3, H + 1}
        /\ pend = {"tick", "inbound", "roll"} /\ obs = Obs0

\* carry out a step's commands: each Dial gets its fate (the path's nondeterminism)
Carry(r) ==
  LET dl == {r.out[i].gen : i \in {j \in 1..Len(r.out) : r.out[j].k = "Dial"}}
      cl == Cardinality({i \in 1..Len(r.out) : r.out[i].k = "CloseLink"})
  IN /\ core' = r.s
     /\ \E fates \in [dl -> ({"open"} \X Setups) \cup ({"nopath"} \X {NoPath})] :
          dials' = [g \in DOMAIN dials \cup dl |->
                      IF g \in dl THEN [doneAt |-> t + fates[g][2], fate |-> fates[g][1], start |-> t] ELSE dials[g]]
     /\ obs' = [obs EXCEPT !.wasted = obs.wasted + (IF ~core.rolled THEN cl ELSE 0),
                           !.legs = IF r.s.leg /= 0 THEN 1 ELSE 0,
                           !.twoInFlight = obs.twoInFlight \/ Cardinality(r.s.inFlight) >= 2,
                           !.stuckSeen = obs.stuckSeen \/ (\E g \in DOMAIN dials : dials[g].fate = "nopath"
                                                           /\ inboundAt < NoPath)]

\* ---- one Env action per kind of event
EnvTick == /\ "tick" \in pend
           /\ Carry(Step(core, [k |-> "Tick", now |-> t * 250]))
           /\ pend' = pend \ {"tick"} /\ UNCHANGED <<t, inboundAt, rollAt>>
EnvInbound == /\ "inbound" \in pend /\ t = inboundAt
              /\ Carry(Step(core, [k |-> "LinkOpened", now |-> t * 250, inbound |-> TRUE]))
              /\ pend' = pend \ {"inbound"} /\ UNCHANGED <<t, inboundAt, rollAt>>
EnvRoll == /\ "roll" \in pend /\ t = rollAt
           \* the roll makes every dial in flight stale (aimed at the old address)
           /\ LET r == Step(core, [k |-> "EpochRolled", now |-> t * 250]) IN
              /\ Carry(r)
           /\ pend' = pend \ {"roll"} /\ UNCHANGED <<t, inboundAt, rollAt>>
EnvDialDone ==
  \E g \in DOMAIN dials :
    /\ dials[g].doneAt = t /\ g \in core.inFlight
    \* a dial started before the roll aims at the old address: it never opens
    /\ Carry(Step(core, IF dials[g].fate = "open" /\ ~(dials[g].start < rollAt /\ rollAt <= t)
                        THEN [k |-> "DialOpened", now |-> t * 250, gen |-> g]
                        ELSE [k |-> "DialNoPath", now |-> t * 250, gen |-> g]))
    /\ UNCHANGED <<t, inboundAt, rollAt, pend>>
EnvAdvance == /\ t < H /\ pend \cap {"tick"} = {}
              /\ ~(\E g \in DOMAIN dials : dials[g].doneAt = t /\ g \in core.inFlight)
              /\ (t /= inboundAt \/ "inbound" \notin pend) /\ (t /= rollAt \/ "roll" \notin pend)
              /\ t' = t + 1 /\ pend' = pend \cup {"tick"}
              /\ UNCHANGED <<core, dials, inboundAt, rollAt, obs>>

Next == EnvAdvance \/ EnvTick \/ EnvInbound \/ EnvRoll \/ EnvDialDone
Spec == Init /\ [][Next]_vars

\* ================================================================ properties
TypeOK == core.leg >= 0
AtMostOneLeg   == obs.legs <= 1
NoWastedLink   == obs.wasted = 0
ReachTwoDials  == ~obs.twoInFlight
\* a dial stuck on the no-path timeout is raced when B dials in, at any age
StuckAlwaysRaced == (obs.stuckSeen /\ t >= NoPath /\ rollAt > H) => core.raced
ReachStuck     == ~obs.stuckSeen
OneLegAtEnd    == (t = H) => core.leg /= 0
\* 46.0 (RACE_AFTER_IN_FLIGHT 500 ms): a stuck dial raced by B's inbound has
\* the leg up within 1 s (4 ticks) of the inbound (the mesh witness's bound)
LegsUpWithin1s == (obs.stuckSeen /\ rollAt > H /\ inboundAt < NoPath /\ t >= inboundAt + 4) => core.leg /= 0
ReachLeg       == core.leg = 0
=============================================================================
