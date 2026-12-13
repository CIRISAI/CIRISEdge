------------------------------- MODULE Receive -------------------------------
(* P-RECV, restated in the shape of FSD/TRANSPORT_PRIMITIVES.md section 8.3:
   Step(s, e) per variant, Env with one action per kind of event, properties
   each paired with a reachability check (Reach*: expected to be VIOLATED).

   One link, one flow, the receive path's attribution gate. The flow's needs
   enter as Hold: TRUE (a unit may wait: replayed in order once attributed)
   or FALSE (a short deadline: dropped by name while pending).

   Events in:     Tick(now)                         (handle_timeout)
                  UnitArrived(now, seq)
                  VerdictLanded(now, gen, attributed, readStarted, version)
                  StandingChanged(now, stands, version)   (the kernel's push)
   Commands out:  Deliver(seq), Drop(seq, name), StartCheck(gen),
                  ReadInline (shipped: the loop awaits the store), CloseLink(name)

   Variants:
     StepShipped4531  a miss reads the store INSIDE the loop (the shell
                      delivers nothing else until the read lands); the
                      verdict is cached for SERVE_MAX from the read's end.
     StepDraft        rx 286179e5 as specified: serve < REFRESH_AFTER; stale
                      + one refresh to SERVE_MAX (from the read's START);
                      Wait past it; no new check while one started less
                      than CHECK_RETRY (5 s) ago is in flight; land() takes
                      only the newest generation, never older than the
                      verdict. It does not read StandingChanged.
     StepNewest       the 46.0 start rule with the draft's landing rule (only
                      the newest check applies)
     StepSpec         (= av_attribution.rs on work/46.0: AV_VERDICT_CHECK_LOST,
                      land() compares read_at, no generation) StepDraft, plus:
                      a check is presumed lost after
                      RetryAfterFail (1 s); land() takes any check not older
                      than the verdict (no generation rule, so slow reads
                      cannot starve); verdicts carry the kernel's version and
                      an older version never overwrites a newer one; a
                      StandingChanged(stands = FALSE) closes the link at
                      once and drops what is held: a revocation stops units
                      already in flight, not only new reads.

   Scale: one tick = 250 ms; the ms constants are in ticks (REFRESH_AFTER 4,
   SERVE_MAX 12, CHECK_RETRY 20, RetryAfterFail 4).                        *)
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS Variant, Hold, RefreshAfter, ServeMax, CheckRetry, RetryAfterFail, HoldMax,
          ReadMax, PushDelay, H

Never == -1
Max(a, b) == IF a > b THEN a ELSE b

\* ================================================================ the core
Init0 == [verdict |-> "none", readAt |-> Never, version |-> 0,
          check |-> [gen |-> 0, at |-> Never],        \* the check in flight (at = Never: none)
          nextGen |-> 1, held |-> <<>>, everAttr |-> FALSE, closed |-> FALSE,
          inline |-> FALSE]                            \* shipped: awaiting an inline read

CanStart(s, now, v) ==
  s.check.at = Never \/ now - s.check.at >= (IF v \in {"spec", "newest"} THEN RetryAfterFail ELSE CheckRetry)

\* the unit of this event, by the verdict as it stands
OnUnit(s, e, v) ==
  LET age   == IF s.readAt = Never THEN 1000 ELSE e.now - s.readAt
      serve == s.verdict = "attr" /\ age < ServeMax /\ s.held = <<>>
      refuse == s.verdict = "ref" /\ age < ServeMax /\ s.held = <<>>
      stale == (serve \/ refuse) /\ age >= RefreshAfter
      wait  == ~serve /\ ~refuse
      start == (wait \/ stale) /\ CanStart(s, e.now, v)
      s1    == IF start THEN [s EXCEPT !.check = [gen |-> s.nextGen, at |-> e.now], !.nextGen = s.nextGen + 1]
               ELSE s
      ck    == IF start THEN <<[k |-> "StartCheck", gen |-> s.nextGen]>> ELSE <<>>
  IN CASE s.closed -> [s |-> s, out |-> <<[k |-> "Drop", seq |-> e.seq, name |-> "closed"]>>]
       [] serve   -> [s |-> s1, out |-> ck \o <<[k |-> "Deliver", seq |-> e.seq]>>]
       [] refuse  -> [s |-> s1, out |-> ck \o <<[k |-> "Drop", seq |-> e.seq, name |-> "refused"]>>]
       [] Hold /\ Len(s.held) < HoldMax ->
                     [s |-> [s1 EXCEPT !.held = Append(s.held, e.seq)], out |-> ck]
       [] OTHER   -> [s |-> s1, out |-> ck \o <<[k |-> "Drop", seq |-> e.seq, name |-> "pending"]>>]

Replay(held) == [i \in 1..Len(held) |-> [k |-> "Deliver", seq |-> held[i]]]
DropAll(held, nm) == [i \in 1..Len(held) |-> [k |-> "Drop", seq |-> held[i], name |-> nm]]

OnLanded(s, e, v) ==
  LET newest == e.gen = s.check.gen
      older  == s.readAt /= Never /\ e.readStarted < s.readAt
      oldVer == v = "spec" /\ e.version < s.version
      apply  == ~s.closed /\ ~older /\ ~oldVer /\ (v = "spec" \/ newest)   \* draft, newest: only the newest check
      revoke == ~e.attributed /\ s.everAttr
      s1     == [s EXCEPT !.verdict = IF e.attributed THEN "attr" ELSE "ref",
                          !.readAt = e.readStarted, !.version = Max(s.version, e.version),
                          !.check = IF newest THEN [gen |-> 0, at |-> Never] ELSE s.check,
                          !.held = <<>>, !.everAttr = s.everAttr \/ e.attributed,
                          !.closed = revoke]
  IN IF ~apply THEN [s |-> s, out |-> <<>>]
     ELSE [s |-> s1, out |-> IF e.attributed THEN Replay(s.held)
                             ELSE DropAll(s.held, "refused") \o
                                  (IF revoke THEN <<[k |-> "CloseLink", name |-> "revoked"]>> ELSE <<>>)]

OnStanding(s, e, v) ==
  IF v /= "spec" \/ e.stands \/ e.version < s.version \/ s.closed THEN [s |-> s, out |-> <<>>]
  ELSE [s |-> [s EXCEPT !.verdict = "ref", !.version = e.version, !.held = <<>>, !.closed = TRUE],
        out |-> DropAll(s.held, "revoked") \o <<[k |-> "CloseLink", name |-> "revoked"]>>]

\* shipped: a miss (no verdict, or past the cache window) reads inline
OnUnitShipped(s, e) ==
  LET age == IF s.readAt = Never THEN 1000 ELSE e.now - s.readAt IN
  CASE s.closed -> [s |-> s, out |-> <<[k |-> "Drop", seq |-> e.seq, name |-> "closed"]>>]
    [] s.verdict = "attr" /\ age < ServeMax ->
         [s |-> s, out |-> <<[k |-> "Deliver", seq |-> e.seq]>>]
    [] s.verdict = "ref" /\ age < ServeMax ->
         [s |-> s, out |-> <<[k |-> "Drop", seq |-> e.seq, name |-> "refused"]>>]
    [] OTHER ->
         [s |-> [s EXCEPT !.inline = TRUE, !.held = Append(s.held, e.seq),
                          !.check = [gen |-> s.nextGen, at |-> e.now], !.nextGen = s.nextGen + 1],
          out |-> <<[k |-> "ReadInline", gen |-> s.nextGen]>>]

OnLandedShipped(s, e) ==
  IF ~s.inline \/ e.gen /= s.check.gen THEN [s |-> s, out |-> <<>>]
  ELSE LET revoke == ~e.attributed /\ s.everAttr IN
       [s |-> [s EXCEPT !.inline = FALSE, !.verdict = IF e.attributed THEN "attr" ELSE "ref",
                        !.readAt = e.now,                  \* cached from the read's END
                        !.check = [gen |-> 0, at |-> Never], !.held = <<>>,
                        !.everAttr = s.everAttr \/ e.attributed, !.closed = revoke],
        out |-> IF e.attributed THEN Replay(s.held) ELSE DropAll(s.held, "refused")]

StepShipped4531(s, e) ==
  CASE e.k = "UnitArrived"   -> OnUnitShipped(s, e)
    [] e.k = "VerdictLanded" -> OnLandedShipped(s, e)
    [] OTHER                 -> [s |-> s, out |-> <<>>]
StepDraft(s, e) ==
  CASE e.k = "UnitArrived"     -> OnUnit(s, e, "draft")
    [] e.k = "VerdictLanded"   -> OnLanded(s, e, "draft")
    [] e.k = "StandingChanged" -> OnStanding(s, e, "draft")
    [] OTHER                   -> [s |-> s, out |-> <<>>]
StepSpec(s, e) ==
  CASE e.k = "UnitArrived"     -> OnUnit(s, e, "spec")
    [] e.k = "VerdictLanded"   -> OnLanded(s, e, "spec")
    [] e.k = "StandingChanged" -> OnStanding(s, e, "spec")
    [] OTHER                   -> [s |-> s, out |-> <<>>]
\* the 46.0 start rule (lost after 1 s) with the draft's landing rule (only
\* the newest check applies): the variant 46.0 replaced
StepNewest(s, e) ==
  CASE e.k = "UnitArrived"     -> OnUnit(s, e, "newest")
    [] e.k = "VerdictLanded"   -> OnLanded(s, e, "newest")
    [] e.k = "StandingChanged" -> OnStanding(s, e, "newest")
    [] OTHER                   -> [s |-> s, out |-> <<>>]
Step(s, e) == CASE Variant = "shipped4531" -> StepShipped4531(s, e)
                [] Variant = "draft"       -> StepDraft(s, e)
                [] Variant = "newest"      -> StepNewest(s, e)
                [] OTHER                   -> StepSpec(s, e)

\* ================================================================ the world
VARIABLES core, t, revokeAt,  \* the kernel revokes the binding at tick revokeAt
          reads,              \* the store's reads: set of [gen, start, at, lost, fated]
          arrPend,            \* this tick's unit not yet handed over
          pushPend,           \* the kernel's StandingChanged not yet delivered
          shell,              \* shipped: units the shell holds while the loop awaits a read
          nextSeq, delivered, dropped, obs

vars == <<core, t, revokeAt, reads, arrPend, pushPend, shell, nextSeq, delivered, dropped, obs>>

Obs0 == [maxTurn |-> 0, miss |-> FALSE, lateDeliver |-> FALSE, afterPush |-> FALSE,
         pushSeen |-> FALSE, replayed |-> FALSE, held |-> FALSE, anyLost |-> FALSE,
         waitedLong |-> FALSE, starvedLong |-> FALSE]

Init == /\ core = Init0 /\ t = 0 /\ revokeAt \in {8, 14, H + 1}
        /\ reads = {} /\ arrPend = TRUE /\ pushPend = FALSE /\ shell = <<>>
        /\ nextSeq = 0 /\ delivered = <<>> /\ dropped = {} /\ obs = Obs0

Version(tt) == IF tt >= revokeAt THEN 2 ELSE 1
Dels(out)  == LET d == SelectSeq(out, LAMBDA c : c.k = "Deliver") IN [i \in 1..Len(d) |-> d[i].seq]
Drops(out) == {out[i].seq : i \in {j \in 1..Len(out) : out[j].k = "Drop"}}
Starts(out) == {out[i].gen : i \in {j \in 1..Len(out) : out[j].k \in {"StartCheck", "ReadInline"}}}
HasDel(out) == \E i \in 1..Len(out) : out[i].k = "Deliver"

\* carry out one step's commands and note what the properties read
Carry(res, old, rd) ==
  /\ core' = res.s
  /\ reads' = rd \cup {[gen |-> g, start |-> t, at |-> t, lost |-> FALSE, fated |-> FALSE] : g \in Starts(res.out)}
  /\ delivered' = delivered \o Dels(res.out)
  /\ dropped' = dropped \cup Drops(res.out)
  /\ obs' = [obs EXCEPT
       !.miss = obs.miss \/ Starts(res.out) /= {},
       !.lateDeliver = obs.lateDeliver \/ (HasDel(res.out) /\ t >= revokeAt + ServeMax),
       !.afterPush = obs.afterPush \/ (obs.pushSeen /\ HasDel(res.out)),
       !.replayed = obs.replayed \/ (Len(old.held) > 0 /\ Len(Dels(res.out)) > 1),
       !.held = obs.held \/ Len(res.s.held) > 0,
       !.waitedLong = obs.waitedLong \/ (~obs.anyLost /\ t < revokeAt /\ old.verdict = "attr"
                                         /\ old.readAt /= Never /\ t - old.readAt >= ServeMax + ReadMax + 1),
       !.starvedLong = obs.starvedLong \/ (t < revokeAt /\ old.verdict = "attr" /\ old.readAt /= Never
                                           /\ t - old.readAt >= Max(RefreshAfter, ReadMax)
                                              + Max(RetryAfterFail, ReadMax) + ReadMax + 1)]

\* ---- one Env action per kind of event
EnvTick ==
  /\ t < H /\ ~arrPend /\ ~pushPend /\ shell = <<>>
  /\ \A r \in reads : r.fated /\ (r.lost \/ r.at > t)
  /\ t' = t + 1 /\ arrPend' = TRUE
  /\ pushPend' = (t + 1 = revokeAt + PushDelay)
  /\ UNCHANGED <<core, revokeAt, reads, shell, nextSeq, delivered, dropped, obs>>

\* the store fixes a new read's latency (1..ReadMax ticks) and fate (lost at
\* most once a run; the shipped inline read cannot be lost: it is awaited)
EnvReadFate ==
  \E r \in reads :
    /\ ~r.fated
    /\ \E l \in 1..ReadMax, lost \in (IF Variant = "shipped4531" \/ obs.anyLost THEN {FALSE} ELSE BOOLEAN) :
         /\ reads' = (reads \ {r}) \cup {[r EXCEPT !.at = r.start + l, !.lost = lost, !.fated = TRUE]}
         /\ obs' = [obs EXCEPT !.anyLost = obs.anyLost \/ lost]
    /\ UNCHANGED <<core, t, revokeAt, arrPend, pushPend, shell, nextSeq, delivered, dropped>>

EnvLand ==
  \E r \in reads :
    /\ r.fated /\ ~r.lost /\ r.at <= t
    /\ LET e == [k |-> "VerdictLanded", now |-> t, gen |-> r.gen, attributed |-> r.start < revokeAt,
                 readStarted |-> r.start, version |-> Version(r.start)]
       IN Carry(Step(core, e), core, reads \ {r})
    /\ UNCHANGED <<t, revokeAt, arrPend, pushPend, shell, nextSeq>>

EnvArrive ==
  /\ arrPend
  /\ IF core.inline                   \* shipped: the loop is inside a read; the shell holds the unit
     THEN /\ shell' = Append(shell, nextSeq)
          /\ obs' = [obs EXCEPT !.maxTurn = Max(obs.maxTurn, Len(shell) + 1)]
          /\ UNCHANGED <<core, reads, delivered, dropped>>
     ELSE /\ shell = <<>>
          /\ Carry(Step(core, [k |-> "UnitArrived", now |-> t, seq |-> nextSeq]), core, reads)
          /\ UNCHANGED shell
  /\ arrPend' = FALSE /\ nextSeq' = nextSeq + 1
  /\ UNCHANGED <<t, revokeAt, pushPend>>

\* shipped: once the read lands, the shell hands the units it held to the loop
EnvShellDrain ==
  /\ shell /= <<>> /\ ~core.inline
  /\ Carry(Step(core, [k |-> "UnitArrived", now |-> t, seq |-> Head(shell)]), core, reads)
  /\ shell' = Tail(shell)
  /\ UNCHANGED <<t, revokeAt, arrPend, pushPend, nextSeq>>

EnvPush ==
  /\ pushPend
  /\ LET res == Step(core, [k |-> "StandingChanged", now |-> t, stands |-> FALSE, version |-> 2]) IN
     /\ core' = res.s
     /\ dropped' = dropped \cup Drops(res.out)
     /\ obs' = [obs EXCEPT !.pushSeen = TRUE]
  /\ pushPend' = FALSE
  /\ UNCHANGED <<t, revokeAt, reads, arrPend, shell, nextSeq, delivered>>

Next == EnvTick \/ EnvReadFate \/ EnvLand \/ EnvArrive \/ EnvShellDrain \/ EnvPush
Spec == Init /\ [][Next]_vars

\* ================================================================ properties
TypeOK == core.verdict \in {"none", "attr", "ref"}
\* the loop's turn: no unit waits in the shell behind a store read
LoopNeverBlocks   == obs.maxTurn = 0
ReachMiss         == ~obs.miss
\* nothing delivered at or after revocation + SERVE_MAX
NoDeliveryPastRevocation == ~obs.lateDeliver
ReachRevoked      == ~(t >= revokeAt + ServeMax)
\* a revocation stops units in flight: nothing delivered once the kernel's push arrived
RevocationStopsInFlight == ~obs.afterPush
ReachPush         == ~obs.pushSeen
\* in order, each once
InOrder == \A i, j \in 1..Len(delivered) : i < j => delivered[i] < delivered[j]
ReachReplay       == ~obs.replayed
HoldBounded       == Len(core.held) <= HoldMax
ReachHeld         == ~obs.held
\* with every check landing, never in Wait past SERVE_MAX + one read
NoWaitWithoutFailure == ~obs.waitedLong
\* one lost refresh costs at most one retry and one read
NoCheckStarvation == ~obs.starvedLong
ReachLost         == ~obs.anyLost
=============================================================================
