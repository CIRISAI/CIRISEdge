------------------------------- MODULE Estimate -------------------------------
(* P-EST, restated in the shape of FSD/TRANSPORT_PRIMITIVES.md section 8.3:

     1. Step(s, e): a pure operator from the core's own state and ONE event
        to [s |-> new state, out |-> commands]. No primes, no world state, no
        variant switch inside. One operator per variant:
          StepShipped4531   egress_budget.rs at v45.3.1 + the reading as built
                            (age from the send clock: the scheduler's wait is
                            in it; media on datagrams carries no proof)
          StepPick35b       the R35b pick as first written, its delivered
                            rate the sum of the children's reports
          StepSpec          the revised pick (below)
     2. Env: one action per kind of event, all nondeterminism here.
     3. Properties of the composition, each paired with a reachability
        check (an invariant named Reach* that TLC is EXPECTED to violate: the
        state the property guards is reached).

   Events in (section 8.4):  Tick(now)
                             UnitOffered(now, id, cls, len)
                             UnitHandedOff(now, id, cls, len)
                             UnitProved(now, id)
                             ReportArrived(now, child, wire, expected)
   Commands out:             SetRate(r)            (r = 0: none in force)

   The core is the uplink's: one per node, fed by every unit handed off
   (charged once, at hand-off, whatever its flow), so a reading and a rate
   exist with no call up. The reading is the age of the oldest unproved
   timed unit less the RTT floor: StepShipped4531 ages it from the send
   clock (UnitOffered: it enters the scheduler), StepSpec from the hand-off.

   StepSpec, against the external review (rules_453/reviews/2026-11-29-...):
     - a no-op cut does not stamp;
     - `from` and the slope use the most recent use (last tick, open window,
       closed window), not a window lagging up to 2 s;
     - the cut drains the standing queue (0.95 x delivered less the backlog
       spread over 1 s);
     - reports: at a cut, the bound 0.95 x f x use applies with f the
       SECOND-highest fresh reported fraction (one reporter cannot lower it:
       a denial counts only across two distinct children);
     - clear never lowers R; one probe per 250 ms;
     - lift after 3 s clear when (use < 0.6 x R and the last tick's use is
       also low) OR R has probed to >= 2 x the delivery rate the last cut
       measured (a probe that sees the cap is gone, with a source that fills
       whatever R allows);
     - no cut while the backlog is already falling over the last second (the
       drain term would cut again for the queue it is already draining);
     - once clear after a drain, R returns at once to 0.95 x the delivery rate
       the cut measured (a raise; BBR's drain then cruise), then probes:
       x1.1 a reading below that rate, additively (+max(1, R/32)) above it.

   Scale: 250 ms ticks, ms clock. 1 unit = 4 kbit; 1 unit a tick = 16 kbit/s.
   MIN 64 kbit/s = 4. Cap 256 kbit/s = 16 a tick, then Big. Three children
   each take one copy of the media.                                         *)
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS Variant,     \* "shipped4531" | "pick35b" | "spec"
          MinR, CapU, Big, Want, CapTo, Liar, SwSet, ReportLag, OrderFree, H

Children == {1, 2, 3}
NoTime == -1
None == 0
Max(a, b) == IF a > b THEN a ELSE b
Min(a, b) == IF a < b THEN a ELSE b
Clamp(x, lo, hi) == Max(lo, Min(x, hi))

\* ================================================================ the core
Init0 == [rate |-> None, readings |-> <<>>, lastMd |-> NoTime, clearSince |-> NoTime,
          lastProbe |-> NoTime, winStart |-> 0, winBits |-> 0, usedBps |-> 0,
          winRate |-> None, usedAgainst |-> NoTime, tickBits |-> 0, lastBits |-> 0,
          outq |-> <<>>, floor |-> NoTime, rep |-> [c \in Children |-> [f |-> 100, w |-> 0, at |-> NoTime]],
          lastCap |-> 0]

Est(rd, used) ==
    IF Len(rd) < 3 \/ used <= 0 THEN NoTime
    ELSE LET span == 250 * (Len(rd) - 1)
             g    == Max(rd[Len(rd)] - rd[1], -(span \div 2))
         IN (used * span) \div (span + g)

\* the reading at `now`: the oldest unproved timed unit's age less the floor
\* (no reading before the first proof has set the floor)
Reading(s, now) ==
    IF s.outq = <<>> \/ s.floor = NoTime THEN 0
    ELSE Max(0, now - s.outq[1].start - s.floor)

\* fresh reports (within 1 s), their fractions, highest first
FreshF(s, now) == {c \in Children : s.rep[c].at /= NoTime /\ now - s.rep[c].at <= 1000}
SecondF(s, now) ==
    LET F == FreshF(s, now) IN
    IF Cardinality(F) < 2 THEN 100
    ELSE LET top == CHOOSE c \in F : \A d \in F : s.rep[d].f <= s.rep[c].f
         IN  LET rest == F \ {top} IN
             s.rep[CHOOSE c \in rest : \A d \in rest : s.rep[d].f <= s.rep[c].f].f
\* pick35b: the children's reported delivered media, summed (0 if missing)
SumW(s, now) == LET F == FreshF(s, now) IN
    (IF 1 \in F THEN s.rep[1].w ELSE 0) + (IF 2 \in F THEN s.rep[2].w ELSE 0)
    + (IF 3 \in F THEN s.rep[3].w ELSE 0)

Out(r0, r1) == IF r0 = r1 THEN <<>> ELSE <<[k |-> "SetRate", r |-> r1]>>

\* ---- the Tick step, parameterised by the variant's rules (an operator per
\* variant below fixes them; nothing here reads the world)
TickWith(s, now, v) ==
  LET closes  == now - s.winStart >= 1000
      used1   == IF closes THEN (s.winBits * 250) \div (now - s.winStart) ELSE s.usedBps
      ua1     == IF closes THEN s.winRate ELSE s.usedAgainst
      ws1     == IF closes THEN now ELSE s.winStart
      wb1     == IF closes THEN 0 ELSE s.winBits
      wr1     == IF closes THEN s.rate ELSE s.winRate
      b       == Reading(s, now)
      rdAll   == Append(s.readings, b)
      rd1     == IF Len(rdAll) > 5 THEN Tail(rdAll) ELSE rdAll
      over    == b > 200
      clr     == b < 100
      due     == s.lastMd = NoTime \/ now - s.lastMd >= Clamp(b, 500, 1000)
      partial == IF now - ws1 > 0 THEN (wb1 * 250) \div (now - ws1) ELSE 0
      useNow  == IF v = "spec" THEN Max(used1, Max(partial, s.tickBits)) ELSE used1
      rate    == s.rate
      from    == IF rate /= None THEN rate ELSE Max(useNow, MinR)
      est     == Est(rd1, useNow)
      f2      == SecondF(s, now)
      cutTo   == CASE v = "pick35b" ->
                        Max(MinR, Min((from * 7) \div 10, (Max(SumW(s, now), 1) * 19) \div 20))
                   [] v = "spec" /\ est /= NoTime ->
                        Max(MinR, Min(Min(from, (est * 19) \div 20 - (b * est) \div 1000),
                                      IF f2 < 95 THEN (useNow * f2 * 95) \div 10000 ELSE from))
                   [] OTHER ->
                        Max(MinR, Min(from, IF est = NoTime THEN (from * 7) \div 10
                                            ELSE (est * 19) \div 20))
      \* spec: a backlog already falling over the last second needs no cut
      falling == Len(rd1) >= 3 /\ rd1[Len(rd1)] < rd1[1]
      noop    == rate /= None /\ (cutTo >= rate \/ (v = "spec" /\ falling))
      doCut   == over /\ due
      stamp   == doCut /\ (v /= "spec" \/ ~noop)
      since   == IF s.clearSince = NoTime THEN now ELSE s.clearSince
      clearFor == now - since
      unused  == ua1 /= NoTime /\ ua1 /= None /\ used1 * 10 < ua1 * 6
      liftS   == clearFor >= 3000 /\
                   ((unused /\ s.tickBits * 10 < rate * 6) \/ (s.lastCap > 0 /\ rate >= 2 * s.lastCap))
      lift    == clr /\ rate /= None /\
                 CASE v = "pick35b" -> FALSE
                   [] v = "spec"    -> liftS
                   [] OTHER         -> clearFor >= 3000 /\ unused
      probeOK == v /= "spec" \/ s.lastProbe = NoTime \/ now - s.lastProbe >= 250
      restore == (s.lastCap * 19) \div 20
      rClear  == CASE v = "pick35b" ->
                        IF clearFor >= 250 THEN Min(rate + rate \div 2, Max(MinR, SumW(s, now) * 2)) ELSE rate
                   \* spec: once a drain has cleared the queue, back to what the path delivered
                   [] v = "spec" /\ rate < restore -> restore
                   \* spec: at or above what the path last delivered, probe additively
                   [] v = "spec" /\ clearFor >= 250 /\ probeOK /\ s.lastCap > 0 /\ rate >= s.lastCap ->
                        rate + Max(1, rate \div 32)
                   [] clearFor >= 250 /\ probeOK -> rate + Max(1, rate \div 10)
                   [] clearFor >= 250 -> rate
                   [] OTHER -> rate + Max(1, rate \div 32)
      r1      == IF doCut THEN (IF v = "spec" /\ noop THEN rate ELSE cutTo)
                 ELSE IF clr /\ rate /= None THEN (IF lift THEN None ELSE rClear)
                 ELSE rate
      s1      == [s EXCEPT !.rate = r1, !.readings = rd1,
                    !.lastMd = IF stamp THEN now ELSE s.lastMd,
                    !.clearSince = IF clr THEN since ELSE NoTime,
                    !.lastProbe = IF clr /\ rate /= None /\ ~lift /\ clearFor >= 250 /\ probeOK
                                  THEN now ELSE s.lastProbe,
                    !.winStart = ws1, !.winBits = wb1, !.usedBps = used1,
                    !.winRate = wr1, !.usedAgainst = ua1,
                    !.lastBits = s.tickBits, !.tickBits = 0,
                    \* the delivery rate the last cut measured (what the cap let through)
                    !.lastCap = IF doCut /\ r1 /= None /\ (r1 /= rate \/ rate = None)
                                THEN (IF est = NoTime THEN from ELSE est) ELSE s.lastCap]
  IN [s |-> s1, out |-> Out(rate, r1)]

\* hand-off: charged once; a timed unit joins the unproved queue
\* the send clock: shipped ages a timed unit from its OFFER (it enters the
\* scheduler), the spec from its hand-off to the socket
Offered(s, e, v) ==
  [s |-> IF v = "shipped4531" /\ e.cls = "ctl"
         THEN [s EXCEPT !.outq = Append(s.outq, [id |-> e.id, start |-> e.now])] ELSE s,
   out |-> <<>>]
HandOff(s, e, v) ==
  LET q2    == IF e.cls = "ctl" /\ v /= "shipped4531"
               THEN Append(s.outq, [id |-> e.id, start |-> e.now]) ELSE s.outq
  IN [s |-> [s EXCEPT !.winBits = s.winBits + e.len, !.tickBits = s.tickBits + e.len, !.outq = q2],
      out |-> <<>>]

Proved(s, e) ==
  LET i   == CHOOSE j \in 1..Len(s.outq) : s.outq[j].id = e.id
      smp == e.now - s.outq[i].start
      q2  == [j \in 1..(Len(s.outq) - 1) |-> IF j < i THEN s.outq[j] ELSE s.outq[j + 1]]
  IN [s |-> [s EXCEPT !.outq = q2, !.floor = IF s.floor = NoTime THEN smp ELSE Min(s.floor, smp)],
      out |-> <<>>]

Report(s, e) ==
  LET f == IF e.expected = 0 THEN 100 ELSE Min(100, (e.wire * 100) \div e.expected)
  IN [s |-> [s EXCEPT !.rep[e.child] = [f |-> f, w |-> e.wire, at |-> e.now]], out |-> <<>>]

StepWith(s, e, v) ==
  CASE e.k = "Tick"      -> TickWith(s, e.now, v)
    [] e.k = "Offered"   -> Offered(s, e, v)
    [] e.k = "HandedOff" -> HandOff(s, e, v)
    [] e.k = "Proved"    -> (IF \E j \in 1..Len(s.outq) : s.outq[j].id = e.id THEN Proved(s, e)
                             ELSE [s |-> s, out |-> <<>>])
    [] e.k = "Report"    -> Report(s, e)
    [] OTHER             -> [s |-> s, out |-> <<>>]

StepShipped4531(s, e) == StepWith(s, e, "shipped4531")
StepPick35b(s, e)     == StepWith(s, e, "pick35b")
StepSpec(s, e)        == StepWith(s, e, "spec")
Step(s, e) == CASE Variant = "shipped4531" -> StepShipped4531(s, e)
                [] Variant = "pick35b"     -> StepPick35b(s, e)
                [] OTHER                   -> StepSpec(s, e)

\* ================================================================ the world
VARIABLES core,       \* the core's state (Step's only input besides the event)
          t, now,     \* ticks; ms
          capFrom,    \* the cap's onset (chosen)
          envRate,    \* the rate the shell applies (SetRate)
          fifo,       \* the kernel FIFO: Seq of [len, id, media]
          proofs,     \* proofs due: set of [id, at]
          pendCtl, pendMedia, pendReports,  \* this instant's events not yet delivered
          delivHist,  \* media delivered per tick (for the reports), newest last
          sentHist,   \* media sent per tick
          sw,         \* scheduler wait chosen for this tick's timed unit (ms)
          sched,      \* timed units in the scheduler: Seq of [id, release tick]
          handAt,     \* when each timed unit reached the socket (ms)
          tickPend,   \* the core's Tick of this instant not yet delivered
          obs         \* observer: what the properties read (not the core's)

vars == <<core, t, now, capFrom, envRate, fifo, proofs, pendCtl, pendMedia, pendReports,
          delivHist, sentHist, sw, sched, handAt, tickPend, obs>>

Capped == capFrom <= t /\ t < CapTo
CapNow == IF Capped THEN CapU ELSE Big
QLen == LET RECURSIVE S(_) S(q) == IF q = <<>> THEN 0 ELSE Head(q).len + S(Tail(q)) IN S(fifo)
WaitMs == (QLen * 250) \div CapNow

Obs0 == [firstCut |-> NoTime, noopStamp |-> FALSE, noopSeen |-> FALSE, fellClear |-> FALSE,
         clearSeen |-> FALSE, pinnedFor |-> 0, pinSeen |-> FALSE, lifted |-> FALSE,
         liftBinding |-> FALSE, maxWait |-> 0, settledSeen |-> FALSE, falseBacklog |-> FALSE,
         swSeen |-> FALSE, detectedAt |-> NoTime, cuts |-> 0, denialSeen |-> FALSE]

Init == /\ core = Init0 /\ t = 0 /\ now = 0 /\ capFrom \in {2, 6} /\ envRate = None
        /\ fifo = <<>> /\ proofs = {} /\ pendCtl = TRUE /\ pendMedia = TRUE
        /\ pendReports = {} /\ delivHist = <<0, 0, 0, 0>> /\ sentHist = <<0, 0, 0, 0>>
        /\ sw = 0 /\ sched = <<>> /\ handAt = [i \in {} |-> 0] /\ tickPend = FALSE /\ obs = Obs0

Apply(r) == LET cmds == r.out IN
            IF cmds = <<>> THEN envRate ELSE cmds[Len(cmds)].r

Pending == pendCtl \/ pendMedia \/ pendReports /= {} \/ (\E p \in proofs : p.at <= now)
           \/ (sched /= <<>> /\ Head(sched).release <= t)

\* ---- one Env action per kind of event
\* the world's clock: the path drains the FIFO at the cap for one tick; each
\* timed unit's proof is stamped with the instant inside the tick it drained
\* (not a logged event: it produces no event; EnvTickEvent and EnvProof do)
EnvAdvance ==
  /\ t < H /\ ~Pending /\ ~tickPend
  /\ \E w \in SwSet :
     LET c    == IF capFrom <= t /\ t < CapTo THEN CapU ELSE Big
         RECURSIVE Drain(_, _, _, _, _)
         \* <<rest, {<<id, ms into the tick>>}, media drained>>
         Drain(q, room, used, done, dm) ==
             IF q = <<>> \/ room = 0 THEN <<q, done, dm>>
             ELSE IF Head(q).len <= room
                  THEN Drain(Tail(q), room - Head(q).len, used + Head(q).len,
                             IF Head(q).id > 0
                             THEN done \cup {<<Head(q).id, ((used + Head(q).len) * 250) \div c>>}
                             ELSE done,
                             dm + (IF Head(q).media THEN Head(q).len ELSE 0))
                  ELSE <<<<[Head(q) EXCEPT !.len = Head(q).len - room]>> \o Tail(q), done,
                         dm + (IF Head(q).media THEN room ELSE 0)>>
         d    == Drain(fifo, c, 0, {}, 0)
     IN /\ fifo' = d[1]
        /\ proofs' = proofs \cup {[id |-> x[1], at |-> now + x[2]] : x \in d[2]}
        /\ delivHist' = Append(Tail(delivHist), d[3])
        /\ t' = t + 1 /\ now' = now + 250 /\ sw' = w
        /\ tickPend' = TRUE
        /\ UNCHANGED <<core, envRate, capFrom, pendCtl, pendMedia, pendReports, sentHist, obs, sched, handAt>>

\* the core's Tick (handle_timeout), after the proofs that came inside the tick
EnvTickEvent ==
  /\ tickPend /\ ~(\E p \in proofs : p.at < now)
  /\ LET n2 == now
         r  == Step(core, [k |-> "Tick", now |-> n2])
         b  == Reading(core, n2)
     IN /\ core' = r.s /\ envRate' = Apply(r)
        /\ tickPend' = FALSE
        /\ pendCtl' = TRUE /\ pendMedia' = TRUE
        /\ pendReports' = IF t > ReportLag THEN Children ELSE {}
        /\ obs' = LET o == obs r1 == r.s.rate rate == core.rate
                  IN [o EXCEPT
                     !.firstCut = IF o.firstCut = NoTime /\ rate = None /\ r1 /= None THEN r1 ELSE o.firstCut,
                     !.noopSeen = o.noopSeen \/ (b > 200 /\ rate /= None /\ core.lastMd /= NoTime),
                     !.noopStamp = o.noopStamp \/ (r.s.lastMd = n2 /\ r1 = rate /\ rate /= None),
                     !.clearSeen = o.clearSeen \/ (b < 100 /\ rate /= None),
                     !.fellClear = o.fellClear \/ (b < 100 /\ rate /= None /\ r1 /= None /\ r1 < rate),
                     !.pinnedFor = IF Capped /\ r1 /= None /\ b < 100 /\ r1 + 1 < Want /\ r1 * 2 < CapU
                                   THEN o.pinnedFor + 1 ELSE 0,
                     !.lifted = o.lifted \/ (rate /= None /\ r1 = None),
                     !.liftBinding = o.liftBinding \/ (rate /= None /\ r1 = None /\ Capped),
                     !.maxWait = IF Capped /\ t >= capFrom + 16 THEN Max(o.maxWait, WaitMs) ELSE o.maxWait,
                     !.settledSeen = o.settledSeen \/ (Capped /\ t >= capFrom + 16),
                     \* the reading exceeds what the oldest unproved unit spent past the
                     \* socket (its kernel-FIFO age less the floor): scheduler wait read as backlog
                     !.falseBacklog = o.falseBacklog \/
                         (b > 0 /\ core.outq /= <<>> /\
                          b > (IF core.outq[1].id \in DOMAIN handAt THEN n2 - handAt[core.outq[1].id] ELSE 0)
                              - core.floor),
                     !.detectedAt = IF o.detectedAt = NoTime /\ b > 200 THEN n2 ELSE o.detectedAt,
                     !.cuts = o.cuts + (IF r1 /= None /\ (rate = None \/ r1 < rate) /\ b > 200 THEN 1 ELSE 0)]
        /\ UNCHANGED <<t, now, capFrom, fifo, proofs, delivHist, sentHist, sw, sched, handAt>>

\* the timed control unit of this tick (1 unit) enters the scheduler...
EnvOfferCtl ==
  /\ pendCtl
  /\ LET ev == [k |-> "Offered", now |-> now, id |-> t + 1, cls |-> "ctl", len |-> 1]
         r  == Step(core, ev)
     IN /\ core' = r.s /\ envRate' = Apply(r)
        /\ sched' = Append(sched, [id |-> t + 1, release |-> t + sw \div 250])
        /\ pendCtl' = FALSE
        /\ obs' = [obs EXCEPT !.swSeen = obs.swSeen \/ sw >= 500]
        /\ UNCHANGED <<t, now, capFrom, fifo, proofs, pendMedia, pendReports, delivHist, sentHist, sw, tickPend, handAt>>

\* ...and is handed to the socket after its scheduler wait
EnvHandOffCtl ==
  /\ sched /= <<>> /\ Head(sched).release <= t
  /\ LET u  == Head(sched)
         ev == [k |-> "HandedOff", now |-> now, id |-> u.id, cls |-> "ctl", len |-> 1]
         r  == Step(core, ev)
     IN /\ core' = r.s /\ envRate' = Apply(r)
        /\ fifo' = Append(fifo, [len |-> 1, id |-> u.id, media |-> FALSE])
        /\ sched' = Tail(sched)
        /\ handAt' = [i \in DOMAIN handAt \cup {u.id} |-> IF i = u.id THEN now ELSE handAt[i]]
        /\ UNCHANGED <<t, now, capFrom, proofs, pendCtl, pendMedia, pendReports, delivHist, sentHist, sw, tickPend, obs>>

\* the media: three copies, filling what R leaves (no proof: datagrams)
\* OrderFree: control and media enter the FIFO in either order; else control first
EnvHandOffMedia ==
  /\ pendMedia /\ (OrderFree \/ (~pendCtl /\ ~(sched /= <<>> /\ Head(sched).release <= t)))
  /\ LET m  == IF envRate = None THEN Want ELSE Min(Want, Max(0, envRate - 1))
         ev == [k |-> "HandedOff", now |-> now, id |-> 0, cls |-> "media", len |-> m]
         r  == Step(core, ev)
     IN /\ core' = r.s /\ envRate' = Apply(r)
        /\ fifo' = IF m > 0 THEN Append(fifo, [len |-> m, id |-> 0, media |-> TRUE]) ELSE fifo
        /\ sentHist' = Append(Tail(sentHist), m)
        /\ pendMedia' = FALSE
        /\ UNCHANGED <<t, now, capFrom, proofs, pendCtl, pendReports, delivHist, sw, tickPend, obs, sched, handAt>>

EnvProof ==
  \E p \in proofs :
    /\ p.at <= now
    /\ LET r == Step(core, [k |-> "Proved", now |-> p.at, id |-> p.id]) IN
       /\ core' = r.s /\ envRate' = Apply(r)
       /\ proofs' = proofs \ {p}
       /\ UNCHANGED <<t, now, capFrom, fifo, pendCtl, pendMedia, pendReports, delivHist, sentHist, sw, sched, handAt, tickPend, obs>>

\* each child reports its copy, ReportLag ticks late; child 3 may lie or be silent
EnvReport ==
  \* reports of one instant arrive in child order (they commute with each
  \* other; their order against the other kinds of event stays free)
  /\ pendReports /= {}
  /\ LET c    == CHOOSE x \in pendReports : \A y \in pendReports : x <= y
        lag  == Len(delivHist) - ReportLag + 1
        got  == delivHist[lag] \div 3
        exp  == sentHist[lag] \div 3
        wire == IF c = 3 /\ Liar = "deny" THEN 0 ELSE got
        ev   == [k |-> "Report", now |-> now, child |-> c, wire |-> wire, expected |-> exp]
        r    == Step(core, ev)
     IN /\ IF c = 3 /\ Liar = "silent" THEN UNCHANGED <<core, envRate>>
           ELSE (core' = r.s /\ envRate' = Apply(r))
        /\ pendReports' = pendReports \ {c}
        /\ obs' = [obs EXCEPT !.denialSeen = obs.denialSeen \/ (c = 3 /\ Liar = "deny" /\ exp > 0)]
        /\ UNCHANGED <<t, now, capFrom, fifo, proofs, pendCtl, pendMedia, delivHist, sentHist, sw, tickPend, sched, handAt>>

Next == EnvAdvance \/ EnvTickEvent \/ EnvOfferCtl \/ EnvHandOffCtl \/ EnvHandOffMedia \/ EnvProof \/ EnvReport
Spec == Init /\ [][Next]_vars

\* ================================================================ properties
TypeOK == core.rate \in 0..(8 * Big)
\* each property, then its reachability pair (Reach*: EXPECTED TO BE VIOLATED)
FirstCutFromUse == obs.firstCut = NoTime \/ obs.firstCut * 2 >= CapU
ReachFirstCut   == obs.firstCut = NoTime
NoOpCutNoStamp  == ~obs.noopStamp
ReachOverInForce == ~obs.noopSeen
NoFallWhileClear == ~obs.fellClear
ReachClearInForce == ~obs.clearSeen
NotPinned       == obs.pinnedFor < 12
ReachDenial     == ~obs.denialSeen
LiftsAfterCap   == (t >= CapTo + 40) => core.rate = None   \* H must exceed CapTo + 40
ReachLift       == ~obs.lifted
NoLiftUnderCap  == ~obs.liftBinding
\* (the reading moves in whole ticks here: a unit is handed off at a tick, so
\* an age is a multiple of 250 ms; the bound is two ticks, not 400 ms)
AgeBound        == obs.maxWait < 500
ReachSettled    == ~obs.settledSeen
\* the reading counts no scheduler wait: never more than the unit's own age past the socket
NoFalseBacklog  == ~obs.falseBacklog
ReachSchedWait  == ~obs.swSeen
DetectWithin1s  == (t >= capFrom + 5) => obs.detectedAt /= NoTime
ReachCut        == obs.cuts = 0
\* (not a property) violated at the horizon, so TLC prints one whole run
EndTrace == t < H
=============================================================================
