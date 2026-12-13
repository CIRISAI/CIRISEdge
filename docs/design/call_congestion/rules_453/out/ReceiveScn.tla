------------------------------- MODULE ReceiveScn -------------------------------
(* P-RECV, M1 RECEIVE LOOP (Level 0). One link, one flow, the receive path's
   attribution gate. The flow is named by its declared needs, never by kind of
   media:
     Hold = TRUE   a unit that may wait (delivery "ordered" or "any", no
                   deadline or one longer than a check): held while the
                   verdict is pending, replayed in order
     Hold = FALSE  a unit with a short deadline ("newest wins", live media):
                   dropped and counted while the verdict is pending

   As specified (CIRISEdge work/45.4-rx 286179e5,
   drafts/45.4-rx/av_attribution.rs.draft):
     lookup 247-295   verdict = (peer | refused, read_at = when the read
                      STARTED). None or age >= SERVE_MAX: Wait, start one
                      check unless one began < CHECK_RETRY ago. age <
                      REFRESH_AFTER: Serve. Between: serve stale + one refresh.
     start_check 192  no new check while one started < CHECK_RETRY ago is in
                      flight; land() clears it (a landed check never delays
                      the next refresh; a lost one holds it CHECK_RETRY)
     hold 302         <= HoldMax units; past it the unit is dropped by name
     land 320-360     applies only the newest check for the current key and
                      not older than the verdict; attributed -> replay;
                      refused -> drop the held; refused after attributed ->
                      revocation (the link closes)
   As built (v45.3.1): a cache miss AWAITS the store read inside the loop
   (deliver_av_frame -> gate_attribution -> binding_exists_cached).

   One step = 250 ms. Read latency and failure (a check that never lands) are
   nondeterministic; the store's revocation happens at a chosen tick.       *)
EXTENDS Naturals, Sequences

CONSTANTS Mode,          \* "asbuilt" | "spec" | "fixed" (a check presumed lost after
                         \* RetryAfterFail, not CHECK_RETRY = 5 s)
          Hold,          \* the flow's units may wait (see above)
          RefreshAfter,  \* 4   (1 s)
          ServeMax,      \* 12  (3 s)
          CheckRetry,    \* 20  (5 s)
          RetryAfterFail, \* fixed: the spacing after a FAILED check (<= SERVE_MAX - REFRESH_AFTER)
          ReadMax,       \* the longest store read, ticks
          HoldMax,       \* units held at most
          H              \* horizon

VARIABLES t, revokeAt,   \* the store revokes the peer at tick revokeAt (H+1: never)
          verdict, readAt, \* "none" | "attr" | "ref"; when its read started
          check,         \* <<startAt, landAt, result, fails>> of the one check in flight, or <<>>
          lastCheck,     \* when the last check started (CHECK_RETRY's clock)
          held, nextSeq, delivered, everAttr, closed,
          blocked,       \* as built: the loop awaits a read until this tick
          lateDeliver, dropped, overflow, maxWait,
          anyFail,       \* some check has failed (history)
          lastFailed     \* the last check failed (at most one failure in a row: a
                         \* store that keeps failing is a different property)

vars == <<t, revokeAt, verdict, readAt, check, lastCheck, held, nextSeq, delivered,
          everAttr, closed, blocked, lateDeliver, dropped, overflow, maxWait, lastFailed, anyFail>>
Never == 1000
Attributed(at) == at < revokeAt          \* what a read started at `at` finds

Init == /\ t = 0 /\ revokeAt \in 1..(H + 1)
        /\ verdict = "none" /\ readAt = 0 /\ check = <<>> /\ lastCheck = Never
        /\ held = <<>> /\ nextSeq = 0 /\ delivered = <<>> /\ everAttr = FALSE
        /\ closed = FALSE /\ blocked = 0
        /\ lateDeliver = FALSE /\ dropped = FALSE /\ overflow = FALSE /\ maxWait = 0
        /\ lastFailed = FALSE /\ anyFail = FALSE

Age == t - readAt
CanStart == lastCheck = Never \/ t - lastCheck >= (IF Mode = "fixed" THEN RetryAfterFail ELSE CheckRetry)
\* fixed: CHECK_RETRY spaces checks only after a FAILED one; a check that
\* landed (lastCheck reset to Never) never delays the next refresh
CanStartF(failedBefore) == CanStart

Deliver(s) == delivered' = Append(delivered, s)

\* one unit arrives per tick (the loop's turn); a check may land first
Tick ==
  /\ t < H /\ ~closed
  /\ \E lat \in 1..ReadMax,
        fails \in (IF lastFailed \/ (check /= <<>> /\ check[4]) THEN {FALSE} ELSE BOOLEAN) :
     LET \* ---- a landing check (the fixed spec: at landAt; never if fails)
         lands   == check /= <<>> /\ ~check[4] /\ check[2] = t
         failed  == check /= <<>> /\ check[4] /\ check[2] = t   \* its task ended with nothing
         v1      == IF lands /\ readAt <= check[1] THEN (IF check[3] THEN "attr" ELSE "ref") ELSE verdict
         r1      == IF lands /\ readAt <= check[1] THEN check[1] ELSE readAt
         revoked == lands /\ ~check[3] /\ everAttr
         c1      == IF lands \/ failed THEN <<>> ELSE check
         \* the held units on a landing: replayed in order, or dropped
         replay  == IF lands /\ check[3] THEN held ELSE <<>>
         h1      == IF lands THEN <<>> ELSE held
         \* ---- the unit of this tick
         s       == nextSeq
         age1    == t - r1
         serve   == v1 = "attr" /\ age1 < ServeMax /\ Len(h1) = 0
         refuse  == v1 = "ref" /\ age1 < ServeMax /\ Len(h1) = 0
         stale   == (serve \/ refuse) /\ age1 >= RefreshAfter
         wait    == ~serve /\ ~refuse
         start   == (wait \/ stale) /\ c1 = <<>> /\ CanStartF(failed)
         newC    == IF start THEN <<t, t + lat, Attributed(t), fails>> ELSE c1
     IN IF Mode = "asbuilt" THEN
          \* the loop awaits the store on a miss: nothing else is served meanwhile
          /\ IF blocked > t THEN
               /\ dropped' = (dropped \/ ~Hold)
               /\ held' = IF Hold THEN Append(held, s) ELSE held
               /\ UNCHANGED <<verdict, readAt, delivered, everAttr, blocked, check, lastCheck>>
               /\ maxWait' = maxWait
             ELSE IF verdict = "attr" /\ Age < ServeMax THEN
               /\ delivered' = delivered \o held \o <<s>>
               /\ held' = <<>>
               /\ UNCHANGED <<verdict, readAt, everAttr, blocked, check, lastCheck, dropped>>
               /\ maxWait' = maxWait
             ELSE
               \* a miss: the read runs IN the loop, lat ticks
               /\ verdict' = IF Attributed(t) THEN "attr" ELSE "ref"
               /\ readAt' = t /\ blocked' = t + lat
               /\ everAttr' = (everAttr \/ Attributed(t))
               /\ held' = IF Hold THEN Append(held, s) ELSE held
               /\ dropped' = (dropped \/ ~Hold)
               /\ UNCHANGED <<delivered, check, lastCheck>>
               /\ maxWait' = IF lat > maxWait THEN lat ELSE maxWait
          /\ closed' = FALSE
          /\ overflow' = (overflow \/ Len(held) >= HoldMax)
          /\ lateDeliver' = (lateDeliver \/ (verdict = "attr" /\ Age < ServeMax /\ t >= revokeAt + ServeMax))
        ELSE
          /\ verdict' = v1 /\ readAt' = r1 /\ check' = newC
          \* the draft's land() clears e.check: CHECK_RETRY gates only a check still
          \* in flight (presumed lost after it), never the refresh after a landing
          /\ lastCheck' = IF start THEN t
                           ELSE IF lands THEN Never ELSE lastCheck
          /\ everAttr' = (everAttr \/ (lands /\ check[3]))
          /\ closed' = revoked
          /\ blocked' = 0
          /\ IF serve THEN /\ delivered' = delivered \o replay \o <<s>> /\ held' = h1
                          /\ dropped' = dropped
             ELSE IF refuse THEN /\ delivered' = delivered \o replay /\ held' = h1
                                 /\ dropped' = TRUE
             ELSE IF Hold /\ Len(h1) < HoldMax THEN
                    /\ delivered' = delivered \o replay /\ held' = Append(h1, s)
                    /\ dropped' = dropped
             ELSE /\ delivered' = delivered \o replay /\ held' = h1
                  /\ dropped' = TRUE
          /\ overflow' = (overflow \/ (wait /\ Hold /\ Len(h1) >= HoldMax))
          /\ lateDeliver' = (lateDeliver \/ (serve /\ t >= revokeAt + ServeMax))
          /\ maxWait' = maxWait
  /\ lastFailed' = (IF check /= <<>> /\ check[2] = t THEN check[4] ELSE lastFailed)
  /\ anyFail' = (anyFail \/ (check /= <<>> /\ check[2] = t /\ check[4]))
  /\ nextSeq' = nextSeq + 1
  /\ t' = t + 1
  /\ UNCHANGED revokeAt

Spec == Init /\ [][Tick]_vars

TypeOK == verdict \in {"none", "attr", "ref"}
\* the loop never awaits the store: no turn longer than one tick
LoopTurnBounded == blocked <= t + 1 \/ Mode /= "asbuilt"
LoopNeverBlocks == maxWait <= 1
\* nothing is delivered on a revoked binding past revocation + SERVE_MAX
NoDeliveryPastRevocation == ~lateDeliver
\* units are delivered in order, each once
InOrder == \A i \in 1..Len(delivered) : \A j \in 1..Len(delivered) : i < j => delivered[i] < delivered[j]
\* the hold never exceeds its bound
HoldBounded == Len(held) <= HoldMax
\* with every check landing, a healthy link is never in Wait past one read
\* beyond SERVE_MAX (the refresh is never gated off)
NoWaitWithoutFailure == (~anyFail /\ ~closed /\ revokeAt > t /\ verdict = "attr")
                          => Age < ServeMax + ReadMax + 1
\* a link never sits in Wait (attributed in the store, no verdict served)
\* longer than one failed read + the retry spacing + one read past SERVE_MAX:
\* the check is not starved
\* (a verdict lands up to one read old; its refresh, due at REFRESH_AFTER or
\* at once, is lost; the next starts when the retry allows, or when the lost
\* one is known gone; it lands within one read)
MaxN(a, b) == IF a > b THEN a ELSE b
NoCheckStarvation == (~closed /\ revokeAt > t /\ verdict = "attr" /\ Age >= ServeMax)
                       => (Age < MaxN(RefreshAfter, ReadMax) + MaxN(RetryAfterFail, ReadMax) + ReadMax + 1)
=============================================================================
