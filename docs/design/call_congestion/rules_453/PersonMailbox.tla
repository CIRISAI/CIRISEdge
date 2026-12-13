---------------------------- MODULE PersonMailbox ----------------------------
(* One person, two nodes, one sealed envelope (CIRISServer#982; the core is
   src/mesh/mailbox.rs, the claim check src/mesh/node.rs mail_claim and
   src/mesh/wire/mailbox.rs tell_proven).

   Person P has two nodes: A (the old device, holds kA's secret) and B (the
   new device, holds kB's secret). An invitation `inv` is sealed to kB and
   reaches the forwarder F, possibly before B is attached. The mailbox core
   never opens an envelope: it routes by the envelope's recipient id.

   F (on_sealed):
     * an id F has seen within SeenLife is a duplicate, answered as before
       (Held) and never routed again (step 3);
     * otherwise, if an attached link answers for kB, F passes it on to ONE
       such link, the most recently attributed (link_for: max seq), acks
       Held to the sender and keeps NO copy (step 5, forward);
     * otherwise it holds it for MaxHold (hold), and a link that later
       answers for kB drains it (on_recipients -> drain, link_for = that
       link). A held copy leaves F only on a Delivered ack from a link that
       answers for kB (on_ack), or at expiry (sweep).
   A node X (on_sealed at X): if kB is one of X's local recipients, X hands
   it to its host (delivered; at-most-once by X's own seen table) and acks
   Delivered. The host opens it only if X holds kB's secret: only B.
   A node with no route for kB refuses it (a leaf: it neither holds nor
   relays).

   What a node answers for (= what its host registers with
   set_identity_recipients = what it advertises in SealedRecipients = what
   F's claim check, mail_claim, accepts):
     "claim_person"  every key of its person: A and B both answer for kA
                     and kB (node_answers_for is person-level). THE HOLE.
     "claim_own"     only keys whose secret it holds: A for kA, B for kB.
                     THE PROPOSED FIX.
     "fanout"        as claim_person, but F sends to EVERY link that
                     answers for kB (forward and drain). Shows that the
                     at-most-once record is per node, not per person.
   Planted breaks (Server's HeldInvitation negatives, at the mailbox layer;
   each expected to FAIL):
     "two_answer"    two nodes both answer for kB: A lists {kA, kB}, B {kB}
                     (both claim it and both ack Delivered)
     "adv_lists"     a node lists whatever it can open, not the keys it
                     holds: a third node M (secret kM) lists {kM, kB}, as a
                     node does that counts an invitation it re-sealed to kB
                     (or one F honours unchecked: mail_claim's Unverifiable
                     for a key F's store does not know yet); A and B list
                     their own keys only

   Roster addressing (ruled 12-11; "claim_roster"): an envelope is
   addressed to the ROSTER (the person P), not a device, and carries a key
   hint (kB). Every node of P answers for the roster id "P" (claiming it is
   allowed). A roster node that does not hold the hinted key never acks
   Delivered: it keeps the envelope (for its host to pass on over the seat
   channel) and answers NotHolder; F, holding a copy, marks that node tried
   for this envelope and re-routes to the next roster link that answers for
   P (link_for over the untried). Only the holder delivers and acks
   Delivered. The at-most-once record is per (roster, key).
   Inheritance: a roster member that joins after F's hold ran out gets the
   envelope from a member that kept it, host to host over the seat channel
   (SeatPass: optional, never fair; witnessed, not required).
   Rows: claim_roster (code forward, no copy), claim_roster-keep,
   claim_roster-lossy, claim_roster-lossy-keep.

   Events: Send (the sender hands inv to F; a second send is the sender's
   own retry, any time after the first while it waits, or its re-send past
   MaxHold), Attach/Detach (a link comes up with a fresh seq and its list
   proven, or goes; A may flap), ReDrain (a node repeats its list, or, under
   Keep, F's resend timer: F drains its held inv again), Tick (time;
   expiry; F forgets ids older than SeenLife). An ack may be lost.
   LoseSealed: a Sealed frame may be lost too.
   Keep: F keeps a copy of a forwarded envelope until a Delivered ack (as
   it does for a drained one) and re-drains it before its hold runs out (a
   Tick waits while a held inv has a target). The code is Keep = FALSE: a
   forward keeps no copy, and a held one is re-drained only when the
   peer repeats its list.

   Fairness is PER ENVELOPE: the fair action is a successful re-drain of
   inv itself (SF on ReDrainOK(x)), and the liveness property names inv.
   No other envelope's progress can discharge it.

   Properties (Reach*: witnesses, expected to be VIOLATED):
     OpenedByHolder          inv is delivered only at a node holding kB's secret
     NoDeliveredWithoutOpen  no node that cannot open inv acks it Delivered
     EventuallyOpened        at the end: if inv reached F and B attached
                             before F's hold of it ran out, B opened it
                             (bounded, no fairness needed: with LoseSealed
                             off every routing step is synchronous)
     InvEventuallyOpened     temporal, under Spec's per-envelope fairness: B attached before F's
                             hold of inv ran out ~> B opened inv
     ResendReaches           at the end: if the sender re-sent inv after B
                             attached (and past MaxHold), B opened it
     DeliveredAtMostOncePerNode / DeliveredAtMostOncePerPerson
     DeliveredAtMostOncePerRosterKey  inv (roster P, key kB) is delivered
                             at most once across all of P's nodes          *)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS Variant, MaxHold, SeenLife, MaxSends, MaxAttachA, H, LoseSealed, Keep,
          KeyHolders, Lease, Settle, ReplBound, MayKill

Roster == Variant = "claim_roster"
RFC == Variant = "roster_fanout_claim"   \* fan out to the roster; session:claim:v1 decides who acts
Nodes == IF Variant = "adv_lists" THEN {"A", "B", "M"} ELSE {"A", "B"}
Secret == [x \in Nodes |-> CASE x = "A" -> "kA" [] x = "B" -> "kB" [] OTHER -> "kM"]
Hint == "kB"                              \* the key inv is sealed to
R == IF Roster \/ RFC THEN "P" ELSE "kB"         \* inv's recipient id (roster or key)
None == -1
NoClaim == [at |-> None, until |-> None, w |-> None]
Holder(x) == x \in KeyHolders               \* holds the hinted key's secret ({"B"} but in the two-holder rows)

Answers(x) ==
  CASE Variant \in {"claim_person", "fanout"} -> {"kA", "kB"}
    [] Variant = "two_answer" -> (IF x = "A" THEN {"kA", "kB"} ELSE {Secret[x]})
    [] Variant = "adv_lists"  -> (IF x = "M" THEN {"kM", "kB"} ELSE {Secret[x]})
    [] Variant \in {"claim_roster", "roster_fanout_claim"} -> {"P"}
    [] OTHER -> {Secret[x]}                                   \* claim_own

VARIABLES t, seq, nextSeq, claims, held, tried, fseen, nseen, kept, deliv, sends,
          firstAt, resentAt, bAt, attachesA, obs,
          claim, view, acted, actSeen, actAt, dead, fAcked
cvars == <<claim, view, acted, actSeen, actAt, dead, fAcked>>   \* roster_fanout_claim only
vars == <<t, seq, nextSeq, claims, held, tried, fseen, nseen, kept, deliv, sends,
          firstAt, resentAt, bAt, attachesA, obs, cvars>>

Init == /\ t = 0 /\ seq = [x \in Nodes |-> 0] /\ nextSeq = 0
        /\ claims = [x \in Nodes |-> {}]
        /\ held = None            \* F's hold of inv: its expiry, or None
        /\ tried = {}             \* roster: nodes that answered NotHolder for inv
        /\ fseen = None           \* when F first saw inv, or None (forgotten)
        /\ nseen = [x \in Nodes |-> FALSE]
        /\ kept = [x \in Nodes |-> FALSE]   \* roster: a non-holder keeps inv for its host
        /\ deliv = [x \in Nodes |-> 0]
        /\ sends = 0 /\ firstAt = None /\ resentAt = None /\ bAt = None
        /\ attachesA = 0
        /\ obs = [ackNonHolder |-> FALSE, expired |-> FALSE, drained |-> FALSE,
                  forwarded |-> FALSE, dupAnswered |-> FALSE, bUpAtResend |-> FALSE,
                  lost |-> FALSE, rerouted |-> FALSE, inherited |-> FALSE,
                  inheritedLate |-> FALSE, actNoClaim |-> FALSE, actNotGlobal |-> FALSE,
                  race |-> FALSE, takeover |-> FALSE]
        /\ claim = [x \in Nodes |-> NoClaim]   \* x's own claim row (newest lease)
        /\ view = [y \in Nodes |-> [x \in Nodes |-> NoClaim]]   \* y's replica of x's row
        /\ acted = [x \in Nodes |-> 0]          \* x opened and answered inv
        /\ actSeen = [x \in Nodes |-> FALSE]    \* x knows inv was answered (own act, or replicated)
        /\ actAt = [x \in Nodes |-> None]
        /\ dead = [x \in Nodes |-> FALSE]
        /\ fAcked = {}                           \* F: nodes that acked receipt of the held copy

Up(sq, x) == sq[x] > 0
Claimants(sq, cl, tr) == {x \in Nodes : Up(sq, x) /\ R \in cl[x] /\ x \notin tr}
\* link_for: the most recently attributed link that answers for R (untried)
LinkFor(sq, cl, tr) == {x \in Claimants(sq, cl, tr) : \A y \in Claimants(sq, cl, tr) : sq[y] <= sq[x]}
Targets(sq, cl, tr) == IF Variant = "fanout" THEN Claimants(sq, cl, tr) ELSE LinkFor(sq, cl, tr)

\* inv reaches node x (its local recipients are cl[x]): does x ack Delivered,
\* does x deliver it to its host now, does x answer NotHolder (roster)?
AckD(cl, x) == IF Roster THEN Holder(x) /\ (nseen[x] \/ R \in cl[x])
               ELSE nseen[x] \/ R \in cl[x]     \* duplicate (as before) or local
New(cl, x)  == ~nseen[x] /\ R \in cl[x] /\ (Roster => Holder(x))
NotHolder(cl, x) == Roster /\ R \in cl[x] /\ ~Holder(x)

\* F hands inv to every node in S
Recv(cl, S) ==
  /\ nseen' = [x \in Nodes |-> nseen[x] \/ (x \in S /\ New(cl, x))]
  /\ deliv' = [x \in Nodes |-> deliv[x] + IF x \in S /\ New(cl, x) THEN 1 ELSE 0]
  /\ kept'  = [x \in Nodes |-> kept[x] \/ (x \in S /\ NotHolder(cl, x))]
AckBad(cl, S) == \E x \in S : AckD(cl, x) /\ ~Holder(x)
Lossy == IF LoseSealed THEN BOOLEAN ELSE {FALSE}
Resend == sends = 1 /\ t >= firstAt + MaxHold /\ Up(seq, "B")   \* a re-send past MaxHold, B up

\* F hands its held inv to T (frame and ack each may be lost). Roster: a
\* NotHolder answer that arrives marks the node tried and F re-routes at once
\* to the next untried roster link (that frame may be lost: lost2). The held
\* copy goes only on a Delivered ack from a link that answers for R.
DrainTo(sq, cl, T, lost1, lost2, ackLost, exp, rs) ==
  LET S1 == IF lost1 THEN {} ELSE T
      No == IF ackLost THEN {} ELSE {y \in S1 : NotHolder(cl, y)}
      tr2 == tried \cup No
      T2 == IF No /= {} THEN Targets(sq, cl, tr2) ELSE {}
      S2 == IF lost2 THEN {} ELSE T2
      S == S1 \cup S2
      gone == ~ackLost /\ \E y \in S : AckD(cl, y) /\ R \in cl[y]
  IN /\ Recv(cl, S)
     /\ tried' = tr2
     /\ held' = IF gone THEN None ELSE exp
     /\ obs' = [obs EXCEPT !.drained = @ \/ S /= {}, !.ackNonHolder = @ \/ AckBad(cl, S),
                           !.lost = @ \/ (lost1 /\ T /= {}) \/ (lost2 /\ T2 /= {}),
                           !.rerouted = @ \/ S2 /= {},
                           !.bUpAtResend = @ \/ rs]

\* --------------------------------------------------------------- sender
\* The first send any time; the second is the sender's retry of the same id,
\* any time later (before or past MaxHold).
Send ==
  /\ ~RFC /\ t < H /\ sends < MaxSends
  /\ sends' = sends + 1
  /\ firstAt' = IF sends = 0 THEN t ELSE firstAt
  /\ resentAt' = IF sends = 1 /\ t >= firstAt + MaxHold THEN t ELSE resentAt
  /\ IF fseen /= None
     THEN \* F's step 3: a duplicate, answered Held, never routed again
          /\ obs' = [obs EXCEPT !.dupAnswered = TRUE, !.bUpAtResend = @ \/ Resend]
          /\ UNCHANGED <<held, tried, fseen, nseen, kept, deliv>>
     ELSE /\ fseen' = t
          /\ LET T == Targets(seq, claims, {}) IN
             \E lost1 \in Lossy, lost2 \in Lossy, ackLost \in BOOLEAN :
               IF T = {}
               THEN /\ held' = t + MaxHold /\ tried' = {}     \* nobody answers: hold
                    /\ obs' = [obs EXCEPT !.bUpAtResend = @ \/ Resend]
                    /\ UNCHANGED <<nseen, kept, deliv>>
               ELSE IF Keep
               THEN /\ tried = {} \* (a fresh envelope: nothing tried)
                    /\ DrainTo(seq, claims, T, lost1, lost2, ackLost, t + MaxHold, Resend)
               ELSE \* forward, NO copy kept (the code): nothing to re-route
                    /\ Recv(claims, IF lost1 THEN {} ELSE T) /\ held' = None
                    /\ UNCHANGED tried
                    /\ obs' = [obs EXCEPT !.forwarded = TRUE, !.bUpAtResend = @ \/ Resend,
                                          !.lost = @ \/ lost1,
                                          !.ackNonHolder = @ \/ (~lost1 /\ AckBad(claims, T))]
  /\ UNCHANGED <<t, seq, nextSeq, claims, bAt, attachesA>>

\* --------------------------------------------------------------- drain
\* x's list has just reached F (seq sq, lists cl): F drains its held inv to
\* x if x is link_for over the untried (fanout: if x answers for R)
Drain(sq, cl, x, lost1, lost2, ackLost) ==
  IF held /= None /\ x \in Targets(sq, cl, tried)
  THEN DrainTo(sq, cl, {x}, lost1, lost2, ackLost, held, FALSE)
  ELSE UNCHANGED <<nseen, kept, deliv, held, tried, obs>>

Attach(x) ==
  /\ ~RFC /\ t < H /\ ~Up(seq, x)
  /\ CASE x = "A" -> attachesA < MaxAttachA
       [] x = "B" -> bAt = None
       [] OTHER   -> TRUE                       \* M, once up, stays
  /\ LET sq == [seq EXCEPT ![x] = nextSeq + 1]
         cl == [claims EXCEPT ![x] = Answers(x)] IN
     /\ seq' = sq /\ claims' = cl
     /\ \E lost1 \in Lossy, lost2 \in Lossy, ackLost \in BOOLEAN :
          Drain(sq, cl, x, lost1, lost2, ackLost)
  /\ nextSeq' = nextSeq + 1
  /\ attachesA' = IF x = "A" THEN attachesA + 1 ELSE attachesA
  /\ bAt' = IF x = "B" THEN t ELSE bAt
  /\ UNCHANGED <<t, fseen, sends, firstAt, resentAt>>

\* A's link goes (B and M, once up, stay)
Detach ==
  /\ t < H /\ Up(seq, "A") /\ attachesA < MaxAttachA
  /\ seq' = [seq EXCEPT !["A"] = 0] /\ claims' = [claims EXCEPT !["A"] = {}]
  /\ UNCHANGED <<t, nextSeq, held, tried, fseen, nseen, kept, deliv, sends, firstAt,
                 resentAt, bAt, attachesA, obs>>

\* F drains its held inv again to x (x repeats its list; under Keep, F's timer)
ReDrainWith(x, lost1, lost2, ackLost) ==
  /\ ~RFC /\ Up(seq, x) /\ held /= None /\ x \in Targets(seq, claims, tried)
  /\ DrainTo(seq, claims, {x}, lost1, lost2, ackLost, held, FALSE)
  /\ UNCHANGED <<t, seq, nextSeq, claims, fseen, sends, firstAt, resentAt, bAt, attachesA>>
  /\ UNCHANGED cvars
ReDrain(x) == \E lost1 \in Lossy, lost2 \in Lossy, ackLost \in BOOLEAN :
                ReDrainWith(x, lost1, lost2, ackLost)
\* the fair action: THIS envelope, inv, drained with no frame or ack lost
ReDrainOK(x) == ReDrainWith(x, FALSE, FALSE, FALSE)

\* inheritance: a member that kept inv hands it to B, host to host over the
\* seat channel (no mailbox involved); optional and never fair
SeatPass ==
  /\ Roster /\ t < H /\ bAt /= None /\ ~nseen["B"]
  /\ \E x \in Nodes : x /= "B" /\ kept[x]
  /\ nseen' = [nseen EXCEPT !["B"] = TRUE]
  /\ deliv' = [deliv EXCEPT !["B"] = @ + 1]
  /\ obs' = [obs EXCEPT !.inherited = TRUE,
                        !.inheritedLate = @ \/ (firstAt /= None /\ bAt >= firstAt + MaxHold)]
  /\ UNCHANGED <<t, seq, nextSeq, claims, held, tried, fseen, kept, sends, firstAt,
                 resentAt, bAt, attachesA>>

Tick ==
  /\ ~RFC /\ t < H /\ t' = t + 1
  /\ ~(Keep /\ held /= None /\ Targets(seq, claims, tried) /= {})   \* Keep: the re-drain comes first
  /\ held' = IF held /= None /\ held <= t + 1 THEN None ELSE held
  /\ tried' = IF held /= None /\ held <= t + 1 THEN {} ELSE tried
  /\ fseen' = IF fseen /= None /\ fseen + SeenLife <= t + 1 THEN None ELSE fseen
  /\ obs' = [obs EXCEPT !.expired = @ \/ (held /= None /\ held <= t + 1)]
  /\ UNCHANGED <<seq, nextSeq, claims, nseen, kept, deliv, sends, firstAt, resentAt, bAt,
                 attachesA>>

OldNext == (Send \/ Tick \/ Detach \/ SeatPass \/ \E x \in Nodes : Attach(x) \/ ReDrain(x))
           /\ UNCHANGED cvars

\* =============================================== roster_fanout_claim
\* Transport fans inv out to EVERY roster node that is up and never decides
\* who acts. F keeps the roster's held copy until its hold expires: a
\* Delivered (receipt) from one node does not drop it; F re-drains to an up
\* node that has not acked receipt, before time moves on (keep + timer).
\* Which node ACTS (opens and answers) is persist's session:claim:v1
\* (federation/session_claim.rs): a claim is a self-report row
\* [at = claimed_at, until = valid_until], replicated to the other nodes in
\* any order, within ReplBound ticks; handler_for over a node's OWN view
\* takes the live rows (now < until) and resolves earliest claimed_at, ties
\* on the lowest key id (A < B). None: nobody acts. A node holding the
\* hinted key with inv in hand claims when its view names nobody (Server's
\* claim on demand), acts only when its view names it and its claim is at
\* least Settle old, and never again once it knows inv was answered (its
\* own act, or the answer replicated: per-id idempotence). A non-holder
\* never claims. MayKill: A may die (stops renewing and acting); its lease
\* then lapses and a live holder claims. Renewal keeps claimed_at and
\* extends valid_until (v52 successor lease).
Exists(x) == CASE x = "A" -> attachesA > 0 [] x = "B" -> bAt /= None [] OTHER -> seq[x] > 0
KeyLess(x, y) == x = "A" /\ y = "B"
IsLive(c) == c /= NoClaim /\ t < c.until
Resolve(rows) ==   \* rows: [Nodes -> claim]; the handler, or "none"
  LET L == {x \in Nodes : IsLive(rows[x])} IN
  IF L = {} THEN "none"
  ELSE CHOOSE x \in L : \A z \in L \ {x} :
         rows[x].at < rows[z].at \/ (rows[x].at = rows[z].at /\ KeyLess(x, z))
HandlerAt(y) == Resolve(view[y])
GlobalHandler == Resolve(claim)
Alive(x) == ~dead[x]
LossSets(T) == IF LoseSealed THEN SUBSET T ELSE {{}}

RRecv(S) ==
  /\ nseen' = [x \in Nodes |-> nseen[x] \/ x \in S]
  /\ deliv' = [x \in Nodes |-> deliv[x] + IF x \in S /\ ~nseen[x] THEN 1 ELSE 0]

RSend ==
  /\ RFC /\ t < H /\ sends < MaxSends
  /\ sends' = sends + 1
  /\ firstAt' = IF sends = 0 THEN t ELSE firstAt
  /\ resentAt' = IF sends = 1 /\ t >= firstAt + MaxHold THEN t ELSE resentAt
  /\ IF fseen /= None
     THEN /\ obs' = [obs EXCEPT !.dupAnswered = TRUE, !.bUpAtResend = @ \/ Resend]
          /\ UNCHANGED <<held, fseen, nseen, deliv, fAcked>>
     ELSE LET T == {x \in Nodes : Up(seq, x) /\ Alive(x)} IN
          /\ fseen' = t /\ held' = t + MaxHold       \* the roster's copy, kept to expiry
          /\ \E Lost \in LossSets(T), AckL \in SUBSET T :
               /\ RRecv(T \ Lost)
               /\ fAcked' = (T \ Lost) \ AckL
               /\ obs' = [obs EXCEPT !.drained = @ \/ T \ Lost /= {}, !.lost = @ \/ Lost /= {},
                                     !.bUpAtResend = @ \/ Resend]
  /\ UNCHANGED <<t, seq, nextSeq, claims, tried, kept, bAt, attachesA,
                 claim, view, acted, actSeen, actAt, dead>>

RDrainTo(x, lost, ackLost) ==
  LET S == IF lost THEN {} ELSE {x} IN
  /\ RRecv(S)
  /\ fAcked' = fAcked \cup (IF ackLost THEN {} ELSE S)
  /\ obs' = [obs EXCEPT !.drained = @ \/ S /= {}, !.lost = @ \/ lost]

RAttach(x) ==
  /\ RFC /\ t < H /\ ~Up(seq, x) /\ Alive(x)
  /\ CASE x = "A" -> attachesA < MaxAttachA [] OTHER -> bAt = None
  /\ seq' = [seq EXCEPT ![x] = nextSeq + 1]
  /\ claims' = [claims EXCEPT ![x] = Answers(x)]
  /\ IF held /= None /\ x \notin fAcked
     THEN \E lost \in Lossy, ackLost \in BOOLEAN : RDrainTo(x, lost, ackLost)
     ELSE UNCHANGED <<nseen, deliv, fAcked, obs>>
  /\ nextSeq' = nextSeq + 1
  /\ attachesA' = IF x = "A" THEN attachesA + 1 ELSE attachesA
  /\ bAt' = IF x = "B" THEN t ELSE bAt
  /\ UNCHANGED <<t, held, tried, fseen, kept, sends, firstAt, resentAt,
                 claim, view, acted, actSeen, actAt, dead>>

RReDrainWith(x, lost, ackLost) ==
  /\ RFC /\ held /= None /\ Up(seq, x) /\ Alive(x) /\ x \notin fAcked
  /\ RDrainTo(x, lost, ackLost)
  /\ UNCHANGED <<t, seq, nextSeq, claims, held, tried, fseen, kept, sends, firstAt,
                 resentAt, bAt, attachesA, claim, view, acted, actSeen, actAt, dead>>
RReDrain(x) == \E lost \in Lossy, ackLost \in BOOLEAN : RReDrainWith(x, lost, ackLost)
\* the fair action: inv's own held copy, drained with no frame or ack lost
RReDrainOK(x) == RReDrainWith(x, FALSE, FALSE)

Work(x) == RFC /\ Alive(x) /\ Holder(x) /\ nseen[x] /\ ~actSeen[x]

Claim(x) ==
  /\ Work(x) /\ HandlerAt(x) = "none"
  /\ LET c == [at |-> t, until |-> t + Lease, w |-> t] IN
     /\ claim' = [claim EXCEPT ![x] = c]
     /\ view' = [view EXCEPT ![x][x] = c]
  /\ obs' = [obs EXCEPT !.race = @ \/ \E z \in Nodes : z /= x /\ IsLive(claim[z])]
  /\ UNCHANGED <<t, seq, nextSeq, claims, held, tried, fseen, nseen, kept, deliv, sends,
                 firstAt, resentAt, bAt, attachesA, acted, actSeen, actAt, dead, fAcked>>

\* a successor lease: claimed_at kept, valid_until extended (only in MayKill rows)
Renew(x) ==
  /\ RFC /\ MayKill /\ Alive(x) /\ IsLive(claim[x]) /\ claim[x].until < t + Lease
  /\ LET c == [claim[x] EXCEPT !.until = t + Lease, !.w = t] IN
     /\ claim' = [claim EXCEPT ![x] = c]
     /\ view' = [view EXCEPT ![x][x] = c]
  /\ UNCHANGED <<t, seq, nextSeq, claims, held, tried, fseen, nseen, kept, deliv, sends,
                 firstAt, resentAt, bAt, attachesA, obs, acted, actSeen, actAt, dead, fAcked>>

Act(x) ==
  /\ Work(x) /\ HandlerAt(x) = x /\ claim[x].at + Settle <= t
  /\ acted' = [acted EXCEPT ![x] = @ + 1]
  /\ actSeen' = [actSeen EXCEPT ![x] = TRUE]
  /\ actAt' = [actAt EXCEPT ![x] = t]
  /\ obs' = [obs EXCEPT !.actNoClaim = @ \/ ~IsLive(claim[x]),
                        !.actNotGlobal = @ \/ GlobalHandler /= x,
                        !.takeover = @ \/ (dead["A"] /\ claim["A"] /= NoClaim /\ x /= "A")]
  /\ UNCHANGED <<t, seq, nextSeq, claims, held, tried, fseen, nseen, kept, deliv, sends,
                 firstAt, resentAt, bAt, attachesA, claim, view, dead, fAcked>>

\* replication of x's newest claim row to y (any order, any time within ReplBound)
ReplClaim(x, y) ==
  /\ RFC /\ x /= y /\ Exists(y) /\ claim[x] /= NoClaim /\ view[y][x] /= claim[x]
  /\ view' = [view EXCEPT ![y][x] = claim[x]]
  /\ UNCHANGED <<t, seq, nextSeq, claims, held, tried, fseen, nseen, kept, deliv, sends,
                 firstAt, resentAt, bAt, attachesA, obs, claim, acted, actSeen, actAt, dead, fAcked>>
\* replication of x's answer to y (y then knows inv was answered)
ReplAct(x, y) ==
  /\ RFC /\ x /= y /\ Exists(y) /\ acted[x] > 0 /\ ~actSeen[y]
  /\ actSeen' = [actSeen EXCEPT ![y] = TRUE]
  /\ UNCHANGED <<t, seq, nextSeq, claims, held, tried, fseen, nseen, kept, deliv, sends,
                 firstAt, resentAt, bAt, attachesA, obs, claim, view, acted, actAt, dead, fAcked>>

Kill ==
  /\ RFC /\ MayKill /\ Alive("A")
  /\ dead' = [dead EXCEPT !["A"] = TRUE]
  /\ UNCHANGED <<t, seq, nextSeq, claims, held, tried, fseen, nseen, kept, deliv, sends,
                 firstAt, resentAt, bAt, attachesA, obs, claim, view, acted, actSeen, actAt, fAcked>>

\* time moves only once (a) every up, live node without a receipt has been
\* re-drained (keep + timer) and (b) every row older than ReplBound has
\* reached every live node
Overdue(x, y) ==
  /\ x /= y /\ Exists(x) /\ Exists(y) /\ Alive(y)
  /\ \/ claim[x] /= NoClaim /\ view[y][x] /= claim[x] /\ claim[x].w + ReplBound <= t + 1
     \/ acted[x] > 0 /\ ~actSeen[y] /\ actAt[x] + ReplBound <= t + 1
RTick ==
  /\ RFC /\ t < H /\ t' = t + 1
  /\ ~(held /= None /\ \E x \in Nodes : Up(seq, x) /\ Alive(x) /\ x \notin fAcked)
  /\ ~\E x, y \in Nodes : Overdue(x, y)
  /\ held' = IF held /= None /\ held <= t + 1 THEN None ELSE held
  /\ fAcked' = IF held /= None /\ held <= t + 1 THEN {} ELSE fAcked
  /\ fseen' = IF fseen /= None /\ fseen + SeenLife <= t + 1 THEN None ELSE fseen
  /\ obs' = [obs EXCEPT !.expired = @ \/ (held /= None /\ held <= t + 1)]
  /\ UNCHANGED <<seq, nextSeq, claims, tried, nseen, kept, deliv, sends, firstAt, resentAt,
                 bAt, attachesA, claim, view, acted, actSeen, actAt, dead>>

RNext == RSend \/ RTick \/ Kill
         \/ (\E x \in Nodes : RAttach(x) \/ RReDrain(x) \/ Claim(x) \/ Renew(x) \/ Act(x))
         \/ (\E x, y \in Nodes : ReplClaim(x, y) \/ ReplAct(x, y))

Next == OldNext \/ RNext
\* Per-envelope fairness: only inv's own successful re-drain is fair (time,
\* sends, attaches, lossy re-drains and the seat channel are not). Safety
\* rows ignore it. roster_fanout_claim adds, all about inv alone: claiming
\* and acting on inv (SF), replication of its claim and answer rows (WF),
\* and time (WF: a lease can lapse).
Spec == /\ Init /\ [][Next]_vars
        /\ \A x \in Nodes : SF_vars(ReDrainOK(x)) /\ SF_vars(RReDrainOK(x))
                            /\ SF_vars(Claim(x)) /\ SF_vars(Act(x))
        /\ \A x, y \in Nodes : WF_vars(ReplClaim(x, y)) /\ WF_vars(ReplAct(x, y))
        /\ WF_vars(RTick)

TypeOK == /\ t \in 0..H /\ held \in {None} \cup (0..H + MaxHold)
          /\ deliv \in [Nodes -> 0..2] /\ tried \subseteq Nodes

Opened == deliv["B"] > 0
\* inv is delivered only at a node that holds kB's secret
OpenedByHolder == \A x \in Nodes : deliv[x] > 0 => Holder(x)
\* no node that cannot open inv acks it Delivered (F would drop its copy on it)
NoDeliveredWithoutOpen == ~obs.ackNonHolder
BBeforeExpiry == firstAt /= None /\ bAt /= None /\ bAt < firstAt + MaxHold
\* bounded liveness (with LoseSealed off every routing step is synchronous in
\* the core: forward on arrival, drain on the list's arrival): at the end, if
\* inv reached F and B attached before F's hold of it ran out, B opened it
EventuallyOpened == (t = H /\ BBeforeExpiry) => Opened
\* the same for inv, as a temporal property under Spec's fairness
InvEventuallyOpened == BBeforeExpiry ~> Opened
\* the known boundary: B attached at or past expiry; the sender re-sends past
\* MaxHold, and a re-send that reaches F while B is up reaches B
ResendReaches == (t = H /\ obs.bUpAtResend) => Opened
DeliveredAtMostOncePerNode == \A x \in Nodes : deliv[x] <= 1
DeliveredAtMostOncePerPerson == deliv["A"] + deliv["B"] <= 1
\* inv is (roster P, hinted key kB): one delivery across all of P's nodes
DeliveredAtMostOncePerRosterKey == deliv["A"] + deliv["B"] <= 1

ReachOpened     == ~Opened
ReachExpired    == ~(obs.expired /\ ~Opened)
ReachDrained    == ~obs.drained
ReachForwarded  == ~obs.forwarded
ReachDupAnswered == ~obs.dupAnswered
\* B attached at or past F's hold, nothing re-sent: the envelope is gone
ReachLateB      == ~(t = H /\ firstAt /= None /\ bAt /= None /\ bAt >= firstAt + MaxHold
                     /\ resentAt = None /\ ~Opened)
ReachRerouted   == ~obs.rerouted
ReachInherited  == ~obs.inherited
\* B joined after F's hold ran out and still got inv, over the seat channel
ReachInheritedLate == ~obs.inheritedLate

\* ---- roster_fanout_claim
Acts == acted["A"] + acted["B"]
\* an act happened only where the actor's own claim was live (and its view named it)
ActedOnlyByClaimHolder == ~obs.actNoClaim
\* diagnostic: the actor was also the handler over EVERY written claim row
ActedByGlobalHandler == ~obs.actNotGlobal
ClaimHolderHoldsKey == \A x \in Nodes : claim[x] /= NoClaim => Holder(x)
ActedOnlyByKeyHolder == \A x \in Nodes : acted[x] > 0 => Holder(x)
AtMostOneActPerRosterSession == Acts <= 1
EventuallyActed == BBeforeExpiry ~> \E x \in Nodes : acted[x] > 0 /\ Holder(x)
ReachActed      == Acts = 0
ReachRace       == ~obs.race
ReachTakeover   == ~obs.takeover
=============================================================================
