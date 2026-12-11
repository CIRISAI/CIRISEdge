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

   Events: Send (the sender hands inv to F; a second send is the sender's
   own retry, any time after the first while it waits, or its re-send past
   MaxHold), Attach/Detach (a link comes up with a fresh seq and its list
   proven, or goes; A may flap), Readvertise (a node repeats its list: F
   drains again), Tick (time; expiry; F forgets ids older than SeenLife).
   An ack may be lost. A Sealed frame on an up link is not lost (its loss
   is repaired only by a Readvertise, which a bounded run need not take).

   Properties (Reach*: witnesses, expected to be VIOLATED):
     OpenedByHolder          inv is delivered only at a node holding kB's secret
     NoDeliveredWithoutOpen  no node that cannot open inv acks it Delivered
     EventuallyOpened        at the end: if inv reached F and B attached
                             before F's hold of it ran out, B opened it
     ResendReaches           at the end: if the sender re-sent inv after B
                             attached (and past MaxHold), B opened it
     DeliveredAtMostOncePerNode / DeliveredAtMostOncePerPerson          *)
EXTENDS Integers, FiniteSets, TLC

CONSTANTS Variant, MaxHold, SeenLife, MaxSends, MaxAttachA, MaxReadv, H

Nodes == {"A", "B"}
Secret == [x \in Nodes |-> IF x = "A" THEN "kA" ELSE "kB"]
R == "kB"                       \* inv's recipient id
None == -1

Answers(x) == IF Variant = "claim_own" THEN {Secret[x]} ELSE {"kA", "kB"}

VARIABLES t, seq, nextSeq, claims, held, fseen, nseen, deliv, sends, firstAt,
          resentAt, bAt, attachesA, readv, obs
vars == <<t, seq, nextSeq, claims, held, fseen, nseen, deliv, sends, firstAt,
          resentAt, bAt, attachesA, readv, obs>>

Init == /\ t = 0 /\ seq = [x \in Nodes |-> 0] /\ nextSeq = 0
        /\ claims = [x \in Nodes |-> {}]
        /\ held = None            \* F's hold of inv: its expiry, or None
        /\ fseen = None           \* when F first saw inv, or None (forgotten)
        /\ nseen = [x \in Nodes |-> FALSE]
        /\ deliv = [x \in Nodes |-> 0]
        /\ sends = 0 /\ firstAt = None /\ resentAt = None /\ bAt = None
        /\ attachesA = 0 /\ readv = 0
        /\ obs = [ackNonHolder |-> FALSE, expired |-> FALSE, drained |-> FALSE,
                  forwarded |-> FALSE, dupAnswered |-> FALSE, bUpAtResend |-> FALSE]

Up(sq, x) == sq[x] > 0
Claimants(sq, cl) == {x \in Nodes : Up(sq, x) /\ R \in cl[x]}
\* link_for: the most recently attributed link that answers for kB
LinkFor(sq, cl) == {x \in Claimants(sq, cl) : \A y \in Claimants(sq, cl) : sq[y] <= sq[x]}
Targets(sq, cl) == IF Variant = "fanout" THEN Claimants(sq, cl) ELSE LinkFor(sq, cl)

\* inv reaches node x (its local recipients are cl[x]): does x ack Delivered,
\* and does x deliver it to its host now?
AckD(cl, x) == nseen[x] \/ R \in cl[x]     \* duplicate (answered as before) or local
New(cl, x)  == ~nseen[x] /\ R \in cl[x]

\* F hands inv to every node in T
Recv(cl, T) ==
  /\ nseen' = [x \in Nodes |-> nseen[x] \/ (x \in T /\ New(cl, x))]
  /\ deliv' = [x \in Nodes |-> deliv[x] + IF x \in T /\ New(cl, x) THEN 1 ELSE 0]
AckBad(cl, T) == \E x \in T : AckD(cl, x) /\ R /= Secret[x]

\* --------------------------------------------------------------- sender
\* The first send any time; the second is the sender's retry of the same id,
\* any time later (before or past MaxHold).
Resend == sends = 1 /\ t >= firstAt + MaxHold /\ Up(seq, "B")   \* a re-send past MaxHold, B up
Send ==
  /\ t < H /\ sends < MaxSends
  /\ sends' = sends + 1
  /\ firstAt' = IF sends = 0 THEN t ELSE firstAt
  /\ resentAt' = IF sends = 1 /\ t >= firstAt + MaxHold THEN t ELSE resentAt
  /\ IF fseen /= None
     THEN \* F's step 3: a duplicate, answered Held, never routed again
          /\ obs' = [obs EXCEPT !.dupAnswered = TRUE, !.bUpAtResend = @ \/ Resend]
          /\ UNCHANGED <<held, fseen, nseen, deliv>>
     ELSE /\ fseen' = t
          /\ LET T == Targets(seq, claims) IN
             IF T /= {}
             THEN /\ Recv(claims, T) /\ held' = None   \* passed on, no copy kept
                  /\ obs' = [obs EXCEPT !.forwarded = TRUE, !.bUpAtResend = @ \/ Resend,
                                        !.ackNonHolder = @ \/ AckBad(claims, T)]
             ELSE /\ held' = t + MaxHold
                  /\ obs' = [obs EXCEPT !.bUpAtResend = @ \/ Resend]
                  /\ UNCHANGED <<nseen, deliv>>
  /\ UNCHANGED <<t, seq, nextSeq, claims, bAt, attachesA, readv>>

\* --------------------------------------------------------------- drain
\* x's list has just reached F (new seq sq, lists cl): F drains its held inv
\* to x if x is link_for (fanout: if x answers for kB). The held copy goes
\* only on a Delivered ack from a link that answers for kB.
Drain(sq, cl, x, ackLost) ==
  LET T == IF held /= None /\ x \in Targets(sq, cl) THEN {x} ELSE {}
      gone == T /= {} /\ ~ackLost /\ AckD(cl, x) /\ R \in cl[x]
  IN /\ Recv(cl, T)
     /\ held' = IF gone THEN None ELSE held
     /\ obs' = [obs EXCEPT !.drained = @ \/ T /= {}, !.ackNonHolder = @ \/ AckBad(cl, T)]

Attach(x) ==
  /\ t < H /\ ~Up(seq, x)
  /\ IF x = "A" THEN attachesA < MaxAttachA ELSE bAt = None
  /\ LET sq == [seq EXCEPT ![x] = nextSeq + 1]
         cl == [claims EXCEPT ![x] = Answers(x)] IN
     /\ seq' = sq /\ claims' = cl
     /\ \E ackLost \in BOOLEAN : Drain(sq, cl, x, ackLost)
  /\ nextSeq' = nextSeq + 1
  /\ attachesA' = IF x = "A" THEN attachesA + 1 ELSE attachesA
  /\ bAt' = IF x = "B" THEN t ELSE bAt
  /\ UNCHANGED <<t, fseen, sends, firstAt, resentAt, readv>>

\* A's link goes (B, once up, stays: the new device is the one that stays)
Detach ==
  /\ t < H /\ Up(seq, "A") /\ attachesA < MaxAttachA
  /\ seq' = [seq EXCEPT !["A"] = 0] /\ claims' = [claims EXCEPT !["A"] = {}]
  /\ UNCHANGED <<t, nextSeq, held, fseen, nseen, deliv, sends, firstAt, resentAt, bAt,
                 attachesA, readv, obs>>

Readvertise(x) ==
  /\ t < H /\ Up(seq, x) /\ readv < MaxReadv
  /\ readv' = readv + 1
  /\ \E ackLost \in BOOLEAN : Drain(seq, claims, x, ackLost)
  /\ UNCHANGED <<t, seq, nextSeq, claims, fseen, sends, firstAt, resentAt, bAt, attachesA>>

Tick ==
  /\ t < H /\ t' = t + 1
  /\ held' = IF held /= None /\ held <= t + 1 THEN None ELSE held
  /\ fseen' = IF fseen /= None /\ fseen + SeenLife <= t + 1 THEN None ELSE fseen
  /\ obs' = [obs EXCEPT !.expired = @ \/ (held /= None /\ held <= t + 1)]
  /\ UNCHANGED <<seq, nextSeq, claims, nseen, deliv, sends, firstAt, resentAt, bAt,
                 attachesA, readv>>

Next == Send \/ Tick \/ Detach \/ \E x \in Nodes : Attach(x) \/ Readvertise(x)
Spec == Init /\ [][Next]_vars

TypeOK == /\ t \in 0..H /\ held \in {None} \cup (0..H + MaxHold)
          /\ deliv \in [Nodes -> 0..2]

Opened == deliv["B"] > 0
\* inv is delivered only at a node that holds kB's secret
OpenedByHolder == \A x \in Nodes : deliv[x] > 0 => Secret[x] = R
\* no node that cannot open inv acks it Delivered (F would drop its copy on it)
NoDeliveredWithoutOpen == ~obs.ackNonHolder
\* bounded liveness (every routing step is synchronous in the core: forward
\* on arrival, drain on the list's arrival): at the end, if inv reached F
\* and B attached before F's hold of it ran out, B opened it
EventuallyOpened ==
  (t = H /\ firstAt /= None /\ bAt /= None /\ bAt < firstAt + MaxHold) => Opened
\* the known boundary: B attached at or past expiry; the sender re-sends past
\* MaxHold, and a re-send that reaches F while B is up reaches B
ResendReaches == (t = H /\ obs.bUpAtResend) => Opened
DeliveredAtMostOncePerNode == \A x \in Nodes : deliv[x] <= 1
DeliveredAtMostOncePerPerson == deliv["A"] + deliv["B"] <= 1

ReachOpened     == ~Opened
ReachExpired    == ~(obs.expired /\ ~Opened)
ReachDrained    == ~obs.drained
ReachForwarded  == ~obs.forwarded
ReachDupAnswered == ~obs.dupAnswered
\* B attached at or past F's hold, nothing re-sent: the envelope is gone
ReachLateB      == ~(t = H /\ firstAt /= None /\ bAt /= None /\ bAt >= firstAt + MaxHold
                     /\ resentAt = None /\ ~Opened)
=============================================================================
