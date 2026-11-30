------------------------------- MODULE RowCarrier -------------------------------
(* The ROW CARRIER (47.0, clean mesh; Level 0), in the shape of FSD section
   8.3: Step per carrier role and variant, Env with one action per kind of
   event, properties each paired with a reachability check (Reach*: expected
   to be VIOLATED).

   A signed row is ceg-row/2: COSE_Sign1 over deterministic CBOR. The
   transport carries the statement as the bytes it received: never decoded
   and re-encoded, never wrapped in a second signature. Its ids (statement
   id, row id) cover the protected content, not the unprotected header, so
   two statements that differ only there share an id. Disclosures travel
   beside the statement, outside the signed bytes, in the same carried unit.

   A statement here: [id, prot, unprot, canon]  (canon = its CBOR is in the
   deterministic form; a signer's bytes may not be, and they are still the
   bytes to carry). A carried unit: the statement's bytes plus its
   disclosures, fragmented into Frags frames with one unit id.

   Roles (each a Step): Sender (frames a unit), Relay (forwards frames),
   Receiver (reassembles, deduplicates, hands to the store's door).

   Variants:
     "reencode"  the relay decodes the CBOR and re-encodes it (deterministic)
     "wrap"      the relay adds its own signature around what it forwards
     "firstwins" the receiver keeps the first statement of an id and drops a
                 later one of the same id silently, whatever its bytes
     "detached"  disclosures go as a unit of their own, bound by statement id
     "spec"      bytes as received; one unit = statement + disclosures; the
                 dedup rule below

   The dedup rule (proposed): same statement id AND identical received bytes
   is a duplicate, dropped and counted (row_duplicate). Same id, DIFFERENT
   bytes (an unprotected header differs) is not a duplicate for the carrier:
   both are handed to the store's door, which decides (the store owns the
   rows); the carrier counts row_header_variant. The carrier never chooses
   between them, and never drops one silently.                              *)
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS Variant, Frags, MaxSends

NoStmt == [id |-> 0, prot |-> "none", unprot |-> "none", canon |-> TRUE]
Stmts == {[id |-> 1, prot |-> "p", unprot |-> u, canon |-> c] : u \in {"u1", "u2"}, c \in BOOLEAN}

\* ---------------------------------------------------------------- the cores
SenderStep(e) ==   \* e = [k "Send", unit, stmt, disc]
  IF Variant = "detached"
  THEN [out |-> [i \in 1..Frags |-> [k |-> "Frame", unit |-> e.unit, idx |-> i, total |-> Frags,
                                      stmt |-> e.stmt, disc |-> {}, wrapped |-> FALSE, kind |-> "stmt"]]
                \o <<[k |-> "Frame", unit |-> e.unit + 100, idx |-> 1, total |-> 1, stmt |-> NoStmt, kind |-> "disc",
                      disc |-> e.disc, wrapped |-> FALSE]>>]
  ELSE [out |-> [i \in 1..Frags |-> [k |-> "Frame", unit |-> e.unit, idx |-> i, total |-> Frags,
                                      stmt |-> e.stmt, disc |-> IF i = 1 THEN e.disc ELSE {}, wrapped |-> FALSE, kind |-> "stmt"]]]

RelayStep(f) ==
  CASE Variant = "reencode" /\ f.kind = "stmt" -> [f EXCEPT !.stmt = [f.stmt EXCEPT !.canon = TRUE]]
    [] Variant = "wrap"     -> [f EXCEPT !.wrapped = TRUE]
    [] OTHER                -> f

RInit == [parts |-> {}, seen |-> {}, handed |-> <<>>, counted |-> {}, discWaiting |-> {}]

\* the receiver: collect frames per unit; a whole unit is a statement (+ its
\* disclosures); then the dedup rule; then the door
RecvStep(s, f) ==
  LET parts2 == s.parts \cup {f}
      mine   == {g \in parts2 : g.unit = f.unit}
      whole  == Cardinality({g.idx : g \in mine}) = f.total
  IN IF ~whole THEN [s |-> [s EXCEPT !.parts = parts2], out |-> <<>>]
     ELSE IF f.kind = "disc"           \* a detached disclosure unit
     THEN [s |-> [s EXCEPT !.parts = parts2 \ mine, !.discWaiting = s.discWaiting \cup f.disc],
           out |-> <<>>]
     ELSE LET st    == f.stmt
              disc  == UNION {g.disc : g \in mine}
              wrapd == \E g \in mine : g.wrapped
              same  == \E x \in s.seen : x.id = st.id /\ x.bytes = st
              other == \E x \in s.seen : x.id = st.id /\ x.bytes /= st
              drop  == same \/ (Variant = "firstwins" /\ other)
          IN [s |-> [s EXCEPT !.parts = parts2 \ mine,
                              !.seen = s.seen \cup {[id |-> st.id, bytes |-> st]},
                              !.handed = IF drop THEN s.handed
                                         ELSE Append(s.handed, [bytes |-> st, disc |-> disc \cup
                                                   (IF Variant = "detached" THEN s.discWaiting ELSE {}),
                                                   wrapped |-> wrapd]),
                              !.counted = s.counted \cup (IF same THEN {"row_duplicate"}
                                          ELSE IF other /\ Variant /= "firstwins" THEN {"row_header_variant"} ELSE {})],
              out |-> <<>>]

\* ================================================================ the world
VARIABLES recv, n, onWire, atRelay, sent, obs
vars == <<recv, n, onWire, atRelay, sent, obs>>
Init == /\ recv = RInit /\ n = 0 /\ onWire = {} /\ atRelay = {} /\ sent = {}
        /\ obs = [fragmented |-> Frags > 1, relayed |-> FALSE, variantHdr |-> FALSE, dup |-> FALSE, disc |-> FALSE]

\* the signer's statement leaves the sender (the same id may be sent again,
\* identical or with another unprotected header), with or without disclosures
EnvSend == /\ n < MaxSends
           /\ \E st \in Stmts, d \in {{}, {"d1"}} :
                LET r == SenderStep([k |-> "Send", unit |-> n + 1, stmt |-> st, disc |-> d]) IN
                /\ atRelay' = atRelay \cup {r.out[i] : i \in 1..Len(r.out)}
                /\ sent' = sent \cup {[unit |-> n + 1, stmt |-> st, disc |-> d]}
                /\ obs' = [obs EXCEPT !.variantHdr = obs.variantHdr \/ (\E x \in sent : x.stmt.id = st.id /\ x.stmt /= st),
                                      !.dup = obs.dup \/ (\E x \in sent : x.stmt = st),
                                      !.disc = obs.disc \/ d /= {}]
           /\ n' = n + 1 /\ UNCHANGED <<recv, onWire>>
\* the relay forwards one frame (in any order)
EnvRelay == \E f \in atRelay :
              /\ onWire' = onWire \cup {RelayStep(f)} /\ atRelay' = atRelay \ {f}
              /\ obs' = [obs EXCEPT !.relayed = TRUE]
              /\ UNCHANGED <<recv, n, sent>>
\* a frame reaches the receiver (any order; it may also be lost)
EnvArrive == \E f \in onWire :
               /\ recv' = RecvStep(recv, f).s /\ onWire' = onWire \ {f}
               /\ UNCHANGED <<n, atRelay, sent, obs>>
EnvLose == \E f \in onWire : onWire' = onWire \ {f} /\ UNCHANGED <<recv, n, atRelay, sent, obs>>

Next == EnvSend \/ EnvRelay \/ EnvArrive \/ EnvLose
Spec == Init /\ [][Next]_vars

Handed == {recv.handed[i] : i \in 1..Len(recv.handed)}
TypeOK == n <= MaxSends
\* every statement handed to the door is, byte for byte, one the signer sent
BytesUnchanged == \A h \in Handed : \E x \in sent : x.stmt = h.bytes
ReachRelayed   == ~obs.relayed
NoSecondSignature == \A h \in Handed : ~h.wrapped
\* every distinct statement (by its bytes) that arrived whole is handed to the
\* door at least once: a same-id statement with another unprotected header is
\* never dropped silently (an identical one is a duplicate, counted)
DedupByIdNeverDropsADifferentHeaderSilently ==
    \A x \in recv.seen : \E h \in Handed : h.bytes = x.bytes
ReachVariantHeader == ~obs.variantHdr
ReachDup           == ~obs.dup
\* every statement reaches the door with the disclosures sent beside it
DisclosureTravelsWithItsStatement ==
    \A h \in Handed : \E x \in sent : x.stmt = h.bytes /\ x.disc \subseteq h.disc
ReachDisclosure    == ~obs.disc
=============================================================================
