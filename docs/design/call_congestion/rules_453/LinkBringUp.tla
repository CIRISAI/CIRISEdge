------------------------------ MODULE LinkBringUp ------------------------------
(* Models src/mesh/peer.rs on s47/peer at e2811beb (CIRISEdge-saf): link
   bring-up from a raw link to a keyed, sealed, attributed one, in the shape
   of FSD section 8.3: two cores (D the dialler, R the dialled end), each a
   Step per variant; Env with one action per kind of event (the ordered link
   each way, the two stores, a third node X whose valid route may ride in a
   Hello); properties each paired with a reachability check (Reach*:
   expected to be VIOLATED).

   The bring-up (peer.rs module docs 1-6): D sends the link-open frame; R
   sends its plain Hello. D resolves the route OF THE DIALLED DESTINATION in
   its store (at once if held, else after applying the Hello); the handshake
   keys to that route's transit key, so only the holder of its static key can
   answer. Mutual (R holds D's route): both attributed at once. First contact:
   D keyed-unattributed, R keyed-unattributed; D's sealed Hello reaches R,
   R's store admits it, R promotes; D re-keys, is attributed, sends the new
   confirmation; R is attributed on it. Before attribution D seals only
   Hello / Request / Response; R delivers a Request with peer None and drops
   row frames (counted). A second plain Hello closes the link.

   Variants:
     "anyroute"     D uses any valid route in the Hello, not the one whose
                    destination is the dialled one
     "deliverearly" R delivers row frames on a keyed, unattributed link
     "attrkeyed"    D is attributed at Keyed in first-contact mode (and sends rows)
     "secondhello"  a second plain Hello is applied, not refused
     "spec"         the code as documented                                  *)
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS Variant, MaxRows

\* ---------------------------------------------------------------- D
DInit == [st |-> "raw", route |-> "none", helloSeen |-> FALSE, mode |-> "none", peer |-> "none", rows |-> 0]
\* e.k: Up(hasR) | PlainHello(routes) | HS2(signer) | Promo | SendRow
DStep(s, e) ==
  CASE e.k = "Up" ->
         IF e.hasR
         THEN [s |-> [s EXCEPT !.st = "hs", !.route = "R"], out |-> <<[k |-> "CLNK"], [k |-> "HS1"]>>]
         ELSE [s |-> [s EXCEPT !.st = "waitHello"], out |-> <<[k |-> "CLNK"]>>]
    [] e.k = "PlainHello" ->
         IF s.helloSeen /\ Variant /= "secondhello" THEN [s |-> [s EXCEPT !.st = "closed"], out |-> <<>>]
         \* the wrong rule: a later plain Hello is applied and its route used
         ELSE IF s.helloSeen
         THEN [s |-> [s EXCEPT !.st = "hs", !.route = CHOOSE x \in e.routes : TRUE], out |-> <<[k |-> "HS1"]>>]
         ELSE LET pick == IF Variant = "anyroute" /\ "X" \in e.routes THEN "X"
                          ELSE IF "R" \in e.routes THEN "R" ELSE "none"
              IN IF s.st = "waitHello"
                 THEN IF pick = "none" THEN [s |-> [s EXCEPT !.st = "closed", !.helloSeen = TRUE], out |-> <<>>]
                      ELSE [s |-> [s EXCEPT !.st = "hs", !.route = pick, !.helloSeen = TRUE], out |-> <<[k |-> "HS1"]>>]
                 ELSE [s |-> [s EXCEPT !.helloSeen = TRUE], out |-> <<>>]
    [] e.k = "HS2" ->
         \* only the holder of the route's static key can answer the handshake
         IF s.st /= "hs" \/ e.signer /= s.route THEN [s |-> [s EXCEPT !.st = "closed"], out |-> <<>>]
         ELSE IF e.mutual \/ Variant = "attrkeyed"
         THEN [s |-> [s EXCEPT !.st = "attributed", !.peer = s.route, !.mode = IF e.mutual THEN "mutual" ELSE "first"],
               out |-> <<[k |-> "Confirm"], [k |-> "SealedHello"]>>]
         ELSE [s |-> [s EXCEPT !.st = "keyedU", !.mode = "first"], out |-> <<[k |-> "Confirm"], [k |-> "SealedHello"]>>]
    [] e.k = "Promo" ->
         IF s.st /= "keyedU" THEN [s |-> s, out |-> <<>>]
         ELSE [s |-> [s EXCEPT !.st = "attributed", !.peer = s.route], out |-> <<[k |-> "NewConfirm"]>>]
    [] e.k = "SendRow" ->
         IF s.st = "attributed" THEN [s |-> [s EXCEPT !.rows = s.rows + 1], out |-> <<[k |-> "Row"]>>]
         ELSE IF s.st = "keyedU" THEN [s |-> s, out |-> <<[k |-> "Request"]>>]   \* only Request/Response
         ELSE [s |-> s, out |-> <<>>]
    [] OTHER -> [s |-> s, out |-> <<>>]

\* ---------------------------------------------------------------- R
RInit == [st |-> "raw", openSeen |-> FALSE, confirmed |-> FALSE, mode |-> "none", peer |-> "none",
          promoted |-> FALSE, delivered |-> <<>>]
\* e.k: Up | CLNK | HS1(hasD) | Confirm | SealedHello(admits) | NewConfirm | Row | Request
RStep(s, e) ==
  CASE e.k = "Up" -> [s |-> [s EXCEPT !.st = "up"], out |-> <<[k |-> "PlainHello"]>>]
    [] e.k = "CLNK" -> [s |-> [s EXCEPT !.openSeen = TRUE], out |-> <<>>]
    [] e.k = "HS1" ->
         IF ~s.openSeen THEN [s |-> [s EXCEPT !.st = "closed"], out |-> <<>>]
         ELSE [s |-> [s EXCEPT !.st = "answered", !.mode = IF e.hasD THEN "mutual" ELSE "first"],
               out |-> <<[k |-> "HS2", mutual |-> e.hasD]>>]
    [] e.k = "Confirm" ->
         IF s.mode = "mutual" THEN [s |-> [s EXCEPT !.st = "attributed", !.peer = "D", !.confirmed = TRUE], out |-> <<>>]
         ELSE [s |-> [s EXCEPT !.st = "keyedU", !.confirmed = TRUE], out |-> <<>>]
    [] e.k = "SealedHello" ->
         IF s.st = "keyedU" /\ e.admits /\ ~s.promoted
         THEN [s |-> [s EXCEPT !.promoted = TRUE], out |-> <<[k |-> "Promo"]>>]
         ELSE [s |-> s, out |-> <<>>]
    [] e.k = "NewConfirm" ->
         IF s.promoted THEN [s |-> [s EXCEPT !.st = "attributed", !.peer = "D"], out |-> <<>>]
         ELSE [s |-> [s EXCEPT !.st = "closed"], out |-> <<>>]
    [] e.k = "Row" ->
         IF s.st = "attributed" \/ (Variant = "deliverearly" /\ s.st = "keyedU")
         THEN [s |-> [s EXCEPT !.delivered = Append(s.delivered, [kind |-> "row", attr |-> s.st = "attributed"])],
               out |-> <<[k |-> "Deliver"]>>]
         ELSE [s |-> s, out |-> <<[k |-> "Count", name |-> "mesh_peer_unattributed_frame"]>>]
    [] e.k = "Request" ->
         IF s.st \in {"keyedU", "attributed"}
         THEN [s |-> [s EXCEPT !.delivered = Append(s.delivered, [kind |-> "request", attr |-> s.st = "attributed"])],
               out |-> <<[k |-> "Deliver"]>>]
         ELSE [s |-> s, out |-> <<>>]
    [] OTHER -> [s |-> s, out |-> <<>>]

\* ================================================================ the world
VARIABLES d, r, dr, rd, hasR, hasD, helloRoutes, admits, injected, rowLost, rowsSent, obs
vars == <<d, r, dr, rd, hasR, hasD, helloRoutes, admits, injected, rowLost, rowsSent, obs>>

Init == /\ d = DInit /\ r = RInit /\ dr = <<>> /\ rd = <<>>
        /\ hasR \in BOOLEAN /\ hasD \in BOOLEAN          \* each store holds the other's route, or not
        /\ helloRoutes \in {{"R"}, {"R", "X"}}          \* R's Hello may carry X's valid route too
        /\ admits \in BOOLEAN                            \* R's store admits D's sealed Hello
        /\ injected = FALSE /\ rowLost = FALSE /\ rowsSent = 0
        /\ obs = [up |-> FALSE, firstContact |-> FALSE, secondHello |-> FALSE, keyedU |-> FALSE, stray |-> FALSE]

Sends(out, ks) == SelectSeq(out, LAMBDA m : m.k \in ks)

EnvUp == /\ ~obs.up
         /\ LET rd1 == DStep(d, [k |-> "Up", hasR |-> hasR])
                rr1 == RStep(r, [k |-> "Up"])
            IN /\ d' = rd1.s /\ r' = rr1.s
               /\ dr' = dr \o rd1.out /\ rd' = rd \o rr1.out
         /\ obs' = [obs EXCEPT !.up = TRUE, !.firstContact = ~hasD]
         /\ UNCHANGED <<hasR, hasD, helloRoutes, admits, injected, rowLost, rowsSent>>
\* the link delivers the next message D -> R (in order)
EnvToR == /\ dr /= <<>> /\ r.st /= "closed" /\ d.st /= "closed"
          /\ LET m == Head(dr)
                 e == CASE m.k = "HS1" -> [k |-> "HS1", hasD |-> hasD]
                        [] m.k = "SealedHello" -> [k |-> "SealedHello", admits |-> admits]
                        [] OTHER -> [k |-> m.k]
                 x == RStep(r, e)
             IN /\ r' = x.s /\ dr' = Tail(dr) /\ rd' = rd \o Sends(x.out, {"HS2", "Promo", "PlainHello"})
                /\ rowLost' = (rowLost \/ (m = [k |-> "Row"] /\ x.s.st /= "attributed" /\ Variant /= "deliverearly"))
          /\ UNCHANGED <<d, hasR, hasD, helloRoutes, admits, injected, rowsSent, obs>>
\* the link delivers the next message R -> D (in order); HS2 is signed by R
EnvToD == /\ rd /= <<>> /\ r.st /= "closed" /\ d.st /= "closed"
          /\ LET m == Head(rd)
                 e == CASE m.k = "PlainHello" -> [k |-> "PlainHello", routes |-> IF m = [k |-> "PlainHello"] THEN helloRoutes ELSE m.routes]
                        [] m.k = "HS2" -> [k |-> "HS2", signer |-> "R", mutual |-> m.mutual]
                        [] OTHER -> [k |-> m.k]
                 x == DStep(d, e)
             IN /\ d' = x.s /\ rd' = Tail(rd) /\ dr' = dr \o x.out
                /\ obs' = [obs EXCEPT !.secondHello = obs.secondHello \/ (m.k = "PlainHello" /\ d.helloSeen),
                                      !.keyedU = obs.keyedU \/ x.s.st = "keyedU"]
          /\ UNCHANGED <<r, hasR, hasD, helloRoutes, admits, injected, rowLost, rowsSent>>
\* someone on the path injects a second plain Hello carrying X's route, once
EnvInject == /\ ~injected /\ obs.up
             /\ rd' = rd \o <<[k |-> "PlainHello", routes |-> {"X"}]>>
             /\ injected' = TRUE
             /\ UNCHANGED <<d, r, dr, hasR, hasD, helloRoutes, admits, rowLost, rowsSent, obs>>
\* a peer that does not hold the rule (an old build, or a hostile one) sends one row frame
\* on a keyed link that R has not attributed; R's gate is all that stands in its way
EnvStrayRow == /\ ~obs.stray /\ d.st = "keyedU"
               /\ dr' = dr \o <<[k |-> "Row", stray |-> TRUE]>>
               /\ obs' = [obs EXCEPT !.stray = TRUE]
               /\ UNCHANGED <<d, r, rd, hasR, hasD, helloRoutes, admits, injected, rowLost, rowsSent>>
\* the layer above at D wants to send a row frame
EnvSendRow == /\ rowsSent < MaxRows /\ d.st \in {"keyedU", "attributed"}
              /\ LET x == DStep(d, [k |-> "SendRow"]) IN
                 /\ d' = x.s /\ dr' = dr \o x.out
              /\ rowsSent' = rowsSent + 1
              /\ UNCHANGED <<r, rd, hasR, hasD, helloRoutes, admits, injected, rowLost, obs>>

Next == EnvUp \/ EnvToR \/ EnvToD \/ EnvInject \/ EnvStrayRow \/ EnvSendRow
Spec == Init /\ [][Next]_vars

Delivered == {r.delivered[i] : i \in 1..Len(r.delivered)}
TypeOK == Len(dr) + Len(rd) <= 12
\* no row frame delivered at R before R attributed the link (a Request may be, marked)
NoFrameDeliveredBeforeAttributed == \A x \in Delivered : x.kind = "row" => x.attr
ReachRequestUnattributed == \A x \in Delivered : x.kind /= "request" \/ x.attr
\* D keys only to the route of the destination it dialled
NoLinkKeyedToAnotherNodesRoute == d.route \in {"none", "R"}
ReachHelloWithX == ~(obs.up /\ "X" \in helloRoutes)
\* an attributed D names the holder of the route's static key (R), and R names D
AttributionMatchesTheKeyHolder == (d.st = "attributed" => d.peer = "R") /\ (r.st = "attributed" => r.peer = "D")
\* the dialler never sends a row frame the responder would drop
NoRowFrameLostAtFirstContact == ~rowLost
ReachFirstContact == ~(obs.firstContact /\ obs.keyedU)
\* a second plain Hello closes the link
SecondPlainHelloRefused == (obs.secondHello /\ Variant /= "secondhello") => d.st = "closed"
NoSecondHelloApplied == ~(obs.secondHello /\ d.route = "X")
ReachSecondHello == ~obs.secondHello
ReachStrayRow == ~obs.stray
\* every honest first contact (R's store admits D's Hello, no X, no injection)
\* ends attributed at both ends once the link is quiet
EveryHonestFirstContactAttributes ==
  (obs.up /\ admits /\ helloRoutes = {"R"} /\ ~injected /\ dr = <<>> /\ rd = <<>>
   /\ d.st /= "closed" /\ r.st /= "closed" /\ (hasR \/ d.helloSeen))
    => (d.st = "attributed" /\ r.st = "attributed")
=============================================================================
