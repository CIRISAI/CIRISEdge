---------------------------- MODULE ResolveScope ----------------------------
(* ResolveEmitsNothing (47.0 hidden groups, EDGE_47_FILES_DESIGN.md Part 2A,
   H-R1, H-R2, H-R5, H-R9; CC 5.4.6, obligation F3-50). Resolving a member's
   scoped address is a sync, local derivation from a held room key and the
   member's key record: it emits nothing an outsider can observe (no
   announce, no path request or answer, no directory query, no frame, no
   registration of a peer's address). An incomplete directory (the member's
   key record not held, or no live room key) yields an honest miss: never a
   query and never an announce.

   Step(s, e): e.k in KeyHeld(k) | Current(k) | KeyDropped(k)
                      | RecordArrived(peer) | Resolve(peer)
   Outputs: Address(peer, k) | Miss(peer) | Register(own, k) | Retire(own, k)
            observable: Announce(x) | PathRequest(x) | Query(peer) | Register(peer, k)
   Variants:
     "query"     a miss asks the network (a directory query or a path request
                 for the member's derived address): the old anti-entropy
     "announce"  a key change announces our own new scoped address
     "regpeer"   resolving registers the peer's address too (the unicast
                 ambiguity H-R5 forbids)
     "spec"      local only; Register/Retire only our own address, to the
                 local layer (never emitted)                              *)
EXTENDS Integers, FiniteSets, Sequences

CONSTANTS Variant, Peers, Keys, MaxEvents

Observable == {"Announce", "PathRequest", "Query", "RegisterPeer"}

Init0 == [keys |-> {}, current |-> "none", records |-> {}]

Resolve(s, p) ==
  IF s.current = "none" \/ p \notin s.records
  THEN IF Variant = "query" THEN <<[k |-> "Miss", peer |-> p], [k |-> "Query", peer |-> p]>>
       ELSE <<[k |-> "Miss", peer |-> p]>>
  ELSE IF Variant = "regpeer" THEN <<[k |-> "Address", peer |-> p], [k |-> "RegisterPeer", peer |-> p]>>
  ELSE <<[k |-> "Address", peer |-> p]>>

Step(s, e) ==
  CASE e.k = "KeyHeld" ->
         [s |-> [s EXCEPT !.keys = @ \cup {e.key}],
          out |-> IF Variant = "announce" THEN <<[k |-> "Register", key |-> e.key], [k |-> "Announce", key |-> e.key]>>
                  ELSE <<[k |-> "Register", key |-> e.key]>>]
    [] e.k = "Current" /\ e.key \in s.keys -> [s |-> [s EXCEPT !.current = e.key], out |-> <<>>]
    [] e.k = "KeyDropped" ->
         [s |-> [s EXCEPT !.keys = @ \ {e.key}, !.current = IF s.current = e.key THEN "none" ELSE @],
          out |-> <<[k |-> "Retire", key |-> e.key]>>]
    [] e.k = "RecordArrived" -> [s |-> [s EXCEPT !.records = @ \cup {e.peer}], out |-> <<>>]
    [] e.k = "Resolve" -> [s |-> s, out |-> Resolve(s, e.peer)]
    [] OTHER -> [s |-> s, out |-> <<>>]

\* ================================================================ the world
VARIABLES core, n, obs
vars == <<core, n, obs>>

Init == /\ core = Init0 /\ n = 0
        /\ obs = [emitted |-> FALSE, missEmitted |-> FALSE, wrong |-> FALSE,
                  miss |-> FALSE, resolved |-> FALSE, roll |-> FALSE]

Kinds(out) == {out[i].k : i \in 1..Len(out)}

Feed(e) ==
  LET x == Step(core, e) ks == Kinds(x.out) IN
  /\ core' = x.s /\ n' = n + 1
  /\ obs' = [obs EXCEPT
       !.emitted = obs.emitted \/ (ks \cap Observable /= {}),
       !.missEmitted = obs.missEmitted \/ ("Miss" \in ks /\ ks \cap Observable /= {}),
       \* a complete directory resolves; an incomplete one misses
       !.wrong = obs.wrong \/ (e.k = "Resolve" /\
                   (("Address" \in ks) /= (core.current /= "none" /\ e.peer \in core.records))),
       !.miss = obs.miss \/ "Miss" \in ks,
       !.resolved = obs.resolved \/ "Address" \in ks,
       !.roll = obs.roll \/ (e.k = "Current" /\ core.current /= "none" /\ e.key /= core.current)]

EnvKey == /\ n < MaxEvents /\ \E k \in Keys, kind \in {"KeyHeld", "Current", "KeyDropped"} :
                                Feed([k |-> kind, key |-> k])
EnvRecord == /\ n < MaxEvents /\ \E p \in Peers \ core.records : Feed([k |-> "RecordArrived", peer |-> p])
EnvResolve == /\ n < MaxEvents /\ \E p \in Peers : Feed([k |-> "Resolve", peer |-> p])

Next == EnvKey \/ EnvRecord \/ EnvResolve
Spec == Init /\ [][Next]_vars

TypeOK == core.current \in Keys \cup {"none"}
\* resolving, and every key change, emits nothing an outsider can observe
ResolveEmitsNothing == ~obs.emitted
\* an incomplete directory yields an honest miss: never a query or an announce
IncompleteIsHonestMiss == ~obs.missEmitted
\* and the answer is right: an address exactly when the key and the record are held
ResolvesWhenComplete == ~obs.wrong
ReachMiss     == ~obs.miss
ReachResolved == ~obs.resolved
ReachRoll     == ~obs.roll
=============================================================================
