--------------------------------- MODULE Dialer ---------------------------------
(* Models src/mesh/dialer.rs on s47/link at 1eae6530 (CIRISEdge-saf), in the
   shape of FSD section 8.3: Step = the Dialer core (one per node), Env = the
   world's links (raw, then attributed at each end in any order), the clock;
   properties each paired with a reachability check (Reach*: expected to be
   VIOLATED).

   Two nodes, A (destination 1) and B (destination 2), each running the
   policy toward the other; both may dial. A dial's raw link comes up
   (DialResult ok); later each END attributes it (LinkAttributed), each at
   its own time. The code (rules 1-3 of the module docs):
     - two attributed links to one peer: keep the one whose DIALLER has the
       lower destination hash; if both were dialled by the same end, keep the
       one attributed first (the ends can disagree);
     - no dial to self, to a destination with a link, or with a dial in
       flight; after a dial whose result is ok, redial_min_ms of GRACE in
       which the destination is not dialled again (its link is raw until the
       handshake attributes it);
     - a closed link is redialled after backoff; hearing an announce resets
       the failure count, never a pending delay.

   Variants (Rule):
     "code"     as above (the grace is a time window)
     "linkid"   the code, plus: two links to one peer with the same dialler
                keep the lower link id (a value both ends see)
     "rawguard" no dial while a raw link to the destination is up and not yet
                attributed or closed (state, not a time window)
     "spec"     rawguard + linkid
     "bypass"   an announce clears the pending delay (the wrong one)
   One step = one event; Grace and Backoff in ticks.                        *)
EXTENDS Integers, FiniteSets, Sequences, TLC

CONSTANTS Rule, Grace, Backoff, MaxDials, H

Nodes == {1, 2}
Other(n) == 3 - n

\* ---------------------------------------------------------------- the core
\* per node: toward the other node only
Init0 == [inFlight |-> FALSE, nextTry |-> 0, raw |-> {}, kept |-> {}, keptDialler |-> [l \in {} |-> 0],
          keptAt |-> [l \in {} |-> 0], fails |-> 0]

\* the link to keep among two attributed links to one peer
KeepNew(s, own, old, oldDialler, new, newDialler) ==
  IF oldDialler /= newDialler THEN newDialler < oldDialler
  ELSE IF Rule \in {"linkid", "spec"} THEN new < old
  ELSE FALSE                                     \* the code: the first attributed stays

StepNode(s, own, e) ==
  CASE e.k = "Tick" ->
         LET may == ~s.inFlight /\ s.kept = {} /\ e.now >= s.nextTry
                    /\ (Rule \notin {"rawguard", "spec"} \/ s.raw = {})
         IN IF may THEN [s |-> [s EXCEPT !.inFlight = TRUE], out |-> <<[k |-> "Dial"]>>]
            ELSE [s |-> s, out |-> <<>>]
    [] e.k = "DialResult" ->
         IF e.ok THEN [s |-> [s EXCEPT !.inFlight = FALSE, !.nextTry = e.now + Grace, !.raw = s.raw \cup {e.link}],
                       out |-> <<>>]
         ELSE [s |-> [s EXCEPT !.inFlight = FALSE, !.nextTry = e.now + Backoff, !.fails = s.fails + 1], out |-> <<>>]
    [] e.k = "LinkAttributed" ->
         LET s1 == [s EXCEPT !.raw = s.raw \ {e.link}, !.fails = 0]
             dn == IF e.initiator THEN own ELSE Other(own)
         IN IF s.kept = {} THEN
              [s |-> [s1 EXCEPT !.kept = {e.link}, !.keptDialler = [l \in {e.link} |-> dn]], out |-> <<>>]
            ELSE LET old == CHOOSE l \in s.kept : TRUE IN
              IF KeepNew(s, own, old, s.keptDialler[old], e.link, dn)
              THEN [s |-> [s1 EXCEPT !.kept = {e.link}, !.keptDialler = [l \in {e.link} |-> dn]],
                    out |-> <<[k |-> "CloseLink", link |-> old]>>]
              ELSE [s |-> s1, out |-> <<[k |-> "CloseLink", link |-> e.link]>>]
    [] e.k = "LinkClosed" ->
         IF e.link \in s.kept
         THEN [s |-> [s EXCEPT !.kept = {}, !.nextTry = e.now + Backoff], out |-> <<>>]
         ELSE [s |-> [s EXCEPT !.raw = s.raw \ {e.link}], out |-> <<>>]
    [] e.k = "Announce" ->
         [s |-> [s EXCEPT !.fails = 0, !.nextTry = IF Rule = "bypass" THEN 0 ELSE s.nextTry], out |-> <<>>]
    [] OTHER -> [s |-> s, out |-> <<>>]

\* ================================================================ the world
VARIABLES core, t, nextLink, links, obs
\* links: id -> [dialler, up (raw link exists), attrA, attrB (attributed at that end), closed]
vars == <<core, t, nextLink, links, obs>>
Obs0 == [rawDial |-> FALSE, sameDialler |-> FALSE, bypassed |-> FALSE, announced |-> FALSE,
         bothClosedDup |-> FALSE, dupSeen |-> FALSE]
Init == /\ core = [n \in Nodes |-> Init0] /\ t = 0 /\ nextLink = 1
        /\ links = [l \in {} |-> [dialler |-> 0]] /\ obs = Obs0

Live(l) == ~links[l].closed
AttrAt(l, n) == IF n = 1 THEN links[l].attrA ELSE links[l].attrB

\* ---- one Env action per kind of event
EnvTick == /\ t < H /\ t' = t + 1
           /\ \E n \in Nodes :
                LET r == StepNode(core[n], n, [k |-> "Tick", now |-> t + 1]) IN
                \* (the bound: at most MaxDials dials in the whole run; past it a
                \* tick passes with no dial: the model hides what follows)
                /\ IF r.out /= <<>> /\ nextLink > MaxDials
                   THEN UNCHANGED <<core, links, nextLink, obs>>
                   ELSE /\ core' = [core EXCEPT ![n] = r.s]
                        /\ IF r.out /= <<>>
                           THEN /\ links' = links @@ [l \in {nextLink} |-> [dialler |-> n, up |-> FALSE, attrA |-> FALSE,
                                                                           attrB |-> FALSE, closed |-> FALSE]]
                                /\ nextLink' = nextLink + 1
                                /\ obs' = [obs EXCEPT !.rawDial = obs.rawDial \/
                                             (\E l \in DOMAIN links : Live(l) /\ links[l].dialler = n /\ links[l].up
                                                                     /\ ~AttrAt(l, n))]
                           ELSE UNCHANGED <<links, nextLink, obs>>
\* the raw link comes up (or the dial fails): DialResult at the dialler
EnvDialResult == \E l \in DOMAIN links, ok \in BOOLEAN :
  /\ ~links[l].up /\ ~links[l].closed
  /\ LET n == links[l].dialler
         r == StepNode(core[n], n, [k |-> "DialResult", now |-> t, ok |-> ok, link |-> l])
     IN /\ core' = [core EXCEPT ![n] = r.s]
        /\ links' = [links EXCEPT ![l] = IF ok THEN [@ EXCEPT !.up = TRUE] ELSE [@ EXCEPT !.closed = TRUE]]
  /\ UNCHANGED <<t, nextLink, obs>>
\* one end attributes a raw link (the handshake finished there)
EnvAttributed == \E l \in DOMAIN links, n \in Nodes :
  /\ links[l].up /\ ~links[l].closed /\ ~AttrAt(l, n)
  /\ LET r == StepNode(core[n], n, [k |-> "LinkAttributed", now |-> t, link |-> l,
                                    initiator |-> links[l].dialler = n])
         l2 == [links EXCEPT ![l] = IF n = 1 THEN [@ EXCEPT !.attrA = TRUE] ELSE [@ EXCEPT !.attrB = TRUE]]
         closes == {r.out[i].link : i \in {j \in 1..Len(r.out) : r.out[j].k = "CloseLink"}}
         l3 == [x \in DOMAIN l2 |-> IF x \in closes THEN [l2[x] EXCEPT !.closed = TRUE] ELSE l2[x]]
         dups == {x \in DOMAIN l2 : l2[x].attrA /\ l2[x].attrB}
     IN /\ core' = [core EXCEPT ![n] = r.s]
        /\ links' = l3
        /\ obs' = [obs EXCEPT
             !.dupSeen = obs.dupSeen \/ Cardinality({x \in DOMAIN l2 : AttrAt(x, n) \/ x = l}) >= 2,
             !.sameDialler = obs.sameDialler \/ (\E x, y \in DOMAIN l2 : x /= y /\ l2[x].dialler = l2[y].dialler
                                                   /\ l2[x].up /\ l2[y].up),
             !.bothClosedDup = obs.bothClosedDup \/
                (Cardinality(dups) >= 2 /\ \A x \in dups : l3[x].closed)]
  /\ UNCHANGED <<t, nextLink>>
\* the far end learns a close (each end, once)
EnvClosed == \E l \in DOMAIN links, n \in Nodes :
  /\ links[l].closed /\ (l \in core[n].kept \/ l \in core[n].raw)
  /\ core' = [core EXCEPT ![n] = StepNode(core[n], n, [k |-> "LinkClosed", now |-> t, link |-> l]).s]
  /\ UNCHANGED <<t, nextLink, links, obs>>
EnvAnnounce == \E n \in Nodes :
  /\ core[n].nextTry > t
  /\ LET r == StepNode(core[n], n, [k |-> "Announce", now |-> t]) IN
     /\ core' = [core EXCEPT ![n] = r.s]
     /\ obs' = [obs EXCEPT !.announced = TRUE, !.bypassed = obs.bypassed \/ r.s.nextTry < core[n].nextTry]
  /\ UNCHANGED <<t, nextLink, links>>

Next == EnvTick \/ EnvDialResult \/ EnvAttributed \/ EnvClosed \/ EnvAnnounce
Spec == Init /\ [][Next]_vars

Quiet == /\ \A l \in DOMAIN links : links[l].closed \/ (links[l].attrA /\ links[l].attrB)
         /\ \A n \in Nodes : \A l \in core[n].kept \cup core[n].raw : Live(l)
TypeOK == t <= H
\* both ends keep the same link (once nothing is in flight)
BothEndsKeepTheSameLink == (Quiet /\ core[1].kept /= {} /\ core[2].kept /= {}) => core[1].kept = core[2].kept
\* the duplicate rule never closes both duplicates (each end one)
NoMutualDuplicateClose == ~obs.bothClosedDup
ReachDuplicate          == ~obs.dupSeen
ReachSameDialler        == ~obs.sameDialler
\* no dial while this node's own raw link to the peer is up and unattributed
NoDialWithRawLink == ~obs.rawDial
\* an announce never skips a pending delay
BackoffNotBypassed == ~obs.bypassed
ReachAnnounce      == ~obs.announced
\* at most one link per peer is kept at each end, always
AtMostOneLinkPerPeer == \A n \in Nodes : Cardinality(core[n].kept) <= 1
=============================================================================
