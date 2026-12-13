--------------------------- MODULE ScopeUnlinkable ---------------------------
(* H-R8 x H-R2 (47.0 hidden groups). A member reached at its derived scoped
   address by a one-hop broadcast puts the derived hash on the wire. What
   must hold: the hash is unlinkable to the room by anyone without the key,
   and it rotates with the key. An observer of link requests cannot tell two
   derived addresses of one room apart from two of different rooms.

   Symbolic: a derivation is a record of its inputs. The observer knows the
   public values (room group ids, node refs, minter devices, epoch numbers)
   and no key. What it sees of a hash on the wire, View(h):
     opaque    a pseudorandom value of a secret input: only "a fresh hash"
     computed  every input public: the observer recomputes it for each
               (room, node) it knows, and so names the room
     tagged    the hash carries a visible room-derived part
   Room keys are per writing device (the ruling): a room has several live
   keys, named (room, minter device, epoch); a node has one address per key.

   Variants (what the address derives from):
     "spec"      HKDF of the room key seed (secret) and the node ref, with the
                 key's name (room, minter, epoch) in the info
     "roomid"    the room group id and the node ref only (no key)
     "tagged"    spec, but a room tag (a hash of the group id) prefixed
     "norotate"  spec over a per-room secret that a new key does not change *)
EXTENDS Integers, FiniteSets

CONSTANTS Variant

Rooms   == {"R1", "R2"}
Nodes   == {"a", "b", "c"}
Minters == {"m1", "m2"}
Epochs  == {1, 2}

\* a derived address, as its inputs
Addr(room, minter, epoch, node) ==
  CASE Variant = "roomid"   -> [kind |-> "computed", room |-> room, node |-> node, key |-> "none"]
    [] Variant = "tagged"   -> [kind |-> "tagged", room |-> room, node |-> node, key |-> <<room, minter, epoch>>]
    [] Variant = "norotate" -> [kind |-> "opaque", room |-> room, node |-> node, key |-> <<room>>]
    [] OTHER                -> [kind |-> "opaque", room |-> room, node |-> node, key |-> <<room, minter, epoch>>]

\* what an observer without the key sees of one hash. An opaque hash is a fresh
\* value: the observer sees only its identity (equal inputs give equal hashes)
View(h) == CASE h.kind = "computed" -> [v |-> "room", room |-> h.room]
              [] h.kind = "tagged"  -> [v |-> "room", room |-> h.room]
              [] OTHER              -> [v |-> "fresh"]

\* two link requests observed: same room (a, b in R1) against different rooms (a in R1, c in R2)
SameRoom(m, e)  == <<Addr("R1", m, e, "a"), Addr("R1", m, e, "b")>>
OtherRoom(m, e) == <<Addr("R1", m, e, "a"), Addr("R2", m, e, "c")>>
\* the observer's view of a pair: each hash's view, and whether the two are equal
PairView(p) == <<View(p[1]), View(p[2]), p[1] = p[2]>>

\* unlinkable: for every key the views of the two worlds are the same
Unlinkable == \A m \in Minters, e \in Epochs : PairView(SameRoom(m, e)) = PairView(OtherRoom(m, e))
\* rotates with the key: a node's address under a newer key is a different hash
RotatesWithKey == \A r \in Rooms, m \in Minters, n \in Nodes : Addr(r, m, 1, n) /= Addr(r, m, 2, n)
\* per-device keys: one node's addresses under two minters' keys are not linkable to each other
DeviceKeysUnlinked == \A r \in Rooms, n \in Nodes, e \in Epochs : Addr(r, "m1", e, n) /= Addr(r, "m2", e, n)
\* non-vacuity: the two worlds do differ in what they derive from
ReachWorldsDiffer == \A m \in Minters, e \in Epochs : SameRoom(m, e) = OtherRoom(m, e)

VARIABLE x
Init == x = 0
Next == UNCHANGED x
Spec == Init /\ [][Next]_x
=============================================================================
