# FSD — Classical signatures in edge 47, and how each stands under the composite

**Status:** normative for edge 47. The MLS door rules in section 3 gate the 47 roll. Section 8 is the
script for moving every room to a composite leaf within 15 days after the roll; it is a draft until
CC signs off on it and on the stance in section 9.

**Sources, in order of authority:** the CIRIS Constitution (CC 5.1, the MLS rows, the leaf vouch and
its term); CC rulings U1 (all cryptography runs under the suites in force), P1 (every classical-only
signature is under the composite before the roll, and every other post-quantum transition is planned
before the roll) and M1 (the ruling this document implements for MLS, 2026-12-05); Verify's
`edition2/leaf_vouch.rs`; persist's `ask/produce/mls.rs`.

**The one sentence this document makes structural:** in edge 47 no classical-only signature decides
anything by itself. Each one is either evidence inside a statement the composite signs, or it
authenticates a live frame that counts for nothing until a composite-signed statement covers it.

The composite is ML-DSA-65 with Ed25519: a 3,373-byte signature and a 1,984-byte public key.

---

## 1. Why the MLS leaf stays Ed25519 at the roll

Every room group is pinned to suite `0x004D` (`src/rooms/mls/mod.rs`, `CIPHERSUITE_ID`). The suite
fixes the leaf signature scheme, and that scheme is Ed25519. Key agreement under the suite is X-Wing,
so confidentiality is already post-quantum. The leaf signature is authentication only: forging one
needs a quantum computer at the time of the attack, not later.

A composite leaf is not available in the pinned MLS library. It needs a new suite and scheme in
`openmls_traits`, composite arms in the libcrux provider fork, a signer other than
`openmls_basic_credential`, and a wider leaf key in Verify's leaf vouch (32 bytes today). It also
grows every leaf by about 5.3 KB, which matters for the Welcome (section 6.2).

M1 rules that P1 does not require the leaf scheme itself to be composite. It requires that the leaf
signature never stands alone. CC 5.1 already puts every KeyPackage, Commit and Welcome inside an
authored row whose `message` member is the whole serialized MLS message, and the row is signed by
the member's device key under the composite. The Ed25519 signature is then evidence inside a
composite-signed statement. That is true only if the door ties the two together. Section 3 is that
tie.

## 2. Vocabulary

| Term | Meaning |
|---|---|
| **Row** | One of the four `mls:*:v1` statements: `key_package`, `commit`, `welcome`, `leaf_vouch`. |
| **Row signer** | The member identity (`iss`) whose key the row's composite signature verified under. Admission proves the signing key is a key of that identity; it does not prove which of the identity's keys it is. Taken from where the row was verified, never from a claimed field. |
| **`message`** | The row member that holds the whole serialized MLS message. |
| **MLS sender** | The leaf that signed the MLS message inside `message`: a Commit's committer, a KeyPackage's leaf, a Welcome's GroupInfo signer. |
| **Vouch** | `mls:leaf_vouch`: a composite-signed statement by a member that ties one 32-byte leaf key to that member, for one room, for a term. |
| **In force** | A vouch is in force at instant `t` where `valid_from <= t < valid_until`. The term is at most 30 days (`leaf_vouch_max_secs`). |
| **Door** | Edge's check of a staged MLS message before it changes any group state (`door_check_staged` and the join path in `src/rooms/mls/group.rs`). |

## 3. The door rules (normative, gate the roll)

**The group a room runs (CC M4).** A room's `group:roster` version carries
`mls = { gen: uint, suite: uint }`. The roll states `gen` 0 and `suite` 77 (0x004D). Group ids are
derived from the generation, for every generation:

- chat group: `["CEG-mls-group/3", room, gen]`
- call group: `["CEG-mls-call-group/3", room, call, gen]`

A successor group is the next `gen`. It is created fresh: it is not linked to the earlier group by
an MLS ReInit or a resumption secret, and the room's roster version is what binds the two (CC M6.4).
The labels replace the `/2` forms, which carried no generation.

A message that fails any rule is refused before it changes group state. Each refusal has its own
telemetry token. Every rule fails closed: when the fact a rule needs is not available, the message is
refused, not held.

| # | Rule | Applies to | Refusal token |
|---|---|---|---|
| R1 | **Sender.** The MLS sender inside `message` is a leaf whose vouch is by the row signer. The comparison goes through the leaf's vouch, not through any id the row claims. | commit, key_package, welcome | `mls_commit_signer_mismatch`, `mls_key_package_signer_mismatch`, `mls_welcome_signer_mismatch` |
| R2 | **Group id and suite.** An `mls:commit` row states `mls = { gen, suite }` always (CC M5′; admission refuses a row without it, and it must equal the `mls` of the roster version the row's `refs.head` names). The group id inside `message` equals the id derived from the room and the row's `gen` (with the call, for a call group), and the suite of `message` equals the row's `suite`. The row's 32-byte `group` member is removed. A call group's Commit row carries `call`, the 32 bytes the host mints as the call's id (CC 2.6.1.11), present exactly on a call group's Commit; absent means the room's chat group. | commit, welcome | `mls_row_group_mismatch`, `mls_row_suite_mismatch` |
| R3 | **Tree source.** The member tree a node checks is derived from the row's own `message`, or is the blob the Welcome's cited Commit names by digest. It is never supplied beside the row. Which of the two is a property of the suite (CC M7): in a first-suite group the tree rides the Welcome; in a second-suite group the tree extension is off and the tree is the blob. | commit, welcome | `mls_tree_not_from_row` |
| R4 | **Every leaf.** The vouch check runs on every LeafNode a Commit carries: the committer's new leaf and each leaf it adds or updates. A leaf is refused when its vouch is absent, ended, for another room, for another leaf key, or under a key that is not the member's. A lapsed leaf's signature is accepted on exactly an Update that replaces it. | commit | `mls_leaf_unvouched` |
| R5 | **Welcome.** The Welcome's row signer is the committer of the Commit the row cites under `cites`; that Commit stands; and the joiner refuses a GroupInfo whose signer leaf is not that committer's vouched leaf. The row is placed at `self` with the joiner named, so only the joiner and the committer's own nodes hold it; a Welcome offered to any other node is refused before the door. A refused Welcome leaves no group held. | welcome | `mls_welcome_not_by_committer` |
| R7 | **Vouch suite.** A vouch counts for a leaf only where its `suite` equals the suite the group's roster head states. A call group's suite is the room head's suite, read at the call's head. A vouch whose leaf key width does not match its suite is refused. | commit, key_package, welcome | `leaf_vouch_presentation_invalid` (width); `mls_vouch_suite_mismatch` |
| R8 | **Joiner seated.** A Welcome counts only where its joiner is seated at the head its cited Commit names. | welcome | `mls_welcome_joiner_not_seated` |
| R9 | **Disjoint keys.** A leaf's signature key is a separate key the device's MLS library generates and holds. A leaf key equal to its vouch's signer key is refused: a leaf key is never a device key, a roster key or a room key, and a statement's key is never a leaf key (CC M8′.2). | commit, key_package, welcome | `mls_leaf_key_is_statement_key` |
| R10 | **KeyPackage suite.** An `mls:key_package` row states `suite` (77 or 61517) always (CC M9; admission refuses a row without it). The suite inside the KeyPackage's `message` equals the row's `suite`, and the vouch for its leaf states the same suite. A Commit spends only a KeyPackage whose `suite` equals the Commit's `mls.suite`, so a reader that reads no MLS byte counts a spend the same way a member does. | key_package, commit | `mls_row_suite_mismatch`, `mls_vouch_suite_mismatch`; `mls_key_package_suite_mismatch` (a Commit spending one of another suite) |
| R6 | **Nothing outside a row.** No MLS handshake message, proposal or Welcome is applied unless it is the `message` of a row. A standalone or external proposal that arrives outside a Commit's row is refused. Edge sends no MLS application messages: chat is statements, and live media is section 5. | all | `mls_message_outside_row` |

The token names are those of the implementing commit; `docs/TELEMETRY_TOKENS.md` is the list of
record.

**The door is the only place.** Persist reads no MLS byte, and neither persist nor the Kernel
compares a row's signer with anything inside `message`. Admission pins a row to an identity: the
signing key must be a key of `iss`. The Kernel checks one signer against a member's keys, the
vouch's: its signer must be one of the member's own keys, not a node key and not revoked. So the
chain R1 closes is: MLS sender leaf key, to the vouch for that leaf key, to the party the vouch's
signer speaks for, to the party the row's signer speaks for. Only edge's door, which reads the MLS
bytes, can make the first step.

**The result of the reads.** `party_at` answers `Person(p)` or `Unresolved(k)`. A key on no roster
(an agent key, a room key) reads as `Person` of itself. `Unresolved` means the key speaks for no
party: two selves hold it, or it was revoked in the row's past. `mls_leaf_vouches` answers every
vouch this node holds for the leaf key, each `Live`, `Lapsed` (ended by its term alone) or
`NotLive`. An MLS row names no vouch, so the read follows the Kernel's reading for a Commit: seats
and key revocations are read in the row's concluded past, vouches and their withdrawals are read as
held, and liveness is at the row's own asserted time. A vouch this node does not yet hold is not
returned, so a refusal for want of a vouch is re-run when a vouch for that leaf arrives.

- R1 passes when, for any one `Live` vouch of the sender's leaf key, the party of the row's signer
  at the row and the party of the vouch's signer at the vouch are the same `Person`.
- `Unresolved` on either side is a refusal, the identical key included. The vouch check does not stand in for it.
- A `Lapsed` vouch passes R1 only for an Update that replaces that leaf (R4).
- A row not yet held makes the message wait: it is not applied and not refused.
- No vouch, or only `NotLive` ones, is a refusal.
- In a private room the reading of a room key is believed and not yet witnessed by persist. Until
  that witness passes, R1 in a private room is unverified.

**One comparison, by person.** R1 is one function that all three sites call. It takes the verified
row signer and the MLS sender's leaf key, finds the vouch for that leaf key in that room, and answers
whether the vouch is in force and whether the two signers speak for the same party:

- The party the row's signer speaks for is read **at the row**. The party the vouch's signer speaks
  for is read **at the vouch**. Neither is read at the head: after an eviction a head read drops the
  evicted key, and the check would then fail open or lock a member out.
- It is not a comparison of key ids or of `iss` strings. A second device of one person may carry
  that person's Commit; it is that person's composite signature either way.
- An agent key or a room key is its own party. In a private room the party is the room key, so the
  row's signer and the vouch's signer are the same room key.

R4's "a key that is not the member's" is the same reading: the vouch's signer speaks for the member
whose leaf it is.

**Commits stay private.** A Commit is an MLS PrivateMessage, so only a member can read its sender.
The door check is therefore made by members. M1 rules that sufficient. A relay, or the store at
admission, concludes nothing from an `mls:*` row beyond its composite signer and its place. A member
that carries another member's Commit in its own row is refused by R1 at every member's door, and has
signed the attempt under its own composite key. Edge does not move to PublicMessage: that would show
membership changes to non-members.

### 3.1 What a forger holds after these rules

An attacker who can forge an Ed25519 leaf signature and holds no composite device key:

| Attempt | Stopped by |
|---|---|
| Place a Commit, KeyPackage or Welcome | The row needs a composite signature. |
| Have an honest member's row carry a forged message | R1: the forged sender's vouch is not by that row's signer. |
| Put a forged leaf into another member's Commit path | R4: the leaf has no vouch by its claimed member. |
| Forge the GroupInfo inside a Welcome | R5, with the Welcome row's composite signature over the bytes. |
| Send a bare proposal or message | R6. |

An attacker who also holds a member's composite device key is that member. That case is outside this
document.

### 3.2 Witnesses

Each rule has a refusing test, shown failing before the rule is added and passing after. The R1
witness for each message: a row validly composite-signed by member B whose `message` has member A as
its MLS sender is refused. The honest paths stay green, including the re-add of a member and the
replacement of a stranded group by a Welcome.

## 4. Every classical-only signature in edge 47

| Signature | Key | Standing under the composite | Position at the roll |
|---|---|---|---|
| MLS leaf signatures (LeafNode, KeyPackage, Commit content, GroupInfo) | Ed25519 leaf key, fresh per leaf | Inside a composite-signed row; leaf key tied to the member by a composite-signed vouch | Section 3. Gates the roll. |
| Media chunk trailer | Ed25519, fresh per stream and room-key epoch | The key is named in a composite-signed stream key binding; the chunks are not covered | Section 5. |
| Backlog stamp | The same per-stream chunk key | As the trailer | Section 5. |
| Reticulum announce and link proof | The node's Reticulum Ed25519 identity (transport library) | A composite-signed route row carries the node's Reticulum keys, its destination hash and its transit X-Wing key. The link handshake attributes the peer by X-Wing decapsulation against that row, not by the classical signature. | The classical signature admits a link, and no identity is taken from it. Unchanged. |
| Request and join proof | The host's signer (`RequestSigner`, checked by the host's `ProofVerifier`) | The algorithm is the host's choice; edge hands over the preimage and carries the bytes | A gap in CC's transition table until the host's function is named (section 6.3). |

Key ids that derive from classical keys only: the Reticulum identity and destination hashes, the leaf
key in a vouch, and the chunk key in a binding. Identity references use the full composite
thumbprint.

## 5. Live media: the chunk trailer

A composite signature cannot ride a chunk: it is larger than the 401-byte chunk. The trailer is
72 bytes, a source timestamp and an Ed25519 signature by a key that lives for one stream and one
room-key epoch, at most 2^24 chunks. Receivers and member relays check it before forwarding and
before opening the inner seal. The inner seal authenticates the room and not the sender, so the
trailer is the only thing that names the sender of a chunk.

**Ruled (CC M3, for CC 5.3.3.5):** "A call media chunk is accepted while live on its Ed25519
trailer, under an ephemeral key that a composite-signed binding names. A chunk is no evidence, is not
kept and enters no statement until a composite-signed `stream:head` covers it. A recording, or any
row built from chunks, takes only chunks a head covers." The backlog stamp, signed by the same chunk
key, is under the same rule.

**Edge's obligation under that position:** nothing in edge reads a chunk as evidence
before a head covers it, and no kept stream takes a chunk that no head has covered.

**47 already behaves this way, because call media is never evidence and never kept:**

- After the trailer check a chunk is forwarded to relays, fed to local meters, handed to the host
  for playout, or counted in unsigned stats. Nothing else consumes it.
- Nothing writes a call chunk to the store. No call row, attendance row or relay receipt is built
  from chunks.
- 47 has no recording or keep path for call media, and produces no head over call chunks. The only
  stream key binding built in production is the best-effort profile, which has no head.
- The only kept chunk stream in 47 is a chunked file, and its head is composite-signed before the
  manifest or any chunk is stored.

Two things would break this and need a head first: a recording or keep path for call media, and any
statement built from chunks. Either is a change to this document before it is a change to code.
What a host does with the frames it pulls for playout is the host's to state.

No change to the trailer is built for the roll.

## 6. Owed designs (planned, not built)

### 6.1 Changing a room's suite

An MLS group cannot change suite in place. The move to a composite leaf is a successor group under a
new suite: each member places KeyPackages and a vouch under the new suite, one member creates the
group, and every member receives a Welcome. The room, its membership and its history live in
statements, not in the MLS group, and are unaffected. Edge already replaces a stranded group by a
Welcome; this is the same move with a suite change.

Two things are missing, and CC owns both:

1. A counted statement of the room that names its successor group and suite.
2. The downgrade rule: a Commit of the old group that has that statement in its past is refused.

Until both are modelled, CC's transition table marks MLS suite change as a gap.

### 6.2 The Welcome and the leaf bound

A first-suite Welcome carries the whole ratchet tree, and a statement is capped at 1 MiB. By estimate
(not yet measured) that fits about 136 leaves.

A second-suite group does not carry the tree in the Welcome (CC M7). The committer places the exact
serialized tree of the group after the Commit as a blob, chunked where it exceeds the inline size.
The Commit's row names it in `evidence_refs`, and the blob's audience is the Commit row's. Every
Welcome of that Commit joins with that tree. The library refuses a tree whose hash is not the tree
hash inside the signed GroupInfo, so a wrong tree cannot be substituted. A Welcome therefore no
longer bounds a second-suite group's size, and the roll's release needs no blob change for this.

CC's text states no leaf bound; it is an open ledger row. The bound of 130 leaves used in edge's
planning is in no normative text and no source. Edge refuses nothing by leaf count; an oversized
first-suite Welcome is refused by the statement cap.

### 6.3 The request and join proof

Edge fixes no algorithm. The host implements two hooks: `RequestSigner::sign(preimage)` and
`ProofVerifier::verify(key_record, preimage, proof)`. Edge hands them `join_proof_preimage`: the
label `CEG-join-proof/1`, the request id, the kind, the recipient's key id, the SHA-256 of the
payload and the handshake transcript. The label is edge's proposal.

The server's 47 branch implements both under the composite: it signs with the engine's composite
signer, and verifies a self-signed key record and then both halves of the composite signature. So
with that host the proof is not classical-only. What is owed is the text: CC states that the proof
is under the suites in force, so that no host may choose a classical-only one.

## 7. What the roll must carry so the move needs no second flag day

The move to a composite leaf ships as a later 47 release. A node still on the roll's release must
fail safe when it meets the new suite, and must not be able to hold a room back.

| # | Requirement on the roll's release | Why |
|---|---|---|
| A1 | R1 to R10 (section 3). | Until the move, they are what puts the leaf under the composite. |
| A2 | The suite is read from the row, never assumed. A KeyPackage, vouch or Welcome under a suite the node does not run is refused with `mls_suite_not_run`, and the refusal changes no state of any group the node holds. | An old node that meets a new-suite row loses nothing and learns it must update. |
| A3 | When the room's counted roster head states a group or suite other than the one a node holds, the node reports it to the host (`mls_room_moved_suite`) and keeps its old group read-only: it opens what it holds and sends nothing. The trigger is the roster head, never a Welcome: a Welcome under a suite the node cannot run is unverifiable to it and falls under A2. | The member sees why the room went quiet and can still open the record. A Welcome as trigger would let anyone who can place a row the node cannot check silence the room for old nodes. |
| A4 | Two dates. The **target** for the move is 15 days after the roll. The **stop**, `S`, is 30 days after the roll, and is fixed in the roll's own release: edge takes it from Verify's `classical_leaf_stop_ms(roll_ms)` and passes it to Verify's leaf door, never from a constant of its own. From the roll's release a node issues no 0x004D vouch whose `valid_until` is after `S`, and Verify's door refuses one (`leaf_vouch_suite_retired`). | The stop must be in the roll's release, or a node that never updates keeps issuing vouches past it. Thirty days leaves the move's release 15 days of slip before any room is affected. **If the move's release is later than that, 0x004D rooms go read-only at `S` until it ships.** |
| A5 | The two reads R1 needs exist at the pinned persist: the party a signer speaks for at a row (`Engine::party_at`), and the live vouches for a room and leaf key read at a row (`Engine::mls_leaf_vouches`). Neither is public at 62.0.4; persist adds both on 62.0.5, with no schema change. The roll takes 62.0.5. | R1 cannot be built without them. |
| A6 | The room's roster head states the room's group and suite: `mls = { gen, suite }`, with `gen` 0 and `suite` 77 at the roll, and group ids derived from `gen` (section 3). A Commit stands only where its group and suite equal what its `refs.head` states; a head that states no group carries no standing Commit. **A wire addition before the roll, confirmed by the project owner.** | It is what decides "no second flag day". If heads at the roll state neither, every room must re-head when the move ships. |
| A7 | Edge reads a key grant's `wrap_algorithm` on every install path. It refuses the classical version 1 string (X25519 only) and refuses a value it does not know. | Without it a classical-only wrap is still readable, and section 9 claim 2 does not hold. |

## 8. The move to a composite leaf (script; draft until CC signs off)

`T` is the day the roll is tagged. The move's target is `T + 15 days`; every exit check below is
due by then. The stop is `S = T + 30 days` (A4). Each step has one owner
and one exit check; a step is done when its check passes, not when its code merges.

### 8.0 The second suite (CC M6)

| | First suite | Second suite |
|---|---|---|
| MLS ciphersuite | 0x004D (77) | **0xF04D (61517)**, in RFC 9420's private-use range |
| Leaf signature scheme | Ed25519, 0x0807 | **0xFE4D**, in the TLS SignatureScheme private-use range: the composite of CC 2.6.1.7, ML-DSA-65 with Ed25519, public key 1,984 bytes, signature 3,373 bytes |
| KEM, AEAD, hash | X-Wing, ChaCha20-Poly1305, SHA-256 | the same |

No public number exists for this composite in the MLS or TLS registries (checked 2026-12-04), so
both are private to this network. The roster member `suite` takes 77 or 61517 and no other value.
The first suite is refused once the second is in a roster version's past.

Inside MLS the composite signs the MLS `SignContent` bytes as its message, with the context
`CEG-mls-sign/1` (the 14 ASCII bytes, length byte 0x0e) in the composite's own context field (CC M8′,
which supersedes M8's empty context). A statement's signature keeps the empty context. So a leaf
signature and a statement signature differ in the composite's signed prefix whatever key signed them,
and the separation does not rest on any parser telling the two signed forms apart. A context cannot
be added once rooms have moved, which is why it is set before the first one does. R9 stays as a
second, independent separation. The first suite is unchanged: plain Ed25519 has no context.

Verify's composite is byte for byte the published standard's (RFC 10073,
id-MLDSA65-Ed25519-SHA512: the same prefix, label, ordering and pre-hash), and Verify replays the
RFC's known answer. P4's known-answer tests use the RFC's.

### 8.1 Before any room moves

| Step | Owner | What | Exit check |
|---|---|---|---|
| P0 | edge | Send CC what it needs for P1: the suite and scheme numbers that upstream and the drafts already have; whether the MLS library can join from a tree delivered apart from the Welcome; and the measured size of a KeyPackage, an add-one Commit and a Welcome at 8, 32 and 130 leaves. | CC has all three. |
| P1 | CC | Assign the new suite number and the composite leaf signature scheme number (done, section 8.0). State the successor head and the downgrade rule (Kernel's model), the refusal of 8.3, and the tree by digest (done, CC M7; section 6.2). R3 then reads "from the row's `message`, or from the blob the row names by digest". | The numbers and the texts are in a tagged CC. |
| P2 | Kernel | Model the successor statement and the downgrade rule. Correct the `mls:welcome` signer cell. | The model's refusing cases are in the Kernel's tests at a tag. |
| P3 | Verify | The leaf vouch carries a leaf key of the suite's width (32 bytes under 0x004D, 1,984 under the new suite) and the vouch's suite is one of the suites in force. | A vouch under each suite verifies; a vouch whose key width does not match its suite is refused. |
| P4 | edge (MLS library fork) | The new suite and scheme in the traits crate; composite key generation, sign and verify in the provider, over Verify's composite; a composite signer in edge. | Known-answer tests for the scheme; a group of three is created, added to, removed from and rejoined under the new suite. |
| P5 | persist | Admit the vouch under the new suite and the roster head's `mls` member for the second suite; serve the tree blob to the Commit row's audience. | Persist's tests for each at a tag. |
| P6 | edge | Section 8.2 for one room, and the hard stop of section 8.3. | The two-node and three-node witnesses of 8.2 and 8.3 pass in the gate. |
| P7 | server, clients | Release on the edge release that carries P6. | A node on that release reports both suites as run. |

P0 comes first, then P1. P2, P3 and P4 depend only on P1 and run together. P5 depends on P1, P2 and P3: the successor is the room's roster head carrying two new members, which persist takes
from CC's text. A second suite in the vouch is an API change in persist, with no stored-data migration. P6
depends on P4 and P5. P7 depends on P6.

### 8.2 Moving one room

Any member on the new release may start the move. Each step is a statement, so a move that stops
half way is visible and can be resumed by any member.

1. **Ready.** The mover reads which members hold a KeyPackage under the new suite and a vouch for
   its leaf. A node on the new release places both for every room it is in, beside its 0x004D ones.
2. **Create.** The mover creates the successor group under the new suite with every ready member,
   and places the Commit and one Welcome per member, as rows. The rules of section 3 apply to them unchanged.
3. **Name the successor.** The mover places the room's next roster head, `H2`, stating the next
   `gen` and the new suite (A6). A head may not state a group that an earlier head stated.
4. **Refuse the old.** For any reader that holds `H2`, an old-group Commit that is not in `H2`'s
   causal past does not stand. This is a standing rule read at each reader, not a refusal at the
   store: the store admits and keeps such a Commit whenever it arrives. A node that applied one
   before it held `H2` keeps the old group read-only from then on and derives no further key from it. A chain of Commits does not cross groups, and a new-group Commit may
   not spend an old-group KeyPackage. The old group is read-only (A3). The rule does not depend on
   the old-group committer citing the successor, so a member who stays behind cannot keep the old
   group alive by never citing it.
5. **Late members.** A member who was not ready is added to the successor group when it places a
   new-suite KeyPackage, by the same path that re-adds a member today. Until then it holds the old
   group read-only (A3).
6. **Check.** The room has moved when every current member is a leaf of the successor group. The
   host reads this as a count per room: members, and leaves of the successor.

Two members who start the move at once place two concurrent successor heads. Nothing picks one: no
Commit of either group stands until a head descends from both. The remedy is a third head, naming
one of the two groups. Edge waits and never chooses.

### 8.3 The hard stop

- From the roll's release (A4), a node issues no 0x004D vouch whose `valid_until` is after `S`, and
  **refuses** one at the leaf's door. Refusing matters: a node cannot rely on its peers having
  stopped issuing.
- From `S`, a node on the release that carries P6 creates no 0x004D group, and refuses a 0x004D Update, KeyPackage or
  Commit. So no Update revives a lapsed 0x004D leaf.
- A room that has not moved by then is read-only until a member on the new release moves it.
- A date fixed in a release is not how CC retires a suite in general (a suite is added or retired
  only by a later bundle). CC accepts the release rule for this one move and says so in its text.

### 8.4 Reading progress

Edge exposes two gauges and the server reads them: groups held by suite, and rooms whose successor
is named but not every member is a leaf of it. The move is complete for a node when the first reads
zero under 0x004D.

## 9. The stance CC is asked to sign off

1. **At the roll**, every classical-only signature in edge is either inside a composite-signed row
   and tied to it by the door (MLS, section 3), or authenticates a live frame that is never evidence
   and never kept (call media, section 5), or admits a transport link from which no identity is
   taken (section 4). The request proof is composite at the host.
2. **Confidentiality is post-quantum at the roll** in every place edge seals: X-Wing in MLS, in the
   per-link seal and in content keys. This holds once A7 is built: edge refuses the classical key
   grant wrap and any wrap it does not know. One gap is recorded and not closed by this document: the
   private-room body seal carries no version or algorithm member.
3. **The target is 15 days after the roll**: every room's leaf is composite, by the script of
   section 8. The stop is 30 days after the roll: no 0x004D vouch runs past it (A4), which makes the
   stop hard.
4. **After the move**, what remains classical-only is the call media trailer, the backlog stamp and the transport
   library's announce and link proof, each on the terms of item 1. Any recording of call media, or
   any statement built from chunks, needs a composite-signed head first.
5. **This script is for this one move.** Its hard stop is a date built into a release. A later
   change of suite waits for the suites in force to be read from the bundle.

### 9.1 CC's answer (2026-12-05, on this document at bb74e681)

| Claim | Answer |
|---|---|
| 1 | Yes, once R1 to R6 are built with the read of A5. |
| 2 | Holds once A7 is built. |
| 3 | The design: yes, as corrected in 8.2 and 8.3. The date: not signed until P4's known-answer test and a measured Welcome exist. It rests on a library change no one has built, on sizes that are estimates, and on rooms above about 80 members, which cannot move until the tree travels outside the Welcome. |
| 4 | Yes. |
| 5 | Yes, as reworded. |

## 10. State of the implementation

This section is updated by the commit that lands each item.

| Item | State |
|---|---|
| R1 to R6 in the door, with refusing tests | In progress on the MLS runtime branch. Each rule is first reported as already held or added. |
| R1 in a private room | Unverified until persist's room-key witness for `party_at` passes. |
| A2 and A3 (a suite the node does not run) | Not started. A3 waits on A6. |
| A4 (no 0x004D vouch past the stop, from the roll's release) | Not started. Verify is building the stop function and the door refusal. |
| R10 (the KeyPackage row states its suite) | Ruled (CC M9). Not started. Persist and the Kernel add the member to the row; edge adds the door check and the spend check. |
| A6 (the roster head states group and suite), R7, R8 | Ruled (CC M4). Not started. Group ids move from the `/2` labels to `/3` with a generation. |
| A7 (`wrap_algorithm` read and refused) | Not started. |
| A5 (the reads R1 needs) | Persist is adding both on 62.0.5. Edge builds the door against the seam and wires the pin when persist sends its head. |
| Section 8, step P4 (the second suite in the MLS library) | Runs in the openmls fork. Pushed to the fork as branch `ciris/suite-f04d`, untagged. As built there the provider signs with the empty context, which CC M8′ has since replaced: the provider must pass `CEG-mls-sign/1`, which needs a context parameter on Verify's composite sign and verify, and the lifecycle is rerun after it. The RFC 10073 Appendix E vector verifies through the provider with the empty context; a three-member group runs create, add, remove and rejoin; the cross-suite refusals fire at the sender. **Limit:** the fork's own test suite does not build (a dependency conflict in its workspace that predates this work), so the evidence that the first suite is unchanged is the harness's own first-suite group test, not the library's tests. Still owed for claim 3's date: the 130-member sizes and the second suite's, the same lifecycle with composite-signed vouches and the door rules on, and the context of M8′. |
| Section 8, the other steps | Not started. Draft until CC signs off. |
| Whether persist or the Kernel also compares a row's signer with the MLS sender | Answered by persist: neither does, for any of the three rows. The binding lives only in edge's door. |
| The Kernel's signer table gives `mls:welcome` the cell `self`, though a Welcome's subject is the joiner and its signer the committer | Not called by persist today. Raised with CC, since a literal reading would refuse every Welcome. |
| Whether anything in 47 reads a chunk before a head covers it, and whether a kept stream exists | Established: nothing does, and none exists for call media (section 5). |
| The host function behind the request and join proof | Established: the server signs and verifies it under the composite (section 6.3). |
