# FSD — Classical signatures in edge 47, and how each stands under the composite

**Status:** normative for edge 47. The MLS door rules in section 3 gate the 47 roll. Sections 5 and 6
record positions and owed designs; nothing in them is built for the roll.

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

A message that fails any rule is refused before it changes group state. Each refusal has its own
telemetry token. Every rule fails closed: when the fact a rule needs is not available, the message is
refused, not held.

| # | Rule | Applies to | Refusal token |
|---|---|---|---|
| R1 | **Sender.** The MLS sender inside `message` is a leaf whose vouch is by the row signer. The comparison goes through the leaf's vouch, not through any id the row claims. | commit, key_package, welcome | `mls_commit_signer_mismatch`, `mls_key_package_signer_mismatch`, `mls_welcome_signer_mismatch` |
| R2 | **Group id.** The row's `group` equals the group id inside `message`. | commit, welcome | `mls_row_group_mismatch` |
| R3 | **Tree source.** The member tree a node checks is derived from the row's own `message` (a Welcome's ratchet tree, a Commit's path). No path accepts a tree supplied beside the row. | commit, welcome | `mls_tree_not_from_row` |
| R4 | **Every leaf.** The vouch check runs on every LeafNode a Commit carries: the committer's new leaf and each leaf it adds or updates. A leaf is refused when its vouch is absent, ended, for another room, for another leaf key, or under a key that is not the member's. A lapsed leaf's signature is accepted on exactly an Update that replaces it. | commit | `mls_leaf_unvouched` |
| R5 | **Welcome.** The Welcome's row signer is the committer of the Commit the row cites under `cites`; that Commit stands; and the joiner refuses a GroupInfo whose signer leaf is not that committer's vouched leaf. The row is placed at `self` with the joiner named, so only the joiner and the committer's own nodes hold it; a Welcome offered to any other node is refused before the door. A refused Welcome leaves no group held. | welcome | `mls_welcome_not_by_committer` |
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

**Position (CC's proposal, put to the project owner; not yet ruled):** a chunk is accepted live on
its Ed25519 trailer, and counts for nothing until a composite-signed stream head covers it: it is
not evidence, it is not exported, and it is not a kept record.

**Edge's obligation under that position**, once ruled: nothing in edge reads a chunk as evidence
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

A Welcome carries the whole ratchet tree, and a statement is capped at 1 MiB. By estimate (not
measured) that fits about 136 leaves with today's leaf and about 80 with a composite leaf. A
composite leaf is workable only with one of: the tree carried outside the Welcome and named by
digest, or a stated lower leaf bound.

The bound of 130 leaves used in edge's planning is in no normative text and no source. CC is opening
a ledger row for a leaf bound. Until it is ruled, edge refuses nothing by leaf count; an oversized
Welcome is refused by the statement cap.

### 6.3 The request and join proof

Edge fixes no algorithm. The host implements two hooks: `RequestSigner::sign(preimage)` and
`ProofVerifier::verify(key_record, preimage, proof)`. Edge hands them `join_proof_preimage`: the
label `CEG-join-proof/1`, the request id, the kind, the recipient's key id, the SHA-256 of the
payload and the handshake transcript. The label is edge's proposal.

The server's 47 branch implements both under the composite: it signs with the engine's composite
signer, and verifies a self-signed key record and then both halves of the composite signature. So
with that host the proof is not classical-only. What is owed is the text: CC states that the proof
is under the suites in force, so that no host may choose a classical-only one.

## 7. State of the implementation

This section is updated by the commit that lands each item.

| Item | State |
|---|---|
| R1 to R6 in the door, with refusing tests | In progress on the MLS runtime branch. Each rule is first reported as already held or added. |
| Whether persist or the Kernel also compares a row's signer with the MLS sender | Answered by persist: neither does, for any of the three rows. The binding lives only in edge's door. |
| The Kernel's signer table gives `mls:welcome` the cell `self`, though a Welcome's subject is the joiner and its signer the committer | Not called by persist today. Raised with CC, since a literal reading would refuse every Welcome. |
| Whether anything in 47 reads a chunk before a head covers it, and whether a kept stream exists | Established: nothing does, and none exists for call media (section 5). |
| The host function behind the request and join proof | Established: the server signs and verifies it under the composite (section 6.3). |
