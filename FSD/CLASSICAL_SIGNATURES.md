# FSD — Classical signatures in edge 47, and how each stands under the composite

**Status:** normative for edge 47. The MLS door rules in section 3 gate the 47 roll. Section 8 is the
script for moving every room to a composite leaf within 15 days after the roll; it is a draft until
CC signs off on it and on the stance in section 9.

**Sources, in order of authority:** the CIRIS Constitution (CC 5.1, the MLS rows, the leaf vouch and
its term); CC rulings U1 (all cryptography runs under the suites in force), P1 (every classical-only
signature is under the composite before the roll, and every other post-quantum transition is planned
before the roll) and M1 (the ruling this document implements for MLS, 2026-12-05); Verify's
`edition2/leaf_vouch.rs`; persist's `ask/produce/mls.rs`.

The rulings cited here by id (M1 to M10) are merged into CC at the tag v1.0-rc23-pre13 (commit
835509a2). M11″, M12 and M13 are merged at the tag v1.0-rc23-pre14 (commit 4007c95d). The rule for which
Welcome gives a device a start, the join row and asking to be added again (CC 5.1, "A reader's start" and
"Asking to be added again") are at the tag v1.0-rc23-pre16 (commit c0e88fe4; pre15 with two sentences of CC 5.1 corrected), the text the roll is on with
Kernel 0.6.22. Where this document and that text differ, the text governs.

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
| **Vouch** | `mls:leaf_vouch`: a composite-signed statement by a member that ties a leaf key to that member for a term. It covers 1, 8 or 32 rooms, one blinded entry each, and each room sees only its own entry. The leaf key is 32 bytes under the first suite and 1,984 bytes under the second (CC 5.1). |
| **In force** | A vouch is in force at instant `t` where `valid_from <= t < valid_until`. The term is at most 30 days (`leaf_vouch_max_secs`). |
| **Door** | Edge's check of a staged MLS message before it changes any group state (`door_check_staged` and the join path in `src/rooms/mls/group.rs`). |

## 3. The door rules (normative, gate the roll)

**The group a room runs (CC M4).** A room's `group:roster` version carries
`mls = { gen: uint, suite: uint }`. The roll states `gen` 0 and `suite` 77 (0x004D). Group ids are
derived from the generation, for every generation. Each id is SHA-256 over the deterministic encoding
of its array (CC 2.6.1.11):

- chat group: `["CEG-mls-group/3", room, gen]`
- call group: `["CEG-mls-call-group/3", room, call, gen]`

A group whose id is neither is a group of no room (CC 2.6.1.11).

A successor group is a higher `gen`. It is created fresh: it is not linked to the earlier group by
an MLS ReInit or a resumption secret, and the room's roster version is what binds the two (CC M6.4).
The labels replace the `/2` forms, which carried no generation. A roster version under a suite other
than 77 or 61517 is refused (CC 5.1).

A message that fails a rule in the table is refused before it changes group state. Each refusal has
its own telemetry token. Three outcomes in CC 5.1 are not refusals, and edge does not turn them into
refusals:

- **Does not stand.** A Commit that fails a standing rule (its `mls` against its head's, the suite of
  a KeyPackage it spends, a removal it does not realise, an earlier group's Commit outside a later
  head's past) stays admitted. Every reader, member or not, reads it as not standing: a member's node
  does not apply it, and its KeyPackages are not spent. This is the Kernel's reading.
- **Waits.** A row the check reads that is not yet held (the cited Commit, the head) makes the
  message wait. Two roster versions that descend from one version and differ in `gen` or `suite`
  wait: no Commit on either stands until a version descends from both. A vouch that is not held is
  not a wait: the leaf is refused `leaf_vouch_absent`, and the check is re-run when a vouch arrives.
- **Concludes nothing.** A Welcome that does not open at its joiner concludes nothing there,
  `mls_welcome_unopened`, and the row stays valid for every holder.

| # | Rule | Applies to | Outcome and token |
|---|---|---|---|
| R1 | **Sender.** The MLS sender inside `message` is a leaf whose vouch is by the party the row's signer speaks for (CC 5.1). The comparison goes through the leaf's vouch, not through any id the row claims. | commit, key_package, welcome | Refused: `mls_commit_signer_mismatch`, `mls_key_package_signer_mismatch`, `mls_welcome_signer_mismatch` (edge's tokens) |
| R2 | **Group id and suite.** An `mls:commit` row states `mls = { gen, suite }` always (CC M5′; admission refuses a row without it). The group id inside `message` equals the id derived from the room and the row's `gen` (with the call, for a call group), and the suite of `message` equals the row's `suite`. An `mls:welcome` row has no `mls` and no `call`: its group is read from the Commit it cites, and the Welcome's group id and suite are checked against that Commit's `mls` and `call` (CC 5.1, CC 5.4.4). The row's 32-byte `group` member is removed. A call group's Commit row carries `call`, the 32 bytes the host mints as the call's id (CC 2.6.1.11), present exactly on a call group's Commit; absent means the room's chat group. A Commit whose `mls` does not equal the `mls` of the roster version its `refs.head` names, or whose head states no `mls`, does not stand (CC 5.1): it is not refused at the door. | commit, welcome | Refused: `mls_row_group_mismatch`, `mls_row_suite_mismatch` (edge's tokens). The `mls` against the head's: does not stand |
| R3 | **Tree source.** The member tree a node checks is derived from the row's own `message`, or is the blob the Welcome's cited Commit names by digest. It is never supplied beside the row. Which of the two is a property of the suite (CC M7): in a first-suite group the tree rides the Welcome; in a second-suite group the tree extension is off (CC 5.1, *The member tree of a group*: "In a group of 0xF04D it does not") and the tree is the blob. A second-suite Commit MAY name the blob in `evidence_refs`, which then holds exactly its digest. A second entry, or any entry on a first-suite Commit, is refused at admission. A second-suite Welcome counts only where the Commit it cites names a tree blob. A chunked tree blob is named by its manifest's digest (CC 5.1). | commit, welcome | Refused: `mls_tree_not_from_row` (edge's token). A second-suite Welcome whose Commit names no tree: does not count |
| R4 | **Every leaf.** The vouch check runs on every Add, Update and Commit path, on every LeafNode a Commit carries: the committer's new leaf and each leaf it adds or updates. A leaf is refused when its vouch is absent, ended, for another room, for another leaf key, or under a key that is not the member's. A vouch's term is half-open, `valid_from <= t < valid_until`, and a vouch presented before its `valid_from` is absent. A lapsed leaf's signature is accepted on exactly an Update that replaces it, under a vouch that is in force. A renewal's vouch names a fresh leaf key, installed by that Update: the old leaf key signs it, and the new LeafNode carries the new key (CC 5.1). | commit | Refused, in CC 5.1's order: `leaf_vouch_presentation_invalid`, then `leaf_vouch_absent`, `leaf_vouch_ended`, `leaf_vouch_other_room`, `leaf_vouch_other_leaf`, `leaf_vouch_not_by_member` |
| R5 | **Welcome.** The Welcome's row signer is the committer of the Commit the row cites under `cites`; the joiner reads that Commit against the one tree the Welcome gives it (CC M13, below); and the joiner refuses a GroupInfo whose signer leaf is not that committer's vouched leaf. The row cites exactly one Commit and no head; a row that cites none or more than one is malformed, `edition2_payload_invalid`. Its `message` is the Welcome sealed by HPKE to the joiner's static X-Wing key, as `[enc, ct]` with `enc` 1,120 bytes; the HPKE `info` is `["CEG-mls-welcome/2", group_id, joiner]` and the `aad` is the row id of the cited Commit (CC 5.4.4). A Welcome that does not open under them concludes nothing at the joiner, `mls_welcome_unopened`, and the row stays valid for every holder. The row is placed at `self` with the joiner named, so only the joiner and the committer's own nodes hold it; a Welcome offered to any other node is refused before the door (edge's rule; CC states the placement, not this refusal). A refused Welcome leaves no group held. | welcome | Refused: `mls_welcome_not_by_committer` (edge's token). Not opened: `mls_welcome_unopened`, concludes nothing |
| R7 | **Vouch suite.** A vouch counts for a leaf only where its `suite` equals the suite the group's roster version states. A call group's suite is the room's: the suite of the room's roster version that the call group's Commit names in `refs.head` (CC 5.1). A vouch whose leaf key width does not match its suite is refused. | commit, key_package, welcome | Refused: `leaf_vouch_presentation_invalid` (width); `mls_vouch_suite_mismatch` (edge's token) |
| R8 | **Joiner seated.** A Welcome counts only where its joiner is seated at the head its cited Commit names. | welcome | `mls_welcome_joiner_not_seated` (edge's token) |
| R9 | **Disjoint keys.** A leaf's signature key is a separate key the device's MLS library generates and holds. Under the first suite a leaf key equal to the Ed25519 half of its vouch signer's key is refused; under the second suite, one equal to that signer's key (CC 5.1). A leaf key is never a device key, a roster key or a room key, and a statement's key is never a leaf key (CC M8′.2). A node key is never a leaf and never vouches for one (CC 5.1). The comparison is made inside Verify's leaf door, which takes the key the vouch row verified under; edge makes no comparison of its own and passes the key it verified with, never one read from the row. | commit, key_package, welcome | Refused: `leaf_vouch_presentation_invalid` |
| R10 | **KeyPackage suite.** An `mls:key_package` row states `suite` (77 or 61517) always (CC M9; admission refuses a row without it). The suite inside the KeyPackage's `message` equals the row's `suite`, and the vouch for its leaf states the same suite. A Commit spends only a KeyPackage whose `suite` equals the Commit's `mls.suite`, and any reader checks it, so a reader that reads no MLS byte counts a spend the same way a member does. A Commit that cites a KeyPackage of another suite does not stand (CC 5.1): a member's node does not apply it and counts it, and the row is not refused at the door. | key_package, commit | Refused: `mls_row_suite_mismatch`, `mls_vouch_suite_mismatch` (edge's tokens). A Commit spending one of another suite: does not stand; edge counts it as `mls_key_package_suite_mismatch` (edge's counter, not a refusal) |
| R6 | **Nothing outside a row.** No MLS handshake message, proposal or Welcome is applied unless it is the `message` of a row. A standalone or external proposal that arrives outside a Commit's row is refused. No family carries a GroupInfo, so no member rejoins by an external commit, and edge refuses one (CC 5.1). Edge sends no MLS application messages: chat is statements, and live media is section 5. | all | Refused: `mls_message_outside_row` (edge's token) |

**What a joiner concludes about the Commit its Welcome cites (CC M13).** A joiner holds no tree for
the Commits before the cited one, so it cannot read that the cited Commit stands as a member reads
it. It holds one tree, the group's after the cited Commit: the Welcome's own under the first suite,
the blob the cited Commit names under the second. Against that tree and the rows it holds, it
concludes exactly this, and joins only where all of it holds:

- one cited Commit, held and admitted, whose committer signed the Welcome;
- that Commit's `mls` equals the `mls` of the roster head it names, and the joiner is seated at that
  head;
- that Commit cites the joiner's KeyPackage;
- the GroupInfo's signer leaf is that committer's vouched leaf;
- the group id and suite are the ones the Commit's `mls` derives, and under the second suite the
  tree's hash is the GroupInfo's;
- the tree carries no leaf of a member whose removal is concluded in the past of the roster head the
  Commit names, and no leaf whose vouch's end is in the Commit's past;
- every leaf in the tree has a vouch in force for the room and suite.

The joiner does not conclude that the Commits before the cited one stood: the cited Commit is where
its reading of the group begins. A Welcome into a branch no later Commit extends is not refused; it
is the fork rule, and the joiner is then a member of a branch a deciding Commit does not extend.

Where CC names a token, edge uses CC's. A token marked "edge's token" is not in CC; its name is that
of the implementing commit, and `docs/TELEMETRY_TOKENS.md` is the list of record.

**The door is the only place.** Persist reads no MLS byte, and neither persist nor the Kernel
compares a row's signer with anything inside `message`. Admission pins a row to an identity: the
signing key must be a key of `iss`. The Kernel checks one signer against a member's keys, the
vouch's: its signer must be one of the member's own keys, not a node key and not revoked. So the
chain R1 closes is: MLS sender leaf key, to the vouch for that leaf key, to the party the vouch's
signer speaks for, to the party the row's signer speaks for. Only edge's door, which reads the MLS
bytes, can make the first step.

**The result of the reads.** `party_at` answers `Person(p)` or `Unresolved(k)`, read as CC 4.4.3.30
*Who a party is* reads it. A key in no self's roster (an agent key) reads as `Person` of itself. A
room key speaks for its voice, the voice whose key roster seats it: a room-key-signed vouch or
KeyPackage row names the head of that voice roster in `refs`, under the role `voice`, and the read
goes through it (CC 5.1). `Unresolved` means the key speaks for no party: two selves' rosters hold
it, or no roster head the row names seats it (CC 4.4.3.30). A row signed by a roster
key of a self (a device) names, under `refs.also.voice`, exactly one head: the newest head of that
self's key roster in which the signing key is seated (CC M10). Without it nothing puts the device's
seat in the row's past, the device would read as itself, and two devices of one person would fail
R1. This holds for all four rows: `mls:commit`, `mls:key_package`, `mls:welcome` and
`mls:leaf_vouch`. An agent key names none. A row that should name the head and does not has a
signer that speaks for no party, and R1 refuses it. Persist's producers compute the head; edge
builds these rows only through them and never sets the member itself. `mls_leaf_vouches` answers every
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
- An agent key is its own party. A room key speaks for its voice (CC 5.1). In a private room the
  row and the vouch are both signed under the room key, and the party compared is that key's voice.

R4's "a key that is not the member's" is the same reading: the vouch's signer speaks for the member
whose leaf it is.

**Commits stay private.** A Commit is an MLS PrivateMessage (RFC 9420), so only a member can read its sender.
The door check is therefore made by members. M1 rules that sufficient. A node that is not a member,
a relay or the store at admission, concludes nothing from an `mls:*` row beyond its composite signer,
its place and the members outside `message` that CC 5.1 reads: `mls`, `call`, `suite`, `refs` and
`evidence_refs`. Any reader checks the standing rules on those members (R2, R10). A member
that carries another member's Commit in its own row is refused by R1 at every member's door, and has
signed the attempt under its own composite key. Edge does not move to PublicMessage: that would show
membership changes to non-members.

### 3.1 What a forger holds after these rules

An attacker who can forge an Ed25519 leaf signature and holds no composite device key:

| Attempt | Stopped by |
|---|---|
| Place a Commit, KeyPackage or Welcome | The row needs a composite signature. |
| Have an honest member's row carry a forged message | R1: the forged sender's vouch is not by the party that row's signer speaks for. |
| Put a forged leaf into another member's Commit path | R4: the leaf has no vouch by its claimed member. |
| Forge the GroupInfo inside a Welcome | R5, with the Welcome row's composite signature over the bytes. |
| Send a bare proposal or message | R6. |

An attacker who also holds a member's composite device key is that member. That case is outside this
document.

### 3.2 Witnesses

Each rule has a refusing test, shown failing before the rule is added and passing after. The
standing rules (a room's group and suite, the end of a group, a Welcome that counts) are also cases
of the Kernel's commit model. The door's checks of the bytes inside `message` are in no model, so
these refusing tests are the only evidence for R1, R2, R3 and the byte side of R10. The R1
witness for each message: a row validly composite-signed by member B whose `message` has member A as
its MLS sender is refused. The honest paths stay green, including the re-add of a member and the
replacement of a stranded group by a Welcome.

### 3.3 What CC 5.1 also requires of a member's node

These duties are in CC beside the rules of the table. Each is edge's where edge reads the MLS bytes,
produces the row, or serves it.

| Obligation | CC | Outcome |
|---|---|---|
| The LeafNode's credential is an RFC 9420 `basic` credential whose identity is the presented vouch, carrying exactly one disclosure, that room's. The door recomputes from the group's id that the group is of the room the vouch names. | 5.1, 2.6.1.11 | Refuse: `leaf_vouch_presentation_invalid` (none, or more than one); `leaf_vouch_other_room` |
| A vouch's term is half-open; one presented before its `valid_from` is absent. | 5.1 | Refuse: `leaf_vouch_absent` (R4) |
| A lapsed leaf is accepted on exactly an Update that replaces it, under a vouch in force; a renewal installs a fresh leaf key by that Update. | 5.1 | Refuse with the R4 tokens otherwise |
| The vouch check runs on every Add, Update and Commit path. | 5.1 | Refuse with the R4 tokens |
| Group ids are SHA-256 over the deterministic encoding of the `/3` arrays; an id of neither form is a group of no room. | 2.6.1.11 | A group of no room is not applied as a room's (section 3) |
| A Welcome row has no `mls` or `call`; its group is the cited Commit's. Its `message` is `[enc, ct]` under HPKE `info` `["CEG-mls-welcome/2", group_id, joiner]` and `aad` the cited Commit's row id. It cites exactly one Commit. | 5.1, 5.4.4 | Refuse: `edition2_payload_invalid` (shape, or not exactly one Commit). Not opened: concludes nothing, `mls_welcome_unopened` (R2, R5) |
| No family carries a GroupInfo, so no member rejoins by an external commit. | 5.1 | Refuse: `mls_message_outside_row` (R6, edge's token) |
| A KeyPackage's own signature verifies under its leaf signature key (RFC 9420 section 10), and that key is one a live vouch by the same member names for the room, at the suite the roster version states. Checked at the row's admission or at the Add. | 5.1 | Never committed and never spent (next row); CC names no token |
| A KeyPackage that fails either check is never committed and never spent, and it is passed over in deciding whether the last-resort one is served. | 5.1 | Does not stand for any spend |
| A seated member's KeyPackage row is placed at the room's scope. A person not yet seated publishes no KeyPackage ahead of an invitation. A joiner's row is placed as the joiner's `membership:acceptance` is, and the acceptance names it under `refs.also.cites`. The Commit that adds the joiner spends that KeyPackage and no other. An acceptance that names none seats the member with no leaf, and the leaf follows when one of theirs at the room's scope is committed. | 5.1 | Edge produces rows so; a Commit adding the joiner from another KeyPackage does not stand |
| A KeyPackage is spent when a standing Commit that names it is held, and a node serves no spent KeyPackage. A last-resort KeyPackage (RFC 9420's `last_resort` extension) is served while no other KeyPackage of that device is unspent, and use does not spend it. | 5.1 | Edge serves no spent KeyPackage |
| A joiner's KeyPackage row outside a private room carries `kem_xwing_pubkey`, and the Welcome that spends it is sealed to that key. In a private room the key is the room key record's. | 5.1, 5.4.4 | Edge produces rows and seals so |
| A Commit row is placed at the room's scope and never counted. It names its roster head in `refs.head`, the Commit it extends in `refs.prev` (absent on a group's first), the branch it decides in `refs.further_prev`, and each KeyPackage it spends under `refs.also.cites`. `prev` and `further_prev` are Commits of the same `gen` and the same `call`, absent with absent. | 5.1 | Does not stand where these fail |
| A Commit stands only where it realises every removal concluded in the past of the roster head it names. | 5.1 | Does not stand |
| A member checks a Commit against the tree it derived from rows it holds. A node that holds no tree has none to check: there the Commit does not stand and its KeyPackages are not spent. | 5.1 | Does not stand |
| Two Commits that extend one predecessor both stand as two branches, and no instant, arrival or digest ranks them. A later Commit that names both, in `refs.prev` and `refs.further_prev`, decides. A member of the other branch applies the deciding line where it holds the fork point's state and its leaf is in that line's tree; otherwise it is re-added from an unspent or last-resort KeyPackage and rejoins by that Add's Welcome. A call's media key is derived only from a standing branch. A producer SHOULD let the proposer of the roster head commit first, as a convention and never a test of validity. | 5.1 | Both stand until decided; edge picks neither |
| A call group's Adds spend seated members' KeyPackages placed at the room's scope. Any leaf of the call group MAY commit an Add, with `refs.head` the room's roster head and `mls` equal to that version's. | 5.1 | Does not stand otherwise |
| A Commit of an earlier group that is not in the past of a later version stating a higher `gen` does not stand for a reader that holds that version. The row stays admitted. The reader opens what it holds of the earlier group and sends nothing in it. | 5.1 | Does not stand (A3, 8.2 step 4) |
| A node that receives a Welcome, a KeyPackage or a vouch under a suite it does not run refuses it and changes no state of any group it holds. | 5.1, 2.6.1.13 | Refuse: `suite_refused` (A2) |

Read by others, not by edge:

- A roster version under a suite other than 77 or 61517 is refused at admission (persist).
- An `mls:key_package` or `mls:commit` row without `suite` or `mls` is refused at admission (persist).
- A second `evidence_refs` entry on a Commit, or any entry on a first-suite Commit, is refused at
  admission (persist).

## 4. Every classical-only signature in edge 47

| Signature | Key | Standing under the composite | Position at the roll |
|---|---|---|---|
| MLS leaf signatures (LeafNode, KeyPackage, Commit content, GroupInfo) | Ed25519 leaf key, fresh per leaf | Inside a composite-signed row; leaf key tied to the member by a composite-signed vouch | Section 3. Gates the roll. |
| Media chunk trailer | Ed25519, fresh per stream and epoch of the call group (CC 5.3.3.5) | The key is named in a composite-signed stream key binding; the chunks are not covered | Section 5. |
| Backlog stamp | The same per-stream chunk key | As the trailer | Section 5. |
| Reticulum announce and link proof | The node's Reticulum Ed25519 identity (transport library) | A composite-signed route row carries the node's Reticulum keys, its destination hash and its transit X-Wing key. The link handshake attributes the peer by X-Wing decapsulation against that row, not by the classical signature. | The classical signature admits a link, and no identity is taken from it. Unchanged. |
| Request and join proof | The host's signer (`RequestSigner`, checked by the host's `ProofVerifier`) | The algorithm is the host's choice; edge hands over the preimage and carries the bytes | Planned in CC's transition table (row S13): composite, by the host's signer, under a signature suite in force (section 6.3). |

Key ids that derive from classical keys only: the Reticulum identity and destination hashes, the leaf
key in a vouch, and the chunk key in a binding. Identity references use the full composite
thumbprint.

## 5. Live media: the chunk trailer

A composite signature cannot ride a chunk: it is larger than the 401-byte chunk. The trailer is
72 bytes, a source timestamp and an Ed25519 signature by a key that lives for one stream and one
epoch of the call group's MLS group (CC 5.3.3.5). Within an epoch `chunk_seq` stays below 2^32, a
must, and 2^24 chunks is the recommended cap (CC 5.3.3.1). Receivers and member relays check it before forwarding and
before opening the inner seal. The inner seal authenticates the room and not the sender, so the
trailer is the only thing that names the sender of a chunk.

**Ruled (CC M3, for CC 5.3.3.5):** "A call media chunk is accepted while live on its Ed25519
trailer, under an ephemeral key that a composite-signed binding names. A chunk is no evidence, is not
kept and enters no statement until a composite-signed `stream:head` covers it. A recording, or any
row built from chunks, takes only chunks a head covers." CC 5.3.3.5 adds: "Any other object the
chunk key signs is under the same rule." The backlog stamp is one such object.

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

CC 5.1 now states both things this needs:

1. The successor is named by the room's counted roster version: a version that states a higher
   `gen` names a new group, and its `suite` names the suite (*A room's group and suite*).
2. The downgrade rule: for a reader that holds that version, a Commit of the earlier group that is
   not in its past does not stand. This is a reading of rows held, not a refusal; the row stays
   admitted (*The end of a group*).

CC's transition table carries the move as row S17, `move_scheduled`, with the Kernel's model pending.

### 6.2 The Welcome and the leaf bound

A first-suite Welcome carries the whole ratchet tree, and a statement is capped at 1 MiB. By estimate
(not yet measured) that fits about 136 leaves.

A second-suite group does not carry the tree in the Welcome (CC M7). The committer places the exact
serialized tree of the group after the Commit as a blob, chunked where it exceeds the inline size.
The Commit's row MAY name it in `evidence_refs`, which then holds exactly its digest, and the
blob's audience is the Commit row's. A second-suite Welcome counts only where the Commit it cites
names a tree blob, and every Welcome of that Commit joins with that tree. A chunked tree blob is
named by its manifest's digest (CC 5.1). The library refuses a tree whose hash is not the tree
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
| A2 | The suite is read from the row, never assumed. A KeyPackage, vouch or Welcome under a suite the node does not run is refused with `suite_refused` (CC 2.6.1.13), and the refusal changes no state of any group the node holds (CC 5.1). | An old node that meets a new-suite row loses nothing and learns it must update. |
| A3 | When the room's counted roster head states a group or suite other than the one a node holds, the node reports it to the host (`mls_room_moved_suite`, edge's host report, not a CC token) and keeps its old group read-only: it opens what it holds and sends nothing (CC 5.1, *The end of a group*). The trigger is the roster head, never a Welcome: a Welcome under a suite the node cannot run is unverifiable to it and falls under A2. | The member sees why the room went quiet and can still open the record. A Welcome as trigger would let anyone who can place a row the node cannot check silence the room for old nodes. |
| A4 | CC 5.1 leaves the instant at which 0x004D stops to the release ("The release states the instant at which 0x004D stops, for this one move"). The two dates below are the release's statement of that instant, not CC text. The **target** for the move is 15 days after the roll. The **stop**, `S`, is 30 days after the roll, and is fixed in the roll's own release: edge takes it from Verify's `classical_leaf_stop_ms(roll_ms)` and passes it to Verify's leaf door, never from a constant of its own. From the roll's release a node issues no 0x004D vouch whose `valid_until` is after `S`, and Verify's door refuses one (`leaf_vouch_suite_retired`). | The stop must be in the roll's release, or a node that never updates keeps issuing vouches past it. Thirty days leaves the move's release 15 days of slip before any room is affected. **If the move's release is later than that, 0x004D rooms go read-only at `S` until it ships.** |
| A5 | The two reads R1 needs exist at the pinned persist: the party a signer speaks for at a row (`Engine::party_at`), and the live vouches for a room and leaf key read at a row (`Engine::mls_leaf_vouches`). Neither is public at 62.0.4; persist adds both on 62.0.5, with no schema change. The roll takes 62.0.5. | R1 cannot be built without them. |
| A6 | The room's roster head states the room's group and suite: `mls = { gen, suite }`, with `gen` 0 and `suite` 77 at the roll, and group ids derived from `gen` (section 3). A Commit stands only where its group and suite equal what its `refs.head` states; a head that states no group carries no standing Commit. **A wire addition before the roll, confirmed by the project owner.** | It is what decides "no second flag day". If heads at the roll state neither, every room must re-head when the move ships. |
| A7 | Edge reads a key grant's `wrap_algorithm` on every install path (CC 3.3.2). Edge does not implement the classical version 1 string (X25519 only), and refuses it as not implemented. It refuses a value it does not know, and a known string that is not a key-exchange suite in force for it (CC 3.3.2, CC 2.6.1.13). | Without it a classical-only wrap is still readable, and section 9 claim 2 does not hold. |

## 8. The move to a composite leaf (script; draft until CC signs off)

`T` is the day the roll is tagged. The move's target is `T + 15 days`; every exit check below is
due by then. The stop is `S = T + 30 days` (A4). Both dates are the release's statement of the instant
CC 5.1 leaves to it, not CC text. Each step has one owner
and one exit check; a step is done when its check passes, not when its code merges.

### 8.0 The second suite (CC M6)

| | First suite | Second suite |
|---|---|---|
| MLS ciphersuite | 0x004D (77) | **0xF04D (61517)**, in RFC 9420's private-use range |
| Leaf signature scheme | Ed25519, 0x0807 (RFC 8446) | **0xFE4D**, in the TLS SignatureScheme private-use range: the composite of CC 2.6.1.7, ML-DSA-65 with Ed25519, public key 1,984 bytes, signature 3,373 bytes |
| KEM, AEAD, hash | X-Wing, ChaCha20-Poly1305, SHA-256 | the same |

No public number exists for this composite in the MLS or TLS registries (checked 2026-12-04), so
both are private to this network. The roster member `suite` takes 77 or 61517 and no other value.
A roster version MUST NOT state 0x004D once a version in its past states 0xF04D (CC 5.1).

The member tree under the second suite (CC 5.1, *The member tree of a group*): the tree does not ride
the Welcome. The committer places the exact serialized ratchet tree of the group after the Commit as
a blob. The Commit MAY name it in `evidence_refs`, which then holds exactly its digest, so the row's
composite signature binds it; the blob's audience is the Commit row's. A second entry, or any entry
on a first-suite Commit, is refused at admission. A second-suite Welcome counts only where the Commit
it cites names a tree blob, and every Welcome of that Commit is joined with that one tree. A joiner
refuses a tree whose hash is not the tree hash inside the Welcome's GroupInfo. A chunked tree blob is
named by its manifest's digest.

Inside MLS the composite signs the MLS `SignContent` bytes as its message, with the context
`CEG-mls-sign/1` (the 14 ASCII bytes, length byte 0x0e) in the composite's own context field (CC M8′,
which supersedes M8's empty context). A statement's signature keeps the empty context. So a leaf
signature and a statement signature differ in the composite's signed prefix whatever key signed them,
and the separation does not rest on any parser telling the two signed forms apart. A context cannot
be added once rooms have moved, which is why it is set before the first one does. R9 stays as a
second, independent separation. The first suite is unchanged: plain Ed25519 has no context.

Verify's composite is byte for byte the published standard's (RFC 10073,
id-MLDSA65-Ed25519-SHA512: the same prefix, label, ordering and pre-hash), and Verify replays the
RFC's known answer. P4's known-answer tests use the RFC's. CC 2.6.1.7 cites the composite as
draft-ietf-jose-pq-composite-sigs-06 at the revision CC 2.6.5 pins, not RFC 10073. CC has ruled that RFC 10073 becomes the construction's normative reference in its next text, and that until then its citation names the same construction.

### 8.1 Before any room moves

| Step | Owner | What | Exit check |
|---|---|---|---|
| P0 | edge | Send CC what it needs for P1: the suite and scheme numbers that upstream and the drafts already have; whether the MLS library can join from a tree delivered apart from the Welcome; and the measured size of a KeyPackage, an add-one Commit and a Welcome at 8, 32 and 130 leaves. | CC has all three. |
| P1 | CC | Assign the new suite number and the composite leaf signature scheme number (done, section 8.0). State the successor head and the downgrade rule, the refusal of 8.3 (`leaf_vouch_suite_retired`), and the tree by digest. All are done in CC 5.1 at v1.0-rc23-pre13 (section 6.1, section 8.0). R3 reads "from the row's `message`, or from the blob the Welcome's cited Commit names by digest" (done). | The numbers and the texts are in a tagged CC. |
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
2. **Name the successor.** The mover proposes the room's next roster version, `H2`, stating a
   higher `gen` and the new suite (A6). `H2` is a counted roster version: it stands when the room's
   count concludes it, as any roster version does (CC 5.1, CC 3.3.4). Every roster version keeps
   three rules (CC 5.1): it states no `gen` lower than one in its past; a version that states the
   `gen` of a version in its past states that version's `suite`; and it states no 0x004D once a
   version in its past states 0xF04D.
3. **Create.** Once `H2` is held, the mover creates the successor group under the new suite with
   every ready member, and places the Commit and one Welcome per member, as rows. The Commit names
   `H2` in `refs.head`, names no `refs.prev` (it is the group's first), and states `mls` equal to
   `H2`'s. Each Welcome cites that Commit. The rules of section 3 apply to them unchanged. A Commit
   placed before `H2` could name only an earlier head, whose `mls` is the old group's, and would not
   stand.
4. **Refuse the old.** For any reader that holds `H2`, an old-group Commit that is not in `H2`'s
   causal past does not stand. This is a standing rule read at each reader, not a refusal at the
   store: the store admits and keeps such a Commit whenever it arrives. A node that applied one
   before it held `H2` keeps the old group read-only from then on: it opens what it holds of the
   old group and sends nothing in it (CC 5.1). A chain of Commits does not cross groups, since
   `prev` and `further_prev` are Commits of the same `gen` and `call`, and a Commit spends only a
   KeyPackage of its own suite (CC 5.1). Suite is the whole rule: a KeyPackage is a member's, not a
   group's, and states no generation, so a successor group on the same suite may spend one minted
   before it. In this move the suites differ, so no new-group Commit spends an old-group KeyPackage. The old group is read-only (A3). The rule does
   not depend on the old-group committer citing the successor, so a member who stays behind cannot
   keep the old group alive by never citing it. Content already recorded keeps the keys derived from
   the old group's exporter (transitions row S17).
5. **Late members.** A member who was not ready is added to the successor group when it places a
   new-suite KeyPackage, by the same path that re-adds a member today. Until then it holds the old
   group read-only (A3).
6. **Check.** The room has moved when every current member is a leaf of the successor group. The
   host reads this as a count per room: members, and leaves of the successor.

Two members who start the move at once may propose two concurrent successor versions. Where the
two descend from one version and differ in `gen` or `suite`, they wait: no Commit on either stands
until a version descends from both, and nothing picks one (CC 5.1). That version keeps the three
rules of step 2, which may make it state a higher `gen` again. Where the two state the same `mls`,
they name one group, whose id is derived from the room and `gen`. Two first Commits of it are then
two claims on one slot: both stand as branches until a later Commit that names both decides (section
3.3, CC 5.1). Edge waits and never chooses.

### 8.3 The hard stop

- From the roll's release (A4), a node issues no 0x004D vouch whose `valid_until` is after `S`, and
  **refuses** one at the leaf's door. Refusing matters: a node cannot rely on its peers having
  stopped issuing.
- A 0x004D vouch whose `valid_until` is at the stop or before it stands until it ends (CC 5.1).
- From `S` no vouch for a 0x004D leaf is in force, and no Update revives one (CC 5.1). So the R4
  checks refuse every 0x004D leaf, and a node on the release that carries P6 creates no 0x004D
  group and applies no 0x004D Update, KeyPackage or Commit.
- A 0x004D group's application messages are refused, not held (CC 5.1). Edge sends none (R6).
- Members MAY remove a leaf that stays lapsed (CC 5.1).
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
| The roster head a device-signed MLS row names (CC M10) | Ruled. Persist adds it to its producers on 62.0.5; edge's door reads `party_at` as planned and adds a two-devices-of-one-person witness for R1. CC's text and tables follow. |
| The Kernel tag the roll needs | The roll does not ship on Kernel 0.6.19 (CC): on it a device-signed Commit does not stand at all, because the vouch link reads as not live, and an evicted device's late row that names an old roster head passes R1. Both are closed by the tag that carries M10 and M10.5 (`seat::author_person_at`, which the party readings call). Edge holds its re-pin for that tag; its door changes nothing beyond calling `party_at`. |
| A room key's vouch has exactly one entry (CC 5.1) | Ruled (CC M10). Verify's leaf door takes one bit from the caller: the vouch signer's key record carries `room`. Where it is set and the row's blinded entry count (the length of `leaves`) is not 1, the door answers `leaf_vouch_presentation_invalid`, second in its order. Edge passes the bit from the key record it resolved the signer by, and makes no comparison itself. Waits on Verify v23.14.0. |
| What a joiner concludes about the cited Commit (CC M13) | Ruled. The three checks that need no unreleased pin (the cited Commit held, its committer the Welcome's signer, the GroupInfo signer's leaf vouched by that committer) are being built with the MLS runtime. The rest wait on the pins: the seat and `mls` reading is the Kernel's `welcome_counts`; the removal and vouch-end readings over the joined tree need Kernel 0.6.21. |
| Read against CC rc23 977c8c46 | 2026-12-04. 15 contradictions corrected (sections 2, 3, 4, 5, 6.1, 6.2, 8.1, 8.2), 25 CC obligations added (section 3 table and 3.3, 5, 6.2, 7, 8.0, 8.2, 8.3), and the statements CC does not make marked as edge's. Where this document and that text differ, the text governs. |
| CC's own transition table against its text | Two stale rows were reported to CC and are corrected at rc23 e6d3bb6f: S17 states the context `CEG-mls-sign/1`, and D11 the `/3` labels with `gen`. |
| A device that cannot follow its group's line and holds no fork-point state (CC M11″, replacing M11 and M11′) | Ruled, not built. Edge keeps a snapshot per epoch for the last four epochs and pins a fork point's while a recorded fork names it, so a member of the branch not extended normally restores the fork point and applies the deciding line itself. Where it cannot, its leaf still sits in the deciding tree and no member can see it needs a re-add. M11″: the device places a fresh vouch and KeyPackage, and places the withdrawal of its old vouch at that room's scope, one `withdraws` row for each room where it asks to be removed. The next committer cites the withdrawal under `refs.also.cites`, removes the old leaf and Adds the device from the KeyPackage in one Commit. Members SHOULD cite a withdrawal they hold and remove the leaf in their next Commit. A room where no withdrawal is placed is untouched. The automatic trigger (the device itself concludes it cannot follow) with its bound of one unanswered withdrawal per room and `gen`, and the Update the re-added device then commits, follow the roll (issue #1065); in the roll's release that case ends in a host event and a member that stays out until a person acts. The withdrawal row and the committer's side are in the roll for the two cases of the next row. |
| Which Welcome gives a device a start (CC 5.1 at v1.0-rc23-pre16; Kernel 0.6.22, both tagged) | Ruled after edge's review found that a member's Commit with an unheld `prev` and her own Welcome moved a member off a line it followed in the 0.6.21 reading. The roll moves from Kernel 0.6.21 to 0.6.22 with CC's next pre-release tag. Four arms. (i) A start shadows none of the Commits it names. **Joiner**: the reader has signed no Commit of that group (one `gen`, one `call`; a successor group is another group) and no row that has in its causal past a Commit of that group citing a KeyPackage row it signed. **Asked**: the cited Commit has in its past the reader's acceptance of the seat it holds at that Commit's roster head, or its withdrawal of the vouch for its leaf in that room; no Commit citing a KeyPackage of the reader already has that ask in its past; and the reader has signed no row, standing or not, with the ask in its past. **Acknowledged**: a Welcome stays a start where the reader has signed a row with the cited Commit in its past. Edge's duties in the roll: (1) the join row: a device that adopts a group from a Welcome places, in the same round and before it sends anything else in the room, a fresh KeyPackage row naming the Commit it joined at under `refs.also.cites` (exactly one `mls:commit` row), with a stored mark that it owes the row until placed; never an Update Commit, which would fork N ways on a multi-device Add. (2) The state that needs the ask is a device that is seated and whose leaf is out of the tree. Two triggers are in the roll: the device has applied a Commit removing its leaf while it holds its seat (automatic; a Commit decides nobody's membership, the roster does), or its host asks (`rejoin`). A lapsed vouch is not one: such a device renews by its own Update. On either trigger the device mints a fresh leaf key and vouch (it never reuses the stored ones once it is out), places the fresh vouch and a fresh KeyPackage, then the withdrawal of its old vouch at the room's scope; one unanswered withdrawal for a room and `gen` at a time, and no further one until a Welcome that starts by that ask has been applied or a person acts. The adder's `readd` host call becomes a wait for that withdrawal; it no longer commits a remove and Add by itself. (3) A committer SHOULD NOT Add a device that has signed a Commit of that group unless it holds that device's withdrawal, and names it under `refs.also.cites` in the Add's Commit; edge waits, never refuses; a Commit that Adds without it still stands and gives that device no start. (4) A held group is replaced by a Welcome only where the rule gives a start and the device has itself failed to follow; the question sits behind one store-port function. (5) A device applies a Welcome's group only once it holds each row the cited Commit names in `refs.prev` and `refs.further_prev`; the device waits to apply and the Welcome is not refused; a group's first Commit names none (CC 5.1, "A reader's start"). The wait is the device's and not a reading: the Kernel and persist still answer that such a Welcome is a start whether or not those rows are held, so the head they read for the device may name a start it has not applied. Edge treats a start it has not applied as held and not followed: no group state, nothing sent on it, never named in its own Commits. So a Commit whose `prev` nobody holds is never joined at. What remains is a member that names a real `prev` and carries a message of its own making, which the rows cannot catch. (6) The runtime's own choices, not rules of the text: a device holding two Welcomes that both start, which is possible only before its join row exists, adopts the one whose cited Commit's `prev` it holds, else the one a held Commit by another committer names in `prev`, else row order, places the join row and tells the host once. A device that finds other members' Commits at its `gen` that do not descend from its start and that it cannot open tells its host once and stops sending in that room until another committer extends its line or it is re-added; the way back is the host's `rejoin`. A fresh join does not hold back sending. What decides between two starts is issue #1066. Not built; needs persist 62.0.5's KeyPackage cite, withdrawal producer, Commit cite and the read of withdrawals held and not cited. CC reports the owner's word for this scope. |
| A leaf whose vouch has ended or lapsed (CC 5.1 at v1.0-rc23-pre17, commit 844d6edd; Kernel 0.6.22; persist 62.0.5, untagged) | Ruled, edge's side not merged. CC's text: "A Commit stands only where every leaf its tree carries has a vouch in force at the Commit's instant. So a committer MUST remove, in the Commit it places, every leaf whose vouch has ended." This holds for every Commit a member places, not only an Add, and a room's line stops at the first lapse until a Commit removes the leaf; the removed device returns by the first trigger of the row above. A device renews its own lapsed leaf by an Update, placing the new vouch first with a term that covers the Update's instant. A vouch's end is read in the applied Commit's causal past, and its term at the Commit's asserted instant. A Commit whose tree carries any leaf with no vouch in force at its instant, or with a vouch ended in its past, stands for nobody. The causal past is every row a row names, `refs.also.cites` included (CC 2.6.1), and a row waits for each row it names: a Commit naming a row the node does not hold waits and is not refused. **The committer's duty:** before it places a Commit, a member reads the full past of the Commit it is about to place, the pasts of the KeyPackage rows it spends included (a placed Commit names them under `refs.also.cites`), and removes in that Commit every leaf of the whole tree whose vouch is ended in that past or lapsed at its instant; where it cannot, it does not spend that package. The one exception is its own leaf in an Update that carries its renewed vouch. On today's wire a vouch ends in two ways only: a withdrawal in the past whose scope is the room, or its term lapsing. No ref names a leaf vouch except a withdrawal's target, so a later vouch never replaces an earlier one in a Commit's reading, and edge adds no ref naming a vouch. Replacement keyed on suite is the Kernel's issue #109, after the roll. The read is persist's, one per Commit over the whole tree: the node presents each leaf's vouch as it sits in the leaf credential, and a vouch's room is taken only from what is presented, so the answer does not depend on which openings a node holds. The same read exists for a Commit not yet placed, given the rows it will name and its instant, and the two answers are the same; an unheld named row answers as a wait, and a presented vouch that cannot be read is an error naming the leaf, never "no end". Edge's double is checked against the Kernel's fixtures at the tag (`mls_m13.json`, `mls_commit.json`, `mls.json`), which carry the lapsed cases in part; the Kernel's full lapsed set follows the roll. A signing key has at most one leaf in a group, so an agent on two nodes holds two keys there. Not ruled: a Commit whose instant is earlier than its `prev`'s (after the roll; the items left out by name are issue #1072). |
| The end of a vouch is read in a Commit's past (CC M11″) | Ruled; changes the door. A Commit that has a vouch's withdrawal in its causal past stands only where its tree no longer carries that leaf; a Commit without the withdrawal in its past is untouched (CC 2.4.1.1). So the door checks a leaf's vouch end against the past of the Commit being applied, not against everything the node holds. The Kernel builds the reading in 0.6.21. Settled with CC: whether a Commit stands is asked of the Kernel, and the door does not decide a vouch's end from rows held. Persist's `mls_leaf_vouches` changes to match: the vouch itself is read as held (absent is `leaf_vouch_absent`, re-run on arrival); its end, a withdrawal or a later vouch that replaces it, is read in the past of `at`, the Commit row; a term's lapse is a check at the Commit's instant. Where section 3 says withdrawals are read as held, this governs. **The roll's Kernel is 0.6.21**: every device renews at half its term and a replacing vouch is read the same way, so the old and new readings part within the first renewals, and a standing rule that forks rooms does not go in after the roll. |
| A last-resort KeyPackage (CC M12) | Ruled, not built. The row states `last_resort: true` where the KeyPackage carries the extension, the door checks that the two agree, and use does not spend it. Until the member exists, edge reads the extension from the KeyPackage's `message` and does not drop a last-resort package as spent. A last-resort package obeys every check at each use, the suite rule and the vouch checks included. A row whose member disagrees with the extension is treated as one whose `suite` disagrees: never committed, never spent, passed over in serving, with the same refusal. |
| CC's answers in v1.0-rc23-pre13 on a member the line moved on without | A member of the branch a deciding Commit does not extend reads that from the Commit's `refs`, without applying it: an admitted Commit of the same `gen` and `call` names in `further_prev` a Commit the member applied and in `prev` one it did not. The reading changes no group state; the node may tell its host, once. There is no rejoin row: another member on the deciding line re-adds the device from one of its unspent KeyPackages or its last-resort one. A last-resort KeyPackage may be used again, and a device whose last-resort one was used SHOULD place fresh ones. |
| CC's answers at rc23 e6d3bb6f | "Does not stand" is a reading of rows held and never a refusal at the door. A KeyPackage is bound to a suite and not to a generation. The composite's normative reference becomes RFC 10073 in CC's next text; until then CC's citation names the same construction. |
| Whether persist or the Kernel also compares a row's signer with the MLS sender | Answered by persist: neither does, for any of the three rows. The binding lives only in edge's door. |
| The Kernel's signer table gives `mls:welcome` the cell `self`, though a Welcome's subject is the joiner and its signer the committer | Not called by persist today. Raised with CC, since a literal reading would refuse every Welcome. |
| Whether anything in 47 reads a chunk before a head covers it, and whether a kept stream exists | Established: nothing does, and none exists for call media (section 5). |
| The host function behind the request and join proof | Established: the server signs and verifies it under the composite (section 6.3). |
