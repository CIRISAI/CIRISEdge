# Edge 47: the clean mesh

**Status:** plan, 2026-11-29. Steward, same day: "refactor full bore"; "62/47, minimum viable mesh
now"; "drop the existing mesh entirely, zero json/jcs from here on, clean mesh"; "fold candidate A
in"; "onion is 47.1"; "work it out, use sonnet agents and go fast and break things, a few bugs at
the edge is acceptable if the core is solid".

Branch `work/47.0`, from the 46 candidate (138f5afa). Companions:
[`NETWORK_EDGE_AND_KERNEL.md`](NETWORK_EDGE_AND_KERNEL.md) (the line between kernel, persist and
edge), [`TRANSPORT_PRIMITIVES.md`](TRANSPORT_PRIMITIVES.md) (the hot path and the two tiers).

## 1. What 47.0 is

A node on persist v62 and kernel 0.5 that can join a mesh of nodes like it and keep it in step.
Nothing else.

1. It opens a store and boots with its identity.
2. It announces, roots a peer, and keys a sealed link to it.
3. It exchanges its own key record, occurrence and route row.
4. It replicates signed rows: advertises what it holds, asks for what it lacks, hands what
   arrives to the store's door.
5. It sends a row to a peer only when the store says that peer may have it.
6. It sends its own rows durably and retries every wait.

There is no existing mesh to stay compatible with. No older peer exists.

## 2. The rules of the cut

1. **Zero JSON and zero JCS** on the wire, in signed bytes, and in anything two nodes must agree
   on. Local files, logs and status strings for a host are not the mesh and may stay JSON.
2. **A signed row is `ceg-row/2`, carried as bytes.** Edge never decodes and re-encodes a row,
   never wraps one in a second signature, and never parses a row to read a member: it asks the
   store.
3. **What edge says hop to hop is binary.** Control between two ends of a link is a fixed layout
   or deterministic CBOR, authenticated by the link's seal. It is not a row and is not signed
   again.
4. **Edge decides nothing about who may have a row.** One call to the store. Edge's own
   selectors and the conditions it wraps around the store's answer are deleted, not ported.
5. **A wait is retried, never booked as a refusal.**
6. **Compatibility code is deleted:** schema-version allowlists, older-producer fallbacks,
   dual-read members, capability bits that only describe a peer's age.
7. **Delete before porting.** Anything not on the path of section 1 is switched off or removed
   first, so the port to v62 is of a small tree.

## 3. In and out

**The critical path and day one, as the server and the Constitution agreed them (2026-11-29).**
The test for "on the path": would getting it wrong force another mesh wipe? Order: kernel 0.5.1,
then a persist v62 candidate on it, then edge 47 on that candidate, then server 0.6, then the
ceremony and persist v62.1, then the agent and the client. Persist's doors come in this order:
key records and the self roster; owner binding; the trust-root lane; group roster and
membership; private-room rows; content rows and key grants; accord rows (the halt).

Day one is: claim (identity, key record, self roster, add or evict a device); own (owner
binding); trust (genesis, accept the root, the halt end to end); announce and first contact;
rooms (found a private room, invite, accept, admit, remove, leave; the public room's open door);
chat (content rows, replies, key grants, re-key on removal); files on those same rows. Not day
one: calls, moderator election, polls, purge, the anonymous tier, root grants.

So for edge: **rooms, chat and small files are in 47.0; calls are not.** The table below is
edge's reading of that.

| | In 47.0 | Out of 47.0 |
|---|---|---|
| Transport | Reticulum over leviculum; the per-link seal and its keying; attribution; route rows; direct links as they are | The HTTP transport (it carries the JSON envelope) |
| Rows | The row carrier; replication by the store's audience answer; durable send of own rows | The signed JSON envelope and typed-message dispatch built on it; edge's selectors |
| Rooms and chat | A room's rows and key grants carried and replicated like any row; the room key reaching each member; re-key on removal; replies; a file small enough to ride rows | Whatever of the room machinery exists only for calls |
| First contact | Announce, rooting a peer, the stranger's door, the halt carried first | — |
| Calls | Kept compiling if cheap; candidate A's fixes are in the tree; the budget controller fix follows 47.0 | Not gated, not day one |
| Blobs | — | The blob swarm (47.x); large files |
| Privacy tiers | Link shaping only as far as a link needs it to key | The onion tier (47.1); the shaped tier's carriage rules |
| Bindings | Rust | The Python binding; the LXMF propagation node |
| Old stacks | — | The older call stack's leaves; store-and-forward (gone in the candidate) |

"Out" means not built, not gated, and not blocking the 47.0 tag. Each returns as its own cut.

### 3.1 The one message that is not a row

Ruled by the Constitution, 2026-11-29: day one has exactly one opaque kind between nodes, the
device-join request of CC 3.2 "Adding a device". Everything else one node says to another is a
row. (The row form of the join request is on the Constitution's backlog; the agent's inline-text
path is dead code and is not replaced.)

An unowned node may originate one request, kind `0x0000_0002`, carrying its own self-signed key
record and 32 fresh random bytes, signed by its node key. The owner's one approval answers with
two rows: the owner binding, then the new node's device occurrence.

Edge's form, hop-local and binary, on a keyed link:

| | Layout |
|---|---|
| Request | `CREQ`, request id (16 random bytes), kind (u32), the sender's key record as its signed statement bytes (length-prefixed, unchanged), payload (length-prefixed, at most 8 KiB; here the 32-byte challenge), proof |
| Proof | The node key's hybrid signature, through CIRISVerify, over a domain label, the request id, the kind, the recipient's key id and the payload's hash |
| Reply | `CRSP`, the request id, a status (ok, refused by name, busy), payload at most 8 KiB (the two rows' statement bytes) |

The receiver checks, in the text's order and before handing anything to the host: the
per-sender-key rate, the per-link rate, a node-wide ceiling on pending requests, then the
signature. It reaches any announced node from an unpeered sender. The sender times out at 30 s.
Edge holds nothing past the reply; the host refuses when no "add a device" window is open. Edge
keeps no registry of kinds: it carries the number and hands the bytes to the one handler the
host installs.

### 3.2 The node's route row

Ruled by the Constitution, 2026-11-29 (edition v1.0-rc23-pre2; no new family and no text gap).
The route row is an **`identity:occurrence`** row that carries `transport_destination`. The
signed JSON route envelope and its door are gone.

| Member | |
|---|---|
| `author`, `identity_key_id` | The identity the node belongs to; for an unowned node, the node's own key |
| `occurrence_key_id` | The node's key, equal to the statement's subject. One row, two statements over one payload (the identity's and the node key's); one statement for an unowned node |
| `device_class`, `asserted_at`, optional `valid_until` | |
| `transport_destination` | A map: `reticulum_x25519_pubkey` (32), `reticulum_ed25519_pubkey` (32), `app_name`, `aspects` (a sequence, hashed in that order), `destination_hash` (16). The hash is recomputed from the members and the row refused if it differs. There is no transport-kind member |
| `transit_xwing_pubkey` | **One** byte string of 1,216 bytes beside it: the ML-KEM-768 half at 0..1184, the X25519 half at 1184..1216. Not two fields |
| `onion_hop_xwing_pubkey`, `onion_relay` | 47.1: the hop key (1,216), and `{"opt_out": true}` where the node opts out |
| `dial_hints`, `encryption_pubkeys` | Where the node has them |
| `refs.head` | The self-roster head the signer stood on; the first bind names the key's own record |

- **Supersession** is a `supersedes` row by the same signer naming the previous row. There is no
  epoch counter: the kernel reads causal order. Retirement is a `withdraws`.
- **One binding.** The row carries the transport's Ed25519 key and the recomputed destination
  hash under the node's and its identity's signatures. The separate announce attestation goes,
  unless removing it costs time, in which case it is kept and the removal is owed.
- **A stranger may carry it** (CC 5.4.6), and the dialled node hands its own route row as the
  link's first frame. Placement is as today: an owned node's route is handed by its owner or by
  the node itself, never served by a forwarder; announced at federation, unannounced at `self`.
- A member edge signs today that has no place in the tables goes in the open extension the
  payload allows, and is reported to the Constitution in one line.

Edge signs this row itself through CIRISVerify v23.8.0 and hands the store the statement bytes.
It is the first row edge produces, since no link keys without it. Reading a peer's row (its
transport keys, its transit key) is a typed read from the store, never a parse in edge.

### 3.3 The link handshake and the node's link keys

CIRISVerify 23 removes the responder-only key exchange and gives the mutual X-Wing handshake
(`CTKX` v2, CC 5.3.3.10) as a complete state machine with a reference seal frame. Edge writes a
driver around it and no cryptography. Sending the answer attributes nothing; only a verified
confirmation does. A first contact keys with possession only and is promoted when the
initiator's binding is held.

The static link key is an X-Wing key: a 32-byte seed and nothing else. The 64-byte root seed of
46 and earlier (an X25519 key and an ML-KEM key derived separately) is never read again.

The host supplies the keys through one hook:

- `transit` and `onion_hop`: edge's own custody (a seed in the transport-identity keystore,
  minted on first boot; the default), a seed the host hands over, or a decapsulation the host
  keeps (a vault or hardware).
- `own_route`: `Publish`, or `Pinned` for a seat whose binding the bundle in force cites by row
  id. A pinned node **never** publishes or supersedes its own occurrence row, since even an
  identical re-sign breaks the citation. At boot it compares every key it loaded, and the
  destination hash, with the row the store holds; any difference, or no row, refuses to start
  the transport by a named error. It never falls back to publishing.

The seats of the 2026-11-21 genesis were minted offline with fresh keys; the host imports them.

## 4. The architecture move: one port to the store

Every call edge makes into persist goes through one module, `store_port`: a small trait with the
handful of verbs section 1 needs, and one adapter that implements it over persist.

- The rest of edge depends on the port, never on persist's types.
- The port speaks bytes and ids: `put(statement bytes) -> Admitted | Waiting(kind) | Refused(name)`,
  `get(id)`, `since(cursor, limit) -> ids`, `may_receive(peer, id) -> Yes | No(name) | Waiting`,
  `audience(id)`, `own_rows()`, `route_of(key)`, `key_record_of(key)`, `enqueue_own`, `ack`.
- A second adapter is an in-memory store for tests, so the clean mesh has witnesses before
  persist v62 compiles as a dependency.
- When persist's v62 surface settles, one adapter changes. When the kernel provides `route`, the
  port's `may_receive` and `audience` change behind the same signature.

This is the one place where the core must be right: bytes in equal bytes out, a wait is never a
refusal, and a `No` is never overridden.

## 5. Workstreams

Each is one agent in its own worktree off `work/47.0`, building through the scheduler, one heavy
job at a time. The lead integrates.

| # | Stream | Does | Touches | Depends on |
|---|---|---|---|---|
| **D** | Delete | Removes the Python binding, the LXMF node, the HTTP transport, the older call stack's leaves, the onion wiring (parked on a branch for 47.1), and compatibility code | Cargo features, `ffi/`, `transport/http.rs`, `lxmf_*`, `onion/` call sites | The two censuses |
| **P** | Port | Writes `store_port`, the persist adapter over what edge calls today, and the in-memory adapter | New module; then call sites, subsystem by subsystem | The persist-surface census |
| **W** | Wire | Replaces every JSON message between nodes with a binary or deterministic-CBOR layout; removes the signed envelope | `messages/`, `handler.rs`, `identity.rs`, `replication/protocol.rs`, `wire_frame.rs` | The JSON census |
| **R** | Rows | The row carrier and the replication exchange on the port: advertise by id, want, fetch, put; the store's audience answer only | `replication/` | P, W |
| **T** | Witness | A three-node clean-mesh test on the in-memory store: boot, key, exchange own rows, replicate, a wait retried, a `No` honoured | `tests/` | P, R |

Order: D and P start at once (D shrinks what P and W must touch). W starts when the JSON census
lands. R follows P and W. T follows R. The budget controller and the call fixes already on the
branch are not reworked.

`reticulum.rs` (30,000 lines) and `bridge.rs` (34,000) are where streams collide. D goes through
them first; P and W take them in turn, never two at once.

### 5.1 Build beside, then cut over (after the JSON census, 2026-11-29)

The census counted about 133 JSON sites on the wire, 100 where JSON is signed or hashed, 160
where a gate parses a signed row's JSON, and 150 that exist only for older peers. Rows are
re-encoded on the way through today, which breaks rule 2 outright. Converting that in place is
not a port; nearly every site is deleted.

So W and R write the clean mesh as **new modules that share no code with the old one**:

- `store_port` (P): the port and the in-memory store.
- `mesh::frame` (W): seven binary frames on a sealed link. `CHLO` (own key record and route row,
  the first frame), `CHAV` / `CWNT` / `CROW` / `CMIS` (have, want, the row byte for byte, not
  available now), `CREQ` / `CRSP` (section 3.1). A miss carries no reason, so a node never
  reveals that it holds a row the asker may not have.
- `mesh::replicate` (R): a pure core over the port and the frames, to `RowCarrier.tla` and
  `Replication.tla`.

Then one cut-over step hooks the new core to the link in place of the old dispatch, and the old
envelope, typed messages, replication and gate chain are deleted whole. First replication is
plain: each side advertises its feed to a peer from a cursor, filtered by the store's answer. A
range fingerprint to avoid re-advertising after a restart is owed, not day one.

### 5.1a Rulings of the night of 2026-11-29 that change day one

- **Calls are day one** (the steward, first-hand to the Constitution and the server). The call
  plane returns in 47.0: bindings, chunks, per-chunk signatures, pacing and the revised budget
  controller, the relay tree, and an unreliable datagram path on the link layer.
- **No MLS anywhere on day one.** A room key is 32 random bytes named (community, minter, epoch)
  and reaches each member device as a `key_grant:epoch:v1` row. The epoch is a room-level counter
  the host supplies. There is a mint on every roster change, admission and removal alike.
- **Chat body:** `epoch`, `minter`, `sealed` (nonce, ciphertext, tag). Per-author content key by
  HKDF over the room key with Verify's room info; AES-256-GCM. The label `CEG-chat-body/1` is
  the suite. The host builds the associated data and picks the key when two mints are concurrent.
- **A call stands on the room key:** stream key = HKDF(room key, `CEG-stream-dek/1`, room group
  id, minter, epoch, stream id). The binding's bytes do not change. The member check is the
  store's roster answer.
- **Edge carries four things:** rows; the device-join request; the sealed envelope, with a
  forwarder mailbox bounded to the hour (private-room invitations ride it and are never rows);
  and a call's realtime plane.
- **Ownership:** edge owns room cryptography (`rooms`: mint, grant, install, seal, open, stream
  key) and builds no row; persist owns every row producer; the server signs and wires.
- Two known answers are owed to the Constitution for the genesis bake: the chat body suite and
  the stream key.

### 5.1b Rulings of 2026-11-30 on who may have a route row

Ruled by the Constitution from the text, after persist's audience read answered Undecided for
the bundle and for a route row that states no scope.

- **A node's own route row in its hello is not an audience question** (CC 5.3.3.10 step 5: the
  dialled node itself may answer a pre-seal route fetch with its own route). Edge sends it and
  does not ask the store for a placement.
- **The stranger's set is served to anyone** (CC 5.4.6): the bundle, the holder and seat records
  and the seat's binding it cites, and the accord rows. Persist serves them through a typed read.
- **Another node's route row is not replicated in v62.0.** An occurrence's placement follows its
  owner-binding, and the decider for that arrives with Kernel 0.5.3. A node learns a route by
  dialling an announced node, from a sealed contact envelope, or from the bundle.
- **Referral (G4):** a referred peer's route travels in the referral itself, never by
  replication.

- **The hello is the ordered set a stranger needs to admit the route** (CC 3.2 (a), 3.1.3),
  handed over with no audience question: the node's own key record or records; for an announced
  owned node, the owner identity's key record and the self-roster rows that make the signing key
  a key of that identity; then the route row with every statement. It is bounded at 32
  statements and a node whose own set exceeds that refuses to start, by name. Found on real
  stores: a hello with the route row alone never keys a link, because the store does not keep a
  route row before its signer's key record.
- **The accord set rides as the first frames after the handshake,** in both directions, to
  attributed and unattributed peers alike, before any advertisement; the hello stays at 32
  statements. The store orders and truncates it (bundles and halts first), and edge sends it as
  given. A bundle is an object, admitted whole, and only under an anchor the node already has,
  never one taken from a peer's frame.

- **A sealed envelope for a room's members is one envelope per recipient room key** (CC 3.1.3.2,
  2.6.1.11), each addressed to that room key's 32-byte kid and sealed to its X-Wing public key;
  never one envelope addressed to the sender's own kid, which would be a common identifier for the
  room. A node announces, to member links only, the kids of its own room keys, one per private
  room it is in. A room key is one long-lived key pair per device per room and has a kid; an
  epoch key is the symmetric key a writing device mints per epoch, has no kid, and is never an
  address.

Where the store's `may_receive` does not answer yes, its answer is a wait, and edge sends
nothing on a guess. At persist `cefb94ef` it answers yes for nothing a real producer writes.

### 5.2 What returns before the 47.0 tag, and in what order

Steward, 2026-11-29: every feature comes back. Revision 1 deleted them with the old driver; they
are rebuilt on the new link layer, with the 46 candidate (`138f5afa`) as the reference, not
restored as they were (the old code is threaded through the envelope, the old key exchange and
the v61 store). Section 3's "out" column is superseded by this list for everything but the
retired items (the HTTP transport, the LXMF node, store-and-forward, the Python and UniFFI
bindings, the signed JSON envelope).

1. **Field hardening the old driver carried**: a seated canonical always announces; contact
   information is live, never last-stamped; a dead link is reaped on both sides; the link-storm
   and dial-claim guards; the seal's before-keys hold bound; decapsulation off the event loop
   behind admission caps for strangers; the link pool and dial gate; no single table or lock
   that wedges a busy node; dial and no-route backoff; an idle round that costs no store read;
   a receive loop that never waits on the host or the store; a named link-up timeout.
2. **Shaping**: identity, consent and chat ride the shaped tier, so day-one chat needs it. A
   layer between the seal and the link layer, with the load ladder and levers wired to it.
3. **NAT and direct links**: one-sided punch and the facilitator the host names.
4. **Interfaces beyond TCP.**
5. **Calls** and the budget controller (after the tag unless they are ready).
6. **Onion**: 47.1.

A feature ledger from every document and FSD, with one status per feature and nothing
unaccounted, is the check that this list is complete (section 8, when it lands).

## 6. What "done" is for 47.0

- No `serde_json` and no canonicalisation call on any path between nodes or into a signature.
- No persist type outside `store_port` and its adapter.
- Three nodes on the in-memory store converge on a set of rows under loss and reordering, with a
  wait retried and a `No` honoured.
- Two nodes on persist v62 do the same, when v62 compiles as a dependency.
- The wide lint lane is clean.

## 7. Risks

- **Persist v62 is not buildable yet.** The port and the in-memory store let edge finish its side
  first; the last step waits on persist.
- **Who signs edge's own rows in v62** (the route row, above all) is unanswered. The port has a
  verb for it; the adapter is filled when persist answers.
- **Fast deletion breaks things at the periphery.** That is accepted. It must not break the seal,
  attribution or the row carrier, and those have their witnesses kept through every stream.

## 8. The feature ledger

[`EDGE_47_FEATURE_LEDGER.md`](EDGE_47_FEATURE_LEDGER.md) lists every feature the 46 candidate had
(246 rows, from the documents, the changelog, the module tree and the test suites), each with one
status. At 2026-11-29: 63 built or kept, 39 planned for 47.0, 27 planned later, 24 retired, 10
moved to another component, and **83 unaccounted**. 47.0 is not tagged while a row is
unaccounted: each gets an owner and an order here, or is retired by name by the steward.

The unaccounted rows fall into these groups, with the lead's proposed disposition:

| Group | Rows (examples) | Proposed |
|---|---|---|
| Who makes room and chat rows | Chat producers and the seal under the room key; roster and membership producers; edge-side MLS with its state at rest and the openmls panic isolation; content-encryption occurrence; group content on blobs | **Ruled by the steward, 2026-11-29.** Edge owns the room cryptography and protocol as a `rooms` module over the port: MLS (group, welcome wrap, state at rest sealed under the store's one key root, panic isolation), the content seal, re-key on removal, the key wrap, file transfer. Persist owns every row producer. The server signs, calls persist's emitters and hands sealed bodies to and from `rooms`. Edge builds no row |
| Blobs and large files | Chunk scheduler, chunk-DAG pull, store gate, revocation at the bytes plane, durability for self and family files, the fountain swarm, multi-GiB transfer, file rename, file receipts | Return in 47.0 after rows replicate: a blob plane beside the row plane on the same links, with every gate decision the store's |
| Hidden groups | Scope-native addressing, scope lifecycle, cohort addressing, link plane separation, a scoped body on the identity link (one hop) | Return in 47.0 with shaping; needs a design on the new link layer |
| Field fixes not yet listed | Decapsulation off the event loop behind admission caps (#947); link pool and dial semaphore (#531/#532); registry wedge (#508); route and no-route backoff; an idle round costs zero store reads (#971); the receive loop never waits on the host or the store; responder link-up timeout; refused dial jittered | Added to section 5.2 item 1 |
| First contact and trust | A code's PQC commitment binds the key record a dial fetches (#964); baked genesis seats as bootstrap peers; the build-attestation bundle gate; owned devices exchanging directly; a relay serving an announced owner binding; the contact ladder and the invite gate; the short authentication string | Return in 47.0 with first contact, each checked against the new handshake first (some are now true by construction) |
| Replication economy and classes | Key-plane and send-set memos, one serve cursor for many consumers, egress class by row family (needs a store answer, not a parse), storage contention, touch claims, delivery mode | Return in 47.0 as needed by the single seat; the class question goes to persist |
| Host surface | Peer reach, transport stats and link list, device facts for shaping, suspend and resume, the iOS reader-pool default | Part of the new top level, in Rust |
| Tools | Benches and the instruction-count gate, the multi-container mesh harness, the build-manifest emitter, the log-citation test, the debug panic logger | Return before the tag; the harness first |
| Probably dead | The multimedia tier of v0.20; the Poisson emission discipline that link shaping replaced; the directory cache and its anti-entropy driver; the holonomic pyramid, wholeness witness and consent decay; the probe-pattern detector; the role-matrix gauntlet; the field-conformance harness; the seeder bridge; JSON wire forms for key boundary and cohort scope | **Open: the steward retires these by name, or they return** |

The ledger also checked the new modules against the rules of section 2. They pass on JSON,
canonicalisation, store types and compatibility code. It found these to fix: a store wait still
mapped to a retryable refusal in the adapter (becomes `Waiting` at integration); the hello set
sent unsealed to any dialler, including by a node that is unannounced; one slow link able to
stall the link event loop; announces not yet reaching the dial policy; the default seed custody a
file where the old one was the keystore; and leftovers of older wire versions in files kept whole.
The port in section 4 no longer has `enqueue_own`, `ack`, `own_rows` or `key_record_of`: the host
writes a node's own rows through the store, and the runtime only reads them.

## 9. Retired by the steward, 2026-11-29

The steward agreed the removal list below after the Constitution's two audits (what each removal
was for and what serves it now: [`EDGE_47_CC_INTENT_LEDGER.md`](EDGE_47_CC_INTENT_LEDGER.md);
what the text requires of edge: [`EDGE_47_CC_OBLIGATIONS.md`](EDGE_47_CC_OBLIGATIONS.md)) and the
caller evidence in [`EDGE_47_FILES_DESIGN.md`](EDGE_47_FILES_DESIGN.md) section 2B.6. These do
not return in edge. The ledger's rows for them read RETIRED.

| Retired | What it was for | What serves that now |
|---|---|---|
| The v0.20 multimedia tier | Takedowns, key grants and external content references as envelope contributions | Row kinds the store and the host own; the call stack carries media |
| The directory cache and its anti-entropy driver | Resolving keys and group addresses locally, never by a query | The store's replicated key records: a node holds the keys its audiences give it and reports an honest miss (ruled) |
| The fountain (erasure-coded) swarm; holder downweight | Durability of large content across holders | Plain multi-holder chunk pull, rarest first (the files design); erasure coding is not in the text |
| The older call leaves (spine, heal, join, delivered) | Earlier relay and repair for calls | The relay tree controller |
| The call capability negotiation | Telling an older peer from a newer one | Nothing needed: no older peer exists |
| The contextual-integrity record | Recording what was delivered and why | A rule on who a row reaches, enforced by the store's audience answer |
| JSON wire forms for key boundary and cohort scope | Naming a row's scope on the envelope | The same members on the row, and the store's audience answer |
| The role-matrix gauntlet, the field-conformance harness, the counting directory | Test instruments for the old mesh | Each module's tests, the formal models, the cross-artifact conformance suite |
| The holonomic set, in edge only | The census, the wholeness witness, the source-count gate, consent decay (Part 6) | Nothing yet. Required by the text; its functions over rows are kernel candidates for the steward to schedule. The old code and its conformance vectors stay reachable at `138f5afa` |
| The probe-pattern observer, in edge | Detecting an adversary's probing | Ruled by the steward: detection is required and lives in the server's lens crate over all the telemetry. Edge exposes typed telemetry for it (every refusal by its registered name, rate hits, the link or peer where known) and holds no detection logic |

Not retired, though once listed: the Poisson emission discipline (it is link shaping's schedule
and returns with shaping) and the seeder bridge (it moves to the host surface).

Already removed by earlier rulings: the HTTP transport, the LXMF node, store-and-forward, the
Python and UniFFI bindings, the signed JSON envelope and its typed messages, the older
replication wire, every compatibility path, and MLS on the wire for day one.
