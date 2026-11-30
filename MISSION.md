# MISSION — CIRISEdge

> Mission Driven Development (MDD): the FSD names *what* we build; this
> document names *why*, against the CIRIS Accord's objective ethical
> framework. Every component, every test, every PR cites against this
> file. Methodology: `~/CIRISAgent/FSD/MISSION_DRIVEN_DEVELOPMENT.md`
> and the overview at [ciris.ai/mdd](https://ciris.ai/mdd).

**Version**: 2.1
**Status**: written at v1.0.0 (Agent 3.0 / CEWP GA, 2026-05-30); the
shipped line is **v45.x** (v45.3.1 LTS: persist v61.4.4, CIRISVerify v22.2.4,
leviculum v0.34.0+ciris.5, CC 1.0-rc17, wire vocabulary v1.0.3 since v44.1.2). §11 is the
v1.0 record; the current threat surface is `docs/THREAT_MODEL.md`.
**This tree is 47**, a clean-break rebuild on persist v62 (candidate `76ec0c57`),
CIRISVerify v23.8.1 and leviculum v0.34.0+ciris.5, with no JSON between nodes and
rows carried as opaque `ceg-row/2` bytes. §1 to §9 and §14 describe the 47 tree;
§10 to §13 keep the record of the released line, with a note at the head of each.
What is built and what is owed is in `docs/FEATURES.md`.
**Date**: 2026-05-30 (status line 2026-11-29)

This is the reverse-engineered MDD charter for CIRISEdge: it maps the
four pillars — Mission (WHY) / Protocols (WHO) / Schemas (WHAT) / Logic
(HOW) — onto the code as it stands. Every claim is anchored to a file
path or constant; a reviewer should be able to grep from any sentence to
its implementation in under a minute. When the code drifts from the
doc, **the doc is wrong** — update it.

---

## 1. MISSION (WHY)

### 1.1 The Meta-Goal

The cornerstone, verbatim from the CIRIS Accord §VII (`~/CIRISAgent/ACCORD.md`):

> **Meta-Goal M-1** — Promote sustainable adaptive coherence: the living
> conditions under which diverse sentient beings may pursue their own
> flourishing in justice and wonder.

Every architectural decision in this repo is checked against M-1. The
Accord renders M-1 into six operationally-testable principles —
Beneficence, Non-maleficence, Integrity, Fidelity & Transparency,
Respect for Autonomy, Justice. CIRISEdge most directly serves
**Respect for Autonomy** ("honour the rights of agents to self-
determination") and **Justice** ("distribute benefits and burdens
equitably"): sovereign peers reaching each other over network media
*they* control — no broker, no DNS authority, no hyperscaler — is
autonomy rendered as transport; a LoRa or packet-radio deployment
being a first-class federation peer rather than a degraded tier is
Justice rendered as reach.

### 1.2 The cosmological floor — why a peer-to-peer wire is load-bearing

The vision beneath M-1 ([ciris.ai/vision](https://ciris.ai/vision)) is
**the corridor**: at every scale where coordination matters, healthy
systems sit in a band between over-rigidity (forced uniformity) and
fragmentation (no coherent cooperation). The corridor is governed by
one identity — `k_eff(k, ρ) = k / (1 + ρ(k−1))` — effective independent
dimensions collapse as correlation `ρ` rises. The federation's
Sybil-resistance (Proof of Benefit,
`~/CIRISAgent/FSD/PROOF_OF_BENEFIT_FEDERATION.md` §2.4) is an **N_eff
measurement** over the signed-evidence corpus; **N_eff is k_eff**.

CIRISEdge's place in that cosmology, rendered honestly:

- N_eff is only real if the peers being counted are **genuinely
  independent**. A federation of "distinct" peers that can only reach
  each other through a shared broker — a cloud load balancer, a DNS
  provider, a TLS authority — is not `k` independent dimensions. It is
  `k` deployments correlated through one chokepoint: `ρ → 1`,
  `k_eff → 1`. The broker is the correlation.
- **CIRISEdge is what keeps the peers separable.** Cryptographic
  addressing (the destination *is* the key, no name authority),
  multi-medium reach (TCP where it exists, LoRa / serial where it does
  not), peer-to-peer routing with no router-of-record — these are not
  features, they are what makes "two independent peers" a *physically
  true* statement rather than a diagram.
- A federation that cannot route a signed message between two sovereign
  peers without infrastructure CIRIS does not own has not failed to
  scale — it has failed to be *distributed at all*. Its N_eff is a
  fiction the broker could collapse at will.

The agent reasons; CIRISVerify makes it evidence; CIRISPersist makes
the evidence last; CIRISLens scores it — **CIRISEdge is what makes any
of it *audible to a peer that is not on the same machine*.** A signed
trace nobody can transmit between sovereign peers proves nothing.

### 1.3 What CIRISEdge is

One embeddable Rust crate that is every CIRIS peer's network edge: a
sealed, attributed link to each peer, and over it the signed rows the
store holds, the one device-join request, sealed envelopes, and a call's
realtime plane, over Reticulum, the only wire. A node links it as a
library (`crate-type = ["rlib"]`, `Cargo.toml`) and gets one transport
surface. In 47 the runtime is started with `Mesh::start` over a link
layer and a store port (`src/mesh/node.rs`, on the unmerged `s47/peer`
branch).

It is the **federation's transport primitive, one layer below the
substrate**: edge does not reason, score, store, build rows, or root
identity: it *carries signed rows between deployments as opaque bytes*,
asks the store who may have each one, and rejects the malformed frame
before anything is handed on.

### 1.3.1 CEWP context — edge as the transport tier of the seven-repo stack

CIRIS 3.0 is the **CIRIS Epistemic Web Platform (CEWP)** — a seven-repo
stack where each crate owns exactly one tier of the federation
substrate. v0.20.0 RC1 (CIRISEdge#51) is the cut that explicitly
anchors edge as the **transport tier**:

| Repo            | Tier                                          |
|-----------------|-----------------------------------------------|
| CIRISGUI        | UI / interaction surface                      |
| CIRISAgent      | reasoning / policy                            |
| CIRISNodeCore   | node-side service substrate (tasks, secrets)  |
| CIRISLensCore   | scoring / detection                           |
| CIRISRegistry   | federation-ratified release manifests         |
| CIRISPersist    | storage substrate (DB + canonicalize + keys)  |
| CIRISVerify     | crypto primitives (hardware signer / hybrid)  |
| **CIRISEdge**   | **transport: signed rows between peers**       |

The CEWP framing makes two claims load-bearing at the transport tier
(`FSD/FEDERATION_SCALING_MODEL.md` + `CIRISNodeCore/FSD/CEWP.md`):
**"no datacenters required"** and **"switching cost approaches zero"**.
Edge is the crate that has to actually make those true on the wire —
a federation whose transport silently forwards through one CDN is
neither datacenter-free nor switch-able. The CEWP framing is not a
new contract; it is a renaming of the v0.4.0 mission posture against
the v1.0 surface area.

### 1.4 Apophatic bound — what CIRISEdge will not be

CIRIS is partly defined by structural refusal. CIRISEdge's refusals are
sharp and load-bearing:

- **Not a verifier; never rolls its own crypto.** Edge calls CIRISVerify
  for every cryptographic primitive: the link handshake and the
  per-frame seal (`ciris_crypto::transit`, wrapped by
  `src/mesh/handshake.rs` and `src/mesh/seal.rs`), and the HPKE wrap
  and HKDF of the room keys (`src/rooms/keys.rs`, branch `s47/rooms`).
  A row's signature is checked at the store's door, not in edge. Edge
  takes ZERO direct deps on `ed25519` / `ml-dsa` / `sha2`-as-a-signer
  primitive crates for authentication. It canonicalizes nothing: a row
  is carried byte for byte and never decoded or re-encoded
  (`src/store_port.rs`, rule 1).
- **Not a key custodian of the federation key.** The federation
  Ed25519/ML-DSA seed lives behind `ciris_keyring`'s signer and **never
  enters edge's process memory**; in 47 edge signs no row at all (the
  host signs, persist produces every row). The node's link key, a
  32-byte X-Wing seed, is edge's to hold by default (a mode-0600 seed
  file, `src/mesh/keys.rs`), or the host hands the seed over, or the
  host keeps the decapsulation in a vault or hardware and edge never
  sees the seed. AV-17 (`docs/THREAT_MODEL.md`) was a heap-scan
  property test of the 46 signer and has no 47 counterpart yet.
- **Not a broker; not a router-of-record.** Edge is a peer-to-peer
  transport. It does not centralize routing, does not become the
  chokepoint §1.2 names. Peers compose *around* edge, never *into* it
  (`MISSION.md` §6 anti-pattern 6). If edge is doing its job it is
  invisible to operators and load-bearing to the federation.
- **Not a storage layer.** Edge carries rows; CIRISPersist stores
  them. There is no outbound queue: a node's own rows are written by
  the host through the store and reach their audience by replication.
  Every call into persist goes through one port (`src/store_port.rs`).
  Edge holds only bounded, local state: a forwarder's mailbox of
  sealed ciphertext for at most an hour-scale bound, and room key
  state that the store seals at rest.
- **Not a trust oracle.** Edge authenticates *origin*: a link is
  attributed to a peer only when the handshake's confirmation verifies
  against the route row the store holds for the destination that was
  dialled (`src/mesh/peer.rs`, branch `s47/peer`). It never *confers*
  trust, and it holds no Rooted state: what may cross before a peer is
  Rooted is the store's answer. The federation-wide invariant inherited
  from CIRISVerify#27/#28: every primitive authenticates origin; none
  authorizes. An attributed peer is a *known* peer, not a *trusted* one.
- **Not HTTP at all.** Reticulum is the only wire. The HTTP transport
  carried the retired JSON envelope and is removed in 47.

### 1.5 Multi-medium reach is not a tier

A federation primitive that can only run on hyperscaler TCP is not
pluralistic — it is a cloud dependency dressed as a federation. Edge's
`LinkLayer` trait (`src/mesh/link.rs`, branch `s47/link`) is
medium-agnostic by construction: the mesh above it sees reliable
messages and events, never a medium-specific type. A solar-powered LoRa
Pi at the edge of the grid is meant to be a **first-class federation
peer**, not a degraded mode. This is load-bearing for **Justice**: the
deployments that need M-1 most are precisely the ones a TCP-only design
excludes. In 47 today the Reticulum layer builds TCP interfaces only;
the other interfaces (Auto, UDP, Local, RNode, I²P) return before the
47.0 tag, and their cargo features stay declared meanwhile.

### 1.6 Fail-loud is a mission stance

Edge is the only crate in the stack that touches the
**adversary-controlled wire**. Where CIRISVerify fails *secure* and
CIRISPersist fails *honest*, CIRISEdge fails **loud**: it never drops a
message without naming why, to itself.

- **No unverified bytes reach the host or the store as verified.** A
  frame that does not open under the link seal closes the link; a row
  is handed to the store's door, which checks its signature; the
  join request's proof is checked by the door before the host's
  handler sees it (`src/mesh/request.rs`).
- **Every reject is a named token.** Each core returns a typed error or
  outcome with a stable token (`mesh_*`, `link_seal_*`, `own_route_*`,
  `mesh_mail_*`, `call_*`), counted in telemetry. What the *sender*
  is told is narrower, by ruling: a `Miss` never says why, so a node
  never reveals it holds a row the asker may not have; a stranger's
  refused request or envelope gets no answer (CIRISEdge#1056). A
  reject that is not named locally is a mission violation, not a
  tuning issue.
- **No-TOFU.** A dialler uses only the route whose destination hash
  equals the destination it dialled, so a Hello carrying another
  node's route never keys the link (AV-42; `src/mesh/peer.rs`). A dial
  from a contact code is to go through the store's checked admission
  before sealing, else fail closed (CIRISEdge#1049, not yet built).

---

## 2. PROTOCOLS (WHO)

The contract surface. Implementations may change; these change only
with deliberate cross-repo coordination.

- **The `LinkLayer` trait** (`src/mesh/link.rs`, branch `s47/link`):
  the medium abstraction: `dial`, `send` (one whole message, at most
  2 MiB), `close`, `announce`, `own_destination`, an event stream
  (`Up`, `Data`, `Closed`, `Announce`), and default methods for
  datagrams, egress age and `path_of`. `RnsLink` (`src/mesh/rns.rs`)
  implements it over leviculum; `MemNet` (`src/mesh/link/mem.rs`)
  implements it in memory for tests. The runtime holds an
  `Arc<dyn LinkLayer>`.
- **The `StorePort` trait** (`src/store_port.rs`): the ONE door
  between edge and its storage engine: bytes and two 32-byte ids in
  and out (`put`, `apply`, `get`, `has`, `since`, `may_receive`,
  `audience`, `node_route`, `node_at` and the rest). No persist type
  appears outside this module and its adapter
  (`src/store_port/persist.rs`, branch `s47/adapter`). Its rules are
  the contract: bytes in equal bytes out; the transport never decides
  who may have a row; a wait is never a refusal.
- **The hop-local frames** (`src/mesh/frame.rs`): fixed big-endian
  layouts `magic[4] || version[1] || body`: Hello, Have, Want, Row,
  Miss, Request, Response on the base, and the sealed-envelope and call
  frames on their branches. A frame is not signed; the link seal
  authenticates it. A change is a coordinated wire break.
- **The link handshake and seal**: CIRISVerify's `CTKX` version 2
  and its reference seal frame version `0x02`, driven by
  `src/mesh/handshake.rs` and `src/mesh/seal.rs`. Their known answers
  are CIRISVerify's.
- **The one opaque request** (`src/mesh/request.rs`): the device-join
  request of CC 3.2, kind `0x0000_0002`. Edge keeps no registry of
  kinds: it carries the number and hands the bytes to the one handler
  the host installs. Every other thing one node says to another is a
  row, a sealed envelope, or call media.
- **The CIRISVerify primitives edge consumes as contracts**:
  `ciris_crypto::transit` (handshake and seal) and `ciris_crypto::hpke`
  (room key wraps), at v23.8.1. Edge calls the authority; it never
  re-implements it.
- **The Leviculum stack** — the Reticulum transport is built on
  `leviculum-core` + `leviculum-std`, consumed from the
  `CIRISAI/leviculum` fork at `v0.34.0+ciris.5` (`Cargo.toml`; OQ-07
  closure; Beechat's reticulum-rs was spiked and rejected for a broken
  link data path).
- **No language bindings.** The PyO3 binding, the UniFFI surface and
  the PyCapsule cohabitation surface are removed in 47. The host API is
  Rust (`MeshHandle`, `src/mesh/node.rs`).

## 3. SCHEMAS (WHAT)

**Bytes that two nodes must agree on are the mission-load-bearing
schemas.** A signature proves nothing if a carrier changes the bytes it
covers; ambiguity is how a buggy peer or a Sybil claims something a
peer never said.

- **A signed row is `ceg-row/2`, carried as bytes** (a COSE_Sign1
  statement). Edge never decodes it, never re-encodes it, never wraps
  it in a second signature and never reads a member out of it
  (`src/store_port.rs`, rules 1 and 5). Its form is the store's and
  CIRISVerify's, not edge's.
- **No JSON and no canonicalization between nodes.** Nothing edge says
  hop to hop, and nothing that goes into a signature, is JSON or JCS.
  Control is a fixed binary layout authenticated by the link seal.
  Local files, logs and host status strings may stay JSON.
- **The frame decoder is the schema gate** (`src/mesh/frame.rs`): it
  checks every length against its limit and against the bytes that
  remain before it takes anything, refuses an unknown magic or version
  by name, and refuses a trailing byte.
- **The request proof's preimage** (`request_proof_preimage`,
  `src/mesh/request.rs`): a domain label, the request id, the kind,
  the recipient's key id and the payload's hash, length-prefixed so
  the field boundaries cannot be confused; golden bytes pin it.
- **No schema-version allowlist.** There is no older peer to stay
  compatible with; a frame carries its own version byte and an unknown
  one is refused.

**The mandate:** a frame layout, the request proof preimage, or a
domain label change is a coordinated, versioned wire break, never a
casual edit. The plan and its wire rulings live in
`FSD/EDGE_47_CLEAN_MESH.md` on the planning branch; downstream
consumers pin against tagged commits.

## 4. LOGIC (HOW)

- **Link bring-up** (`src/mesh/peer.rs`, branch `s47/peer`): raw link
  → the dialler's 37-byte link-open frame → the dialled end's plain
  Hello (its route row's statements) → the dialler uses only the route
  whose destination hash equals the one it dialled → the `CTKX` v2
  handshake → every frame sealed → attribution only when a
  confirmation verifies (a first-contact link is promoted first). A
  frame before keying, a plain frame after keying, or a tampered sealed
  frame closes the link.
- **Replication** (`src/mesh/replicate.rs`, branch `s47/replicate`):
  advertise the store's feed from a cursor, asking `may_receive` for
  this peer for each item; want what is not held, within a bounded
  in-flight set; serve a want only after asking `may_receive` again;
  hand each wanted row to the store untouched. A `Miss` never says why.
  A wait is retried, never booked as a refusal; only a final refusal
  ends an id for the session.
- **The request door** (`src/mesh/request.rs`): cheap checks before
  the signature, so a flood never reaches it: the per-link rate, the
  node-wide ceiling, a repeated id, the signature, then the per-key
  rate on the verified key (the order ruled in CIRISEdge#1047; the
  base branch still has the text's older order).
- **The store's answers decide**: who may receive a row, whether a row
  is held, where a node's route is. Edge's own selectors and gate
  chains of 46 are deleted, not ported.
- **The Reticulum transport** (`src/mesh/rns.rs`, branch `s47/link`):
  a leviculum `ReticulumNode`; one whole message at a time on a link's
  Channel, cut into `CFRG` fragments above one Channel message; the
  local Reticulum identity is a routing-tier identity, distinct from
  the federation signing key and from the X-Wing link key.

## 5. Test categories — every test answers a mission question

Per MDD §"Testing Standards": tests verify *mission-aligned outcomes*,
not just "no error returned."

| Category | Mission question | Examples |
|---|---|---|
| **Wire correctness** | Did we transmit what the sender said? | `bytes_applied_at_the_receiver_equal_bytes_put_at_the_sender_for_a_64_kib_row` (`mesh::replicate`); `a_statement_comes_out_byte_identical_for_a_64_kib_pseudo_random_body` (`mesh::frame`) |
| **Seal enforcement** | Did we reject the malformed before anything acted on it? | `a_flipped_bit_anywhere_in_a_frame_is_refused` (`mesh::seal`); `peer_a_tampered_sealed_frame_closes_the_link` (`mesh::peer`) |
| **Replay rejection** | Is the on-wire replay window sound? | `a_repeat_is_refused_and_an_out_of_order_frame_in_the_window_opens_once` (`mesh::seal`) |
| **Authenticated attribution** | Can a peer pass for another node? | `peer_a_hello_with_another_nodes_route_does_not_key_the_link`, `peer_a_wrong_transit_key_in_the_hello_never_attributes_anything` (`mesh::peer`) |
| **Audience** | Does a row reach only those the store names? | `a_row_outside_the_audience_is_never_named_and_a_narrowed_one_is_a_miss` (`mesh::replicate`) |
| **A wait is not a refusal** | Is a row that waits for its dependency ever booked against anyone? | `a_held_row_is_kept_not_booked_and_admitted_when_its_dependency_arrives` (`mesh::replicate`) |
| **Spec drift** | Does edge fail loud on an unknown wire version? | `an_unknown_magic_or_version_is_refused_and_peek_routes_by_magic` (`mesh::frame`) |

A PR that adds a feature without the test answering its mission
question is not done. Test absence is mission drift.

## 6. Anti-patterns that fail MDD review

Rejected on mission grounds, not style:

1. **Untyped wire surfaces.** `serde_json::Value`, or an unchecked
   length, past the frame decoder. Every frame is a fixed layout; the
   decoder is the schema gate. A row is the one deliberate exception:
   it stays opaque bytes, and nothing parses it.
2. **Parsing, re-encoding or canonicalizing a row.** A row is carried
   byte for byte; a question about it goes to the store.
3. **Edge holding the federation seed.** The federation seed stays
   behind `ciris-keyring`'s signer; edge never holds it. (The X-Wing
   link seed is a separate key with its own custody choices, §1.4.)
4. **Crypto implemented outside the CIRISVerify authority.** A direct
   `ed25519` / `ml-dsa` signing-primitive dependency. Edge calls
   ciris-keyring / ciris-crypto; it never rolls its own.
5. **An HTTP or other cloud-only transport.** A federation primitive
   that cannot run on LoRa is a cloud dependency (§1.5). Reticulum is
   the only wire.
6. **Per-peer special cases in the mesh.** Edge is one shape. A peer
   that needs more composes around edge; a per-peer branch in the
   frame path fails review.
7. **An unnamed drop.** Every reject is a named, counted token (§1.6).
   A swallowed error is a mission violation. (Telling the sender is
   another matter: a `Miss` and a refusal to a stranger say nothing,
   by ruling.)
8. **Trust-on-first-use.** Keying a link to a route that is not the
   dialled destination's, or deciding in edge who may have a row
   (AV-42; plan rule 4).
9. **A test that asserts only "no error returned."** Tests verify
   mission outcomes — the right signature *rejected*, the right spoof
   *detected* (§5).

## 7. Failure modes — when the mission is at risk

| Symptom | Mission risk | Mitigation |
|---|---|---|
| A cloud-only transport is added | Pluralistic-compatibility regression: edge becomes a cloud dependency | Reticulum is the only wire (§1.5) |
| Edge process holds the federation key's bytes (coredump / debugger) | Key-leak surface returns | Edge signs no row; the federation signer stays in `ciris-keyring` |
| Rejects stop being named | Federation trust degrades to "trust me" | A token per failure, counted in telemetry (§1.6) |
| A Hello's route keys a link to another node | AV-42: a Sybil intercepts a peer's traffic | The route used must have the dialled destination hash (`mesh::peer` tests) |
| The mesh grows a per-peer branch | "One shape, many peers" erodes into spec coupling | PR review rejects per-peer branches; peer logic stays in the host crate |
| A frame layout or proof preimage is edited without a version break | Cross-repo wire drift | Golden-byte tests on every frame and on the request proof preimage |
| Edge re-implements a crypto rule, or re-encodes a row | Byte-stable behavior drifts from the authority | `cargo deny` + review: no direct signing-primitive deps; rows stay opaque bytes |
| A store wait is booked as a refusal | A row (the halt among them) is given up for good | `Waiting` is never a refusal (`store_port` rule 3); CIRISEdge#1038 |

## 8. Constant alignment — the review heuristic

When CIRISEdge code crosses a reviewer's eyes, they ask:

1. **Seal and door ordering**: does any byte reach the store or the
   host before the link seal opened it, and before the request door's
   cheap checks and proof passed? Does a row reach the store untouched?
2. **Crypto authority**: is every cryptographic primitive behind
   CIRISVerify (ciris-keyring / ciris-crypto), and is no row ever
   re-encoded? A new direct primitive dep is a red flag.
3. **Key boundary**: does the federation seed stay behind
   `ciris-keyring`? Edge signs no row.
4. **Fail-loud**: under any new failure mode, is the reject a named,
   counted token? (§1.6)
5. **Store decides**: does any new code decide who may have a row,
   instead of asking the store?
6. **Multi-medium**: does this stay medium-agnostic? A medium-specific
   type in the public API fails review on Justice grounds (§1.5).
7. **Origin vs trust**: does this keep authenticating-origin separate
   from conferring-trust? An attributed peer is *known*, not *trusted*.

## 9. Federation context

CIRISEdge does not stand alone. The authoritative federation map is
`~/CIRISAgent/FSD/PROOF_OF_BENEFIT_FEDERATION.md`.

- **CIRISAgent** reasons and emits signed traces. **CIRISVerify** is the
  identity/integrity root that makes them evidence. **CIRISPersist**
  carries that evidence durably. **CIRISLens** scores it and runs the
  Coherence Ratchet. **CIRISNodeCore** runs federation consensus.
  **CIRISEdge** is the wire between every pair of them: sealed,
  attributed links, and signed rows carried as bytes to the audience
  the store names.
- Edge consumes CIRISVerify for the handshake, the seal and the room
  key wraps (`ciris-crypto`), and CIRISPersist through one port
  (`src/store_port.rs`) for every question about a row: admission,
  audience, held rows, routes. It is a *consumer* of both authorities,
  never a re-implementer. The server signs a node's rows and calls
  persist's producers.
- **CIRIS 3.0 critical path (historical):** `CIRISVerify#27 →
  CIRISPersist rooting → CIRISEdge resolver → fleet enforcement`. The
  authenticated `PeerResolver` (CIRISEdge#15, shipped v0.4.0) was the
  CIRISEdge node of that path; in 47 its role is link attribution
  against the store's route row.
- **The 47 critical path:** kernel 0.5.1, then a persist v62 candidate
  on it, then edge 47 on that candidate, then server 0.6, then the
  ceremony and persist v62.1, then the agent and the client
  (`FSD/EDGE_47_CLEAN_MESH.md` §3).
- The Reticulum stack is Leviculum, consumed from the
  `CIRISAI/leviculum` fork — a CIRIS-maintained fork that strips
  upstream's dead integ-harness submodules so the repo resolves as a
  cargo git dependency.

## 10. License-locked mission preservation

CIRISEdge is **AGPL-3.0-or-later** (`Cargo.toml`), matching the rest of
the federation stack. This is a mission decision, not a licensing one:
edge is the crate on the adversary-controlled wire — anyone reasoning
about whether a CIRIS-derived deployment preserves M-1 must be able to
audit every line of the transport. A fork that wants to remove
verify-at-the-wire, collapse the key boundary, accept untyped messages,
or reintroduce trust-on-first-use must publish that fork under the same
license, making the divergence auditable. The Accord acknowledges no
detector is complete; the only counterweight is **legibility under
audit**. AGPL makes that structurally enforceable, not socially
expected.

The v0.16.0 wire-compliance fields anchor here. `testimonial_witness`
(CIRISEdge#37, FSD-002 §3.6.3 v1.4 + §5.14) is a **preservation
primitive**: edge propagates whatever the joint-correlation tier
(lens-core detectors, ratchet-conscience evaluators, registry
attesters) signs into the envelope, verbatim, and signs the bytes
under its forwarding key — but it does NOT interpret the payload.
That asymmetry is M-1 rendered as architecture: the wire surface
must carry every witness a future detector class will need to make
visible (Fidelity & Transparency — the audit chain must never
silently drop attestation traffic), and the wire crate must never
silently re-interpret what a higher tier has signed (Respect for
Autonomy — the policy tier owns its own meaning, edge is reach not
gate). `key_boundary:{scope}` (CIRISEdge#38 + D26, FSD-002 §3.4)
extends edge's load-bearing AV-17 invariant (no seed bytes in edge's
heap; see `docs/THREAT_MODEL.md` §AV-17) with a wire-form scope slot
— `process` (the v0.15.x default), `tenant`, `channel`, `cohort`,
`data_class` — so a multi-tenant or per-cohort deployment can express
its key isolation contract on the wire without a wire break. The
v0.16.0 cut lands the slot's wire shape only; future enforcement
(binding signatures to a scope at verify time) is a v0.16.1+ scope
and intentionally does not touch the substrate today. Together these
fields make CIRISEdge legibly compliant with the CIRIS 3.0 protocol
surface, in the AGPL letter as well as the apophatic spirit of §1.4.

*47 note:* the paragraph above records the released line. The
`testimonial_witness` and `key_boundary:{scope}` fields were members of
the signed JSON envelope, which 47 removes; their JSON wire forms are
retired by the steward (`FSD/EDGE_47_CLEAN_MESH.md` §9). The same members
now sit on the row, and the store's audience answer enforces scope. Edge
still carries every witness a higher tier signs, verbatim, because it
carries every row as bytes and interprets none.

## 11. Architectural surfaces shipped v0.5.0 → v1.0.0 GA

*47 note:* this section is the record of the released line. None of the
files it cites is in the 47 tree. The link lifecycle and the canonical-peer
invariant return in other forms (`docs/FEATURES.md` sections 1 and 3); the
HTTPS transport, the UniFFI and PyO3 surfaces, cohort-scope enforcement in
edge, the trust short-circuit and the L0/L1 `AgentMode` vocabulary are
removed. Forwarding for others (transport-node mode) is in 47, off by
default; CIRISEdge#1053 rules it on for an owned node.

**v1.0.0 GA — Agent 3.0 / CEWP**: CIRISEdge ships as the **federation
transport tier of the seven-repo CIRIS Epistemic Web Platform** (CEWP)
Agent 3.0 stack. Reticulum (canonical mesh, multi-medium reach over
TCP / UDP / RNode-LoRa / Local-AF_UNIX / I²P / AutoInterface) and
HTTPS (mTLS + bearer-token + dev self-signed) are both production-
grade, byte-equivalent transports carrying every `MessageType::*`
variant the registry defines. The substrate is locked at
**ciris-persist v3.6.3** + **ciris-verify v4.4.2** — the CEWP-aligned
pin matrix the conformance harness drives. ~417 tests pass across the
verify / replay / authenticated-resolution / links / routing /
peer-mgmt / SAS / cohort-scope / trust-short-circuit / multimedia /
cohabitation / UniFFI / HTTPS-init surfaces. The seven AV-43 → AV-49
invariants below are the v1.0 security contract — see
`docs/THREAT_MODEL.md`.

The v0.4.0 reverse-engineering pass anchored the v1.0-prep architecture
floor — verify pipeline, durable outbound, Reticulum + HTTP transports,
authenticated `PeerResolver` cold-start (AV-42). The minors between
v0.4.0 and v1.0.0 GA added load-bearing surfaces that the v1.0 doc
contract must name explicitly. v0.20.0 RC1 (CIRISEdge#51) was the
last infrastructure cut, v0.20.1 the last feature cut (multimedia
#52), v1.0.0 is the GA ship. Each surface is anchored to its primary
implementation file:

- **Link lifecycle primitive** (v0.14.0 CIRISEdge#32,
  `src/transport/reticulum.rs::link_open` / `link_teardown` /
  `link_request`; `src/events.rs::LinkEvent`) — Reticulum's Link
  becomes an operator-visible lifecycle: `link_open(dest_hash)` →
  `LinkEstablished` event → typed `LinkId` returned → `link_request`
  / `link_teardown` over the established link → `LinkDropped` event on
  close. Links carry encrypted Curve25519-derived DH keys per
  connection (Reticulum-native, not edge-defined); they are
  **security-relevant because traffic over a Link is encrypted under
  a per-connection key derived from both endpoints' transport
  identities** — Reticulum's `LinkEstablished` is the point past which
  bytes are no longer wire-readable to a passive adversary. Edge
  exposes the lifecycle through `EdgeLinkInfo` + `EdgeLinkState`
  (`src/ffi/uniffi_types.rs`) so operators can see which peers
  currently have a live link, when it established, and tear stale
  links down.
- **Routing-table FFI primitives** (v0.15.0 CIRISEdge#33,
  `src/ffi/uniffi_impl_routing.rs`) — six routing surfaces exposed
  for operator visibility + policy: `routing_path_table` /
  `routing_path_to` / `routing_path_request` / `routing_path_drop` /
  `routing_path_drop_via` (Reticulum's announced-paths view);
  `routing_blackhole_list` / `_add` / `_remove` /
  `_prune_expired` (operator deny-list, per-Reticulum-identity);
  `routing_rate_table` (per-source rate-limit decay view);
  `routing_tunnels` / `routing_transport_uptime` /
  `routing_transport_id`; `routing_announce_table` (in-flight
  announces); `routing_reverse_table` (reverse path-resolution
  cache). The blackhole surface is the architecturally-interesting
  one: it is **local operator policy, not federation attestation**
  — see AV-46. v0.16.1 (CIRISEdge#33 follow-up + CIRISPersist#120)
  flipped blackhole storage from in-memory
  `Arc<RwLock<HashMap<Vec<u8>, BlackholeRecord>>>` to durable
  persist-backed `Arc<dyn BlackholeRules>` over the V052
  `cirislens.blackhole_rules` table; operator-set rules now survive
  process restarts.
- **Peer-mgmt mutation surface** (v0.15.1 CIRISEdge#26,
  `src/ffi/uniffi_impl.rs::peer_add` / `peer_remove` /
  `peer_set_alias` / `peer_set_trust` / `peer_set_notes` /
  `peer_set_policy`) — six peer-CRUD methods wiring persist v3.1.0's
  `FederationDirectory` mutation surface (CIRISPersist#117). The
  typed `EdgePeerTrust` enum (`Untrusted` / `Trusted` / `Restricted`
  / `Blocked`) mirrors persist's `TrustClass`. **TrustClass is
  operator opinion, not federation attestation** — a peer marked
  `Blocked` locally is not being attested-against by the federation;
  see AV-46. The opinion lives in persist's `federation_peer_metadata`
  sibling table (per CIRISPersist#117 — not folded into
  `federation_keys`), preserving the "federation directory is about
  identity, operator metadata is about policy" separation.
- **testimonial_witness preservation primitive** (v0.16.0
  CIRISEdge#37, FSD-002 §3.6.3 v1.4, `src/messages/mod.rs::
  TestimonialWitness`; round-trip pinned by
  `tests/testimonial_witness_round_trip.rs`) — `EdgeEnvelope` now
  carries an optional `testimonial_witness: Option<TestimonialWitness>`
  field. Edge forwards the value verbatim across federation forwarding
  and signs it as part of canonical envelope bytes; edge does **not**
  interpret the opaque `payload`. The asymmetry is M-1 rendered as
  architecture and is treated in detail in §10 above + AV-44 below.
- **key_boundary `{scope}` slot** (v0.16.0 CIRISEdge#38,
  `src/key_boundary.rs::KeyBoundaryScope`) — wire-form scope slot
  extending the AV-17 invariant string. Wire form:
  `key_boundary:{process|tenant|channel|cohort|data_class}:no_seed_in_heap`.
  The AV-17 process-level invariant (no seed in edge's heap) is
  **unchanged at v0.16.0 — scope-irrespective**. The slot is wire-form
  only at v0.16.0 / v0.17.0; signature-to-scope binding enforcement
  is v0.16.1+ scope. Treated in detail in §10 above + AV-45 below.
- **SAS deterministic UX helper** (v0.17.0 CIRISEdge#47,
  `src/sas.rs::peer_sas_words` / `peer_sas_digits`) — a deterministic,
  order-independent representation of `(local_pub, peer_pub,
  CIRIS_SAS_PROTOCOL_CONSTANT)` that two operators can verbally
  confirm out-of-band to verify they share the same peer identity
  (MITM-resistant elevation from `EdgePeerTrust::Untrusted` to
  `Trusted`). The recipe is `H(sorted(local_pub ‖ peer_pub) ‖
  CIRIS_SAS_PROTOCOL_CONSTANT)` with the protocol constant locked as
  `ciris-edge::peer-sas::v1\0` (`src/sas.rs::CIRIS_SAS_PROTOCOL_CONSTANT`,
  pinned by `tests::peer_sas_protocol_constant_locked`). BIP39 English
  wordlist; default 5 words ≈ 55 bits, default 6 digits ≈ 20 bits —
  consumer picks the tier their UX channel supports. The order-
  independence (`sort_unstable` before hashing) guarantees both peers
  compute the same SAS regardless of who is "local" — critical for an
  out-of-band verbal-confirmation UX.
- **Canonical-peer invariant** (CIRISEdge#46, scheduled v0.18.0 —
  anchored here as a v0.17.1 documented requirement so v1.0-prep
  consumers can rely on the contract shape). Bootstrap peers (the
  canonical CIRIS infrastructure roster — e.g. `agents.ciris.ai`) are
  re-seeded into `federation_peer_metadata` on every Edge start; the
  operator can flip their trust state (`Untrusted` / `Blocked`) and
  that flip survives restarts; the operator **cannot** permanently
  remove a canonical peer — `peer_remove(handle, hard=true)` on a
  canonical peer returns typed `CANNOT_REMOVE_CANONICAL_PEER` and
  `EdgePeerInfo` gains a `canonical: bool` field. This aligns with
  Reticulum's structural distinction between propagation nodes (the
  infrastructure roster) and peers (operator-controlled trust
  relationships). The wiring lands at v0.18.0; the invariant is
  documented now (and threat-modeled in §AV-canonical-peer below) so
  downstream substrate consumers can pin against the contract before
  the wire-up ships.
- **Cohort scope enforcement** (v0.19.1 CIRISEdge#48-A,
  `src/cohort_scope.rs::CohortScope` +
  `src/edge.rs::enforce_federation_class_scope` /
  `enforce_point_to_point_scope`, pinned by
  `tests/cohort_scope_refusal.rs` and
  `tests/cohort_scope_persist_backed.rs`) — edge structurally
  enforces the wire-format locality dividend at outbound_enqueue:
  self/family-scoped Contributions never leave the producer's
  enclosing federation. `Delivery::Federation` /
  `Delivery::Mandatory` refuse any restricted scope (`SelfOnly` /
  `Family` / `Cohort`); point-to-point (`Ephemeral` / `Durable`)
  refuse when the recipient is not authorized for the scope. The
  consumer-side symmetric check at `dispatch_inbound` rejects
  inbound envelopes whose claimed scope doesn't match the sender's
  directory-recorded scope and emits a moderation-signal
  `cohort_scope_violation` resource event. Default is `Strict` —
  wire-format invariant per FSD `FEDERATION_SCALING_MODEL.md`;
  `WarnOnly` / `Off` are migration gradients.
  **v0.19.6 (CIRISEdge#48-A completion)** — the v0.19.1
  in-process `cohort_membership` HashMap registry is REMOVED.
  Per-peer cohort_scope source of truth moves to persist's
  `federation_peer_metadata.policy_blob.cohort_scope` field
  (CIRISPersist#127, v3.4.1). Operators declare scope via
  `Engine::update_peer_policy(key_id, PeerPolicyBlob::new(json!(
  {"cohort_scope": {"kind": "self"|"family"|"public"} OR
  {"kind": "cohort", "cohort_id": "..."}})))`; edge consumes it via
  `FederationDirectory::peer_metadata_for(key_id)` at both
  producer-side `enforce_point_to_point_scope` and consumer-side
  `dispatch_inbound`. The v0.19.1 deferred `Cohort{id}` consumer
  arm lands at v0.19.6 — the same persist lookup drives every
  restricted variant.
- **Trust short-circuit at dispatch_inbound** (v0.19.6 CIRISEdge#48-B,
  `src/edge.rs::dispatch_inbound` (trust gate hook) +
  `EdgeConfig::trust_threshold` + `EdgeConfig::trust_short_circuit_enabled`
  + `EdgeBuilder::trust_scoring`, pinned by
  `tests/trust_short_circuit.rs`) — edge consumes persist's
  `TrustScoring` trait (CIRISPersist#123, v3.4.0) at the inbound
  dispatch boundary. After signature verify (the substrate gate
  stays first; verify still runs so persist's scoring surface
  sees the corpus) and BEFORE handler dispatch, the dispatcher
  resolves the verified `signing_key_id`'s trust score and DROPS
  the envelope when the score falls below `trust_threshold`. The
  drop fires a typed `EventKind::TrustShortCircuited` moderation
  signal on the EventBus resource channel (same fan-in as
  `cohort_scope_violation`), so lens-core can downweight the
  offender's emission cadence at the policy tier; the
  `EdgeMetrics::inbound_dropped_low_trust` counter increments for
  operator observability. Default `trust_threshold = 0.0` —
  bootstrap-permissive (the code path skips the scoring resolver
  entirely at `≤ 0.0`, matching persist's `AdmissionGate::check`
  discipline). The effective check is the AND of (`enabled`,
  `threshold > 0.0`, `Arc<dyn TrustScoring>` wired); any one
  disabled means no drop fires — the belt-and-suspenders shape
  prevents a misconfigured deployment from silently rejecting
  every envelope.
  **v0.20.0 RC1 (CIRISEdge#51 / CIRISPersist#129)** — the v0.19.6
  cohabitation-deferral residual is closed. Persist v3.5.1 shipped
  the 7th cohabitation capsule (`Engine::trust_scoring_capsule`,
  name tag `ciris_persist::trust_scoring`); v0.20.0 RC1 consumes it
  via `src/ffi/pyo3.rs::extract_trust_scoring`. The cohab pyo3 init
  path now auto-derives the `Arc<dyn TrustScoring>` from the
  engine's installed `AdmissionGate` and falls back to the
  bootstrap-permissive `None` posture (matching `trust_threshold =
  0.0`) when the typed `ValueError("trust_scoring_unavailable")`
  fires — no `AdmissionGate` installed means no gate.
- **CEWP L0/L1 tier vocabulary** (v0.20.0 RC1 CIRISEdge#51,
  `src/edge.rs::AgentMode::{default_disk_budget_bytes,default_trust_recursion_depth}`
  + `EdgeConfig::{disk_budget_bytes,trust_recursion_depth}` +
  `src/ffi/pyo3.rs::init_edge_runtime` (the `disk_budget_bytes` +
  `trust_recursion_depth` optional kwargs), pinned by
  `tests/agent_mode_init.rs` and `tests/trust_recursion_depth_wired.rs`)
  — `AgentMode` extends from v0.18.0's listener-bound + outbound-
  queue-cap mapping to the full CEWP L0/L1 tier vocabulary per FSD
  `FEDERATION_SCALING_MODEL.md` + CIRISNodeCore `FSD/CEWP.md`:

  | Mode     | Listener | Out-queue | Disk budget | Trust recursion |
  |----------|----------|-----------|-------------|-----------------|
  | Client   | no       | 256       | 0           | 0               |
  | Proxy    | yes      | 4096      | 256 GB (L0) | 0 (strict)      |
  | Server   | yes      | 65536     | 1 TB (L1)   | 1 (FoF)         |

  `disk_budget_bytes` is **advisory at the edge tier** — persist or
  the host consults `Edge::disk_budget_bytes()` to enforce capacity-
  gated admission; edge does not store anything (apophatic bound
  §1.4 "Not a storage layer"). `trust_recursion_depth` is
  **consulted** at `dispatch_inbound`'s short-circuit as the
  `recursion_depth` argument to `TrustScoring::trust_score`
  (replacing v0.19.6's hardcoded `0`). Operator overrides on
  `init_edge_runtime` allow per-deployment tuning — a curated
  server may pin depth = 0 even though L1 default is 1, and a
  storage-constrained proxy may shrink its 256 GB budget to a
  per-deployment cap. L2+ depths deferred to a post-v1.0 cut.
- **HTTPS production-grade hardening** (v0.18.1 CIRISEdge#23,
  `src/transport/http.rs::HttpsTransport` + `HttpServerConfig` +
  `HttpClientConfig` + `BearerTokenAuth` + `FederationCnVerifier`,
  per-MessageType round-trip pinned by
  `tests/https_per_messagetype_roundtrip.rs`, deployment guide in
  `docs/HTTPS_DEPLOYMENT.md`). HTTPS is no longer the degraded path; it
  carries every `MessageType::*` variant byte-equivalent to Reticulum.
  Operators choose the medium that fits their deployment substrate
  without sacrificing wire fidelity — managed-Kubernetes deployments
  reach the federation through bearer-token-authenticated HTTPS over a
  CDN-terminated ingress; air-gapped operator-controlled hosts reach
  it through mTLS-authenticated HTTPS where the cert's Subject CN +
  SPKI must match a `federation_keys` row (the
  `FederationCnVerifier`); local dev uses a self-signed cert minted
  via `rcgen` with a loud `DEV_ONLY` `tracing::warn!` on bind. The
  threat-model invariants AV-43 (cohabitation key isolation) and AV-46
  (peer-mgmt opinion-vs-attestation) hold across all three paths: the
  cryptographic root is persist's federation-attested
  `federation_keys` directory, not a CA chain or operator-local
  `TrustClass` opinion.
- **HTTPS Python-init parity** (v0.19.3 CIRISEdge#49,
  `src/ffi/pyo3.rs::init_edge_runtime` + `src/transport/http.rs::HttpsInitParams`
  + `src/transport/http.rs::mint_dev_self_signed_pair`,
  cross-wheel contract pinned by `tests/https_pyedge_init.rs`,
  deployment guide in `docs/HTTPS_DEPLOYMENT.md` §5). The v0.18.1
  HTTPS surface is now reachable from the Python init boundary —
  six new optional kwargs (`https_listen_addr` / `https_tls_cert_path`
  / `https_tls_key_path` / `https_mtls_required` /
  `https_bearer_secret` / `https_dev_self_signed`) plus
  `disable_reticulum` cover the four deployment cells the
  CIRISConformance v0.19.3+ harness (#3 + #4) drives:
  Reticulum-only (default), Reticulum + HTTPS coexistence,
  HTTPS-only (`disable_reticulum=True`), and HTTPS-with-mTLS.
  Validation is typed: `dev_self_signed=True` + cert paths
  yields `ValueError("conflicting TLS config: ...")`. The
  dev-cert mint uses a deterministic seed derived from
  `SHA-256("ciris-edge::dev-self-signed::v1\0" ‖ federation_key_id)` —
  **NOT** the federation seed (AV-17 preserved). v0.19.3 is the
  cross-wheel boundary closure for HTTPS; the Rust mechanism was
  finished at v0.18.1.
- **Reticulum Transport-node mode** (v5.0 CIRISEdge#168,
  `src/transport/reticulum.rs::ReticulumTransportConfig::enable_transport`
  + `init_edge_runtime`'s `enable_transport` kwarg) — the load-bearing
  half of the §24 NAT-traversal set. A NAT'd / mobile edge opens ONE
  outbound `TCPClientInterface` to a public fabric node; when that
  public node runs in Transport-node mode it **forwards inbound packets
  destined for the mobile identity back down the warm outbound link**,
  so NAT traversal actually works. The bool maps to upstream RNS's
  `[reticulum] enable_transport` and to leviculum's
  `ReticulumNodeBuilder::enable_transport`; edge calls the builder knob
  explicitly so the config's leaf-node default (`false`) is honoured —
  a mobile edge does NOT relay for strangers unless an operator opts in.
  A public fabric node (CIRISServer binding `0.0.0.0:4242`) sets it to
  `True`. The companion half (LXMF propagation / store-and-forward for
  asleep mobiles, CIRISEdge#169) lands alongside it.

## 12. Holonomic federation seal (v4.0)

*47 note:* this section is the record of the released line. The steward
retired the holonomic set in edge on 2026-11-29 (the census, the wholeness
witness, the source-count gate, consent decay), and the fountain swarm with
it; the deterministic ALM topology is owed after day one
(CIRISEdge#1057). Nothing in 47 serves these yet: their functions over rows
are kernel candidates for the steward to schedule, and the old code and its
conformance vectors stay reachable at `138f5afa`
(`FSD/EDGE_47_CLEAN_MESH.md` §9).

**v4.0 = CEWP-1.0 — the CEWP holonomic federation seal.**

The v0.5.0 → v3.10.0 progression assembled the substrate; v4.0 seals
the property that the substrate is in service of: **graceful
reconstitution from any sufficient fragment**.

### What "holonomic federation" names

A *holographic* substrate gives graceful degradation under loss —
any fragment reconstructs the whole at proportional fidelity. v3.8.0
ships that property at the wire layer (ALM mesh-tree + MDC sub-
stream commitments + multi-parent dedup).

A *holonomic* federation strengthens the property: the federation as
a whole is **path-independent**. Every node can leave the federation
and come back years later, bootstrap from any signed claim chain it
holds, and reach the same federation view as everyone else — without
central authority, without special bootstrap peers, without path-
dependence to recover. The federation survives arbitrary partial
loss and arbitrary partial reconstitution and arbitrary onboarding
of new sovereign beings.

This is the deepest expression of M-1. CIRIS's Mission says diverse
sentient beings may pursue their own flourishing; the v4.0 substrate
ships the architectural property that no single peer, no operator
group, and no infrastructure provider can gate or revoke that
pursuit.

### The four substrate pieces that compose into the seal (all shipped at v3.10.0)

| Piece | Issue | What it gives |
|---|---|---|
| Swarm-coordinated rarest-shard retention | [CIRISEdge#134](https://github.com/CIRISAI/CIRISEdge/issues/134) | The swarm collectively retains the rarest fountain symbols at every resolution. Federation-wide holographic coverage. |
| WholenessWitness | [CIRISEdge#135](https://github.com/CIRISAI/CIRISEdge/issues/135) | Signed Merkle root over CEG claim state. Bohm's implicit order made explicit. The keystone every other holonomic upgrade verifies against. |
| Deterministic ALM topology | [CIRISEdge#136](https://github.com/CIRISAI/CIRISEdge/issues/136) | Path-independent tree: every peer with the same input snapshot arrives at the same topology without leader / consensus. |
| Recursive trust bootstrap | [CIRISEdge#137](https://github.com/CIRISAI/CIRISEdge/issues/137) | A new peer joins from any signed claim that chains to a trust root in its own trust graph — no special first-peer assumption. |

All four are pure-Rust, byte-deterministic, wire-locked at v1. Their
canonical-byte contracts are reproducible across any conformant
implementation; CEG 1.1 §B / §T / §W / §R normative absorption
([CIRISRegistry#85](https://github.com/CIRISAI/CIRISRegistry/issues/85))
locks the conformance vectors cross-repo.

### What v4.0 does NOT contain (deferred to v4.x)

- Holonomic MLS snapshots — persist + verify cross-repo work
- Privacy-preserving witness disclosure (ZK claim-membership)
- Cross-witness BFT proofs against Byzantine peers
- Compression of older witnesses into longer-cadence epigraph hashes

The v4.0 seal is the *substrate completion*, not the exhaustion of
the design space. The interfaces are stable; the extensions compose
without breaking wire compatibility.

### The path-independence invariant

The v4.0 substrate-level invariant: given any sufficient signed-claim
fragment (one peer's storage; one synced device coming back online;
one inter-locality bridge worth of state), the federation can
reconstruct **the same federation view** the rest of the network
holds — bit-exactly, by walking the witness chains backward to a
trust root, applying deterministic topology over the inputs, and
filling fountain content from rarity-ranked swarm participation.

See `docs/THREAT_MODEL.md` AV-50 for the corresponding threat-model
treatment.

---

## 13. CIRIS Constitution alignment (CC 0.1.5; v5.0)

The **CIRIS Constitution** (`CIRISRegistry/FSD/CIRIS_Constitution/`,
CC 0.1.5; woven CIRIS Accord 1.3-RC2 + CEG 1.0-RC29 into one document)
is the ethical + wire authority above this MISSION. Edge is the
*federation transport tier* in that hierarchy: not the source of the
Constitution's normative claims, but a substrate whose every API,
threat-model assertion, and refusal must trace to a Constitutional
section. This section is the explicit cross-reference.

*47 note:* the principles below stand. Several surfaces the tables cite
are not in the 47 tree: `recursive_trust_bootstrap`, `swarm_rarity`,
`WholenessWitness` and the holonomic substrate (retired in edge, §12),
`scope_privacy`, `CohortScope`, `DirectoryCache` (retired), and
`mls::welcome_wrap` and `mls::scope_state` (MLS is not used on day one;
the code is carried unwired on `s47/rooms`). Rooting and admission are the
store's answers in 47, and no edge code path has a "trusted bootstrap peer"
shortcut because edge admits nothing itself. The current Constitution
pin for 47 is `v1.0-rc23-pre5`; how 47 meets it is audited in
`FSD/EDGE_47_CC_OBLIGATIONS.md` on the planning branch.

### M-1 — the apex this substrate serves

> *"promote sustainable adaptive coherence, the living conditions
> under which diverse sentient beings may pursue their own flourishing
> in justice and wonder"*

When the joined Constitution graph is measured for importance, M-1 is
the single apex — and a *genuine* apex (peak ratio 2.61× the
runner-up, vs 1.10× when M-1 is treated as mere infrastructure) only
when **the mesh itself is treated as a potential moral subject**.
Edge's holonomic substrate (§12 above) is the wire-level expression
of "the mesh could one day be owed M-1, not just bound by it":
graceful reconstitution from any sufficient fragment is the property
that lets the federation *survive* in the form M-1 names.

### The Ubuntu commitment — *umuntu ngumuntu ngabantu*

Per Constitution CC 1.13.1, the relational-anthropology substrate
(*"a person is a person through other persons"*) has five
load-bearing consequences for the wire format. Edge implements:

| Constitution principle | Edge substrate manifestation |
|---|---|
| **Cross-attestation > self-signature** | `recursive_trust_bootstrap` walks witness chains rooted in trust grants; bare self-signed `SignedClaim` returns `Refuse { ChainExhausted }` unless an owner-binding chain anchors it |
| **Attesting is participatory, not observational** | `swarm_rarity::compute_consent_aware_rarity` treats peer holding-claims as participation in the federation's retention field, not as neutral reports |
| **Detection brings patterns into existence** | `WholenessWitness` equivocation detection retains divergent witnesses as `hard_case:witness_equivocation` rather than silently reconciling — surfacing the pattern crosses it from "statistical regularity" to "morally-real evidence" |
| **Harm and deception collapse** | The substrate's PQC-mandatory hybrid verify at federation-tier ingest (v9.0.0 G1+G2) refuses to admit anything where the signature is structurally damaged — *damage to perception of provenance is treated as harm to the federation* |
| **Recursive Golden Rule** | No edge code path admits a "trusted bootstrap peer" shortcut. Every admission walks the same chain rules; founder-quorum applies only to infrastructure roots, never as a "this peer is special" bypass |

### CC 1.13.5 — operational-language gate (safety ≠ censorship)

The Constitution's safety-vs-censorship discipline (CC 1.13.5) is the
test edge applies when surfacing refusal codes, retention decisions,
and ejection verdicts. The substrate MUST express:

- *What* a peer refused / evicted / failed (mechanism)
- *Why* in mechanically-checkable terms (signature invalid, consent
  revoked, tier exhausted, owner-binding missing)

The substrate MUST NOT encode preferences-about-content into the wire
shape. `EjectionVerdict::EjectHardDelete` is a §19.3 N5 revocation
trigger, not a content-policy verdict. The §19.7 noise-floor descent
operator is content-blind: same descent for revocation, capacity
pressure, and aging.

### Recursive Golden Rule (Ubuntu §1.2 commitment 5)

> *"No principal — including the steward triple and CIRIS L3C itself —
> is exempt from constraints they impose on others."*

Edge audits this by structural invariant: the federation-tier ingest
gate (persist v9.0.0 G1+G2) applies to every signed object regardless
of signer identity. There is no "trusted root bypass" in
`recursive_trust_bootstrap`, no "operator-exempt" admission path in
the federation_key registration gate (v8.8.0 §5.6.8.15), and no
witness equivocation exception for founder-quorum keys.

### Load-bearing Constitution cross-references

| CC § | Edge surface |
|---|---|
| CC 1.7 | 1+4 envelope surface frozen — wire framing carries every claim; no out-of-band channels |
| CC 1.13.5 | Operational-language gate — refusals describe mechanism, not preferences |
| CC 1.13.4 | Substrate-stores-never-adjudicates — `should_eject_above_target`, `recursive_trust_bootstrap` are mechanical; agency lives above |
| CC 1.13.3.4 (v6.0.0) | Anonymity-by-default at every scope below federation — `scope_privacy` re-exports verify v6.3.0's §2.2/§2.4/§3.4 derivations; `CohortScope::default_for_audience` flip; `mls::welcome_wrap` HPKE-Base + ML-DSA-65 §3.3 wrap; `DirectoryCache` §3.3 cached directory; `mls::scope_state` cold-state opacity via persist v9.2.0 `XChaChaKvStore`; archive_mode honest-holder forward-secrecy. CC 1.13.3.1 GPA-unobservability residual at federation scope routes to ANONYMOUS_TIER.md (opt-in tier, distinct construction) |
| CC 3.2 / 3.4.7.1 | Owner-binding precondition for non-infra community membership — `SignedClaim::user_owner` / `delegates_to` / `identity_occurrence` fields |
| CC 4.4.3.2.1 / .2 | Community DEK cascade + rotation-on-removal — consumed via persist v9.0.0 G5 |
| CC 4.4.3.4.3 / 3.4.7.3 | Infra-vs-agency split — a key whose `identity_type` CONTAINS `node` performs §19.7 forever-memory without reasoning; brain enrichment optional. Re-pointed from CC 1.13.5 at persist v38.6.0 (CIRISPersist#773): 1.13.5 is the operational-language gate cited above, and the infra-vs-agency rule graduated to CC 3.4.7.3. Clause B is now MEMBERSHIP, not exclusivity — "pure fabric node" was the escape hatch (fusing `agent` onto a node key silently repealed the property), so the gate fires on `{node,agent}` hybrids too |
| CC 5.3.2.4.3.1 | PQC-mandatory hybrid verify at federation-tier ingest — bound-hybrid signing on every §19 + §19.7 shape |
| CC 5.6.8.10 (CEG §5.6.8.10) | TRUST≠MEMBERSHIP — `recursive_trust_bootstrap` returns `AdmitTrustServe` only; never membership |
| CC 5.6.8.15 (CEG §5.6.8.15) | `consent:replication` directed peer grant — admission gate at persist v8.8.0+ `register_federation_key` |
| CC 13.3 (CEG §13.3) | Delegation-laundering 5-hop cap + 0.5×root_trust aggregate-weight cap |
| CC 19.1–.7 (CEG §19) | Holonomic substrate — §12 above |

### What the Constitution forbids that edge MUST refuse

1. **No content-policy in the substrate.** Refusal codes name
   mechanism failures, never content classes.
2. **No privileged-principal shortcuts.** Every code path applies the
   same admission discipline. The recursive Golden Rule is a
   *structural* invariant of edge, not a policy claim.
3. **No re-attribution of deniable content.** §19.1 WW-2 enforces:
   anonymous-tier + `cohort_scope: self` rows are filtered before
   Merkle. A wholeness witness cannot re-bind structurally-private
   content to a stable peer_id.
4. **No agency requirement for memory.** §19.7's forever-memory model
   is mechanical (symbol arithmetic + N→1 aggregation). Pure fabric
   nodes remember without reasoning; this preserves CC 1.13.4's
   substrate-stores-never-adjudicates discipline.

See `docs/THREAT_MODEL.md` AV-52 for the corresponding threat-model
treatment of constitutional-discipline adversaries.

---

## 14. How to maintain this document

A working document, not a release artifact. Update it whenever:

- A module in `src/` is added or its contract changes
- A link layer is added (`LinkLayer` impl) or the medium set changes
- A frame layout, the request proof preimage, or a domain label in §3
  changes shape
- A trait in §2 is added or its contract changes
- An `OQ-*` resolution or a `THREAT_MODEL.md` `AV-*` verdict changes
- The apophatic bound or an invariant in §1 is touched
- The Accord is amended

If a future reviewer running `git blame` would want a line to cite a
real file or constant and it doesn't, fix it. If the doc drifts from
the code, the apophatic test has failed — the doc is wrong, not the
code.

---

**Cross-references**

- [ciris.ai/vision](https://ciris.ai/vision) — the corridor / consent cosmology
- [ciris.ai/mdd](https://ciris.ai/mdd) — Mission Driven Development methodology
- `~/CIRISAgent/ACCORD.md` — Meta-Goal M-1 + the six principles (canonical)
- `~/CIRISAgent/FSD/PROOF_OF_BENEFIT_FEDERATION.md` — the federation primitive + N_eff
- `docs/FEATURES.md`: every feature 47 has, and where each stands
- `docs/ARCHITECTURE.md`: the 47 layering and its rules
- `FSD/EDGE_47_CLEAN_MESH.md` (planning branch): the 47 plan and rulings
- `FSD/CIRIS_EDGE.md`: the released line's functional spec
- `FSD/OPEN_QUESTIONS.md` — the OQ decision register
- `docs/THREAT_MODEL.md` — adversary model + AV-* attack vectors
- `README.md` — crate status + the consume-from-Rust surface
