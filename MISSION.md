# MISSION — CIRISEdge

> CIRIS is building the infrastructure for a world where no one has to
> surrender their agency to participate in something greater than
> themselves.
> (*CIRIS Web4 Constitutional Mesh*, draft 0.6)

> Mission Driven Development (MDD): the FSD names *what* we build; this
> document names *why*. Every component, every test, every PR cites
> against this file. Methodology:
> `~/CIRISAgent/FSD/MISSION_DRIVEN_DEVELOPMENT.md` and the overview at
> [ciris.ai/mdd](https://ciris.ai/mdd).

**Version**: 2.1
**Status**: the shipped line is **v45.x** (v45.3.1: persist v61.4.4,
CIRISVerify v22.2.4, leviculum v0.34.0+ciris.5, CC 1.0-rc17, wire
vocabulary v1.0.3 since v44.1.2). Section 1 follows the white paper
*CIRIS Web4 Constitutional Mesh*, draft 0.6 of 2026-11-25
(`CIRISConstitution/web4/CIRIS_Web4.md`, pinned to edition 1.0-rc22
and `kernel-v0.3.0`). The paper makes no rule; where it and the
Constitution differ, the Constitution governs. Sections 2 to 8 are the
charter as written at v1.0.0 (2026-05-30); section 11 is the v1.0
record; the current threat surface is `docs/THREAT_MODEL.md`.
**Date**: 2026-11-29

This is the MDD charter for CIRISEdge: it maps the four pillars,
Mission (WHY), Protocols (WHO), Schemas (WHAT) and Logic (HOW), onto
the code as it stands. A reviewer should be able to grep from a
sentence to its implementation in under a minute. When the code drifts
from the doc, **the doc is wrong**: update it.

Claims in section 1 carry the white paper's three marks:
**Implemented** (present in a release, evidence named), **Specified**
(stated, not shipped end to end) and **Research thesis** (needs
independent building, attack or measurement). Edge should not claim
more than its releases and models establish.

---

## 1. MISSION (WHY)

### 1.1 The aim: sovereignty through cooperation

The goal the whole system serves is Meta-Goal M-1 (CC 1.1):

> **Meta-Goal M-1.** Promote sustainable adaptive coherence: the living
> conditions under which diverse sentient beings may pursue their own
> flourishing in justice and wonder.

The white paper states the central idea as **sovereignty through
cooperation**: being able to take part in something larger without
depending on an authority that can unilaterally revoke your identity,
your relationships, your access or your voice. Its case runs in six
steps, and the first three are about what edge builds:

1. **Power follows infrastructure.** Whoever controls identity,
   communication, computation and coordination eventually gains power
   over participation.
2. **Decentralisation alone does not solve this.** Distributed machines
   that still depend on one identity provider, one registry, one
   platform or one administrator have rebuilt the concentration one
   layer up.
3. **Privacy alone does not solve this.** People need to decide,
   relate, cooperate and govern without surrendering authority to do
   so.
4. AI raises the stakes.
5. CIRIS builds the missing infrastructure: a constitutional,
   verifiable coordination system.
6. The intended result is shared agency: cooperation that does not
   require surrender.

> Distribute the capacity to act while preventing the authority to
> govern everyone from accumulating in one place.

Communication is the part of that infrastructure edge owns. A network
whose members can reach one another only through a broker has an
operator in the middle, whatever its rows say. Edge exists so that
there is none: two devices find each other by key, connect directly
when their routers allow, relay through members when they do not, and
check every message themselves.

### 1.2 Why the wire matters to everything above it

The mesh counts sources, and it discounts sources that move together
(CC 6.1.2.3): `k_eff(k, ρ) = k / (1 + ρ(k−1))`. At `ρ = 0.5` a
thousand sources count as about two.

- A count of peers is only real if the peers are **independent**.
  Peers that can reach each other only through one load balancer, one
  DNS provider or one TLS authority are correlated through that one
  point. The broker is the correlation.
- **Edge is what keeps peers separable.** A device is addressed by its
  key, with no name authority. It reaches others over the internet
  where there is one, and over LoRa radio or serial where there is
  not. Routing has no router of record.
- A mesh that cannot carry a signed row between two peers without
  infrastructure someone else owns is not distributed. Its count is a
  figure the broker could collapse at will.

The causal kernel works out what a node's rows mean, and needs no
network to do it. It can only work on rows the node holds. **Edge is
what gets a row from the device that signed it to the devices that
should hold it**, and to no others.

Standing from contribution (Proof of Benefit,
`~/CIRISAgent/FSD/PROOF_OF_BENEFIT_FEDERATION.md`) is a proposed
design and not in the Constitution: a *Research thesis*. Nothing in
edge depends on it.

### 1.3 What CIRISEdge is

One embeddable Rust crate that is every CIRIS node's network edge.
Signed rows come in and go out through it; each is checked on arrival,
before any application code sees it; typed handlers receive what
passed; a durable queue holds what could not yet be sent. It runs over
Reticulum (the canonical wire) or HTTP (the documented fallback). A
node links it as a library (`crate-type = ["cdylib", "rlib"]`,
`Cargo.toml`), builds it with `Edge::builder()` and drives it with
`Edge::run` (`src/edge.rs`).

Edge does not reason, score, store or root identity. It **carries
signed rows between devices** and refuses the malformed before
anything acts on them.

### 1.3.1 Where edge sits: layer 1 of five

The white paper describes the mesh in five layers. Edge is the first.

| Layer | What it does | Where it lives |
|---|---|---|
| **1. Transport** | **Rows travel with no mandatory intermediary and no sequencer** | **CIRISEdge, over the Leviculum Reticulum stack** |
| 2. The signed row | The unit of participation: a signed statement of one of five kinds | CIRISVerify (signatures), CIRISPersist (the store) |
| 3. Grammar | What a row means, so independent builders read it alike | The Constitution's tables; CIRISKernel |
| 4. Governance | Which transitions are permitted | The Constitution; CIRISKernel |
| 5. Applications and agency | Messages, communities, votes, agents | CIRISServer, CIRISAgent, CIRISClient |

Two properties of layer 1 hold up the rest:

- **Verification does not depend on the medium.** A row carried by
  radio is checked exactly as one carried over the internet.
  *Implemented* (section 1.5).
- **No sequencer.** The kernel is causal, not a consensus protocol: no
  node agrees an order with another. So edge owes no ordering, no
  leader and no global log. It owes delivery of each row to its
  audience, in any order, and an honest account of what it could not
  deliver.

### 1.3.2 The promises edge helps keep

The Constitution makes eleven plain promises to a person. Edge carries
part of four of them.

| Promise | Edge's part | Status |
|---|---|---|
| **Your key is yours.** Nothing happens in your name without it. | Edge signs through the CIRISVerify key store and never holds a secret key (section 1.4; AV-17). A device's network address is a separate key, bound to its identity key by a signed row (AV-42). | *Implemented* |
| **Nothing private about you is held or scanned without your consent.** Content leaves the circle you put it in only by its signer's act. | A row moves to a peer only when the peer asked for it or needs it, and it is appropriate (CC 5.2). A stranger carries only the consent-free set; a scoped body crosses only a forwarder that has said yes (CC 5.4.6). Rooms and calls are end-to-end encrypted, and a relay cannot read or forge them. | *Implemented*; the private-room wire and the anonymous tier are *Specified* |
| **Everything on the wire is encrypted and signed.** | Every signature, and every byte on a Reticulum connection, pairs a classical algorithm with a post-quantum one. The link handshake under that seal is classical (AV-53). | *Implemented in part*; a mutual post-quantum link handshake (X-Wing) is *Specified* |
| **No one buys standing, and no hand bans a community.** | Edge has no admission of its own and no content policy. It refuses by mechanism (a bad signature, a missing consent, a full budget), never by what a row says (section 13). | *Implemented* |

What edge cannot do is make a claim true or give anyone authority. A
valid signature does not make a statement true, authoritative or
actionable; that is the work of layers 3 and 4.

### 1.4 Apophatic bound — what CIRISEdge will not be

CIRIS is partly defined by structural refusal. CIRISEdge's refusals are
sharp and load-bearing:

- **Not a verifier; never rolls its own crypto.** Edge calls CIRISVerify
  for every signing and verification primitive — `ciris-keyring`'s
  `HardwareSigner` / `PqcSigner` for outbound signing
  (`src/identity.rs`), `ciris-persist`'s `verify_hybrid_via_directory`
  for inbound (`src/verify.rs`). Edge takes ZERO direct deps on
  `ed25519` / `ml-dsa` / `sha2`-as-a-signer primitive crates for
  authentication. It re-implements no canonicalization: canonical bytes
  come from `ciris_persist::canonicalize_envelope_for_signing`
  (`src/identity.rs::sign_envelope`) — CIRISPersist#7 closure.
- **Not a key custodian.** The federation Ed25519/ML-DSA seed lives
  behind `ciris_keyring`'s `Arc<dyn HardwareSigner>` and **never enters
  edge's process memory** — `LocalSigner` (`src/identity.rs`) holds the
  signer trait object, not seed bytes. AV-17 (`docs/THREAT_MODEL.md`)
  is a heap-scan property test, not a hope.
- **Not a broker; not a router-of-record.** Edge is a peer-to-peer
  transport. It does not centralize routing, does not become the
  chokepoint §1.2 names. Peers compose *around* edge, never *into* it
  (`MISSION.md` §6 anti-pattern 6). If edge is doing its job it is
  invisible to operators and load-bearing to the federation.
- **Not a storage layer.** Edge carries envelopes; CIRISPersist stores
  them. The durable outbound queue is *persist's* `edge_outbound_queue`
  table — edge runs the dispatcher loop over it (`src/outbound.rs`,
  `run_dispatcher`) through the `OutboundHandle` adapter, and owns no
  table of its own.
- **Not a trust oracle.** Edge authenticates *origin* — verify-at-the-
  wire, and cold-start binding-rooting via `root_binding`
  (`src/transport/reticulum.rs`). It never *confers* trust. The
  federation-wide invariant inherited from CIRISVerify#27/#28: every
  primitive authenticates origin; none authorizes. A rooted peer is a
  *known* peer, not a *trusted* one.
- **Not HTTP-first.** Reticulum is the canonical wire
  (`src/transport/reticulum.rs`); HTTP (`src/transport/http.rs`) is the
  documented fallback for Reticulum-unreachable cloud environments,
  surfaced in the transport-mix metric — never the default.

### 1.5 Multi-medium reach is not a tier

A federation primitive that can only run on hyperscaler TCP is not
pluralistic — it is a cloud dependency dressed as a federation. Edge's
`Transport` trait (`src/transport/mod.rs`) is medium-agnostic by
construction: the same signed `EdgeEnvelope` round-trips over Reticulum
(TCP, UDP, LoRa radio through RNode since v45.1.3, and serial) and over
HTTP, with no medium-specific type in the public API. A solar-powered LoRa Pi at the
edge of the grid is a **first-class federation peer**, not a degraded
mode. This is load-bearing for **Justice**: the deployments that need
M-1 most are precisely the ones a TCP-only design excludes. The white
paper states the requirement behind it: a network should not lose its
sovereignty because a registrar, app store or directory fails. Section
1.7 says how far that is met.

### 1.6 Fail-loud is a mission stance

Edge is the only crate in the stack that touches the
**adversary-controlled wire**. Where CIRISVerify fails *secure* and
CIRISPersist fails *honest*, CIRISEdge fails **loud**: it never drops a
message silently.

- **No application-visible unverified bytes.** Verify is a precondition
  for dispatch, not a callback the host opts into — `VerifyPipeline`
  (`src/verify.rs`) runs before any handler, and a verify-fail means
  the handler is never invoked.
- **Every wire reject is a typed code.** `VerifyError`, `HandlerError`,
  `TransportError`, `EdgeError`, `AttestationError`, `RootingRejection`
  (`thiserror` throughout) — a rejected message produces a structured,
  sender-visible reason. A silent drop is the exact failure mode edge
  exists to eliminate; it is a mission violation, not a tuning issue.
- **No-TOFU.** The Reticulum `PeerResolver` (`src/transport/reticulum.rs`)
  drops an announce it cannot root rather than provisionally trusting
  it. With no rooting directory configured, announce discovery is
  *off* — fail-honest, never "accept anything" (AV-42).

### 1.7 Where edge stands, and where it falls short

The white paper's standard is that the architecture is judged by
evidence, not ambition. Edge's own account, at v45.3.1:

**Implemented.**

- Signed rows over the internet and over Reticulum, including LoRa
  radio through RNode (since v45.1.3), checked the same way on every
  medium.
- Direct connections through home and carrier routers, with a member
  relay when no direct path opens (`FSD/` NAT documents;
  `docs/THREAT_MODEL.md`).
- Replication that sends a row only where it is asked for or needed.
- End-to-end encrypted rooms, and group calls that travel through
  members' own devices.
- Shaped connections: same-size packets at a steady random rate, for
  the rows that need no consent to carry.

**Specified, not shipped end to end.**

- The anonymous onion tier. It is built and dormant: no layer of a
  route has the three relays it needs, and its packet format is not
  yet fixed by the Constitution (AV-59; `FSD/ONION_ROUTING.md`).
- Holding messages for a sleeping device on a member's own always-on
  node. The stores exist and nothing in a release turns them on
  (CIRISEdge#169).
- The private-room wire (CC 3.1.3.2) and a mutual post-quantum link
  handshake.
- A node code by which two nodes with no root and no directory reach
  each other (CC 2.6.8).

**Research thesis.**

- That this transport resists capture. Its parts are implemented and
  several are model-checked, but no one outside the project has
  attacked it.
- That very large live rooms hold on members' own uplinks
  (`FSD/CALLS_SOTA.md` states the targets and what has been measured).

**Known limits, said plainly.**

- **The deployment has a centre today.** New nodes bootstrap from the
  default root's bundle and one canonical seat, and the app ships
  through app stores. The white paper's test 2, no hidden
  coordinator, is proved for the kernel and not met by the
  deployment. Edge's part of closing it is direct links, member
  relays and the node code.
- **One implementation.** No second transport has been built from the
  wire documents, so nothing shows that another builder would read
  them alike.
- **Shaping leaves visible** which connections exist and when they
  open (AV-54). The fact that two devices connect is not hidden from
  a quantum attacker (AV-53).
- **Calls across real home and carrier routers** are measured on a
  few pairs, not a population.

A release that changes one of these moves the line in this section in
the same pull request.

---

## 2. PROTOCOLS (WHO)

The contract surface. Implementations may change; these change only
with deliberate cross-repo coordination.

- **The `Transport` trait** (`src/transport/mod.rs`) — the sealed
  medium abstraction: `id`, `send(destination_key_id, envelope_bytes)`,
  `listen(sink)`. `ReticulumTransport` (`src/transport/reticulum.rs`)
  and `HttpTransport` (`src/transport/http.rs`) implement it
  identically; edge holds `Vec<Arc<dyn Transport>>` — multiple media
  active at once is the multi-medium reach §1.5 demands.
- **The `Message` / `Handler` typed contract** (`src/handler.rs`) —
  every wire message is a Rust struct with `serde::Deserialize` + a
  `MessageType` discriminant + a `Delivery` class; handlers receive the
  parsed struct, never raw bytes — except a Tier-2 `OpaqueRequest` /
  `OpaqueEvent` body, whose `payload` edge hands to the handler as an
  opaque `Vec<u8>` it never parses (the app owns inner canonicalization
  and any inner signature). Different peers register different handler
  sets; the dispatch shape is one contract.
- **The `EdgeEnvelope` wire format** (`src/messages/mod.rs`) — the
  signed envelope every peer emits and verifies. Its shape is the
  cross-repo contract; a change is a coordinated `SchemaVersion` break
  (§3), never a casual edit.
- **The content-fetch transport primitive** (`src/messages/mod.rs`:
  `ContentFetch` / `ContentBody` / `ContentMiss`) — CIRISEdge#21
  v0.8.0 content-addressable byte fetch over the federation wire. Not
  a new architectural tier; just three typed message bodies that ride
  the existing `Delivery::Ephemeral` class. The integrity primitive is
  `sha256(bytes) == claimed_sha256` re-checked on receipt; trust rides
  the attestation that named the SHA (out-of-band).
- **The `AnnounceAttestation` binding contract** (`src/transport/attestation.rs`)
  — the federation-key-signed transport-identity ↔ federation-key
  binding carried in the Reticulum announce. CIRISEdge#15 / CIRISVerify#28
  Phase 3. Field names + canonical encoding are the contract.
- **The persist adapter traits** — `VerifyDirectory` and
  `RootingDirectory` (`src/verify.rs`) erase `ciris-persist`'s
  `FederationDirectory` (RPIT `async fn in trait`, not dyn-compatible)
  behind object-safe traits; `OutboundHandle` (`src/outbound.rs`) erases
  `OutboundQueue`. Edge composes against persist's substrate through
  these, never against backend types.
- **The CIRISVerify / CIRISPersist primitives edge consumes as
  contracts** — `verify_hybrid_via_directory`, `root_binding`,
  `canonicalize_envelope_for_signing`, `body_sha256` (CIRISPersist
  v1.12.0); `HardwareSigner` / `PqcSigner` (`ciris-keyring` v2.8.0).
  Edge calls the authority; it never re-implements it.
- **The Leviculum stack** — the Reticulum transport is built on
  `reticulum-core` + `reticulum-std`, consumed from the
  `CIRISAI/leviculum` fork (`Cargo.toml`; OQ-07 closure — Beechat's
  reticulum-rs was spiked and rejected for a broken link data path).
- **PyO3 / FFI shell** (`src/ffi/pyo3.rs`) — a thin translation layer
  over the public Rust API; the `Edge` class registration lands in a
  later minor. `crate-type = ["cdylib", "rlib"]` so one wheel serves
  Python while `cargo` consumers get the `rlib`.
- **UniFFI binding surface** (`udl/ciris_edge.udl`, v0.13.0
  CIRISEdge#36 GO) — a single UDL drives auto-generated Python,
  Kotlin, and Swift bindings via `uniffi::generate_scaffolding` in
  `build.rs`. The spike's GO carve-out keeps the load-bearing
  cohabitation primitives on PyO3 (`init_edge_runtime` PyCapsule
  cohabitation, Tier 2 GIL-drainer callbacks, AsyncIterator event
  stream, QR import/export with `Bound<PyAny>` complexity); every
  other read/CRUD surface — transport mgmt (#25), peer mgmt (#26),
  identity reads (#31), observability snapshot reads (#28), links
  FFI (#32), routing FFI (#33) — moves under UniFFI so the same UDL
  produces Python + Kotlin Multiplatform + Swift bindings from one
  source. Free-function shape registered via `install_edge_handle`
  (`src/ffi/uniffi_impl.rs::install_edge_handle`); pre-init callers
  receive typed `EdgeBindingsError::NotInitialized` rather than
  panics or garbage data (AV-47).
- **The 6-capsule cohabitation surface** (`src/ffi/pyo3.rs::extract_capsule`)
  — when edge cohabits with an already-bootstrapped persist `Engine`
  in the same Python process, the engine hands edge five (now six,
  with persist v3.1.1's `local_signer_capsule`) opaque `PyCapsule`
  pointers: `federation_directory_capsule`, `outbound_queue_capsule`,
  `keyring_signer_capsule`, `runtime_handle_capsule`, and
  `local_signer_capsule`. The sixth slot (`blob_storage_capsule`)
  is the contract shape reserved for the v0.18.x content-fetch
  durability cohabitation. "Each capsule one job" is the architectural
  primitive: the hot-path **hardware-rooted scrub envelope signer**
  arrives through `keyring_signer_capsule` (P-256 + ML-DSA hybrid
  under `hardware_hsm_only`) while the **32-byte Ed25519 Reticulum
  transport identity** arrives through `local_signer_capsule`
  (LocalSigner over a `local_key_path` seed). Two capsules, two
  signing identities, one cohabiting engine — the split is what makes
  AV-43 closure structural rather than a runtime check.
- **Verify-4 FederationKeyset hybrid pubkey separation**
  (`src/identity.rs::EdgeFederationKeyMetadata::pubkey_ml_dsa_65_base64`,
  `src/verify.rs::AccordHolderKey::pubkey_ed25519`) — CIRISVerify v4.0
  formalizes the federation key's transport (Ed25519) and PQC
  (ML-DSA-65) components as distinct first-class fields. Edge reads
  `pubkey_ed25519_base64` for the §6.1 attestation cold-start root +
  `AccordHolderKey` accord-holder enumeration, and
  `pubkey_ml_dsa_65_base64` (when present on the federation row) for
  the hybrid verify second leg via `verify_hybrid_via_directory`. The
  field separation is what makes consumer `HybridPolicy` selectable
  per-peer: strict-hybrid rejects rows with `pubkey_ml_dsa_65_base64 =
  None`; soft-hybrid+freshness accepts pending rows within a freshness
  budget; Ed25519-fallback honors the row even when the PQC half is
  absent.

## 3. SCHEMAS (WHAT)

**Canonical bytes are the mission-load-bearing schemas.** A signature
proves nothing if edge canonicalizes differently from the signer;
ambiguity is how a buggy peer or a Sybil claims something a peer never
said.

- **`EdgeEnvelope`** (`src/messages/mod.rs`) — the signed wire
  envelope: `signing_key_id`, `destination_key_id`, `message_type`,
  `nonce`, `sent_at`, the typed body, and the hybrid Ed25519 + ML-DSA-65
  signatures. The body rides as `serde_json::value::RawValue` — bytes
  preserved verbatim so the signature covers exactly what the verifier
  checks, never a re-serialization (AV-5; FSD §3.4).
- **Canonical bytes are not edge's to define.** `sign_envelope`
  (`src/identity.rs`) calls `ciris_persist::canonicalize_envelope_for_signing`;
  edge re-implements no canonicalization rule. CIRISPersist#7 closure.
- **`SchemaVersion`** (`src/messages/mod.rs`) — a strict allowlist.
  An unrecognized wire version is a typed reject
  (`VerifyError`, AV-7), never a lenient parse.
- **The `AnnounceAttestation` canonical encoding**
  (`src/transport/attestation.rs::AttestationPayload::canonical_bytes`)
  — domain-separated, length-prefixed, **injective**: the field
  boundaries cannot be confused, so a signature over one
  `(transport_pubkey, key_id, epoch)` triple can never be replayed as
  another. An injectivity test guards it.
- **`MessageType`** (`src/messages/mod.rs`) — the body discriminator;
  dispatch is keyed on it, and `Delivery` (`src/handler.rs`) lives on
  the type, not the call site, so a caller cannot pick the wrong
  delivery class (OQ-09). Per **CC 0.7** the wire vocabulary is a
  **two-tier constitutional model**: **Tier-1** is the closed
  constitutional vocabulary — the fixed federation message shapes edge
  knows and can reason about (DSAR stays Tier-1); **Tier-2** is the
  opaque app-tier RPC surface — `OpaqueRequest` / `OpaqueResponse` /
  `OpaqueEvent`, each `{kind: u32, payload: Vec<u8>}` carried as OPAQUE
  bytes. Edge holds NO Tier-2 `kind` range and owns NO app semantics,
  NO typed struct, NO canonical-bytes knowledge for any migrant
  payload: it carries **reach, not meaning** (§1.3). The authoritative
  vocabulary is `CIRISConstitution`'s `manifests/WIRE_VOCABULARY.md`
  (v1.0.3; the Tier-1/Tier-2 split is §3.3), pinned into the crate via the build-gate
  `WIRE_VOCABULARY_HASH: [u8; 32]` (`src/lib.rs`, a sha256
  over the spec, guarded by the `wire_vocabulary_hash_pinned` test) —
  crate-vs-registry drift fails the build. This IS the coordinated
  wire break: `SchemaVersion::V2_0_0` is the new strict-flip default.

**The mandate:** an `EdgeEnvelope`, `SchemaVersion`, or attestation
encoding change is a coordinated, versioned wire break — never a casual
edit. The wire-format spec lives in this repo (`FSD/CIRIS_EDGE.md`);
downstream consumers pin against tagged commits.

## 4. LOGIC (HOW)

- **The verify pipeline** (`src/verify.rs::VerifyPipeline::verify`) —
  `bytes → body-size cap (AV-13) → typed deserialize, depth-capped
  (AV-14) → schema-version allowlist (AV-7) → destination check (AV-8)
  → replay window (AV-3) → hybrid verify via persist's directory
  (AV-1 + AV-9 + AV-39)`. Cheap constant-time rejects come first; the
  cryptographic check is last. No byte reaches a handler before this
  completes.
- **The replay window** (`src/verify.rs`) — a bounded LRU over
  `(signing_key_id, nonce)`, time- and capacity-bounded (AV-3 / AV-12;
  OQ-08). `check_and_record` is the on-wire replay gate; persist's
  dedup catches application-layer replay beyond the window.
- **The cold-start `PeerResolver` path** (`src/transport/reticulum.rs`)
  — on an inbound announce: parse the `AnnounceAttestation` → root the
  federation key via `root_binding` against persist's `federation_keys`
  directory → verify the attestation signature against the directory-
  confirmed pubkey → apply `HybridPolicy` over the provenance chain →
  record the rooted `key_id → transport_identity` resolution. Replaces
  trust-on-first-use (AV-42).
- **Outbound signing** (`src/identity.rs`) — `build_envelope` assembles
  the typed body; `sign_envelope` canonicalizes and signs Ed25519
  (mandatory) + ML-DSA-65 (when the signer is hybrid-complete).
- **`send` / `send_durable`** (`src/edge.rs`) — ephemeral send is
  caller-retry; durable send enqueues to persist's
  `edge_outbound_queue`. Tier-2 app RPC rides the same typed
  send/response primitive: `send::<OpaqueRequest>(dest_key_id,
  OpaqueRequest{kind, payload}) -> OpaqueResponse` (registered via
  `register_handler::<OpaqueRequest>`), and `OpaqueEvent` rides
  `Delivery::Persistent` fan-out to subscribers, generic over `kind`.
  An `OpaqueRequest` handler that sees an unknown `kind` replies
  `OpaqueResponse { kind: <echo>, status: 501, payload: b"unknown
  kind" }` — a typed, sender-visible reject, never a silent drop
  (§6 anti-pattern 7).
- **The durable dispatcher** (`src/outbound.rs::run_dispatcher`,
  `run_sweeps`) — edge-owned retry/backoff over persist's queue rows;
  ACK matching by `body_sha256` (`in_reply_to`).
- **The Reticulum transport** (`src/transport/reticulum.rs`) — Leviculum
  `ReticulumNode`; envelopes ride as Reticulum Resources over Links
  (they exceed the single-packet MDU); the local Reticulum identity is
  a dedicated routing-tier identity, distinct from the federation
  signing key (persist Finding G — transport identities are
  routing-only, never rooted as trust anchors).
- **Build-manifest provenance** (`src/manifest.rs`, `src/bin/emit_edge_extras.rs`)
  — every release emits hybrid-signed `EdgeExtras`, round-trip-verified
  against CIRISRegistry before publish (OQ-12).

## 5. Test categories — every test answers a mission question

Per MDD §"Testing Standards": tests verify *mission-aligned outcomes*,
not just "no error returned."

| Category | Mission question | Examples |
|---|---|---|
| **Wire correctness** | Did we transmit what the sender said? | `reticulum_loopback` — a signed `EdgeEnvelope` round-trips byte-exact |
| **Verify enforcement** | Did we reject the malformed before a handler saw it? | corrupted signature → handler never invoked; backend sees nothing |
| **Replay rejection** | Is the on-wire replay window sound? | `verify::tests::replay_window_*` — within-window replay detected, capacity evicts oldest |
| **Authenticated resolution** | Can a peer spoof a federation key_id? | `reticulum_av42` — pubkey-mismatch / unknown-key / swapped-transport / tampered-sig announces all rejected |
| **Identity boundary** | Did key bytes stay out of edge's memory? | AV-17 heap-scan property test asserts no seed-shaped bytes during sign |
| **Multi-medium reach** | Does the same envelope round-trip on every medium? | the loopback test runs on Linux and darwin; LoRa/serial join per Phase 3 |
| **Spec drift** | Does edge fail loud on an unknown wire version? | future-`SchemaVersion` message → typed allowlist reject |

A PR that adds a feature without the test answering its mission
question is not done. Test absence is mission drift.

## 6. Anti-patterns that fail MDD review

Rejected on mission grounds, not style:

1. **Untyped wire surfaces.** `&[u8]` or `serde_json::Value` past the
   parse boundary. Every message is a typed struct; the parser is the
   schema gate.
2. **Caller-implemented canonicalization.** Canonical bytes come from
   `ciris_persist::canonicalize_envelope_for_signing` — never
   re-implemented (CIRISPersist#7).
3. **Edge holding raw key seed bytes.** The federation seed stays
   behind `ciris-keyring`'s `HardwareSigner`; edge holds the trait
   object, never the seed (AV-17).
4. **Crypto implemented outside the CIRISVerify authority.** A direct
   `ed25519` / `ml-dsa` signing-primitive dependency. Edge calls
   ciris-keyring / ciris-crypto; it never rolls its own.
5. **HTTP-only / HTTP-default transport.** A federation primitive that
   cannot run on LoRa is a cloud dependency (§1.5). Reticulum is
   canonical; HTTP is fallback.
6. **Per-peer special cases in `handler/`.** Edge is one shape. A peer
   that needs more composes around edge — a per-peer branch in the
   dispatch path fails review.
7. **A silent drop.** Every wire reject is a typed, sender-visible code
   (§1.6). A swallowed error is a mission violation.
8. **Trust-on-first-use.** Recording an unrooted announce as a usable
   peer. The `PeerResolver` roots or drops (AV-42).
9. **A test that asserts only "no error returned."** Tests verify
   mission outcomes — the right signature *rejected*, the right spoof
   *detected* (§5).

## 7. Failure modes — when the mission is at risk

| Symptom | Mission risk | Mitigation |
|---|---|---|
| HTTP fallback becomes the default transport | Pluralistic-compatibility regression — edge becomes a cloud dependency | Reticulum canonical; transport-mix metric surfaces drift (§1.5) |
| Edge process holds private-key bytes (coredump / debugger) | Key-leak surface returns | AV-17 heap-scan property test; `LocalSigner` holds only the signer trait object |
| Verify rejects start dropping silently | Federation trust degrades to "trust me" | Typed reject per failure; per-reject structured log; reject-rate metric (§1.6) |
| `PeerResolver` accepts an unrooted announce | AV-42 — a Sybil intercepts `send(key_id, ..)` | `root_binding` + attestation-verify two-step; `reticulum_av42` gate |
| Handler trait grows a per-peer branch | "One shape, many peers" erodes into spec coupling | PR review rejects per-peer branches; peer logic stays in the host crate |
| `EdgeEnvelope` / attestation encoding edited without a version break | Cross-repo wire drift (CIRISPersist#7 / CIRISAgent#712 class) | Coordinated `SchemaVersion` tags; injectivity test on the attestation encoding |
| Edge re-implements a canonicalization or crypto rule | Byte-stable behavior drifts from the authority | `cargo deny` + review: no direct signing-primitive deps; persist owns canonical bytes |

## 8. Constant alignment — the review heuristic

When CIRISEdge code crosses a reviewer's eyes, they ask:

1. **Verify ordering** — does any byte reach a handler before
   `VerifyPipeline` cleared it? Verify is a precondition, not a
   callback.
2. **Crypto authority** — is every signing/verifying primitive behind
   CIRISVerify (ciris-keyring / ciris-crypto) and every canonicalization
   behind CIRISPersist? A new direct primitive dep is a red flag.
3. **Key boundary** — does the federation seed stay behind
   `HardwareSigner`? Edge never holds seed bytes (AV-17).
4. **Fail-loud** — under any new failure mode, is the reject a typed,
   sender-visible code, never a silent drop? (§1.6)
5. **Multi-medium** — does this stay medium-agnostic? A medium-specific
   type in the public API fails review on Justice grounds (§1.5).
6. **Origin vs trust** — does this keep authenticating-origin separate
   from conferring-trust? A rooted peer is *known*, not *trusted*.

## 9. Mesh context

CIRISEdge does not stand alone. The reference components, as the white
paper lists them (Appendix B):

| Component | Role |
|---|---|
| CIRIS Constitution | The governing text: grammar, rules, evidence register, formal models |
| CIRISKernel | The causal kernel: what a node's rows mean to it |
| CIRISVerify | Signature and row verification; hardware key store |
| CIRISPersist | The store: rows, folds, admission |
| **CIRISEdge** | **Transport and replication, over the internet and over Reticulum, including LoRa radio** |
| CIRISServer | The node that bundles the components |
| CIRISAgent | The agent runtime: conscience, deferral, audit trail, halt latch |
| CIRISClient | The app on Android, iOS, web and desktop |

- Edge consumes CIRISVerify for signing (`ciris-keyring`,
  `ciris-crypto`) and CIRISPersist for the directory, canonical bytes,
  cold-start rooting (`root_binding`) and the `edge_outbound_queue`.
  It is a consumer of both, never a re-implementer.
- **CIRISServer rides edge.** Edge is the substrate; the server is
  downstream of it and pulls the gauges and levers edge offers.
- **There is no consensus anywhere in the stack.** The kernel folds a
  set of rows, not a log, and reaches the same answers in every
  arrival order. Edge therefore promises delivery to an audience and
  never an order.
- Existing agent protocols (A2A, MCP) carry messages and tool calls
  and confer no standing. A message may be authentic without being
  admitted as evidence; edge authenticates origin and stops there
  (section 1.4).
- The Reticulum stack is Leviculum, consumed from the
  `CIRISAI/leviculum` fork.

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

## 11. Architectural surfaces shipped v0.5.0 → v1.0.0 GA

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

## 13. CIRIS Constitution alignment

The **CIRIS Constitution** (the `CIRISConstitution` repository) is the
authority above this document. Edge is layer 1 under it: not the
source of any rule, but a transport whose every API, threat-model
assertion and refusal must trace to a section of the text. The tables
below were written against CC 0.1.5, and some of their section numbers
are that edition's; the wire rules edge is pinned to are named in the
status line at the top. Re-pointing each row to the current edition is
owed.

### Two arguments, kept apart

The white paper makes two arguments and asks that they not be
confused. Edge's documents follow it.

**Why it matters: the vision.** Agency and flourishing are not purely
individual (the Ubuntu commitment, CC 1.13.1). A principle must stay
coherent when applied to those who set it, so no principal is exempt
(the Recursive Golden Rule, CC 1.13.2). The goal is M-1:

> *"promote sustainable adaptive coherence, the living conditions
> under which diverse sentient beings may pursue their own flourishing
> in justice and wonder"*

**Why it can work: the safety claim.** A network built this way
resists capture, so that no operator, company, root or coalition can
quietly take control of who participates and what counts. That is a
*Research thesis*: its parts are implemented and many are proved, and
the whole has not been attacked by anyone independent.

The vision is not evidence for the safety claim, and the safety claim
does not prove the vision right. For edge this means: section 1.7 is
the list a reviewer should start from, and nothing in sections 1.1 or
1.2 is evidence that the transport is secure.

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
- A transport is added (`Transport` impl) or the medium set changes
- The `EdgeEnvelope` / `SchemaVersion` / attestation encoding in §3
  changes shape
- A trait in §2 is added or its contract changes
- An `OQ-*` resolution or a `THREAT_MODEL.md` `AV-*` verdict changes
- The apophatic bound or an invariant in §1 is touched
- The Constitution is amended, or the white paper is revised
- A claim in section 1.7 changes status

If a future reviewer running `git blame` would want a line to cite a
real file or constant and it doesn't, fix it. If the doc drifts from
the code, the apophatic test has failed — the doc is wrong, not the
code.

---

**Cross-references**

- `CIRISConstitution/web4/CIRIS_Web4.md` — *CIRIS Web4 Constitutional Mesh*, the white paper section 1 follows
- `CIRISConstitution/VISION.md` — its plain-language companion
- the CIRIS Constitution (`CIRISConstitution`) — the governing text
- [ciris.ai/vision](https://ciris.ai/vision) — the corridor / consent cosmology
- [ciris.ai/mdd](https://ciris.ai/mdd) — Mission Driven Development methodology
- CC 1.1 — Meta-Goal M-1 (canonical)
- `~/CIRISAgent/FSD/PROOF_OF_BENEFIT_FEDERATION.md` — the federation primitive + N_eff
- `FSD/CIRIS_EDGE.md` — full functional spec
- `FSD/EDGE_OUTBOUND_QUEUE.md` — the durable-send substrate contract
- `FSD/OPEN_QUESTIONS.md` — the OQ decision register
- `docs/THREAT_MODEL.md` — adversary model + AV-* attack vectors
- `README.md` — crate status + the consume-from-Rust surface
