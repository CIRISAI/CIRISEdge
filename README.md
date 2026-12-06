# `ciris-edge`

`ciris-edge` is the transport layer of CIRIS. It is a Rust library that a host (the server, a
client) links in. It moves signed rows between nodes over Reticulum, keys and seals every link
with a post-quantum handshake, and asks the store, never itself, who may have each row. It does
not store, build or parse rows, and it does not decide trust.

**Where edge sits.** CIRIS is built in five layers. From the bottom up, they are:

1. CIRISConstitution and CIRISVerify
2. CIRISKernel and CIRISPersist
3. Leviculum and edge
4. CIRISAgent and CIRISServer
5. CIRISClient

Edge sits on Leviculum, the Rust Reticulum. It signs and seals through Verify and asks Persist
about every row. The server links it in. The evidence and models for the whole stack are in
[CEWP](https://github.com/CIRISAI/CEWP).

**What a row is.** Every row edge carries is one of the Constitution's five kinds of row: a
claim, a delegation, a replacement, a withdrawal or a recantation (the 1+4 grammar, CC 1.7). It
is signed as `ceg-row/2`. Edge adds no kinds of its own. Its frame types (`CHAV`, `CWNT`,
`CROW`, `CMIS` and the rest) and the device-join request are transport messages, not rows. The
45 line's "15 EnvelopeKinds" were transport envelopes too, and 47 retired them.

**What is deployed.** The released line, 45.x and earlier, is what runs in deployment today:
on the network's servers and inside the CIRIS client apps on the app stores. 47 is the next
mesh. It goes out with CIRISServer 0.6, which builds on it.

This tree is **47.0.2**, a clean-break rebuild: a 47 node does not talk to a 45 node. It ships
as a Rust crate only, consumed by git tag. Edge ships no mobile or Python assets; the server
builds and publishes the mobile assets and embeds edge as a Rust dependency. What 47 drives,
and what of the 45 line it does not have, is in [`docs/FEATURES.md`](docs/FEATURES.md); the 45
line itself is described under [The released line](#the-released-line).

## State of the rebuild

1. 47.0.2 runs on CIRISPersist v62.1.0, CIRISVerify v23.15.0 and Leviculum v0.34.0+ciris.5,
   and needs Rust 1.92 or newer. CIRISKernel (0.6.22) comes in through persist; edge does not
   pin it. Rows use the new signed form, `ceg-row/2`, carried as opaque bytes. There is no JSON
   between nodes.
2. Driven by the runtime (`Mesh::start`): the Reticulum link layer and its hardening, the
   dial policy, link bring-up with the handshake, the seal and node-wide admission,
   replication (class 0 first, the accord set first on every link), the device-join door,
   sealed link datagrams, typed telemetry and the host's gate verdicts.
3. A node starts on the real persist store, and two nodes key a link and exchange what the
   store allows. The persist adapter serves the row, audience, route, seat and accord-set
   verbs and in-row files. On the real store, chunked files, the direct-link standing check and
   the contact-code dial still wait on persist, and each answers a named wait. Which verbs are
   served is listed in [`docs/FEATURES.md`](docs/FEATURES.md).
4. Also driven, through the hookups in `src/mesh/wire/` and several only when the host
   configures them: calls, the blob plane, the mailbox, the pacer, direct links, the
   contact-code dial, the pairing code, room keys, shaping (off by default) and hidden groups
   (off by default). Hidden groups hide content, not contact. The Constitution states the
   limit: group existence, rough size and churn are observable (CC 1.13.3.1; threat model
   R-C1). Replication counters for operators are in [`docs/TELEMETRY.md`](docs/TELEMETRY.md).
5. Each feature's state (driven, built or absent) is in [`docs/FEATURES.md`](docs/FEATURES.md).
6. **What 47's own tests measure.** They run on one machine. Two nodes come up and converge
   over Reticulum on TCP and on UDP loopback, and the runtime runs over the in-memory network.
   This tree records no multi-machine run and no NAT-traversal success rate.

## How the layers fit

```
                      host (server, client)
                               |
  +------------------------------------------------------+
  | replication | request door | mailbox    | calls      |      +-------------+
  | CHAV CWNT   | CREQ CRSP    | CSEV CSEA  | Frame::Call|----->|             |
  | CROW CMIS   |              | CSER       | datagrams  | asks | store port  |
  +------------------------------------------------------+      |             |
  | frames: binary, fixed layouts, bounded decoder       |      | the one     |
  +------------------------------------------------------+      | door to     |
  | link bring-up: CLNK, Hello, keying, attribution      |----->| persist     |
  +------------------------------------------------------+ asks |             |
  | handshake (CTKX v2) and per-frame seal (0x02)        |      +-------------+
  +------------------------------------------------------+
  | link layer: Reticulum over leviculum; in-memory net  |
  +------------------------------------------------------+
```

- The link layer gives reliable, ordered whole messages and unreliable datagrams. It keys nothing.
- The handshake and seal are CIRISVerify's; edge writes the drivers and no cryptography.
- Bring-up turns a raw link into a sealed one attributed to a known peer.
- Above it, four things cross a link: rows, the device-join request, the sealed envelope and a
  call's realtime plane.
- Every question about a row (may this peer have it, is it held, where is a node's route) goes
  to the store through one port. See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Cargo features

Declared in `Cargo.toml`:

| Feature | What it does in 47 |
|---|---|
| `transport-reticulum` | The Reticulum link layer over leviculum, with every interface under this one gate: TCP server and client and UDP (traffic tested), Auto (discovery tested where the host has multicast), Local, Pipe and I2P (build only), and RNode, serial, KISS and AX.25 KISS (build only, never tested against hardware). There is no per-interface feature and no packet-radio feature |
| `rooms-mls` | The lifted MLS room code (`src/rooms/mls/`); off by default, not on the day-one path |
| `mesh-harness` | A tracing subscriber for harness runs |
| `test-anchor` | The test trust anchor of persist and CIRISVerify; never in production |

The default feature set is empty.

## Build and test

The repository's hooks run these:

```
cargo fmt --all -- --check
cargo clippy --features "transport-reticulum mesh-harness test-anchor" --all-targets -- -D warnings
```

Tests are run filtered, one module at a time, for example:

```
cargo test --lib -- mesh::frame
cargo test --lib -- mesh::handshake
cargo test --lib -- mesh::seal
cargo test --lib -- store_port
```

CI runs `cargo fmt`, clippy over four feature sets (the line above, the default features,
`transport-reticulum` alone, and the three with `rooms-mls`), `cargo doc` with warnings as
errors, `cargo test --lib --features "transport-reticulum mesh-harness test-anchor"`,
`cargo deny`, and two test-only cross-builds: Android (arm64-v8a and x86_64, through
`cargo ndk`) and iOS (device and simulator, on a push). Edge publishes nothing from them. There
is no `tests/` directory; every test is a unit test beside its module.

## Where the plan and designs live

On the planning branch `design/calls-sota`, under `FSD/`:

- `EDGE_47_CLEAN_MESH.md`: the plan, its rules and the steward's rulings.
- `EDGE_47_FEATURE_LEDGER.md`: every feature of the released line and its 47 status.
- `EDGE_47_RETURN_DESIGN.md`: field hardening, shaping and NAT on the new link layer.
- `EDGE_47_CALLS_DESIGN.md`: calls on the new link layer.
- `EDGE_47_FILES_DESIGN.md`: files, hidden groups, first contact, host surface and tools.
- `EDGE_47_CC_INTENT_LEDGER.md` and `EDGE_47_CC_OBLIGATIONS.md`: the Constitution's audits.

The rulings of 2026-11-29 are recorded in issues CIRISAI/CIRISEdge #1038 to #1058. The TLA+
models are in the call-congestion model repository under `rules_453/`.

In this tree: [`docs/FEATURES.md`](docs/FEATURES.md) (what the library has),
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) (how it is layered),
[`MISSION.md`](MISSION.md) (why it exists). Other documents under `docs/` and `FSD/` describe
the released line and are being corrected or removed.

## The released line

The 45.x tags (newest `v45.3.1`, the long-term support line) and the never-released 46
candidate (commit `138f5afa`, tag `keep/46-candidate-138f5afa`) carry the older feature set: rooms over MLS,
files and the blob swarm, calls on member relays, link shaping, direct links, the Python and
mobile bindings, and the HTTP transport. Read that commit's `README.md`, `CHANGELOG.md` and
`docs/RELEASE_NOTES.md` for what it ships and how to consume it.

## Related repositories

All of these are under the CIRISAI organisation. They are listed in the layer order above.

- CIRISConstitution: the rules. Part 5 covers transport.
- CIRISVerify: signing, encryption and the key store.
- CIRISKernel: turns rows into answers.
- CIRISPersist: admits and stores signed rows, and answers who may have each one.
- leviculum: the Rust Reticulum under edge's link layer.
- CIRISAgent: the AI agent.
- CIRISServer: the node that links persist, edge and verify. It also carries the metrics
  lens, which used to be the separate CIRISLens, and from 0.6 the registry's authority.
- CIRISClient: the app.

Alongside these:

- CEWP: the evidence, models and simulations.
- CIRISConformance: cross-checks the components against each other.

## License

AGPL-3.0-or-later, matching the rest of CIRIS. Why: [`MISSION.md`](MISSION.md) section 10.
</content>
</invoke>
