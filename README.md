# `ciris-edge`

`ciris-edge` is the transport layer of CIRIS. It is a Rust library that a host (the server, a
client) links in. It moves signed rows between nodes over Reticulum, keys and seals every link
with a post-quantum handshake, and asks the store, never itself, who may have each row. It does
not store, build or parse rows, and it does not decide trust.

This tree is **47.0.0**, a clean-break rebuild: a 47 node does not talk to a 45 node. It ships
as a Rust crate only, consumed by git tag. Edge ships no mobile or Python assets; the server
builds and publishes the mobile assets and embeds edge as a Rust dependency. Features of the 45
line that 47 does not drive yet are listed in [`docs/FEATURES.md`](docs/FEATURES.md); the 45
line itself is described under [The released line](#the-released-line).

## State of the rebuild

1. 47 runs on persist v62.0, CIRISVerify 23.8.2 and CIRISKernel 0.5.3, with a new signed-row
   form, `ceg-row/2`, carried as opaque bytes. There is no JSON between nodes.
2. Driven by the runtime (`Mesh::start`): the Reticulum link layer and its hardening, the
   dial policy, link bring-up with the handshake, the seal and node-wide admission,
   replication (class 0 first, the accord set first on every link), the device-join door,
   sealed link datagrams, typed telemetry and the host's gate verdicts.
3. A node starts on the real persist store, and two nodes key a link and exchange what the
   store allows. The persist adapter serves 14 of the store port's 34 verbs.
4. Built with their own tests, each with a runtime hookup in `src/mesh/wire/` that the runtime
   does not call yet: calls, the blob plane, the mailbox, the shaper, direct links, hidden
   groups (off by default), the contact-code dial, the pairing code and room keys.
5. Each feature's state (driven, built or absent) is in [`docs/FEATURES.md`](docs/FEATURES.md).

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

CI runs `cargo fmt`, the clippy line above, `cargo test --lib --features "transport-reticulum
mesh-harness test-anchor"` and `cargo deny`. There is no `tests/` directory; every test is a
unit test beside its module.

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

All under the CIRISAI organisation: CIRISConstitution (the rules; Part 5 is transport),
CIRISPersist (the store), CIRISVerify (signing, encryption, the key store), CIRISKernel (rows
into answers), CIRISServer (the node that links persist, edge and verify), CIRISClient (the
app), CIRISConformance (cross-checks the components), and leviculum (the Rust Reticulum under
the link layer).

## License

AGPL-3.0-or-later, matching the rest of CIRIS. Why: [`MISSION.md`](MISSION.md) section 10.
</content>
</invoke>
