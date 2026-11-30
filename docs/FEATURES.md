# CIRIS Edge: the features it has, and where each stands

Written 2026-11-29 for the 47 tree. This document says what the library does, feature by
feature, and for each one whether it works in the released line and where it stands in the
rebuild. It describes nothing as present that is not.

## Summary

- **What edge is.** `ciris-edge` is the transport layer of CIRIS, a federated system whose
  every act is a signed row. Edge moves those rows between nodes over Reticulum, keys and
  seals every link, and asks the store, never itself, who may have each row. It is a Rust
  library linked into a host (the server, a client). It does not store rows, build rows,
  parse rows, or decide trust.
- **The released line carries the full feature set.** The 45.x tags (newest `v45.3.1`) and
  the 46 candidate (commit `138f5afa`, kept as `keep/46-candidate-138f5afa`) ship links,
  replication, rooms over MLS, files and the blob swarm, calls, shaping, direct links,
  Python and mobile bindings and the rest. Anyone who needs those features today uses that
  line.
- **47 is a clean-break rebuild, and it is mid-way.** It runs on a new store (persist v62,
  candidate `76ec0c57`) and a new signed-row form (`ceg-row/2`, carried as opaque bytes).
  It has no JSON and no canonicalisation between nodes, one port to the store, and no older
  peer to stay compatible with. Most of its modules exist on separate `s47/*` branches and
  are not yet merged into `work/47.0`.
- **Every feature returns before the 47.0 tag**, except the ones the steward retired by
  name (the table near the end). Several return in a changed form, and each such change is
  stated.

### How to read a status

Each feature ends with three fields.

- `Released line (45/46):` **yes**, **no**, or **partly**.
- `Rebuild (47):` one of
  - **BUILT AND TESTED**: the module is on `work/47.0` (the pushed base) and has unit tests.
    Model-checked is said only where a TLA+ model covers it (see section 16).
  - **BUILT, NOT YET INTEGRATED**: the module and its tests exist on an `s47/*` branch that
    is not merged into `work/47.0`.
  - **BUILDING**: part of the feature is on a branch and the rest is not; work is in
    progress.
  - **DESIGNED**: a design exists (cited); there is no code.
  - **NOT STARTED**: neither code nor a finished design; usually a ruling or an issue says
    what is owed.
  - **CHANGED**: the feature returns in a different form (the form is stated, and the build
    state of the new form is given after it).
- `Depends on:` what outside the library the feature needs and does not have yet.

"Tests" counts `#[test]` and `#[tokio::test]` functions in the named file. Test counts and
module descriptions are read from the code at the branch tips below. No test was run for this
document; that a test passes is reported by the branch's own history, not verified here.

### Branch tips read

| Branch | Tip | What it holds |
|---|---|---|
| `work/47.0` | `8c705286` | The base: frames, handshake, seal, link keys, request door, store port and in-memory store, carried 46 modules |
| `s47/link` | `495d7e33` | Link layer trait, in-memory network with datagrams, Reticulum driver, dial policy, the ruled request-door order |
| `s47/replicate` | `b0763f9b` | Replication exchange and its driver, the `Waiting` store outcome |
| `s47/peer` | `734d7184` | Link bring-up, the runtime `Mesh::start` (merges older `s47/link` and `s47/replicate`) |
| `s47/adapter` | `34d98049` | The store port over the real persist engine |
| `s47/rooms` | `ae627fa8` | Room keys, grants, the chat seal, the stream key; MLS lifted and not imported |
| `s47/mail` | `60c8e2ac` | Sealed envelope frames and the mailbox core |
| `s47/callwire` | `ab8a8fe1` | Call wire codecs and `Frame::Call` |
| `s47/budget` | `7e3f9cda` | Egress budget controller and pacer |
| `s47/tree` | `cddf988d` | The relay tree controller, lifted, with its closed-loop simulator |
| `s47/direct` | `16e950a9` | The store's address predicate verb (`may_show_address`) |
| `s47/pairing` | `34ae698e` | The pairing code |
| `s47/admit` | `1e49fb60` | Node-wide admission for link bring-up |
| `s47/shape` | `734d7184` | No commits of its own yet (same tip as `s47/peer`) |

Branches move. A later tip may hold more than this document says.

## Status at a glance

| # | Group | Features | BUILT AND TESTED | BUILT, NOT YET INTEGRATED | BUILDING | DESIGNED | NOT STARTED | CHANGED | In one line |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Links and transport | 12 | 0 | 7 | 0 | 4 | 1 | 0 | Reticulum over TCP works on a branch; hardening is designed |
| 2 | Link security | 8 | 4 | 2 | 0 | 0 | 1 | 1 | The handshake and seal are on the base; bring-up is on a branch |
| 3 | First contact and device join | 7 | 1 | 2 | 0 | 2 | 2 | 0 | The join door works; stranger carriage and bootstrap are owed |
| 4 | Rows: carriage and replication | 13 | 3 | 5 | 0 | 1 | 2 | 2 | Replication converges on the in-memory store; the real store does not answer yet |
| 5 | Rooms and chat keys | 7 | 0 | 0 | 0 | 0 | 1 | 6 | Granted room keys replace MLS, on a branch |
| 6 | Sealed envelopes and the mailbox | 3 | 0 | 2 | 0 | 0 | 1 | 0 | The mailbox core is built and not wired |
| 7 | Calls | 7 | 0 | 4 | 1 | 1 | 1 | 0 | Wire, budget, pacer and tree are built apart; the call itself is designed |
| 8 | Traffic shaping and privacy | 3 | 0 | 0 | 0 | 2 | 1 | 0 | Designed only; onion is 47.1 |
| 9 | NAT traversal and direct links | 2 | 0 | 0 | 1 | 1 | 0 | 0 | The address predicate is built; the direct core is not |
| 10 | Files and large content | 3 | 0 | 1 | 0 | 2 | 0 | 0 | Small files ride rows; large files are designed |
| 11 | Hidden groups | 1 | 0 | 0 | 0 | 1 | 0 | 0 | Designed on the room key |
| 12 | Load, budgets and back-pressure | 5 | 3 | 1 | 0 | 0 | 1 | 0 | Bounds are built; the 46 ladder and levers are carried unwired |
| 13 | Trust, the accord and the halt | 4 | 0 | 0 | 0 | 0 | 3 | 1 | The halt's first-class carriage is owed |
| 14 | Telemetry | 4 | 1 | 1 | 0 | 2 | 0 | 0 | Counters and tokens exist; the event stream is designed |
| 15 | Host API | 4 | 1 | 1 | 0 | 1 | 0 | 1 | A Rust runtime handle on a branch; no bindings |
| 16 | Formal assurance and tests | 4 | 2 | 0 | 0 | 1 | 1 | 0 | Five core models checked; the harness and benches are owed |
| | **All** | **87** | **15** | **26** | **2** | **18** | **15** | **11** | |

---

## 1. Links and transport

### 1.1 The link layer interface

A trait, `LinkLayer`, that gives the mesh reliable, ordered whole messages between two nodes
and one stream of events (`Up`, `Data`, `Closed`, `Announce`). It keys nothing, seals nothing
and knows no identities. It also has default methods for an unreliable datagram path, the
uplink's egress age, an egress rate hook, and `path_of` (neighbour, forwarded, direct,
unknown), which return "unsupported" or "unknown" until a layer implements them.

- **Guarantee.** A message sent on one link arrives whole and in order at the other end, or
  the link reports `Closed`.
- **Limits.** One message is at most `MAX_MESSAGE` = 2 MiB.
- **Status.**
  - Released line (45/46): yes (as the older `Transport` trait, which carried the JSON
    envelope).
  - Rebuild (47): BUILT, NOT YET INTEGRATED: `mesh::link` on `s47/link`. The trait has no
    tests of its own; its two implementations do.
  - Depends on: nothing outside the library.

### 1.2 The in-memory network for tests

`MemNet`: an in-process network of nodes that behaves like the real layer for tests. One
queue per endpoint keeps `Up`, `Data` and `Closed` in order under delay. It supports
partitions, dropped links and announces. Its datagram model is deterministic for a seed: loss,
delay, duplicates and rate admission are drawn at send time, with leviculum's 64-wide receive
window copied so tests see what the field shows.

- **Guarantee.** The same seed gives the same datagram deliveries; a datagram never waits
  behind a reliable message.
- **Limits.** Test use only.
- **Status.**
  - Released line (45/46): no.
  - Rebuild (47): BUILT, NOT YET INTEGRATED: `mesh::link::mem` and `mem::datagram` on
    `s47/link` (8 tests in `mem.rs`, 9 in `dgram_tests.rs`).
  - Depends on: nothing.

### 1.3 Reticulum transport over leviculum

`RnsLink` implements the link layer over leviculum (`v0.34.0+ciris.5`). It builds a node from
config, registers this node's destination, announces, dials a destination hash, accepts
inbound links, sends one whole message at a time on a link's Channel (cut into `CFRG`
fragments above one Channel message), reassembles inbound messages, reaps idle links, and maps
leviculum's events.

- **Guarantee.** Two nodes joined by a TCP interface dial, exchange messages both ways and
  close; a node keeps its destination across restarts (loopback tests).
- **Limits.** TCP server and TCP client interfaces only. Idle timeout 5 min; dial timeout
  10 s; fragment send timeout 3 s; event channel 1,024. A message that begins with the `CFRG`
  or `CNAK` magic is refused. Not built here: pools, direct links, datagram lanes, announce
  policy (module docs, "Left out").
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): BUILT, NOT YET INTEGRATED: `mesh::rns` on `s47/link` (4 loopback tests in
    `rns/tests.rs`).
  - Depends on: nothing outside the library.

### 1.4 The transport identity and its custody

The node's Reticulum identity (its Ed25519 and X25519 transport keys) is loaded from a
keystore entry or a mode-0600 file, or generated on first boot, so the node keeps its
destination hash. A 46 identity file is adopted into the keystore if the keystore has no
entry.

- **Guarantee.** A node restarted on the same keystore answers on the same destination.
- **Limits.** The adoption of the 46 file is a local migration path. The feature ledger
  flagged it under the cut's rule 6 (compatibility code is deleted); no decision is recorded.
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): BUILT, NOT YET INTEGRATED: inside `mesh::rns` on `s47/link`.
  - Depends on: nothing.

### 1.5 Announcing

A node announces its destination at start, every 300 s, once after its own route changes or a
link is attributed, and at once on a network change, never twice within 10 s. Changes inside
the gap coalesce into one announce.

- **Guarantee.** A started node announces within 300 s and after each attributed link, gap
  permitting (dialer tests).
- **Limits.** Not built: placement rules (a `self`-scoped node unannounced), and ruling
  CIRISEdge#1051 (an unowned node started announced serves only the pairing plane).
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): BUILT, NOT YET INTEGRATED: `RnsLink::announce` and the announce rule of
    `mesh::dialer` on `s47/link`.
  - Depends on: the host saying whether the node is owned (CIRISEdge#1051).

### 1.6 Forwarding for others

A node can run in leviculum's transport mode and forward packets for other nodes, which is how
a device behind NAT is reached through a public node.

- **Guarantee.** With `enable_transport` on, leviculum forwards for others.
- **Limits.** The default is off. Ruling CIRISEdge#1053 says forwarding and the mailbox hold
  are on by default for an owned node; the default has not been changed.
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): BUILT, NOT YET INTEGRATED: `RnsConfig::enable_transport` in `mesh::rns` on
    `s47/link`, default `false` (against the ruling).
  - Depends on: the host saying the node is owned.

### 1.7 The dial policy

`Dialer`, a pure core that decides which links a node keeps. One link per peer: when both ends
dial at once, both close the same duplicate without talking (lower dialler destination hash
wins; same dialler, lower link id wins). It never dials itself or a destination with a link or
a dial in flight, and a raw (not yet attributed) link counts as a link. Preferred destinations
dial first, then wanted, then announced.

- **Guarantee.** Both ends keep the same link of a duplicate pair; a destination with a raw
  link is never dialled again.
- **Limits.** Defaults: `max_links` 64 (a preferred link may exceed it), 4 dials in flight,
  redial 1 s doubling to 300 s with plus or minus 20 percent seeded jitter, a non-preferred
  destination given up after 8 consecutive failures, only a link attributed for 60 s forgives
  failures, a network change clears backoffs at most once per 10 s, at most 4,096 remembered
  destinations. The seat profile's `max_links` is an open question (RETURN_DESIGN G1.2).
- **Status.**
  - Released line (45/46): partly (pools, a dial semaphore and backoffs, in another shape).
  - Rebuild (47): BUILT, NOT YET INTEGRATED: `mesh::dialer` on `s47/link` (21 tests).
    Model-checked: `Dialer.tla`. The direct-beats-relayed tie-break (RETURN_DESIGN D16) is
    not built.
  - Depends on: nothing.

### 1.8 Interfaces beyond TCP

Auto (LAN multicast), UDP, Local (a shared instance), RNode (LoRa radio), I2P and packet
radio, so a node can join over a local network or radio.

- **Guarantee.** None today.
- **Limits.** `Cargo.toml` still declares six `transport-reticulum-*` sub-features and
  `transport-packet-radio`; `mesh::rns` ignores them and builds TCP only.
- **Status.**
  - Released line (45/46): partly (Auto, UDP, Local, RNode built; I2P runtime and packet-radio
    hardware drivers were deferred).
  - Rebuild (47): NOT STARTED (plan section 5.2 item 4).
  - Depends on: nothing outside the library.

### 1.9 Idle and dead links reaped on both sides

A link that carries nothing for the idle timeout is closed at whichever end notices. The
design adds a second observation before a close, stamps on every landed fragment, removal of
records the node no longer holds, and a pass at once on a control-plane overflow, so both ends
let go of a dead link (RETURN_DESIGN H4).

- **Guarantee (today).** A link idle for 5 min is closed by `RnsLink`'s reaper.
- **Limits.** The H4 rules are not built. The reaper runs every `idle_timeout / 4`.
- **Status.**
  - Released line (45/46): yes (#819 dialler side, #853 responder side).
  - Rebuild (47): DESIGNED (RETURN_DESIGN Group 1 H4, task H-T2). Simple idle reaping is in
    `mesh::rns` on `s47/link`.
  - Depends on: nothing.

### 1.10 The stall guard

A link whose sends land nothing (3 zero-landing sends in a run, or 30 s from the run's first
send, unless a message arrived in the last 2 s) is declared dead. A dead direct link returns to
its relayed path; any other dead link closes.

- **Guarantee.** None in 47 today.
- **Limits.** The 46 module `src/transport/link_stall.rs` is kept on `work/47.0` (8 tests) and
  is called by nothing.
- **Status.**
  - Released line (45/46): yes (#926, 45.2.0).
  - Rebuild (47): DESIGNED (RETURN_DESIGN H11, task H-T5).
  - Depends on: direct links (section 9) for the return-to-relay half.

### 1.11 Bounded reassembly and path-aware dial patience

Fragment reassembly keyed by message id and part, at most 2 partial messages per link and
32 MiB node-wide (H13). A dial with a known path waits 30 s; with an identity known and no
path, it seeks a path for 3 s and then dials with 5 s; with no identity, it fails at once
(H12).

- **Guarantee.** None in 47 today. The design's property is that a genuine message is never
  dropped by the bound (`EnvelopeCost.tla`, `GenuineNotDropped`).
- **Limits.** Today `mesh::rns` bounds reassembly per link only (RETURN_DESIGN M.2 cites
  32 MiB per link) and dials with a flat 10 s.
- **Status.**
  - Released line (45/46): partly.
  - Rebuild (47): DESIGNED (RETURN_DESIGN H12, H13; tasks H-T3, H-T4).
  - Depends on: nothing.

### 1.12 Suspend, resume, and an event pump that never waits

Suspend refuses new sends, closes every link, waits up to 100 ms for the closes to flush, then
stops the node; resume rebuilds it and raises a network change (H15). The link event loop never
waits on a consumer, the store or the host (H5).

- **Guarantee (today).** Data hand-off from the event loop to a link task is `try_send`; a full
  link is closed (`mesh_peer_backlog`) rather than waited on.
- **Limits.** The loop still awaits a bounded channel to signal `Closed` (feature ledger clean
  check item 10). The 46 module `src/transport/lifecycle.rs` is kept on `work/47.0` (2 tests)
  and is called by nothing.
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): DESIGNED (RETURN_DESIGN H5, H15; tasks H-T8, H-T10).
  - Depends on: nothing.

## 2. Link security: handshake, seal, attribution

### 2.1 The link handshake (CTKX version 2)

A sans-I/O driver around CIRISVerify's mutual X-Wing handshake (`ciris_crypto::transit`,
verify v23.8). It keys a sealed link in mutual mode (both static keys known) or first-contact
mode (the initiator proves possession of an ephemeral key and is promoted later). Edge adds no
cryptography: byte parts in, byte parts out, one error type with telemetry tokens, and a
static-key trait so a vault or hardware can hold the link key.

- **Guarantee.** Sending the answer attributes nothing: the initiator is attributed only when
  its confirmation verifies. A replayed first message is answered and never confirmed. Any
  error closes the handshake for good.
- **Limits.** Version 1 is refused by name. Encapsulation randomness comes from the caller's
  RNG and is never reused.
- **Status.**
  - Released line (45/46): no (46 had the responder-only version 1).
  - Rebuild (47): BUILT AND TESTED: `mesh::handshake` on `work/47.0` (21 tests, including
    CIRISVerify's known answers reproduced through the driver). The handshake's cryptography is
    CIRISVerify's; edge's composition of it is modelled in `LinkBringUp.tla` (see 2.5).
  - Depends on: nothing.

### 2.2 The per-frame seal

`LinkSeal` wraps CIRISVerify's reference seal frame version `0x02`:
`0x02 | phase | counter u64 | AES-256-GCM ciphertext | tag`. Five lanes (Channel, Resource,
Request, Response, Datagram), one strictly increasing counter per lane across a phase change, a
128-frame replay window per lane, and one re-key to phase 1.

- **Guarantee.** A frame opens only on its own lane and direction; a flipped bit anywhere is
  refused; a repeat is refused and an out-of-order frame inside the window opens once; a
  counter is never reused.
- **Limits.** A frame over 4 MiB is refused before any work. A replayed or stale-phase frame
  does not close the link; every other seal error does. Tokens are `link_seal_*`; ruling
  CIRISEdge#1056 renames them to the register's `seal_*` (not done). The promotion switches
  phase at once on every lane, which is safe on the ordered Channel and not once the datagram
  lane exists (CC_OBLIGATIONS A17).
- **Status.**
  - Released line (45/46): yes (hybrid transit seal E1 on every frame, older version).
  - Rebuild (47): BUILT AND TESTED: `mesh::seal` on `work/47.0` (15 tests, including
    CIRISVerify's known answers).
  - Depends on: nothing.

### 2.3 The node's static link keys

A node's transit key is an X-Wing key: a 32-byte seed and nothing else. `StaticKeySource` says
who holds it: edge's own custody (a seed file minted on first boot), a seed the host hands
over, or a decapsulation the host keeps (a vault or hardware). An onion hop key slot exists for
47.1.

- **Guarantee.** A seed file resolves to the same public key every time; a wrong-length or
  group- or world-readable file is refused and left untouched; debug output holds no byte of a
  seed.
- **Limits.** The plan says the default custody is a seed in the transport-identity keystore;
  the code's default is a seed file beside the identity (feature ledger clean check item 9).
  The 64-byte root seed of 46 is never read.
- **Status.**
  - Released line (45/46): partly (custody existed with the older 64-byte root seed).
  - Rebuild (47): BUILT AND TESTED: `mesh::keys` on `work/47.0` (8 tests).
  - Depends on: nothing.

### 2.4 The pinned own route

A seat whose binding the bundle in force cites by row id runs `OwnRoute::Pinned`: at start it
compares the row id, the transit key and its own destination with the route row the store
holds, and refuses to start on any difference or on no row. It never publishes or supersedes
its own route row.

- **Guarantee.** A pinned node never runs on keys its own row does not name.
- **Limits.** Ruling CIRISEdge#1043: after a counted `transport:canonical_rebind` the live row
  is a different row, so a pinned seat would not boot; the check must follow the store's answer
  for the binding in force. Not done.
- **Status.**
  - Released line (45/46): partly.
  - Rebuild (47): BUILT AND TESTED: `check_pinned` in `mesh::keys` on `work/47.0`; it is wired
    into `Mesh::start` on `s47/peer` (test
    `node_a_pinned_node_refuses_to_start_on_each_kind_of_mismatch`).
  - Depends on: a store answer for the binding in force (CIRISEdge#1043).

### 2.5 Link bring-up and attribution

`LinkSession` takes a raw link to a keyed, sealed, attributed one. The dialler sends a 37-byte
link-open frame (`CLNK`); the dialled end sends its hello set as a plain `Hello`; the dialler
uses only the route whose destination hash equals the destination it dialled, keys the link,
and from then on every message is sealed on the Channel lane. A first-contact link is promoted
(re-keyed under the old keys first) once the initiator's route is held.

- **Guarantee.** A Hello carrying some other node's route never keys the link; a frame before
  keying, a plain frame after keying, or a tampered sealed frame closes the link; a replayed
  sealed frame is dropped and the link survives. Until the far end can accept rows, the dialler
  may send only `Hello`, `Request` and `Response`.
- **Limits.** Handshake deadline 15 s, promotion deadline 15 s. No before-keys hold exists:
  early frames close the link (see 2.7). The Hello is read once at start, not live per link
  (RETURN_DESIGN H2 is designed, not built).
- **Status.**
  - Released line (45/46): yes (with route fetch, the old key exchange and an announce
    attestation).
  - Rebuild (47): BUILT, NOT YET INTEGRATED: `mesh::peer` on `s47/peer` (22 tests).
    Model-checked: `LinkBringUp.tla`.
  - Depends on: the store's `node_at` and `node_route` answers (the persist adapter answers
    `Unavailable` for both at the pin, so on the real store no link keys yet).

### 2.6 Node-wide admission for bring-up

`Admission`, a pure core: at most 1,024 raw links (a new one past the cap closes the oldest raw
link), at most 512 keyed but unattributed links (oldest closes), an unattributed link closes
120 s after keying unless promoted, a node-wide window of 256 handshakes per 10 s before any key
is proven, and after the confirmation verifies, 16 handshakes per 10 s for a key with no stored
route and 64 for one with a route. A claimed but unproven key is never charged.

- **Guarantee.** A flood of raw links cannot lock out a newcomer; handshakes that never verify
  spend no key budget; the key ledger never holds more than 4,096 keys.
- **Limits.** Decapsulation permits default 2 (the design says max(1, min(4, cores / 2))). The
  core is not wired into bring-up: today each link handshakes in its own session with no
  node-wide limit (CIRISEdge#1042).
- **Status.**
  - Released line (45/46): yes (four workers, per-window quotas, 512 stranger and 1,024 raw
    links).
  - Rebuild (47): BUILT, NOT YET INTEGRATED: `mesh::admit` on `s47/admit` (9 tests). Its rules
    follow the ruled order of `RequestDoor.tla` by analogy; the handshake door's own model
    (`HandshakeDoor.tla`, `LinkAdmission.tla`) is not written.
  - Depends on: nothing outside the library.

### 2.7 No before-keys hold

46 held up to 256 KiB of frames that arrived before a link was keyed, and that bound dropped
first large messages. 47 has no hold: any frame before keying closes the link.

- **Guarantee.** A frame injected before keying closes the link (test
  `peer_a_frame_injected_before_keying_closes_the_link`).
- **Limits.** The Constitution's text still has the bounded hold (CC 5.3.3.10 E1 item 9); the
  text change is owed (CC_OBLIGATIONS section 6 item 13).
- **Status.**
  - Released line (45/46): yes (a 256 KiB hold).
  - Rebuild (47): CHANGED: the hold is replaced by "close on any early frame", which is true by
    construction of the ordered Channel; built in `mesh::peer` on `s47/peer` (BUILT, NOT YET
    INTEGRATED).
  - Depends on: a text change by the Constitution.

### 2.8 A contact-code dial checked before sealing

Ruling CIRISEdge#1049: the dialled node's unrequested Hello push is accepted in place of
request and answer, and a dial made from a contact code goes through the store's checked
admission of that pre-seal answer (a code commitment, a key-plane record or a Rooted binding,
else fail closed, with five `code_*` refusals) before the link is sealed.

- **Guarantee.** None today: the dialler applies every Hello statement and binds by
  destination hash only. Edge has no fail-closed path of its own (CC_OBLIGATIONS A8).
- **Limits.** Edge builds the port verb and the dial path; the check is the store's.
- **Status.**
  - Released line (45/46): partly (a PQC anchor bound the key record a dial fetched, #964).
  - Rebuild (47): NOT STARTED.
  - Depends on: a store verb for the checked pre-seal admission.

## 3. First contact and device join

### 3.1 The device-join request door

The one opaque message between nodes that is not a row (plan section 3.1). An unowned device
sends `CREQ` (request id, kind `0x0000_0002`, its self-signed key record, a payload of the
32-byte challenge, a proof signed by its node key); the owner's node answers `CRSP` (ok,
refused by name, or busy, with the two approval rows). `RequestDoor` guards the receive side
and hands the request to the one handler the host installs; `PendingRequests` keeps the
asker's table. The runtime dials a stranger target when it has no link.

- **Guarantee.** Cheap checks run before the signature, so a flood never reaches it; a second
  request with a pending id never replaces the first; a forged or malformed request gets no
  answer.
- **Limits.** Payload and answer at most 8 KiB each; 3 requests per sender key and 6 per link
  per 60 s window; 32 pending node-wide; a request expires after 30 s. On `work/47.0` the order
  is the text's (per-key rate first, charged on the claimed record). Ruling CIRISEdge#1047 orders
  per-link rate, node-wide ceiling, duplicate id, signature, then the per-key rate on the
  verified key; that order is on `s47/link` and `s47/direct`, not on the base or `s47/peer`.
  Owed: one pending request per sender key (CIRISEdge#1045); the signature over the link's
  handshake transcript (CIRISEdge#1050); silence, not `Busy`, for a stranger's refused request
  (CIRISEdge#1056). The two approval rows may exceed 8 KiB (an estimate of 11 to 19 KB in
  CC_OBLIGATIONS A43, not measured).
- **Status.**
  - Released line (45/46): partly (the opaque request plane, #683, inside the JSON envelope).
  - Rebuild (47): BUILT AND TESTED: `mesh::request` on `work/47.0` (14 tests), in the text's
    order. The ruled order is BUILT, NOT YET INTEGRATED on `s47/link`. Model-checked:
    `RequestDoor.tla` (the `s47/link` order is the model's passing variant). The host handler
    is wired in `Mesh::start` on `s47/peer` (test
    `node_a_stranger_request_is_handled_refused_without_a_handler_and_rate_limited`).
  - Depends on: the host's "add a device" window and handler.

### 3.2 The Hello: a node's first frame

The dialled end hands its own route row's statements as the link's first frame, in the clear,
so a stranger learns the key to encapsulate to; the dialler sends its own hello set sealed,
after keying.

- **Guarantee.** Hello statements are applied at the store's door in order and each outcome
  is counted; the transport interprets none of them.
- **Limits.** At most 32 statements and 256 KiB. The magic is `CMHL` (the plan says `CHLO`,
  which is taken by an older frame). The Hello carries the route row's statements but not the
  node's own key record, so a stranger holds the route as waiting and closes
  (`mesh_peer_no_route_after_hello`; CC_OBLIGATIONS A15). No rate limits the Hello.
- **Status.**
  - Released line (45/46): partly (route fetch `CTKR`/`CTKA` and the `CANN` frame).
  - Rebuild (47): BUILT, NOT YET INTEGRATED: `Frame::Hello` in `mesh::frame` (base) and its use
    in `mesh::peer` on `s47/peer`.
  - Depends on: the store holding the node's route row (persist produces it; see 4.12).

### 3.3 The pairing code

A matching code shown on both screens when a device is added: SHA-256 over the two 32-byte
values in sorted order and a locked tag, shown as BIP-39 words (default 5, about 55 bits) or
digits (default 6). Lifted from the older SAS, version 2 only.

- **Guarantee.** The code is a pure function of the two values and the tag; it is the same at
  both ends whichever is "local"; one flipped bit changes it.
- **Limits.** Which two values the host passes is the host's. Ruling CIRISEdge#1050 says the
  code is over the requester key's thumbprint; that the host does so is not verified here.
- **Status.**
  - Released line (45/46): yes (`sas.rs`, called by the server).
  - Rebuild (47): BUILT, NOT YET INTEGRATED: `mesh::pairing_code` on `s47/pairing` (14 tests,
    with known answers).
  - Depends on: the client showing the code (CC intent ledger G2).

### 3.4 An unowned node serves the pairing plane only

Ruling CIRISEdge#1051: a node the host starts as unowned and announced answers only the Hello,
the handshake and the join request until it is bound.

- **Guarantee.** None today; such a node answers any dialler.
- **Status.**
  - Released line (45/46): no.
  - Rebuild (47): NOT STARTED.
  - Depends on: an `unowned` flag from the host.

### 3.5 A stranger receives the consent-free public set

CIRISEdge#1040: on a keyed, unattributed link, a bounded replication of key records,
revocations, occurrences, routes of unowned nodes and accord rows, under the stranger budgets,
with the set named by the store.

- **Guarantee.** None today: on an unattributed link nothing replicates.
- **Status.**
  - Released line (45/46): yes (first-contact narrowing of the serve gate).
  - Rebuild (47): NOT STARTED.
  - Depends on: a store read or class naming the consent-free set.

### 3.6 Bootstrap from the genesis seats

A fresh device dials the bundle's serve seats as bootstrap peers, from the seat bindings' dial
hints.

- **Guarantee.** None today; bootstrap TCP addresses come from host config only.
- **Status.**
  - Released line (45/46): yes (#281).
  - Rebuild (47): DESIGNED (FILES_DESIGN 2A section 4.2, task FC-T2).
  - Depends on: a store verb `seat_dials`.

### 3.7 Owned devices exchange directly; a relay serves an announced owner binding

An owner's devices exchange and recover with each other directly, and a relay may hand a
stranger the announced owner binding of a node it serves (#752).

- **Guarantee.** None stated; the design argues the first is by construction and moves the
  second to the store's `may_receive`.
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): DESIGNED (FILES_DESIGN 2A section 4, witness task FC-T3).
  - Depends on: the store's audience answer.

## 4. Rows: carriage and replication

### 4.1 The store port

`StorePort`, the one narrow door to the storage engine. It speaks bytes and two 32-byte ids
(a statement id and a row id): `put`, `apply`, `get`, `has`, `statements_of`, `since`,
`held_reason`, `may_receive`, `audience`, `id_of`, `node_route`, `routes_changed_since`,
`node_at`. Five rules: bytes in equal bytes out; the transport never decides who may have a
row; `Held` and `Waiting` are never refusals; a row may carry several statements; the port is
the only place the engine's types appear.

- **Guarantee.** What `get` returns is byte for byte what was put; a wrong offered row id is
  refused by name; `since` pages without loss or repeat across concurrent puts.
- **Limits.** Later verbs live on branches: the `Waiting` put outcome (`s47/replicate`),
  `may_show_address` (`s47/direct`). The plan's `enqueue_own`, `ack`, `own_rows` and
  `key_record_of` are not in the port (plan section 8).
- **Status.**
  - Released line (45/46): no (46 called persist through many traits).
  - Rebuild (47): BUILT AND TESTED: `store_port` and `store_port::mem` on `work/47.0` (10 tests
    in `mem.rs`).
  - Depends on: nothing for the in-memory store.

### 4.2 The store adapter over the real engine

`PersistStore` implements the port over `ciris_persist` (candidate `76ec0c57`). It is the only
file that names a persist type.

- **Guarantee.** Against a real engine on a temporary SQLite file, a fresh store serves
  self-consistent statements, paging by two matches one page, and a wrong offered row id is
  refused by name (live tests).
- **Limits.** At the pin the engine has no call for `may_receive`, `audience`, `node_route`,
  `routes_changed_since` or `node_at`, so the adapter answers `Unavailable` for each: on the
  real store nothing is advertised and no link keys. Every engine wait, the halt's included, is
  mapped to a retryable refusal instead of `Waiting` (CIRISEdge#1038).
- **Status.**
  - Released line (45/46): no.
  - Rebuild (47): BUILT, NOT YET INTEGRATED: `store_port::persist` on `s47/adapter` (7 unit
    tests, 6 live tests).
  - Depends on: persist v62 doors for the audience, routes and nodes; the `Waiting` mapping.

### 4.3 Binary frames

Every hop-local frame is `magic[4] || version[1] || body`, big-endian, unsigned (the link seal
authenticates it). On the base: `CMHL` (Hello), `CHAV` (have), `CWNT` (want), `CROW` (the row,
byte for byte), `CMIS` (not available now, with no reason), `CREQ`, `CRSP`. Branches add the
sealed-envelope frames (section 6) and `Frame::Call` (section 7).

- **Guarantee.** The decoder never allocates from a length before checking it against its limit
  and the bytes that remain; every prefix of a valid frame and one trailing byte are refused
  without a panic; 20,000 random byte strings never panic it; a 64 KiB statement comes out
  byte-identical.
- **Limits.** 512 ids per frame; a statement at most 1 MiB (ruling CIRISEdge#1054 raises this to
  1 MiB plus 16 KiB; not done); key record 16 KiB; opaque payload and proof 8 KiB each.
- **Status.**
  - Released line (45/46): no (46 framed JSON).
  - Rebuild (47): BUILT AND TESTED: `mesh::frame` on `work/47.0` (18 tests, with golden bytes).
  - Depends on: nothing.

### 4.4 The replication exchange

`PeerSession`, one per attributed link, a pure state machine. It advertises the store's feed
from a cursor, asking `may_receive` for this peer for each item; wants what it does not hold
within a bounded in-flight set; serves a want only after asking `may_receive` again; hands each
wanted row to the store untouched. A `Miss` is "not available now" and is re-wanted; a want
with no answer is sent once more and then owed for the life of the session.

- **Guarantee.** Two stores with disjoint rows converge to the union, under random order and
  with any single frame dropped; a row outside the audience is never named, and a narrowed one
  is a `Miss`; a miss for an absent id and for a withheld id are the same frame; only a final
  refusal ends an id for the session.
- **Limits.** Advertise never stalls: when the retry set is full, the overflowing item is
  dropped from memory and the feed is read again from the earliest place on the next store
  change. The `s47/peer` branch carries an older copy that gives a retryable refusal up after
  five tries (CC_OBLIGATIONS A1); the `s47/replicate` copy has no cap.
- **Status.**
  - Released line (45/46): yes (as a JSON Summary/Diff/Deliver protocol with per-kind planes).
  - Rebuild (47): BUILT, NOT YET INTEGRATED: `mesh::replicate` on `s47/replicate` (18 tests).
    Model-checked: `Replication.tla` and `RowCarrier.tla`.
  - Depends on: the store's audience answer (see 4.7).

### 4.5 The replication driver

The async task that runs one `PeerSession` for one link: store calls one at a time in action
order, sends through an outbox so the task keeps reading while its outbound channel is full.

- **Guarantee.** Two peers each blocked on the other with capacity-one channels do not
  deadlock; a store `Unavailable` is waited out and the same call repeated, and is never seen
  as a refusal; a corrupt store ends the task; shutdown returns within one loop turn.
- **Limits.** `Unavailable` backoff at most 5 s, repeated with no per-call deadline (feature
  ledger clean check item 13).
- **Status.**
  - Released line (45/46): yes (another shape).
  - Rebuild (47): BUILT, NOT YET INTEGRATED: `mesh::driver` on `s47/replicate` (10 tests).
  - Depends on: nothing.

### 4.6 Rows carried as opaque bytes

A signed row (`ceg-row/2`, a COSE_Sign1 statement) is carried as bytes. Edge never decodes it,
re-encodes it, signs over it or reads a member out of it; it asks the store every question.

- **Guarantee.** Bytes applied at the receiver equal bytes put at the sender (tests in
  `store_port::mem`, `mesh::frame`, `mesh::replicate`, the last for a 64 KiB row).
- **Limits.** None stated beyond the frame bounds.
- **Status.**
  - Released line (45/46): no (46 re-encoded rows on the way through; plan section 5.1).
  - Rebuild (47): BUILT AND TESTED: the port rule and the frame on `work/47.0`; the exchange
    that keeps it end to end is on `s47/replicate`. Model-checked: `RowCarrier.tla`
    (`BytesUnchanged`).
  - Depends on: nothing.

### 4.7 The store decides who may have a row

Edge sends a row to a peer only when the store says that peer may have it, asked at advertise
and again at serve. A `No` is skipped silently and never overridden.

- **Guarantee.** No frame names a row whose audience does not include the peer
  (`Replication.tla`, `NoRowSentOutsideItsAudience`).
- **Limits.** The answer is only as good as `may_receive`. The text's "what moves to a peer is
  what it requested, or required, and appropriate" (CC 5.2) is met only if the store's answer
  means that (CC_OBLIGATIONS A4).
- **Status.**
  - Released line (45/46): partly (46 decided in edge, through its own serve gate chain).
  - Rebuild (47): BUILT, NOT YET INTEGRATED: in `mesh::replicate` on `s47/replicate`.
  - Depends on: the store's audience answer (the adapter answers `Unavailable` at the pin; the
    kernel's `route` is to replace it).

### 4.8 A wait is retried, never booked as a refusal

A row that waits for something not yet held (a key record, an owner binding, the bundle a halt
names) is kept or re-offered and admitted when that arrives, with no refusal counted against
anyone.

- **Guarantee.** On the in-memory store, a held row is kept, not booked, and admitted when its
  dependency arrives; a row whose key record arrives after it waits and is then admitted with
  no refusal; a statement that waits forever stops nothing and grows no set past its bound.
- **Limits.** On the real store the guarantee does not hold yet: the adapter turns a wait into
  a retryable refusal (CIRISEdge#1038).
- **Status.**
  - Released line (45/46): yes (park and release, #858).
  - Rebuild (47): BUILT, NOT YET INTEGRATED: `mesh::replicate` and `store_port` on
    `s47/replicate`. Model-checked: `Replication.tla` (`NoRefusalBookedForAWait`,
    `EveryWaitingIsRetried`).
  - Depends on: the adapter mapping every engine wait to `Waiting`.

### 4.9 Accord rows first, and to strangers

CIRISEdge#1039 (ruled): the store's class 0 rows are advertised and served before every other
class, and the accord set rides the first frame set of every link, attributed or not, bounded
to 64 statements and 256 KiB.

- **Guarantee.** None today: replication follows the store's feed order only, and "accord"
  does not occur in `src/mesh`.
- **Status.**
  - Released line (45/46): yes (`FederationAnnouncement` priority and the accord relay gate).
  - Rebuild (47): NOT STARTED.
  - Depends on: a store read `accord_set()` and a class answer.

### 4.10 Replication by request, required first

CIRISEdge#1041: a request frame and port verb for a subject or dimension pull, required rows
before any walk, and superseded rows only on request.

- **Guarantee.** None today: each side advertises its whole feed from a cursor.
- **Limits.** Design first; it changes the frames and the model. A range fingerprint to avoid
  re-advertising after a restart is also owed and not day one (plan section 5.1).
- **Status.**
  - Released line (45/46): partly (subject pull and passive range fingerprints).
  - Rebuild (47): NOT STARTED.
  - Depends on: a store class for "required".

### 4.11 An idle round costs no store reads

A node with nothing new reads nothing from the store: a watch on the store's admissions
replaces timer re-reads, and one serve-cursor drain feeds many consumers.

- **Guarantee.** None today: the driver re-reads the feed on refresh.
- **Status.**
  - Released line (45/46): yes (#971).
  - Rebuild (47): DESIGNED (FILES_DESIGN 2B section 1.1, tasks RE-T1, RE-T2; `Replication.tla`
    `IdleReads` is owed).
  - Depends on: an admission watch from persist.

### 4.12 The node's route row

The route row is an `identity:occurrence` row carrying `transport_destination` (the Reticulum
keys, app name, aspects and the 16-byte destination hash, recomputed and checked) and one
1,216-byte `transit_xwing_pubkey`. Edge reads a peer's route through `node_route` and
`node_at`; it never parses one.

- **Guarantee.** A route is used only where its destination hash equals the destination dialled
  (see 2.5).
- **Limits.** The plan's section 3.2 had edge sign this row itself. The later ruling (plan 5.1a,
  "edge builds no row"; plan section 8, "the host writes a node's own rows through the store")
  wins: edge signs no route row.
- **Status.**
  - Released line (45/46): partly (a signed JSON route envelope with its own door).
  - Rebuild (47): CHANGED: produced by persist and signed by the host; edge only reads it.
    The reads are BUILT AND TESTED on the in-memory store (`work/47.0`).
  - Depends on: persist's producer and its `node_route` / `node_at` answers.

### 4.13 Durable send of a node's own rows

A node's own rows reach their audience even across restarts and drops.

- **Guarantee.** A node's own rows are in the store's feed and are advertised like any other
  row, and every wait is retried (4.4, 4.8).
- **Limits.** There is no outbound queue: the host writes its rows through the store, and
  replication carries them.
- **Status.**
  - Released line (45/46): yes (a persist-backed outbound queue with edge's dispatcher).
  - Rebuild (47): CHANGED: derived from the store's feed, not stored by edge (plan section 8).
    The carriage is BUILT, NOT YET INTEGRATED (`s47/replicate`).
  - Depends on: the host writing its rows through the store.

## 5. Rooms and chat keys

Edge owns room cryptography and builds no row (plan 5.1a). Persist owns every row producer;
the server signs. Day one has no MLS.

### 5.1 Room epoch keys and their state at rest

A room key is 32 random bytes named (room, minter, epoch). Several keys may stand under one
name (two devices of one minter may mint the same number), so each held key has a local random
handle that never leaves the node; a reader tries each key under the name and the AEAD tag
decides. State at rest goes through `RoomStateStore` as plaintext, one blob per room, for the
engine to seal under its one key root.

- **Guarantee.** Two keys under one name each seal and open; same epoch with different minters
  are distinct; state survives save and reload and holds no nonce counters.
- **Limits.** At most 8 keys per name and 256 names per room. Keys are kept by count, never by
  age: deletion after the archive window (30 days under rotate-forward) is owed
  (CIRISEdge#1044). The engine-backed `RoomStateStore` is not in the crate.
- **Status.**
  - Released line (45/46): partly (MLS epoch keys).
  - Rebuild (47): CHANGED: MLS groups are replaced by host-numbered granted room keys. BUILT,
    NOT YET INTEGRATED: `rooms::keys` and `rooms::store` on `s47/rooms` (18 tests in
    `keys.rs`).
  - Depends on: an engine-backed room state store; the host's epoch numbers.

### 5.2 Key grants

A room key reaches each member device as a `key_grant:epoch:v1` row (produced by the store).
`rooms` builds the wrap: HPKE base mode over X-Wing (`xwing_hpke_aes256_gcm_hkdf_sha256`),
`wrapped_dek = encapsulation (1,120) || AEAD ciphertext (32-byte key + 16 tag)`, and installs a
grant addressed to this node.

- **Guarantee.** A grant to the wrong recipient, or with the wrong info, is not for this node;
  a removed recipient cannot open bodies sealed under a key minted after its removal.
- **Limits.** The HPKE `info` is the caller's. CC_OBLIGATIONS A11: the text names another wrap
  algorithm for a wrap to an occurrence's encryption keys, pins the info `CEG-room-wrap/2`, and
  wraps a map, not a bare key; one side must move before genesis.
- **Status.**
  - Released line (45/46): partly (MLS Welcome wrap, and key grants on the old envelope).
  - Rebuild (47): CHANGED: grants as rows replace MLS Welcomes. BUILT, NOT YET INTEGRATED:
    `rooms::keys` on `s47/rooms`.
  - Depends on: persist producing the grant rows; a ruling on the wrap algorithm.

### 5.3 The chat body seal

Per-author content key = HKDF-SHA256 over the room key with info
`["CEG-chat-key/1", room group id, author, kid]`; AES-256-GCM with a 12-byte random nonce per
seal; `sealed = nonce || ciphertext || tag`. The host builds the associated data (which carries
the suite label `CEG-chat-body/1`) and picks the key when two mints are concurrent.

- **Guarantee.** A wrong author, kid, room, AAD or a tampered byte fails to open; 10,000 seals
  have distinct nonces; the suite has a known answer in the tests.
- **Limits.** About 2^32 seals per content key with random nonces. The labels are not yet in
  the Constitution's text, and the genesis bake owes known answers for both (plan 5.1a).
  `write_author_has_no_wrap_target` is not emitted (CIRISEdge#1046).
- **Status.**
  - Released line (45/46): partly (chat sealed under an MLS-derived room key).
  - Rebuild (47): CHANGED: keyed from the granted room key, not an MLS exporter. BUILT, NOT YET
    INTEGRATED: `rooms::keys` on `s47/rooms`.
  - Depends on: the text taking the labels.

### 5.4 The stream key for calls

Stream key = HKDF-SHA256 over the room key with info
`["CEG-stream-dek/1", room group id, minter, epoch, stream id]`.

- **Guarantee.** The chat key and the stream key differ; the stream key has a known answer.
- **Status.**
  - Released line (45/46): partly (an MLS-exporter stream key).
  - Rebuild (47): CHANGED: from the room key. BUILT, NOT YET INTEGRATED: `rooms::keys` on
    `s47/rooms`.
  - Depends on: the text taking the label.

### 5.5 Re-key on removal

A new room key is minted when a member is removed, so the removed member cannot open what
follows.

- **Guarantee.** After a mint that excludes a recipient, that recipient cannot open new bodies
  (test `removal_the_removed_recipient_cannot_open_new_bodies`).
- **Limits.** Ruling CIRISEdge#1052 (later than plan 5.1a, and so it wins): mint on a removal
  only, coalesced over 2 s by the host, never on an admission; a joiner gets the current key
  and no earlier one. `rooms` mints on demand; the policy is the host's.
- **Status.**
  - Released line (45/46): yes (MLS commit on removal).
  - Rebuild (47): CHANGED: a host-driven mint replaces the MLS commit. The mint is BUILT, NOT YET
    INTEGRATED (`s47/rooms`).
  - Depends on: the host's mint policy.

### 5.6 MLS (lifted, not used on day one)

The persistent per-room MLS group, the Welcome wrap (HPKE base plus ML-DSA-65), archive mode,
state at rest, and the openmls panic isolation with the KeyPackage key-length gate
(RUSTSEC-2026-0330 and 0331), lifted from 46 under `rooms::mls`.

- **Guarantee.** Nothing on the day-one path imports it.
- **Limits.** Returns only by an owner ruling (FILES_DESIGN table row 29). If it returns, the
  panic isolation must come with it.
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): CHANGED: not used on day one ("no MLS anywhere on day one", plan 5.1a). The
    code is carried unwired on `s47/rooms` (`rooms::mls`: 67 tests in `group.rs`, 8 in
    `welcome_wrap.rs`, 8 in `archive_mode.rs`, 9 in `state.rs`, 4 in `crypto_panic.rs`).
  - Depends on: an owner ruling.

### 5.7 Room and chat rows

Rosters, membership (invite, accept, admit, remove, leave), content rows, replies and grants
reach their audience as ordinary rows.

- **Guarantee.** As for any row (section 4).
- **Limits.** No room witness exists in 47 yet. Edge produces none of these rows.
- **Status.**
  - Released line (45/46): yes (edge produced chat, roster and membership rows).
  - Rebuild (47): NOT STARTED as room-specific work. Carriage is section 4; the producers moved
    to persist (plan 5.1a).
  - Depends on: persist's room doors (the order in plan section 3).

## 6. Sealed envelopes and the mailbox

### 6.1 Sealed envelope frames

Three frames carry ciphertext from one party to one recipient key: `CSEV` (the envelope),
`CSEA` (its acknowledgement) and `CSER` (the recipient ids a node answers for). A contact
request, its acceptance, a private-room invitation and its answer ride them, and are never
rows (plan 5.1a). The host seals; edge never looks inside.

- **Guarantee.** Encode and decode are bounded like every other frame.
- **Limits.** Envelope at most 16 KiB (an invitation answer with rows inside may exceed it; an
  estimate, CC_OBLIGATIONS A43); lifetime at most 3,600 s (ruling CIRISEdge#1055 raises it to
  7,200 s; not done); at most 2 hops; 64 recipient ids per frame.
- **Status.**
  - Released line (45/46): no (46 had introductions inside the JSON envelope).
  - Rebuild (47): BUILT, NOT YET INTEGRATED: `mesh::frame` on `s47/mail`.
  - Depends on: nothing.

### 6.2 The mailbox

A pure core. For an asleep recipient, a forwarding node holds the envelope as ciphertext and
drains it, oldest first, when the recipient connects; it leaves the mailbox only on a
`Delivered` acknowledgement. A stranger may hand in an envelope; a stranger's envelope is never
passed to another forwarder. A room body goes to a peer that answers for the recipient, else to
at most 4 carriers, never from a stranger and never carrier to carrier.

- **Guarantee.** A sleeping recipient gets the envelope once when it connects; mail for a
  recipient that never connects is gone after the hold time; one recipient's flood does not
  displace another's mail; 10,000 envelopes for invented recipients stay within the bounds;
  only a direct link to the recipient gives `Delivered` (a forwarder answers `Held`).
- **Limits.** `hold` defaults to off (CIRISEdge#1053 says on for an owned node). 16 MiB held in
  all; 32 envelopes and 256 KiB per recipient; 8,192 recipients; hold at most 1 h (ruled 2 h,
  CIRISEdge#1055); 20 envelopes per link and 4 per stranger link per 60 s, 200 from all
  strangers; 8,192 remembered ids; 64 outstanding sends; resend after 5 s. A refusal is
  answered; CIRISEdge#1056 says a stranger's refused envelope gets silence. The core is not
  wired into the runtime.
- **Status.**
  - Released line (45/46): no (the member mailbox was designed only).
  - Rebuild (47): BUILT, NOT YET INTEGRATED: `mesh::mailbox` on `s47/mail` (59 tests).
  - Depends on: the host sealing envelopes and registering recipient ids.

### 6.3 Room-key recipient ids only on member links

Ruling CIRISEdge#1058: a room key's recipient id is told only to peers that are members, so a
forwarder never learns an identifier tied to a room.

- **Guarantee.** None today: the recipients frame goes to every attributed peer
  (CC_OBLIGATIONS A7).
- **Status.**
  - Released line (45/46): no.
  - Rebuild (47): NOT STARTED.
  - Depends on: the host naming which peers are members when it registers a room-key recipient.

## 7. Calls

Calls are day one (plan 5.1a), on the best-effort profile. A call stands on the room key; media
rides the existing attributed link to each peer.

### 7.1 The call wire

One chunk per link datagram: a 52-byte header (stream id, epoch, chunk sequence, codec and
layer bytes), an outer hop AEAD over the inner ciphertext and a 72-byte trailer (source time and
an Ed25519 signature). Control messages (subscribe, admit, refuse, shed, offer, stamp, binding)
ride whole and reliable inside `Frame::Call` on the Channel.

- **Guarantee.** Every prefix of every frame and a trailing byte are refused without a panic;
  50,000 random byte strings panic neither decoder; golden bytes are exact.
- **Limits.** A chunk is at most 401 bytes, leaving 245 bytes of media per chunk; a control
  message at most 8 KiB; a binding at most 8,190 bytes; an offer names at most 3 ancestors.
  The binding layout lifted is version 2; ruling CIRISEdge#1048 makes it version 3 with one
  3,373-byte composite signature and a `profile` member (not done).
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): BUILT, NOT YET INTEGRATED: `call::wire` and `call::types` on `s47/callwire`
    (22 and 4 tests; 9 for `Frame::Call`).
  - Depends on: nothing.

### 7.2 The link datagram path

An unreliable, unordered path for chunks on the seal's Datagram lane, through leviculum's link
datagrams.

- **Guarantee.** On the in-memory network, a datagram never waits behind a reliable message, a
  full queue sheds and counts while the link lives, and an oversize datagram is refused with the
  limit.
- **Limits.** `mesh::rns` does not implement the datagram methods; `mesh::peer` has no datagram
  lane.
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): BUILDING: the trait methods and the in-memory model are on `s47/link`; the
    Reticulum side and the bring-up lane are not.
  - Depends on: nothing outside the library.

### 7.3 The egress budget

`BudgetCore`: one sending rate `R` for everything the node hands its uplink, set from the age of
the oldest unit its own link layer holds. Over 200 ms the rate is cut to just under what the
uplink delivers; under 100 ms it rises; between, it holds. No budget is in force until the first
reading over 200 ms, and it lifts after 3 s clear while the node used less than 60 percent of
it. Bulk keeps a floor of 10 percent of `R` (at least 8 kbit/s).

- **Guarantee.** Control is always taken, then audio, then video, then bulk; bulk gets its floor
  under full media and never bursts (tests, including scenario sweeps).
- **Limits.** Constants as above; token bucket 250 ms deep; minimum 64 kbit/s.
- **Status.**
  - Released line (45/46): yes (`egress_budget.rs`, fed only by calls).
  - Rebuild (47): BUILT, NOT YET INTEGRATED: `mesh::budget` on `s47/budget` (18 tests), the
    `EstimateRate.tla` `pick` rule. The call models' restated forms are not yet re-checked.
  - Depends on: nothing.

### 7.4 The pacer

Class queues in front of the budget. Every unit the node sends passes once and is charged once,
at its wire size. The pacer draws on the budget in strict class order: control (never held),
audio, video, bulk (in units of at most 4 kbit).

- **Guarantee.** Audio is never starved by video or bulk; video is never starved by bulk; a
  unit past its deadline is dropped at dequeue and never sent; what leaves stays within the
  rate.
- **Limits.** Audio queue 64 units, stale after 400 ms from source; video 1,024, stale after
  800 ms; bulk 64. A full queue drops its oldest unit.
- **Status.**
  - Released line (45/46): partly (46 senders took from the budget in arrival order, the shape
    `PacerBucket.tla` fails).
  - Rebuild (47): BUILT, NOT YET INTEGRATED: `mesh::pace` on `s47/budget` (16 tests), the
    `PacerBucket.tla` `spec` shape (not re-checked in its restated form).
  - Depends on: the link layer's egress age (in-memory only today).

### 7.5 The relay tree

The lifted controller that decides which member relays whose media to whom: per-path meters,
admission (`usable = min(0.65 x advertised, measured) - committed - reserve`), parent selection
with jittered join, 20 percent hysteresis, minimum dwell and make-before-break, a warm audio
standby, peer health that is never a trust verdict, loop prevention by ancestry, and a
deterministic SHA-256-chained decision log. Full mesh is its degenerate case. The canonical
seat is audio only and always the last tier.

- **Guarantee.** A non-member is never a tree node; the same seed gives the same run in the
  closed-loop simulator; herding controls hold at 500 members in simulation.
- **Limits.** Ruling CIRISEdge#1057: this is day one's controller; the text's deterministic,
  integer-only topology with signed capacity ads is owed after day one, recorded as a named
  limit. Scoring is in floating point. The tree's `ids` types await `call::types`.
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): BUILT, NOT YET INTEGRATED: `call::tree` on `s47/tree` (admission 31, closed-loop
    simulator 29, selector 18, path meter 15, receiver moves 6, peer state 2, messages 2,
    decision log 1 tests).
  - Depends on: nothing.

### 7.6 The call itself

Per-chunk source authentication and the double seal, the send and receive pipelines, `CallKeys`
over `rooms`, the store-port verb `room_member`, `CallCore` and its driver, and the host's
`Call` API (join, events, reach, end). Screen share is a second stream.

- **Guarantee.** None today. The design's day-one call: up to 6 publishing members with audio
  and video (tables bounded at 16), members behind NAT, every chunk signed so a relay cannot
  forge, a removed member hearing nothing after the roll, a capped uplink degrading instead of
  collapsing.
- **Limits.** Edge refuses to seal the 2^24th chunk under one key and asks the host for a mint
  (CIRISEdge#1052, not built). The ten chunk source-authentication tokens are owed
  (CIRISEdge#1046).
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): DESIGNED (EDGE_47_CALLS_DESIGN sections C.2 to C.8; build split section E).
  - Depends on: the store's roster answer (`room_member`); the room key from `rooms`.

### 7.7 The accountable stream profile and delivery acknowledgements

`delivery_ack:{stream_id}` rows that show a chunk or a file was delivered, and the accountable
profile that reads them.

- **Guarantee.** None; calls run best effort only.
- **Status.**
  - Released line (45/46): no.
  - Rebuild (47): NOT STARTED (CC intent ledger G11; no producer).
  - Depends on: a producer in persist.

## 8. Traffic shaping and privacy

### 8.1 Link shaping

On a shaped (identity-plane, one-hop) link every frame is one sealed cell of a fixed size,
sent on a Poisson schedule with cover when there is nothing real, so an observer cannot tell
real traffic from cover. A real-cell budget per window, device classes (phone-cellular 350 B/s,
phone-wifi 1,400, home 2,800, server 7,000, seat 33,000), at most 8 shaped non-seat links, a
contact lane before the sync lane (at most 3 contact cells in a row), negotiation after
attribution, and load rules that never change the rate or cover.

- **Guarantee.** None in 47 today. Design tests include: the emitted (time, length) sequence is
  identical whatever the queue holds.
- **Limits.** Open questions for the owner and the Constitution: whether day-one chat rides the
  shaped tier or a direct unshaped link; rows over 64 KiB on a shaped link; whether the link
  seal is the conformant AEAD for cells (RETURN_DESIGN Group 2 section e). The `s47/shape`
  branch has no commits of its own.
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): DESIGNED (RETURN_DESIGN Group 2, rules S1 to S21, tasks T1 to T12). No model
    exists for it yet (RETURN_DESIGN M.3).
  - Depends on: store verbs `send_class`, `seat_of`, `obligation_of`; direct links for
    device-to-device shaped links.

### 8.2 Shaping referral

A full node that refuses a shaped link refers the asker to up to 3 other nodes (at most 96 KiB,
built within 2 s from at most 8 candidates), and each statement in a referral goes only where
the store says the asker may have it.

- **Guarantee.** None today. With one seat, a full seat cannot point a device elsewhere (CC
  intent ledger G4).
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): DESIGNED (RETURN_DESIGN S19, task T9).
  - Depends on: link shaping.

### 8.3 The onion tier

Anonymous routing (`outfox-xwing-v1` packets, relay steps, a walk with a sticky guard) for
47.1. The route row reserves `onion_hop_xwing_pubkey` and `onion_relay`; `mesh::keys` has an
onion hop key slot.

- **Guarantee.** None.
- **Status.**
  - Released line (45/46): partly (packet and relay step built and dormant).
  - Rebuild (47): NOT STARTED (47.1, plan section 5.2 item 6).
  - Depends on: link shaping.

## 9. NAT traversal and direct links

### 9.1 Direct links

A direct link is the same Reticulum link, moved by leviculum onto a punched UDP path; it keeps
its link id, keys and seal. Edge owns the policy: propose only on a forwarded, attributed link,
the initiator proposes and the responder yields 30 s, one proposal per peer in flight, a retry
schedule (base 60 s doubling to 30 min; 1 h after a failed punch), leviculum's own retry off,
retire on lost standing, an upgrade guard that cuts messages at the direct MTU, and a dead
direct path returned to the relay.

- **Guarantee.** None today; a device behind NAT reaches its peers through the seat.
- **Limits.** The address predicate (who may be shown this node's address) is the store's.
- **Status.**
  - Released line (45/46): yes (with the one-sided punch fix).
  - Rebuild (47): BUILDING: the store verb `may_show_address` (with its in-memory answer) is on
    `s47/direct`, and `PathKind` / `path_of` are on the `s47/link` trait (`mesh::rns` does not
    implement `path_of`). The `mesh::direct` core and its driver are not on any branch
    (RETURN_DESIGN Group 3, tasks T1 to T10).
  - Depends on: persist's door for "shares a room with, or is a consented contact of"
    (RETURN_DESIGN E1); until then the persist adapter answers `No` and the node stays relayed.

### 9.2 The facilitator

The reflector that tells a node its public address: the host-named one, else the bundle's first
serve node, else the first bootstrap peer. A seat serves it on UDP at its TCP dial port; a
second observer at the next port classifies the NAT. Logs name the source, never the address.

- **Guarantee.** None today.
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): DESIGNED (RETURN_DESIGN D14, D15, task T7).
  - Depends on: ops opening UDP on the seats (RETURN_DESIGN E3).

## 10. Files and large content

### 10.1 Small files on rows

A file small enough to ride inside its row (a content row at most the statement bound) is
carried and replicated like any row, and is as durable as the room.

- **Guarantee.** As for any row (section 4).
- **Limits.** The bound is the statement's (1 MiB today; 1 MiB plus 16 KiB ruled). There is no
  file-specific code; persist produces the row.
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): BUILT, NOT YET INTEGRATED: it is row carriage (`s47/replicate`).
  - Depends on: persist producing file rows.

### 10.2 Large files: the blob plane

A blob plane beside the row plane on the same links: want chunks by hash in the context of a
row, one piece of one chunk per Channel message, misses with no reason. The puller checks every
chunk's SHA-256; the server asks the store at serve time, every request; only the puller's own
store ends a pull; storage pressure defers and never refuses. Plain multi-holder chunk pull,
rarest first, resumable, readable by range before it finishes.

- **Guarantee.** None today.
- **Limits.** Pieces ride a new lowest pacer class, so chat is never queued behind file bytes.
  Who seals large-file chunks (the store or `rooms`) is a ruling owed (FILES_DESIGN B.9).
- **Status.**
  - Released line (45/46): yes (chunk-DAG pull, range reads above 64 MiB, multi-GiB transfer).
  - Rebuild (47): DESIGNED (FILES_DESIGN Part 1, tasks B-T0 to B-T9; `BlobPlane.tla` owed).
  - Depends on: persist asks P1 to P8 (a peer-aware blob serve door, a "rows citing this blob"
    read, and others).

### 10.3 Durability, rename, receipts and revocation for files

Self and family files kept on enough devices; a file renamed with its name opening only with
its bytes; delivery receipts; a withdrawn file no longer served. In 47 each is the store's (and
the host's signature); the library's part is a completion event, the reader and the serve-time
ask.

- **Guarantee.** None today.
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): DESIGNED (FILES_DESIGN B.6, B.8, C.3). Durability returns with persist's next
    version with no library change, by the design's own account.
  - Depends on: persist (`owed_blobs`, `holders_of`, custody rows).

## 11. Hidden groups

### 11.1 Scope-native addressing from the room key

A room has no address; each member node has one per held room key, derived from the room epoch
key and the node's id, never announced, never in a frame, a row, a log line above debug, or the
host API. A scoped link carries the blob plane only; the carrier is chosen per send from the
path to the peer.

- **Guarantee.** None today.
- **Limits.** The derivation's label `CEG-scope-dest/1` and the derived link identity are asks to
  CIRISVerify (V1, V2). The text derives destinations from the MLS exporter and must change (CC
  intent ledger item D).
- **Status.**
  - Released line (45/46): yes (#499, from the MLS exporter).
  - Rebuild (47): DESIGNED (FILES_DESIGN 2A sections 2 and 3, rules H-R1 to H-R10, tasks HG-T0 to
    HG-T7).
  - Depends on: CIRISVerify (V1, V2); direct links for the carrier choice.

## 12. Load, budgets and back-pressure

### 12.1 Bounded decoding and frame sizes

Every frame decoder checks every length before it allocates; the seal refuses a frame over its
bound before any work; the link layer refuses a message over 2 MiB.

- **Guarantee.** No decoder allocates from a length field it has not checked.
- **Status.**
  - Released line (45/46): yes (an 8 MiB authority in the fragmenter).
  - Rebuild (47): BUILT AND TESTED: `mesh::frame` and `mesh::seal` on `work/47.0`.
  - Depends on: nothing.

### 12.2 Replication back-pressure

Wants are capped in flight, the rest wait in a backlog, the driver holds back feed reads while
its outbox is long, and an over-bound `Have` is dropped, counted and advertised again later.

- **Guarantee.** With in-flight capped at two and fifty rows, all arrive and never more than two
  fly.
- **Status.**
  - Released line (45/46): yes (another shape).
  - Rebuild (47): BUILT, NOT YET INTEGRATED: `mesh::replicate` and `mesh::driver` on
    `s47/replicate`.
  - Depends on: nothing.

### 12.3 One keyed rate limiter

`rate_limit.rs`: one limiter with fair eviction (charge the largest source). The admission core
uses it for its per-key ledger.

- **Guarantee.** As in its 23 tests.
- **Limits.** The request door and the mailbox keep their own rate windows and do not use it
  (feature ledger clean check item 12).
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): BUILT AND TESTED: carried from 46 on `work/47.0` (23 tests).
  - Depends on: nothing.

### 12.4 The service ladder and shed levers

`load_ladder.rs` (service tiers under load) and `load_levers.rs` (leased host shed levers),
carried whole from 46, plus `reachability.rs` and `runtime_budget.rs`.

- **Guarantee.** As in their own tests (11, 10, 13 and 7).
- **Limits.** Nothing in the 47 mesh calls them. Shaping is to wire the ladder (RETURN_DESIGN
  a.6).
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): BUILT AND TESTED: carried on `work/47.0`, not wired.
  - Depends on: link shaping for the ladder's shaped-link rules.

### 12.5 Relief levers read from mesh configuration

A node reads the `mesh_config` relief keys and acts on them, or reports a relief as not taken.

- **Guarantee.** None: no branch reads any key (CC_OBLIGATIONS A42).
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): NOT STARTED (FILES_DESIGN 2B names it HS-T5 with no design body).
  - Depends on: persist's `mesh_config` answer.

## 13. Trust, the accord and the halt

### 13.1 The halt, end to end

A halt (and the accord's other rows) reaches every node ahead of everything else, is carried by
strangers once checked as a seated holder's signature, and if it arrives before its bundle it
waits and is never refused.

- **Guarantee.** None end to end today. What exists: the replication core retries a `Waiting`
  with no cap (4.8), on a branch.
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): NOT STARTED (CIRISEdge#1038 for the wait, CIRISEdge#1039 for first carriage).
  - Depends on: the adapter's `Waiting` mapping; the store's `accord_set()` and class answer.

### 13.2 Rooting and the Rooted floor

46 rooted a peer in edge (Rooted against Advisory, a recursive trust bootstrap). In 47 a link is
attributed against the store's route row on every bring-up, and what may cross before a peer is
Rooted rests wholly on the store.

- **Guarantee.** Attribution, as in 2.5.
- **Limits.** No port verb or document says the store implements the Rooted floor
  (CC_OBLIGATIONS A6).
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): CHANGED: edge holds no Rooted state; the store's answers decide. Attribution
    is BUILT, NOT YET INTEGRATED (`s47/peer`).
  - Depends on: the store answering for the Rooted floor.

### 13.3 The build-attestation gate

46 could gate a durable transport-binding save on a peer's build attestation (`CBND`).

- **Guarantee.** None. The text never required a gate (CC intent ledger G13).
- **Status.**
  - Released line (45/46): yes (off by default).
  - Rebuild (47): NOT STARTED. FILES_DESIGN recommends retiring it; the steward has not retired
    it by name.
  - Depends on: a steward decision.

### 13.4 Telemetry for probe detection

Ruled by the steward (plan section 9, latest revision): detection of an adversary's probing is
required and lives in the server's lens crate; edge exposes typed telemetry for it (every
refusal by its registered name, rate hits, the link or peer where known) and holds no detection
logic.

- **Guarantee.** Refusals are counted by name (section 14); the registered names are owed
  (CIRISEdge#1056).
- **Status.**
  - Released line (45/46): partly (an in-edge observer, off by default).
  - Rebuild (47): NOT STARTED as a defined telemetry surface for the server.
  - Depends on: the register taking edge's token list.

## 14. Telemetry

### 14.1 The runtime's metrics

`MeshHandle::metrics_snapshot()` sums every layer's counters (bring-up, replication, request
door, dialer, link layer) into one map of named tokens.

- **Guarantee.** The metrics sum every layer (test `node_metrics_sum_every_layer`).
- **Limits.** The mailbox, calls and admission are not in the runtime yet.
- **Status.**
  - Released line (45/46): yes (another surface).
  - Rebuild (47): BUILT, NOT YET INTEGRATED: `mesh::node` on `s47/peer`.
  - Depends on: nothing.

### 14.2 The carried observability and telemetry modules

`observability.rs` (metrics, OTLP export, health probes, structured logs), the telemetry
catalogue, wire bytes by transport and plane, the link census, per-leg call telemetry and the
log throttle, carried whole from 46. Metrics carry no address or peer identity.

- **Guarantee.** As in their own tests (observability 22, telemetry 22, wire bytes 8, link
  census 10, log throttle 4).
- **Limits.** Most series count code that is deleted; some describe peer wire age, which rule 6
  deletes (feature ledger section 3).
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): BUILT AND TESTED: carried on `work/47.0`; `mesh::frame` uses `wire_bytes`.
  - Depends on: nothing.

### 14.3 The event stream

`MeshHandle::events()`: link up, attributed, link down with its cause, announced, path changed.
A subscriber that never reads does not slow the runtime. It also carries the announced-peer
bookmark the server keeps.

- **Guarantee.** None today.
- **Status.**
  - Released line (45/46): yes (a network event bus).
  - Rebuild (47): DESIGNED (FILES_DESIGN 2B section 3, task HS-T3).
  - Depends on: nothing.

### 14.4 Store read labels and structure sizes

Every store read names its caller; every bounded table reports its length and its bound.

- **Guarantee.** None today.
- **Status.**
  - Released line (45/46): yes (#971, 45.1.9).
  - Rebuild (47): DESIGNED (FILES_DESIGN 2B, tasks TL-T5, TL-T7).
  - Depends on: nothing.

## 15. Host API

### 15.1 The mesh runtime

`Mesh::start(config)` composes the link layer, bring-up, the dial policy, one replication task
per attributed link (its session kept to resume on the next link) and the request door, over an
`Arc<dyn LinkLayer>` and a `StorePort`. `MeshHandle` gives the host `on_request`, `request`,
`peers`, `knows_peer`, `admitted`, `store_changed`, `metrics_snapshot`, `own_destination` and
`shutdown`.

- **Guarantee.** Three nodes on the in-memory store converge on rows, audiences and held rows
  without refusals; a dropped link is redialled and the exchange still converges; shutdown
  returns within its deadline with links up and a send blocked.
- **Limits.** It reads the node's own route from the store and refuses to start without one; it
  publishes nothing. No task holds a lock across an await. The runtime on `s47/peer` carries
  older copies of the link, dialer and replication modules than their own branches.
- **Status.**
  - Released line (45/46): yes (`Edge::builder`, `Edge::run`).
  - Rebuild (47): BUILT, NOT YET INTEGRATED: `mesh::node` on `s47/peer` (7 tests).
  - Depends on: the store holding the node's route row.

### 15.2 Bindings

The library is Rust only. There is no Python binding, no UniFFI Kotlin or Swift binding, and no
Android or iOS library built from this crate. A phone host links the Rust `MeshHandle`
(FILES_DESIGN 2B section 2 says the owner is to confirm this).

- **Guarantee.** None beyond the Rust API.
- **Status.**
  - Released line (45/46): yes (PyO3, UniFFI, Android `.so`, iOS xcframework).
  - Rebuild (47): CHANGED: the bindings are retired (plan section 5.2); the agent reaches the
    mesh through the server's API (CC intent ledger G17, to be confirmed by the agent and the
    server).
  - Depends on: the server's API.

### 15.3 Peer reach and transport stats

`peer_reach(peer)` (live with its path, dialable, unreachable) and `transport_stats()`.

- **Guarantee.** None today. `peers()` already lists links with state and age.
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): DESIGNED (FILES_DESIGN 2B section 2, tasks HS-T1, HS-T2).
  - Depends on: `path_of` from direct links.

### 15.4 Cargo features

The features `work/47.0` declares: `test-anchor` (persist's and CIRISVerify's test trust
anchor), `mesh-harness` (a tracing subscriber for harness runs), `debug-tools`,
`holonomic-consent-decay`, `transport-reticulum` and its seven sub-features (`auto`,
`tcp-server`, `tcp-client`, `udp`, `local`, `rnode`, `i2p`), `transport-packet-radio`, and
`codec-fountain`, `codec-av1`, `codec-opus`, `codec-default`.

- **Guarantee.** `transport-reticulum`, `mesh-harness` and `test-anchor` are the lint lane's
  features.
- **Limits.** `debug-tools`, `holonomic-consent-decay`, `transport-packet-radio`, the `codec-*`
  features and the interface sub-features have no code behind them in 47 (feature ledger
  section 3). The crate version still reads 45.3.1.
- **Status.**
  - Released line (45/46): yes (with `pyo3`, `ffi-uniffi`, `transport-http`, `lxmf`).
  - Rebuild (47): BUILT AND TESTED: declared in `Cargo.toml` on `work/47.0`; the lint lane
    builds `transport-reticulum mesh-harness test-anchor`. FILES_DESIGN 2B section 5 recommends
    deleting `debug-tools`; the other empty features await the code they name.
  - Depends on: nothing.

## 16. Formal assurance and tests

### 16.1 Model-checked core

TLA+ models in the call-congestion model repository (`rules_453/`), each with a `spec` variant
that must pass and a wrong variant that must fail. Reported checked for the rebuild's core:
`RowCarrier.tla` (bytes unchanged, the carrier never chooses between two statements),
`Replication.tla` (convergence, no row outside its audience, no refusal booked for a wait, every
wait retried), `Dialer.tla` (both ends keep the same link, no dial with a raw link, backoff not
bypassed), `LinkBringUp.tla` (no frame before attribution, no link keyed to another node's
route), `RequestDoor.tla` (an honest sender is not starved by forgery), and the short-handle
`Envelope.tla` encoding (a call option, not day one).

- **Guarantee.** For each, TLC explores every order of events within the model's bounds.
- **Limits.** The check results were reported by the lead; this document's author did not read
  the run outputs. The call models (`EstimateRate`, `PacerBucket` and others) are not yet
  re-checked in their restated forms. Many hardening and shaping rules have no model yet
  (RETURN_DESIGN M.2, M.3).
- **Status.**
  - Released line (45/46): partly (other models, for the old stack).
  - Rebuild (47): BUILT AND TESTED (the models exist and are reported checked).
  - Depends on: nothing.

### 16.2 Unit tests and known answers

Every new module is a pure core with tests named as sentences. The handshake and the seal
reproduce CIRISVerify's known-answer vectors (JSON files read only by tests); `rooms` has known
answers for the chat body suite and the stream key; the adapter has live tests against a real
engine on a temporary SQLite file; the Reticulum layer has loopback tests on the loopback address.

- **Guarantee.** As each module's tests state.
- **Status.**
  - Released line (45/46): yes (another suite).
  - Rebuild (47): BUILT AND TESTED on `work/47.0` for its modules; the branch modules' tests are
    on their branches.
  - Depends on: nothing.

### 16.3 The mesh harness, benches and source-scan tests

A multi-container mesh harness (`edge_node` and the census over this run's results), the
instruction-count bench gate on new subjects, the log-citation test, and witnesses over
Reticulum loopback.

- **Guarantee.** None today. `.github/workflows/bench.yml` and `bench-mesh.yml` remain and run
  against code that is gone.
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): DESIGNED (FILES_DESIGN 2B section 5, tasks TL-T1 to TL-T4).
  - Depends on: nothing.

### 16.4 The register's evidence and cross-artifact conformance

The Constitution's claims register cites edge's tests as evidence for about 30 established
claims, and the conformance suite checks the separate programs against each other.

- **Guarantee.** None today: all 19 edge paths in `claims.tsv` and the 51 rows of the edge
  implementation register are absent on every branch (CC_OBLIGATIONS A45).
- **Status.**
  - Released line (45/46): yes.
  - Rebuild (47): NOT STARTED.
  - Depends on: the Constitution re-pinning or downgrading the claims.

---

## What is retired, and what serves each purpose now

Agreed by the steward on 2026-11-29 after the Constitution's two audits (plan section 9). These
do not return in edge.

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
and returns with shaping, 8.1) and the seeder bridge (it moves to the host surface, 14.3).

Already removed by earlier rulings: the HTTP transport, the LXMF propagation node,
store-and-forward, the Python and UniFFI bindings, the signed JSON envelope and its typed
messages, the older replication wire, every compatibility path, and MLS on the wire for day one.

## Known limits of day one

These hold for 47.0 as ruled, even when every feature above is built. Sources: the CC intent
ledger's open items (G1 to G17), CC_OBLIGATIONS, and the rulings in CIRISEdge#1038 to #1058.

1. **No healing after a device compromise without a removal.** A new room key is minted only
   on a removal (CIRISEdge#1052). A stolen device key opens every grant that device held until a
   member is removed (G7).
2. **No MLS.** Room keys are granted as rows; there is no TreeKEM healing and no MLS group
   (plan 5.1a). The Constitution's MLS text must change (CC_OBLIGATIONS section 6 items 1 to 5).
3. **Calls are best effort.** There is no `delivery_ack` producer and no accountable stream
   profile (G11).
4. **The relay tree is the shipped controller**, closed-loop, per node and floating point, with
   unsigned offers, not the text's deterministic, integer-only topology with signed capacity
   ads (CIRISEdge#1057).
5. **The mailbox is hour-scale.** A sealed envelope is held for at most 7,200 s by ruling
   (CIRISEdge#1055; the code holds 3,600 s today). Past that the sender sends again, and nothing
   tells it to (G5). Rows, by contrast, wait for ever.
6. **One seat, no referral.** A full seat cannot point a device elsewhere until the shaping
   referral returns (G4).
7. **No cover traffic until shaping returns.** An observer can see when and how much a link
   sends (G8).
8. **A sender does not learn why its row was refused.** A `Miss` never says why, by design; the
   refusal names stay local (G12).
9. **A person's access request about their own data has no carrier** over the mesh; deletion
   is a `withdraws` row (G10).
10. **Nothing gates a link on a peer's build manifest** (G13).
11. **No census, wholeness witness, source-count gate or consent decay** in v62 (G14; retired
    from edge).
12. **The register's edge evidence is unanchored** until the Constitution re-pins it (G16).
13. **The agent has no direct binding**; it reaches the mesh through the server (G17).
14. **A pairing is checked by a code only if the client shows one** (G2).
15. **Join and invitation sizes may be too small.** The join answer is capped at 8 KiB and a
    sealed envelope at 16 KiB, against estimates of 11 to 19 KB and about 20 KB (CC_OBLIGATIONS
    A43; arithmetic, not measured).
16. **TCP only, and relayed through the seat**, until interfaces beyond TCP and direct links
    return (sections 1.8, 9.1).

## Facts this document could not verify

- That the TLA+ models in 16.1 pass under TLC: reported by the lead, run outputs not read.
- That any test named here passes: no test was run; counts are from the source.
- Whether a phone host linking the Rust API is the intended mobile surface: FILES_DESIGN says
  the owner is to confirm.
- The size estimates in Known limit 15: arithmetic by the obligations audit, not measured.
</content>
</invoke>
