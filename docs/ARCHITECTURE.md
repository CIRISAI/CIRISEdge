# Edge 47: architecture

How the 47 tree is layered, and the rules every module keeps. What is built and what is owed
is in [`FEATURES.md`](FEATURES.md). The plan these rules come from is
`FSD/EDGE_47_CLEAN_MESH.md` on the planning branch `design/calls-sota`.

## The rules of the cut

From the plan, section 2. Every module in 47 is held to them.

1. **Zero JSON and zero JCS** on the wire, in signed bytes, and in anything two nodes must agree
   on. Local files, logs and status strings for a host are not the mesh and may stay JSON.
2. **A signed row is `ceg-row/2`, carried as bytes.** Edge never decodes and re-encodes a row,
   never wraps one in a second signature, and never parses a row to read a member: it asks the
   store.
3. **What edge says hop to hop is binary.** Control between two ends of a link is a fixed layout
   or deterministic CBOR, authenticated by the link's seal. It is not a row and is not signed
   again.
4. **Edge decides nothing about who may have a row.** One call to the store. Edge's own selectors
   and the conditions it wrapped around the store's answer are deleted, not ported.
5. **A wait is retried, never booked as a refusal.**
6. **Compatibility code is deleted:** schema-version allowlists, older-producer fallbacks,
   dual-read members, capability bits that only describe a peer's age. No older peer exists.
7. **Delete before porting.** Anything not on the path is switched off or removed first.

## The layers

```
  host (server, client): signs rows, seals envelopes, picks room keys, handles join requests
  ------------------------------------------------------------------------------------------
  replication      request door     mailbox           calls              rooms (crypto only)
  mesh::replicate  mesh::request    mesh::mailbox     call::*            rooms::keys
  mesh::driver                                         mesh::budget,pace
  ------------------------------------------------------------------------------------------
  frames: mesh::frame (fixed layouts, bounded decoder)
  ------------------------------------------------------------------------------------------
  link bring-up: mesh::peer (raw link to keyed, sealed, attributed)    mesh::admit (limits)
  dial policy:   mesh::dialer
  ------------------------------------------------------------------------------------------
  handshake: mesh::handshake (CTKX v2)    seal: mesh::seal (frame 0x02)    keys: mesh::keys
  ------------------------------------------------------------------------------------------
  link layer: mesh::link (trait)    mesh::rns (Reticulum over leviculum)    mesh::link::mem
  ==========================================================================================
  store port: store_port (trait), store_port::mem (in memory), store_port::persist (adapter)
```

`mesh::node` (`Mesh::start`) composes them into one running node and gives the host a
`MeshHandle`. The runtime drives the link layer, the dial policy, bring-up with the handshake,
the seal and node-wide admission, frames, the accord set, replication, the request door, sealed
link datagrams and typed telemetry. A node starts on the real persist store. Through the
hookups in `src/mesh/wire/`, the runtime also drives calls, the blob plane, the mailbox, the
pacer, shaping, direct links, hidden groups, the contact-code dial, the pairing code, `rooms`
and the accord intake budget. Several are on only when the host configures them
(`MeshConfig::wire`, `MeshConfig::shaping`); shaping and hidden groups are off by default. Each
feature's state is in [`FEATURES.md`](FEATURES.md).

What each layer adds, bottom up:

- **Link layer.** Reliable, ordered whole messages between two nodes and one event stream. It
  keys nothing, seals nothing and knows no identities. A raw link is only "up".
- **Handshake and seal.** CIRISVerify's mutual X-Wing handshake keys the link; CIRISVerify's
  reference seal frame protects every frame after it. Edge writes the drivers and no
  cryptography.
- **Bring-up.** Turns a raw link into a sealed link attributed to a known peer: the link-open
  frame, the dialled end's Hello, the route-equals-dialled-destination check, the handshake, the
  first-contact promotion. The dial policy keeps one link per peer. Admission limits the work a
  flood can cause: caps on raw and unattributed links, and per-key quotas charged only on a
  proven key.
- **Frames.** Fixed binary layouts; a decoder that checks every length before it allocates.
- **The things that cross a link** (below), each a pure core with a thin driver.
- **The store port**, beside every layer that needs an answer about a row.

## What crosses a link

Exactly four things (plan section 5.1a), plus the bring-up that carries them.

| Thing | Frames | What it is |
|---|---|---|
| Rows | `CHAV` have, `CWNT` want, `CROW` the row byte for byte, `CMIS` not available now | Signed `ceg-row/2` statements, the store's. Advertised and served only where the store says the peer may have them |
| The device-join request | `CREQ`, `CRSP` | The one opaque message that is not a row: kind `0x0000_0002`, from an unowned device to its owner's node (CC 3.2) |
| The sealed envelope | `CSEV`, `CSEA`, `CSER` | Ciphertext from one party to one recipient key (contact requests, invitations, their answers), held by a forwarder's mailbox for a bounded time |
| The call plane | `Frame::Call` on the Channel; chunks on the seal's Datagram lane | Bindings and tree control, reliable; media chunks, unreliable |

Bring-up itself uses the link-open frame `CLNK` (37 bytes, plain), the plain `Hello` from the
dialled end (`CMHL`: exactly the node's hello set, key record first, then the route row), the
handshake parts (`CTKX`), and from then on only sealed frames. The store's accord set goes first
on every link, both ways, as `COBJ` object frames (at most 64 statements and 256 KiB per frame;
at most eight objects on an unattributed link). `Frame::Call` (`CCAL`) carries the call's
control to the call wire when a call is configured, and its chunks ride sealed datagrams. The
sealed envelope frames go through the mailbox. The blob frames (`CBWT`, `CBPC`, `CBMS`, `CBCN`)
are carried in `mesh::frame::Frame` to the blob plane when it is configured. With shaping on,
two shaping ends negotiate after attribution and every frame of the link then rides fixed-size
cells; a peer that does not shape is left unshaped.

## One port to the store

Every call edge makes into persist goes through `store_port`.

- The rest of edge depends on the port, never on persist's types. `store_port::persist` is the
  only file that names a `ciris_persist` type.
- The port speaks bytes and two 32-byte ids (a statement id and a row id). It has 34 verbs,
  questions and hand-offs: the row verbs (`put`, `apply`, `get`, `has`, `statements_of`,
  `since`, `since_class`, `held_reason`, `id_of`, `apply_object`), the audience and route verbs
  (`may_receive`, `audience`, `may_show_address`, `node_route`, `node_at`,
  `routes_changed_since`, `accord_set`), the first-contact verbs (`admit_dialled_hello`,
  `record_dial_hints`, `admit_contact_owner`) and fourteen blob verbs. A verb the store cannot
  answer yet is `Waiting` or `Unavailable`, never `No`.
- The persist adapter serves 14 of the 34 (`put`, `apply`, `get`, `has`, `statements_of`,
  `since`, `held_reason`, `may_receive`, `id_of`, `node_route`, `apply_object`, `accord_set`,
  `node_at`, `routes_changed_since`) and answers `Unavailable` for the rest: `audience`,
  `may_show_address`, `since_class`, the three first-contact verbs and the fourteen blob verbs.
- A second adapter, `store_port::mem`, is an in-memory store that keeps the port's rules
  honestly, so the mesh has witnesses before the real store answers every verb.
- When persist's surface moves, one adapter changes. When the kernel provides `route`,
  `may_receive` and `audience` change behind the same signature.

The port's five rules:

1. Bytes in equal bytes out.
2. The transport never decides who may have a row; a `No` is final for that ask.
3. `Held` and `Waiting` are never refusals.
4. A row may carry several statements (one per signer), each its own feed item; the store
   decides between them.
5. The port is the only place the engine's types appear.

## Pure cores, thin drivers

Every piece of logic is a sans-I/O core: events in, actions out, the clock passed in as
`now_ms`, randomness passed in, every table bounded. Each is tested directly, without sockets
or tasks.

| Core | Driver |
|---|---|
| `mesh::handshake` (handshake driver) | `mesh::peer` |
| `mesh::peer::LinkSession` (bring-up) | `mesh::peer::run_links` |
| `mesh::dialer::Dialer` | `mesh::node` |
| `mesh::admit::Admission` | `mesh::peer` (`AdmissionGate`) |
| `mesh::accord` (the accord set's frames) | `mesh::peer`, `mesh::driver` |
| `mesh::anchor` (contact-code dial admission) | `mesh::wire::anchor` |
| `mesh::direct` (direct-link policy) | `mesh::wire::direct` (when configured; otherwise the runtime refuses a proposal at once and counts it) |
| `mesh::hidden` (scope addresses) | `mesh::wire::hidden` (off by default) |
| `mesh::shape::shaper::Shaper`, `mesh::shape::book` | `mesh::wire::shaper` (off by default) |
| `mesh::replicate::PeerSession` | `mesh::driver::run_peer` |
| `mesh::request::{RequestDoor, PendingRequests}` | `mesh::node` |
| `mesh::mailbox::Mailbox` | `mesh::wire::mailbox` |
| `blob::pull`, `blob::serve` | `mesh::wire::blob` (when configured) |
| `mesh::budget::BudgetCore`, `mesh::pace::Pacer` | `mesh::wire::pacer` |
| `call::core` and `call::tree` (selector, admission, meters, peer state, decision log) | `call::api`, `mesh::wire::call` (when configured) |
| `rooms::keys` | `mesh::wire::rooms` (when configured) |

Drivers obey three rules taken from field outages of the released line:

- **The receive path never waits on the store or the host.** The link event loop
  (`mesh::peer::run_links_full`) hands off with `try_send` only; a full link is closed, not
  waited on, and a stuck link does not delay another.
- **No lock is held across an await** (`mesh::node` rule 5). The same for a tracing span guard
  is a design rule with a source gate still to build (RETURN_DESIGN H14).
- **Shutdown is bounded**: every task is signalled, waited on up to a deadline, then aborted.

## What the transport never does

- **Decide who may have a row.** That is `may_receive` and `audience`, asked every time, at
  advertise and again at serve.
- **Parse a row.** It never reads a member, a family or a signer out of a statement. A row's
  class, its route, its holders: all are store answers.
- **Build a row.** Persist owns every row producer; the server signs and calls persist's
  emitters. Edge's own route row, its occurrence, room rows, grants and receipts are produced
  outside edge. Edge's room cryptography (`rooms`) builds keys, wraps and seals, never rows.
- **Book a wait as a refusal.** A row that waits is re-offered when the store changes.
- **Reveal why a row is missing.** A `Miss` carries no reason, so a node never shows that it
  holds a row the asker may not have.
- **Hold a second copy of state the store holds.** No outbound queue, no directory cache, no
  rooting table.

## Where trust comes from

- A link is attributed when the handshake's confirmation verifies against the route row the store
  holds for the destination that was dialled. The route row binds the transport keys and the
  destination hash under the node's and its identity's signatures.
- Sending the handshake's answer attributes nothing. A first-contact link is keyed with
  possession only and promoted once the initiator's route is held.
- An attributed peer is known, not trusted. What it may receive is the store's answer.
</content>
</invoke>
