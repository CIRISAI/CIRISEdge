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
`MeshHandle`. At `683752ad` the runtime drives the link layer, the dial policy, bring-up with the
handshake and seal, frames, replication and the request door. The admission core, the mailbox,
calls, `rooms`, the shaper, the direct-link policy and the blob plane compile with their own
tests and are not yet called by the runtime. Each one's state is in [`FEATURES.md`](FEATURES.md).
On the real persist store a node does not start yet: the adapter does not serve the node's own
route.

What each layer adds, bottom up:

- **Link layer.** Reliable, ordered whole messages between two nodes and one event stream. It
  keys nothing, seals nothing and knows no identities. A raw link is only "up".
- **Handshake and seal.** CIRISVerify's mutual X-Wing handshake keys the link; CIRISVerify's
  reference seal frame protects every frame after it. Edge writes the drivers and no
  cryptography.
- **Bring-up.** Turns a raw link into a sealed link attributed to a known peer: the link-open
  frame, the dialled end's Hello, the route-equals-dialled-destination check, the handshake, the
  first-contact promotion. The dial policy keeps one link per peer. Admission, which is to limit
  the work a flood can cause, is a built core not yet called by bring-up.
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
dialled end (`CMHL`, followed in the same frame by the store's accord set), the handshake parts
(`CTKX`), and from then on only sealed frames. Rows and join requests are driven today; the
sealed envelope and the call plane have their frames and cores but no runtime path yet. The blob
plane (`CBWT`, `CBPC`, `CBMS`, `CBCN`, `src/blob/wire.rs`) is built beside the row plane for large
files and is not driven either.

## One port to the store

Every call edge makes into persist goes through `store_port`.

- The rest of edge depends on the port, never on persist's types. `store_port::persist` is the
  only file that names a `ciris_persist` type.
- The port speaks bytes and two 32-byte ids (a statement id and a row id). It has 33 verbs,
  questions and hand-offs: the row verbs (`put`, `apply`, `get`, `has`, `statements_of`,
  `since`, `since_class`, `held_reason`, `id_of`), the audience and route verbs
  (`may_receive`, `audience`, `may_show_address`, `node_route`, `node_at`,
  `routes_changed_since`, `accord_set`), the first-contact verbs (`admit_dialled_hello`,
  `record_dial_hints`, `admit_contact_owner`) and fourteen blob verbs. A verb the store cannot
  answer yet is `Waiting` or `Unavailable`, never `No`.
- The persist adapter serves 8 of the 33 (`put`, `apply`, `get`, `has`, `statements_of`,
  `since`, `held_reason`, `id_of`) and answers `Unavailable` for the rest.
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
| `mesh::admit::Admission` | (not called by the runtime) |
| `mesh::anchor` (contact-code dial admission) | (not called by the runtime) |
| `mesh::direct` (direct-link policy) | (not called by the runtime; `run_links` counts direct events and ignores them) |
| `mesh::shape::shaper::Shaper` | (not called by the runtime) |
| `mesh::replicate::PeerSession` | `mesh::driver::run_peer` |
| `mesh::request::{RequestDoor, PendingRequests}` | `mesh::node` |
| `mesh::mailbox::Mailbox` | (not called by the runtime) |
| `blob::pull`, `blob::serve` | (not called by the runtime) |
| `mesh::budget::BudgetCore`, `mesh::pace::Pacer` | `mesh::pace::PacerTask` |
| `call::core` and `call::tree` (selector, admission, meters, peer state, decision log) | `call::api` (not called by the runtime) |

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
