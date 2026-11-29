# Where the networking edge is, and what edge asks of the kernel

**Status:** locked for discussion, 2026-11-29. Written from a read of the kernel's specification
and its 0.5.0 release branch (`kernel/KERNEL.md`, `crates/ciris-kernel/ADOPTING.md`,
`CHANGELOG.md`), persist's kernel-seams design (`FSD/KERNEL_SEAMS.md` on `fsd/kernel-seams`,
sections 0, 2.1, 5.9, 5.9a and 8) and persist's v62 release notes (`FSD/v62_release/PLAN.md`,
`KERNEL_MAP.md`, `DELETE_LIST.md`). Function bodies were not read. Each "in 0.5.0" below is
from those documents and is confirmed by the kernel session before edge relies on it.

Companions: [`TRANSPORT_PRIMITIVES.md`](TRANSPORT_PRIMITIVES.md) (the fast tier and the hot
path), [`CALLS_SOTA.md`](CALLS_SOTA.md) (the targets).

## 1. The line, in one page

Three parties and one rule each.

| | Owns | Never does |
|---|---|---|
| **Kernel** | What follows from signed rows: who stands where, what a row means, who a row is for, and for a row and a party, whether to hold, offer, serve, relay, park or discard it | Reads a link, a load, a measurement or a secret |
| **Persist** | The held set: bytes at rest, the codec and a row's id, verification, first-held stamping, quotas, disk pressure, the bounded park inbox, serving bytes | Decides a rule over a set of rows |
| **Edge** | The wire: links, discovery, liveness, reachability, scheduling, pacing, retries, the want-set and pull protocol, which eligible peer to ask first | Re-derives who may have a row. It asks |

A fourth, inside edge: the transport core (`TRANSPORT_PRIMITIVES.md` section 8), which decides
from ordered local observations what the kernel cannot decide from rows.

The test for any decision in edge today:

- It changes **whether** a row or a unit may go to a party: it is the kernel's. If edge reads
  anything but rows, a peer key and first-held instants to decide it, that is a defect to rule
  on, not a feature to keep.
- It changes **when**, **how fast**, **in what order** or **through whom**: it is edge's.
- It is a property of one row's bytes (shape, signature): it is persist's and Verify's.

## 2. What persist's design adds to the end-to-end picture

Persist drew this line before edge did. Its design answers four things edge's plan had left
open.

**1. Copying is one answer, with the peer as an argument.** Section 5.9 of the seams design:

```
route(row, party) -> Hold | Offer | Serve | Relay{custody} | Park{until} | Discard{reason}
audience(row)     -> Everyone | Nodes(set)
```

`route(row, Me)` is the receiver's hold decision. `route(row, Peer)` is the sender's gate.
`audience(row)` is the fan-out. One fold, three readings, so the sender, the receiver and the
serve gate cannot disagree. Edge today holds its own versions of all three (serve policy,
consent-gated routes, the stranger's set, subject pull, the bundle required set).

**2. Every answer carries what it read.** An answer names the rows and keys it depended on.
When a grant, a roster or an occurrence changes, exactly the rows whose audience read it
re-route. That is the invalidation edge's hot path needs, and it replaces recomputing an
audience on every advertise.

**3. Waiting is a storage matter, never a verdict.** A row that cannot yet be decided is
parked, with a lapse and a quota by where it came from (a member: the row's own instant plus
72 h; a known non-member: a day; a stranger: an hour; and a global bound). On lapse the copy is
dropped and counted; the row stays re-offerable. The property is stated: two nodes with
different quotas reach the same verdict on every row both hold. The Constitution accepted the
table as the placement cell.

**4. Every transport refusal must be retryable.** Persist's constraint on edge: a quota or
pressure refusal is not a verdict, or the held set cannot converge. This is the same rule the
46.0.0 store-and-forward removal restores (a send with no route is retried, never recorded as
delivered).

**What it shows is still open.**

| Open | Where |
|---|---|
| `route` is designed in persist's document and is not a function of the kernel crate yet. 0.5.0 has placement and audience for every family and the consent peer set; the crate's adoption note says routing "is not stated" | `ADOPTING.md`, `KERNEL_MAP.md` B13 |
| Persist's release plan says "which nodes a key's rows are routed to: persist", where its seams design gives `route` to the kernel. One of the two is the line | `PLAN.md` "Not the crate's" against `KERNEL_SEAMS.md` 5.9 |
| The `Route` type is held open "until Edge's census of copy decisions lands". Edge has not delivered that census | `KERNEL_SEAMS.md` 5.9, the hook |
| The key plane and private-room bindings are not covered by the crate | `ADOPTING.md` |
| Placement is unstated for 156 of 184 families, which take the default | `KERNEL_SEAMS.md` 5.9a |

**Persist's reading of this section (2026-11-29; read-only, persist is spun down).**

- The seams design is the line: who may have a row is the kernel's. The release plan's sentence
  records what 0.5.0 lacks and will be reworded.
- The seams design predates the kernel crate in its present form. Its `route` signature is a
  proposal the census is checked against, not a type that can be imported.
- What v62 stands on: placement and audience per row and the consent peer set. No `route`, no
  relay, park or discard outcomes, no key plane or private-room bindings. Persist will not
  fill that gap with a fold of its own. So in v62 edge calls the same persist doors as today
  (`may_receive`, `audience_nodes`), whose bodies become crate calls, and gets audience yes or
  no; park stays what it is today.
- For rows, v62 has one statement table: the statement as received, lookup columns and the
  node's first-held instant, with no verdict stored. The lapse-and-quota table, custody relay
  and blobs under the same answer do not land in v62. Custody claims, holding claims and the
  durability deficit are on persist's delete list with no owner yet settled between kernel,
  Verify and persist.
- "Edge keeps no store" is agreed as the target. Persist does not want a stored outbound queue
  for rows; derived is the right shape. Removing the table is a host-surface change and needs
  the steward.
- **A caution for the census:** a held row may be offered whenever its peer is reachable. A
  parked row that lapses and is offered again gets a new first-held instant, and past its own
  instant plus the window it needs a vouch to count. The two cases are kept apart.
- Before the consent peer set is relied on as "what moves to this peer", confirm with the
  kernel what set the host is expected to pass as peers.

## 3. One storage primitive

**The question (steward):** can everything be replaced by a simpler universal storage
primitive?

**Answer: yes for everything that is kept, with one primitive and two kinds of item. No for
what is only in flight.**

### 3.1 The primitive

A held set of content-addressed items, with one question asked of the kernel about each.

```
put(bytes) -> id            the id is the item's own name (a row's statement id, a blob's digest)
get(id) / has(id)
route(item, party)          the kernel's answer, section 2
lapse and quota             storage only, never a verdict
```

Two kinds of item, one interface:

- **A row:** the signed statement, held as its signer's bytes.
- **Bytes named by a row:** a blob or a chunk, addressed by digest. It takes its audience from
  the row that names it (the kernel's `follows` families already read custody, duty and
  stream-head rows this way).

Everything durable a node does is then one of: hold an item, offer it, serve it, relay it for
others, park it, or drop it.

### 3.2 What collapses onto it

| Today | Becomes |
|---|---|
| Store-and-forward queue (removed in 46.0.0) | Nothing. A row for an absent peer is held and offered when the peer is reachable |
| LXMF serve store and its propagation store | `Relay{custody}`: a member's own always-on node holds for its cohort. The LXMF wire, if kept, is a way to fetch from the same set |
| The member mailbox (not built) | The same `Relay{custody}`, placed by the owner's replication grant. No mailbox store |
| The onion exit queue (evicts at 64) | `Park`, with the stranger's lapse and quota, then the door |
| The durable outbound queue, for rows | Derived, not stored: the rows `route` offers to a peer that the peer does not yet hold. The want-set is the queue |
| Blob holders, holding claims, durability deficit (persist rules today, on its delete list) | `route` over the item's naming row, and the custody rows as testimony |
| Three stores with the same bounds (64 MiB, 256, 7 days) and opposite rules when full | One lapse-and-quota table, by origin |
| Replication's own selectors and serve policy in edge | A `route` call |

### 3.3 What does not collapse onto it

- **What is only in flight.** Reassembly buffers, replay windows, the receive hold, a pacer's
  queue. These are bounded memory in the transport core, live for milliseconds to seconds, and
  are never served. They share one `Window` part (`TRANSPORT_PRIMITIVES.md` 5.1), not the store.
- **Live media.** It is never stored (the mailbox rule: envelopes only, never live chunks). A
  kept stream becomes bytes named by a row at the moment it is kept.
- **Typed messages that are not rows.** Requests and replies on the signed JSON envelope. Under
  the current signed-object form everything a node says to others is a row; what remains is
  hop-local control, which is the transport core's and is not stored.

### 3.4 What it needs to be true

1. Persist owns it. Edge has no store and gains none.
2. `route` exists as a kernel function (ask K1).
3. (Not in v62; needs the steward, as a host-surface change.) Edge's durable send for a row becomes "make sure it is held, then let offering do the rest".
   The outbound queue stays only for what is not a row, until that is gone.
4. A blob's audience is read from its naming row by the kernel (asks K4, K5).

## 4. The asks

Each is stated as: what edge needs, the answer it maps to, and who consumes it. "Cut" is where
edge takes it. **46 is a long-term support line on persist v61.4.x (steward, 2026-11-29): the
shift to persist v62 and the kernel is 47.** So nothing in 46.x depends on an ask; where a 46
fix touches the same ground, it is done inside edge and marked for replacement in 47.

| # | Ask | Kernel answer | In 0.5.0 by its documents | Cut |
|---|---|---|---|---|
| **K1** | `route(row, party)` and `audience(row)` as crate functions, with the six outcomes, and settle whether node routing is the kernel's or persist's | `audience`, `missing`, placement | Placement and audience: yes. `route`: not stated | 47 |
| **K2** | Answers that carry a version and what they read, reachable by edge through persist, so the hot path holds a table per scope and swaps it whole | the held view | The held view exists. The table for edge is an ask of persist | 47 (46.0 holds its own table, section 7) |
| **K3** | Attribution for the receive path: for a link's peer key and a flow handle, is this sender bound to this stream, in memory | `stands`, the key view | Mechanism yes; the binding view is an ask | 47 (46.0 reads the rows itself, off the loop) |
| **K4** | The consent peer set as the one source of "what moves to this peer", and relay consent (a carrier that has said yes) as standing | `consent::peer_set`, `may_send`, `replication_set`; `stands` | Peer set: yes. Relay consent as a seat: an ask | 47 |
| **K5** | Custody: which always-on node holds for a member, and who may deposit and fetch | `Relay{custody}`; `stands` over the replication grant | Not stated | after 47 (member mailbox) |
| **K6** | A stream's chunk key and its epochs: valid now, and "current plus previous" | `key_end`, the key view | Key view: yes. The key plane and private-room bindings: not covered | 47 |
| **K7** | A call as rows: open, ended, who has left, the `alert` field | `state`, `window` | Windows from the policy table: yes. Call rows: an ask | 47 |
| **K8** | What the node must emit and when it is due: custody acknowledgements, receipts, a seated node's announce | `owed`; the effect list | Present by name; not read | 47 |
| **K9** | Tables for what binds both ends: the first-class and bulk family lists as a placement cell, and each shared bound (the media stale bound, the stamp excuse, the liveness thresholds) as a constant | table cells, `constants.tsv` | Table reading: yes. Edge's lists and bounds are not in the tables | 47 (46.0 keeps the lists as edge constants) |
| **K10** | Observation rows as testimony: deny-only weight, counted only across several distinct owners, a cap per reporter | `tally` over registered families | Families registered; the rule is an ask | after 47 |
| **K11** | Refusals by name: the missing row and who could sign it, in the same reason and token form as admission | `may`, `missing` | Yes | 47 (46.0 names its refusals as today) |
| **K12** | The relay read for the anonymous route: neighbours by hash, one per owner, age from the witnessed head, the period | a fold, `window` | No; waits on Constitution text | after 47 |

**Not asked, because it is not the kernel's:** the path estimate, the pacer, loss recovery,
fragmenting, the receive queue, seals and per-link counters, link and peer liveness, the dial
race, NAT traversal, and the live choice of parent in a tree. The kernel says who may be in
the tree and who may relay; edge picks among them from what it measures.

## 5. What edge owes

**The census of copy decisions.** Persist's design holds the `Route` type open for it. Each
place edge decides whether something goes to a party is listed as:

| Column | |
|---|---|
| site | `file:line` |
| question | what it decides |
| reads | rows, a peer key, first-held instants, or anything else |
| arm | the `Route` outcome it maps to, or "edge's" with the reason |

A site that reads only rows, a peer key and first-held instants becomes a `route` call. A site
that reads anything else and changes *whether* is reported to the Constitution as a rule to
state. A site that changes only *when* or *through whom* stays.

The census is taken read-only and added to this document as section 6.

**The retryable-refusal audit.** Every refusal edge returns is checked against persist's
constraint: retryable unless the kernel says never.

## 6. The census

Taken 2026-11-29, read-only, over the v45.3.1 source: about 265 sites where edge decides
whether something goes to, is accepted from, or is kept for a party (183 as table rows, the
rest summarised by slice). Rows came from five parallel readers and were not all re-read. The
full table is held on a local branch and is not published until its candidate gaps are
triaged; persist and the kernel read it in place. What it shows, by structure:

**1. Persist's audience answer is asked in three places only.** The replication bridge, the
wrap courier, and the first-party check for key grants. The transport, `edge.rs`, the blob
swarm and calls each decide audience from something else: the scope address table, the group's
MLS leaves, a scope carried in a policy blob, or a list the host supplies.

**2. Around persist's answer, replication adds its own conditions.** Before it: the node's own
projection, a pause, quarantine, the accord relay rule, the send-set reach, and a first-contact
narrowing. After it: a rooted floor with three carve-outs, serve capability, the producer's
recipient capability, and per-recipient trace consent. One site bypasses it for a first party.
A subject pull skips it except for key grants.

**3. The same question is asked in several places with different code.**

| Question | Separate implementations |
|---|---|
| Is this peer rooted with us | Three, with different rules (owners and a validity check; raw keys and no validity check; the announce chain and post-quantum links) |
| May this route row go to this peer | Five sites: fetch, advertise for the publish set, advertise for relayable third-party routes, and two in the transport |
| Who is in this group | Seven: persist's group-plane answer, the scope address table, projection recipients, a roster walk, MLS leaves with owners, the older call stack's member check, a policy-blob scope |
| Is this my own node | Four |
| Has this subject consented | Seven |
| Is this node a seat | Four |
| First contact from a stranger | Five doors, each with its own budget or shape |
| Is this blob withdrawn | Three |

Advertise and fetch also apply their gates in different orders, so a row several gates refuse
is recorded under a different first reason on each path.

**4. About ninety sites read only rows, a peer key and instants.** These are the direct
candidates to become a `route` call (list A).

**5. About ninety more read local state that changes whether something may go** (list B): a
memo's lifetime, a host-supplied list, a flag, a cap, whether a gate or table is installed.
Each is a rule stated nowhere but in edge. Some are deliberate and documented staged states
(a gate that is off until a table is installed, and says so once in the log). Each is to be
classed as: a rule for the Constitution to state, storage (a quota or a lapse), or a defect.

**6. Terminal refusals** (list D) are listed per site for the retryable-refusal audit.

**What it changes in the asks.** K1 is larger than "replace the replication selectors": the
blob swarm, calls and the transport never ask persist at all, so `route` has four more
callers than section 4 assumed. The group-membership row of the table above is the strongest
single case for one answer (K4, K6). The "rooted" row is a defect to fix whatever the kernel
schedules.

## 7. Order

1. Edge delivers the census (section 6). Done.
2. The kernel and persist settle K1's open line and say which asks fit the release after 0.5.0.
3. **46.x (long-term support, persist v61.4.x) takes nothing from this document.** Its fixes
   are edge's own: the receive path holds its attribution verdicts itself and reads the route
   rows off the loop; the class lists stay edge constants; refusals keep their present names.
   46.1 collapses only what is inside edge (the estimate, the pacer, the shared parts).
4. **47 is the adopt:** persist v62 on the kernel, the current signed-row form, `may_receive`
   and `audience_nodes` with kernel calls behind them, then `route` in place of edge's
   selectors as the kernel provides it, the outbound queue derived, one lapse-and-quota table.
5. The member mailbox, observation testimony and the anonymous route follow their own
   dependencies (`TRANSPORT_PRIMITIVES.md` section 7), after 47.
