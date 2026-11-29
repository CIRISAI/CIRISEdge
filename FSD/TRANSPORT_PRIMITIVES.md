# Transport primitives: the scaffold

**Status:** scaffold, 2026-11-29. Companion to [`CALLS_SOTA.md`](CALLS_SOTA.md), which states the
targets and the design worked out on calls. This document names the general mechanisms that
design needs, how they depend on each other, the order they are modelled in, and the review
that decides the final set of primitives. The candidate list in section 2 is a hypothesis: the
models and the inventory of what exists today decide it, in section 6.

**Method (steward, 2026-11-29).** Every piece has a formal model before it has code. The code is
written to the model. A problem found in code or in the field is reproduced and fixed in the
model first, then in the code.

## 1. The aim

The fewest clean mechanisms that carry everything edge carries: live media, real-time events,
and blobs and records. Each mechanism exists once, has one model, one set of constants and one
implementation, and is used by every kind of traffic through the same interface. A mechanism
that exists twice today (two pacers, two notions of backlog, two seal layers) ends as one.

## 2. Candidate primitives

Each is named by what it decides, what it reads and what it must never do.

| # | Primitive | Decides | Reads | Must never |
|---|---|---|---|---|
| **P-FLOW** | Flow declaration | Nothing. It is the vocabulary: deadline, delivery (in order, any order, newest wins), adaptivity (fixed, target-following, elastic), fan-out (one, group). | The host's declaration | Be inferred from content type |
| **P-CTX** | Context from the record | What a unit of content means on a link: a short handle bound to a signed record (a stream binding, a blob descriptor, an event-stream binding). | The signed record, held by both ends | Repeat the record in each unit |
| **P-SEAL** | Envelope | Confidentiality and integrity of a unit: one end-to-end layer, one per-hop layer. | Keys from the group and the link | Stack a layer under another that already covers it |
| **P-AUTH** | Source authentication | That a unit came from its publisher, checkable by a relay without the content key. | The publisher's bound key | Let a relay forward a unit it cannot verify |
| **P-FEED** | Receiver feedback | Nothing. It reports what arrived and when, to the direct sender only. | Arrival times and counts at the receiver | Be forwarded; be believed beyond what was sent |
| **P-EST** | Path estimate | What an uplink (and each path) can carry now. One per uplink, always on. | P-FEED, the sender's own timed probes | Rise on a receiver's word above what the sender's own reading allows; read its own queue as the path's |
| **P-PACE** | Pacer | The order and time each unit leaves, and what is dropped at its deadline. | P-FLOW of each unit, P-EST | Hold control behind anything; drop a unit with no deadline; become the bottleneck |
| **P-SRC** | Source signal | What rate an adaptive source should produce, and when it must resynchronise (a keyframe, a state snapshot, a restart). | P-EST, P-PACE's queue, P-FLOW | Target a fixed-rate flow |
| **P-RECV** | Receive path | Delivery to the host in the flow's declared order, with bounded queues. | P-CTX, P-AUTH, P-FLOW | Wait on storage or a contended lock; deliver past a deadline |
| **P-LOSS** | Loss recovery | How a missing unit is made good, by delivery kind: redundancy or a fast resend inside the deadline; reliable resend with no deadline. | P-FEED, P-FLOW, P-EST | Resend what is past its deadline |
| **P-TREE** | Distribution | Who sends each group flow to whom: fan-out from capacity, relay duty to the members with room. | P-EST of each member (as offered), P-LIVE, membership | Give relay duty to a constrained member; place a non-member in the tree |
| **P-LIVE** | Liveness | Whether a peer, a link or a parent is alive, and what excuses silence. | P-FEED, timed probes, the publisher's signed word | Accept a relay's own claim as an excuse |
| **P-PATH** | Link path | How two members are connected: none, relayed, upgrading, direct. | The address predicate, NAT observations | Show an address outside the predicate |
| **P-ADMIT** | Admission and limits | Whether a request, a peer or a flow is taken at all, and who pays under load. | Membership, P-EST, the one rate limiter | Silently drop; charge the quiet peer |

## 3. Dependencies

```
                P-FLOW (vocabulary)          the signed records (CEG)
                   │                                   │
        ┌──────────┼──────────────┐                    ▼
        ▼          ▼              ▼                 P-CTX ──► P-AUTH ──► P-SEAL
     P-PACE ◄── P-EST ◄── P-FEED ◄──────────────── P-RECV ◄──────┘
        │          │  ▲                               ▲
        ▼          │  └── own timed probes            │
     P-SRC         ▼                               P-LOSS ◄── P-FEED
                P-TREE ◄── P-LIVE ◄── P-FEED
                   ▲
     P-PATH ───────┤
     P-ADMIT ──────┘
```

Read as "is needed by". The order below follows it.

1. **P-FLOW, P-CTX** have no dependencies. Everything else is stated in their terms.
2. **P-AUTH, P-SEAL** need P-CTX. They fix the bytes of a unit, which P-PACE and P-LOSS count.
3. **P-RECV** needs P-CTX and P-AUTH.
4. **P-FEED** needs P-RECV (it reports what the receive path saw).
5. **P-EST** needs P-FEED.
6. **P-PACE** needs P-FLOW and P-EST. **P-SRC** needs P-PACE and P-EST.
7. **P-LOSS** needs P-FEED, P-FLOW and the unit's size.
8. **P-LIVE** needs P-FEED. **P-PATH** and **P-ADMIT** stand beside it.
9. **P-TREE** needs P-EST, P-LIVE, P-PATH and P-ADMIT. It is last: it composes the rest.

## 4. The modelling plan

Three levels. A level starts when the one below has passed.

### Level 0: one specification per primitive

For each primitive: a TLA+ specification of its state, its transitions and its interface (what
it offers the others, what it assumes of them), checked with TLC. Each carries:

- its **invariants** (the "must never" column, formalised) and its **liveness** properties;
- the **as-built variant**: today's behaviour in the same spec, failing where the field failed;
- a **code contract**: state variables, transitions and constants, named so they map one to one
  onto Rust; the property names become the witnesses.

| Spec | Covers | Existing rows it absorbs |
|---|---|---|
| `Flow.tla` | P-FLOW; the four needs and what each permits | none |
| `Context.tla` | P-CTX; handle binding, rebinding at a roll, an unknown handle | the stream binding rules |
| `Envelope.tla` | P-SEAL, P-AUTH; one hop layer, anchors and chain, loss within a span | S5 |
| `Receive.tla` | P-RECV; no wait on storage, bounded queues, order by delivery kind | M1, S8 |
| `Feedback.tla` | P-FEED; direct only, bounded belief, cadence | M6, S7 |
| `Estimate.tla` | P-EST; own reading as the bound, wire-aged, never its own queue | R24, R25, R35, M5, S2 |
| `Pacer.tla` | P-PACE; deadline order, floors, head drop, never the bottleneck | R26, R28, M5, M7, S9 |
| `Source.tla` | P-SRC; target rate, resynchronise | the keyframe rule |
| `Loss.tla` | P-LOSS; by delivery kind | S4, S10 |
| `Liveness.tla` | P-LIVE; the publisher's signed word, stale units as witnesses | R29, R31, R32, M8 |
| `LinkPath.tla` | P-PATH; the four states, the address predicate | leviculum `DirectLinkPunch.tla`, R30, M2 |
| `Admit.tla` | P-ADMIT | the one rate limiter's design |
| `Tree.tla` | P-TREE; capacity-first fan-out, relay duty, shed keeps the chosen relay | R1 to R23, R34, M3, S1 |

### Level 1: compositions

Pairs and triples that interact, each a spec that instantiates the Level 0 specs and checks
what neither can check alone.

| Composition | Checks |
|---|---|
| `Estimate × Pacer` | The pacer's queue never reads as the path's; no lift under a held cap; a lift within bound after it |
| `Feedback × Estimate` | A lying receiver's worst case; a silent receiver |
| `Pacer × Loss × Envelope` | Resends and redundancy inside the deadline and inside the rate |
| `Estimate × Tree` | Fan-out follows the estimate with hysteresis; no flood at a step; no churn |
| `Liveness × Tree` | A parent with nothing fresh is kept; a liar is not; movers keep their relay |
| `Receive × Feedback × Liveness` | A stalled receiver costs the sender nothing but rate |
| `LinkPath × Tree` | A path change under a group flow |
| `Flow × Pacer × Estimate` (three kinds on one uplink) | S9: A1, A2, E1 and B2 together |

### Level 2: the whole room

The calibrated simulation of a room (it reproduces the server matrix within 0.1), with every
primitive in its Level 0 form, for the numbers: every target of `CALLS_SOTA.md` sections 1 and
1.2 on the RFC 8867 shapes, the six-way video room, events over two hops, a group blob.

### Order of work

1. The prior-art search (in hand) and the inventory of today's mechanisms (done, section 5).
   The shared parts of section 5.1 and the deletions of section 5.2 come before Level 0 code.
2. Level 0 in dependency order. The specs for the pieces shipping first in 45.3.2 (`Receive`,
   `Estimate`, `Pacer`, `Liveness`'s stamp counting, `Tree`'s relay shed, `LinkPath`'s dial
   race, `Feedback`'s report) are written first, in their general form, not as call patches.
3. Level 1, then Level 2.
4. The architecture review (section 6).
5. Code, primitive by primitive, in dependency order, each replacing what the inventory lists
   against it.

## 5. What exists today

The full inventory is [`TRANSPORT_INVENTORY.md`](TRANSPORT_INVENTORY.md) (edge at 1949c70d,
leviculum v0.34.0+ciris.5). Its counts, by primitive:

| Primitive | Today | The seam |
|---|---|---|
| P-EST | Seven capacity figures (the egress budget's rate, the egress meter, an older estimator with the same algorithm, the admission ceiling, the shaper's rate by class, the forward meters, leviculum's airtime and window tiers). Four readings of uplink backlog. Five verdicts of "congested". Eight round-trip estimators. | None of the seven feeds another. The general budget is fed **only** by a call's backlog: with no call up, nothing measures the uplink. |
| P-PACE | Three pacers in series on every identity send (edge's budget, leviculum's scheduler at twice that rate, the Channel's window and pacer), a fourth on shaped sends. Three priority schemes with three different classifiers. The bulk floor enforced twice. | Shaper emissions, onion sends, scoped-lease sends and HTTP are never charged. A reply-path fallback is charged twice. A forwarded chunk is charged more than an own chunk. |
| P-LOSS | Five fragmenters and three reassemblers with different eviction. Two resend layers on one refused frame. Two blob fetch loops that already differ on a soft miss. | Fragmenting is stacked: edge's over the Channel, which leviculum may carry in a Resource. |
| P-FEED | Channel proofs (read twice by edge), offers, stamps, replication and custody acknowledgements, three receipt ledgers. | leviculum already exposes the oldest unacknowledged sequence per link. Only the call reads proof age. |
| P-TREE | Four selectors: the call's, the older A/V stack's, the blob swarm's `pick_peer`, replication's "every peer on the plane". Separate rankings for referrals, dial candidates, the reply link and relays. | Replication fan-out is flat. Only the call has relay duty with admission. |
| P-LIVE | About ten judges of whether a link or peer is alive, three reachability estimators and three negative caches. | Only the call has suspect and down with hysteresis. "Three in a row" is written three times. |
| P-SEAL | Three sealed layers per media chunk per hop (hop seal, link seal, the transport's token). Four or five sequence counters per link. About ten dedupe and replay windows. | The hop seal and the link seal come from the same key agreement and keep separate counters. |
| P-RECV | Different overflow rules for the media queue (drop newest) and the identity queue (block). Three age checks on arriving media with one constant. | The receive loop awaits storage (the 45.3.1 field break). |
| P-SRC | Keyframe and video-unavailable events for calls. Tier, levers and shaping status for the rest. | No per-flow rate target exists anywhere. |
| P-ADMIT | About twelve token buckets and window limiters. `rate_limit.rs`, written to be the one limiter, has three callers and no transport caller. | |
| Deadlines | Four age bounds on outgoing media, three on incoming. The values 250 ms, 400 ms, 800 ms, 2 s, 5 s, 10 s and 30 s each stand for between five and thirty unrelated bounds. | Edge overrides leviculum's floor (8000 against 4000 bit/s) and media age bound from its own constants. |

### 5.1 What the inventory changes in the candidate list

1. **A layer of shared parts sits under the primitives.** More than fifteen backoffs with five
   jitter rules, about twelve buckets, about ten replay and dedupe windows, five fragmenters,
   eight round-trip estimators and three copies of one smoothing constant are not primitives.
   They are parts: `Bucket`, `Backoff`, `Window` (replay and dedupe), `Fragmenter`, `Smoother`.
   Each is written once and the primitives are built from them. They need property tests, not
   TLA+, except `Fragmenter` with `Window`, which carry safety rules.
2. **P-PACE needs an accounting rule the candidate did not state:** every unit that leaves is
   charged once, at its wire size, whatever path it took. Three of the defects above break it.
   It becomes an invariant of `Pacer.tla`, with the as-built variant showing each.
3. **P-EST must be fed by all traffic.** The estimate cannot live in the call. This settles
   part of review question 6 early: the reading is taken where every send passes.
4. **Deadline is one field of P-FLOW, checked at named points.** Seven age checks on one media
   unit become: once at the source, once at each pacer, once at hand-out. `Flow.tla` states
   where a deadline is checked and that no other point may drop.
5. **P-SRC is new work for everything.** No traffic has a rate target today, so there is nothing
   to merge, only to build once.

### 5.2 To delete before modelling

Not modelled, because it is not kept. Each is re-read and confirmed unused before removal:

- The older A/V stack (spine, relay forwarder, leg choice, heal, join, capacity, the older
  capacity estimator, delivered accounting, transit gate), reachable only from tests, the
  Python binding and two call sites.
- `PeerBackoff`; the fragmenter's own resend scheme; the unused replay window in addressing;
  the direct-leg stall functions; the fountain codec and concealment on the call path.
- Decided separately, since they are features and not duplicates: store-and-forward, the LXMF
  propagation client, the onion liveness feeder (wired only in tests today).

### 5.3 Defects found, to go to the model first

| Defect | Spec that must show it |
|---|---|
| A reply-path fallback pays the budget twice | `Pacer.tla`, charged-once |
| Shaper, onion, scoped-lease and HTTP sends are never charged | `Pacer.tla`, charged-once; `Estimate.tla`, all traffic |
| A forwarded chunk is charged 16 to 88 bytes more than an own chunk; four formulas for one chunk's wire cost | `Pacer.tla`, wire size; one cost function from `Envelope.tla` |
| The general budget has no reading without a call | `Estimate.tla` |
| The bulk floor is enforced in two places from two defaults | `Pacer.tla`; review question 6 |

## 6. The architecture review

Held when Level 0 and Level 1 have passed and the inventory is complete. Its output is the
final list of primitives and the migration order. Questions, each answered from the models and
the inventory, not from preference:

1. **Is each candidate one thing?** A primitive whose spec has two disjoint halves that never
   share state is two primitives. One whose spec is a special case of another's is none.
2. **Can two candidates merge?** If one spec refines another (every behaviour of one is a
   behaviour of the other under a mapping), they are one primitive with a parameter. Tested by
   a refinement check in TLC, not by resemblance. First candidates: P-LIVE and P-FEED;
   P-ADMIT and P-PACE; P-LOSS and P-FEED; the call's tree and the swarm.
3. **Is each interface minimal?** Every variable one spec reads from another is listed. One
   that no property depends on is removed.
4. **One constant per bound.** Every deadline and threshold in the inventory is mapped to a
   primitive's constant or deleted. Two constants for one bound become one.
5. **One implementation per primitive.** Each mechanism in section 5 is marked: becomes the
   primitive, is replaced by it, or is deleted. Nothing is left unmarked.
6. **Where does each primitive live?** In leviculum (below the link), in edge (above it), or
   split with a stated interface. A mechanism that exists on both sides of that line today
   (the pacer, the estimate) is placed once.
7. **Does each kind of traffic use each primitive through the same interface?** A call, an
   event flow and a blob are walked through every primitive. A call-only branch is a defect.
8. **What is the smallest first cut?** The primitives 45.3.2 must touch, in their general form,
   so nothing built then is rebuilt later.

The review's record: the final primitive table, the refinement results, the mapping of every
existing mechanism and constant, and the build order. It is a section of this document, and
the steward rules on it before code.

## 7. Deferred delivery and the anonymous tier

Added 2026-11-29 after an audit of the onion tier, LXMF and store-and-forward at v45.3.1. All
three are built in part and none runs in a release. They ride the shaped tier, so they join this
plan as two more candidates and are modelled before they are wired.

| # | Primitive | Decides | Reads | Must never |
|---|---|---|---|---|
| **P-HOLD** | Hold for an absent recipient | What a node keeps for a peer that is asleep, for how long, and who may deposit and fetch. | The owner's replication grant; P-ADMIT | Trim silently (it refuses by name when full); hold live media; report a unit delivered while it only sits in the hold |
| **P-ROUTE** | Multi-hop one-way route | Which relays carry a unit so that no one relay learns both ends. | The fold's relay read; the node's own probes; P-LIVE | Carry on an unshaped link; do expensive work before the receiver's rates; reuse a route decision across periods |

P-HOLD is needed by P-FLOW's delivery kinds (a fifth: deliver when the recipient wakes).
P-ROUTE stands beside P-TREE: both answer "who carries this", one for a group flow, one for a
unit that must not show its ends. Review question 2 tests whether they are one primitive.

### 7.1 What the audit found

**Holding for a sleeper.** Three stores with the same bounds (64 MiB, 256 per destination, 7
days) and opposite rules when full: store-and-forward evicts, the LXMF serve store refuses.

- Store-and-forward refuses replication frames, so it cannot hold a room row. Nothing drains
  it. Wired as it is, the durable queue would mark a row delivered while the bytes sat in
  memory. It is retired, not wired.
- The LXMF serve path has no caller, cannot ride a shaped link (a request off the Channel
  tears a shaped link down), and keys the roster, the upload and the requester on three
  different hashes. leviculum now ships the host role that edge's module duplicates.
- Under the ruling of 2026-11-01 (a sleeper's mailbox is a member's own always-on node), a
  room row reaches the mailbox by ordinary replication, which already rides shaped links.
  Missing: mailbox placement and admission (persist P3, P5), a pull from the mailbox first on
  wake, and push-to-wake.

**The onion tier.** The per-hop machinery works and is tested over a real shaped link. Nothing
in a release feeds it: no deal, no liveness evidence, no hop-key resolver, no caller, no
dialer for relay links, and no door at the exit. The floor of three relays per layer cannot
be met with one seat. The rulings of 2026-11-04 (CIRISConstitution#202) replace the layer
deal with a walk over standing shaped links with a sticky guard hop, so wiring the deal
would build what is already superseded.

**Defects, to the model first.**

| Defect | Spec |
|---|---|
| The exit queue evicts its oldest at 64, against the rule that a hold refuses by name and never trims | `Hold.tla` |
| A deferred packet burns its replay tag before the hold check, so a resend is refused as a replay | `Route.tla` |
| Nothing onion-specific limits rate before decapsulation | `Route.tla` with `Admit.tla` |
| Every shaped frame, real or cover, leaves uncharged | `Pacer.tla`, charged-once |
| Store-and-forward reports `Queued` as delivered | `Hold.tla` |

### 7.2 Order, by what each piece waits on

The build order is `ONION_ROOMS_MODEL.md` section H. Stated against this plan:

1. **Edge alone, now (model, then code):** `Hold.tla` and `Route.tla` (relay accept order,
   replay and hold, exit, walk with guard); the three defects above that are edge's; shaped
   frames charged once; own probes feeding liveness (E4); the node rule refused by name (E7,
   once C3 is text); retire store-and-forward; install the `formal/onion_layers` CI lane or
   retire it with the deal.
2. **Waits on the Constitution's text:** C1 to C6 and C8 (scope opens to private rooms, a
   scoped body inside an onion body, the member receive point, one-way room sync, the walk and
   guard in place of the cap, the packet pinned).
3. **Waits on persist:** P1 (hop-key reader, rendezvous and pseudonym gate), P2 (room-row
   door with no link peer), P3 to P5 (deficit read, version vector, mailbox placement), P6
   (the fold's relay read).
4. **Then edge:** the walk and guards (E1, E3) on P6; one-way room sync (E5) on P2 and P4;
   the member mailbox and pull on wake (E6) on P5; witnesses (E9).

LXMF is kept only if interoperation with stock LXMF apps is wanted. If so it adopts
leviculum's propagation node in place of edge's own, fixes the key mismatch, and needs a
request lane on a shaped link.

### 7.3 The anonymous tier in 46 (steward, 2026-11-29: "onion fully wired in this release")

The Constitution's reading, same day, against CC 5.4.6, CC 3.3.6.2 and the rulings on its
issue 202. 46 is a long-term support line on persist v61.4.x.

**What "fully wired" can be in 46: the relay plane.** Every owned, announced node is a real
relay; routes, liveness, the exit and the witnesses exist. Publication end to end follows only
if persist's pseudonym door (CIRISPersist#1149) lands on v61.4. Rooms are the next cut.

**Two findings that bound it.**
- Publication is not complete without #1149: a publication through the tier is signed by a
  pseudonym key whose record travels inline, never by the node's identity (5.4.6 item 9), so
  with no door for a pseudonym's row the exit has nothing admissible to hand over.
- Under the text "using the tier and being anonymous are one thing", and a client that cannot
  carry rooms through the tier lists the mode and does not enable it. So a 46 that carried
  publication only would have no user. Enabling a publish-only mode is a text change and the
  steward's choice; the Constitution has put it to him.

**The eight answers.**

| # | Point | Ruling for 46 |
|---|---|---|
| 1 | Scope | The relay plane fully wired; publication if #1149 lands; rooms named as the next cut. Publish-only mode: with the steward |
| 2 | Route | **Build the walk; it is the text**, not ahead of it. Sticky guard as the first hop, a pinned second hop for a mailbox, other hops from the fold filtered by own probes, owner age, one relay per owner, no cap. The layer-and-deal sentences are residue. The floor: at least three answering relays at each hop position drawn from the fold; the guard is the sender's own and is not under the floor. Cite `CLM-onion-layer-deal` |
| 3 | Who relays | A node whose signed `transport_destination` row is live and announced and whose identity is owner-bound under an accepted lineage, seats included. An unowned node never. "Who" is a function of held rows; the handshake's capacity answers only "whether in this period". Without the opt-out marker, an opted-out node refuses the packet and reports no relay capacity: a named limit of 46 |
| 4 | Hop key | **A condition.** The transit pair as hop key is outside the text (CC 3.3.6.2: the hop key is distinct from every other key on the row; one that is not is no valid hop key). It also fixes the wire on a long-term line: a 46 relay keyed by its transit pair could not be a hop for a later sender. So the hop-key read of CIRISPersist#1181 is the first thing asked of persist on v61.4. If it cannot land, 46's relay work is witness-only and no node is placed |
| 5 | An anonymous node | Is not a relay. Refuses by name. Edge chooses the tokens and sends them for registration |
| 6 | The exit | For a final packet: check the zero bytes and the bound, hand the row to the store's ordinary door, hold nothing, refuse anything else by name. The door verifies, not the exit. Mailbox and fetch are refused by name in 46 (only a seat holds a mailbox), so no targeted delivery and no contact with an anonymous peer: a named limit |
| 7 | Liveness | Local evidence only, never a row. An anonymous node never dials or echoes a hop other than its guard, so its only probe is a packet through a route. Suggested: the default cover packet is the probe (a cover packet whose route returns to the sender), so probing costs nothing beyond cover. An announced relay measures its own standing links directly |
| 8 | The client | Under the text, lists anonymous mode and does not enable it. It may say the node relays for the tier by default, with the cost and the off switch |

Edge may build 2, 3, 5, 6 and 7 as ruled. 4 is a condition on persist. 1 and 8 wait on the
steward.

**Edge's build list for 46, in model order** (`Route.tla` first):
the relay accept order (rates before decapsulation; a deferred packet keeps its tag); the exit
rule; an anonymous node refusing relay work; the relay set from held rows; the walk with a
sticky guard and the floor per position; cover as probe; the diallers for standing relay
links; the per-period refresh; shaped frames charged once; the tokens; witnesses over at least
five real nodes. The publish verb and its acknowledgement are built and stay unreachable from
a client until scope is settled.

## 8. Two tiers of decision, and the shape every spec takes

Added 2026-11-29 (steward: observation events; "this should fall cleanly out of the enhanced
formalizations").

### 8.1 The line

A decision is the kernel's when two honest nodes holding the same signed rows must reach the
same answer. It is the transport's when it depends on what only this node observed: bytes,
timing, a link's behaviour. The kernel's guarantee (the same rows give the same answer in any
arrival order) holds because it reads nothing else, so a measurement cannot enter it as a
measurement. It can enter as an event that has been written down.

| | Slow tier: the causal kernel | Fast tier: the transport core |
|---|---|---|
| Input | Signed rows, the node's key, the clock for windows | An ordered stream of local observation events, each with the node's own instant |
| Order | Any arrival order gives the same answer | The order is the information |
| Kept | A grow-only set, purged when settled | A bounded window; nothing is stored or served |
| Others' word | A row by a named key | Testimony: it may lower, never raise |
| Checked by | Lean, and the kernel's models | TLA+ and the calibrated simulation |
| Decides | Who is in the room, who may publish and under which key, what a peer is entitled to and lacks, who has consented to relay or to hold, whether a call is open, what the node owes, the constants that bind both ends | When and how fast to send, what to drop at its deadline, which parent, when to shed, when a link is dead, how to recover a loss |

Outside both: the I/O itself and the cryptography.

**The bridge.** The fast tier reads the kernel's answers as events (a member joined, a key
ended, relay consent stands). It emits rate-limited summaries as signed observation rows in the
registered families (`observation:`, `peer_reachability:`, `capacity_assurance:`), which the
kernel counts as testimony with deny-only weight.

### 8.2 The transport core

One pure function per primitive, with the kernel's discipline: no I/O, no clock of its own, no
cryptography, no allocation it does not bound.

```
handle_<input>(now, input)        an event in
poll_transmit(buf) -> Option<..>   a unit out, into the caller's buffer
poll_output() -> Option<Command>   any other command out
poll_timeout() -> Option<Instant>  when to call back
handle_timeout(now)                the timer fired
```

In the specs this is `Step(state, event)` giving the new state and the outputs.

Edge and leviculum are the shell: they turn the wire, the store and the kernel into events, and
carry out the commands. `BudgetCore` in `egress_budget.rs` already has this shape. The receive
gate, the selector and the pacer do not.

What this gives: the code of a primitive is the transition function of its spec; a field
failure is an event log that replays to the same decisions; and a recorded run is checked
against the spec (trace conformance) in CI.

### 8.3 The shape of a spec

Every Level 0 spec is written in three parts, so the code falls out of it.

1. **`Step(s, e)`**: a pure operator from the primitive's own state and one event to the new
   state and a sequence of commands. No primed variables, no reference to the world's state, no
   variant switch inside it. Each variant is its own operator (`StepShipped4531`, `StepSpec`).
   This operator is the code contract.
2. **`Env`**: the world, as separate actions that produce events and consume commands: a path
   with a cap, a store with a latency, peers that lie or go silent. The world's variables are
   not visible to `Step` except through events.
3. **Properties** of the composed system, each able to fail, each with the variant that fails
   it. No property is `TRUE`, and none is true by the construction of the step.

Level 1 is then the product of several `Step` operators over shared events and commands, with
no rewriting.

**Where the first eight specs stand (d610ae53).** They reproduce the field failures and their
fixed forms pass, which is what they were written to show. They are scenario models: one
`Tick` action holds the world and the controller together, the variants are a switch inside
it, and some inputs are oracles (the first child report is the cap itself). One property is
`TRUE` (`Liveness.tla`, `ExcuseNotWithheld`). They are restated in the shape above before any
code is written from them.

### 8.4 The event and command vocabulary (first draft, from the eight specs)

**Events in.**

| Event | From | Used by |
|---|---|---|
| `Tick(now)` | the shell's timer | all |
| `UnitOffered(flow, class, len, deadline)` | the host or a forwarder | P-PACE, P-SRC |
| `UnitHandedOff(id, class, len, sched_wait)` | the socket hand-off | P-EST, P-PACE |
| `UnitProved(id)` | the link's proof | P-EST, P-LIVE |
| `SendRefused(id, by)` (the pacer or the link) | the scheduler | P-PACE, P-EST (never as congestion) |
| `UnitArrived(link, flow, seq, len, sent_stamp)` | the wire | P-RECV, P-FEED |
| `ReportArrived(child, wire_bytes, span)` | a direct child | P-EST (lower-only, at cuts) |
| `OfferArrived(peer, backlog_word)` | a peer | P-LIVE, P-TREE |
| `StampArrived(publisher, epoch, seq, sig_ok)` | a publisher, direct or relayed | P-LIVE |
| `DialStarted / DialOpened / DialNoPath(peer)` | leviculum | P-PATH |
| `LinkOpened(peer, inbound) / LinkClosed(link, why)` | leviculum | P-PATH, P-LIVE |
| `EpochRolled(group)` | the key schedule | P-PATH, P-CTX |
| `VerdictLanded(key, attributed, read_started)` / `CheckLost(key)` | the kernel's held view, through the store | P-RECV |
| `StandingChanged(key, relation, stands)` | the kernel | P-TREE, P-ADMIT, P-HOLD |

**Commands out.**

| Command | Carried out by |
|---|---|
| `Deliver(unit)`, `Hold(unit)`, `Drop(unit, name)` | the receive path |
| `StartCheck(key)` | the store, off the loop |
| `Dial(peer)`, `CloseLink(link, name)` | leviculum |
| `SetRate(r or none)`, `SetPace(p or none)`, `Charge(len)` | the pacer |
| `Admit(child)`, `Shed(child)`, `Move(parent)` | the tree |
| `SendReport(parent, wire_bytes, span)`, `SendStamp`, `Forward(stamp)` | the wire |
| `Target(flow, bps)`, `Resync(flow)` | the host |
| `Refuse(name)`, `Count(name)` | telemetry |
| `Observe(family, subject, value)` (a signed summary, rate-limited) | the kernel, as a row |

The vocabulary is fixed when the restated specs agree on it: an event or command that only
one spec uses, and no property needs, is removed.

## 9. Packets are packets: one hot path each way

Added 2026-11-29 (steward: "packets are packets, each layer should do ONLY the requisite and
hand off the clean results to the next via DRY HOT paths").

### 9.1 The rule

There is one path in and one path out, used by every kind of traffic. Each layer does the one
job that is its own and hands the next a typed result. A layer never repeats work an earlier
layer finished, and never reaches back for what an earlier layer discarded.

- **Parse once, and carry the proof in the type.** A stage takes the previous stage's output
  type and nothing else. Code that holds an `Attributed` unit cannot ask whether it is
  attributed.
- **Seal once per trust boundary.** One seal for the hop, one for the ends. Never two layers
  over the same bytes at the same boundary.
- **Verify once.** A signature is checked where the bytes first arrive, over the bytes received,
  and the answer travels with the unit.
- **One deadline, checked at named points:** the source, the pacer, the hand-out.
- **One fragmenter, one pacer, one charge** per unit at its wire size.
- **Context by handle.** What a unit means comes from a signed row both ends hold. The unit
  carries a short handle, never the row.

### 9.2 The stages

**In.**

| Stage | Its one job | Hands on | Must not |
|---|---|---|---|
| 0. Link (leviculum) | Frames on a link, in the link's delivery mode | bytes on a link and lane | Seal again what stage 1 seals |
| 1. Hop seal | Open the one seal for this hop; reject a replay | `Opened {link, bytes}` | Know what the bytes are |
| 2. Frame | Reassemble | `Unit {handle, seq, bytes}` | Verify or attribute |
| 3. Context | Handle to flow, from the kernel's held view, in memory | `Bound {flow, needs, publisher key}` | Read storage; wait |
| 4. Authenticate | A media or event unit: the publisher's key over the unit. A row: the composite signature over the bytes received, once per statement id | `Authentic {unit}` or `Row {statement id}` | Decrypt content it only forwards |
| 5. Deliver | Deadline and order by the flow's needs; then the host, the store's door, or the next hop | `Deliver`, `Admit`, `Forward` | Re-check age, signature or membership |

A relay branches after stage 4: it forwards the unit byte for byte under the next hop's seal
and never opens the end-to-end seal.

**Out** is the mirror: declared needs, end-to-end seal and source signature (once), frame,
pacer (one charge), hop seal, link.

### 9.3 What collapses onto the stages (from the inventory)

| Stage | Today | After |
|---|---|---|
| 1 | Hop seal on media, link seal on every frame, and the link's own token: three sealed layers | One hop seal |
| 2 | Five fragmenters, three reassemblers | One |
| 3 | A cache with a store read behind it, awaited in the loop; four or five sequence counters per link | A held view; one sequence per flow |
| 4 | Epoch retention written three times; attribution checked at several depths | Once |
| 5 | Three age checks in, four out; two overflow rules | One deadline; one rule per delivery kind |
| out | Three pacers in series; four wire-cost formulas; about seven stages on a replication send | One pacer, one cost function |

### 9.4 The signed object, and what the transport owes it

The row is the Constitution's signed statement in its current form: `ceg-row/2`, a
`COSE_Sign1` over deterministically encoded CBOR, with the composite ML-DSA-65 and Ed25519
signature (`draft-moore-scitt-ciris-ceg`, frozen at -04; the list for -05 is the Constitution's
worklist item D-01 and changes no field the transport reads).

What follows for the transport:

1. **A row is carried as the bytes its signer produced.** The draft's rule is that a verifier
   checks the bytes it received, never a re-encoding. The transport never decodes and
   re-encodes a row, and never wraps a row in a second signature. Its framing is outside the
   signed bytes.
2. **A row is heavy by construction.** The composite signature alone is 3,373 bytes and a key
   is 1,984. So a row is never a per-packet thing: a media or event unit refers to rows by
   handle, and is authenticated by a short-lived key that a row binds.
3. **A row's names are the transport's keys.** The statement id and the row id are what
   replication asks for, what a receipt names and what a verification answer is cached under.
   The transport invents no identifier of its own for a row.
   One caution from CIRISVerify (v23.8.0): the unprotected header is not part of either id, so
   two statements that differ only there share one id. A transport that de-duplicates by id
   must decide what it does with the second, and must never rewrite a header in passing.
4. **Erasable members and disclosures travel beside the statement,** outside the signed bytes,
   as the draft states. The frame has a place for them.
5. **What the transport itself signs for others is a row of a registered family** (an
   observation, a reachability claim), not a format of its own. What it signs only for the
   hop or the call (a stamp, a report, a chunk) is not a row and stays small.
6. **Refusals use the draft's reason and token rules,** so a transport refusal and an admission
   refusal read alike.

**Where edge stands.** Edge reads no `ceg-row/2` today: it has no CBOR or COSE path, it pins
CIRISVerify v22.2.4 (the reader of the current form shipped in v23) and persist v61.4.4 (its
adoption of the current form is v62). Edge's typed messages still ride a signed JSON envelope,
which is the earlier form the draft calls retired. Replication frames are not signed by edge
and carry rows as given, which is the right shape. So: nothing built for 46 may deepen the
JSON envelope; the envelope's replacement is designed against `ceg-row/2` and lands with the
persist and verify adoption; and the transport rules already on the Constitution's worklist
(D-02 the stamp, D-03 removal stops a publisher's chunks, D-04 public viewers, D-05 the link
path) are written with the wire shapes this plan fixes.

### 9.5 What the prior art changes (2026-11-29)

From `docs/research/TRANSPORT_CORE_PRIOR_ART_2026-11-29.md`. Its sources were read as
abstracts, documentation and summaries, not full texts; each claim is tagged there, and what
could not be verified is listed at its end. Treated as direction, to be confirmed as each is
adopted.

1. **Use the interface the field settled on, not a new one.** Sans-I/O QUIC, WebRTC and TCP/IP
   cores converged on four calls: `handle_*(now, input)`, `poll_transmit(buf)` into a buffer
   the caller owns, `poll_timeout() -> Option<Instant>`, and `handle_timeout(now)`. Section 8.2's
   `step` is written in that form. Two rules come with it: after every input the shell drains
   the outputs until the core answers with a timeout; and randomness is seeded from the event
   log, or a replay diverges.
2. **Trace validation works when the spec has one action per logged event** and all
   nondeterminism sits in the environment. That is the shape of section 8.3. Added: every
   invariant is paired with a reachability property ("this state is sometimes reached"), so an
   invariant cannot hold because nothing happened; and the kernel's inputs are logged, so the
   spec recomputes a verdict and never reads the answer from the log.
3. **The lineage of section 9 is application-level framing, not fused layers.** Fusing layers
   into one loop was tried and bought little. What worked is parsing once into metadata that
   later stages trust by type. The stages stay separate; the result is shared.
4. **One controller and one scheduler per path, the deadline checked once, at dequeue.** Any
   other limiter becomes an input to that scheduler, not a second queue. Declaring needs per
   message has standards precedent (the IETF's transport services architecture).
5. **Kernel answers reach the hot path as tables, not as a cache filled on demand.** A table
   per scope, built ahead and swapped whole, with a version on every verdict. A cache filled
   by lookups can be churned by whoever chooses the lookups. A revocation must be able to stop
   what is already in flight, which is `StandingChanged` reaching every stage that holds a
   bound unit.
6. **A handle on the wire names an immutable signed record, and is retired explicitly.**
   Compression contexts that both ends infer drift apart; a handle bound by a row does not.
7. **Deny-only testimony is necessary and not sufficient.** A report that can only lower still
   lets a false report exclude an honest peer. Added to `Feedback` and `Tree`: a denial counts
   only across several distinct owners, each reporter is capped, and the environment includes
   a reporter that files false denials.

**Where the search found no precedent.** An unordered grow-only set deciding admission to a
media transport; signed testimony from the fast tier written back into that set; a step spec
for every transport mechanism with the code checked against it; one hot path for media, events
and replication over an overlay mesh; handles that name rows of a convergent set. These are
the parts to test hardest, since nobody else's experience covers them.

**The strongest objections, each with what answers it here.**

| Objection | Answer, or its absence |
|---|---|
| A spec for every mechanism may cost more than it returns | One spec per core over local events, the shape that has worked; the cost is real and is watched per primitive |
| "Packets are packets" becoming fused layers buys nothing | The stages stay separate (9.5 item 3); only results are shared |
| Fast-path verdicts go stale and can be churned | Versioned tables swapped whole; a revocation stops what is in flight (9.5 item 5) |
| Order-free convergent authority is hard to get right | The kernel's proofs and its any-order runs; it is the kernel's risk, and the fast tier inherits it |
| Simulation and trace checks cover the core, not the shell | Not answered by this plan. The shell keeps its mesh witnesses and field runs, and stays thin |

## 10. Risks named now

- **Generalising too early.** A primitive is admitted to the final list only if at least two
  kinds of traffic use it in a model that passes.
- **Two homes.** The pacer and the estimate straddle leviculum and edge today, and that seam
  produced the 45.3 failures. Question 6 of the review is the one that prevents a repeat.
- **Model and code drifting.** Each rule in code cites its spec and property; each witness
  mirrors a property and its as-built counterexample; a field failure goes to the model first.
- **The model's numbers.** The simulation was 2 to 7 times optimistic until it was calibrated
  to the field. Level 2 numbers are ceilings until the server's matrix confirms them.
