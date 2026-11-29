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

1. The prior-art search (in hand) and the inventory of today's mechanisms (in hand).
2. Level 0 in dependency order. The specs for the pieces shipping first in 45.3.2 (`Receive`,
   `Estimate`, `Pacer`, `Liveness`'s stamp counting, `Tree`'s relay shed, `LinkPath`'s dial
   race, `Feedback`'s report) are written first, in their general form, not as call patches.
3. Level 1, then Level 2.
4. The architecture review (section 6).
5. Code, primitive by primitive, in dependency order, each replacing what the inventory lists
   against it.

## 5. What exists today (to be filled from the inventory)

An inventory of every estimator, pacer, limiter, recovery scheme, feedback path, fan-out
scheme, liveness check, envelope and deadline in edge and in leviculum is being taken. This
section will hold, per primitive: the mechanisms that implement it today, on which traffic,
with which constants, and which of them overlap. Known before the inventory:

| Primitive | Implemented today by (at least) |
|---|---|
| P-EST | The egress budget; the send clock and uplink backlog; the path meter and egress meter; the admission ceiling and probe; leviculum's link statistics; link shaping's rate; the swarm's own rates |
| P-PACE | leviculum's egress scheduler; leviculum's Channel pacing; the egress budget's buckets and bulk floor; the link shaper; the durable outbound queue; the offer pacing in the call |
| P-LOSS | Channel retransmission; Resource transfer; frame fragmentation and the reorder window; fountain coding for media; fountain coding for blobs; anti-entropy |
| P-FEED | Channel proofs; offers; backlog stamps; the receive report (drafted); replication acknowledgements; custody acknowledgements; delivery receipts |
| P-TREE | The call's tree (selector, admission, receiver moves); the blob swarm's holders; replication's peer sets; the onion layer deal |
| P-LIVE | The link stall guard; the tree's peer health and offer-as-life; `peer_reach`; no-route backoff |
| P-SEAL | The end-to-end chunk seal; the hop seal; the E1 link seal; the transport's link token |
| P-CTX | Stream ids and bindings; blob descriptors; scope addressing |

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

## 7. Risks named now

- **Generalising too early.** A primitive is admitted to the final list only if at least two
  kinds of traffic use it in a model that passes.
- **Two homes.** The pacer and the estimate straddle leviculum and edge today, and that seam
  produced the 45.3 failures. Question 6 of the review is the one that prevents a repeat.
- **Model and code drifting.** Each rule in code cites its spec and property; each witness
  mirrors a property and its as-built counterexample; a field failure goes to the model first.
- **The model's numbers.** The simulation was 2 to 7 times optimistic until it was calibrated
  to the field. Level 2 numbers are ceilings until the server's matrix confirms them.
