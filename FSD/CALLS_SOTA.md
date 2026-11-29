# Real-time transport at the state of the art (worked out on calls)

**Status:** design, locked for modelling 2026-11-29. Nothing here is built until the model rows in
section 11 pass and the items marked *needs a ruling* are ruled.
**Target release:** 45.4 (45.3.2 carries the prerequisites in section 3).
**Owner of the bar:** the steward. **Field gate:** the server's `av_mesh` matrix.

## 1. The goal

A call on member relays, with no media server, that behaves like a good WebRTC call through an
SFU: you can always be heard, the picture keeps moving, and the call recovers within seconds
when a link changes. The targets below are the steward's, set against GCC / transport-cc
behaviour and measured with the RFC 8867 (RMCAT) evaluation shapes.

| | Target |
|---|---|
| **A1** | Audio (20 ms frames): every listener hears at least 0.99 of each publisher within 400 ms end to end, in every cell (4 and 6 members; uncapped, 300 kbit/s and 250 kbit/s on one publisher's uplink). |
| **A2** | Audio p95 end to end at most 400 ms in steady state; no gap over 500 ms. |
| **A3** | With 5 % random loss on one link: at least 0.98 of audio within 400 ms. |
| **A4** | Audio costs at most 64 kbit/s per copy on the wire at 40 ms framing, every chunk signed. (Restated 2026-11-29 from 20 ms: see section 4.4.) |
| **V1** | Under a cap, video adapts at the source (layer, resolution or frame rate). No freeze over 2 s; what arrives is within 800 ms. |
| **V2** | A keyframe request is answered within 1 s. |
| **V3** | After a cap lifts, full quality again within 5 s. |
| **C1** | Congestion is detected and acted on within 1 s. |
| **C2** | No member reads another member's congestion as its own. |
| **C3** | A constrained member uploads about one copy of its own media plus control. It relays nothing. |
| **C4** | Ring, decline and call control never wait behind media. |
| **Scale** | A room of at least 6, everyone publishing video, meets V1 to V3 on 2 Mbit/s uplinks. A slow receiver never costs the sender its link. |

### 1.1 Calls are the hard case, not the scope

Steward, 2026-11-29: audio and video are the crux this design is worked out on, and every part
of it must apply to everything edge carries. Nothing below may be built as a call-only
mechanism. The same estimate, pacer, tree, envelope and feedback serve three kinds of traffic,
told apart by what each needs, not by what it is:

| Kind | Examples | Needs | What "late" means |
|---|---|---|---|
| **Live media** | Call audio and video, screen share, a live stream | A deadline per unit; loss is tolerable, lateness is not; the rate can adapt at the source | Dropped at its deadline |
| **Real-time events** | Game state, input, remote control, presence, cursors, sensor readings | Small, frequent, a deadline of tens of milliseconds; some must all arrive in order (commands), some only the newest matters (state) | Superseded by the next, or delivered late but in order, by its declared kind |
| **Blobs and records** | Files, chat, replication, kept recordings | Every byte arrives; no deadline, but a fair share and a fast finish when the path is free | Never dropped; it waits |

So each flow declares four things, and the machinery reads only these:

1. **Deadline**: none, or milliseconds from send.
2. **Delivery**: all in order, all in any order, or newest wins.
3. **Adaptivity**: fixed rate, adapts to a target, or elastic (takes what is free).
4. **Fan-out**: one recipient, or a group (which is what the tree is for).

What that means for each section:

- **Estimate (6).** One per member's uplink, shared by every flow on it, calls or not. A file
  transfer and a call on the same uplink are governed by the same estimate; the transfer is the
  elastic flow that yields.
- **Pacer (6.2).** Orders by deadline and delivery kind, not by "audio" and "video": control,
  then deadline flows by their deadline, then elastic flows, each elastic flow with its floor.
  The stale drop is the deadline; a flow with none is never dropped.
- **Telling the source (6.3).** `TargetBitrate` is the general signal for any adaptive flow: a
  game lowers its tick rate, a screen share its frame rate, a file transfer its window.
- **Tree (5).** Any group flow is distributed over the capacity-first tree: a live stream, a
  game's state to its players, and a blob to the members who want it (the swarm is the same
  problem with no deadline). A constrained member uploads one copy of whatever it originates.
- **Packet (4).** Context comes from the signed record for every kind of content: a blob
  chunk's context is its descriptor, an event stream's is its binding. The lean header and the
  seal stack are one design, not a media format.
- **Feedback (6.1).** Any receiver of any flow reports arrival timing to its sender; the
  lower-only rule is the same.
- **Loss protection (7).** Chosen by delivery kind: redundancy or a fast resend for deadline
  flows, the existing reliable transfer for the rest.

The targets in the table above are stated for calls because that is where they are hardest.
The equivalents for the other kinds are in section 1.2 and are gated the same way.

### 1.2 Targets for the other kinds

| | Target |
|---|---|
| **E1** | Real-time events (64 to 256 B, 20 to 60 a second): 0.99 within 100 ms end to end on an uncapped path of up to two relay hops; under a cap, within 150 ms from 1 s after the step. |
| **E2** | An in-order event flow never reorders and never silently loses; a newest-wins flow never delivers an older state after a newer one. |
| **E3** | Event overhead at most 48 B a message beyond its payload. |
| **B1** | A blob transfer alone on a path uses at least 0.9 of what the path carries, within 5 s of starting. |
| **B2** | A blob transfer beside a call or an event flow on the same uplink never costs them A1, A2 or E1; it takes what is left and at least its floor. |
| **B3** | A blob to a group of N costs its origin about one upload, not N. |
| **B4** | When a cap lifts or a call ends, a waiting transfer reaches 0.9 of the path within 5 s. |

These numbers are the lead's first proposal, to be corrected by the prior-art search and the
model, and ruled by the steward.

A1 and A2 hold from 1 s after a capacity step. The first second is measured and reported, not
gated (ruled 2026-11-29): the queue that fills is the operating system's, past edge, and edge
cannot reorder what is already in it.

## 2. Where 45.3.1 stands (measured)

Server `av_mesh` matrix, Docker, a netem cap on one publisher's uplink, 30 Hz video of 600 B
frames (about 360 kbit/s a copy on the wire), no separate audio stream.

| Cell | On time while capped | After the lift |
|---|---|---|
| 4 members, 300 kbit/s | 0.46 | 1.000 |
| 6 members, 300 kbit/s | 0.22 | 0.998 |
| 4 members, 250 kbit/s | 0.17 | 0.994 |
| 6 members, 250 kbit/s | 0.09 | 0.842 (fails) |

What arrives is on time. What is missing is everything this document changes:

1. **The tree is a star until it breaks.** Live calls prefer the publisher itself
   (`direct_first`). A publisher fans out to every listener its probe allows and is found to be
   constrained only by flooding its uplink, stalling and shedding to one child. Listeners move
   to relays, then come back when the cap lifts, and the next stall repeats it.
2. **The sender learns late.** Media rides datagrams, which prove nothing. The only timed
   signal is the proof of a control message sent once a second, so a cap is noticed 0.5 to
   1.45 s after it lands, by which time several copies are queued (6 to 15 s of queue).
3. **About half a capped uplink carries something else.** Relayed streams of other members,
   call control, and identity-plane rows classed first because their family was not named.
4. **The transport's pacer reads as the uplink.** Time in leviculum's own queue is counted as
   uplink backlog, and the pacer's refusals are counted as the uplink's, so a budget cut during
   a cap never lifts (6 members at 250 kbit/s).
5. **Video cannot adapt.** Edge drops whole frames; the encoder is never told a rate.
6. **A packet is mostly envelope.** A 20 ms audio frame is about 355 B on the wire for 60 to
   80 B of sound: 142 kbit/s a copy.
7. **A slow receiver kills the sender's link.** One directory read on the receive loop, during
   slow storage, stalled the loop for up to 2 s; the transport stopped proving the sender's
   control messages and the sender's leg died (the iOS QA failure).

## 3. Prerequisites, shipping as 45.3.2

Already designed and in build; listed so the 45.4 model can assume them.

- The receive path never waits on a store read or a contended lock (item 7 above); a first
  frame is held, not dropped, while its link is being attributed; no duplicate dial.
- A member whose own uplink is constrained sheds all relay work (C3).
- A timed message is kept outstanding on two legs while fanning out, so a cap is noticed within
  about 0.5 s (C1).
- The uplink backlog is aged from the hand-off to the wire, not from the hand-off to the
  transport; the transport's pacer is paced at twice the budget plus the unbudgeted load, and
  not at all while the backlog reads clear; pacer refusals do not feed the capacity verdict.
- A direct child reports what it received of its parent's own stream every 250 ms. The report
  may only lower the parent's rate (section 6.4).
- Row families named: roster, quarantine, key-boundary, revocation, takedown, delegation and
  call rows first; co-signatures, receipts, directory and ledger rows bulk (ruled).

## 4. The packet

### 4.1 Today (measured on the bench, to be re-measured per layer before build)

| Layer | Bytes | Purpose |
|---|---|---|
| Chunk header | 52 | Stream id (32), epoch (8), sequence (8), codec and layer (4) |
| Source timestamp and publisher signature | 72 | Only the publisher can have made it; a relay checks it without the room key |
| End-to-end seal tag | 16 | Only members read it |
| Hop seal tag | 16 | The older per-hop layer |
| E1 link seal | 25 | Post-quantum, on every frame of every link |
| Reticulum link token | about 53 | The transport's own classical encryption, under E1 |
| Reticulum header and framing | about 24 | Routing |
| **Total** | **about 258** | plus padding |

### 4.2 The design

**The principle (steward, 2026-11-29): context comes from the signed record, not from each
packet.** A stream's context (its room, its publisher, its epoch, its chunk key, its codec) is
stated once, in the publisher's signed stream binding, and both ends of a link hold it. A chunk
is content: it needs only enough to say which stream it belongs to on this link and where it
sits in the stream. Today's chunk repeats the context in every packet (the 32-byte stream id,
the full epoch) and carries a full signature of its own; that is what makes it heavy.

| | Change | Saves | Security effect |
|---|---|---|---|
| **P1** | A two-byte stream handle agreed per link in the stream hello, a one-byte epoch tag and a four-byte sequence in place of the 52-byte header. The signature and the seals still cover the full values, which both ends hold. | about 42 B | None. A wire change, capability-gated. |
| **P2** | Call media on a link that carries E1 skips the transport's own token. | about 53 B | None against the stated adversary: the token is classical and sits wholly under E1. Needs a leviculum change (a sealed-datagram context). |
| **P3** | The older hop seal is folded into E1: one per-hop seal, not two. | about 16 B | None. The constitution session has already called this the one text-consistent reduction. |
| **P4** | *Needs a ruling.* The publisher signs an anchor every 100 ms. Each packet between anchors carries a 16-byte link in a hash chain to the next packet, and the anchor's signature covers the head of its chain. | about 56 B | Real. See 4.3. |

P1 to P3 bring a 20 ms audio packet to about 205 to 225 B, 83 to 91 kbit/s. All four bring it to
about 150 to 170 B, 60 to 68 kbit/s, which is A4.

### 4.3 P4, stated plainly

Today every chunk carries its publisher's signature, so a relay verifies each chunk alone and
forwards nothing it cannot verify. Under P4:

- The publisher holds each packet one frame interval (20 ms) so it can include the hash of the
  next one. That is 20 ms of added latency on audio.
- A receiver or relay verifies a packet against the chain once it holds the anchor that covers
  it. With the anchor sent first in each 100 ms span, verification is immediate for packets
  that arrive in order after their anchor.
- A lost packet breaks the chain for the packets after it in that span. They are unverifiable
  and are dropped. At 5 % loss and five packets a span, that turns 5 % loss into about 10 %
  unless the chain is made robust (each packet carrying two links, 32 B, which costs most of
  the saving), or the span is two packets.
- A relay may never forward an unverified packet; this rule does not change.
- Alternative that keeps per-chunk verification: a shorter signature scheme. None fits: Ed25519
  is the smallest standard signature at this security level.

The model decides the span and the chain shape against A3 and A4 together. If no shape meets
both, A4 is met with P1 to P3 at 40 ms framing or is restated; that goes back to the steward.

### 4.4 Outcome: P4 is dropped and audio is framed at 40 ms

The model's arithmetic (S5) and the Constitution's reading (2026-11-29) settle it.

- **No chain meets A3.** Signing every k-th chunk and chaining the rest delivers 0.76 to 0.93
  at 5 % loss, and at most 0.973 with a redundant copy: losing the signed packet loses its
  span. P4 is dropped. CC 5.3.3.5 stands as written: every chunk carries its signature and a
  relay verifies every chunk.
- **At 20 ms nothing fits.** With P1 to P3, overhead before authentication is 75 B and A4
  allowed 160 B; redundancy that meets A3 leaves 5 to 25 B for a 64 B signature.
- **At 40 ms it fits, more narrowly than first stated.** The first figure (264 B, 16 kbit/s
  voice, 52.8 kbit/s) was the whole packet and assumed P1's 7 B header. Under the 52 B header
  the Constitution fixes, that shape is 260 B of plaintext and does not fit the 244 B budget.
  What fits (model S5.5, arithmetic): **12 kbit/s voice with a half-rate copy inside the
  chunk, 230 B of plaintext, 55.8 kbit/s with P2 and P3, delivery 0.9975 at 5 % independent
  loss.** Without P2 and P3 it is 69.6 kbit/s, so A4 at 40 ms needs them. A redundant copy
  sent as its own chunk pays the header and trailer again and meets A4 nowhere. Under bursty
  loss (mean burst 3) one copy gives 0.967; only deep redundancy (DRED, 16 kbit/s, exactly
  244 B, an assumed 24 B per chunk) reaches 0.98. At 20 ms A4 fails in every shape; at 30 ms
  it misses by about 4 kbit/s; at 60 ms there is no room for redundancy.
- **P1 needs a text change, and the Constitution has given the shape it would write**
  (2026-11-29; derived, not yet text). The header is fixed as bytes on the wire today
  ("a wire shorter than 52 bytes is refused as malformed"; "length does not select a
  layout"). P1 becomes a **link encoding**, not a new chunk:
  - The chunk stays one object with its 52 B header (a live chunk is stored as it was, and a
    stored chunk can be served into a call).
  - On a link whose two ends hold the stream's signed binding, a chunk MAY travel as a handle
    plus the fields the binding does not fix. The receiving end rebuilds the identical 52 B
    header before any check; the seal, the trailer check, storage and onward relay all read
    the rebuilt chunk byte for byte.
  - The handle is link-local and fixed by a signed record both ends hold, never by an unsigned
    control frame. A handle that does not resolve is refused, never guessed.
  - `chunk_seq` must be recoverable exactly (the inner nonce derives from it). A truncated
    counter needs a stated rule that rebuilds it without ambiguity across loss and reordering.
  - What the trailer signature covers does not change.
  - It is per link, never per stream: a relay forwarding onto a link without the handle sends
    the full header.

  Owed to the Constitution from the model before it writes the text: the rebuild rule for
  `chunk_seq`, where the handle is fixed (a member of the binding or a row beside it), and
  the refusal names. Until then the header is 52 B on the wire.
- **The Constitution:** frame duration is the transport's choice. 5.3.3 fixes the header, one
  chunk per link payload, the 72 B trailer on every chunk and the plaintext budget (the
  link's channel limit less 156 B: 244 B at an MTU of 500). It fixes no media time per chunk,
  no overhead ratio and no delay bound, and it will not add one. A different authentication
  for audio is not open.
- **Two conditions from the text.** The redundant copy is either inside the chunk's plaintext
  (codec-level, which the text does not see) or a chunk of its own with its own `chunk_seq`
  and trailer; never a second chunk under a used `chunk_seq`, since the inner nonce derives
  from it (CC 5.3.3.7). And the frame's plaintext stays within 244 B at the base MTU: the
  264 B figure is to be confirmed as the whole packet, not the plaintext.

Still open: the audio staleness bound (400 ms in A1 to A3) is one of the rulings owed. At 40 ms
with one copy the one-way delay is about 130 ms over one hop and 180 ms over two, so a bound
near the conversational 150 ms would favour 20 to 30 ms framing and move the cost to A4.

## 5. The tree

### 5.1 Capacity first

Every member carries an **uplink estimate** (section 6). The tree is built from estimates, not
from stalls.

- **Fan-out.** A publisher sends its own stream to `floor((estimate - audio - control - relay
  commitments) / copy rate)` children, and to at least one. A member whose estimate is unknown
  starts at one.
- **Hysteresis.** A member that has read constrained keeps its fan-out until its estimate has
  held above the next step for a dwell. There is no "come back to direct" on a cap lifting
  alone.
- **Relay duty** goes to the members with the most spare uplink. A constrained member takes
  none (C3) and offers none.
- **Choosing a parent.** A listener scores candidates by spare capacity and latency. Being the
  publisher earns nothing by itself. `direct_first` is retired.
- **What an offer carries.** Spare capacity in copies of this stream, the offerer's depth and
  upstream latency (as now), and its estimate's age. The model says whether a greedy choice on
  these comes near the room-wide optimum: every stream delivered to every member, the worst
  member's uplink use least, depth at most 3.
- **Layers.** A relay forwards to each child only the layers that child asked for
  (`CAP_LAYER_REQUEST`, on by default once the constitution's carriage sentence is corrected).
  A constrained downlink takes the base layer and audio.
- **A warm standby** per listener, audio only, as now.

### 5.2 What stays

Offer-as-life on the publisher's signed word (the backlog stamp and the verified stale chunk),
the 800 ms stale rules, the membership gates, the over-commit shed keeping the relay the movers
chose, and the one address rule for direct links.

## 6. Congestion control

### 6.1 The estimate

One estimate per member for its uplink, kept at all times, not only once congested.

- **Receiver feedback.** A direct child returns, every 50 to 100 ms, the arrival timing of the
  packets it received of its parent's own stream (sequence ranges and arrival deltas), plus
  bytes received. This is the report of section 3 widened from a rate to timing. *Needs a
  ruling* only if it is used for more than lowering (6.4).
- **The delay gradient.** The sender fits a trend to the difference between send spacing and
  arrival spacing. A rising trend means a queue is building; the estimate is cut to just under
  the delivered rate. A flat trend lets it probe upward.
- **Probing.** Multiplicative while far from the last known good rate, additive near it; a
  short burst of padding-free probing using real media (never invented traffic).
- **The sender's own reading** (the wire-aged send clock on timed messages) stays, as the bound
  no report can raise the estimate above.

### 6.2 The pacer

Always on, at the estimate. Order: call control and proofs, link setup, audio, video base
layer, video enhancement layers, announces, bulk. Bulk keeps its floor. Media older than its
bound is dropped at the head of the queue: 400 ms for audio (*needs a ruling*: the text's
budget is 800 ms for all live media), 800 ms for video.

### 6.3 Telling the encoder

`CallEvent::TargetBitrate { stream, bps }` on the publishing node, for its own video stream:
the estimate less audio, control and relay commitments, divided over the copies it sends. Sent
when it moves by 10 % or more, at most four times a second. Audio is never targeted.
`CallEvent::KeyframeWanted` is unchanged.

### 6.4 The limit of a report

A child's report is the child's own word. The rule as ruled: it goes to the direct parent only,
is never forwarded, names the parent's own stream only, and the parent believes no more than it
sent. It may lower the estimate below what the sender's own reading allows and never raise it
above. The limit, stated: a lying child can hold its parent's queue at the sender's own cut
threshold (200 ms) and no worse; an under-reporting child throttles only its own parent, down
to the floor.

## 7. Audio

- First after control in the pacer, and never held behind video or relay.
- **Loss protection** (A3), one of, chosen by the model against A4: each audio chunk sent twice
  a few milliseconds apart on the same leg; a second leg for audio through the warm standby;
  or a negative acknowledgement and resend when the round trip is under 150 ms.
- Its own stale bound (6.2).
- 40 ms framing is the default (section 4.4). 60 ms is not the answer to A4.

## 8. The receive path

The receive loop does no storage reads and takes no contended lock per frame. Each stage has a
bounded queue and counts what it sheds. New gauges: the loop's longest turn, frames shed by
stage and reason, the transport's own drop and shed counts.

## 9. Wire and API changes

| Change | Kind | Gate |
|---|---|---|
| Compact chunk header (P1) | Chunk framing | Capability bit, per link |
| Sealed datagram without the transport token (P2) | leviculum, new context | Fork tag; capability in the transit hello |
| One hop seal (P3) | Link seal | With P2 |
| Signature anchors and chain (P4) | Chunk trailer | Capability bit; *needs a ruling* |
| Receive report, then timing feedback | C3 frame | `CAP_RX_REPORT` |
| Offer carries spare copies and estimate age | C3 offer | Capability bit; old peers read the old fields |
| `TargetBitrate` event | Host API, additive | None |
| Audio stale bound 400 ms | Constant | *Needs a ruling* |

A peer without a bit gets the old form on that link. The mesh starts fresh at v62; this
document says only what 45.4 does on today's mesh.

## 10. What needs a ruling

1. **P4**: one signature per span with a hash chain, against the text's signature on every
   chunk.
2. **Audio's stale bound** at 400 ms, against 800 ms for all live media.
3. **Timing feedback** as the estimator's main input, within the lower-only limit of 6.4, or
   beyond it.
4. **`CAP_LAYER_REQUEST` on by default.**
5. **P2**: call media under E1 alone on a link, without the transport's own token.

## 11. Model rows (to pass before build)

One calibrated simulation of a room, reproducing section 2 within 0.1, plus TLC for the
invariants. Rows:

| Row | Question | Passes when |
|---|---|---|
| **S1 TREE** | Star-then-shed against capacity-first against capacity-first with a standby, on the field cells and the RMCAT step shapes | The onset flood is gone; C3 holds; no parentless listener; at most 2 parent changes a listener across a cap and its lift |
| **S2 ESTIMATE** | Timing feedback against the 250 ms rate report against the sender's reading alone | C1 within 1 s on a step down; V3 within 5 s on a step up; no oscillation over 20 % in steady state |
| **S3 AUDIO** | A1 and A2 at 250 kbit/s with 6 members, at the packet sizes of 4.2 with and without P4 | A1 and A2 from 1 s after a step |
| **S4 LOSS** | The three protections of section 7, with and without P4's chain | A3, with the cost against A4 stated |
| **S5 ENVELOPE** | Bytes per packet per layer for each combination of P1 to P4; P4's span and chain shape | A4, and A3 still met |
| **S6 SCALE** | 6 members all publishing video on 2 Mbit/s uplinks: per-member upload, per-stream target rate | V1 to V3 |
| **S7 LIAR** | One lying child under the 6.4 rule, with timing feedback | The stated limit holds |
| **S8 SLOW RECEIVER** | A receiver whose loop stalls 2 s every 3 s | The sender's leg lives; audio continues |
| **S9 CLASSES** | One uplink carrying a call, an event flow and a blob transfer at once, through the same estimate and pacer | A1, A2, E1 and B2 together; B1 and B4 when the others stop |
| **S10 EVENTS** | In-order and newest-wins event flows over two relay hops, with loss and a cap step | E1 and E2; E3 from the packet of section 4 |
| **S11 GROUP BLOB** | A blob to N members over the capacity-first tree against the swarm as built | B3; every member completes; a constrained origin uploads about one copy |
| **T1 to T4 (TLC)** | Control never behind media; delivered age within bound; bulk served; no lift under a held cap; no relay duty on a constrained member | No counterexample at the stated bounds |

Each row reports the nearest achievable number where a target cannot be met, and compares with
published GCC results on the same RMCAT shape where one exists.

## 12. Gates

1. The model rows above.
2. Edge's own witnesses for every rule, each shown failing before its fix.
3. The server's `av_mesh` matrix, split into audio and video streams with a rate-following
   publisher, on the RMCAT shapes: every target in section 1 per cell, plus the slow-receiver
   case and a six-way video room.
4. The constitution's text for every item in section 10, before the tag.

## 13. Sequence

45.3.2 (section 3) to the current matrix. Then the model rows. Then 45.4 in this order: the
receive path and estimate (S2, S8), the pacer and `TargetBitrate`, the tree (S1), audio
protection (S4), the envelope (P1 to P3, then P4 if ruled), scale (S6).

## 14. Not in this document

Public live-stream viewers, the call row's alert mode, the publisher's restatement after a
backward clock step, and a kernel-queue reading on TCP interfaces. Each has its own note in the
release notes' known items.
