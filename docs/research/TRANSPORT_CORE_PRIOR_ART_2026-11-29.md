# Prior art for pure transport cores: what to copy, what failed

## How to read this

Every claim carries a tag:

- [P] primary source read directly (docs, spec, RFC page).
- [Pa] primary source, abstract or summary only.
- [S] secondhand (blog, review, forum, fork docs).
- [M] from memory. Not checked in this session.

No paper was read in full text. Pages were read through search excerpts. A [P] tag means the excerpt was the normative text itself. Treat every [M] as needing a check before it is cited outside this team. The "Could not verify" section at the end lists the weakest points.

Design labels used below:

- **A** = two tiers (slow pure fold over signed rows; fast pure `step` cores; bridge of verdicts in and testimony out).
- **B** = spec shape equals code shape (TLA+ Step operator, separate environment, trace conformance, replay).
- **C** = packets are packets (one hot path, each layer does its own work once, one seal per boundary, context by handle).

---

## Topic 1. Sans-I/O protocol cores

### (a) Closest precedents and what they converged on

| Project | Input | Output | Time | Timers | Backpressure and buffers |
|---|---|---|---|---|---|
| h11 (Python HTTP/1.1) [M] | `receive_data(bytes)` | `next_event()` returns an event, `NEED_DATA` or `PAUSED`; `send(event)` returns bytes | none | none; caller owns them | `PAUSED` state stops output until the caller acts |
| h2 (Python HTTP/2) [M] | `receive_data(bytes)` returns events | `data_to_send()` returns bytes | none | none; caller owns them | flow-control windows exposed as calls |
| quinn-proto (QUIC, Rust) [P] | `Endpoint::handle(now, remote, local_ip, ecn, data, buf)`; `Connection::handle_event(ev)` | `poll_transmit(now, max_datagrams, &mut buf) -> Option<Transmit>`; `poll_endpoint_events()`; `poll() -> Option<Event>` | passed in as `now` | `poll_timeout() -> Option<Instant>`; `handle_timeout(now)` | caller-owned buffer; stream write returns `Blocked` |
| str0m (WebRTC, Rust) [Pa] | `handle_input(Input::Receive(now, d) / Input::Timeout(now))` | `poll_output() -> Output::{Transmit, Event, Timeout(Instant)}` | passed in | `Output::Timeout` is the next wake | drain rule (below) |
| webrtc-rs `rtc` (Rust) [Pa] | `handle_read`, `handle_timeout` | `poll_write`, `poll_timeout` | passed in | quinn style | quinn style |
| smoltcp (TCP/IP, Rust) [M] | `Interface::poll(timestamp, device, sockets)` | device `TxToken::consume(|buf| ..)` | passed in | `poll_delay(timestamp, sockets) -> Option<Duration>` | caller-provided socket storage; zero-copy Rx/Tx tokens |
| Firezone relay and client (Rust) [Pa] | events in | a `Transmit` type out | passed in | wake deadline | "pure, synchronous state machines" |

What they all converged on:

1. Four verbs: put an event in, poll for transmits, poll for app events, ask for the next wake time.
2. Time is always an argument. The core never reads a clock.
3. A timer is not a callback. It is "the earliest Instant I next want to be woken", recomputed after every input. Extra wake calls are safe no-ops (quinn says so in its docs) [P].
4. Output is drained by polling, not returned as a list. This lets the caller hand in buffers and avoid an allocation per packet.
5. Cores talk to each other through typed events, never shared state. quinn's endpoint and connection exchange `EndpointEvent` and `ConnectionEvent` [P].
6. str0m adds a hard rule: after every mutation, drain `poll_output` until it returns `Timeout`, before the next mutation [Pa].

### (b) What they regret or what failed

- The Python libraries took no clock. Every caller rebuilt keepalive and timeout logic, and the callers disagreed [M]. The Rust generation fixed this by passing `now` in.
- Returning a `Vec` of commands per step costs allocations on the hot path. quinn and smoltcp take caller buffers instead [P quinn, M smoltcp].
- smoltcp reshaped its socket-set API more than once [M]. Expect to change the boundary at least once.
- "Pure" is pure apart from crypto and randomness. quinn takes its RNG and crypto session as injected objects [M]. If they are not seeded or logged, replay diverges.
- With many cores, the shell has to take the minimum over many `poll_timeout` results. That becomes a hot spot unless the shell keeps a timer heap and only re-asks a core it just touched [M].
- Terminal conditions work best as events (`ConnectionLost`), not as `Err` from the step, so the shell never has to guess whether state moved [M].

### (c) What it means for the design

| Part | Verdict | One line |
|---|---|---|
| A, fast tier signature | Adapt | Keep `step(state,event)->(state',cmds)` in the spec, but implement it as quinn's verbs with a caller-owned output sink. |
| A, timers | Adopt | One `poll_timeout() -> Option<Instant>` per core; the shell keeps the heap. |
| A, many cores in one process | Adopt | str0m's drain-after-mutate rule as a hard invariant. |
| A, crypto and RNG in the fast tier | Adapt | Seed the RNG from the event log; treat seal and open as deterministic functions of logged inputs. |
| B, replay | Adopt | Log exactly the inputs to the four verbs, including `now`. |
| C, buffers | Adopt | Caller-owned buffers and zero-copy tokens across the boundary (quinn, smoltcp). |

---

## Topic 2. Deterministic simulation testing and replay

### (a) Closest precedents and what they converged on

| System | What is simulated | How determinism is obtained | Notes |
|---|---|---|---|
| FoundationDB [M] | network, disk, time, whole cluster | single-threaded actor model (Flow); all I/O, time and randomness behind interfaces; one seed per run; "buggify" fault injection | simulator built before the database |
| TigerBeetle VOPR [M] | cluster, network, storage, clock faults | seeded PRNG, simulated time, static memory allocation | runs nonstop on a fleet; checks safety and liveness each tick |
| Antithesis [M] | arbitrary software | deterministic hypervisor | code itself need not be deterministic |
| Jepsen [M] | nothing; real system | none; black box, real clocks | history checkers (Knossos, Elle); no replay |
| Dropbox Nucleus [M] | filesystem, network | sync engine rewritten as a single-threaded deterministic core; CanopyCheck and Trinity random testing, seed-reproducible | the rewrite is what made testing possible |
| AWS ShardStore (SOSP 2021) [Pa] | key-value storage node | executable reference model in Rust is the spec; property tests compare model and code at every step; Shuttle for concurrency | 16 issues kept out of production [S]; checked on every commit [Pa] |
| Rust tools [M] | turmoil: simulated hosts and network for tokio; madsim: swaps tokio, time, net and rand at build time; shuttle: random concurrency schedules; loom: exhaustive memory-model permutations of small kernels | | |

What makes a core simulable, by consensus:

1. No ambient clock.
2. One injected, seeded RNG.
3. No threads inside the core.
4. All I/O as events in and commands out.
5. Bounded or caller-owned memory.
6. A total order over inputs that can be logged.

### (b) What they regret or what failed

- Simulator fidelity. The shell, kernel and real network are not simulated. Jepsen-style real-world tests still find bugs that simulation cannot [M].
- A friendly simulated network hides bugs. The simulator has to be at least as hostile as reality [M].
- The discipline has to come first. FoundationDB and Dropbox both say retrofitting is the expensive path [M].
- Concurrency bugs live in the shell, not the core. Those need loom or shuttle, not simulation of the core [M].

### (c) What it means for the design

| Part | Verdict | One line |
|---|---|---|
| A, fast tier | Adopt | Pure cores need no turmoil or madsim; drive them straight from a seeded event list. |
| A, bridge | Adopt | Log slow-tier verdicts as ordinary input events, or replay diverges at the bridge. |
| A, shell | Adopt | Use loom or shuttle for the shell's queues and channels; use turmoil for shell integration. |
| B, replay | Adopt | Every failure ships with its event log and seed. |
| B, reference model | Adapt | A ShardStore-style Rust reference model per core is a cheap partner to TLA+ and lives in the same repo. |
| All | Avoid | Do not trust a green simulator alone; keep real-network tests for the shell. |

---

## Topic 3. Spec-to-code correspondence

### (a) Closest precedents and what they converged on

| Work | Spec language | How code is tied to spec | Result |
|---|---|---|---|
| Cirstea, Kuppe, Loillier, Merz (SEFM 2024) [Pa] | TLA+ | code logs JSON events; a trace spec extends the original; each log line constrains which action fires; traces may be partial (some variables, deltas only); TLC fills in the rest | mismatches found in every system tried |
| CCF "Smart Casual Verification" (NSDI 2025) [Pa] | TLA+ | same method on a production Raft variant; traces from the existing test suite | six bugs found; runs in CI |
| etcd-raft trace validation [M] | TLA+ | trace hooks in the raft library, same method | not verified this session |
| MongoDB "eXtreme Modelling in Practice" (VLDB 2020) [Pa] | TLA+ | trace checking of the server against a Raft spec | judged impractical; test generation for Realm Sync succeeded with 100% branch coverage [Pa] |
| MongoDB conformance blog (later) [Pa] | TLA+ | revisits the method with newer tools | better results reported |
| Datadog FETCh [Pa] | TLA+ compiled to Rust monitors | one function per action in Next; check precondition then apply update; fed from production logs | also used to catch spec drift; motivating bug lived in production for about a year |
| AWS P and PObserve [Pa] | P (communicating state machines) | PObserve checks service logs against P specs in testing and production | in use at S3, DynamoDB and others |
| Modelator / Apalache MBT [M] | TLA+ | model generates abstract tests; a thin adapter drives the code per step | tooling cost was high; project later archived |
| Ivy for QUIC (SIGCOMM 2019) [M] | Ivy | spec of the environment side acts as an adversarial traffic generator against real stacks | found bugs in several QUIC stacks |
| PGo [M] | PlusCal / Modular PlusCal | spec compiled to Go; "archetypes" split protocol from environment | |
| IronFleet, Verdi, Verus [M] | Dafny, Coq, Rust | proofs that the implementation step refines the spec step; I/O in a trusted shell | high proof cost |
| Stateright [P] | Rust | the model-checked actor is the deployed actor (UDP+JSON runtime); pluggable network semantics; "always" and "sometimes" properties; linearizability checker | liveness checks marked experimental |

The spec structure that makes trace validation practical:

1. `Next` is a list of named actions, and each action matches one kind of logged event.
2. Commands the core emits are a spec variable (an output queue) that the trace can check.
3. All nondeterminism (loss, reorder, timer firing, late verdicts) lives in environment actions. Core actions are deterministic given the event.
4. Log events plus minimal state deltas. Let the checker infer hidden values.
5. One state-mapping function from code state to spec variables, written once per core and tested itself.
6. Time is a field on the event, not a free-running spec variable.

### (b) What they regret or what failed

- MongoDB 2020. Why it failed, from memory [M]: the spec was more abstract than the code (spec steps atomic, code steps not); logging a consistent state needed snapshots across nodes plus locking, which changed timing; the cost per new spec stayed high. The conclusion itself is [Pa].
- CCF could not easily collect production traces and used test traces instead [Pa].
- Modelator-style generation cost too much to keep up [M].
- Known pitfalls across all of them [M]:
  - Vacuous invariants. A property that can never be tested passes forever.
  - Environments that are too kind. If the env never reorders, a time-of-check bug is unreachable.
  - Oracle inputs. If the trace spec reads a verdict from the log instead of computing it, the check proves nothing.
  - Too much logging. Logging all state slows the hot path and shifts timing.

### (c) What it means for the design

| Part | Verdict | One line |
|---|---|---|
| B, Step + Env + properties | Adopt | This is exactly the shape the successful cases use (Kuppe, CCF, FETCh, PObserve). |
| B, one spec per core over local events | Adopt | Removes both causes of the MongoDB failure. |
| B, partial traces | Adopt | Log events and deltas, not whole state. |
| B, vacuity | Adopt | Pair every "always" with a "sometimes" (Stateright style) and run mutation tests. |
| B, slow-tier verdicts in traces | Adapt | Log the slow tier's inputs (row-set digest) in CI so the spec recomputes the verdict. |
| B, exhaustive check of real code | Adopt | Stateright on the actual `step` at small scope, next to TLA+. |
| B, production trace checking | Adapt | FETCh-style compiled monitors on sampled production logs; test traces in CI first. |
| B, global snapshots | Avoid | Never require a cross-node consistent snapshot in a trace. |

---

## Topic 4. Layering done once

### (a) Closest precedents and what they converged on

**Framing and layer structure**

| Precedent | Structure | What stuck |
|---|---|---|
| Clark and Tennenhouse 1990, ALF [M] | the application's data unit is the unit of framing, loss and recovery | won: RTP, QUIC frames, MoQ objects, SFrame frames |
| Clark and Tennenhouse 1990, ILP [M] | fuse every layer's per-byte work into one loop | mostly lost (see b) |
| x-kernel, then Scout "paths" [M] | protocols as objects; zero-copy header push and pop; later, the chain of layers per flow is computed once and reused | precomputed per-flow path |
| Click modular router [M] | elements with push and pull ports; every queue is an explicit element | explicit, few queues |
| VPP / FD.io [M] | graph nodes process vectors of up to 256 packets; per-packet metadata carries parsed offsets and results | no later node re-parses |
| "Parse, don't validate" and typestate [M] | a check returns a new type only the checker can build | a later layer cannot skip or redo a check |
| Zero-copy parsers [M] | smoltcp `wire::*Packet<&[u8]>`, etherparse slices, zerocopy `Ref<B,T>` | typed views over bytes, no copy |

**Where each protocol seals**

| Protocol | Hop seal | End-to-end seal | Rule it follows |
|---|---|---|---|
| QUIC, RFC 9001 [M] | one packet-protection layer; TLS record layer not used; header protection is a cheap mask | none | one seal per hop, unlike TLS over TCP over a VPN |
| SRTP with DTLS-SRTP, RFC 5764 [M] | SRTP seals media | none | DTLS only does key exchange; media is not sealed twice |
| SFrame, RFC 9605 [M] | the hop layer below (SRTP or QUIC) | SFrame seals each frame | two seals, two different boundaries; the relay routes without decrypting |
| MoQ Transport draft [M] | QUIC | left to SFrame-like schemes | relays see headers, not payloads |
| MLS, RFC 9420 and 9750 [M] | the transport below | epoch keys seal app messages once | delivery service orders and forwards, never decrypts |
| Noise [M] | one cipher state per session | | nesting Noise inside Noise at the same hop is a common overlay mistake |

**Context by handle**

| Precedent | Handle on the wire | What it points to | Lifecycle |
|---|---|---|---|
| ROHC, RFC 3095 and 5795 [M] | context ID plus deltas | mutable per-flow context | breaks under loss; needs repair and feedback modes |
| QUIC connection IDs [M] | opaque CID | the connection | issued by `NEW_CONNECTION_ID` with sequence numbers; retired by `retire_prior_to` |
| 6LoWPAN IPHC, RFC 6282 [M] | context ID 0 to 15 | shared prefix context | configured out of band |
| MoQ track alias [M] | small integer | full track name, bound by a subscribe exchange | per session |
| SFrame KID and CTR [M] | key ID plus counter (varints) | a key set up out of band, for example by MLS | rotated by the key schedule |

### (b) What they regret or what failed

- ILP. Braun and Diot (1996) measured up to about 30% fewer memory accesses and no cache-miss gain over a careful layered build. Gains depended on the workload, and complexity rose [Pa]. Ahlgren and colleagues reached similar conclusions [Pa]. Hardware offloads (AES-NI, checksum offload, GSO and GRO) later removed most of the per-byte cost ILP was fusing [M].
- ROHC. Mutable shared context drifts out of sync on loss. Much of the RFC is repair machinery [M].
- Click. Hidden or extra queues broke backpressure and caused drops in the wrong place. The fix was to make queues explicit and few [M].
- x-kernel. Many fine layers were only cheap because of the zero-copy message type. Without it, per-layer overhead dominated [M].
- Overlays that nest a full secure channel inside another at the same hop pay twice for no gain [M].

### (c) What it means for the design

| Part | Verdict | One line |
|---|---|---|
| C, one hot path | Adapt | Take ALF, not ILP: remove redundant stages; do not fuse layers into one loop. |
| C, no re-parse or re-check | Adopt | VPP-style metadata plus typestate: `Unsealed<T>`, `Fresh<T>`, `Authorized<T>` built only by the stage that checks. |
| C, one seal per boundary | Adopt | Name the boundary each seal serves; two seals with the same endpoints means one goes. |
| C, context from a signed record | Adopt | SFrame KID, MoQ alias and QUIC CID all show a short handle bound to out-of-band context. |
| C, handle lifecycle | Adopt | QUIC CID sequence numbers and retirement. |
| C, mutable context | Avoid | The ROHC trap. The handle must point at an immutable, content-addressed record. |
| C, five fragmenters | Adopt | One fragmenter at the one layer that knows the path MTU, as QUIC does. |
| C, queues | Adopt | Click's lesson: every queue explicit, as few as possible. |

---

## Topic 5. One scheduler and congestion controller per path

### (a) Closest precedents and what they converged on

| Precedent | Structure | Classes handled |
|---|---|---|
| QUIC, RFC 9000 and 9002 [M] | one congestion controller per path per connection | all streams and control frames |
| QUIC DATAGRAM, RFC 9221 [M] | datagrams under the same controller; never retransmitted | unreliable media and events |
| Extensible Priorities, RFC 9218 [M] | urgency 0 to 7 plus an incremental flag; the sender's single scheduler applies it | per stream |
| libwebrtc pacer [M] | one pacer per transport, one bandwidth estimate (GCC, transport-cc); fixed class order: audio, retransmits, video, FEC, padding | all media and data on the transport |
| str0m [Pa] | pacer and bandwidth estimate inside the one core | all media on the connection |
| SCReAM, RFC 8298 [M] | one media congestion controller that schedules across streams with priorities | multiple media streams |
| BBR [M] | one model of the bottleneck; one pacing rate | everything on the flow |
| L4S [M] | separates classes by queue at the bottleneck, not by extra sender pacers | classic vs scalable traffic |
| PR-SCTP, RFC 3758; deadline-aware QUIC drafts and DTP papers [M] | deadline is an attribute of the unit; the scheduler drops expired units at dequeue | timed reliability |
| TAPS, RFC 9621, 9622, 9623 (Jan 2025) [P] | the app declares needs per connection and per message; the system picks protocol and path; async, event-driven API | all |
| TAPS message properties [M] | lifetime, priority, ordered, safely replayable, capacity profile | per message |

What they converged on:

1. One rate and window per path.
2. One scheduler that picks the next unit, using class priority, deadline and fairness as inputs.
3. A deadline checked at dequeue, so a dead unit never reaches the wire.
4. Classes are inputs to the scheduler, not separate pacers.

### (b) What they regret or what failed

- libwebrtc historically let audio skip the pacer, which made the budget leak [M].
- Several pacers or controllers on one path fight each other. Each queue hides the others' backpressure [M].
- HTTP/2's dependency-tree priorities were too complex and were dropped for RFC 9218's simpler scheme [M].
- TAPS has limited uptake. Apple's Network.framework is the main deployed implementation [M].

### (c) What it means for the design

| Part | Verdict | One line |
|---|---|---|
| C, three pacers | Adopt | One controller and one scheduler per path, as in QUIC and libwebrtc. |
| C, seven deadline checks | Adopt | Check once at dequeue, optionally once at admission to avoid queuing dead units. |
| C, traffic tiers and shaping caps | Adapt | Turn each other pacer into a token bucket inside the one scheduler, not a queue in front of it. |
| C, priorities | Adopt | RFC 9218's urgency plus incremental is enough; avoid dependency trees. |
| C, app declares needs | Adopt | TAPS message properties (lifetime, priority, capacity profile) as the scheduler's per-unit inputs. |
| A, fast tier | Adopt | The scheduler is one more pure core with `poll_timeout` for the next send time. |
| C, cover traffic | Avoid | A second rate is only justified for traffic-analysis cover, and then it must be the only rate for that tier. |

---

## Topic 6. The two-tier split

### (a) Closest precedents and what they converged on

**Deterministic state functions (slow tier)**

| Precedent | State function | Order |
|---|---|---|
| CRDTs, Automerge, local-first [M] | state = f(set of ops) | independent by construction |
| Matrix state resolution v2 [M] | deterministic resolution over a DAG of signed state events (power, membership, join rules) | same event set, same state |
| Secure Scuttlebutt [M] | append-only signed per-author feeds | per feed |
| Keyhive and Beehive (Ink & Switch) [M] | delegation graph as signed ops; revocation as ops; group keys derived from capability state | concurrency-aware revocation |
| SPKI / SDSI, RFC 2693 [M] | name resolution and tuple reduction as pure functions over certificates | independent |
| Biscuit [M] | Datalog facts, rules and checks; the authorizer is a pure evaluation of token blocks plus ambient facts | independent |
| UCAN [M] | chained delegations; validation is a pure chain walk | independent; revocation needs separate records |
| Zanzibar [M] | relation tuples plus rewrite rules; zookies say how fresh a check must be | snapshot per check |
| Cedar, OPA/Rego [M] | pure, terminating policy evaluation in microseconds | independent |
| MLS group state vs delivery service [M] | group state is a deterministic function of ordered commits | needs a total order |

**Control plane and data plane (bridge)**

| Precedent | How the fast path holds slow-path answers | How it is invalidated |
|---|---|---|
| Router RIB and FIB [M] | the control plane compiles a full forwarding table | recompile and swap atomically |
| Linux IPv4 route cache (removed in 3.6), Cisco fast switching vs CEF [M] | demand-filled cache | was churned by attackers; replaced by precomputed full tables |
| OpenFlow, reactive vs proactive [M] | first packet goes to the controller (reactive) | abandoned in practice for proactive install |
| Consistent network updates, Reitblatt et al. SIGCOMM 2012 [M] | rules tagged with a policy version | each packet sees old policy or new, never a mix |
| P4 and P4Runtime [M] | match-action tables written by the control plane | atomic batch writes; data plane cannot invent entries |
| Zanzibar zookies [M] | check result tied to a snapshot | content written after a revoke demands a check at least that fresh |

### (b) What they regret or what failed

- Matrix state resolution v1 had state resets and was exploitable. v2 added auth chains and new orderings [M]. I recall a further revision in 2025 after more security issues, but did not verify it [M].
- Scuttlebutt full-feed replication did not scale. Partial replication came late [M].
- CRDT and op-log systems need history compaction. Naive compaction breaks "same set, same answer" [M].
- Demand-filled verdict caches were churned by attackers (Linux route cache) [M].
- Reactive SDN was too slow and too easy to flood [M].
- Common failures on the fast path [M]:
  - Stale authority after revocation. The window is propagation time plus cache lifetime.
  - Time of check vs time of use. Checked at link setup, used for hours.
  - Split brain. Two caches hold two versions.
- UCAN needs revocation records outside the chain. Pure chain checks alone cannot revoke [M].
- MLS needs a total order of commits. A grow-only set with no order cannot express "latest epoch" without a tie-break [M].

### (c) What it means for the design

| Part | Verdict | One line |
|---|---|---|
| A, slow tier as a pure fold | Adopt | Biscuit, SPKI, Cedar and Keyhive show pure authorization functions are fast and cacheable. |
| A, order independence | Adopt | Test it directly: fuzz the fold with permutations of the same row set (Matrix's lesson). |
| A, "latest" semantics | Adapt | Anything like key epochs needs a declared, deterministic tie-break (the MLS lesson). |
| A, compaction | Adapt | Signed checkpoints that commit to the set they summarise. |
| A, bridge as verdict events | Adapt | Precompile a full verdict table per active scope and swap it atomically (RIB to FIB), rather than caching on demand. |
| A, verdict freshness | Adopt | Tag every fast-path decision with the slow-tier version it used (zookies, consistent updates). |
| A, revocation | Adopt | A "verdict landed" revoke must tear down in-flight state, not only gate new units. |
| A, where to check | Adopt | Check at admission to the scheduler, the point of use, not only at link setup. |
| A, reactive first-packet lookups | Avoid | The reactive-SDN and route-cache failures. |
| B, bridge spec | Adopt | Put the staleness window in the spec as a bounded property. |

---

## What to copy (one page)

1. **quinn-proto's verbs for every fast-tier core.** `handle_*(now, ..)`, `poll_transmit(now, max, &mut buf) -> Option<Transmit>`, `poll() -> Option<Event>`, `poll_timeout() -> Option<Instant>`, `handle_timeout(now)`. Extra wakes are no-ops.
2. **str0m's drain rule.** After every mutation, drain output until `Timeout` before the next mutation.
3. **quinn's core-to-core events.** Cores exchange typed events (`EndpointEvent` / `ConnectionEvent` style). No shared mutable state.
4. **smoltcp's buffer handoff.** Zero-copy Rx and Tx tokens with `consume(|buf| ..)`, and caller-owned storage as the queue bound.
5. **FoundationDB's simulability list.** No clock, one seeded RNG, no threads in the core, I/O as events, bounded memory, logged total order of inputs.
6. **Kuppe-style trace specs.** `Next` as named actions, one per log event kind; partial traces; env holds all nondeterminism; time as an event field.
7. **Datadog FETCh's monitor shape.** One Rust function per spec action: check the precondition, apply the update, flag a mismatch. Run on test traces in CI and on sampled production logs.
8. **Stateright for the real code.** Model-check the actual `step` at small scope with "always" and "sometimes" properties and a hostile network setting.
9. **ShardStore's reference model.** A Rust model per core, compared step by step with property tests, in the same repo.
10. **VPP metadata plus typestate.** Each stage writes its result into typed metadata. Later stages receive a type they cannot forge and no raw bytes to re-check.
11. **Seal map.** QUIC's one hop seal, SFrame's one end-to-end seal with KID and CTR, MLS's delivery service that never decrypts.
12. **QUIC connection-ID lifecycle for handles.** Sequence numbers, `retire_prior_to`, explicit retirement.
13. **libwebrtc pacer and RFC 9218 priorities.** One pacer per path; class order; urgency 0 to 7 plus incremental.
14. **Deadline at dequeue.** PR-SCTP and deadline-aware QUIC: one check, at the last point before the wire.
15. **TAPS message properties.** Lifetime, priority, capacity profile as the per-unit declaration the scheduler reads.
16. **RIB to FIB swap plus version tags.** A precompiled verdict table per scope, swapped atomically, each decision tagged with the slow-tier version (zookies, Reitblatt consistent updates).

## Where we would be alone

I found no precedent for these parts. Each may still exist somewhere I did not look.

1. **A slow tier that is a grow-only set with no ordering at all, also deciding consent and entitlement for a live media transport.** Keyhive is closest but targets documents, not transport admission. Matrix decides membership but needs a DAG order.
2. **The fast tier emitting rate-limited signed testimony back into the slow tier as rows.** Routers and SDN send telemetry to the control plane, but it is not signed, and it does not join the same convergent set the policy reads.
3. **A TLA+ Step operator per transport mechanism, with trace conformance, across a whole overlay transport.** CCF, etcd and MongoDB did this for consensus. Ivy did it for QUIC as a tester, not as the implementation's contract. I found no transport stack where every mechanism has a step spec that the code is checked against.
4. **"Packets are packets" across live media, events and bulk replication on one hot path in an overlay mesh.** QUIC and WebRTC unify classes on one path to one peer. I found no overlay that unifies relay, replication and media under one path scheduler and one seal map.
5. **Context-by-handle where the handle points at a signed record in a convergent set,** rather than at state negotiated per session (QUIC CID, MoQ alias) or keys from a key schedule (SFrame KID).

## Five strongest objections from the literature

1. **The spec may be too costly per mechanism (MongoDB 2020, Modelator).** Trace checking was judged impractical when the per-spec cost stayed high. One spec per mechanism multiplies that cost. Answer: keep each spec local, log deltas only, and generate monitors (FETCh style). This still has to be shown to stay cheap.
2. **Removing layers can cost more than it saves (ILP, Braun and Diot 1996).** Integrating layer work brought small, workload-dependent gains and real complexity. Answer: C should only remove redundant work, not fuse layers. If C turns into fusing, this objection holds.
3. **Fast-path caches of slow-path verdicts go stale and get churned (route caches, reactive SDN, time of check vs use).** Every system that cached authority on the fast path had to bound staleness and fight churn. Revocation latency is the open risk in the bridge. Answer: precompiled tables, version tags, a revoke that tears down in-flight state, and a bounded staleness property in the spec.
4. **Order-free convergent authority is hard to get right under attack (Matrix state resolution v1 and later fixes).** A deterministic fold over adversarial signed rows had exploitable edge cases for years. "Same set, same answer" does not by itself mean "right answer". Answer: permutation fuzzing, model checking the fold, and explicit tie-breaks for anything ordered.
5. **Simulation and trace checks only cover the core (Jepsen vs DST, CCF's trace source).** The bugs that remain sit in the shell, the OS and the real network, and production traces are hard to collect. A pure core with a green spec can still ship a broken system. Answer: keep real-network tests and shell concurrency tests (loom, shuttle), and treat production trace sampling as a goal, not a given.

---

## Could not verify

- Why MongoDB's 2020 trace checking failed. The conclusion is [Pa]. The reasons listed are [M].
- etcd-raft trace validation: details and merge status [M].
- The 2025 Matrix state-resolution revision [M].
- TAPS message-property names (lifetime, priority, capacity profile). The RFCs and their scope are [P]. The names are [M].
- Firezone's specific regrets. Only its thesis was seen [Pa].
- Current smoltcp API names [M]. They have changed between versions.
- Braun and Diot figures come from the abstract only [Pa].
- quinn's polling order comes from a fork's docs (ant-quic) [S], not quinn's own.
- Every row tagged [M] in the tables above.

## Sources

| Tag | Source |
|---|---|
| [P] | quinn-proto `Connection` docs: https://docs.rs/quinn-proto/latest/quinn_proto/struct.Connection.html |
| [S] | ant-quic fork docs (polling order): https://docs.rs/ant-quic/0.1.1/ant_quic/struct.Connection.html |
| [Pa] | str0m README and docs: https://docs.rs/crate/str0m/0.23.0 |
| [Pa] | webrtc-rs `rtc` crate: https://docs.rs/crate/rtc/0.21.1 |
| [Pa] | Firezone, "sans-IO: The secret to effective Rust for network services": https://firezone.dev/blog/sans-io |
| [S] | r/rust discussion of the Firezone post (quinn maintainer comment) |
| [M] | sans-io manifesto and h11/h2 docs: https://sans-io.readthedocs.io |
| [M] | smoltcp docs: https://docs.rs/smoltcp |
| [M] | FoundationDB simulation (Wilson, Strange Loop 2014; SIGMOD 2021 paper) |
| [M] | TigerBeetle VOPR docs |
| [M] | Dropbox, "Testing sync at Dropbox" (2020) |
| [M] | turmoil, madsim, shuttle, loom crate docs |
| [Pa] | Bornholt et al., ShardStore, SOSP 2021: https://www.cs.utexas.edu/~bornholt/papers/shardstore-sosp21.pdf |
| [Pa] | Cirstea, Kuppe, Loillier, Merz, "Validating Traces of Distributed Programs Against TLA+ Specifications": https://arxiv.org/abs/2404.16075 |
| [Pa] | Howard, Kuppe et al., "Smart Casual Verification of CCF", NSDI 2025: https://www.usenix.org/conference/nsdi25/presentation/howard |
| [Pa] | Davis, Hirschhorn, Schvimer, "eXtreme Modelling in Practice", VLDB 2020: https://arxiv.org/abs/2006.00915 |
| [Pa] | MongoDB, "Conformance Checking at MongoDB": https://www.mongodb.com/company/blog/engineering/conformance-checking-at-mongodb-testing-our-code-matches-our-tla-specs |
| [S] | Davis, "Two attempts to compare a TLA+ spec with a C++ implementation": https://emptysqua.re/blog/extreme-modelling-in-practice/ |
| [Pa] | Datadog FETCh: https://www.datadoghq.com/blog/engineering/continuous-formal-spec-validation |
| [Pa] | P language and PObserve: https://p-org.github.io/P/advanced/pobserve/pobserve |
| [Pa] | Brooker and Desai, "Systems Correctness Practices at AWS", CACM 2025: https://cacm.acm.org/practice/systems-correctness-practices-at-amazon-web-services |
| [P] | Stateright docs: https://docs.rs/crate/stateright/latest |
| [M] | McMillan and Zuck, "Formal Specification and Testing of QUIC", SIGCOMM 2019 |
| [M] | PGo / Modular PlusCal (UBC) |
| [M] | IronFleet (SOSP 2015), Verdi (PLDI 2015), Verus |
| [M] | Modelator, Apalache, Quint (Informal Systems) |
| [M] | Clark and Tennenhouse, "Architectural Considerations for a New Generation of Protocols", SIGCOMM 1990 |
| [Pa] | Braun and Diot, ILP study, IEEE/ACM ToN 1996: https://link.springer.com/content/pdf/10.1007/978-0-387-34986-2_13.pdf |
| [Pa] | Ahlgren, Björkman, Gunningberg, ILP review (aggregator abstract) |
| [M] | Hutchinson and Peterson, x-kernel (1991); Scout paths |
| [M] | Kohler et al., Click modular router, TOCS 2000 |
| [M] | FD.io VPP documentation |
| [M] | King, "Parse, don't validate" (2019) |
| [M] | RFC 9000, 9001, 9002, 9221 (QUIC, QUIC-TLS, recovery, datagrams) |
| [M] | RFC 9218 Extensible Priorities |
| [M] | RFC 5764 DTLS-SRTP; RFC 9605 SFrame; RFC 9420 and 9750 MLS |
| [M] | draft-ietf-moq-transport |
| [M] | Noise Protocol Framework spec |
| [M] | RFC 3095 and 5795 ROHC; RFC 6282 6LoWPAN IPHC |
| [M] | libwebrtc pacer (PacedSender) source and design notes |
| [M] | RFC 8298 SCReAM; BBR papers; L4S RFC 9330 to 9332 |
| [M] | RFC 3758 PR-SCTP; deadline-aware QUIC drafts and DTP papers |
| [P] | RFC 9621 TAPS architecture: https://www.rfc-editor.org/rfc/rfc9621.html |
| [P] | RFC 9622 TAPS API: https://www.rfc-editor.org/rfc/rfc9622.html |
| [P] | RFC 9623 TAPS implementation: https://www.rfc-editor.org/rfc/rfc9623.html |
| [M] | Kleppmann et al., "Local-first software" (2019); Automerge |
| [M] | Matrix state resolution v2 spec |
| [M] | Secure Scuttlebutt protocol guide |
| [M] | Ink & Switch, Keyhive / Beehive notes |
| [M] | RFC 2693 SPKI; Biscuit spec; UCAN spec; Cedar; OPA/Rego |
| [M] | Pang et al., "Zanzibar", USENIX ATC 2019 |
| [M] | Reitblatt et al., "Abstractions for Network Update", SIGCOMM 2012 |
| [M] | P4Runtime spec; Linux 3.6 IPv4 route cache removal; Cisco CEF |
