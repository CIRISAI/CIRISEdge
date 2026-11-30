# Feature ledger: rows whose status changed since it was written

For `FSD/EDGE_47_FEATURE_LEDGER.md` on the planning branch. The ledger was written against
`work/47.0` f75ea1c8, `s47/link`, `s47/peer`, `s47/replicate`, `s47/adapter` and plan 991dc426.
This table is against the tips listed in `docs/FEATURES.md` (2026-11-29), plan b11664c1, and the
rulings in CIRISEdge#1038 to #1058. "Plan 9" is the steward's retired list; "5.1a" is the night's
rulings. Only rows whose status moved are listed. Where the ledger has no status word for the new
state, the new status uses the ledger's words plus FEATURES.md's (for example "BUILT, NOT YET
INTEGRATED").

## Retired by the steward (plan section 9): ledger rows that should now read RETIRED

| Ledger heading | Feature | Old status | New status | Why |
|---|---|---|---|---|
| Transport and links | Federation directory cache + anti-entropy driver | UNACCOUNTED | RETIRED | Plan 9: the store's replicated key records serve it |
| Transport and links | Multimedia tier transport (#52) | UNACCOUNTED | RETIRED | Plan 9 (the v0.20 multimedia tier) |
| Blobs and large content | Fountain swarm runtime, rarest-shard retention, holdings publication, diversity eviction | UNACCOUNTED | RETIRED | Plan 9 |
| Blobs and large content | Holder downweight after misses | UNACCOUNTED | RETIRED | Plan 9 (with the fountain swarm) |
| Rooms, chat, files, MLS | Contextual integrity record | UNACCOUNTED | RETIRED | Plan 9: the store's audience answer |
| Identity, ownership, trust | Key boundary scope, cohort scope, testimonial witness wire forms | UNACCOUNTED | RETIRED (the JSON wire forms) | Plan 9; the members ride the row |
| Identity, ownership, trust | Holonomic aggregation pyramid, multiplicity, wholeness witness, witness chain split, converged view, consent decay | UNACCOUNTED | RETIRED in edge | Plan 9: "nothing yet", kernel candidates |
| Telemetry | Probe-pattern observer (Counter-RII) | UNACCOUNTED | MOVES-OUT (server's lens crate); edge exposes typed telemetry | Plan 9 as revised at b11664c1 |
| Telemetry | Field conformance harness | UNACCOUNTED | RETIRED | Plan 9 |
| Telemetry | Role-matrix gauntlet; AgentMode init; serve tier axis | UNACCOUNTED | RETIRED | Plan 9 |
| Replication and delivery | Counting directory (#930) | UNACCOUNTED | RETIRED | Plan 9 (FILES_DESIGN proposes a small `CountingPort`, TL-T6, as a new tool) |
| Calls and A/V | Older A/V stack leaves (spine, heal, join, delivered) | RETIRED | RETIRED (confirmed) | Plan 9 names them |

## Not retired after all

| Ledger heading | Feature | Old status | New status | Why |
|---|---|---|---|---|
| Shaping and traffic privacy | Community Poisson emission discipline | UNACCOUNTED | PLANNED-47.0 (with shaping) | Plan 9: it is link shaping's schedule |
| Host bindings and API surface | Seeder bridge adapter (#362) | UNACCOUNTED | MOVES-OUT (host, through the event stream HS-T3) | Plan 9; FILES_DESIGN 2B section 2 |
| Calls and A/V | Deterministic ALM topology | UNACCOUNTED | PLANNED-LATER (owed after day one) | CIRISEdge#1057 |

## Calls are day one (5.1a): PLANNED-LATER rows move up, several are built

| Ledger heading | Feature | Old status | New status | Why |
|---|---|---|---|---|
| Calls and A/V | Host call API (`Call::join`, events, pulls) | PLANNED-LATER | PLANNED-47.0, DESIGNED | 5.1a; CALLS_DESIGN C.8 |
| Calls and A/V | A call is an attestation (one row per attendee) | PLANNED-LATER | PLANNED-47.0; the row is persist's | 5.1a; edge builds no row |
| Calls and A/V | Call media keys (room HKDF DEK), keep wrapper | PLANNED-LATER | Stream key BUILT, NOT YET INTEGRATED (`s47/rooms` `rooms::keys`); keep: after day one | 5.1a; CALLS_DESIGN D |
| Calls and A/V | Chunk source authentication (Ed25519 trailer, signed binding) | PLANNED-LATER | PLANNED-47.0; wire layout BUILT, NOT YET INTEGRATED (`s47/callwire`); auth DESIGNED; binding becomes v3 | CIRISEdge#1048 |
| Calls and A/V | ALM controller: admission, selector, path meter, peer health, CALM wire, decision log | PLANNED-LATER | BUILT, NOT YET INTEGRATED (`s47/tree` `call::tree`) | Lifted (K6a) |
| Calls and A/V | Member relays, slow start, stall shed, receiver moves (RM1-RM7), kept-child recovery | PLANNED-LATER | BUILT, NOT YET INTEGRATED in part (`call::tree::rxmove`, admission shed) | `s47/tree` |
| Calls and A/V | ALM closed-loop simulator and performance sim | PLANNED-LATER | BUILT, NOT YET INTEGRATED (`call::tree::closed_loop_sim`, 29 tests) | `s47/tree` |
| Calls and A/V | Row STALE / row AGE (800 ms live-media bound) | PLANNED-LATER | BUILT, NOT YET INTEGRATED (`mesh::pace`: video stale 800 ms, audio 400 ms) | `s47/budget` |
| Calls and A/V | Egress budget: delay-based rate R, class priority, bulk floor | BUILT (carried) | BUILT, NOT YET INTEGRATED, rebuilt (`mesh::budget`, `mesh::pace`); `transport/egress_budget.rs` deleted on that branch | `s47/budget` |
| Calls and A/V | A/V sink, attribution off the loop, leg choice, datagram lane | PLANNED-LATER | Datagram lane BUILDING (trait and in-memory model on `s47/link`, no Reticulum side); legs dropped (one link per peer) | CALLS_DESIGN 0 item 2 |
| Calls and A/V | Realtime A/V MLS (per-stream X-Wing MLS DEK) and session rekey | PLANNED-LATER | RETIRED | 5.1a "no MLS anywhere"; CALLS_DESIGN A.3 |
| Calls and A/V | Codecs: AV1, Opus | PLANNED-LATER | Not in the library on day one (the host encodes) | CALLS_DESIGN 0 item 9 |
| Calls and A/V | A/V scoped addressing | PLANNED-LATER | Dropped for calls (media rides the identity link); scoped addressing returns with hidden groups | CALLS_DESIGN 0 item 2 |
| Link security | Hop A/V outer AEAD | PLANNED-LATER | PLANNED-47.0, kept (double seal stays); layout BUILT on `s47/callwire`, seal DESIGNED | CALLS_DESIGN rev 2 (P3 withdrawn) |
| NAT and direct links | Media-path failure report with NAT cause | PLANNED-LATER | Calls-only; returns with calls on the direct core's state | RETURN_DESIGN Group 3 "Dropped" |

## Rooms and MLS (5.1a: edge owns room crypto, builds no row; no MLS)

| Ledger heading | Feature | Old status | New status | Why |
|---|---|---|---|---|
| Rooms, chat, files, MLS | Chat producers and the seal | UNACCOUNTED | Seal BUILT, NOT YET INTEGRATED (`s47/rooms` `rooms::keys`); producers MOVES-OUT (persist) | 5.1a; FILES_DESIGN row 25 |
| Rooms, chat, files, MLS | Room roster producers | UNACCOUNTED | MOVES-OUT (persist) | 5.1a |
| Rooms, chat, files, MLS | Membership by consent: proposal, acceptance, widening | UNACCOUNTED | MOVES-OUT (persist) | 5.1a |
| Rooms, chat, files, MLS | Membership proposal reaches a stranger invitee (#756) | UNACCOUNTED | By the sealed envelope and the mailbox: BUILT, NOT YET INTEGRATED (`s47/mail`) | 5.1a; invitations ride sealed envelopes |
| Rooms, chat, files, MLS | Edge-side MLS (group, welcome wrap, archive mode, scope state) | UNACCOUNTED | Carried unwired on `s47/rooms` (`rooms::mls`); not day one; returns only by owner ruling | 5.1a; FILES_DESIGN row 29 |
| Rooms, chat, files, MLS | MLS state at rest, rejoin, boot (#676) | UNACCOUNTED | As the row above; boot re-address cut | `rooms::mls::state` doc |
| Rooms, chat, files, MLS | openmls panic isolation + KeyPackage gate | UNACCOUNTED | Carried with MLS on `s47/rooms` (4 tests) | FILES_DESIGN row 31 |
| Rooms, chat, files, MLS | Content-encryption occurrence provisioning (#599) | UNACCOUNTED | MOVES-OUT (persist and host) | FILES_DESIGN row 32 |
| Rooms, chat, files, MLS | Group content on blobs (#586) | UNACCOUNTED | MOVES-OUT (persist) | FILES_DESIGN row 33 |
| Rooms, chat, files, MLS | Re-key on removal | PLANNED-47.0 | Mint BUILT, NOT YET INTEGRATED (`rooms::keys`); policy: mint on removal only, host-coalesced over 2 s, never on admission | CIRISEdge#1052 withdraws 5.1a's "every roster change" |
| Rooms, chat, files, MLS | A room's rows and key grants carried and replicated | PLANNED-47.0 | Carriage BUILT, NOT YET INTEGRATED (`s47/replicate`); grant wrap BUILT, NOT YET INTEGRATED (`s47/rooms`); grant rows persist's | 5.1a |
| Replication and delivery | Wrap courier (minter carries wraps to a non-peer member) | PLANNED-47.0 | By construction: grants are `key_grant:epoch:v1` rows replicated by audience | 5.1a |
| Replication and delivery | Pending KeyGrant emitter; late device gets the epoch key (#768) | PLANNED-47.0 | MOVES-OUT (persist produces grants); a joiner gets the current key only | 5.1a; CIRISEdge#1052 |
| Rooms, chat, files, MLS | Family room and self room | UNACCOUNTED | MOVES-OUT (host mint policy, store rosters) | FILES_DESIGN row 37 |
| Rooms, chat, files, MLS | File rename; delivery receipts | UNACCOUNTED | MOVES-OUT (store and host); receipts: completion event DESIGNED (B-T7) | FILES_DESIGN rows 35, 36 |
| Rooms, chat, files, MLS | Large files (chunk DAG pull, range read, multi-GiB) | UNACCOUNTED | PLANNED-47.0, DESIGNED (FILES_DESIGN Part 1) | FILES_DESIGN row 34 |
| Rooms, chat, files, MLS | Chat harness DX compile-pin | UNACCOUNTED | Recommend retire (Python harness gone) | FILES_DESIGN row 39 |

## Sealed envelopes and the mailbox (5.1a: one of the four carried things)

| Ledger heading | Feature | Old status | New status | Why |
|---|---|---|---|---|
| Mobile and background behaviour | Member mailbox (hold for a sleeper), pull on wake, push-to-wake | PLANNED-LATER | Forwarder mailbox BUILT, NOT YET INTEGRATED (`s47/mail` `mesh::mailbox`, 59 tests), day one; hold 7,200 s by ruling (code 3,600 s); default on for an owned node by ruling (code off) | 5.1a; CIRISEdge#1053, #1055 |

## Link, keying, first contact

| Ledger heading | Feature | Old status | New status | Why |
|---|---|---|---|---|
| Transport and links | Link pool, idle-only reuse, dial semaphore (#531/#532) | UNACCOUNTED | Dropped by design: one link per peer, dial cap 4 (`s47/link` `mesh::dialer`) | RETURN_DESIGN F4; FILES_DESIGN row 5 |
| Transport and links | Frame carried as a Resource on a reverse-path link (#722) | UNACCOUNTED | By construction (no Resources in the new layer) | FILES_DESIGN row 3 |
| Transport and links | Forward admission / forward meters (relay tier) | UNACCOUNTED | PLANNED-47.0, DESIGNED (RE-T4, needs `may_carry`) | FILES_DESIGN 2B section 4 |
| Transport and links | Link plane separation (#728) | UNACCOUNTED | PLANNED-47.0 with hidden groups, DESIGNED (H-R6, H-R7) | FILES_DESIGN 2A |
| Transport and links | Network event bus | UNACCOUNTED | PLANNED-47.0, DESIGNED (HS-T3 `MeshHandle::events`) | FILES_DESIGN 2B section 3 |
| Transport and links | Announce-suppression policy | UNACCOUNTED | Node destination: by RETURN_DESIGN H1 (always announce; dialer announce rule BUILT on `s47/link`); scope destinations never announced by construction | FILES_DESIGN row 1; CIRISEdge#1051 adds the unowned node rule |
| Transport and links | Interfaces beyond TCP | PLANNED-47.0 | unchanged (NOT STARTED) | — |
| Link security | Decapsulation off the event loop, admission caps (#947) | UNACCOUNTED | Core BUILT, NOT YET INTEGRATED (`s47/admit` `mesh::admit`, 9 tests), not wired | RETURN_DESIGN H8/H9; CIRISEdge#1042 |
| Link security | Route-fetch backoff per destination (#993) | UNACCOUNTED | By construction (no route fetch) plus dial backoff (`mesh::dialer`) and H12 (DESIGNED) | FILES_DESIGN row 9 |
| Link security | PQC anchor: code commitment binds the dialled key record (#964) | UNACCOUNTED | PLANNED-47.0 as the store's checked admission of the pre-seal answer, NOT STARTED | CIRISEdge#1049 |
| Link security | Pinned own route for a seat | BUILT (not wired to a boot path) | Wired into `Mesh::start` on `s47/peer`; must follow the binding in force after a re-bind | CIRISEdge#1043 |
| Link security | Seal's before-keys hold bound | PLANNED-47.0 | By construction: no hold; early frames close the link; text change owed | CC_OBLIGATIONS section 6 item 13 |
| Link security | Static link key custody | BUILT | unchanged; default is a seed file, not the keystore (still a finding) | — |
| Identity, ownership, trust | Device-join request (CREQ/CRSP) | BUILT (host handler not wired) | Handler wired in `Mesh::start` (`s47/peer`); ruled check order (per-key rate after the signature) on `s47/link` only; owed: one pending per key, transcript binding, silence to strangers | CIRISEdge#1045, #1047, #1050, #1056 |
| Identity, ownership, trust | Short Authentication String | UNACCOUNTED | BUILT, NOT YET INTEGRATED (`s47/pairing` `mesh::pairing_code`, v2 only, 14 tests) | FILES_DESIGN FC-T4 |
| Identity, ownership, trust | Contact ladder | UNACCOUNTED | MOVES-OUT (host); requests ride sealed envelopes | FILES_DESIGN row 61; 5.1a |
| Identity, ownership, trust | Invite gate | UNACCOUNTED | Recommend retire (no caller) | FILES_DESIGN row 62 |
| Identity, ownership, trust | Baked canonical-genesis bootstrap | UNACCOUNTED | PLANNED-47.0, DESIGNED (FC-T2, `seat_dials`) | FILES_DESIGN row 52 |
| Identity, ownership, trust | Build-attestation bundle gate, CBND | UNACCOUNTED | Recommend retire (not yet retired by name) | FILES_DESIGN row 53 |
| Identity, ownership, trust | Owned devices exchange directly; relay serves an announced owner binding (#752) | UNACCOUNTED | By construction / MOVES-OUT (`may_receive`); witness FC-T3 DESIGNED | FILES_DESIGN rows 51, 54 |
| Identity, ownership, trust | Persisted standing; identity model (#636); peer obligation | UNACCOUNTED | By construction (attribution per bring-up); obligation via `obligation_of` (DESIGNED) | FILES_DESIGN rows 55-57 |
| Identity, ownership, trust | CC namespace grammar vendored (#706) | UNACCOUNTED | Recommend retire; drop the orphan vectors | FILES_DESIGN row 59 |
| Identity, ownership, trust | The node's route row, signed by edge | PLANNED-47.0 (no signer) | MOVES-OUT: persist produces, the host signs; edge reads via `node_route` / `node_at` | 5.1a "edge builds no row"; plan section 8 |
| Identity, ownership, trust | Exchange own key record, occurrence and route row on link up | BUILT | BUILT, NOT YET INTEGRATED; the unrequested Hello push is accepted by ruling; the Hello still lacks the node's key record (CC_OBLIGATIONS A15) | CIRISEdge#1049 |
| Identity, ownership, trust | Accord rows / the halt carried first | PLANNED-47.0 | Ruled: class 0 first, accord set in every link's first frames (64 statements, 256 KiB); NOT STARTED | CIRISEdge#1039 |
| Identity, ownership, trust | Open a store and boot with the node's identity | PLANNED-47.0 | `Mesh::start` BUILT, NOT YET INTEGRATED (`s47/peer`); it receives an open engine and never opens one | FILES_DESIGN row 83 |
| Mobile and background behaviour | iOS/macOS store opens with no reader pool | UNACCOUNTED | MOVES-OUT (host) | FILES_DESIGN row 83 |

## Replication

| Ledger heading | Feature | Old status | New status | Why |
|---|---|---|---|---|
| Replication and delivery | A wait retried, never booked as a refusal | BUILT (two doubtful spots) | On `s47/replicate`: no retry cap; `PutOutcome::Waiting` added. Adapter still maps waits to retryable refusals; `s47/peer` still has the 5-try cap | CIRISEdge#1038; CC_OBLIGATIONS A1 |
| Replication and delivery | Durable send of own rows | PLANNED-47.0 (port lacks verbs) | CHANGED: derived from the store's feed; the host writes own rows through the store; the verbs are dropped | Plan section 8 |
| Replication and delivery | Advertise / want / fetch / put | BUILT | BUILT, NOT YET INTEGRATED; must become request-driven, required first, no superseded rows unasked | CIRISEdge#1041 |
| Replication and delivery | A row goes to a peer only when the store says so | BUILT | unchanged; a stranger's consent-free set is owed | CIRISEdge#1040 |
| Replication and delivery | Idle round costs zero store reads (#971) | UNACCOUNTED | PLANNED-47.0, DESIGNED (RE-T1, RE-T2) | FILES_DESIGN row 16 |
| Replication and delivery | Key-plane memo, send-set memo, serve-cursor drain | UNACCOUNTED | Memos retire (rule 4); drain DESIGNED (RE-T2 `feed_tap`) | FILES_DESIGN row 17 |
| Replication and delivery | No-route backoff per peer (#794) | UNACCOUNTED | By construction plus dialer backoff | FILES_DESIGN row 18 |
| Replication and delivery | Egress class FIRST/BULK by row family | UNACCOUNTED | DESIGNED (store `send_class`) | FILES_DESIGN row 19 |
| Replication and delivery | Mesh-config relief, serve tier, retention, known hashes, resolved state, registry | UNACCOUNTED | Split: relief to host lever (HS-T5); serve tier to store (`seat_of`); retention to store; known hashes and resolved state by construction; registry retire | FILES_DESIGN row 20 |
| Replication and delivery | Storage contention consumption | UNACCOUNTED | Recommend retire (no caller) | FILES_DESIGN row 21 |
| Replication and delivery | Delivery mode field processor | UNACCOUNTED | Recommend retire | FILES_DESIGN row 23 |
| Replication and delivery | Touch-claim producer | UNACCOUNTED | MOVES-OUT (store produces, host signs) | FILES_DESIGN row 24 |
| Load, budgets, back-pressure | Frame body caps | BUILT | Statement cap ruled to 1 MiB plus 16 KiB (code 1 MiB) | CIRISEdge#1054 |

## Telemetry, host, tools, field hardening

| Ledger heading | Feature | Old status | New status | Why |
|---|---|---|---|---|
| Telemetry | Every store read names its caller (#971) | UNACCOUNTED | DESIGNED (TL-T5) | FILES_DESIGN row 64 |
| Telemetry | memo_reads / structure_sizes | UNACCOUNTED | memo_reads retire; structure_sizes DESIGNED (TL-T7) | FILES_DESIGN row 65 |
| Telemetry | Peer reach; transport_stats / link_list | UNACCOUNTED | Peer reach DESIGNED (HS-T1); link_list by construction (`MeshHandle::peers`, `s47/peer`); transport_stats DESIGNED (HS-T2) | FILES_DESIGN rows 66, 67 |
| Telemetry | Log citations test (#875) | UNACCOUNTED | DESIGNED (TL-T4, restore the test) | FILES_DESIGN row 68 |
| Telemetry | Build-manifest extras + emitter | UNACCOUNTED | DESIGNED (TL-T3) | FILES_DESIGN row 72 |
| Telemetry | Debug panic logger | UNACCOUNTED | Recommend retire and delete the `debug-tools` feature | FILES_DESIGN row 73 |
| Telemetry | Benches; multi-container mesh harness | UNACCOUNTED | DESIGNED (TL-T1, TL-T2) | FILES_DESIGN rows 74, 75 |
| Host bindings and API surface | Rust crate API | BUILT (partly; no top level) | `Mesh::start` / `MeshHandle` BUILT, NOT YET INTEGRATED (`s47/peer`, 7 tests) | `mesh::node` |
| Host bindings and API surface | UniFFI bindings (what a phone links) | RETIRED (question open) | RETIRED; a phone host links the Rust `MeshHandle` (owner to confirm) | FILES_DESIGN 2B section 2 |
| Field-hardening fixes | Live-link FIFO eviction + registry mutex wedge (#508) | UNACCOUNTED | By RETURN_DESIGN F7 | FILES_DESIGN row 77 |
| Field-hardening fixes | A pooled link that closes under a send (#947) | UNACCOUNTED | By design: no pools | FILES_DESIGN row 78 |
| Field-hardening fixes | Responder link-up timeout named (#1019) | UNACCOUNTED | By construction (`mesh_peer_handshake_timeout`, 15 s) | FILES_DESIGN row 79 |
| Field-hardening fixes | No receive loop waits on the host or the store | UNACCOUNTED | DESIGNED (RETURN_DESIGN H5, H-T8); data hand-off already `try_send` | FILES_DESIGN row 80 |
| Field-hardening fixes | Refused dial jittered; no-dial-candidate backoff | UNACCOUNTED | BUILT, NOT YET INTEGRATED (`mesh::dialer`: seeded jitter, raw-link failure backoff, stable-link forgiveness) | `s47/link` 3e7b223c, f50512ac |
| Field-hardening fixes | Announce offload ordering safety (#482) | UNACCOUNTED | By RETURN_DESIGN F15 | FILES_DESIGN row 82 |
| Field-hardening fixes | Seated canonical always announces | PLANNED-47.0 | BUILT, NOT YET INTEGRATED in the dialer (`a_pinned_seat_announces_at_start_and_every_period`) | `s47/link` |
| Field-hardening fixes | Link-storm guard; dial-publish claim race | PLANNED-47.0 | Dialer raw-link state and same-dialler tie-break BUILT, NOT YET INTEGRATED; `Dialer.tla` checked | `s47/link`; RETURN_DESIGN H6, H19 |
| Field-hardening fixes | Link stall guard (#926) | BUILT (carried) | DESIGNED for the new layer (H11, H-T5); the carried file is still unwired | RETURN_DESIGN H11 |
| Mobile and background behaviour | Suspend/resume | BUILT (carried) | DESIGNED for the new layer (H15, H-T10); the carried file is still unwired | RETURN_DESIGN H15 |
| Anything else | `replicate.rs` cites `RowCarrier.tla` / `Replication.tla`, which did not exist | Finding (clean check 16) | Resolved: both are written and reported TLC-checked in the call-congestion model repository (`rules_453/`) | Model repository history |
</content>
</invoke>
