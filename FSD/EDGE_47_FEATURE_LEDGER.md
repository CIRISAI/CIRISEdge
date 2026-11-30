# Edge 47 feature ledger

Read-only census, 2026-11-29. Reference tree: `138f5afa` (the 46 candidate). New tree: `work/47.0` (f75ea1c8) plus `s47/link`, `s47/peer` (which merges `s47/link` and `s47/replicate`), `s47/replicate`, `s47/adapter`. Plan: `/home/emoore/CIRISEdge-453/FSD/EDGE_47_CLEAN_MESH.md` at **991dc426**. That commit landed while this census ran and adds **§5.2 "What returns before the 47.0 tag"**. §5.2 supersedes §3's "out" column for everything except the retired items: HTTP transport, LXMF node, store-and-forward, the Python and UniFFI bindings, and the signed JSON envelope. Statuses below use §5.2.

Sources read: the five plan documents; every `FSD/*.md` heading and the "owed" or "must be built" sections; README; MISSION headings; CHANGELOG (it holds only 22 releases, 44.0.0 to 46.0.0; I also used docs/RELEASE_NOTES.md headings back to v31 and its field-fix sections); Cargo `[features]`; the top doc comment of all 289 `src/` files and all 112 `tests/` files at 138f5afa; every new module.

## Counts

| Status | Rows |
|---|---|
| UNACCOUNTED | 83 |
| BUILT (rebuilt, superseded by a new mechanism, or true by construction) | 44 |
| BUILT (carried: the old file kept whole and unwired) | 19 |
| PLANNED-47.0 | 39 |
| PLANNED-LATER | 27 |
| RETIRED | 24 |
| MOVES-OUT | 10 |
| **Total** | **246** |

Five findings matter more than the raw count:

1. **§5.2 dropped blobs and large files from every list.** §3 had them as "out (47.x)". §5.2 supersedes that column but does not name them, so the whole blob swarm, large files, durability and the fountain swarm are now UNACCOUNTED. That is 11 rows.
2. **Scope-native addressing is named nowhere in the plan.** This is the "groups outsiders cannot see" feature (#499): `scope_addressing.rs`, `scope_lifecycle.rs`, `cohort_addressing.rs`, the self, family and scope rooms, a scoped body on the identity link (#718) and link-plane separation (#728). The README sells it as a privacy pillar.
3. **The producer side of rooms is not named.** The plan's day-one rows (rooms, chat, files) cover carriage only. It does not say who produces and seals those rows in 47: chat, roster, membership, group-content seal, content occurrence, edge-side MLS.
4. **Retiring UniFFI leaves mobile with no stated host surface.** The README still ships Android and iOS libraries, and shaping device facts and suspend/resume reached hosts only through UniFFI. Confirm that retiring UniFFI is intended and say what a phone links instead.
5. **Field-hardening rows outside §5.2 item 1 are UNACCOUNTED.** These are the decapsulation admission caps (#947), the link pool and dial semaphore (#531/#532), the registry wedge (#508), route-fetch and no-route backoff, idle zero-read rounds, and the receive loop never waiting. The stall guard file is carried but unwired. §5.2's opening sentence "every feature comes back" covers them in spirit, but its ordered list does not name them.

## 1. UNACCOUNTED (all 83, by heading)

**Transport and links**
- Announce-suppression policy, AnnounceControl — was `src/announce_suppression.rs` (#175 §3.3, #195). Plan §3.2 says placement "as today" (announced at federation, unannounced at self) but names no mechanism.
- Federation directory cache + anti-entropy driver (§3.3 v6) — was `src/directory_cache.rs`, `src/directory_cache_driver.rs`. Likely superseded by the store; no document says so.
- Frame carried as a Resource on a reverse-path link (#722) — was reticulum.rs Channel-first vs Resource (RET:456/820). `rns.rs` sends Channel messages only; no Resource carrier. Large rows therefore ride CFRG only.
- Forward admission / forward meters (relay tier; load ladder transit reading) — was `src/transport/relay_tier.rs`. Not named in §5.2.
- Link pool: idle-only reuse, cap 4, dial semaphore 4/destination (#531/#532) — was reticulum.rs:3137-3248, 29012-29057. `rns.rs` says "Left out: pools". Related to the "link-storm and dial-claim guards" (§5.2.1) but not the same.
- Link plane separation: a link belongs to one plane (identity / scoped / A/V) (#728) — was reticulum.rs:16263-16329. Depends on scope addressing and calls coming back.
- Network event bus (path events, resource events) — was `src/events.rs` (#34)
- Multimedia tier transport (#52) — was `src/multimedia.rs`. Old v0.20 tier; probably dead, not declared retired.

**Link security (seal, keying, attribution)**
- Route-fetch backoff per destination (#993) — was `src/transport/route_fetch_backoff.rs`. No route fetch now; a dial backoff for destinations that never key is not named.
- Decapsulation off the event loop, behind a receiver order with stranger/standing admission caps (#947) — was `src/transport/link_keying.rs`. `peer.rs` runs `accept` inline in the session; no handshake admission caps (stranger 256 / per-stranger 16). DoS-relevant.
- PQC anchor: a code's PQC commitment binds the key record a dial fetches (#964) — was `src/pqc_anchor.rs`. CHANGELOG 44.1.1 says the fail-closed half is "the v62 handshake's"; Plan §3.3 does not mention it.

**Shaping and traffic privacy**
- §3.1 community Poisson emission discipline (envelope, budget, fragment, scheduler) — was `src/emission/*` (#175 v6.1). Predecessor of link shaping; no document retires it.
- Scope privacy substrate — was `src/scope_privacy.rs` (#175)
- Scope-native addressing: room/cohort addresses derived from what members hold, never announced; epoch rotation and retirement (hidden groups) — was `src/scope_addressing.rs`, `src/scope_lifecycle.rs`, `src/cohort_addressing.rs` (#499). Not named in the plan at all. Address = last non-scope-private destination (memory "scope-native addressing").
- A scoped body rides the identity-plane link when no direct path exists (#718, CC 5.4.6 one hop) — was reticulum.rs. Depends on scope addressing.

**Replication and delivery**
- Idle round costs zero store reads (min reads, #971) — was key_plane_memo.rs, store_feed.rs, single_flight.rs. `driver.rs` re-reads the feed on refresh; no idle-cost property stated in the plan.
- Key-plane listing memo, send-set memo, one serve-cursor drain for many consumers — was `key_plane_memo.rs`, `store_feed.rs`, `single_flight.rs`, `memo_attribution.rs`. Store-read economy for the single seat (memory "one canonical on purpose").
- No-route backoff per peer (#794) — was `src/replication/no_route_backoff.rs`
- Replication egress class FIRST / BULK by row family — was `src/replication/egress_class.rs`. Read a row's family; rule 2 forbids parsing; needs a store answer. Belongs with shaping/budget.
- Mesh-config relief, serve tier, retention, known hashes, resolved-state funnel, registry — was `mesh_config.rs`, `serve_tier.rs`, `retention.rs`, `known_hashes.rs`, `resolved_state.rs`, `registry.rs`. Old-protocol scaffolding; probably obsolete, not declared so.
- Storage contention consumption (CC 6.1.5.2 §Q) — was `src/replication/storage_contention.rs`
- Counting directory (every persist call counted, #930) — was `src/replication/counting_directory_930.rs`. Test instrument; may be moot behind the port.
- Delivery mode field processor (#411 §1) — was `src/delivery_mode.rs`
- Touch-claim producer (freshness floor, #411 §2) — was `src/touch_claim.rs`

**Rooms, chat, files, MLS**
- Chat producers and the seal (vocabulary, producers, seal under room key) — was `src/chat.rs`. Plan names carriage only; who produces/seals chat rows in 47 is not stated.
- Room roster producers (cosigned roster change) — was `src/community_roster.rs`. Same: producer side not named.
- Membership by consent: proposal, acceptance, widening, NeedsCosign — was `src/membership.rs` (CC#133). Day-one "invite, accept, admit" is listed (Plan §3) as persist doors; edge's producers not named.
- Membership proposal reaches a stranger invitee and the reply returns (#756) — was membership.rs. Stranger reach of rows depends on the store's audience + first contact.
- Edge-side MLS: persistent per-cohort group, welcome wrap (HPKE + ML-DSA), archive mode, scope state, StorageProvider — was `src/mls/*`. Plan names the outcome ("the room key reaching each member") not whether edge keeps MLS in 47.
- MLS state at rest, rejoin after restart, one boot entry point (#676) — was `src/mls/scope_state.rs`, `src/mls/boot.rs`
- openmls crypto panic isolation + KeyPackage key-length gate (RUSTSEC-2026-0330/0331) — was `src/mls/crypto_panic.rs`. Security fix; returns only if edge keeps MLS.
- Content-encryption occurrence provisioning (#599) — was `src/content_occurrence.rs`
- Group content on blobs: seal and open under RoomKey (#586) — was `src/group_content/*`. "Content rows and key grants" are day one (Plan §3); this seal's owner in 47 is not stated.
- Large files: chunk DAG pull, range read above 64 MiB, publish from a stream, multi-GiB transfer — was `src/files.rs`, `src/blob_swarm/pull.rs`. Plan §3 put "large files" out (47.x), but §5.2 supersedes the out column and does not list them.
- File rename; a file's name opens only with its bytes — was `src/files.rs` (v33)
- Delivery receipts for files (CC 5.3.3.6) — was `src/receipts.rs`. NEK K8 (kernel says what is owed) is an ask, not a 47 plan item.
- Family room and self room (addressable groups of devices) — was `src/family_room.rs`, `src/self_room.rs`, `src/scope_room.rs`
- Contextual integrity record (what was delivered and why) — was `src/contextual_integrity.rs`
- Chat harness DX compile-pin — was docs/CHAT_HARNESS_INTEGRATION.md

**Blobs and large content**
- Adaptive multi-peer chunk scheduler (holder rank, RTT EWMA, endgame, strikes by silence #887) — was `src/blob_swarm/mod.rs`, `chunk_waits.rs`. Plan §3 "The blob swarm (47.x)" is superseded by §5.2, which omits it.
- Pull on attestation; parked pull woken by scope install / by key (#601, #779) — was `blob_swarm/pull.rs`, `key_wake.rs`
- Store gate and persist-backed store policy / gated serve door (#581, #587) — was `blob_swarm/store_gate.rs`, `persist_store_policy.rs`, `persist_source.rs`. Gate decisions should become the store's (rule 4).
- Revocation at the bytes plane (CC 2.3) — was `blob_swarm/revocation.rs`
- Blob-meaning invariant — was `blob_swarm/meaning.rs`
- Durability at every tier for self/family files (#763) — was `blob_swarm/durability.rs`. NEK §2: durability deficit is on persist's delete list, owner unsettled.
- Scope-native blob addressing — was `blob_swarm/scope.rs`
- Fountain swarm runtime, rarest-shard retention, holdings publication, diversity eviction — was `src/swarm/*`, `src/holonomic/swarm_rarity.rs`. Holding claims on persist's delete list (NEK §2); `FountainHoldingClaim` retired from the wire in 44.1.2.
- Holder downweight after misses — was reticulum.rs:1689
- CEG content discipline (consumer full-SHA verify, holder TTL) — was tests only

**Calls and A/V**
- Deterministic ALM topology (holonomic part 3) — was `src/holonomic/deterministic_topology.rs`

**Identity, ownership, trust, accord/halt**
- Relay serves a third party's announced owner-binding at first contact (#752) — was bridge.rs. Tension: Plan §3.2 says "never served by a forwarder" for routes but "a stranger may carry it".
- Baked canonical-genesis bootstrap; bundle serve nodes are bootstrap peers — was edge.rs (#281). `rns.rs` takes bootstrap TCP addresses from config only.
- Build-attestation bundle gate on the durable transport-binding save; CBND frame (#436/#437) — was `src/bundle_gate.rs`, `src/transport/peer_bundle_frame.rs`
- Owned devices of one owner exchange and recover directly (#722/#682) — was reticulum.rs (v34.3)
- Persisted standing: what a restart knows about who it answers for — was `src/transport/persisted_standing.rs`. Likely the store's in 47; not stated.
- Peer obligation: what this node owes a peer (seat roster refresh) — was `src/peer_obligation.rs`. NEK K8 ("owed") is an ask.
- Identity binding Reticulum address <-> steward seed; identity model (#636) — was `src/identity.rs`, `src/transport/identity_model.rs`. Partly replaced by the route row.
- Key boundary scope, cohort scope, testimonial witness wire forms — was `src/key_boundary.rs`, `src/cohort_scope.rs`. JSON wire forms; probably retired with the envelope; not declared.
- CC namespace grammar vendored for replay (#706) — was `src/cc_namespace.rs`. The JSON vectors remain in `vendor/` with no code.
- Short Authentication String (BIP-39 words) — was `src/sas.rs`, `src/sas_wordlist.rs` (#47)
- Contact ladder: announce, discover, request, consent, chat (#552/#554) — was `src/contact.rs`. Plan §3 "the stranger's door" covers device join (§3.1); contact requests are rows; edge's ladder not named.
- Invite gate: receiver budget on unsolicited contact requests — was `src/invite_gate.rs`
- Holonomic aggregation pyramid, multiplicity (R9), wholeness witness, witness chain split, converged view, consent decay — was `src/holonomic/*`. `conformance_vectors/19*` (JCS canonical-bytes vectors) remain with no code.

**Telemetry and observability**
- Every store read names its caller (#971) — was `src/read_caller.rs`
- memo_reads / structure_sizes gauges (45.1.9) — was bridge.rs, observability.rs
- Peer reach (`Edge::peer_reach`: Live/Dialable/Unreachable) — was `src/transport/peer_reach.rs`
- transport_stats / link_list — was reticulum.rs:8300/9186
- Log citations say history vs tracked (#875) — was `tools/log_citations.py`. Script still in `tools/`; test gone.
- Probe-pattern observer (Counter-RII), edge_detection_event rows — was `src/detector/*` (#39)
- Field conformance harness (#411 §5) — was `src/field_conformance.rs`
- Role-matrix gauntlet; AgentMode init; serve tier axis — was `src/role_matrix_gauntlet.rs`, docs/ROLE_MATRIX.md
- Build-manifest extras (EdgeExtras) + emitter bin — was `src/manifest.rs`, `src/bin/emit_edge_extras.rs`
- Debug panic logger (`debug-tools`) — was `src/debug/mod.rs` (#58). Cargo feature survives; module gone.
- Benches (icount gate, loopback, fan-out, rekey) — was `benches/*`. Workflow and gate script remain; benches gone.
- Multi-container mesh harness (`edge_node` bin, bench-mesh) — was `src/bin/edge_node.rs`, `bench-mesh/`. Workflow remains.

**Host bindings and API surface**
- Seeder bridge adapter (#362) — was tests

**Field-hardening fixes (named outages)**
- Live-link FIFO eviction at cap 1024 + single registry mutex wedge (#508) — was reticulum.rs
- A pooled link that closes under a send (#947, 45.1.10) — was reticulum.rs. Comes back with pools.
- Responder link-up timeout named (#1019) — was reticulum.rs
- No receive loop waits on the host (45.2.0); the receive loop never awaits storage (45.3.1 field break, TP §5 P-RECV) — was reticulum.rs, av_call.rs. `driver.rs` awaits store calls inside the per-peer task; the link event loop in `peer.rs` should be checked for the same.
- Refused dial jittered; peer with no dial candidate backs off; NoDialCandidate never marked delivered — was reticulum.rs, outbound.rs. Return with durable send (Plan §1.6) and dial scheduling.
- Announce offload ordering safety (#482) — was reticulum.rs

**Mobile and background behaviour**
- iOS/macOS store opens with no reader pool until a file-backed store has opened — was `src/store_open.rs`. Possibly the host's in 47.

## 2. Full ledger


Path forms: old paths are at `138f5afa` (`src/...`, `tests/...`); "new" means `work/47.0` (f75ea1c8) unless a branch is named; `s47/peer` contains `s47/link` and `s47/replicate` merged. Plan = `CIRISEdge-453/FSD/EDGE_47_CLEAN_MESH.md` at 991dc426 (includes the new §5.2). NEK = `NETWORK_EDGE_AND_KERNEL.md`, TP = `TRANSPORT_PRIMITIVES.md`, INV = `TRANSPORT_INVENTORY.md`, SOTA = `CALLS_SOTA.md`. "BUILT (carried)" means the old file was kept whole in the new tree and is NOT wired to anything new; it counts as BUILT under the brief's definition but is not a rebuild.

### Transport and links

| Feature | Where it was (138f5afa) ; spec | Witness (old) | Status | Notes |
|---|---|---|---|---|
| Reticulum transport over leviculum (node build, destination register, dial, accept, event loop) | `src/transport/reticulum.rs` (30k lines); FSD/CIRIS_EDGE_TRANSPORT.md §7; Plan §3 "Transport" | reticulum_loopback.rs | BUILT: `s47/link:src/mesh/rns.rs`, `src/mesh/link.rs` | Loopback test `src/mesh/rns/tests.rs`. Only TCP server/client interfaces. |
| Transport identity load / adopt-from-file / generate (keystore or 0600 file), destination hash kept | reticulum.rs; memory "two keypairs per node" | reticulum_loopback.rs | BUILT: `s47/link:src/mesh/rns.rs:61-230` | File-to-keystore adoption is a local migration path (see clean check). |
| Named and explicit-hash destinations | reticulum.rs; explicit_hash_addressing (#191/#194) | explicit_hash_addressing.rs | BUILT: `rns.rs` `explicit_destination` | Explicit hash is never announced. |
| Announce (destination + app_data) | reticulum.rs; Plan §1.2 | reticulum_loopback.rs | BUILT: `rns.rs:645 announce()` | Who announces when (placement "as today", Plan §3.2) is not built. |
| Announce-suppression policy, AnnounceControl | `src/announce_suppression.rs` (#175 §3.3, #195) | explicit_hash_addressing.rs | UNACCOUNTED | Plan §3.2 says placement "as today" (announced at federation, unannounced at self) but names no mechanism. |
| Federation directory cache + anti-entropy driver (§3.3 v6) | `src/directory_cache.rs`, `src/directory_cache_driver.rs` | directory_cache_e2e.rs, directory_cache_driver.rs | UNACCOUNTED | Likely superseded by the store; no document says so. |
| Announce rides the link (CANN frame, #627) | `src/transport/announce_frame.rs` | first_contact_ladder_659.rs | BUILT (superseded): `s47/peer:src/mesh/peer.rs` plain Hello (CMHL) carries key record + route row | The dialled end's first frame replaces CANN. |
| Dialler binds responder's on-link announce (#879) | reticulum.rs; RELEASE_NOTES v43.x field fixes | link_seal_e1.rs | BUILT: `peer.rs` bring-up step 3 (route at dialled destination) | By construction. |
| Link rekeyed to its wire id after an establishment retry (#867) | reticulum.rs | link_seal_e1.rs | BUILT: `rns.rs` ("the dial through connect_awaited and the wire-id rekey") | |
| Channel MDU rule; fragmenting above one Channel message (CFRG) | `src/transport/frame_fragment.rs`; reticulum.rs:456 | fragmentation_reassembly.rs, reverse_link_716.rs | BUILT: `src/transport/frame_fragment.rs` used by `rns.rs` | CNAK/RetransmitBuffer ARQ still in the file, unused (INV finding 7; TP §5.2 says delete). |
| Multi-fragment frame on a reverse-path link lands (#716) | reticulum.rs | reverse_link_716.rs | BUILT (by construction): `rns.rs` fragments on any link | No ported witness. |
| Frame carried as a Resource on a reverse-path link (#722) | reticulum.rs Channel-first vs Resource (RET:456/820) | reverse_link_resource_binding_722.rs | UNACCOUNTED | `rns.rs` sends Channel messages only; no Resource carrier. Large rows therefore ride CFRG only. |
| Interfaces beyond TCP: Auto (LAN multicast), UDP, Local (AF_UNIX shared instance), RNode (LoRa), I2P | Cargo `transport-reticulum-*` features; reticulum.rs | leviculum_interface_diversity.rs | PLANNED-47.0: Plan §5.2 item 4 | Cargo.toml in new tree still declares all seven sub-features; `rns.rs` builds TCP only. |
| Packet-radio transport (CIRP frame codec, driver trait, Transport impl) | `src/transport/packet_radio/*`; Cargo `transport-packet-radio` | (unit tests) | PLANNED-47.0: Plan §5.2 item 4 ("interfaces beyond TCP") | Read as covered; it is not a Reticulum interface, so confirm. Feature flag survives with no module. |
| Leviculum forwarding for others (transport mode) | reticulum.rs; README "never stops forwarding" (AV-57) | relay_multi_tier_inner_byte_identity.rs | BUILT: `rns.rs` `enable_transport` | Forward admission/meters below are separate. |
| Forward admission / forward meters (relay tier; load ladder transit reading) | `src/transport/relay_tier.rs`; FSD/CIRIS_MESH.md §1,§3,§4 | alm_mesh_stage2.rs | UNACCOUNTED | Not named in §5.2. |
| Link pool: idle-only reuse, cap 4, dial semaphore 4/destination (#531/#532) | reticulum.rs:3137-3248, 29012-29057 | link_pool_819.rs | UNACCOUNTED | `rns.rs` says "Left out: pools". Related to the "link-storm and dial-claim guards" (§5.2.1) but not the same. |
| Dial pool shrinks: idle pooled links reaped (#819) | reticulum.rs | link_pool_819.rs | PLANNED-47.0: Plan §5.2 item 1 ("a dead link is reaped on both sides") | Same as the field-hardening row. |
| Idle link reaping (dialler side) | reticulum.rs reaper RET:5138 | link_pool_819.rs | BUILT: `rns.rs` `idle_timeout` (5 min) | |
| Link plane separation: a link belongs to one plane (identity / scoped / A/V) (#728) | reticulum.rs:16263-16329 | link_plane_728.rs | UNACCOUNTED | Depends on scope addressing and calls coming back. |
| Suspend / resume in-process (mobile background) | `src/transport/lifecycle.rs` | transport_suspend.rs | BUILT (carried): `src/transport/lifecycle.rs` | `#[allow(dead_code)]`, not wired to `rns.rs`. |
| Network event bus (path events, resource events) | `src/events.rs` (#34) | subscribe_path_events.rs, subscribe_resource_events.rs | UNACCOUNTED | |
| The `Transport` trait and `TransportSendOutcome` / `TransportError` | `src/transport/mod.rs` | many | BUILT (carried): `src/transport/mod.rs:429` | Superseded in substance by `mesh::link::LinkLayer`; the old trait is residue (see stale list). |
| HTTP/HTTPS transport | `src/transport/http.rs`; docs/HTTPS_DEPLOYMENT.md | transport_http_hardening.rs, https_per_messagetype_roundtrip.rs, https_pyedge_init.rs | RETIRED: Plan §3 table and §5.2 | Carried the JSON envelope. |
| LXMF propagation client and host serve path (#169) | `src/transport/lxmf_propagation.rs`, `lxmf_serve.rs` | lxmf_serve/tests.rs | RETIRED: Plan §3 table, §5.2; TP §7.1 | |
| Store-and-forward queue | removed before 138f5afa (CHANGELOG 46.0.0) | — | RETIRED: CHANGELOG 46.0.0; Plan §5.2 | |
| Federation session (hybrid KEX over federation transports) | `src/transport/federation_session.rs` | — | RETIRED: superseded by CTKX v2 (Plan §3.3); INV finding 7 (no production caller) | |
| Multimedia tier transport (#52) | `src/multimedia.rs` | multimedia_tier.rs | UNACCOUNTED | Old v0.20 tier; probably dead, not declared retired. |

### Link security (seal, keying, attribution)

| Feature | Where it was ; spec | Witness | Status | Notes |
|---|---|---|---|---|
| Hybrid transit seal on every frame (E1), per-lane counters, 128-frame replay window | `src/transport/link_seal.rs`; CC 5.3.3.5 E1 | link_seal_e1.rs | BUILT: `src/mesh/seal.rs` (wraps verify 23.8 `seal_frame`/`FrameOpener`, version 0x02) | KATs: `src/mesh/seal/tests.rs` + JSON vector file. |
| Key phases / rekey on a live link | link_seal.rs | link_seal_e1.rs | BUILT: `seal.rs` `rekey`/`retire_previous` | Used by promotion in `peer.rs`. |
| Link key exchange CTKX (mutual X-Wing, v2) | `src/transport/av_transit_handshake.rs` (v1, responder-only); Plan §3.3 | link_seal_e1.rs, av_transit_handshake/tests.rs | BUILT: `src/mesh/handshake.rs` | v1 refused by name. |
| First contact keys with possession only, promoted when the initiator's binding is held | Plan §3.3 | — | BUILT: `handshake.rs` `confirm_promotion`; `peer.rs` steps 5-6 | Fix a1add746: dialler attributed only after promotion. |
| Attribution: a frame is attributed to the peer its verified confirmation names; "sending the answer attributes nothing" | reticulum.rs LINKIDENTIFY + claim; Plan §3.3 | reticulum_av42.rs, rooting_chain_walk.rs | BUILT: `peer.rs` (rules 1-6) | |
| Spoofed announce cannot redirect a node's traffic (AV-42) | `src/transport/attestation.rs`; THREAT_MODEL AV-42 | reticulum_av42.rs | BUILT: `peer.rs` step 3 (route used only if its destination hash equals the dialled one) | |
| Announce attestation (transport identity <-> federation key binding, signed) | `src/transport/attestation.rs` (#15) | reticulum_av42.rs | RETIRED: Plan §3.2 "the separate announce attestation goes" | Plan allows keeping it if removal costs time; it is gone. |
| Static link key custody: X-Wing 32-byte seed; host seed; host decapsulation (vault/hardware) | `src/transport/transit_kex_custody.rs`; Plan §3.3 | offline_route_e1.rs | BUILT: `src/mesh/keys.rs` (`StaticKeySource`) | Plan says default custody is "a seed in the transport-identity keystore"; `keys.rs` default is a seed FILE beside the identity. |
| 64-byte root seed (X25519 + ML-KEM derived separately) of 46 | transit_kex_custody.rs | — | RETIRED: Plan §3.3 "never read again" | |
| Pinned own route for a seat: compare loaded keys + destination hash + row id, refuse to start | Plan §3.3 | sealed_cut_bundle_e1.rs | BUILT: `s47/link:src/mesh/keys.rs` `check_pinned` (4fbdaced) | Not wired to a boot path yet. |
| Onion hop static key source | `src/onion/hop_key.rs` | — | BUILT (slot only): `keys.rs` `NodeLinkKeys::onion_hop` | Use is 47.1. |
| Resolve a peer's transit key | `src/transport/transit_kex_peer.rs` | link_seal_e1.rs | BUILT: `store_port::node_route` + `peer.rs:1283 route_of` | Persist adapter answers `Unavailable` for `node_route` at this pin (`s47/adapter:src/store_port/persist.rs:19`). |
| Pre-seal route fetch (CTKR/CTKA) for a stranger | `src/transport/route_fetch.rs` (CC#172) | link_seal_e1.rs, first_contact_ladder_659.rs | BUILT (superseded): `peer.rs` plain Hello at the dialled end + `CLNK` link-open frame | Plan §3.2 "the dialled node hands its own route row as the link's first frame". |
| Route-fetch backoff per destination (#993) | `src/transport/route_fetch_backoff.rs` | (unit) | UNACCOUNTED | No route fetch now; a dial backoff for destinations that never key is not named. |
| Seal's before-keys hold bound (frames before keys; 256 KiB hold that dropped first Resources) | link_seal.rs LS:161-213; memory "seal hold bound" | link_seal_e1.rs | PLANNED-47.0: Plan §5.2 item 1 | New bring-up closes on any non-handshake frame before keying (`peer.rs` rule 1), so there is no hold to bound yet; confirm the plan item is satisfied by construction. |
| Decapsulation off the event loop, behind a receiver order with stranger/standing admission caps (#947) | `src/transport/link_keying.rs` | link_seal_e1.rs | UNACCOUNTED | `peer.rs` runs `accept` inline in the session; no handshake admission caps (stranger 256 / per-stranger 16). DoS-relevant. |
| Handshake bring-up deadline | link_seal.rs (keying 10 s) | link_seal_e1.rs | BUILT: `peer.rs` `DEFAULT_HANDSHAKE_TIMEOUT_MS` 15 s, promotion 15 s | |
| PQC anchor: a code's PQC commitment binds the key record a dial fetches (#964) | `src/pqc_anchor.rs`; CC 5.3.3.5 item 6 | (unit) | UNACCOUNTED | CHANGELOG 44.1.1 says the fail-closed half is "the v62 handshake's"; Plan §3.3 does not mention it. |
| Hop A/V outer AEAD (second seal on A/V only) | realtime_av.rs, realtime_av_dispatcher.rs | realtime_av_dispatcher_e2e.rs | PLANNED-LATER: Plan §5.2 item 5 (calls) | SOTA P3 proposes folding into E1. |

### NAT and direct links

| Feature | Where it was ; spec | Witness | Status | Notes |
|---|---|---|---|---|
| Direct links via leviculum (punch, upgrade, fall back to relayed) | `src/transport/direct_path.rs`; reticulum.rs | direct_links_805.rs, av_call_nat_805.rs | PLANNED-47.0: Plan §3 table ("direct links as they are") and §5.2 item 3 | `rns.rs`: "Left out: direct links and NAT". |
| Facilitator the host names; facilitator from bundle/bootstrap; facilitator logged by source not address | direct_path.rs; CHANGELOG 45.1.7, 45.1.10, 45.2.0 | direct_links_805.rs | PLANNED-47.0: Plan §5.2 item 3 | |
| Second NAT observer (dial port + 1) | CHANGELOG 45.3.0 | — | PLANNED-47.0: Plan §5.2 item 3 (read as part of "the facilitator") | Not named by itself. |
| One-sided punch | memory "one-sided punch"; Plan §5.2 item 3 | — | PLANNED-47.0: Plan §5.2 item 3 | |
| Address predicate: direct links only with room peers / contacts, not when anonymous; re-read on standing change | CHANGELOG 45.3.0 "Changed" | direct_links_805.rs | PLANNED-47.0: Plan §5.2 item 3 | Who-may-connect reads standing: check against rule 4 when rebuilt. |
| Direct-link proposal held 4 s while the room comes up | CHANGELOG 44.1.1 | direct_links_805.rs | PLANNED-47.0: Plan §5.2 item 3 | |
| No Resource on a link mid-upgrade; reaper leaves a punched link under a live call | CHANGELOG 44.0.0 | direct_links_805.rs | PLANNED-47.0: Plan §5.2 item 3 | |
| Glare / InterfaceLost / HeldTooLong / PeerFellBack retries and labels | CHANGELOG 44.1.0 | direct_links_805.rs | PLANNED-47.0: Plan §5.2 item 3 | |
| Media-path failure report with NAT cause (MediaPathFailed/Restored) | `src/transport/media_path.rs` | av_call_nat_805.rs | PLANNED-LATER: Plan §5.2 item 5 | |

### Shaping and traffic privacy

| Feature | Where it was ; spec | Witness | Status | Notes |
|---|---|---|---|---|
| Link shaping: Poisson emission, constant 1,400 B frames, cover traffic, rho/W budget | `src/transport/link_shaping.rs`; CC 5.4.3; docs/LINK_SHAPING_COST.md | link_shaping_e1.rs, shaping_frame_measure.rs | PLANNED-47.0: Plan §5.2 item 2 | "A layer between the seal and the link layer". |
| Contact lane before sync lane (3:1, no starvation) (#962) | link_shaping.rs | link_shaping_e1.rs | PLANNED-47.0: Plan §5.2 item 2 | The lane classifier read row kinds; under rule 2 it must ask the store. |
| Shaping classes (server/seat/phone-wifi/phone-cellular), device facts, eight-link bound | link_shaping.rs; `src/ffi/uniffi_impl_shaping.rs` | link_shaping_e1.rs | PLANNED-47.0: Plan §5.2 item 2 | Host surface was UniFFI (retired). |
| Shaping referral at the shaped-link bound (SHRF) | `src/transport/shaping_referral.rs` | link_shaping_e1.rs | PLANNED-47.0: Plan §5.2 item 2 | |
| Typed shaping status for hosts | edge.rs `shaping_status` | link_shaping_e1.rs | PLANNED-47.0: Plan §5.2 item 2 | |
| Shaper sends charged to the egress budget once | INV finding 2; TP §5.3 | — | PLANNED-47.0: Plan §5.2 item 2 (was a known defect) | |
| §3.1 community Poisson emission discipline (envelope, budget, fragment, scheduler) | `src/emission/*` (#175 v6.1) | poisson_emission_e2e.rs, fragmentation_reassembly.rs | UNACCOUNTED | Predecessor of link shaping; no document retires it. |
| Scope privacy substrate | `src/scope_privacy.rs` (#175) | scope_privacy_e2e.rs | UNACCOUNTED | |
| Scope-native addressing: room/cohort addresses derived from what members hold, never announced; epoch rotation and retirement (hidden groups) | `src/scope_addressing.rs`, `src/scope_lifecycle.rs`, `src/cohort_addressing.rs` (#499); docs/LIGHTNET_DARKNET.md; README "Groups outsiders cannot see" | scope_echo_default_flip.rs, bench-mesh | UNACCOUNTED | Not named in the plan at all. Address = last non-scope-private destination (memory "scope-native addressing"). |
| A scoped body rides the identity-plane link when no direct path exists (#718, CC 5.4.6 one hop) | reticulum.rs | scoped_body_identity_link_718.rs | UNACCOUNTED | Depends on scope addressing. |
| Metrics carry no address or peer identity | observability.rs; README "Metrics without addresses" | observability_metrics.rs | BUILT (carried): `src/observability.rs`, `src/telemetry.rs` | |

### Onion / anonymous tier

| Feature | Where it was ; spec | Witness | Status | Notes |
|---|---|---|---|---|
| `outfox-xwing-v1` onion packet | `src/onion/packet.rs`; docs/onion_packet_wire.md | (unit) | PLANNED-LATER: Plan §5.2 item 6 (47.1) | |
| Relay step, replay set bound (62,134 tags), exit | `src/onion/relay.rs`; CHANGELOG 44.1.0 | (unit) | PLANNED-LATER: Plan §5.2 item 6 | TP §7.1 defects (exit queue evicts at 64; replay tag burnt before hold) to fix on rebuild. |
| Sender route / policy / pseudonym publication key / tokens / runtime | `src/onion/{sender,policy,pseudonym,tokens,runtime}.rs` | (unit) | PLANNED-LATER: Plan §5.2 item 6 | Walk with sticky guard replaces the layer deal (TP §7.3). |
| Route row onion members (`onion_hop_xwing_pubkey`, `onion_relay` opt-out) | Plan §3.2 | — | PLANNED-LATER: Plan §3.2 ("47.1") | |
| Layer deal (`CLM-onion-layer-deal`) and its TLA+/Lean model | `src/transport/onion_layers.rs`; `formal/onion_layers/` | formal/onion_layers | RETIRED: TP §7.1 (superseded by the walk, CC#202) | `formal/onion_layers/` is still in the new tree. |
| Onion liveness fold | `src/transport/onion_liveness.rs` | — | PLANNED-LATER: Plan §5.2 item 6; TP §7.3 item 7 (cover as probe) | |
| Anonymous node offers no relay; is never referred | CHANGELOG 44.1.0 | — | PLANNED-LATER: Plan §5.2 item 6 | |
| Onion status for hosts (`onion_status`) | edge.rs | — | PLANNED-LATER: Plan §5.2 item 6 | |

### Replication and delivery

| Feature | Where it was ; spec | Witness | Status | Notes |
|---|---|---|---|---|
| Advertise / want / fetch / put by statement id (the row carrier) | `src/replication/{session,protocol,summary,coordinator,scheduler,runtime,bridge}.rs`; Plan §1.4, §5.1 | replication_wire_proptest.rs, kick_three_peers_740.rs | BUILT: `s47/replicate:src/mesh/replicate.rs`, `src/mesh/driver.rs`, frames `src/mesh/frame.rs` (CHAV/CWNT/CROW/CMIS) | Old Summary/Diff/Deliver JSON protocol deleted. |
| A row goes to a peer only when the store says that peer may have it | bridge.rs serve gate chain; Plan §1.5, rule 4 | moves_5_2.rs, group_record_reach_758.rs | BUILT: `replicate.rs` asks `may_receive` at advertise and again at serve | Persist adapter returns `Unavailable` for `may_receive` at this pin, so on persist nothing is advertised yet. |
| A miss never reveals a withheld row | Plan §5.1 | — | BUILT: `frame.rs` CMIS (no reason) | |
| Rows carried byte for byte, never re-encoded | Plan rule 2 | — | BUILT: `store_port.rs` rule 1; `replicate.rs` | Old path re-encoded rows (Plan §5.1). |
| A wait retried, never booked as a refusal | Plan rule 5; FSD/STRUCTURAL_REFUSALS.md | park_fresh_858_tests.rs, typed_refusal_858_tests.rs | BUILT: `replicate.rs` retry set; `driver.rs` (Unavailable waited out) | Two doubtful spots, see clean check (persist.rs:156-164; replicate.rs:835-840). |
| Held rows released when the dependency lands (park + release) (#858) | `src/replication/missing_signer.rs`, bridge park | park_fresh_858_tests.rs | MOVES-OUT: NEK §2 item 3 (parking is storage); port `PutOutcome::Held` | The store holds; edge re-offers on `StoreChanged`. |
| Occurrence before its owner binding re-asked when the binding lands (#776) | bridge.rs | occurrence_before_binding_776_tests.rs | BUILT: `replicate.rs` Waiting retry on `StoreChanged` | Same mechanism as above. |
| Retry disposition of an apply refusal, bounded per-row memory (#544) | `src/replication/refusal_backoff.rs` | (unit) | BUILT: `replicate.rs` `retry_wants`, `max_retries`, `given_up` | |
| Convergence under loss and reordering (DST) | `src/replication/sim.rs` (#414) | proptest-regressions/replication/sim.txt | BUILT: `replicate.rs:1440` (random order, any single frame dropped), `driver.rs:694` three nodes | Plan §6 witness. The old proptest regression file is orphaned in the new tree. |
| Three-node witness on the in-memory store | Plan §5 stream T | — | BUILT: `driver.rs:694`, `peer/tests.rs:903` | Not yet end to end (link + peer + replicate in one test). |
| Late joiner gets the group's history (#968) | bridge.rs | late_joiner_968.rs | BUILT (by construction): each session advertises its feed from the start | No witness ported. |
| Durable send of own rows, retry every wait | `src/outbound.rs`, `ffi/outbound_ops.rs`; FSD/EDGE_OUTBOUND_QUEUE.md; Plan §1.6 | tools/scenarios/durable_send_*.py | PLANNED-47.0: Plan §1.6; NEK §3.2 (derived, not stored) | Port lacks the Plan §4 verbs `enqueue_own`, `ack`, `own_rows`. |
| Range fingerprints (avoid re-advertising after restart) | `src/replication/range_fp.rs` (step A, passive, off by default) | rf_step_a_tests.rs | PLANNED-LATER: Plan §5.1 ("owed, not day one") | |
| Round correlation (CRPL v3 frame, round ids) | `src/replication/wire_frame.rs`; FSD/REPLICATION_ROUND_CORRELATION.md | (unit) | RETIRED: Plan §5.1 (old replication deleted whole) | No rounds in the new exchange. |
| Replication wire format v1 (JSON Summary/Diff/Deliver) | FSD/REPLICATION_WIRE_FORMAT_V1.md | replication_wire_proptest.rs | RETIRED: Plan rule 1, §5.1 | |
| 15 EnvelopeKinds, per-kind planes | `src/replication/protocol.rs`; FSD/CIRIS_EDGE_TRANSPORT.md §2 | — | RETIRED: Plan §5.1 (one feed of statements) | `src/envelope_kind.rs` still carried for telemetry labels. |
| Subject Pull (bounded serve ledgers) and the bundle required set by subject Pull (#881) | `src/replication/subject_pull.rs`; bridge.rs | subject_pull_apply_tests.rs | MOVES-OUT: NEK §2 item 1 (subject pull and bundle required set are edge's own versions of `route`) | Edge keeps only "the want-set and pull protocol" (NEK §1). |
| Serve/advertise policy, consent-gated routes, CC 5.2 "what moves to a peer", trace recipient consent, rooted floor, first-contact narrowing, accord relay rule | `src/replication/serve_policy.rs`, `accord_relay_gate.rs`, bridge.rs | moves_5_2.rs, trace_recipient_consent.rs | MOVES-OUT: Plan rule 4; NEK §2, §3.2 | Deleted, not ported (rule 4). |
| Group record reaches only members and live invitees (#758); public group reaches everyone (#762) | bridge.rs | group_record_reach_758.rs, public_group_reach_762.rs | MOVES-OUT: Plan rule 4 (store's audience) | |
| Holdings index: receive diff answered from memory (#971) | `src/replication/holdings_index.rs` | holdings_index_971_tests.rs | MOVES-OUT (read as): store `has` (Plan §4) | No document assigns the memory index; it was a seat-load fix. |
| Idle round costs zero store reads (min reads, #971) | key_plane_memo.rs, store_feed.rs, single_flight.rs | idle_round_cost_971.rs | UNACCOUNTED | `driver.rs` re-reads the feed on refresh; no idle-cost property stated in the plan. |
| Key-plane listing memo, send-set memo, one serve-cursor drain for many consumers | `key_plane_memo.rs`, `store_feed.rs`, `single_flight.rs`, `memo_attribution.rs` | key_plane_memo_930_tests.rs | UNACCOUNTED | Store-read economy for the single seat (memory "one canonical on purpose"). |
| No-route backoff per peer (#794) | `src/replication/no_route_backoff.rs` | no_route_backoff_794_tests.rs | UNACCOUNTED | |
| First-contact retry: a plane dropped unattributed is re-asked soon (#968 wait A); bootstrap order (#402) | scheduler.rs, bootstrap_order_tests.rs | first_contact_retry_968_tests.rs | BUILT (by construction): `peer.rs` rule 3 (unattributed row frames dropped, peer repeats) | Repeat cadence is the driver's refresh. |
| Responder reply lane: a held reply never holds the frames behind it (#943) | `src/replication/reply_lane.rs` | responder_drain_943.rs | BUILT (partly): `driver.rs` outbox ("sends never block the task") | Per-link ordering on one Channel remains. |
| Sweep-permit deadlock (#998), three-peer blocking-pool deadlock (v35), kicked round with three peers (#740) | bridge.rs, runtime.rs | kick_three_peers_740.rs | BUILT (by construction): `driver.rs` (no cross-peer locks; "two peers each blocked on the other cannot deadlock") | |
| Wrap courier: a minter carries key-grant wraps to a member that is not its peer (star rooms) | `src/replication/wrap_courier.rs` | (bridge tests) | PLANNED-47.0: Plan §3 table ("the room key reaching each member") | Mechanism not named; flat relay through peers (`driver.rs:694`) may cover it. |
| Pending KeyGrant emitter; late device gets the epoch key (#768) | `src/replication/key_grant_emitter.rs` | late_device_768_tests.rs | PLANNED-47.0: Plan §3 table | Who emits grants in v62 is not stated (Plan §7 risk). |
| Replication egress class FIRST / BULK by row family | `src/replication/egress_class.rs` | (unit) | UNACCOUNTED | Read a row's family; rule 2 forbids parsing; needs a store answer. Belongs with shaping/budget. |
| Mesh-config relief, serve tier, retention, known hashes, resolved-state funnel, registry | `mesh_config.rs`, `serve_tier.rs`, `retention.rs`, `known_hashes.rs`, `resolved_state.rs`, `registry.rs` | (unit) | UNACCOUNTED | Old-protocol scaffolding; probably obsolete, not declared so. |
| Cosign rows, act ref, held-equivalent, unheld-target withdraws park (persist #1252) | cosign_1252_tests.rs, `wire_ref.rs` | cosign_1252_tests.rs | MOVES-OUT: Plan rule 2 (rows opaque; store decides) | |
| Attestation column binding into the signed envelope | `src/replication/attestation_bind.rs` | — | RETIRED: Plan rule 2 ("never wraps one in a second signature") | |
| Storage contention consumption (CC 6.1.5.2 §Q) | `src/replication/storage_contention.rs` | — | UNACCOUNTED | |
| Counting directory (every persist call counted, #930) | `src/replication/counting_directory_930.rs` | — | UNACCOUNTED | Test instrument; may be moot behind the port. |
| Delivery mode field processor (#411 §1) | `src/delivery_mode.rs` | — | UNACCOUNTED | |
| Touch-claim producer (freshness floor, #411 §2) | `src/touch_claim.rs` | — | UNACCOUNTED | |
| Typed messages: FederationAnnouncement + Mandatory delivery, steward fan-out, ContentFetch/Body/Miss, opaque events, tier-3 fetch_content/feed | `src/messages/mod.rs`, `src/handler.rs`, edge.rs `send_mandatory/send_federation` | federation_announcement.rs, steward_topology.rs, content_fetch.rs, opaque_conformance.rs, tier3_fetch_content_and_feed.rs | RETIRED: Plan §3 table ("typed-message dispatch built on [the envelope]"), §5.2 | `observability.rs:83` still counts `OpaqueEvent`/`FederationAnnouncement`. |
| Signed JSON envelope + verify pipeline at dispatch_inbound | `src/messages/mod.rs`, `src/verify.rs` | trust_short_circuit.rs, accord_carrier_verify.rs | RETIRED: Plan rule 1-2, §5.2 | Row verification is the store's door (NEK §1). |

### Rooms, chat, files, MLS

| Feature | Where it was ; spec | Witness | Status | Notes |
|---|---|---|---|---|
| A room's rows and key grants carried and replicated like any row | bridge.rs; Plan §3 table | chat_message_federates.rs, pair_room_consent_955.rs | PLANNED-47.0: Plan §3 table | Carriage itself is BUILT (`replicate.rs`); the room witnesses are not. |
| Re-key on removal | community_roster.rs, cohort_group.rs; Plan §3 table | chat_two_person_community.rs | PLANNED-47.0: Plan §3 table | |
| Replies, flat threads, reactions | `src/chat.rs`; CHANGELOG 45.1.7 | chat_message_federates.rs | PLANNED-47.0: Plan §3 table ("replies") | Reactions are not named. |
| Chat producers and the seal (vocabulary, producers, seal under room key) | `src/chat.rs` | chat_message_federates.rs, chat_two_person_community.rs | UNACCOUNTED | Plan names carriage only; who produces/seals chat rows in 47 is not stated. |
| Room roster producers (cosigned roster change) | `src/community_roster.rs`; FSD/QUORUM_AND_PENDING_DECISIONS.md §1 | quorum_carriage_v44.rs | UNACCOUNTED | Same: producer side not named. |
| Membership by consent: proposal, acceptance, widening, NeedsCosign | `src/membership.rs` (CC#133) | pair_room_consent_955.rs, membership_first_contact_756.rs | UNACCOUNTED | Day-one "invite, accept, admit" is listed (Plan §3) as persist doors; edge's producers not named. |
| Membership proposal reaches a stranger invitee and the reply returns (#756) | membership.rs; FSD/FIRST_CONTACT.md §2.4 | membership_first_contact_756.rs | UNACCOUNTED | Stranger reach of rows depends on the store's audience + first contact. |
| Decision rows: event and cursor for the host's pending-decision queue | `src/decision_rows.rs` | quorum_carriage_v44.rs | BUILT (carried): `src/decision_rows.rs` (`#[allow(dead_code)]`) | Not wired. |
| Edge-side MLS: persistent per-cohort group, welcome wrap (HPKE + ML-DSA), archive mode, scope state, StorageProvider | `src/mls/*` | welcome_wrap_e2e.rs, storage_provider_e2e.rs | UNACCOUNTED | Plan names the outcome ("the room key reaching each member") not whether edge keeps MLS in 47. |
| MLS state at rest, rejoin after restart, one boot entry point (#676) | `src/mls/scope_state.rs`, `src/mls/boot.rs`; FSD/MLS_STATE_AT_REST.md | (unit) | UNACCOUNTED | |
| openmls crypto panic isolation + KeyPackage key-length gate (RUSTSEC-2026-0330/0331) | `src/mls/crypto_panic.rs` | libcrux_cross_version_822.rs | UNACCOUNTED | Security fix; returns only if edge keeps MLS. |
| Content-encryption occurrence provisioning (#599) | `src/content_occurrence.rs` | group_content_end_to_end.rs | UNACCOUNTED | |
| Group content on blobs: seal and open under RoomKey (#586) | `src/group_content/*`; FSD/GROUP_CONTENT_ON_BLOBS.md | group_content_end_to_end.rs | UNACCOUNTED | "Content rows and key grants" are day one (Plan §3); this seal's owner in 47 is not stated. |
| Files on rows (a file small enough to ride rows) | `src/files.rs`; FSD/CONTENT_TRANSFER.md §9 | family_files_wire_736.rs | PLANNED-47.0: Plan §3 table | |
| Large files: chunk DAG pull, range read above 64 MiB, publish from a stream, multi-GiB transfer | `src/files.rs`, `src/blob_swarm/pull.rs` | bigfile_739.rs, file_range_read_737.rs, file_publish_stream_744.rs, self_dag_field_path_717.rs | UNACCOUNTED | Plan §3 put "large files" out (47.x), but §5.2 supersedes the out column and does not list them. |
| File rename; a file's name opens only with its bytes | `src/files.rs` (v33) | — | UNACCOUNTED | |
| Delivery receipts for files (CC 5.3.3.6) | `src/receipts.rs` | delivery_receipts_738.rs | UNACCOUNTED | NEK K8 (kernel says what is owed) is an ask, not a 47 plan item. |
| Family room and self room (addressable groups of devices) | `src/family_room.rs`, `src/self_room.rs`, `src/scope_room.rs` | family_files_wire_736.rs | UNACCOUNTED | |
| Contextual integrity record (what was delivered and why) | `src/contextual_integrity.rs` | — | UNACCOUNTED | |
| Chat harness DX compile-pin | docs/CHAT_HARNESS_INTEGRATION.md | chat_harness_dx.rs | UNACCOUNTED | |

### Blobs and large content

| Feature | Where it was ; spec | Witness | Status | Notes |
|---|---|---|---|---|
| Adaptive multi-peer chunk scheduler (holder rank, RTT EWMA, endgame, strikes by silence #887) | `src/blob_swarm/mod.rs`, `chunk_waits.rs` | blob_swarm_scheduler.rs | UNACCOUNTED | Plan §3 "The blob swarm (47.x)" is superseded by §5.2, which omits it. |
| Pull on attestation; parked pull woken by scope install / by key (#601, #779) | `blob_swarm/pull.rs`, `key_wake.rs` | chunk_grants_779_tests.rs, park_unfetched_tests.rs | UNACCOUNTED | |
| Store gate and persist-backed store policy / gated serve door (#581, #587) | `blob_swarm/store_gate.rs`, `persist_store_policy.rs`, `persist_source.rs` | blob_serve_gated.rs, blob_federation_e2e.rs | UNACCOUNTED | Gate decisions should become the store's (rule 4). |
| Revocation at the bytes plane (CC 2.3) | `blob_swarm/revocation.rs` | dag_gone_terminal_tests.rs | UNACCOUNTED | |
| Blob-meaning invariant | `blob_swarm/meaning.rs` | (unit) | UNACCOUNTED | |
| Durability at every tier for self/family files (#763) | `blob_swarm/durability.rs`; README "Files that outlive a lost phone" | durability_763_tests.rs | UNACCOUNTED | NEK §2: durability deficit is on persist's delete list, owner unsettled. |
| Scope-native blob addressing | `blob_swarm/scope.rs` | — | UNACCOUNTED | |
| Fountain swarm runtime, rarest-shard retention, holdings publication, diversity eviction | `src/swarm/*`, `src/holonomic/swarm_rarity.rs` | swarm_runtime_e2e.rs, swarm_converger_e2e.rs | UNACCOUNTED | Holding claims on persist's delete list (NEK §2); `FountainHoldingClaim` retired from the wire in 44.1.2. |
| Holder downweight after misses | reticulum.rs:1689 | — | UNACCOUNTED | |
| CEG content discipline (consumer full-SHA verify, holder TTL) | tests only | ceg_content_discipline.rs | UNACCOUNTED | |

### Calls and A/V

| Feature | Where it was ; spec | Witness | Status | Notes |
|---|---|---|---|---|
| Host call API (`Call::join`, events, pulls) | `src/transport/av_call.rs`; FSD/AV_CALL_API.md | av_call_805.rs | PLANNED-LATER: Plan §5.2 item 5 | |
| A call is an attestation (one row per attendee) | av_call.rs; `chat:call:v1` | av_call_record_805.rs | PLANNED-LATER: Plan §5.2 item 5 | |
| Call media keys (room HKDF DEK per stream/epoch), keep wrapper (two distributors) | `av_call_key.rs`, `av_keep.rs` | av_keep/tests.rs | PLANNED-LATER: Plan §5.2 item 5 | |
| Chunk source authentication (Ed25519 trailer, signed binding) | `av_chunk_auth.rs`; docs/av_chunk_auth_wire.md | av_chunk_auth/tests.rs | PLANNED-LATER: Plan §5.2 item 5 | |
| Frame fragmentation before the seal (rc18) | `av_call/frame.rs` | av_call/frame_tests.rs | PLANNED-LATER: Plan §5.2 item 5 | |
| ALM controller: admission, selector, path meter, peer health, CALM wire, decision log | `realtime_av_alm/controller/*`; docs/AV_ALM_DESIGN.md, docs/alm_calm_wire.md | alm_mesh_stage2.rs | PLANNED-LATER: Plan §5.2 item 5 | |
| Member relays, slow start, stall shed, receiver moves (RM1-RM7), kept-child recovery, probe after drain | av_call/alm.rs, rxmove.rs; CHANGELOG 45.2.0 | alm_mesh_stage2.rs | PLANNED-LATER: Plan §5.2 item 5 | |
| Backlog STAMP (C3 0x08), offer-as-life, verified stale chunk witness | CHANGELOG 45.3.0 | alm_mesh_stage2.rs | PLANNED-LATER: Plan §5.2 item 5 | |
| Row STALE / row AGE (800 ms live-media bound) | av_call.rs | alm_mesh_stage2.rs | PLANNED-LATER: Plan §5.2 item 5 | |
| Egress budget: delay-based AIMD rate R, class priority, bulk floor, FIRST class (45.3.0/45.3.1) | `src/transport/egress_budget.rs` | (unit) | BUILT (carried): `src/transport/egress_budget.rs` | Unwired. Plan §5.2 item 5: "the budget controller" after the tag unless ready. Fed only by calls (INV §(e)). |
| KeyframeWanted event, media_budget_bps pull | av_call.rs | — | PLANNED-LATER: Plan §5.2 item 5 | |
| Per-leg call telemetry (`call_legs`) | `src/telemetry/call_legs.rs`, `av_call/legs.rs` | (unit) | BUILT (carried): `src/telemetry/call_legs.rs` | Calls are gone; the telemetry file remains. |
| A/V sink on the live node; A/V attribution off the loop; leg choice; datagram lane | `av_sink.rs`, `av_attribution.rs`, `av_leg_choice.rs` | av_spine_live_node_805.rs | PLANNED-LATER: Plan §5.2 item 5 | |
| A/V producer backpressure (CongestionRegistry from leviculum PeerCongested) | `src/transport/av_backpressure.rs` | — | BUILT (carried): `src/transport/av_backpressure.rs` | `PeerBackoff` inside is slated for deletion (TP §5.2). |
| A/V scoped addressing | `src/av_addressing.rs` | — | PLANNED-LATER: Plan §5.2 item 5 | Depends on scope addressing (UNACCOUNTED). |
| Realtime A/V MLS (per-stream X-Wing MLS DEK scheme) and session rekey | `realtime_av_mls.rs`, `realtime_av_session.rs` | realtime_av_spine_e2e.rs | PLANNED-LATER: Plan §5.2 item 5 | INV §(a)16: second DEK scheme; may belong to the older stack. |
| Realtime A/V dispatcher and runtime (layer-2 wire driver) | `realtime_av_dispatcher.rs`, `realtime_av_runtime.rs`, `realtime_av.rs` | realtime_av_dispatcher_e2e.rs | PLANNED-LATER: Plan §5.2 item 5 | |
| Codecs: AV1 (rav1e/dav1d), Opus voice | `realtime_av_codec/{av1,opus_voice}.rs`; Cargo `codec-*` | (unit) | PLANNED-LATER: Plan §5.2 item 5 | Cargo features `codec-*` survive with no module. |
| RaptorQ fountain on the call path; Opus PLC | `realtime_av_codec/fountain.rs` | — | RETIRED: TP §5.2 ("the fountain codec and concealment on the call path") | |
| Older A/V stack: spine, relay forwarder (SFU), leg choice, heal, join, capacity advert, capacity estimator, delivered accounting, transit gate | `av_spine.rs`, `realtime_av_relay.rs`, `realtime_av_alm/{capacity,capacity_estimator,delivered,heal,join,transit_gate}.rs` | realtime_av_spine_e2e.rs, relay_multi_tier_inner_byte_identity.rs | RETIRED: TP §5.2; Plan §3 ("the older call stack's leaves") | |
| ALM closed-loop simulator and performance sim | `realtime_av_alm/{closed_loop_sim,sim}.rs` | — | PLANNED-LATER: Plan §5.2 item 5 | |
| Deterministic ALM topology (holonomic part 3) | `src/holonomic/deterministic_topology.rs` | — | UNACCOUNTED | |

### Identity, ownership, trust, accord/halt

| Feature | Where it was ; spec | Witness | Status | Notes |
|---|---|---|---|---|
| Open a store and boot with the node's identity | edge.rs, `src/store_open.rs`; Plan §1.1 | test_anchor_e2e.rs | PLANNED-47.0: Plan §1.1 | No boot entry point in the new tree; port adapter wraps an open `Engine` (`s47/adapter`). |
| Store port: put/apply/get/has/since/may_receive/audience/node_route/node_at | Plan §4 | — | BUILT: `src/store_port.rs`, `src/store_port/mem.rs`, `s47/adapter:src/store_port/persist.rs` | Persist adapter answers `Unavailable` for may_receive, audience, node_route, node_at, routes_changed_since. |
| The node's route row (identity:occurrence with `transport_destination`, `transit_xwing_pubkey`), signed by edge through Verify, two statements | `src/transport/self_route.rs` (#406); Plan §3.2 | offline_route_e1.rs, route_table_e2e.rs | PLANNED-47.0: Plan §3.2 | No signer in the new tree. Plan §7: who signs it in v62 is open. |
| Route row supersession / withdraws; a node returning on a new transport identity (#1004) | self_route.rs; CHANGELOG 45.1.4 | route_table_e2e.rs | PLANNED-47.0: Plan §3.2 | |
| Route placement: owned node's route handed by owner or node, never by a forwarder | Plan §3.2 | owned_devices_route_682.rs | PLANNED-47.0: Plan §3.2 | |
| Relay serves a third party's announced owner-binding at first contact (#752) | bridge.rs; FSD/FIRST_CONTACT.md §2.3 I21 | relay_roster_752.rs | UNACCOUNTED | Tension: Plan §3.2 says "never served by a forwarder" for routes but "a stranger may carry it". |
| Exchange own key record, occurrence and route row on link up | Plan §1.3 | — | BUILT: `peer.rs` (plain Hello at dialled end, sealed Hello from dialler) | Plan §5.1 says the Hello is a sealed-link frame; here the dialled end's is plain (see clean check). |
| Device-join request (CREQ/CRSP), rates before signature, 30 s timeout | `src/first_contact.rs` (opaque plane #683); Plan §3.1 | first_contact_opaque_683.rs | BUILT: `src/mesh/request.rs`, `src/mesh/frame.rs` | Host handler not wired; no end-to-end witness. |
| Rooting a peer (Rooted vs Advisory), recursive trust bootstrap, trust recursion depth | reticulum.rs, `src/holonomic/recursive_trust_bootstrap.rs` | rooting_chain_walk.rs, trust_recursion_depth_wired.rs, attributed_allegiance_659.rs | PLANNED-47.0: Plan §1.2 ("roots a peer") | NEK §6: three "is rooted" implementations, a defect to fix; should be one store answer. |
| Baked canonical-genesis bootstrap; bundle serve nodes are bootstrap peers | edge.rs (#281); CHANGELOG 45.0.0 | genesis_bootstrap.rs, canonical_peer.rs | UNACCOUNTED | `rns.rs` takes bootstrap TCP addresses from config only. |
| Build-attestation bundle gate on the durable transport-binding save; CBND frame (#436/#437) | `src/bundle_gate.rs`, `src/transport/peer_bundle_frame.rs` | sealed_cut_bundle_e1.rs | UNACCOUNTED | |
| Test-anchor relaxation (feature `test-anchor`) | Cargo; persist | test_anchor_e2e.rs | BUILT (flag only): Cargo `test-anchor` | No new test uses it. |
| Accord rows / the halt carried first | `accord_relay_gate.rs`; Plan §3 table ("the halt carried first") | accord_carrier_verify.rs | PLANNED-47.0: Plan §3 table | Carry-first ordering is not in `replicate.rs` (feed order only). |
| AccordCarrier 2-of-3 multisig verification at dispatch | verify.rs (#19) | accord_carrier_verify.rs | MOVES-OUT: NEK §1 (row bytes are persist's and Verify's) | |
| Owned devices of one owner exchange and recover directly (#722/#682) | reticulum.rs (v34.3) | owned_devices_route_682.rs | UNACCOUNTED | |
| Actor vs node transport identity (#541 `use_node_identity`) | reticulum.rs | — | PLANNED-47.0: Plan §3.2 (row signed by identity and node key) | |
| Persisted standing: what a restart knows about who it answers for | `src/transport/persisted_standing.rs` | standing_fold_cost_v44.rs | UNACCOUNTED | Likely the store's in 47; not stated. |
| Peer obligation: what this node owes a peer (seat roster refresh) | `src/peer_obligation.rs`; FSD/CIRIS_MESH.md §7.1 | — | UNACCOUNTED | NEK K8 ("owed") is an ask. |
| Identity binding Reticulum address <-> steward seed; identity model (#636) | `src/identity.rs`, `src/transport/identity_model.rs` | — | UNACCOUNTED | Partly replaced by the route row. |
| Key boundary scope, cohort scope, testimonial witness wire forms | `src/key_boundary.rs`, `src/cohort_scope.rs`; tests | key_boundary_scope.rs, cohort_scope_refusal.rs, testimonial_witness_round_trip.rs | UNACCOUNTED | JSON wire forms; probably retired with the envelope; not declared. |
| CC namespace grammar vendored for replay (#706) | `src/cc_namespace.rs`; `vendor/constitution/*.json` | (unit) | UNACCOUNTED | The JSON vectors remain in `vendor/` with no code. |
| Family gates (which edge gates apply to a family) | `src/family_gates.rs` | — | MOVES-OUT: Plan rule 4 | |
| Short Authentication String (BIP-39 words) | `src/sas.rs`, `src/sas_wordlist.rs` (#47) | (unit) | UNACCOUNTED | |
| Contact ladder: announce, discover, request, consent, chat (#552/#554) | `src/contact.rs` | first_contact_ladder_659.rs | UNACCOUNTED | Plan §3 "the stranger's door" covers device join (§3.1); contact requests are rows; edge's ladder not named. |
| Invite gate: receiver budget on unsolicited contact requests | `src/invite_gate.rs` | — | UNACCOUNTED | |
| Holonomic aggregation pyramid, multiplicity (R9), wholeness witness, witness chain split, converged view, consent decay | `src/holonomic/*`; MISSION §12 | conformance_vectors_v19_7.rs, witness_chain_split.rs | UNACCOUNTED | `conformance_vectors/19*` (JCS canonical-bytes vectors) remain with no code. |

### Load, budgets, back-pressure

| Feature | Where it was ; spec | Witness | Status | Notes |
|---|---|---|---|---|
| Service ladder (full ops -> audio+files -> ...) | `src/load_ladder.rs`; FSD/CIRIS_MESH.md §7 | (unit) | BUILT (carried): `src/load_ladder.rs` | Plan §5.2 item 2 wires it to shaping. |
| Host shed levers (leased) | `src/load_levers.rs`; CIRIS_MESH §7.7 | (unit) | BUILT (carried): `src/load_levers.rs` | Plan §5.2 item 2. |
| One keyed rate limiter (fair eviction) | `src/rate_limit.rs`; docs/FSD_RATE_LIMIT.md | (unit) | BUILT (carried): `src/rate_limit.rs` | `mesh/request.rs` uses its own windows, not this. |
| Reachability tracker (per-medium) | `src/reachability.rs` (#29) | reachability_integration.rs | BUILT (carried): `src/reachability.rs` (`#[allow(dead_code)]`) | |
| Embedded fold thread budget | `src/runtime_budget.rs` (#583) | — | BUILT (carried): `src/runtime_budget.rs` | |
| Frame body caps; allocation-bounded decode | frame_fragment.rs (8 MiB authority) | — | BUILT: `src/mesh/frame.rs` (bounded decoder), `seal.rs` FrameTooLarge | |
| Replication gates/inbox/round permits, reply budget 4x512 KiB | scheduler.rs, reply_lane.rs | — | RETIRED (replaced): `replicate.rs` in-flight caps and backlog | |

### Telemetry and observability

| Feature | Where it was ; spec | Witness | Status | Notes |
|---|---|---|---|---|
| EdgeMetrics, OTLP metrics, health probes, structured logs | `src/observability.rs` | observability_metrics.rs, observability_tracing.rs | BUILT (carried): `src/observability.rs` | Mostly series of deleted code. |
| Telemetry catalogue (v44) | `src/telemetry.rs`; docs/TELEMETRY_CATALOGUE.md | telemetry/tests.rs | BUILT (carried): `src/telemetry.rs`; new mesh tokens go through it | |
| Bytes on the wire by transport and plane; links and peers census (#1025) | `src/wire_bytes.rs`, `src/link_census.rs` | — | BUILT (carried): both files; `frame.rs` uses `wire_bytes` | |
| Every store read names its caller (#971) | `src/read_caller.rs` | caller_attribution_seat_load.rs | UNACCOUNTED | |
| memo_reads / structure_sizes gauges (45.1.9) | bridge.rs, observability.rs | memo_attribution_1019x.rs | UNACCOUNTED | |
| Peer reach (`Edge::peer_reach`: Live/Dialable/Unreachable) | `src/transport/peer_reach.rs` | — | UNACCOUNTED | |
| transport_stats / link_list | reticulum.rs:8300/9186 | links_ffi.rs | UNACCOUNTED | |
| Log throttle for attacker-triggerable log sites | `src/log_throttle.rs` (#317) | (unit) | BUILT (carried): `src/log_throttle.rs` | |
| Log citations say history vs tracked (#875) | `tools/log_citations.py` | log_citations.rs | UNACCOUNTED | Script still in `tools/`; test gone. |
| Probe-pattern observer (Counter-RII), edge_detection_event rows | `src/detector/*` (#39) | probe_pattern_observer_integration.rs | UNACCOUNTED | |
| Field conformance harness (#411 §5) | `src/field_conformance.rs` | — | UNACCOUNTED | |
| Role-matrix gauntlet; AgentMode init; serve tier axis | `src/role_matrix_gauntlet.rs`, docs/ROLE_MATRIX.md | agent_mode_init.rs | UNACCOUNTED | |
| Build-manifest extras (EdgeExtras) + emitter bin | `src/manifest.rs`, `src/bin/emit_edge_extras.rs`; FSD/CIRIS_EDGE.md §9 | — | UNACCOUNTED | |
| Debug panic logger (`debug-tools`) | `src/debug/mod.rs` (#58) | — | UNACCOUNTED | Cargo feature survives; module gone. |
| Benches (icount gate, loopback, fan-out, rekey) | `benches/*`; `.github/scripts/icount_gate.py` | bench.yml | UNACCOUNTED | Workflow and gate script remain; benches gone. |
| Multi-container mesh harness (`edge_node` bin, bench-mesh) | `src/bin/edge_node.rs`, `bench-mesh/` | bench-mesh.yml | UNACCOUNTED | Workflow remains. |

### Host bindings and API surface

| Feature | Where it was ; spec | Witness | Status | Notes |
|---|---|---|---|---|
| Rust crate API | `src/lib.rs`, `src/edge.rs` | — | BUILT (partly): `src/lib.rs` exports mesh + store_port | No top-level `Edge` construct. |
| Python binding (PyO3) and two-wheel capsules (kept directory, outbound ops, kept views) | `src/ffi/pyo3.rs`, `ffi/kept_*.rs`, `ffi/outbound_ops.rs` | kept_directory_current.rs, no_concrete_persist_in_binding.rs, cohab_verify_in_persist_so.rs | RETIRED: Plan §3 table, §5.2; CHANGELOG 45.1.10 | |
| UniFFI Kotlin/Swift bindings; Android .so and iOS xcframework | `src/ffi/uniffi_*.rs`, `udl/`, `bindings/` | links_ffi.rs, routing_ffi.rs, peer_mutation_ffi.rs | RETIRED: Plan §5.2 ("the Python and UniFFI bindings") | README "Distribution" still promises them. What a mobile host links instead is not stated anywhere. |
| Links / routing table / peer mutation FFI; background pruner | uniffi_impl_links.rs, uniffi_impl_routing.rs | links_ffi.rs, routing_ffi.rs, pruner_lifecycle.rs | RETIRED: Plan §5.2 (with UniFFI) | The Rust-side capability (link list, routes) is UNACCOUNTED separately above. |
| Seeder bridge adapter (#362) | tests | seeder_bridge.rs | UNACCOUNTED | |

### Field-hardening fixes (named outages)

| Feature | Where it was ; spec | Witness | Status | Notes |
|---|---|---|---|---|
| Seated canonical always announces (10-17 KEX outage) | reticulum.rs; memory "seated canonical must announce" | — | PLANNED-47.0: Plan §5.2 item 1 | |
| Contact info is live, never last-stamped | self_route.rs dial hints; memory "live contact info" | — | PLANNED-47.0: Plan §5.2 item 1 | |
| A dead link is reaped on both sides (#819 dialler, #853 responder inbound reap) | reticulum.rs | inbound_reap_853.rs, link_pool_819.rs | PLANNED-47.0: Plan §5.2 item 1 | `rns.rs` reaps idle links; the dead-but-not-idle case is the stall guard. |
| Link-storm guard (#855/#856 initiator link storm) | reticulum.rs | — | PLANNED-47.0: Plan §5.2 item 1 | |
| Dial-publish claim race guard | reticulum.rs; memory "dial-publish claim race" | — | PLANNED-47.0: Plan §5.2 item 1 | |
| Seal before-keys hold bound | link_seal.rs | link_seal_e1.rs | PLANNED-47.0: Plan §5.2 item 1 | Also listed under link security. |
| Link stall guard: a link whose Channel acknowledges nothing stops being chosen; held while peer alive (#926, 45.2.0) | `src/transport/link_stall.rs` | link_stall_926.rs | BUILT (carried): `src/transport/link_stall.rs` | Unwired. Not named in §5.2 item 1. |
| Live-link FIFO eviction at cap 1024 + single registry mutex wedge (#508) | reticulum.rs | — | UNACCOUNTED | |
| A pooled link that closes under a send (#947, 45.1.10) | reticulum.rs | link_pool_819.rs | UNACCOUNTED | Comes back with pools. |
| Responder link-up timeout named (#1019) | reticulum.rs | — | UNACCOUNTED | |
| No receive loop waits on the host (45.2.0); the receive loop never awaits storage (45.3.1 field break, TP §5 P-RECV) | reticulum.rs, av_call.rs | — | UNACCOUNTED | `driver.rs` awaits store calls inside the per-peer task; the link event loop in `peer.rs` should be checked for the same. |
| Keyframe burst no longer overruns a busy receiver (data-plane event channel 1024) | reticulum.rs:276 | — | BUILT: `rns.rs` `EVENT_CAPACITY` 1024 | |
| Span guard across await (canonical stack overflow, v38.1.1) | replication | — | RETIRED (code gone) | Class lesson, no feature. |
| Agent-lane contact stall (#1020), recovery round cost (#1005), sweep re-reads (#817) | bridge.rs, scheduler.rs | sweep_bounds_817.rs | RETIRED (code gone): Plan §5.1 | |
| Refused dial jittered; peer with no dial candidate backs off; NoDialCandidate never marked delivered | reticulum.rs, outbound.rs; CHANGELOG 44.0.0, 46.0.0 | — | UNACCOUNTED | Return with durable send (Plan §1.6) and dial scheduling. |
| Canonical's rounds to NAT'd clients ride the links the clients opened (#971) | reticulum.rs | canonical_nat_clients_971.rs | BUILT (by construction): sessions run per link in `peer.rs`/`driver.rs` | |
| Announce offload ordering safety (#482) | reticulum.rs | — | UNACCOUNTED | |
| A stale route fetched once per terminal window (#971) | bridge.rs | stale_route_971_tests.rs | RETIRED (no route fetch) | |
| Initiator round opening outside timeout (#1002), responder step with no deadline (#1000) | CHANGELOG 45.1.x Known | — | RETIRED (code gone) | Check `driver.rs` per-call deadlines: store calls are retried with backoff but have no deadline of their own. |

### Mobile and background behaviour

| Feature | Where it was ; spec | Witness | Status | Notes |
|---|---|---|---|---|
| Suspend/resume (closes every connection, stops background work) | lifecycle.rs | transport_suspend.rs | BUILT (carried): `src/transport/lifecycle.rs` | Unwired. |
| iOS/macOS store opens with no reader pool until a file-backed store has opened | `src/store_open.rs`; CHANGELOG 45.0.1/45.0.2 | — | UNACCOUNTED | Possibly the host's in 47. |
| Shaping device facts (phone-wifi / phone-cellular) | uniffi_impl_shaping.rs | link_shaping_e1.rs | PLANNED-47.0: Plan §5.2 item 2 | Host surface retired with UniFFI. |
| Member mailbox (hold for a sleeper), pull on wake, push-to-wake | designed only: TP §7.1, NEK §3.2/K5 | — | PLANNED-LATER: NEK §7 item 5 ("after 47") | Never implemented (see designed-only list). |

### Anything else

| Feature | Where it was ; spec | Witness | Status | Notes |
|---|---|---|---|---|
| Version exposure | `src/version.rs` | — | BUILT (carried): `src/version.rs` | |
| Active roster / delegation reads through the directory trait (v6.2) | tests | active_roster_e2e.rs, delegation_reads_e2e.rs, bridge_combinator_e2e.rs | MOVES-OUT: Plan §4 (store port is the only persist surface) | |
| Two-person/three-person mesh tools and scenarios | `tools/scenarios/*.py`, `tools/race_repro.py`, `tools/two_wheel_lock_witness.sh` | — | RETIRED (Python): Plan §5.2 | Still in the new tree. |
| Kernel asks K1-K12 (route, held view, attribution view, consent peer set, custody, call rows, owed effects, tables, testimony, refusals, relay read) | NEK §4 | — | MOVES-OUT: NEK §4 | Edge consumes when the kernel provides. |

## 3. "Cleanly implemented" check of what is BUILT

Modules checked by reading and by grep for `serde_json`, `serde::`, `jcs`, `canonical`, `ciris_persist::`, `schema_version`, `legacy`, `compat`, `v1` and `pre-v`. New modules: `src/mesh/{frame,handshake,keys,request,seal}.rs` (work/47.0); `src/mesh/{link,link/mem,rns}.rs` (s47/link); `src/mesh/{replicate,driver}.rs` (s47/replicate); `src/mesh/peer.rs` (s47/peer); `src/store_port.rs`, `src/store_port/mem.rs` (work/47.0); `src/store_port/persist.rs` (s47/adapter).

**The new modules pass rules 1, 2, 3 and 6 by grep.**
- They contain no `serde_json` and no canonicalisation.
- `ciris_persist::` appears only in `s47/adapter:src/store_port/persist.rs`.
- No `schema_version` and no older-peer branches.
- Frames are fixed big-endian layouts (`frame.rs`) and the decoder is allocation-bounded.
- Statements are carried as bytes (`store_port.rs` rules 1 and 5; `replicate.rs` "never looks inside statement bytes").

Every hit, and every doubtful spot:

| # | Site | Rule | Finding |
|---|---|---|---|
| 1 | `s47/adapter:src/store_port/persist.rs:156-164` (`wait_outcome`) | 5 (a wait is never a refusal) | An engine wait (`is_wait()`) is returned as `PutOutcome::Refused { retryable: true }`, with the comment "47: becomes PutOutcome::Waiting at integration". Today a wait is booked as a retryable refusal. |
| 2 | `s47/replicate:src/mesh/replicate.rs:835-840` (`fail_soft`) | 5 | After `max_retries` (default 5, line 148) a retryable refusal goes to `given_up` for the rest of the session. Combined with #1, a store WAIT is abandoned after five tries on that link. It is offered again only on a new session. |
| 3 | `s47/adapter:src/store_port/persist.rs:19` | 4 and §1.5 | `may_receive`, `audience`, `node_route`, `node_at` and `routes_changed_since` answer `Unavailable` at this persist pin. Correct (a wait, not a No), but on persist nothing is advertised, no route is found and no link keys. The witness is in-memory only. |
| 4 | `s47/peer:src/mesh/peer.rs` bring-up steps 1-2 (doc lines 21-26); `frame.rs:47` `HELLO_MAGIC = CMHL` | Plan §5.1 ("seven binary frames on a sealed link"); §3.2 placement | The dialled end sends its key record and route row as a PLAIN, unsealed Hello to any dialler before keying. The plan's CHLO is a sealed-link frame and the magic differs (`CMHL`, not `CHLO`). The plan also says an owned node's route is "unannounced at `self`", but a self-scoped node's route row goes in clear to whoever dials its destination. Needs a ruling. |
| 5 | `peer.rs:136` `CLNK` link-open frame | Plan §5.1 (frame list) | An eighth frame (raw, 37 B, unsealed) that the plan does not list. It is hop-local binary, so it is not a rule-3 breach; the plan needs a line for it. |
| 6 | `peer.rs:148` `LINK_ID_LABEL = "ciris-edge/mesh-link/v1"`; `frame.rs:62` `REQUEST_PROOF_LABEL = "ciris-edge/mesh-request/v1"` | 6 | Domain labels with a version suffix. Not compatibility code; listed because the grep hit them. |
| 7 | `seal.rs:72` "v1 frame refused" | 6 | Refusal by name of the old seal version, not a fallback. Fine. |
| 8 | `s47/link:src/mesh/rns.rs:61-78, 192-230` (`RnsIdentity::Keystore { path }`, "the legacy identity file, adopted if the keystore has no entry") | 6 | A local-file migration that adopts the 46 identity file into the keystore so the destination hash is kept. It is not on the wire, but it is code that exists for an older install. Rule 6 says compatibility code is deleted. Decide. |
| 9 | `src/mesh/keys.rs` `StaticKeySource::EdgeCustody { path }` | Plan §3.3 | The default custody is a seed file. The plan says "a seed in the transport-identity keystore, minted on first boot". |
| 10 | `peer.rs:1376` `tx.send(Input::Closed).await` in `run_links` | P-RECV (TP §5; field fix 45.2.0) | The one link event loop awaits a bounded per-link channel. If that link's task is stuck on a store call, every link's events wait behind it. Data uses `try_send` and closes the link when full (`peer.rs:1367-1370`), so a slow store closes links rather than waiting. Both behaviours need a decision. |
| 11 | `peer.rs:1379` `LinkEvent::Announce { .. } => {}` | §1.2 | Announces are dropped, so there is no path discovery or route learning from announces yet. |
| 12 | `src/mesh/request.rs:27-44` | TP §5.1 (one `Bucket` part) | The request door has its own rate windows and does not use the carried `rate_limit.rs`. It adds one more limiter to the twelve counted by INV §(a)2. |
| 13 | `driver.rs` store calls | rule 5 / P-RECV | `Unavailable` is retried with backoff up to 5 s, repeated forever, with no per-call deadline. That is correct for rule 5, but the old #1000/#1002 lesson (a step with no deadline of its own) applies. |
| 14 | `store_port.rs` | Plan §4 | The plan's verbs `enqueue_own`, `ack`, `own_rows` and `key_record_of` are not in the port. Durable own sends (Plan §1.6) have no surface yet. |
| 15 | test fixtures `src/mesh/handshake/transit_ctkx_v2_v1.json`, `src/mesh/seal/transit_seal_frame_v2_v1.json`, read with `serde_json` in `handshake/tests.rs:11,848` and `seal/tests.rs:8,391,464` | 1 (allowed) | JSON known-answer vectors used only by tests. Allowed under the brief. |
| 16 | `replicate.rs` doc cites `RowCarrier.tla` / `Replication.tla` | — | Neither spec exists in any tree (`formal/` holds only `onion_layers`). |

**Carried old modules in `work/47.0` (unwired; not part of the clean core, but in the crate):**

| Site | Finding |
|---|---|
| `src/envelope_kind.rs:4-6` | The old 15-plane `EnvelopeKind` with serde derives, lifted "whole from the older protocol module". Residue of the retired per-kind planes. Used only by telemetry labels. |
| `src/decision_rows.rs:20-173` | Serde derives and impls on `DecisionCursor` (a persist `(admitted_at, attestation_id)` position). Host-facing, not node-to-node. Its semantics are v61. |
| `src/load_levers.rs:154`, `src/observability.rs:81,1312-1343` | Serde derives for host status. Fine under rule 1 (host, not mesh). |
| `src/observability.rs:83-86` | `MessageType { OpaqueEvent, FederationAnnouncement }` counts typed messages that no longer exist. |
| `src/observability.rs:123,130` | `UnsupportedSchemaVersion`, `CanonicalizationFailed` verify-error classes: residue of the envelope verifier (rules 1 and 6). |
| `src/observability.rs:2775,5368`; `telemetry.rs:1450` | `PEER_ACTIVITY_WIRE = ["wire.legacy", "wire.v3"]`: a per-peer wire-age gauge. Rule 6 deletes "capability bits that only describe a peer's age". |
| `src/observability.rs:4061` | Gauge "a peer still speaks the pre-v59 key plane" (rule 6). |
| `src/observability.rs:3798,5023-5033,6507`; `telemetry.rs:1380` | `blob_serve_legacy_dag_walks` counter, for deleted code. |
| `src/observability.rs:340-385` | Doc links to `ciris_persist::federation::*` types (comments only; `ciris_persist` is no longer a dependency of `work/47.0`). |
| `src/transport/mod.rs:8-12, 41-47, 53-` | Doc says "HTTP/HTTPS fallback". `TransportId::HTTP`, `LORA`, `SERIAL`, `I2P`. `TransportSendOutcome` documents outbound-queue states and `replay_detected` of the retired envelope. The whole old `Transport` trait (`:429`) is residue beside `mesh::link::LinkLayer`. |
| `src/transport/addressing.rs` | `ReplayWindow`, unused (INV finding 7). TP §5.2 lists it for deletion. |
| `src/transport/av_backpressure.rs` | `PeerBackoff`, no caller (INV finding 7). TP §5.2 lists it for deletion. |
| `src/transport/frame_fragment.rs` | CNAK/RetransmitBuffer ARQ, sim-only. TP §5.2 lists "the fragmenter's own resend scheme" for deletion. `rns.rs` refuses CNAK-magic payloads but never uses the ARQ. |
| `Cargo.toml` (work/47.0) | `serde_json` with `raw_value` "required for canonical-bytes" (`:526-530`). Features with no code: `codec-fountain`/`codec-av1`/`codec-opus`/`codec-default`, `transport-packet-radio`, `holonomic-consent-decay`, `debug-tools`, and six `transport-reticulum-*` interface flags that `rns.rs` ignores. Comments refer to `src/ffi/pyo3.rs` and `uniffi_impl.rs`. |

No new module decides who may have a row. `replicate.rs` asks `may_receive` at advertise and at serve, and a `No` is skipped silently. One judgement call: the plain Hello (finding 4) sends the node's own route row and key record to any dialler without asking the store. The plan authorises "the dialled node hands its own route row as the link's first frame" (§3.2), but the self-scope placement rule is not checked.

## 4. Documents now wrong or stale

All docs are byte-identical between 138f5afa and `work/47.0` (`git diff 138f5afa work/47.0 -- README.md MISSION.md docs FSD CHANGELOG.md` is empty). The five plan documents are not in `work/47.0/FSD/` at all; they live only in `CIRISEdge-453`.

| File (work/47.0) | What is stale |
|---|---|
| `README.md` | "What edge does" diagram shows HTTPS and packet radio. "Reticulum is the main one; HTTPS is the fallback". Status is "Current release: v45.3.1". Distribution promises Kotlin/Swift (UniFFI), Android `.so` and xcframework, and "The Python binding (`pyo3` feature) stays in the tree ... until the v62 line". Links to `src/transport/direct_path.rs` and `src/blob_swarm/durability.rs` are dead. Calls, member relays, late-media drop, idle-costs-nothing, shaping, onion, metrics and "one rate limiter" are described as current. "How it works" cites "15 kinds" and Summary/Diff exchange. "Groups outsiders cannot see" is described as current. |
| `MISSION.md` | §2 `transport/` (HTTP fallback, multi-medium); §3 schemas (envelope); §11 "surfaces shipped v0.5.0 -> v1.0.0" and §12 holonomic seal describe deleted modules as shipped. |
| `CHANGELOG.md` | No 47 entry. Top is "Unreleased (46.0.0)". |
| `FSD/CIRIS_EDGE_TRANSPORT.md` | §2 "The 15 EnvelopeKinds", §4 anti-entropy session, §5 attribution, §6 serve and consent in edge, §7 transports (HTTP). All replaced. |
| `FSD/REPLICATION_WIRE_FORMAT_V1.md`, `FSD/REPLICATION_ROUND_CORRELATION.md` | JSON v1 wire and CRPL v3 rounds, both retired. |
| `FSD/EDGE_OUTBOUND_QUEUE.md` | Persist-backed durable queue via `send_durable`. `outbound.rs` is deleted; Plan §1.6 and NEK §3.2 say derived, not stored. |
| `FSD/CIRIS_EDGE.md` | Phase 1-3 plan, lens cutover, HTTP, PyO3. Status line says "Implemented". |
| `FSD/STRUCTURAL_REFUSALS.md`, `FSD/FIRST_CONTACT.md` | Gate order, park, five first-contact doors, all edge-side. Moves to the store (rule 4) or to CREQ (§3.1). |
| `FSD/GROUP_CONTENT_ON_BLOBS.md` | "LOCKED and SHIPPED"; the code is deleted. |
| `FSD/MLS_STATE_AT_REST.md` | "normative for edge"; `src/mls/` is deleted. |
| `FSD/AV_CALL_API.md`, `FSD/CIRIS_MESH.md` | Describe calls, relay tier, load ladder as present (`CIRIS_MESH` cites "today (v43.4.1)"). |
| `FSD/ONION_ROUTING.md` | Layer deal, superseded by the walk (TP §7.1). |
| `FSD/PRIVACY_MODES.md` §7 | Item table against v44 code. |
| `FSD/TRANSPORT_TIERS_MODEL.md` | F=16,272 B, against 1,400 B in code (INV §(d)). |
| `FSD/REPLICATION_ROUND_CORRELATION.md:63` | `CHANNEL_MAX_TRIES` = 8; leviculum has 5 (INV finding 5). |
| `docs/HTTPS_DEPLOYMENT.md` | HTTP transport retired. |
| `docs/PYPI_PUBLISH.md`, `docs/CHAT_HARNESS_INTEGRATION.md` | Python retired; the harness compile-pin test is deleted. |
| `docs/FSD_REPLICATION_DX.md`, `docs/ROLE_MATRIX.md` | Old replication runtime API, AgentMode and serve tier. |
| `docs/FSD_RATE_LIMIT.md` | Says the log throttle uses the limiter; it does not (INV §(d)). The mesh request door also does not. |
| `docs/TELEMETRY_CATALOGUE.md` | Catalogues series of deleted code (replication, blob, call, shaping). |
| `docs/THREAT_MODEL.md` | AV-42 mitigation names the announce attestation (retired). Items cite deleted modules. |
| `docs/LIGHTNET_DARKNET.md` | Scope addressing described as current; the code is deleted. |
| `docs/LINK_SHAPING_COST.md`, `docs/SHAPING_RHO_W_2026-10-22.md` | Shaping deleted (returns per §5.2.2). PRIVACY_MODES E11 already said the cost page needed correcting. |
| `docs/alm_calm_wire.md`, `docs/av_chunk_auth_wire.md`, `docs/calls_relay_tokens.md`, `docs/AV_ALM_DESIGN.md` | Calls deleted. `calls_relay_tokens.md` freezes host tokens "for 45.x". |
| `docs/onion_packet_wire.md`, `docs/ONION_TIER_MODEL_2026-10-22.md` | Onion is 47.1; code deleted. |
| `docs/RELEASE_NOTES.md` | No 47 entry. |
| `docs/BENCHMARKS.md`, `docs/V3_8_0_*.md` | Benches deleted. |
| `.github/workflows/ci.yml` | Runs `--test` targets that no longer exist (e.g. `accord_carrier_verify`, `bigfile_739`, `reticulum_loopback`, `test_anchor_e2e`, lines 303-339, 978), plus the `pyo3`, `ffi-uniffi`, `transport-http`, `lxmf`, `packet-radio`, `codec-fountain` lanes and maturin (lines 46-174, 674, 1123). |
| `.github/workflows/bench.yml`, `bench-mesh.yml`, `.github/scripts/icount_gate.py` | The benches and `bench-mesh/` are gone. |
| `formal/onion_layers/` | Model of the retired layer deal. |
| `conformance_vectors/19/*`, `conformance_vectors/19_7/*` | JCS canonical-bytes vectors whose reproducing code and tests (`conformance_vectors_v19*.rs`) are deleted. |
| `vendor/constitution/namespace_*.json` | Vendored for `cc_namespace.rs`, which is deleted. |
| `proptest-regressions/replication/sim.txt` | For the deleted `replication/sim.rs`. |
| `tools/` (`race_repro.py`, `scenarios/*.py`, `two_wheel_lock_witness.sh`, `gen_kept_directory.py`, `log_citations.py`, `debug_attach.sh`) | Python and two-wheel tooling; `log_citations.py` has no test any more. |
| `Cargo.toml` comments | Interface sub-feature essay, codec features, `holonomic-consent-decay`, `debug-tools` (src/debug), pyo3 and uniffi references. |
| `src/transport/mod.rs` header | "HTTP/HTTPS fallback ... Phase 3 LoRa / serial / I2P". |
| Plan's own §3 table | Superseded by §5.2 except the retired items. Blobs and large files fall between the two (finding 1). |

## 5. Designed but never implemented at 138f5afa (not regressions)

| Item | Where specified | State at 138f5afa |
|---|---|---|
| Member mailbox (hold for a sleeper), pull from the mailbox on wake, push-to-wake | TP §7.1; NEK §3.2, K5; README "Not done yet" | Not built (README) |
| Onion walk with sticky guard, floor per hop position, cover-as-probe, relay diallers, rooms over the onion, rendezvous, publication end to end (needs persist #1149, #1181) | TP §7.3; FSD/ONION_ROUTING.md §8; FSD/ONION_ROOMS_MODEL.md §H; CC#202 rulings | Packet and relay step built, dormant; no deal, no liveness feeder, no exit door (TP §7.1) |
| Child receive report for the budget (CAP_RX_REPORT), TargetBitrate event, NACK, folding the hop AEAD into E1 (P3), 40 ms audio framing, dropping per-packet context (P1) | SOTA §4-§6, §9; CHANGELOG 45.3.1 "Known" | Proposed, no code (INV §5 last row) |
| Publisher-side clock restatement; small interactive bulk rows first (R33); pair-preserving call-event delivery | CHANGELOG 45.3.0 / 45.2.0 "Known" | Next-cut items |
| Range fingerprints beyond step A (active sender, rebuild) | `docs/design/RANGE_FINGERPRINTS.md` (cited, not in tree) | Step A passive only, off by default (bridge.rs:1103) |
| PRIVACY_MODES E1 (`shaped_only`), E3, E4 (shape the derived-address link), E9, E12, E13, E16 (mode fixed at identity creation) | FSD/PRIVACY_MODES.md §7 | Marked "Later" or "Next release" |
| CIRIS Mesh relay preference (normative target) | FSD/CIRIS_MESH.md §3 | Target; §2 is "today" |
| Packet-radio hardware drivers (LoRa SX127x, AX.25 KISS, raw serial); Reticulum KISS / AX.25 / serial / pipe / backbone interfaces; I2P interface runtime | Cargo comments; FSD/OPEN_QUESTIONS.md OQ-13 | Gate only, or "DEFERRED" |
| Consent-decay push to persist via `PersistHandle` | Cargo comment `holonomic-consent-decay` | Stubbed |
| Transport FEC; Opus PLC on the call path; codec rate knobs | INV §4, §10 | Unwired |
| FF CNAK ARQ | INV finding 7 | Sim only |
| Edge keeps no store: durable row send derived from the want-set | NEK §3.2, §3.4 item 3 | Not in v62; needs the steward |
| Kernel asks K1-K12 (`route` with six outcomes, held-view tables, custody, testimony, relay read) | NEK §4 | Asks |
| STRUCTURAL_REFUSALS ask 1 (wire 0x04), #459 typed refusal | FSD/STRUCTURAL_REFUSALS.md §6 | Owed |
| First-contact certification rungs (genesis-shaped, split-installed, community path) | FSD/FIRST_CONTACT.md §7 | Owed |
| MLS per-method StorageProvider; store rekey on hardware-seed rotation; server restart rungs | FSD/MLS_STATE_AT_REST.md §8 | Owed |
| Router type on the call screen (reads `unknown`); calls across real routers | README "Not done yet"; THREAT_MODEL §9.1 | Not measured |
| Shaping hides which links exist and when they open (AV-54) | README "Not done yet" | Known limit |
