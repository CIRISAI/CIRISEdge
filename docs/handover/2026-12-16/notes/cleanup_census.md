# Edge 47 dead-code census

Tree: `~/edge-wt-1131`, branch `fix/1125-contention` at `372c6ed5` (= `origin/next/47.5`), edge 47.4.4 on persist v63.0.0 and Verify v24.1.0. Read only: nothing was edited, stashed or committed.
Consumer checked: CIRISServer-07 (0.7.0, edge v47.4.4 `transport-reticulum`), searched in `src/`, `tests/`, `benches/`, `examples/`. CIRISClient and CIRISAgent reference `ciris_edge` only as the Python module edge dropped at 45.1.10 (Python and Kotlin files: `mobile_main.py`, `edge_runtime.py`, `update_android_libs.py`, ...). They name no item of the Rust crate.

## Method

- **Module-tree classifier** (`<scratch>/census/scan.py`). Walks `mod` declarations from `src/lib.rs`, honouring `#[path]`, and labels every line *prod*, *test* (`#[cfg(test)]`, `#[test]`, a test-only module file) or *harness* (`#[cfg(any(test, feature = "mesh-harness"))]`). Comments and string literals are masked out before counting. All 199 `.rs` files under `src/` are reached.
- **Pub items**: every `pub fn|struct|enum|trait|const|static|type|mod` (plain `pub`; `pub(crate)` and narrower are the compiler's job). That is 4,258 items, 4,110 of them outside test code.
- **Uses**: word-boundary matches on code lines, counted separately for edge prod (with `use` lines kept apart), edge test, edge harness, `benches/`+`tools/`, Server `src/`, and Server tests/benches/examples. The definition line is excluded. `X as Y` renames are folded back into X: `route_keys_memo::TOKEN_KEYS_*` are used only through such renames.
- **Limits of name matching**: it can only err towards "used". A name shared with another item (`new`, `record`, `window`, ...) looks used when it may not be, so the lists below are a **floor**. Trait-impl methods carry no `pub`, so they are never listed. Derives are not counted as uses.
- **Server's own staleness**: several Server tests, benches and examples still name items that no longer exist in edge 47 (`ciris_edge::identity`, `replication`, `transport::realtime_av`, `TransportId::HTTP`, `reachability` in `benches/pqc_av_streaming.rs`). They cannot compile against 47.4.4 now. They are counted as uses anyway, which is the conservative side.
- **Server's glob re-export**: `CIRISServer-07/src/gone/mod.rs:270` does `pub use ciris_edge::transport::*;`. Any removal from `ciris_edge::transport` changes what that glob exports. No Server code outside `gone` names a removed transport item, but build Server once against the cleanup branch.
- **Compiler pass**: one `cargo check --all-features --lib --tests` through grace, with `RUSTFLAGS="--force-warn dead_code --force-warn unused_imports --force-warn unused_variables --force-warn unused_mut -W unreachable_pub -W unused_crate_dependencies"`. Exit 0, 202 s. Log: `<scratch>/census/check.log`. `--force-warn` overrides `#[allow(dead_code)]`, which is how section B was checked.
  - The 71 `unused variable` hits are `tokio::select!` branch bindings that the force-warn pass sees through the macro. They are noise, not findings.
  - `unreachable_pub` gave 215 hits: 129 in test files, plus 86 in prod files (`store_port/persist/blobs.rs` 49, `wire_bytes.rs` 13, `mesh/node/fold.rs` 9, `persist/blobs/chunks.rs` 7, `call/port.rs` 5, 3 others). These items are `pub` inside private modules and are used. Narrowing them to `pub(crate)` is visibility hygiene, not a removal.
- `cargo machete` was also run (the plain form and `--with-metadata`). `Cargo.lock` was checked afterwards and is unchanged.

---

## A. Public items no one outside their definition uses

### A.1 Whole modules (the largest wins)

| module | lines (prod/test) | evidence | verdict |
|---|---|---|---|
| `src/reachability.rs` (+ `lib.rs:19-21,31`) | 763 (454 prod, 309 test) | `#[allow(dead_code)] pub mod reachability`, commented "Kept for the clean mesh; its callers are not wired yet". Edge prod: 0 uses outside the file (only the `pub use` at `lib.rs:31`). Server src: 0. The only consumer is Server `benches/pqc_av_streaming.rs:45`, which is already broken (it also imports the gone `realtime_av`). The force-warn pass flags `record_if_tracking` (`:442`) as dead even inside the crate. | **Remove.** It is the only user of `parking_lot` and of `transport::{TransportId, RETICULUM_RS, LEVICULUM}`. In prod it is also the only user of `chrono` outside rooms-mls. |
| `src/transport/av_backpressure.rs` | 576 (about 310 prod, 270 test) | `pub mod av_backpressure` (`transport/mod.rs:14`). The module name appears nowhere else in edge, Server, benches or tools, and no `use` of it exists. Its items (`PeerBackoff`, `CongestionRegistry`, `InterfaceCongestion`, `Attempt`, `SendOutcome`, ...) are referenced only in its own file and its own tests. History: CIRISEdge#591 / leviculum#66, the AIMD producer half. Last touched 2026-11-09 (`b126cd57` "cut down to what compiles"). | **Remove.** Check whether its idea survives elsewhere: `mesh/pace.rs` and `mesh/stall.rs` do the pacing in 47. |
| `src/runtime_budget.rs` | 274 (about 185 prod) | `pub mod runtime_budget` (`lib.rs:23`). 0 uses in edge prod, edge tests outside the file, benches, Server or tools. Server re-implemented the same knobs itself (`CIRISServer-07/src/node_runtime.rs:68-179`, its own `MAX_BLOCKING_ENV`), and edge builds no tokio runtime in prod (the only `Builder::new_*` is in a `rooms/keys.rs` test). | **Remove.** The env vars `CIRIS_RUNTIME_WORKERS` and `CIRIS_RUNTIME_MAX_BLOCKING_THREADS` are then read only by Server (see D). |
| `src/mesh/wire/replication_counters.rs` | 56 (all `//!`) | A doc-only module, "RUNTIME HOOKUP" instructions. The hookup it asks for exists: `Counters::forwarding_by` (`mesh/driver.rs:263`) and `add_by` (`mesh/gauge.rs:143`). No item, and no reference to the module. | **Remove.** Move the token table to `docs/TELEMETRY.md` if it isn't there already; that file covers these tokens. |
| `src/transport/mod.rs` `TransportId` (+ `RETICULUM_RS`, `LEVICULUM`) and `TransportError` | about 60 | `TransportId` is used only by `reachability.rs`. `TransportError` is used by nothing in edge (0 prod, 0 test). The only mentions are in Server tests that already fail to compile (they use `TransportId::HTTP`, `TransportSendOutcome`). | **Remove with reachability.** `transport/mod.rs` keeps `frame_fragment`, `lifecycle` and `SuspendReport`. |

### A.2 Items used by nothing at all

50 items plus the 3 modules above, about 340 lines. Every column is 0: edge prod, edge test, edge harness, benches/tools, Server src, Server tests/benches/examples. The table follows at the end of this section.

Notes on the ones that are not plain leftovers:
- **Host API Server never adopted** (`mesh/node.rs`): `rooms_events` (6701), `hidden_sync_room` / `hidden_leave_room` / `hidden_resolve` (6712-6738), `onion_hop_key` (6929), `set_room_recipients` (7125), `pacer_stats` (7175), `accord_budget_bytes` (7191). Also `rns.rs:1208 dial_with_key`, `peer.rs:2046 run_links`, `persist/blobs/chunks.rs:712 PersistStore::publish_chunked_file`. Removing these is an API decision: Server 0.7 is the only consumer and uses none of them. `rooms_events` in particular: the rooms wire's `RoomsOut::{MintDue, Expired}` go to a receiver nobody takes, and are dropped and counted. **That may be an integration gap, not dead code.** Ask before deleting.
- **Tokens and consts nobody emits**:
  - `hidden/table.rs:141 COUNT_UNKNOWN` ("mesh_scope_unknown_address") is never incremented.
  - `onion/tokens.rs:27 RELAY_DORMANT` and `:104 SMALL_SET_PER_LAYER` are unused.
  - `onion/hop_key.rs:33 HOP_KEY_MEMBER` and `onion/packet.rs:76 FORMAT` are "named for the host and the docs"; the host doesn't use them.
  - `mesh/shape/book.rs:125 FILE_TOO_LARGE_TEXT` is unused; Server has its own string.
  - `transport/frame_fragment.rs:305 LINK_REASSEMBLY_TORN` is unused: no emitter, and the token is not in TELEMETRY_TOKENS because it lacks the prefix.
  - `frame_fragment.rs:351 DEFAULT_LIMIT` is unused.
  - `mesh/wire/call.rs:127 RETRY_EVERY` is unused.
  - `mesh/wire/direct.rs:877 NOT_YET_REASON` is unused.
  - `mesh/peer.rs:178 PLANE_BULK` is unused.
  - `mesh/pace.rs:84 AUDIO_STALE_MS` is unused.
  - `mesh/frame.rs:44 MAX_KEY_ID_LEN` is unused.
- **Call tree** (all under `#[allow(dead_code)] pub mod tree`, see B): `tree/mod.rs:326 ClassPolicy::transport_relay`, `admission.rs:305 is_member`, `:387 set_class_policy`, `:393 class_policy`, `selector.rs:363 set_eligible`, `call/wire.rs:504 write_unsigned`, `call/auth.rs:1690 framing_of`, `call/core.rs:997 own_streams`, `call/recv.rs:1076 frame_refusals`.
- `load_ladder.rs:160 ServiceTier::sheds_relayed_video`. Its siblings `sheds_relayed_audio` and `own_call_audio_only` are used only by tests (A.3). **Check that video shedding at tier 1 is not supposed to be wired.**

### A.3 Used only by tests

177 prod-class `pub` items, about 1,720 lines, of which about 300 are in rooms-mls. Zero uses in edge prod, benches, tools or any Server path; at least one use in edge test code. Most are test seams: getters, explicit-RNG variants, `with_*` builders. The usual cleanup is to move each under `#[cfg(test)]` (net lines about 0), not to delete it. Delete only where the feature behind it is dead.

Biggest by lines:
- `mesh/wire/rooms_voice.rs:555 install_voice_grants` (53)
- `wire_bytes.rs:500 classify_rns_packet` (52)
- `mesh/shape/cell.rs:725 encode_within` (50)
- `mesh/onion_status.rs:166 check_conp_frame` (44)
- `mesh/rns.rs:463 with_seat_bootstrap` (42)
- `call/send.rs:520 fan_out` (38)
- `mesh/wire/rooms.rs:464 mint_for_recipients` (31)
- `version.rs:69 ciris_edge_version` (31; see E)
- `mesh/replicate.rs:1567 id_set_len` (29)
- `mesh/node.rs:6861 onion_submit` and `:6794 pairing_code`

**Several of these look like host API that Server never wired (`onion_submit`, `pairing_code`, `register_consumer`, `install_voice_grants`). Confirm whether 47.5 plans to wire them before narrowing.**

The harness-class items (134, behind `cfg(any(test, feature = "mesh-harness"))`) are the in-memory test kit, and their being test-only is expected. If `mesh-harness` is dropped (C.2), they become plain `cfg(test)`. By file:

- `src/store_port/mem.rs`: 69 items
- `src/store_port/mem/blob.rs`: 28 items
- `src/mesh/link/mem.rs`: 21 items
- `src/mesh/driver.rs`: 3 items
- `src/mesh/link/mem/datagram.rs`: 3 items
- `src/rooms/store.rs`: 3 items
- `src/call/keys.rs`: 2 items
- `src/mesh/link/mem/direct.rs`: 2 items
- `src/onion/packet.rs`: 2 items
- `src/mesh/node.rs`: 1 items


---

## B. `#[allow(dead_code)]` / `#[allow(unused...)]` and cfg tricks

Every such allow in `src/` and `benches/` (`grep -rnE '#!?\[(allow|expect)\(.*(dead_code|unused)'`, plus the multi-line `#![allow(` blocks):

| site | covers | really used? (force-warn pass) | action |
|---|---|---|---|
| `src/lib.rs:20` `#[allow(dead_code)] pub mod reachability` | the whole module | No. `record_if_tracking` (`reachability.rs:442`) is dead even in-crate, and the rest has no consumer (A.1). | Delete the module and the allow. |
| `src/call/mod.rs:31` `#[allow(dead_code)] // wired by the call core` on `pub mod tree` | the whole call tree (about 25k lines incl. tests) | The tree **is** wired (`call/core.rs:55` uses `RoomTree`). Dead under the allow: `room.rs:596 UPLINK_STALL_LEGS` (`pub(super)` duplicate of `mesh/wire/call.rs:135`, which is the one used), `room.rs:851 set_drain_off_for_test` (0 callers), and `room.rs:1030 note_relayed` (0 callers). **Consequence: `relayed` and `counts.relayed_bytes` are never fed.** So `room.rs:1039 relayed_to`, the `pub RoomTree::relayed_to` (`room.rs:3566`, 0 users anywhere) and `RelayedTo` always come back empty. | Delete those items. Then **decide whether `counts.relayed_bytes` should be fed (a bug) or removed**, and drop the allow so rustc guards the tree. Also see the A.2 tree items, which are pub and so not under the lint. |
| `src/blob/pull.rs:492` `#[allow(dead_code)]` on field `Pull::origin` | one field | No, "never read". `Origin::Owed` is built only in tests; prod builds `Origin::Host` only (`mesh/wire/blob.rs:2146,2190`). | Remove the field. Possibly also `Origin` and `PullIn::Start::origin`: Server names `blob::pull::ParkCause` but not `Origin`. |
| `src/call/testkit.rs:4` `#![allow(..., dead_code)]` (test kit) | test file | `Publisher::{epoch, chunk_public}` never read. | Drop the two fields, then the `dead_code` allow. |
| `src/rooms/mls/group.rs:4108` `#[allow(clippy::unused_async)]` | a clippy lint, not dead code | n/a | none |
| `benches/common/mod.rs:27-28` `#![allow(dead_code)]`, `#![allow(unused_imports)]` | shared bench helpers | Justified ("not every bench uses every helper"). | none |

cfg tricks:
- `_reticulum-module` (`Cargo.toml:100-101`): "every cfg site that needs the Reticulum module gates on this", **but no cfg site uses it.** `grep _reticulum` in `src/` and `benches/` gives 0; all 5 sites gate on `feature = "transport-reticulum"`. It is a dead feature: delete it and drop it from `transport-reticulum = [...]`.
- `feature = "test-utils"` appears only in a doc comment (`rooms/mls/group.rs:25`, openmls's feature). Not a cfg.
- No `cfg(any())`, `cfg(FALSE)`, `cfg_attr(..., allow)` or `#[expect]` tricks. `cfg(slice)` in the raw grep is a variable inside a test.
- Compile-time switches that are always on: `mesh/node.rs:257 ROW_FACTS_LIVE = true` and `:262 BULK_REPL_LIVE = true`, with `WireConfig::{row_facts, bulk_repl}` overrides that Server never sets. The `false` branches (`node.rs:1487, 2477, 3830, 4119, 4996, 5131`) are "behaves as 47.0.0" fallbacks reached only by tests. They are a kill switch; keep them or remove them at a release boundary (the maintainer's call).

## C. Features, cfgs, dependencies

### C.1 Features

| feature | enabled by | verdict |
|---|---|---|
| `transport-reticulum` | Server (`CIRISServer-07/Cargo.toml:134`), CI | live |
| `test-anchor` | Server's `test-anchor`, CI | live |
| `_reticulum-module` | only `transport-reticulum` | **dead: no cfg site** (B) |
| `mesh-harness` | **only edge's own CI** (`.github/workflows/ci.yml:38,44,48,68`). No bench, no Server feature and no CIRISHarness config enables it (grepped CIRISServer-07, CIRISHarness, CIRISClient, CIRISAgent). | It compiles the in-memory kit (`MemNet`, `MemStore`, `call/keys.rs` test keys, `onion/packet.rs` `*_with` RNG variants; 35 cfg sites) into a non-test build that nobody makes, and it enables `tracing-subscriber`, which `src/` never names. **Candidate:** fold all 35 `cfg(any(test, feature = "mesh-harness"))` into `cfg(test)`, delete the feature and the optional dep, and drop the word from the 4 CI lines. Confirm no out-of-tree harness builds edge with it (none found). |
| `rooms-mls` | **nobody** (Server does not enable it). CI clippy only. Cargo.toml says it "must not be reachable by accident" because `group.rs` uses the node key as the leaf credential, which the spec forbids. | **Decision item** (see C.3 and tranche T7). |

### C.2 Dependencies

- `cargo machete`, with and without `--with-metadata`: `tracing-subscriber` and `unicode-properties` are unused. Rustc's `unused_crate_dependencies` agrees for the lib (it also lists `criterion` and `iai_callgrind`, which is expected: they are dev-deps for benches).
  - `unicode-properties` (`Cargo.toml:36`, "emoji property tables for the chat reaction rule"): the rule is no longer in edge. **Remove.**
  - `tracing-subscriber` (`Cargo.toml:40`, optional, only via `mesh-harness`): never used by `src/`. **Remove the normal dep**; the dev-dep at `:111` stays if tests need it (`grep tracing_subscriber src` gives 0, so likely remove that too).
- Deps used only by code proposed for removal:
  - `parking_lot` is used only by `reachability.rs`. **Remove with it.**
  - `ciris-keyring` is used only by `mesh/rns.rs:102,608`, the `RnsIdentity::Keystore` variant, which nothing constructs (E). **Removable with that variant.** It stays transitive through persist; note the Cargo comment "one tag across all three" (lockstep).
  - `chrono`: prod users are `reachability.rs` and rooms-mls (`rooms/mls/group.rs`, `state.rs`); the rest are tests. After reachability goes it could become `optional` under `rooms-mls` plus a dev-dep. It is also a bench dep.
  - `openmls`, `openmls_libcrux_crypto`, `openmls_basic_credential`, `openmls_traits` and `tls_codec` are already optional under `rooms-mls`.
  - `libcrux-kem` and `libcrux-sha3` are used by `onion/packet.rs`; keep them. Their Cargo comment ties the pins to the openmls fork.
- Redundant dev-deps: `hex`, `sha2` and `async-trait` (`Cargo.toml:112-114`) repeat normal deps with the same spec, so they add nothing. `tokio` (adds `full`, `test-util`) and `ciris-persist` (adds `test-anchor`) are needed.
- `proptest` and `tempfile` are used by tests; `criterion` and `iai-callgrind` by benches.

### C.3 rooms-mls surface that compiles in every build

These parts are not behind the feature, so they compile in every build. Their only callers are rooms-mls code:
- `src/store_port/mls.rs` (420 lines, `pub mod mls` at `store_port.rs:39`, ungated)
- `src/store_port/persist/mls.rs` (605 lines, `mod mls` at `persist.rs:3574`, ungated)
- 14 `StorePort` trait methods `mls_*` (`store_port.rs:2124-2330`), with their impls in `persist.rs:2772-2900` and `mem.rs` (16 methods)

Rustc can't flag these because they are trait methods. If MLS stays, gate them on `rooms-mls`. If it goes, they go with it.

## D. Telemetry tokens, config keys, env vars

Env vars (`env::var`, `var_os`, `option_env!`, `env!`):

| var | read at | verdict |
|---|---|---|
| `CIRIS_RUNTIME_WORKERS`, `CIRIS_RUNTIME_MAX_BLOCKING_THREADS` | `runtime_budget.rs:54,58,158` | **Never read in practice:** the module is unused (A.1). Server reads the same names itself. |
| `CIRIS_EDGE_RETICULUM_CONTROL_CHANNEL_CAPACITY` | `mesh/rns.rs:330,1082` | live |
| `ONION_KAT_PRINT`, `ALM_SEED`, `ALM_WORLD`, `ALM_NODES`, `ALM_BLACKHOLE`, `CIRIS_ALM_SOAK` | tests only (`onion/packet.rs:1389`, `call/tree/closed_loop_sim.rs`) | test knobs; keep |
| `CARGO_PKG_VERSION` | `version.rs` | live (`VERSION`, which Server uses) |

Edge reads no config file. Config is the `*Config` structs Server fills in; the fields Server leaves at default are covered in E.

Telemetry tokens (913 rows in `docs/TELEMETRY_TOKENS.md`; script `<scratch>/census/scan.py` with `TOKSCAN=1`):
- **Defined, never emitted** (the token's only prod appearance is a `const` that nothing uses):
  - `mesh_scope_unknown_address` (`mesh/hidden/table.rs:141 COUNT_UNKNOWN`)
  - `mls_welcome_payload_invalid` (`rooms/mls/welcome_wrap.rs:53`, rooms-mls)
  - `onion_hop_xwing_pubkey` (`onion/hop_key.rs:33 HOP_KEY_MEMBER`, a row-member name, not a counter)
  - Also `link_reassembly_torn` (`transport/frame_fragment.rs:305`), outside the token list's prefixes.
- **Listed but not tokens**: 6 rows come from literals in in-file test code. `tools/token_list.py` skips only *paths* containing "test" or "witness", so `#[cfg(test)] mod tests` blocks and the `live_*` test files are scanned. The rows:
  - `mesh_bulk_repl`, `mesh_rep` (prefix filters in `store_port/persist/live_call.rs:639`)
  - `mesh_unheard_of` (`mesh/wire/pacer.rs:698`, a test)
  - `mls_group_id`, `mls_call_group_id`, `mls_node_keys` (JSON vector keys in `rooms/mls/ids.rs` and `tree_keys.rs` tests)

  Fix the generator to skip `cfg(test)` regions and `store_port/persist/live_*.rs` (all of those are `#[cfg(test)]` modules), then regenerate.
- Every backticked token in `docs/TELEMETRY.md` (79) and `docs/FEATURES.md` (29) exists in the source.

## E. Earlier-form or superseded code (judged on persist 63 / Verify 24)

| item | marker | does the reason still hold? | verdict |
|---|---|---|---|
| `reachability.rs` | "Kept for the clean mesh; its callers are not wired yet" (`lib.rs:19`) | No caller in 47.0-47.4, and Server never adopted it. | Remove (A.1). |
| `transport/av_backpressure.rs` | #591 / leviculum#66 producer half | Not referenced; the 47 pacing lives in `mesh/pace.rs` and `mesh/stall.rs`. | Remove. |
| `runtime_budget.rs` | CIRISEdge#583 / Server#577 "edge's half" | Edge builds no runtime; Server owns the knob. | Remove. |
| `mesh/wire/replication_counters.rs` | "RUNTIME HOOKUP" to-do note | Done (`forwarding_by`, `add_by` exist). | Remove. |
| `mesh/rns.rs:85-104, 552-640` `RnsIdentity::Keystore` + `load_with_keystore` | "The legacy identity file, adopted if the keystore has no entry" | Nothing constructs `Keystore`, in edge, tests or Server (Server uses `RnsIdentity::File`, `mesh_runtime.rs:649`). | Remove the variant and the adopt path (about 60 lines). That frees the direct `ciris-keyring` dep. |
| `version.rs:39-73` `ciris_edge_version` `#[no_mangle] extern "C"` + `VERSION_CSTR` | "C FFI accessor ... cdylib" | Edge is `crate-type = ["rlib"]`. No consumer calls the symbol (grepped Agent, Client, Server for `ciris_edge_version`: 0). It is the crate's only `#[allow(unsafe_code)]`. It still gets exported from Server's cdylib, so check that no Server FFI gate lists it: `tests/release_gates/ffi_symbols.rs` checks verify's symbols, not edge's. | Remove (about 40 lines). Keep `VERSION`, which Server uses. |
| `store_port/persist/mls.rs:362-370` | "by scan until persist 62.1 (J11)" | **Stale comment, but the scan is still needed:** persist v63.0.0 has no `mls_unspent_key_packages`, `mls_welcomes_for` or `mls_commits_after` engine reads (checked in its checkout `4c34a51`). | Rewrite the comment, or remove with rooms-mls. |
| `call/tree/path_meter.rs:421-424` `EgressMeter::new(window_ms, _congestion_queue_ms)` | "kept for the config's shape" | The param is ignored. `TreeConfig::congestion_queue_ms` is still read elsewhere (`room.rs:1542`). | Drop the parameter (3 call sites: `room.rs:719`, two admission tests, `closed_loop_sim.rs:478`). |
| `call/tree/ids.rs` (7 lines), `call/tree/msg.rs` (11 lines) | "this module only re-exports them" | Used as `super::msg::` and `pub use ids::`; pure indirection. | Optional: inline the imports. Low value. |
| 47.0.x peer compat: `mesh/bulk.rs:83`, `mesh/node.rs:253, 3143`, `mesh/wire/shaper.rs:236, 1022`, `mesh/required.rs:72`, `mesh/driver.rs:3401` | "behaves as a 47.0.0 pair", "a peer on an older release" | Holds while any 47.0.x node is on the mesh (some peers are kept old on purpose). | Keep. Revisit at the 48 line. |
| `tools/log_citations.py` | says "`tests/log_citations.rs` runs in CI" | There is no `tests/` directory and CI does not call it (`ci.yml` runs only `token_list.py check`). | Orphaned. Re-wire it into CI or delete it (102 lines). |
| `src/lib.rs:1-4` | "(47.0, being rebuilt)", cites `FSD/EDGE_47_CLEAN_MESH.md` | The FSD file does not exist. | Fix the crate doc. |
| `mesh/node/wire_witness_anchor.rs` | none | Fine: it is reached (`node.rs:7266`). Listed only because a first-pass classifier mis-resolved it. | none |

**Dormant subsystems (production never turns them on):**
- **Hidden groups**: `mesh/hidden/{mod,derive,resolve,table}.rs` (994 lines), `mesh/wire/hidden.rs` (542), plus the `WireConfig::hidden` plumbing and `MeshHandle::hidden_*` in `node.rs`. `WireConfig::default()` has `hidden: None` and Server never sets it (`CIRISServer-07/src/mesh_runtime.rs:762-803` sets `mail_host`, `direct`, `blob`, `call`, `room_state` only). The host calls `hidden_sync_room` and friends are used by nothing (A.2), and its counter `mesh_scope_unknown_address` is never emitted.
- **MLS** (`rooms-mls`): about 21.3k gated lines (`rooms/mls/*`, `mesh/wire/mls*.rs`, `persist/live_mls.rs`, `node/wire_witness_mls.rs`, 30 cfg sites in `node.rs`), plus about 1.4k ungated (C.3), plus 5 optional deps.

Both are built and tested on purpose ("not day one"), so whether they stay is a product decision, not a cleanup.

## F. Docs and FSD describing what no longer exists (list only)

These cite `src/` paths that are gone. The pattern is files from the pre-47 tree: `src/edge.rs`, `src/ffi/*`, `src/replication/*`, `src/blob_swarm/*`, `src/transport/realtime_av*`, `link_shaping`, `onion_layers`, `cohort_scope`, ...:

| doc | src paths cited | missing |
|---|---|---|
| `docs/MESH_AND_HOLONOMICS_2026-10-22.md` | 26 | 26 |
| `docs/THREAT_MODEL.md` | 39 | 29 |
| `FSD/CIRIS_EDGE_TRANSPORT.md` | 22 | 20 |
| `MISSION.md` | 21 | 19 |
| `FSD/CIRIS_MESH.md` | 17 | 17 |
| `FSD/PRIVACY_MODES.md` | 7 | 6 |
| `FSD/AV_CALL_API.md` | 5 | 5 |
| `FSD/CONTENT_TRANSFER.md`, `FSD/GROUP_CONTENT_ON_BLOBS.md` | 3 each | 3 each |
| `docs/LIGHTNET_DARKNET.md` | 3 | 3 |
| `docs/FEDERATION_SCALING_MODEL.md`, `docs/LINK_SHAPING_COST.md`, `FSD/EVENT_PATH_MODEL.md`, `FSD/QUORUM_AND_PENDING_DECISIONS.md`, `docs/RELEASE_NOTES.md` | 2 each | 2 each |
| `FSD/ONION_ROUTING.md`, `FSD/ONION_ROOMS_MODEL.md` | 3 each | 2 each |
| `docs/AV_ALM_DESIGN.md`, `docs/DURABILITY_TIER_ASSESSMENT_2026-10-22.md`, `docs/onion_packet_wire.md`, `docs/ONION_TIER_MODEL_2026-10-22.md`, `FSD/CIRIS_EDGE.md`, `FSD/FIRST_CONTACT.md`, `FSD/TRANSPORT_TIERS_MODEL.md` | 1-8 | 1 each |

- Date-stamped and version-stamped assessments look historical as a whole: `docs/*_2026-10-22.md` (4 files), `docs/V3_8_0_SOTA_VALIDATION.md`, `docs/ROADMAP_TO_V4.md`, `FSD/CEG_RC1_BIFURCATION.md`.
- The crate doc's `FSD/EDGE_47_CLEAN_MESH.md` does not exist.
- `docs/FEATURES.md`, `docs/TELEMETRY.md` and `docs/TELEMETRY_TOKENS.md` cite only live paths.
- After the T2 removals, `docs/FEATURES.md` and `docs/TELEMETRY_TOKENS.md` must be regenerated or edited: token_list `check` is a CI step.


---

## G. Persist surfaces edge reaches, and which ones die with the proposed removals

Input: Persist's list `handover-47/persist_surface_at_6aa15008.txt`, 114 `ciris_persist::` paths. Persist left its 72 grouped `use` lines unexpanded, so its list misses many names.

What I did:
- Re-extracted from the census tree at `372c6ed5`. `6aa15008` is an ancestor of it; `src/` differs in 7 files, mainly the new test `store_port/persist/live_tree.rs` and blob serve/wire changes. Every `use ciris_persist::...` was expanded, nested braces included, and every inline `ciris_persist::a::b` path in code was read. Comments and strings were skipped.
- Gave each occurrence the section A line class (prod, test or harness) and a census region:
  - **MLS**: the T8 decision. `rooms/mls/`, `mesh/wire/mls*`, `store_port/mls.rs`, `store_port/persist/mls.rs`, `persist/live_mls.rs`, `node/wire_witness_mls.rs`, and the `mls_*` StorePort impls at `persist.rs:2772-2900`.
  - **T7**: `PersistStore::publish_chunked_file` and `keep_planned`, `persist/blobs/chunks.rs:700-764`. `keep_planned` has no caller outside that function and tests.
  - **T2 / hidden groups**: these name no persist path at all.
- Also counted `Engine` method calls made on edge's one engine handle (`PersistStore::engine`, `persist.rs:251`), since a method is surface too. Persist's list has none.

Every `store_port/persist/live_*.rs` file is a `#[cfg(test)]` module (`persist.rs:3576-3593`). So all the "test-only" entries below come from in-crate tests.

Verdicts:
- **LIVE**: reached from production code that stays.
- **TEST-ONLY**: edge's production code never names it, but edge's in-crate tests do. Persist cannot drop it until those tests change.
- **MLS-ONLY**: kept alive only by rooms-mls code, plus possibly tests.
- **T7-ONLY**: kept alive only by `publish_chunked_file` / `keep_planned`.

Summary:
- Persist's 114 entries: **71 LIVE**, **29 TEST-ONLY**, **9 MLS-ONLY** (4 of them also used by tests), **1 T7-ONLY**, **4 not named in edge code**.
- My expanded census: 218 distinct paths, of which 131 LIVE, 85 TEST-ONLY, 25 MLS-ONLY, 1 T7-ONLY.
- `Engine` methods: 60 called, 41 LIVE, 11 TEST-ONLY, 7 MLS-ONLY, 1 T7-ONLY.

### G.1 Persist's entries that are not LIVE

| path (`ciris_persist::` omitted) | verdict | where edge names it |
|---|---|---|
| `Engine` | NOT FOUND at HEAD | — |
| `ask::accord::AccordItem` | TEST-ONLY | src/store_port/persist.rs:3287 |
| `ask::admit::VoiceReading` | TEST-ONLY | src/store_port/persist/live_call.rs:1797, src/store_port/persist/live_person.rs:677, src/store_port/persist/live_person.rs:783 (+3) |
| `ask::admit::VoiceReading::Proven` | TEST-ONLY | src/store_port/persist/live_person.rs:862, src/store_port/persist/live_voice.rs:1652 |
| `ask::admit::VoiceReading::Waiting` | TEST-ONLY | src/store_port/persist/live_call.rs:1797 |
| `ask::audience::MayReceive::No` | TEST-ONLY | src/store_port/persist/live_call.rs:1788, src/store_port/persist/live_call.rs:1810 |
| `ask::audience::MayReceive::Yes` | TEST-ONLY | src/store_port/persist/live_call.rs:1303 |
| `ask::blobs::PARK_MAX_BYTES` | TEST-ONLY | src/store_port/persist/live_blobs.rs:485 |
| `ask::blobs::cut_if_withdrawn` | TEST-ONLY | src/store_port/persist/live_blobs.rs:610 |
| `ask::blobs::own_receipt` | TEST-ONLY | src/store_port/persist/live_blobs.rs:1137 |
| `ask::chunks::plan_file` | T7-ONLY | src/store_port/persist/blobs/chunks.rs:720, src/store_port/persist/live_blobs.rs:50, src/store_port/persist/live_call.rs:536 |
| `ask::disclosures::DisclosureError::Rows` | TEST-ONLY | src/mesh/driver.rs:2226 |
| `ask::hello::AdmissionItem` | TEST-ONLY | src/store_port/persist.rs:3381 |
| `ask::mls` | MLS-ONLY | src/store_port/persist/mls.rs:11 |
| `ask::moderation` | TEST-ONLY | src/store_port/persist/live_voice.rs:1760 |
| `ask::produce::FileBody` | TEST-ONLY | src/store_port/persist/live_blobs.rs:1185, src/store_port/persist/live_blobs.rs:5, src/store_port/persist/live_call.rs:387 (+2) |
| `ask::produce::key_grant` | TEST-ONLY | src/store_port/persist/live_voice.rs:38 |
| `ask::produce::mls` | MLS-ONLY | src/store_port/persist/mls.rs:12 |
| `ask::produce::mls::KEM_XWING_PUBKEY_LEN` | NOT FOUND at HEAD | — |
| `ask::reads::NodeAtHit` | TEST-ONLY | src/store_port/persist.rs:3154, src/store_port/persist.rs:3155 |
| `ask::rows::Error::PastLimit` | TEST-ONLY | src/mesh/driver.rs:2227 |
| `ask::seats::AskError::Waiting` | MLS-ONLY (+tests) | src/store_port/persist/live_call.rs:1828, src/store_port/persist/mls.rs:114 |
| `canonicalize_envelope_for_signing` | NOT FOUND at HEAD | — |
| `engine::BackendDispatch::Sqlite` | TEST-ONLY | src/store_port/persist/live_blobs.rs:609 |
| `federation::admission::MEMBER_ROLE_FOUNDER` | TEST-ONLY | src/store_port/persist/live_blobs.rs:665, src/store_port/persist/live_call.rs:104, src/store_port/persist/live_call.rs:158 (+1) |
| `federation::attestation_apply::AttestationRefusalReason` | TEST-ONLY | src/store_port/persist.rs:2898 |
| `federation::edition2::emit::key_record_draft` | TEST-ONLY | src/store_port/persist/live_blobs.rs:891, src/store_port/persist/live_person.rs:988, src/store_port/persist/live_tree.rs:17 (+1) |
| `federation::edition2::fixture_occurrence` | TEST-ONLY | src/store_port/persist/live_tests.rs:297 |
| `federation::edition2::fixture_switch` | TEST-ONLY | src/store_port/persist/live_tests.rs:2251, src/store_port/persist/live_tests.rs:298 |
| `federation::edition2::fixture_switch::key_revocation` | TEST-ONLY | src/store_port/persist/live_tests.rs:2251 |
| `federation::edition2::group::CommunityFounding` | TEST-ONLY | src/store_port/persist/live_blobs.rs:646, src/store_port/persist/live_call.rs:18, src/store_port/persist/live_tests.rs:1778 |
| `federation::edition2::group_id::derive_group_id` | TEST-ONLY | src/store_port/persist/live_blobs.rs:996, src/store_port/persist/live_voice.rs:291 |
| `federation::edition2::names::RowId::of_statement` | TEST-ONLY | src/store_port/persist/live_blobs.rs:937, src/store_port/persist/live_call.rs:1325, src/store_port/persist/live_person.rs:734 (+1) |
| `federation::edition2::occurrence` | TEST-ONLY | src/store_port/persist/live_call.rs:1259, src/store_port/persist/live_tests.rs:497 |
| `federation::edition2::produce::composite_public_key` | TEST-ONLY | src/store_port/persist/live_blobs.rs:892, src/store_port/persist/live_person.rs:927, src/store_port/persist/live_tree.rs:20 (+1) |
| `federation::erasable::BlindDraft` | MLS-ONLY (+tests) | src/rooms/mls/rows.rs:23, src/store_port/persist/live_person.rs:959 |
| `federation::types::CommunityMember` | TEST-ONLY | src/store_port/persist/live_blobs.rs:648, src/store_port/persist/live_call.rs:20, src/store_port/persist/live_tests.rs:1780 |
| `present::PRow` | MLS-ONLY | src/store_port/persist/mls.rs:374 |
| `present::k5::mls::CommitHead` | MLS-ONLY | src/store_port/persist/mls.rs:258 |
| `present::mls` | MLS-ONLY | src/store_port/persist/mls.rs:373 |
| `signing` | MLS-ONLY (+tests) | src/rooms/mls/rows.rs:50, src/rooms/mls/rows.rs:59, src/store_port/persist/live_call.rs:727 (+6) |
| `signing::LocalSigner` | MLS-ONLY (+tests) | src/rooms/mls/rows.rs:50, src/rooms/mls/rows.rs:59, src/store_port/persist/live_call.rs:727 (+6) |
| `trust_scoring` | NOT FOUND at HEAD | — |

On the 4 not named in edge code:
- `Engine` at the crate root: edge uses `ciris_persist::engine::Engine` (`persist.rs:67`).
- `canonicalize_envelope_for_signing` and `trust_scoring`: no occurrence in code at either commit.
- `ask::produce::mls::KEM_XWING_PUBKEY_LEN`: only in a doc comment, `store_port/mls.rs:45`.

Enum variants listed as TEST-ONLY (`MayReceive::Yes`/`No`, `VoiceReading::*`, `rows::Error::PastLimit`, `DisclosureError::Rows`, `AskError::Waiting`) are named only in tests or MLS code. Production code still uses the enum itself, so this says nothing about keeping the variant.

### G.2 Paths edge reaches that Persist's list leaves out

These hide inside grouped `use` lines, or are new since 6aa15008.

LIVE:

`ask::accord::AccordKind`, `ask::accord::AccordSet`, `ask::audience::AudienceContext`, `ask::audience::AudienceError`, `ask::audience::MayReceive`, `ask::audience::may_receive_in`, `ask::blobs::BlobPlaneError`, `ask::blobs::FileAddress`, `ask::blobs::FileRow`, `ask::blobs::MayServe`, `ask::blobs::ParkRefusal`, `ask::blobs::PutOutcome`, `ask::chunks::ChunkError`, `ask::chunks::ChunkOutcome`, `ask::chunks::DEFAULT_CHUNK_BYTES`, `ask::chunks::FileBlobKind`, `ask::chunks::Holdings`, `ask::chunks::ManifestOutcome`, `ask::hello::AdmissionSet`, `ask::hello::HelloError`, `ask::hello::route_admission_set`, `ask::produce::RoomVoice`, `ask::reads::FeedClass`, `ask::reads::NodesAt`, `ask::reads::ReadError`, `ask::reads::RouteAnswer`, `ask::reads::ShowError`, `ask::reads::feed_item`, `ask::reads::may_show_address`, `ask::reads::node_routes_changed_since`, `ask::route::NodeRoute`, `ask::route::RouteChange`, `ask::route::route_of`, `ask::route_read::RouteReadError`, `ask::route_read::nodes_at`, `ask::route_read::route_of_node`, `ask::rows::Loaded`, `ask::seats::NodeStanding`, `ask::seats::concluded_room`, `ask::seats::devices_of`, `ask::seats::group_text`, `ask::seats::node_member`, `ask::seats::owner_heads`, `ask::seats::person_of_key`, `ask::seats::room_member`, `ask::seats::room_of_key`, `encrypted_kv::EncryptedKVStore`, `encrypted_kv::KVError`, `encrypted_kv::XChaChaKvStore`, `federation::BlobError`, `federation::BlobStorage`, `federation::Error`, `federation::FederationDirectory`, `federation::edition2::contact::ContactKind`, `federation::edition2::contact::DialHint`, `federation::edition2::contact::DialHints`, `federation::edition2::contact::KernelOwner`, `federation::edition2::store::ServedStatement`, `federation::edition2::store::StatementCursor`, `present::k5::copy`

Not LIVE:

| path | verdict | where |
|---|---|---|
| `ask::blobs::TreePutOutcome` | TEST-ONLY | src/store_port/persist/live_tree.rs:13 |
| `ask::blobs::file_row_of` | TEST-ONLY | src/store_port/persist/live_tree.rs:349 |
| `ask::key_grants::ConcludedBy` | TEST-ONLY | src/store_port/persist/live_voice.rs:37 |
| `ask::key_grants::GrantReading` | TEST-ONLY | src/store_port/persist/live_voice.rs:37 |
| `ask::key_grants::grant_reading` | TEST-ONLY | src/store_port/persist/live_voice.rs:37 |
| `ask::mls::MlsError` | MLS-ONLY | src/store_port/persist/mls.rs:11 |
| `ask::mls::MlsGroup` | MLS-ONLY | src/store_port/persist/mls.rs:11 |
| `ask::mls::MlsState` | MLS-ONLY | src/store_port/persist/mls.rs:11 |
| `ask::mls::Trees` | MLS-ONLY | src/store_port/persist/mls.rs:11 |
| `ask::moderation::VoteState` | TEST-ONLY | src/store_port/persist/live_voice.rs:1760 |
| `ask::moderation::roster_vote` | TEST-ONLY | src/store_port/persist/live_voice.rs:1760 |
| `ask::produce::Addressed` | TEST-ONLY | src/store_port/persist/live_person.rs:326 |
| `ask::produce::BindingScope` | TEST-ONLY | src/store_port/persist/live_blobs.rs:944, src/store_port/persist/live_call.rs:1598, src/store_port/persist/live_call.rs:1692 (+4) |
| `ask::produce::Change` | TEST-ONLY | src/store_port/persist/live_blobs.rs:982, src/store_port/persist/live_person.rs:982, src/store_port/persist/live_voice.rs:38 |
| `ask::produce::ContentFacts` | TEST-ONLY | src/store_port/persist/live_blobs.rs:5, src/store_port/persist/live_call.rs:1147, src/store_port/persist/live_call.rs:1692 (+6) |
| `ask::produce::FileAddress` | TEST-ONLY | src/store_port/persist/live_blobs.rs:5, src/store_port/persist/live_call.rs:387, src/store_port/persist/live_call.rs:537 (+1) |
| `ask::produce::FileManifest` | TEST-ONLY | src/store_port/persist/live_tree.rs:14 |
| `ask::produce::Founder` | TEST-ONLY | src/store_port/persist/live_blobs.rs:982, src/store_port/persist/live_mls.rs:399, src/store_port/persist/live_person.rs:982 (+1) |
| `ask::produce::Founding` | TEST-ONLY | src/store_port/persist/live_blobs.rs:982, src/store_port/persist/live_mls.rs:399, src/store_port/persist/live_person.rs:982 (+1) |
| `ask::produce::GrantAt` | TEST-ONLY | src/store_port/persist/live_voice.rs:38 |
| `ask::produce::GrantAxis` | TEST-ONLY | src/store_port/persist/live_voice.rs:38 |
| `ask::produce::GrantTo` | TEST-ONLY | src/store_port/persist/live_voice.rs:38 |
| `ask::produce::GroupKind` | MLS-ONLY (+tests) | src/store_port/persist/live_blobs.rs:5, src/store_port/persist/live_call.rs:1147, src/store_port/persist/live_call.rs:1692 (+9) |
| `ask::produce::KeyRecord` | TEST-ONLY | src/store_port/persist/live_blobs.rs:915, src/store_port/persist/live_person.rs:982, src/store_port/persist/live_voice.rs:38 |
| `ask::produce::Occurrence` | TEST-ONLY | src/store_port/persist/live_person.rs:982, src/store_port/persist/live_voice.rs:38 |
| `ask::produce::OccurrenceKind` | TEST-ONLY | src/store_port/persist/live_person.rs:982, src/store_port/persist/live_voice.rs:38 |
| `ask::produce::Proposal` | TEST-ONLY | src/store_port/persist/live_blobs.rs:982, src/store_port/persist/live_person.rs:982, src/store_port/persist/live_voice.rs:38 |
| `ask::produce::Retraction` | TEST-ONLY | src/store_port/persist/live_blobs.rs:5 |
| `ask::produce::RoomKeyFacts` | TEST-ONLY | src/store_port/persist/live_blobs.rs:915, src/store_port/persist/live_voice.rs:38 |
| `ask::produce::accept_invitation` | TEST-ONLY | src/store_port/persist/live_blobs.rs:982, src/store_port/persist/live_person.rs:982, src/store_port/persist/live_voice.rs:38 |
| `ask::produce::content_row` | TEST-ONLY | src/store_port/persist/live_call.rs:1147, src/store_port/persist/live_call.rs:1692, src/store_port/persist/live_disclosure.rs:15 (+2) |
| `ask::produce::content_withdraw` | TEST-ONLY | src/store_port/persist/live_blobs.rs:5 |
| `ask::produce::counted_widening` | TEST-ONLY | src/store_port/persist/live_blobs.rs:982, src/store_port/persist/live_person.rs:982, src/store_port/persist/live_voice.rs:38 |
| `ask::produce::file_manifest` | TEST-ONLY | src/store_port/persist/live_tree.rs:14 |
| `ask::produce::file_row` | TEST-ONLY | src/store_port/persist/live_blobs.rs:5, src/store_port/persist/live_call.rs:387, src/store_port/persist/live_call.rs:537 (+1) |
| `ask::produce::forward_grant` | TEST-ONLY | src/store_port/persist/live_voice.rs:38 |
| `ask::produce::found_room` | TEST-ONLY | src/store_port/persist/live_blobs.rs:982, src/store_port/persist/live_mls.rs:399, src/store_port/persist/live_person.rs:982 (+1) |
| `ask::produce::further_voice` | TEST-ONLY | src/store_port/persist/live_blobs.rs:944, src/store_port/persist/live_call.rs:1598, src/store_port/persist/live_call.rs:1692 (+5) |
| `ask::produce::grant_acceptance` | TEST-ONLY | src/store_port/persist/live_tree.rs:14 |
| `ask::produce::key_grant_signed` | TEST-ONLY | src/store_port/persist/live_voice.rs:38 |
| `ask::produce::key_record` | TEST-ONLY | src/store_port/persist/live_blobs.rs:915, src/store_port/persist/live_person.rs:982, src/store_port/persist/live_voice.rs:38 |
| `ask::produce::mls::CommitFacts` | MLS-ONLY | src/store_port/persist/mls.rs:12 |
| `ask::produce::mls::CommitMls` | MLS-ONLY | src/store_port/persist/mls.rs:12 |
| `ask::produce::mls::KeyPackageFacts` | MLS-ONLY | src/store_port/persist/mls.rs:12 |
| `ask::produce::mls::LeafVouchFacts` | MLS-ONLY | src/store_port/persist/mls.rs:12 |
| `ask::produce::mls::MlsRoom` | MLS-ONLY | src/store_port/persist/mls.rs:12 |
| `ask::produce::mls::VouchPlacement` | MLS-ONLY | src/store_port/persist/mls.rs:12 |
| `ask::produce::mls::WelcomeFacts` | MLS-ONLY | src/store_port/persist/mls.rs:12 |
| `ask::produce::occurrence` | TEST-ONLY | src/store_port/persist/live_person.rs:982, src/store_port/persist/live_voice.rs:38 |
| `ask::produce::owner_binding` | TEST-ONLY | src/store_port/persist/live_blobs.rs:944, src/store_port/persist/live_call.rs:1598, src/store_port/persist/live_call.rs:1692 (+3) |
| `ask::produce::owner_binding_for` | TEST-ONLY | src/store_port/persist/live_person.rs:326 |
| `ask::produce::pipeline_grant` | TEST-ONLY | src/store_port/persist/live_tree.rs:14 |
| `ask::produce::propose_member` | TEST-ONLY | src/store_port/persist/live_blobs.rs:982, src/store_port/persist/live_person.rs:982, src/store_port/persist/live_voice.rs:38 |
| `ask::root::in_force` | TEST-ONLY | src/store_port/persist/live_tree.rs:196 |
| `federation::edition2::emit::sorted_map` | TEST-ONLY | src/store_port/persist/live_tree.rs:17 |
| `federation::edition2::fixture_genesis::identity_ref_of` | TEST-ONLY | src/store_port/persist/live_tree.rs:18 |
| `federation::edition2::fixture_genesis::kid_of` | TEST-ONLY | src/store_port/persist/live_tree.rs:18 |
| `federation::edition2::fixture_genesis::test_key` | TEST-ONLY | src/store_port/persist/live_tree.rs:18 |
| `federation::edition2::fixture_occurrence::BindOptions` | TEST-ONLY | src/store_port/persist/live_tests.rs:297 |
| `federation::edition2::fixture_occurrence::put_bind` | TEST-ONLY | src/store_port/persist/live_tests.rs:297 |
| `federation::edition2::fixture_switch::key_record` | TEST-ONLY | src/store_port/persist/live_tests.rs:298 |
| `federation::edition2::fixture_switch::kid` | TEST-ONLY | src/store_port/persist/live_tests.rs:298 |
| `federation::edition2::occurrence::BindTerms` | TEST-ONLY | src/store_port/persist/live_call.rs:1259, src/store_port/persist/live_tests.rs:497 |
| `federation::edition2::occurrence::BindTransport` | TEST-ONLY | src/store_port/persist/live_call.rs:1259, src/store_port/persist/live_tests.rs:497 |
| `federation::edition2::occurrence::publish_bind` | TEST-ONLY | src/store_port/persist/live_call.rs:1259, src/store_port/persist/live_tests.rs:497 |
| `present::k5::blob::Pending` | TEST-ONLY | src/store_port/persist/blobs.rs:968 |
| `present::k5::blob::Refusal` | TEST-ONLY | src/store_port/persist/blobs.rs:968 |
| `present::mls::P_COMMIT` | MLS-ONLY | src/store_port/persist/mls.rs:373 |
| `present::mls::P_KEY_PACKAGE` | MLS-ONLY | src/store_port/persist/mls.rs:373 |
| `present::mls::P_WELCOME` | MLS-ONLY | src/store_port/persist/mls.rs:373 |
| `present::mls::derive` | MLS-ONLY | src/store_port/persist/mls.rs:373 |
| `signing::LocalSignerConfig` | TEST-ONLY | src/store_port/persist/live_person.rs:928, src/store_port/persist/live_tests.rs:8, src/store_port/persist/live_tree.rs:21 (+1) |

### G.3 `Engine` methods edge calls

Not LIVE:

| method | verdict | where |
|---|---|---|
| `Engine::dial_hints_for` | TEST-ONLY | src/store_port/persist/live_call.rs:1492 |
| `Engine::evict_file_tree_cache` | TEST-ONLY | src/store_port/persist/live_tree.rs:339 |
| `Engine::mls_branch_standing` | MLS-ONLY | src/store_port/persist/mls.rs:292 |
| `Engine::mls_commit_delta` | MLS-ONLY | src/store_port/persist/mls.rs:313 |
| `Engine::mls_commit_head` | MLS-ONLY | src/store_port/persist/mls.rs:267 |
| `Engine::mls_key_package_servable` | MLS-ONLY | src/store_port/persist/mls.rs:355 |
| `Engine::mls_key_package_spent` | MLS-ONLY | src/store_port/persist/mls.rs:452 |
| `Engine::mls_key_package_spent_by` | MLS-ONLY | src/store_port/persist/mls.rs:337 |
| `Engine::mls_welcome_starts` | MLS-ONLY | src/store_port/persist/mls.rs:585 |
| `Engine::owner_binding_draft` | TEST-ONLY | src/store_port/persist/live_tree.rs:175 |
| `Engine::put_file_tree_bytes` | TEST-ONLY | src/store_port/persist/live_tree.rs:273 |
| `Engine::register_self_federation_key` | TEST-ONLY | src/store_port/persist/live_blobs.rs:652, src/store_port/persist/live_tests.rs:1171, src/store_port/persist/live_tests.rs:1784 (+3) |
| `Engine::sign_blind_draft` | TEST-ONLY | src/store_port/persist/live_blobs.rs:1241, src/store_port/persist/live_blobs.rs:207, src/store_port/persist/live_blobs.rs:468 (+7) |
| `Engine::sign_stream_sth` | T7-ONLY | src/store_port/persist/blobs/chunks.rs:737 |
| `Engine::state_community_founding` | TEST-ONLY | src/store_port/persist/live_blobs.rs:659, src/store_port/persist/live_call.rs:151, src/store_port/persist/live_call.rs:94 (+1) |
| `Engine::submit_owner_binding` | TEST-ONLY | src/store_port/persist/live_tree.rs:188 |
| `Engine::submit_voice` | TEST-ONLY | src/store_port/persist/live_tree.rs:230, src/store_port/persist/live_tree.rs:267 |
| `Engine::voice_held_row` | TEST-ONLY | src/store_port/persist/live_call.rs:126, src/store_port/persist/live_call.rs:186 |
| `Engine::voice_readings` | TEST-ONLY | src/store_port/persist/live_call.rs:1793, src/store_port/persist/live_person.rs:1187, src/store_port/persist/live_person.rs:737 (+3) |

LIVE (41): `admit_contact_owner_rows`, `admit_pre_seal_answer`, `apply_replicated_statement_from`, `backend`, `blob_len`, `canonical_bootstrap_hints`, `composite_signer`, `cut_withdrawn_file_chunks`, `disclosures_wanted_since`, `edition2_held_reason`, `federation_directory`, `fetch_disclosures`, `file_blobs_of`, `file_chunks`, `file_head`, `file_holders`, `file_holdings`, `file_manifest`, `file_plan`, `file_received_by`, `file_rows_of_stream`, `genesis_in_force`, `local_derived_key_id`, `may_offer_file_blob`, `may_receive_file_blob`, `node_answers_for`, `open_mls_state`, `owed_files`, `own_file_blob_receipt`, `park_file_bytes`, `person_rows`, `put_disclosures`, `put_edition2_statement`, `put_file_bytes`, `put_file_chunk`, `put_file_manifest`, `put_genesis_bundle`, `read_file`, `record_dial_hints`, `sign_draft`, `statement_for_peer_by_statement`.

`open_mls_state` is LIVE despite its name: it opens the sealed room-state KV (`SealedKv::open`, `persist.rs:451`), which Server installs as `wire.room_state`. `composite_signer` is used by the MLS code and also by live blob code.

### G.4 What edge still needs after the proposed removals

- **Whatever T7 and T8 decide**, edge production keeps every LIVE path in G.1 and G.2 (the full list: `<scratch>/census/g.json`), and the 41 LIVE `Engine` methods.
  - Modules: `ask::{accord, admit, audience, blobs, chunks, disclosures, hello, key_grants, person, produce (Pen, RoomVoice), reads, route, route_read, rows, seats}`, `encrypted_kv`, `engine::{Engine, BackendDispatch}`, `federation::{Error, FederationDirectory, BlobError, BlobStorage, blobs, custody_ack, types::identity_type, erasable::{DisclosureSet, split}}`, `federation::edition2::{contact, door::raw_payload, emit (Draft, KEY_RECORD_FAMILY, family_of_dimension), genesis, ingest, names::RowId, produce::signer_identity, receipts, store}`, `present::{PresentError, k5::{blob, copy, planes}}`.
  - T2 (reachability, av_backpressure, runtime_budget), hidden groups, and the other tranches change none of these.
- **If T7 removes `publish_chunked_file` / `keep_planned`**: edge production stops naming `ask::chunks::plan_file` and `Engine::sign_stream_sth`. Both stay in tests: `live_blobs.rs:50,108`, `live_call.rs:536,596` call `plan_file` and `keep_planned`. Those tests would need rewriting, or the pair kept `#[cfg(test)]`.
- **If T8 removes rooms-mls and the ungated MLS port**, edge stops naming:
  - `ask::mls` (and `MlsError`, `MlsGroup`, `MlsState`, `Trees`)
  - `ask::produce::mls` (and its 7 `*Facts` and `MlsRoom` types)
  - `present::mls` (and `derive`, `P_COMMIT`, `P_KEY_PACKAGE`, `P_WELCOME`), `present::PRow`, `present::k5::mls::CommitHead`
  - `ask::produce::GroupKind`, `federation::erasable::BlindDraft`, `signing::LocalSigner` (production)
  - and the 7 `Engine::mls_*` reads: `mls_commit_head`, `mls_welcome_starts`, `mls_branch_standing`, `mls_commit_delta`, `mls_key_package_spent_by`, `mls_key_package_servable`, `mls_key_package_spent`

  `GroupKind`, `BlindDraft` and `LocalSigner` stay in edge tests. The persist v63 engine methods edge does **not** call (`mls_group_id`, `mls_call_group_id`, `mls_leaf_vouches`, `mls_vouch_ends*`, `mls_welcome_counts`, `mls_uncited_withdrawals`, `mls_signer_voice`, `mls_of`, ...) are not kept alive by edge either way.
- **Test-only surface**: the 85 TEST-ONLY paths and 11 TEST-ONLY `Engine` methods are fixtures for edge's in-crate tests:
  - the `ask::produce` builders (`content_row`, `file_row`, `owner_binding`, `found_room`, `key_grant*`, `further_voice`, `occurrence`, ...)
  - the `federation::edition2::fixture_*` modules, `occurrence::publish_bind`, `group::CommunityFounding`
  - `Engine::{sign_blind_draft, register_self_federation_key, state_community_founding, voice_readings, submit_voice, ...}`

  Persist can move or rename them only together with an edge test change. Production code does not depend on them.

Caveats:
- `Engine` methods were found by the receiver name `engine` (`self.engine.x(`, `engine.x(`). A method reached through another binding, or through a trait Persist implements, would be missed. `Engine` has one holder in edge (`persist.rs:251`), so the risk is small.
- Free functions are matched by path or `use` only. A name imported through a `use` takes the class and region of that `use` line.

---

## Proposed tranches (lowest risk first; each one reviewable and gated alone)

Gate for every tranche: `cargo clippy --all-targets` on the 3-feature and the 4-feature (with `rooms-mls`) lanes with `-D warnings`, the lib tests of the touched modules (targeted, through grace), `python3 -I tools/token_list.py check`, and `cargo fmt --all`. From T2 on, build CIRISServer-07 against the branch too, because of the `gone::transport` glob and the pub API.

| # | tranche | contents | approx. lines | risk |
|---|---|---|---|---|
| T1 | Manifest and doc-only debris | Delete the `_reticulum-module` feature. Remove deps `unicode-properties` and `tracing-subscriber` (normal and dev; `mesh-harness = []` until T6). Remove redundant dev-deps `hex`, `sha2`, `async-trait`. Delete `mesh/wire/replication_counters.rs`. Fix the `lib.rs` crate doc. Fix `token_list.py` to skip `cfg(test)` and `live_*` and regenerate (-6 rows). | about 80 src/manifest, plus the token doc | none: no item changes |
| T2 | Three dead modules | `reachability.rs` (+ `lib.rs` allow and re-export), `TransportId`/`TransportError` from `transport/mod.rs`, dep `parking_lot`. `transport/av_backpressure.rs`. `runtime_budget.rs`. Update `docs/FEATURES.md` if it lists them. | about 1,670 (prod about 950) | low. Pub API with no consumer (Server's only mention is an already-broken bench). |
| T3 | Dead items under the `call::tree` allow, plus `blob::pull` origin | `UPLINK_STALL_LEGS` dup, `set_drain_off_for_test`, `note_relayed`, `relayed_to` x2, `RelayedTo`; the `Pull::origin` field (+ `Origin::Owed` if agreed); testkit fields. **Settle `counts.relayed_bytes` first** (feed it or drop it). Then remove `#[allow(dead_code)]` from `pub mod tree` and fix whatever rustc then reports. | about 100, plus whatever the lint finds | low to medium (the lint removal may surface more) |
| T4 | Plain unused pub items (A.2, excluding host API and mls) | Consts and getters: `MAX_KEY_ID_LEN`, `AUDIO_STALE_MS`, `PLANE_BULK`, `RETRY_EVERY`, `NOT_YET_REASON`, `FILE_TOO_LARGE_TEXT`, `RELAY_DORMANT`, `SMALL_SET_PER_LAYER`, `FORMAT`, `HOP_KEY_MEMBER`, `LINK_REASSEMBLY_TORN`, `DEFAULT_LIMIT`, `COUNT_UNKNOWN`. Plus `framing_of`, `own_streams`, `frame_refusals`, `transport_relay`, `is_member`, `set_class_policy`, `class_policy`, `set_eligible`, `write_unsigned`, `narrowed`, `keyed_from`, `is_file_family`, the unused `MemStore` setters, the `*_with` RNG variants. **Not** `sheds_relayed_video` until it is confirmed unwanted. | about 200 | low |
| T5 | Earlier forms | `RnsIdentity::Keystore` + `load_with_keystore` + direct dep `ciris-keyring`. `ciris_edge_version` FFI + `VERSION_CSTR` (the last `#[allow(unsafe_code)]`). `EgressMeter::new`'s ignored param. Rewrite the stale "until persist 62.1" comment. Delete or re-wire `tools/log_citations.py`. | about 210 | low to medium (pub enum variant; check Server matches on `RnsIdentity` exhaustively: it only builds `File`) |
| T6 | Test-only surface to `cfg(test)`, and drop `mesh-harness` | Fold the 35 `cfg(any(test, feature = "mesh-harness"))` into `cfg(test)`, delete the feature, edit the 4 `ci.yml` lines. Move the 177 test-only prod items (A.3) under `#[cfg(test)]` or into the test modules. Do this per module, not as one commit. | net about 0 deleted, about 1,700 narrowed | medium (CI matrix change; touches many files) |
| T7 | **Decision: host API Server never adopted** | `rooms_events` (**possible integration gap**), `hidden_*`, `onion_hop_key`, `set_room_recipients`, `pacer_stats`, `accord_budget_bytes`, `dial_with_key`, `run_links`, `publish_chunked_file`, plus the A.3 host-looking ones (`onion_submit`, `pairing_code`, `register_consumer`, `install_voice_grants`). | about 140 + about 200 | needs the maintainer / Server owner |
| T8 | **Decision: dormant subsystems** | Hidden groups (about 1.5k + node plumbing). rooms-mls (about 21.3k gated + about 1.4k ungated port surface + 5 optional deps; `chrono` to optional). If MLS is kept: at least gate C.3 on the feature. | about 1.6k / about 22.7k | product decision |
| T9 | Docs (F) | Prune or mark historical the docs in F, fix the paths, regenerate FEATURES/TOKENS. | doc lines only | none |

Totals for mechanical tranches T1-T6 (no decision needed): about 2.3k lines deleted outright, about 1.7k narrowed to `cfg(test)`, and 5 deps or features gone (`_reticulum-module`, `mesh-harness`, `unicode-properties`, `tracing-subscriber`, `parking_lot`; `ciris-keyring` direct). With the decisions in T7-T8, up to about 25k more.

### Unsure / ask first
1. `MeshHandle::rooms_events` is never taken by Server, so `RoomsOut::MintDue` / `Expired` are dropped and counted. Dead, or a missing host hookup?
2. `counts.relayed_bytes` / `relayed_to` are never fed (`note_relayed` has no caller). A lost wire-up, or dead?
3. `ServiceTier::sheds_relayed_video` is unused, while its audio sibling is used in tests. Was video shedding at tier 1 meant to be wired?
4. MLS and hidden groups: keep as built-not-shipped, or cut on the 47 line the way persist 63 cut its unused families?
5. A.3 host-looking items (`onion_submit`, `pairing_code`, `register_consumer`, `install_voice_grants`): planned for 47.5 Server wiring?
6. Name-collision blind spot: items with common names (`new`, `record`, `window`, `snapshot`, ...) may be unused and are not listed. The A lists are a floor.

---

## Appendix A.2: used by nothing (all-zero counts)

| file:line | kind | name | lines | edge prod / test / bench / Server | note |
|---|---|---|---|---|---|
| `src/call/auth.rs:1690` | fn | `framing_of` | 4 | 0 / 0 / 0 / 0 |  |
| `src/call/core.rs:997` | fn | `own_streams` | 4 | 0 / 0 / 0 / 0 |  |
| `src/call/recv.rs:1076` | fn | `frame_refusals` | 7 | 0 / 0 / 0 / 0 |  |
| `src/call/tree/admission.rs:305` | fn | `is_member` | 5 | 0 / 0 / 0 / 0 |  |
| `src/call/tree/admission.rs:387` | fn | `set_class_policy` | 4 | 0 / 0 / 0 / 0 |  |
| `src/call/tree/admission.rs:393` | fn | `class_policy` | 5 | 0 / 0 / 0 / 0 |  |
| `src/call/tree/mod.rs:326` | fn | `transport_relay` | 16 | 0 / 0 / 0 / 0 |  |
| `src/call/tree/selector.rs:363` | fn | `set_eligible` | 6 | 0 / 0 / 0 / 0 |  |
| `src/call/wire.rs:504` | fn | `write_unsigned` | 4 | 0 / 0 / 0 / 0 |  |
| `src/load_ladder.rs:160` | fn | `sheds_relayed_video` | 6 | 0 / 0 / 0 / 0 |  |
| `src/mesh/frame.rs:44` | const | `MAX_KEY_ID_LEN` | 2 | 0 / 0 / 0 / 0 |  |
| `src/mesh/hidden/table.rs:141` | const | `COUNT_UNKNOWN` | 2 | 0 / 0 / 0 / 0 |  |
| `src/mesh/node.rs:6657` | fn | `mls_readd` | 15 | 0 / 0 / 0 / 0 | rooms-mls |
| `src/mesh/node.rs:6701` | fn | `rooms_events` | 10 | 0 / 0 / 0 / 0 |  |
| `src/mesh/node.rs:6712` | fn | `hidden_sync_room` | 13 | 0 / 0 / 0 / 0 |  |
| `src/mesh/node.rs:6724` | fn | `hidden_leave_room` | 11 | 0 / 0 / 0 / 0 |  |
| `src/mesh/node.rs:6738` | fn | `hidden_resolve` | 9 | 0 / 0 / 0 / 0 |  |
| `src/mesh/node.rs:6929` | fn | `onion_hop_key` | 5 | 0 / 0 / 0 / 0 |  |
| `src/mesh/node.rs:7125` | fn | `set_room_recipients` | 7 | 0 / 0 / 0 / 0 |  |
| `src/mesh/node.rs:7175` | fn | `pacer_stats` | 9 | 0 / 0 / 0 / 0 |  |
| `src/mesh/node.rs:7191` | fn | `accord_budget_bytes` | 5 | 0 / 0 / 0 / 0 |  |
| `src/mesh/pace.rs:84` | const | `AUDIO_STALE_MS` | 4 | 0 / 0 / 0 / 0 |  |
| `src/mesh/peer.rs:178` | const | `PLANE_BULK` | 5 | 0 / 0 / 0 / 0 |  |
| `src/mesh/peer.rs:2046` | fn | `run_links` | 22 | 0 / 0 / 0 / 0 |  |
| `src/mesh/replicate.rs:1806` | fn | `narrowed` | 5 | 0 / 0 / 0 / 0 |  |
| `src/mesh/rns.rs:1208` | fn | `dial_with_key` | 8 | 0 / 0 / 0 / 0 |  |
| `src/mesh/shape/book.rs:125` | const | `FILE_TOO_LARGE_TEXT` | 2 | 0 / 0 / 0 / 0 |  |
| `src/mesh/wire/call.rs:127` | const | `RETRY_EVERY` | 2 | 0 / 0 / 0 / 0 |  |
| `src/mesh/wire/direct.rs:877` | const | `NOT_YET_REASON` | 3 | 0 / 0 / 0 / 0 |  |
| `src/mesh/wire/shaper.rs:270` | fn | `keyed_from` | 16 | 0 / 0 / 0 / 0 |  |
| `src/onion/hop_key.rs:33` | const | `HOP_KEY_MEMBER` | 3 | 0 / 0 / 0 / 0 |  |
| `src/onion/packet.rs:76` | const | `FORMAT` | 2 | 0 / 0 / 0 / 0 |  |
| `src/onion/packet.rs:762` | fn | `build_route_blob_with` | 12 | 0 / 0 / 0 / 0 | cfg(any(test, mesh-harness)) |
| `src/onion/packet.rs:906` | fn | `build_packet_onto_blob_with` | 14 | 0 / 0 / 0 / 0 | cfg(any(test, mesh-harness)) |
| `src/onion/tokens.rs:27` | const | `RELAY_DORMANT` | 2 | 0 / 0 / 0 / 0 |  |
| `src/onion/tokens.rs:104` | const | `SMALL_SET_PER_LAYER` | 3 | 0 / 0 / 0 / 0 |  |
| `src/reachability.rs:421` | fn | `last_liveness` | 13 | 0 / 0 / 0 / 0 |  |
| `src/rooms/mls/group.rs:546` | fn | `placement_id` | 3 | 0 / 0 / 0 / 0 | rooms-mls |
| `src/rooms/mls/group.rs:2126` | fn | `ciphersuite_id` | 4 | 0 / 0 / 0 / 0 | rooms-mls |
| `src/rooms/mls/group.rs:3003` | fn | `own_presentation` | 8 | 0 / 0 / 0 / 0 | rooms-mls |
| `src/store_port/mem.rs:657` | fn | `person_rows_unavailable` | 7 | 0 / 0 / 0 / 0 | cfg(any(test, mesh-harness)) |
| `src/store_port/mem.rs:711` | fn | `set_clock` | 5 | 0 / 0 / 0 / 0 | cfg(any(test, mesh-harness)) |
| `src/store_port/mem.rs:929` | fn | `refuse_objects` | 4 | 0 / 0 / 0 / 0 | cfg(any(test, mesh-harness)) |
| `src/store_port/mem.rs:935` | fn | `set_accord_lacks` | 5 | 0 / 0 / 0 / 0 | cfg(any(test, mesh-harness)) |
| `src/store_port/mem.rs:1108` | fn | `commit_disclosures` | 4 | 0 / 0 / 0 / 0 | cfg(any(test, mesh-harness)) |
| `src/store_port/mem.rs:1126` | fn | `disclosure_fetches` | 5 | 0 / 0 / 0 / 0 | cfg(any(test, mesh-harness)) |
| `src/store_port/persist/blobs/chunks.rs:712` | fn | `publish_chunked_file` | 19 | 0 / 0 / 0 / 0 |  |
| `src/store_port/plane.rs:25` | fn | `is_file_family` | 5 | 0 / 0 / 0 / 0 |  |
| `src/transport/frame_fragment.rs:305` | const | `LINK_REASSEMBLY_TORN` | 3 | 0 / 0 / 0 / 0 |  |
| `src/transport/frame_fragment.rs:351` | const | `DEFAULT_LIMIT` | 2 | 0 / 0 / 0 / 0 |  |

## Appendix A.3: prod items used only by tests

lines = item extent incl. doc comments; same-name defs > 1 means the test count may include another item's uses.

| file:line | kind | name | lines | edge test uses | same-name defs |
|---|---|---|---|---|---|
| `src/blob/pull.rs:596` | fn | `pull_count` | 5 | 7 | 1 |
| `src/blob/pull.rs:602` | fn | `live_tags` | 5 | 13 | 1 |
| `src/blob/pull.rs:608` | fn | `live_tags_to` | 5 | 1 | 1 |
| `src/blob/pull.rs:620` | fn | `table_len` | 5 | 2 | 1 |
| `src/blob/pull.rs:626` | fn | `holders_len` | 5 | 1 | 1 |
| `src/blob/serve.rs:277` | fn | `pieces_in_pacer` | 5 | 4 | 1 |
| `src/blob/serve.rs:283` | fn | `link_pieces_in_pacer` | 5 | 3 | 1 |
| `src/call/api.rs:591` | fn | `try_event` | 4 | 1 | 1 |
| `src/call/auth.rs:229` | fn | `is_forged` | 4 | 3 | 1 |
| `src/call/auth.rs:1682` | fn | `publishers` | 7 | 2 | 1 |
| `src/call/auth.rs:1695` | fn | `is_bound` | 4 | 2 | 1 |
| `src/call/auth.rs:1712` | fn | `codecs_of` | 4 | 1 | 1 |
| `src/call/auth.rs:1717` | fn | `streams_held` | 4 | 5 | 1 |
| `src/call/core.rs:953` | fn | `roster_order` | 2 | 3 | 1 |
| `src/call/core.rs:1002` | fn | `own_binding` | 4 | 3 | 1 |
| `src/call/inner.rs:244` | const | `HOP_COUNTER_MAX_OPENS` | 3 | 1 | 1 |
| `src/call/recv.rs:685` | fn | `reorder_counts` | 4 | 6 | 1 |
| `src/call/recv.rs:819` | fn | `open_frames` | 4 | 1 | 1 |
| `src/call/send.rs:159` | fn | `starting_at` | 7 | 1 | 1 |
| `src/call/send.rs:520` | fn | `fan_out` | 38 | 6 | 1 |
| `src/call/tree/admission.rs:166` | fn | `nonmember_forwarder` | 9 | 1 | 1 |
| `src/call/tree/mod.rs:307` | fn | `herding_mutant` | 15 | 6 | 1 |
| `src/call/wire.rs:237` | fn | `write_chunk` | 20 | 10 | 1 |
| `src/call/wire.rs:448` | fn | `to_owned_frame` | 14 | 1 | 1 |
| `src/call/wire.rs:711` | fn | `peek_kind` | 7 | 1 | 1 |
| `src/load_ladder.rs:174` | fn | `own_call_audio_only` | 6 | 1 | 1 |
| `src/load_ladder.rs:389` | fn | `no_hysteresis` | 9 | 1 | 1 |
| `src/load_levers.rs:93` | fn | `lever_change_keys` | 11 | 1 | 1 |
| `src/load_levers.rs:198` | fn | `set_steps` | 5 | 4 | 1 |
| `src/load_levers.rs:205` | fn | `install_obligations` | 5 | 1 | 1 |
| `src/load_levers.rs:319` | fn | `walk_stretch` | 16 | 1 | 1 |
| `src/load_levers.rs:335` | fn | `page_budget` | 6 | 4 | 1 |
| `src/load_levers.rs:342` | fn | `bulk_in_flight` | 5 | 3 | 1 |
| `src/mesh/accord.rs:167` | fn | `statements_in_window` | 10 | 4 | 1 |
| `src/mesh/admit.rs:242` | fn | `raw_links` | 4 | 2 | 1 |
| `src/mesh/admit.rs:247` | fn | `unattributed_links` | 4 | 3 | 1 |
| `src/mesh/admit.rs:252` | fn | `decaps_in_flight` | 4 | 4 | 1 |
| `src/mesh/anchor.rs:35` | const | `CODE_NODE_KEY_MISMATCH` | 2 | 11 | 1 |
| `src/mesh/anchor.rs:37` | const | `CODE_ROUTE_SIGNER_MISMATCH` | 2 | 3 | 1 |
| `src/mesh/anchor.rs:39` | const | `CODE_ROUTE_CARRIES_NO_TRANSIT_KEY` | 2 | 3 | 1 |
| `src/mesh/anchor.rs:41` | const | `CODE_OWNER_MISMATCH` | 2 | 3 | 1 |
| `src/mesh/anchor.rs:43` | const | `CODE_OWNER_BINDING_NOT_FOR_NODE` | 2 | 3 | 1 |
| `src/mesh/anchor.rs:247` | fn | `route_is_dialled` | 9 | 2 | 1 |
| `src/mesh/awake.rs:91` | fn | `is_frozen` | 5 | 2 | 1 |
| `src/mesh/budget.rs:409` | fn | `tokens_bits` | 5 | 1 | 1 |
| `src/mesh/budget.rs:415` | fn | `floor_bits` | 5 | 3 | 1 |
| `src/mesh/budget.rs:441` | fn | `taken_bits` | 5 | 10 | 1 |
| `src/mesh/direct.rs:587` | fn | `peer_count` | 5 | 5 | 1 |
| `src/mesh/direct.rs:593` | fn | `held_count` | 5 | 8 | 1 |
| `src/mesh/direct.rs:599` | fn | `guard_on` | 7 | 11 | 1 |
| `src/mesh/mailbox.rs:587` | fn | `held_for` | 2 | 27 | 1 |
| `src/mesh/mailbox.rs:595` | fn | `recipients_held_for` | 4 | 6 | 1 |
| `src/mesh/mailbox.rs:600` | fn | `outstanding` | 4 | 26 | 3 |
| `src/mesh/media.rs:342` | fn | `check_base_budget` | 14 | 3 | 1 |
| `src/mesh/media.rs:525` | fn | `media_endpoint` | 11 | 4 | 1 |
| `src/mesh/node.rs:6391` | fn | `register_consumer` | 18 | 4 | 1 |
| `src/mesh/node.rs:6614` | fn | `mls_install_seat` | 14 | 2 | 1 |
| `src/mesh/node.rs:6627` | fn | `mls_start_chat_group` | 12 | 4 | 1 |
| `src/mesh/node.rs:6641` | fn | `mls_accept_invitation` | 13 | 3 | 1 |
| `src/mesh/node.rs:6671` | fn | `mls_note_roster` | 13 | 5 | 1 |
| `src/mesh/node.rs:6690` | fn | `mls_events` | 12 | 2 | 1 |
| `src/mesh/node.rs:6787` | fn | `code_dial_notices` | 6 | 2 | 1 |
| `src/mesh/node.rs:6794` | fn | `pairing_code` | 22 | 5 | 2 |
| `src/mesh/node.rs:6861` | fn | `onion_submit` | 23 | 2 | 1 |
| `src/mesh/node.rs:6990` | fn | `shaped_links` | 9 | 34 | 1 |
| `src/mesh/node.rs:7003` | fn | `frame_sender` | 9 | 1 | 1 |
| `src/mesh/node/lifecycle.rs:387` | fn | `tier_changes` | 7 | 3 | 1 |
| `src/mesh/node/lifecycle.rs:393` | fn | `service_tier` | 5 | 6 | 1 |
| `src/mesh/onion_status.rs:166` | fn | `check_conp_frame` | 44 | 7 | 1 |
| `src/mesh/pace.rs:644` | fn | `release_all` | 4 | 3 | 1 |
| `src/mesh/pace.rs:649` | fn | `force_age` | 5 | 6 | 1 |
| `src/mesh/pace.rs:663` | fn | `sent_since` | 8 | 2 | 1 |
| `src/mesh/pace.rs:671` | fn | `dropped_units` | 5 | 1 | 1 |
| `src/mesh/pace.rs:795` | fn | `outstanding` | 5 | 26 | 3 |
| `src/mesh/pace.rs:801` | fn | `outstanding_on` | 9 | 2 | 1 |
| `src/mesh/replicate.rs:1188` | fn | `rewalk_owed` | 5 | 3 | 1 |
| `src/mesh/replicate.rs:1196` | fn | `reread_from` | 7 | 3 | 1 |
| `src/mesh/replicate.rs:1567` | fn | `id_set_len` | 29 | 5 | 1 |
| `src/mesh/replicate.rs:1598` | fn | `queue_capacity` | 14 | 2 | 1 |
| `src/mesh/replicate.rs:3477` | fn | `set_accord_budget` | 7 | 6 | 1 |
| `src/mesh/request.rs:945` | fn | `reissue` | 13 | 3 | 1 |
| `src/mesh/request.rs:1059` | fn | `outstanding` | 4 | 26 | 3 |
| `src/mesh/rns.rs:463` | fn | `with_seat_bootstrap` | 42 | 3 | 1 |
| `src/mesh/rns.rs:1222` | fn | `direct_retry_enabled` | 5 | 2 | 1 |
| `src/mesh/rns.rs:1228` | fn | `layer_limits` | 5 | 3 | 1 |
| `src/mesh/rns.rs:1284` | fn | `datagram_counters` | 8 | 1 | 1 |
| `src/mesh/seal.rs:293` | fn | `with_max_frame` | 6 | 1 | 1 |
| `src/mesh/seal.rs:428` | fn | `stale_phase_count` | 5 | 2 | 1 |
| `src/mesh/seal.rs:434` | fn | `replay_count` | 5 | 2 | 1 |
| `src/mesh/shape/book.rs:292` | fn | `check_call_allowed` | 9 | 3 | 1 |
| `src/mesh/shape/book.rs:319` | fn | `max_monthly_cover_bytes_each_way` | 5 | 1 | 1 |
| `src/mesh/shape/book.rs:679` | fn | `is_asked` | 4 | 2 | 1 |
| `src/mesh/shape/book.rs:725` | fn | `chat_may_ride` | 13 | 5 | 1 |
| `src/mesh/shape/cell.rs:725` | fn | `encode_within` | 50 | 9 | 1 |
| `src/mesh/shape/shaper.rs:92` | fn | `for_class` | 10 | 10 | 1 |
| `src/mesh/shape/shaper.rs:121` | fn | `mean_gap_ms` | 5 | 2 | 1 |
| `src/mesh/shape/shaper.rs:445` | fn | `reassembly_buffered` | 4 | 1 | 1 |
| `src/mesh/stall.rs:256` | fn | `note_peer_alive` | 2 | 1 | 1 |
| `src/mesh/stall.rs:271` | fn | `peer_alive_within` | 4 | 3 | 1 |
| `src/mesh/wire/anchor.rs:432` | fn | `refusal_counts` | 5 | 8 | 1 |
| `src/mesh/wire/anchor.rs:463` | fn | `next_wake_ms` | 10 | 1 | 1 |
| `src/mesh/wire/anchor.rs:724` | fn | `on_retry` | 4 | 1 | 1 |
| `src/mesh/wire/blob.rs:726` | fn | `own_reader` | 5 | 2 | 1 |
| `src/mesh/wire/call.rs:125` | const | `CONTROL_BACKLOG` | 2 | 2 | 1 |
| `src/mesh/wire/call.rs:1474` | fn | `unsubscribe_track` | 9 | 1 | 1 |
| `src/mesh/wire/call.rs:1484` | fn | `use_call_key` | 7 | 3 | 1 |
| `src/mesh/wire/call.rs:1541` | fn | `call_reach` | 7 | 16 | 1 |
| `src/mesh/wire/call.rs:1576` | fn | `call_frames_waiting` | 6 | 3 | 1 |
| `src/mesh/wire/call.rs:1616` | fn | `call_leg_stats` | 19 | 7 | 1 |
| `src/mesh/wire/call.rs:1635` | fn | `call_stream_stats` | 6 | 1 | 1 |
| `src/mesh/wire/call.rs:1641` | fn | `start_pending` | 5 | 8 | 1 |
| `src/mesh/wire/disclosure.rs:284` | fn | `pending_len` | 5 | 2 | 1 |
| `src/mesh/wire/mailbox.rs:391` | fn | `sync_rooms` | 3 | 3 | 1 |
| `src/mesh/wire/mailbox.rs:405` | fn | `answer_unknown` | 14 | 1 | 1 |
| `src/mesh/wire/onion.rs:446` | fn | `may_carry_media` | 11 | 2 | 1 |
| `src/mesh/wire/onion.rs:458` | fn | `may_upgrade_direct` | 11 | 1 | 1 |
| `src/mesh/wire/rooms.rs:464` | fn | `mint_for_recipients` | 31 | 13 | 1 |
| `src/mesh/wire/rooms.rs:552` | fn | `seal_body` | 13 | 7 | 1 |
| `src/mesh/wire/rooms.rs:622` | fn | `set_archive_window` | 12 | 3 | 1 |
| `src/mesh/wire/rooms_voice.rs:555` | fn | `install_voice_grants` | 53 | 9 | 1 |
| `src/mesh/wire/shaper.rs:291` | fn | `off_answer` | 10 | 3 | 1 |
| `src/onion/layers.rs:86` | fn | `period_of` | 5 | 2 | 1 |
| `src/onion/packet.rs:261` | fn | `from_root_seed` | 6 | 2 | 1 |
| `src/onion/packet.rs:302` | fn | `split_of_xwing_seed` | 7 | 1 | 1 |
| `src/onion/packet.rs:752` | fn | `build_route_blob` | 8 | 3 | 1 |
| `src/onion/packet.rs:844` | fn | `build_packet` | 8 | 11 | 1 |
| `src/onion/packet.rs:892` | fn | `build_packet_onto_blob` | 14 | 1 | 1 |
| `src/onion/packet.rs:1031` | fn | `open_fetched_body` | 17 | 4 | 1 |
| `src/onion/relay.rs:234` | fn | `with_hold_bound` | 6 | 1 | 1 |
| `src/onion/relay.rs:258` | fn | `replay_tags_held` | 9 | 2 | 1 |
| `src/onion/sender.rs:159` | fn | `build_delivery` | 9 | 1 | 1 |
| `src/rate_limit.rs:218` | fn | `with_long_windows` | 6 | 2 | 1 |
| `src/rate_limit.rs:225` | fn | `with_backoff` | 6 | 3 | 1 |
| `src/reachability.rs:141` | fn | `ratio` | 25 | 6 | 1 |
| `src/reachability.rs:400` | fn | `snapshot_all` | 17 | 1 | 1 |
| `src/rooms/keys.rs:507` | fn | `unloaded_rooms` | 5 | 1 | 1 |
| `src/rooms/keys.rs:722` | fn | `excluded_count` | 5 | 2 | 1 |
| `src/rooms/keys.rs:993` | fn | `open_or_fail` | 10 | 1 | 1 |
| `src/rooms/keys.rs:1233` | fn | `stream_deks` | 8 | 1 | 1 |
| `src/rooms/mls/archive_mode.rs:76` | fn | `is_forward_secret` | 6 | 2 | 1 |
| `src/rooms/mls/group.rs:553` | fn | `artifacts` | 18 | 12 | 1 |
| `src/rooms/mls/group.rs:885` | fn | `set_removal_pending` | 9 | 2 | 1 |
| `src/rooms/mls/group.rs:1190` | fn | `mint_room_key_material` | 18 | 6 | 1 |
| `src/rooms/mls/group.rs:2792` | fn | `member_added_at` | 6 | 11 | 1 |
| `src/rooms/mls/group.rs:2898` | fn | `destination_secret` | 25 | 44 | 1 |
| `src/rooms/mls/group.rs:2914` | fn | `record_secret` | 15 | 5 | 1 |
| `src/rooms/mls/group.rs:3120` | fn | `rotate` | 11 | 96 | 1 |
| `src/rooms/mls/group.rs:3244` | fn | `commit_leaves` | 6 | 5 | 1 |
| `src/rooms/mls/group.rs:4385` | fn | `evict` | 11 | 7 | 2 |
| `src/rooms/mls/group.rs:4405` | fn | `stash_key_material` | 16 | 2 | 2 |
| `src/rooms/mls/group.rs:4421` | fn | `restore_key_material` | 15 | 4 | 2 |
| `src/rooms/mls/rows.rs:272` | fn | `may_serve_key_package` | 28 | 8 | 1 |
| `src/rooms/mls/rows.rs:313` | fn | `put_commit` | 18 | 3 | 1 |
| `src/rooms/mls/rows.rs:396` | fn | `refresh_branch` | 9 | 5 | 1 |
| `src/rooms/mls/rows.rs:489` | fn | `refresh_removal` | 10 | 3 | 1 |
| `src/rooms/mls/state.rs:64` | const | `KIND_ARCHIVE_MODE` | 2 | 2 | 1 |
| `src/rooms/mls/welcome_wrap.rs:53` | const | `MLS_WELCOME_PAYLOAD_INVALID` | 3 | 1 | 1 |
| `src/rooms/mls/welcome_wrap.rs:124` | fn | `wrap_welcome_with_rng` | 13 | 1 | 1 |
| `src/store_port.rs:704` | const | `BLOB_WORD_NO_FILE_ROW` | 2 | 4 | 1 |
| `src/store_port.rs:706` | const | `BLOB_WORD_UNSOLICITED` | 2 | 4 | 1 |
| `src/store_port.rs:708` | const | `BLOB_WORD_BYTES_NOT_HELD` | 2 | 5 | 1 |
| `src/store_port.rs:710` | const | `BLOB_WORD_SENDER_NO_RECEIPT` | 2 | 6 | 1 |
| `src/store_port.rs:1011` | type | `HelloSet` | 2 | 3 | 1 |
| `src/store_port/persist.rs:335` | fn | `with_anchor` | 12 | 1 | 1 |
| `src/transport/av_backpressure.rs:143` | fn | `observe_rtt` | 5 | 2 | 1 |
| `src/transport/av_backpressure.rs:155` | fn | `is_congested` | 5 | 3 | 1 |
| `src/transport/av_backpressure.rs:173` | fn | `on_congestion_signal` | 15 | 4 | 1 |
| `src/transport/av_backpressure.rs:206` | fn | `on_activity` | 11 | 1 | 1 |
| `src/transport/av_backpressure.rs:521` | fn | `any_congested` | 10 | 3 | 1 |
| `src/transport/frame_fragment.rs:252` | fn | `build_naks` | 8 | 6 | 1 |
| `src/transport/frame_fragment.rs:278` | fn | `parse_nak` | 5 | 4 | 1 |
| `src/transport/frame_fragment.rs:719` | fn | `retransmit` | 9 | 3 | 1 |
| `src/transport/mod.rs:25` | const | `RETICULUM_RS` | 1 | 6 | 1 |
| `src/transport/mod.rs:26` | const | `LEVICULUM` | 1 | 30 | 1 |
| `src/version.rs:69` | fn | `ciris_edge_version` | 31 | 1 | 1 |
| `src/wire_bytes.rs:118` | fn | `of_interface` | 20 | 8 | 1 |
| `src/wire_bytes.rs:500` | fn | `classify_rns_packet` | 52 | 3 | 1 |
