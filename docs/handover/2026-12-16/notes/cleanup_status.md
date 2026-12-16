# Edge 47.5 cleanup: status at spin-down (2026-12-15)

Branch `cleanup/47.5` in `~/edge-wt-1131`, based on `origin/next/47.5` (372c6ed5). Nothing pushed. Working tree clean; the untracked `edge_test_bin*` files are not this work's.

## Commits (oldest first)

| commit | what | gated |
|---|---|---|
| bd8d34b5 | T1 manifest/doc debris (`_reticulum-module`, `unicode-properties`, `tracing-subscriber`, redundant dev-deps, replication_counters.rs, token_list.py skips cfg(test)) | green |
| b58c5c07 | T2 reachability, av_backpressure, runtime_budget, TransportId/Error, parking_lot | green |
| bd61ecb6 | T3 call tree without `allow(dead_code)`; `note_relayed` WIRED + witness; `blob::pull::Origin` removed | green |
| 9dd88d45 | T4 unused pub items (consts, getters, MemStore knobs, onion `*_with` RNG builders) | green |
| 22f2448f | T5 `RnsIdentity::Keystore` + direct ciris-keyring, C version FFI, EgressMeter param, log_citations in CI | green |
| 457219fd | T6a mesh-harness folded into cfg(test) | green, but REVERTED (below) |
| 13725991 | T6b blob/call test-only items to cfg(test) | green |
| 03d77b22 | T6c mesh test-only items to cfg(test) | green |
| 8511d41b | T6d onion/load/rooms::keys/store_port/wire_bytes to cfg(test) | green |
| bbb0fd24 | T7 dead host API: onion_hop_key, pacer_stats, accord_budget_bytes, dial_with_key, run_links, publish_chunked_file | green |
| 97c3c4f6 | Revert T6a (mesh-harness stays, for Server 0.7.1's harness); clean, no conflict | fmt + default clippy lane green (at e5c729a8) |
| e5c729a8 | Restore `MeshHandle::onion_hop_key` (Server 0.7.1 / #1142 adopting the onion send surface) | fmt + default clippy lane green |

"Green" = fmt, clippy -D warnings on default / transport-reticulum / three+rooms-mls, filtered lib tests, token_list + log_citations check, and CIRISServer-07 `cargo check --all-targets` with no new errors vs the origin/next/47.5 baseline (Server's lib already fails at baseline on persist 62/63 skew: 11 errors, unchanged throughout). Doc lanes (-D warnings) were green at bbb0fd24.

## Queued / running

No cargo jobs of this work are queued or running. Scratch worktrees and target-srv are removed.

## Next, on resume

1. Gate 97c3c4f6 + e5c729a8 (all lanes WITH mesh-harness, doc lanes with mesh-harness, Server check). Risk to look for: harness-gated code (`cfg(any(test, feature = "mesh-harness"))`: MemStore, MemNet, call/keys, onion/packet, driver ManualClock) calling an item T4 removed or T6b-d moved to plain `cfg(test)`. In particular T4 removed `onion::packet::{build_route_blob_with, build_packet_onto_blob_with}` (harness-only RNG builders) and T6d gated `HopSecret::{from_root_seed, split_of_xwing_seed}`; if Server's harness wants to report an onion packet's hops with fixed entropy, it may need these back. The reverted doc text in onion/packet.rs again mentions the `*_with` builders.
2. Load-tier -> calls wiring (APPROVED, its own commit): `HostCmd::SetTier` pushed to every live call on a ladder change and at call start (call/core.rs `on_host`, beside `SetRelay`; push from the ladder change path in mesh/node/lifecycle.rs); `AlmState::forward_targets` (call/tree/room.rs) honours `sheds_relayed_video`. Witnesses driving `set_load_pressure` on the relay node: Admit-close, A-shed, V-shed each fire at their tier and lift when it drops; tier 0 changes nothing. Run call:: and the room tests. Name FSD/CIRIS_MESH.md:783-786 and :1038 in the message. Keep `sheds_relayed_video`, `sheds_relayed_audio`, `own_call_audio_only` (untouched so far), and `service_tier`/`tier_changes` (left public).
3. Gate the rest of HEAD: reticulum and three+mls clippy lanes, doc lanes, lib tests, Server check.

## T7 table

| item | verdict | evidence | action |
|---|---|---|---|
| `rooms_events` (`RoomsOut::MintDue`/`Expired`) | SERVER GAP | `MintDue` only from `RoomsWire::note_removal` (wire/rooms.rs ~604, 650); Server re-epochs itself (`Rooms::require_fresh_epoch`, Server rooms.rs:6964) and mints lazily, so keys do rotate. `Expired` fires only for rooms given `set_archive_window`, which Server never calls: past-epoch keys are never deleted. CC 3.2 `archive_mode` (part_3 ~1027): default `rotate-forward`, holders MUST delete past-epoch keys after `epoch_key_retention_secs` (30 days). | kept; `set_archive_window` kept public |
| `note_relayed` / `AlmCounts::relayed_bytes` / `relayed_to` / `RelayedTo` | EDGE GAP | never fed; docs/calls_relay_tokens.md:21,150 list them as host surface | WIRED in T3 (`TreeIn::Delivered` arm), witness `a_relay_counts_the_bytes_it_forwards_per_child` |
| `ServiceTier::sheds_relayed_video` (+ `sheds_relayed_audio`, `own_call_audio_only`) | EDGE GAP | `TreeIn::Tier` is sent only by tests; `CallCore::on_host` has no tier command, so Admit-close (room.rs ~961), A-shed (~1347) and V-shed (FSD/CIRIS_MESH.md:783-786, :1038; no tier check in `forward_targets`) never fire in production | approved, not yet done (next item 2) |
| `onion_submit` | HOST GAP: Server adopting in 0.7.1 | the only way to originate anonymous traffic (wire/onion.rs ~63); Server enables anonymous mode (Server mesh_runtime.rs:935-956) but sends nothing; CC 5.4.6 Anonymous Tier items 1-2 | kept |
| `onion_hop_key` | HOST GAP: Server adopting in 0.7.1 | Server currently derives the bytes itself (`OwnHopKey::route_row_bytes`, mesh_runtime.rs:727-745) | deleted in T7, RESTORED in e5c729a8 |
| `pairing_code` | TEST SEAM | Server takes codes from `pairing_events` (Server add_device.rs:397-438); witnesses use it | cfg(test) in T6c |
| `register_consumer` | TEST SEAM | edge registers the mail consumer itself (node.rs ~1514) | cfg(test) in T6c; docs fixed |
| `install_voice_grants` | TEST SEAM | Server installs grants via persist (`concluded_grants_to` + `install_room_grant`, Server rooms.rs:3469-3502) | left public (non-test docs link to it) |
| `set_room_recipients` | SERVER GAP (needs a ruling) | edge's ruled path announces room kids to member links only (wire/mailbox.rs ~55-73, CC 3.1.3.2 / 2.6.1.11); Server puts room-key kids into `set_identity_recipients` (Server rooms.rs:2133-2212), announced to every attributed link | kept |
| `pacer_stats` | DEAD | duplicates tokens `mesh_pacer_link_unknown` / `mesh_pacer_links_full` | deleted in T7 |
| `accord_budget_bytes` | DEAD (weak) | optional gauge, no reader; drops counted `mesh_accord_budget_bytes` | deleted in T7 |
| `dial_with_key` | DEAD | production dials go through `LinkLayer::dial` | deleted in T7 |
| `run_links` | DEAD | wrapper over `run_links_with` | deleted in T7, doc links repointed |
| `publish_chunked_file` | DEAD | Server plans the file and calls `keep_planned` (Server rooms.rs:7112-7122) | wrapper deleted in T7; `keep_planned` kept |

## Server gaps for the lead to file

1. **Room epoch keys are never deleted.** Server never calls `RoomsWire::set_archive_window` and never takes `MeshHandle::rooms_events()`, so edge never sweeps past-epoch room keys. CC 3.2 `archive_mode`: under the default `rotate-forward`, honest holders MUST delete past-epoch keys after the window (`epoch_key_retention_secs` = 30 days). Fix: at start and when a room opens or its record changes, call `set_archive_window(room, Some(window))` from the community's `archive_mode` (`None` for `retain`); take `rooms_events()` once and log/count `Expired`. Test: an epoch older than the window is gone after a tick; a `retain` room keeps its epochs.
2. **Anonymous mode sends nothing through the tier** (now planned for 0.7.1 / #1142). Server enables anonymous mode (mesh_runtime.rs:955) but never calls `onion_submit`. CC 5.4.6 items 1-2: an anonymous node publishes its federation-scope items and carries its room rows through the tier. Send them with `onion_submit(payload, Carry::Row{len})` while anonymous and refuse non-tier sends, or stop offering the mode. Confirm edge's exit/rendezvous side alongside.
3. **Room key ids reach non-members.** Server passes room-key kids to `set_identity_recipients` (rooms.rs:2133-2212), which edge announces on every attributed link, so a stranger learns which rooms this node holds keys in. Edge's ruled path is `set_room_recipients` (member links only). Move room kids there and keep only person/voice ids as identity recipients; if seats must route room mail, get a CC ruling rather than widening the announce.

## Left alone on purpose

MLS surface (except two doc-link lines in rooms/mls/state.rs, which the revert restored), hidden groups incl. `COUNT_UNKNOWN`, `ParentSelector::set_eligible` (trust gate never fed: possible gap), LinkStallGuard peer-alive (unwired in prod; T6c made it cfg(test)), about 25 test-only items left public because non-test docs link to them.
