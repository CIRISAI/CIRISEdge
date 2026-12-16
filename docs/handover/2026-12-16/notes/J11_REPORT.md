# J11 — the MLS runtime (part A: the chat-group runtime)

Worktree `~/CIRISEdge-47j11`, branch `s47/mls-runtime`, from integration head `1f24a2ec` (persist v62.0.4, Verify v23.13.0).

STATUS: part A ready to merge at head `d513aa89` (12-04): re-add and refusal witnessed, `int/47.0.1-build` (`d53b4fa5`) merged, the two-node fixture settles as `ShapedPair::settled` does; every gate green on that tree (see Gates). Part B waits on J9: `s47/call-group` is at `d53b4fa5` with no J9 commit, and `scratchpad/s47-j9/` has no `J9_REPORT.md`.

## Port map: the pre-47 runtime to 47 (the lead's direction, 12-04)

The source is the pre-47 tree, `~/CIRISEdge` at `310aa7e1` (v44.0.0). The old runtime was host-driven:
- `edge_node.rs` (the binary) ran the handshake.
- It read rows through `chat.rs`'s directory helpers, held groups in `mls::CohortGroups`, and kept state at rest in `mls::ScopeStateProvider`.

In 47 the same duties run inside the node, in `MlsWire`. The table is in the order things were ported.

| Old piece | What it did | Where it lands in 47 | 47 seam it plugs into | Status |
|---|---|---|---|---|
| `mls/scope_state.rs` `ScopeStateProvider` (group snapshot, pending join, member joins, rooms index) | MLS state at rest in persist's sealed KV, `mls/{room}/{kind}` | `src/rooms/mls/state.rs` `RoomState` (J8, lifted verbatim, minus the opener) | `RoomStateStore`: the same `room_state` `RoomsWire` opens over; persist's sealed KV through the adapter | ported (J8); `MlsWire::open` and its `RoomGroups` take `wire.room_state` |
| `mls/scope_state.rs` `open_mls_state` / custody posture | Keyed the store from persist's one sealed seed | dropped from edge: the engine-backed `RoomStateStore` seals; edge holds no second key root | `RoomStateStore` | dropped (persist decides) |
| `mls/cohort_group.rs` group core (`create`, `join`, `load`, add/remove/rotate, apply, outbox `unplaced_commits`/`mark_placed`, snapshot per commit) | One room's MLS group | `src/rooms/mls/group.rs` `RoomGroup` / `RoomGroups` (J8) | — | ported (J8) |
| `cohort_group.rs` `CommitClaim` ranking, `apply_remote_commit_claimed` contest, rollback and re-propose | Fork resolution by a claim tuple | dropped: the Kernel decides (`commit_head` over stated trees). The runtime asks through `PortStanding::refresh_decision` and J8's `resolve_forks` follows | store-port MLS verbs (J10): `mls_commit_head`, `mls_branch_standing` | dropped (Kernel decides) |
| `cohort_group.rs` `record_secret` / `destination_secret` | Scope-native addressing secrets | dropped: no scope-native addressing in 47 (plan R1) | — | dropped |
| `cohort_group.rs` `stream_key_seed` | Exporter for call media | `src/rooms/mls/stream_key.rs` (J8/J9) | J9's `MlsCallKeys` | ported (part B wires it) |
| `mls/boot.rs` `readdress_persisted_rooms` | At boot: open every persisted room, snapshot and re-install its addresses | Group restore: `MlsWire::install_seat`, which the host calls per seated room at start. It reloads the group from `RoomState` and places what the outbox still owes. Addressing is dropped. `RoomState::persisted_room_ids` remains for a host that wants to list rooms | `RoomStateStore`; `MeshHandle::mls_install_seat` | ported (restore); addressing dropped |
| `chat.rs` `key_package_from` / `latest_key_package_at` (the creator reads the joiner's KeyPackage row from the directory) | Handshake step 1 | `MlsWire` Add path: `mls_unspent_key_packages` + the two checks at use (`at_use`) | store-port verb `mls_unspent_key_packages` (J10/J11; persist 62.1 read) | ported, plus the pre12 checks |
| `chat.rs` `welcome_from` / `welcome_for_row` (the joiner reads the Welcome row addressed to it) | Handshake step 2 | `MlsWire::ingest_welcomes`: `mls_welcomes_for(me)`, opened with `unwrap_welcome` (CC 5.4.4) | store-port verb `mls_welcomes_for` | ported |
| `chat.rs` `commits_from` / `apply_room_commits` (a peer's Commit rows, applied in claim order) | Receive half | `MlsWire::ingest_commits`: `mls_commits_after`, applied in `prev` order by descent | store-port verb `mls_commits_after`; wake on `sh.changed` (the replication apply path bumps it on every admitted row) | ported; claim order replaced by `prev` order |
| `chat.rs` `commit_attestation_in` / KeyPackage and Welcome row emitters (the host built the rows) | Rows out | `MlsRows` drafts through persist's producers (`mls_draft_*`), signs with the member's device key, `put` | store-port draft verbs (J10) | ported |
| `edge_node.rs` handshake driver (step-by-step: publish the KeyPackage, wait, add, place the Welcome, wait, join, apply Commits, re-apply) | The driving loop | `mls_loop` in `node.rs`: a full round on a store change or a host verb, a timer round for what is due, parked while quiet | `Mesh::start` task, `sh.changed`, `tick_unless_quiet` | ported |
| `edge.rs` `room_groups(Arc<CohortGroups>)` builder slot | How the host handed groups to the transport | `WireConfig::mls: Option<MlsWireConfig>`; `MeshHandle::mls()` | `Mesh::start` | ported |
| old Edge/transport surface (`scope_room`, `scope_lifecycle`, `cohort_addressing`, `realtime_av_mls`'s own group) | Addressing and the old A/V MLS | dropped: 47 has no scope-native addressing, and calls ride the call group (J9) | — | dropped |
| `mls/welcome_wrap.rs` | Welcome seal | `src/rooms/mls/welcome_wrap.rs` (J7; CC 5.4.4 bytes) | — | ported (J7) |
| `mls/archive_mode.rs`, `crypto_panic.rs` | — | `src/rooms/mls/` (J8) | — | ported (J8) |

New in pre12, with no old counterpart: the KeyPackage checks at use, the decided head, the removal window, vouch renewal and the KeyPackage pool. The group core (J8) and the store verbs (J10) carry the rules. `MlsWire` only wires them.

**What "a message sealed and opened" means here.** In 47 the MLS group never keys a chat body (plan R1/R2; CC part_5:109). Chat bodies keep `RoomsWire`'s seal and key grants. So the two-node witness shows the group's shared keys by its exporter: one node seals a media chunk under the stream DEK it derives from its group, and the other opens it under its own. The exporter is the only thing the MLS group keys in 47.

## Step 2 (12-04): two running nodes hold one chat group

Done per the lead's direction. The witness is `node_mls_two_running_nodes_hold_one_chat_group_through_join_restart_and_removal` in `src/mesh/node/wire_witness_mls.rs`.

**The setup.**
- Two `Mesh::start` nodes on `MemNet`, each with its own `MemStore`, its own sealed room state and a frozen `ManualClock`.
- MLS rows travel between them by replication only. Readvertise is set to an hour, so a row reaches the peer only because its writer announced it.
- The shared ledger stands in for the Kernel and persist's decoding. Each node's readings see only the rows its own store holds.

**The steps, each settling on a real condition:**
1. Invitation: bob's KeyPackage row reaches alice's store.
2. Add and Commit at alice (epoch 1).
3. The Welcome reaches bob, who joins at epoch 1.
4. Alice seals a chunk under her epoch-1 exporter DEK and bob opens it under his.
5. Bob's node stops and restarts over what it holds at rest. The group is restored at epoch 1 with the same keys, not re-joined, and its own Welcome read again is not counted unopened.
6. Removal: alice commits after the window on her awake clock (epoch 2). Bob learns he has left. His last key opens nothing sealed after.

**What the two-node run found and fixed:**
1. **The runtime's own rows were never announced.** Commits, Welcomes, pool KeyPackages and vouches were put without bumping the node's change count. A peer heard of them only at the next readvertise, which is 30 s by default.
   - Fix: `MlsRows` counts what the store takes (`placed()`). After any round or host verb that placed rows, `mls_loop` bumps the change count once.
   - The wake is a monotonic count, so the loop does not wake on its own bump: a count that is exactly its own fire, with nothing unread before it, is skipped. Any other change still runs a round.
   - New: `AdmittedWake::bump_get` (driver.rs) and `MlsWire::rows_placed`.
2. **In test builds the node's groups placed Commits under made-up rows.** J8's `RoomGroups` defaults to auto-placing an authored Commit under sha256(bytes) when built `cfg(test)`. That is a convenience for testing a bare group. The bare-runtime tests turned it off and `Mesh::start` did not.
   - So a test-build node recorded its Add under a row the store did not hold, and its next Commit named that row as `prev`. No member could follow it (`mls_commit_waits_prev`), and the removed member never learned it was removed.
   - Fix: `MlsWire::open` sets its registry to place-by-caller in test builds as well, so the runtime under test is the one production runs. The per-test switch in mls_tests.rs is gone.
   - Production builds were never affected: `auto_place` exists only under `cfg(test)`.
3. **MemStore (harness) kept MLS rows only in the backend,** so they could not replicate. It now keeps each such row itself, under the backend's row id, and replication carries it. `MemStore::holds_row` lets a node's view read only what it holds.

**Red-first evidence:**
| Test | Red | Green |
|---|---|---|
| two-node witness | before fix 2 (duo5.log): `bob never told: left`. The ledger showed the removal's `prev` naming a row that is no Commit; alice's stated rows differed from the store's rows. R1 (no announce): `never told: joined` | head of this step |
| `node_mls_the_runtimes_own_announce_wakes_no_round` | R1 (no announce): `announced once` left 0, right 1. R2 (no own-bump skip): `and its own announce ran no round` left 4, right 3 | head of this step |

R1 and R2 are `scratchpad/s47-j11/mutate.py` sets; the logs are `red_R1.log` and `red_R2.log`.

**Commits of this step:**
- `9071b20d`: fix(mls): the runtime announces the rows it places, and places them itself (driver.rs, node.rs, rows.rs, wire/mls.rs, wire/mls_tests.rs).
- `07227584`: test(mls): two running nodes hold one chat group over replication (store_port/mem.rs, node/tests.rs, node/wire_witness_mls.rs).

Only the head was gated. In `9071b20d` alone, `change_count` has no user until `07227584`, which would fail `-D warnings`. Squash the two if each commit must build under `-D warnings`.

**Gates at `07227584`:**
- clippy, wide features: rc 0.
- clippy, default features: rc 0.
- rustdoc with `-D warnings`: rc 0.
- token_list: unchanged; check rc 0.
- log_citations: rc 0.
- Filtered tests: `test result: ok. 1708 passed; 0 failed; 5 ignored; 0 measured; 191 filtered out; finished in 90.66s`, rc 0.

**Process note.** A mutation run ended with `git checkout -- src/mesh/node.rs` while node.rs still held uncommitted work. I had copied it to `scratchpad/s47-j11/node.rs.mutR1.bak` before that line ran, restored it from there, and checked it against the diff. From then on every mutation runs only on a committed tree.

## Step 3 (12-04): re-add of a stranded member, and the refusal (lead's Q2 answer)

The lead's ruling on Q2: `mls_readd(room, member)` is a host verb on a standing member, and a Welcome that opens for a group held STRANDED replaces that group; a group that is not stranded still refuses a second Welcome. Q1's ruling (serve gate): (a)+(c), duty 3 is met at the committer and edge adds nothing to the serve path this release; (b) is a persist question (below, question P1).

**What was built (`a8b7d12c`).**
- `MlsWire::readd(room, member)` and `MeshHandle::mls_readd(room, member)`: queue a re-add of `member`'s leaf. A member does not re-add itself (`Err`). Counted `mls_readd_requested`.
- On the next full round the standing member picks one of the member's unspent KeyPackages (both checks at use, as for an Add), writes its intent, removes the old leaf and adds the new one in one Commit (`RoomGroup::readd_member`), and places the Commit and the Welcome.
- The stranded member reads Welcomes for a room whose group it holds only when that group is stranded (J8's `stranded()`) or when this runtime told `RejoinRequested` for it. Every other held room's Welcomes are not read at all (no store read is spent on them).
- A Welcome then replaces the held group only if all hold: the group is stranded or asked; the Welcome cites a Commit the held group never stated (it is fresh); a KeyPackage material of the room is held to open it. The held group is evicted, its sealed state forgotten (`RoomState::forget_room`), its seen-state reset, and `mls_stranded_group_replaced` counted.
- `ddad85df`: the two-node witness's restart step now settles on rows crossing both ways on the new link (a link alice still held to the stopped node answered `knows_peer`, so that was not a condition).

**The refusal (``ee455ab7``).** `wire_a_held_group_not_stranded_refuses_a_second_welcome`: alice re-adds bob, who never asked; the re-add Commit is hidden from bob's store, so bob still holds a group he follows. Bob's next round: no `Joined`, no replacement counted, not stranded, same epoch, same exporter seed. The test first checks that the Commit and its Welcome were made, so it is not vacuous.

Note on the two guards. The refusal is carried by the read guard in `ingest_welcomes` (a held, followed group's Welcomes are not read). The same condition inside `open_welcome` is reached only if the group's state changes between the two reads in one round; no test reaches it alone, and the refusal mutation removes both.

**Red-first evidence (`scratchpad/s47-j11/mutate.py` sets; logs `red_R<n>.log`):**

| Test | Red | Green |
|---|---|---|
| `wire_a_standing_member_readds_a_stranded_members_leaf_on_request` | R3 (no `readds_now` call): `one Commit` left `Some(4)`, right `Some(5)`. R4 (Welcomes not read for an asked room): out `[]`. R5 (no replacement): out `[Joined { epoch: 3 }]`, the epoch assertion fails. Natural reds during development: the stranded assertion (the unreadable path did not mark the group stranded; fixed by reading `stranded_told || stranded()`), and out `[]` (Welcomes not read for held rooms) | `d513aa89` |
| `wire_a_held_group_not_stranded_refuses_a_second_welcome` | R6 (both guards removed: Welcomes read for every held room, and a fresh Welcome replaces any held group): out `[Joined { epoch: 2 }]`, bob gave up the group he followed; the only test red in `wire::mls::` (21 passed, 1 failed; `red_R6.log`) | `d513aa89` |

## Step 4 (12-04): merge of the integration head, and the ShapedPair settle

- `e7c5c790` merges `int/47.0.1-build` at `d53b4fa5` (the person fixture's clock and settle; the link-fold fix was already in this branch's base). No conflict.
- `fc26fc89`: the two-node MLS fixture settles on the condition `ShapedPair::settled()` reads (src/store_port/persist/live_call.rs), less shaping, which these nodes do not run:
  - each end knows the other;
  - each holds exactly one link end at the net (`MemNet::link_ends`);
  - each has run every dial it started (`mesh_node_dial_started` equals the dials the net ran for it; `MemNet::dials_done` is new, counting a dial made or refused, with a restarted node's count taken from its start);
  - each replicates on its one link (`replicates_on_its_one_link`).
  It settles so at bring-up and again after bob's restart, before rows are put.
- **What the settle found.** After the restart, with both clocks frozen, the restarted bob never attributed alice: alice knew bob, held one link and replicated on it; bob held the same one link, had run his one dial, but did not know alice and did not replicate. The earlier "rows cross both ways" check had passed without this (rows can cross while one end is unattributed). The first bring-up attributes on frozen clocks; the restart needs time to pass at a timer. As the person fixture now does (`d53b4fa5`), the fixture moves both clocks 50 ms per poll while the pair comes up and then leaves them still. I did not trace which handshake timer the restarted side waits on; question O3 below asks whether that is wanted.
- Moving the clocks moves the members' wall time, which the shared leaf door must also read (a vouch asserted after the door's now is refused `LeafRefused(Absent)`; seen in `q_full1.log`). The fixture sets the door's now to the members' wall once settled, and checks the two walls agree.
- On failure the settle wait now prints what each end read (`settle_state`).

## Part B (call groups)

Part B is still waiting on J9 (checked at 17:44 on 12-04). `s47/call-group` is at `d53b4fa5` with no J9 commit. The J9 worktree has uncommitted work in call/keys.rs, call/core.rs, wire/call.rs, rooms/mls/stream_key.rs and others. There is no `J9_REPORT.md`. Following the job's rule, I have not written an `MlsCallKeys` here. Part B starts once J9 commits: `call_group_start` / `call_group_join`, and `CallWireConfig.keys` ← J9's `MlsCallKeys`.

## Commits

On `s47/mls-runtime`, over `1f24a2ec`. Not pushed.

| Commit | What |
|---|---|
| `fd1f72b4` | feat(store_port): the MLS runtime's reads stand behind port verbs (store_port.rs, store_port/mls.rs, mem.rs, persist.rs, persist/mls.rs, persist/live_mls.rs) |
| `47362e0a` | feat(rooms/mls): sibling lines, the decided head, a valid last resort (group.rs, mod.rs, rows.rs, test_support.rs) |
| `7553d420` | feat(wire/mls): the chat-group MLS runtime (wire/mls.rs, wire/mls_tests.rs, wire/mod.rs) |
| `47c633ae` | feat(mesh): the node runs the MLS runtime and the host drives it (node.rs, node/tests.rs, node/wire_witness_mls.rs, docs/TELEMETRY_TOKENS.md) |
| `9071b20d` | fix(mls): the runtime announces the rows it places, and places them itself |
| `07227584` | test(mls): two running nodes hold one chat group over replication |
| `a8b7d12c` | feat(mls): a standing member re-adds a stranded member's leaf on request (`mls_readd`; a stranded group gives way to a fresh Welcome) |
| `ddad85df` | test(mls): the restart settles on rows crossing both ways |
| `ee455ab7` | test(mls): a held group not stranded refuses a second Welcome |
| `e7c5c790` | merge of `int/47.0.1-build` at `d53b4fa5` |
| `fc26fc89` | test(mls): the two-node fixture settles as `ShapedPair::settled` does (mesh/link/mem.rs `dials_done`, node/wire_witness_mls.rs) |
| `d513aa89` | test(mls): the settle report collects each end's reading (clippy) |

The gates ran on the head tree. The three intermediate commits were not built one by one.

The pre-commit hook (pre-commit framework: whitespace, end-of-file, merge-conflict, large-file and `cargo fmt --check`) passed on each commit. It compiles nothing. Note: that framework parks unstaged files in its own patch file under `~/.cache/pre-commit` and puts them back afterwards. It does not use `git stash`.

## What was built, by file

- `src/mesh/wire/mls.rs` (new): `MlsWire`, the runtime.
  - **Seats.** A seat is the member's signer, the room kind and voice, and the Welcome X-Wing secret.
  - **The own leaf.** It has a fresh leaf key per (device, room) and a one-entry `mls:leaf_vouch` placed in the room. It is renewed at half term by an Update.
  - **Joining.** Accepting an invitation mints a KeyPackage. Welcomes are read, unwrapped (CC 5.4.4) and joined.
  - **Roster notes.** Removals coalesce into one Commit per 2 s window. A member that did not propose the roster head is deferred one window.
  - **KeyPackages at use.** Checks (i) and (ii), a bounded failed set, then the next unspent package, then the last resort.
  - **Commits.** They are fed in `prev` order, by descent from held rows.
  - **Forks.** They are settled by the group's Commit head over stated trees, including the sibling lines' trees.
  - **Crash order.** An intent record is kept in the sealed state: the Welcome bytes, then the signed statement, then the row, then each Welcome sent.
  - **The KeyPackage pool.** Four ordinary packages and one last resort, replenished after each spend.
  - **Rounds.** `on_tick` is a full round. `on_timer` runs only the duties that are due, with no store read when none is due.
- `src/mesh/wire/mls_tests.rs` (new): the runtime's unit tests over a shared-ledger store double that answers like the Kernel. Its standing is per-Commit validity, and its head is the standing Commits that no standing Commit names. The groups are real openmls groups with a real Welcome seal and J7's leaf door.
- `src/mesh/node.rs`:
  - `WireConfig::mls`.
  - The runtime opens in `Mesh::start` over the same `room_state` as `RoomsWire`.
  - The `mls_loop` task runs a full round on `sh.changed` or a host verb, a timer round every 250 ms, and parks while quiet.
  - `MeshHandle::{mls, mls_events, mls_install_seat, mls_start_chat_group, mls_accept_invitation, mls_note_roster}`.
- `src/mesh/node/wire_witness_mls.rs` (new): the node-level witnesses.
- `src/rooms/mls/group.rs`:
  - `AppliedCommit` now records `members` and `presentations`.
  - `stated_trees`, `presentations`, `own_presentation` and `remove_members` (one Commit for many) are new.
  - `RoomGroup::sibling_lines()` is a dry run from the fork point that yields each sibling line's trees; the group's state is put back byte for byte.
  - `mint_key_package(.., last_resort)` and `leaf_signer_{to,from}_bytes` are new.
  - A cfg(test) `place_by_caller` switch was added.
- `src/rooms/mls/rows.rs`:
  - `put_signed` and `sign_commit`: signing is split from the put, so a replay re-offers the same bytes.
  - `PortStanding::refresh_decision` reads a fork's decision from `mls_commit_head`.
- `src/store_port.rs` and `src/store_port/mls.rs`: the store-port verbs `mls_unspent_key_packages`, `mls_welcomes_for` and `mls_commits_after`, with the read types `KeyPackageRow`, `CommitRow`, `WelcomeRow`, `MlsCursor` and `MlsPage`.
- `src/store_port/persist/mls.rs` and `src/store_port/persist.rs`: interim implementations of those three verbs over persist 62.0.4. They scan the family rows, and spend is read with `mls_key_package_spent` per package. Persist 62.1's reads drop in behind the same verbs.
- `src/store_port/mem.rs`: `MemStore::mls_by(backend)`, test harness only. MLS rows and readings go to a backend.
- `src/rooms/mls/test_support.rs`: `TestDoor::unwait`.

## Host API (for the server team)

Feature `rooms-mls`. Turn it on with `WireConfig { room_state: Some(..), mls: Some(MlsWireConfig::new(door)), .. }`. The `door` is the host's `LeafDoorPort`, built over Verify's `verify_row_statement` and the key rows the host holds (J7). A `Waiting` verdict is never a pass.

### Verbs (on `MeshHandle`)

The node reads its own clocks. The host never passes a time.

| Verb | When the host calls it | What happens |
|---|---|---|
| `mls_install_seat(room, MlsSeat)` | At every start, for every room the member is seated in (seats are not persisted), and when a seat begins. | Loads the own leaf and replays whatever the room's groups still owe from before a restart. |
| `mls_start_chat_group(room) -> epoch` | Once, by the founding member's device. | Creates the chat group with this device as its first leaf, minting and vouching the leaf. |
| `mls_accept_invitation(room) -> KeyPackageOut{row, statement}` | When the member accepts an invitation, BEFORE it drafts the acceptance. | Mints this device's KeyPackage and puts its row. The host cites `row` under `refs.also.cites` in the acceptance. |
| `mls_note_roster(room, RosterNote{head, proposer, joined, removed})` | Each time the host reads a new roster head of the room. | Queues the Adds (each `MlsJoiner{member, welcome_key}`; `welcome_key` is the room key record's X-Wing key in a private room and `None` in a public one) and the removals. |

`MlsSeat` has these fields:
- `kind`: Family or Community.
- `voice`: Public, or Private(room key record).
- `signer`: the device key; a private room's room key. The node key is refused by name.
- `welcome_secret`: the X-Wing secret a Welcome to this member opens with. In a private room it is the room key record's secret; in a public room it is the device's static key, whose public half each KeyPackage states.

### Events (`MeshHandle::mls_events()`, taken once)

| Event | Meaning | What the host does |
|---|---|---|
| `Joined{group, epoch}` | A Welcome was opened and joined. | Shows the room as joined. |
| `Epoch{group, epoch}` | The group's epoch moved, by a Commit applied, authored or followed after a fork. | Re-derives whatever it keys from the epoch. |
| `KeyPackagesWanted{room, member}` | No KeyPackage of the member's device passed the checks at use. The Add is not made. | Asks that member's device to publish fresh packages; it keeps its own pool on its own. |
| `RejoinRequested{group}` | This node cannot follow the line the room decided on. | If the roster still seats it, asks a standing member to re-add it. |
| `CommitRefused{group, name}` | The store refused a Commit this node signed. A non-retryable refusal leaves the group unable to move. | Surfaces `name`. |
| `Left{group}` | This node's leaf was removed, by a Commit or by the deciding line of a fork. | Shows the room as left. |

A full queue drops the event and counts `mesh_mls_events_dropped`.

### Counters

They are listed in the tokens section below. Every refusal is counted by name.

## Timers and the clock each reads

| Timer | Clock | Why |
|---|---|---|
| The removal coalescing window (2 s) | Patience: `sh.clock`, the awake clock | Does not count time suspended. |
| The deferral to the proposer (one window) | Patience: `sh.clock` | |
| The MLS timer round (250 ms) | tokio interval, through `tick_unless_quiet` | Parks while quiet. |
| A leaf's half term (renewal), and a vouch's `valid_from`/`valid_until` | The world: `sh.life.awake.host().wall_ms()` | POSIX ms, because a vouch states POSIX ms. |
| A row's `asserted_at_ms` | The world: `host().wall_ms()` | |

## Where the plan and the code disagreed, and what I chose

1. **Fork decision: `branch_standing` is validity, not the decision.**
   - **What the plan assumed.** J8's `resolve_forks` reads `Standing::branch` as "this branch won". J10 wires `PortStanding::refresh_branch` to persist's `mls_branch_standing`.
   - **What the Kernel says.** Kernel 0.6.12 `mls::branch_standing` is per-Commit validity (crates/ciris-kernel/src/mls.rs `Stands::stands`). A branch decided against still stands, and the deciding Commit stands only if both lines it names do. Read that way, both branches always stand, so J8 reads `Pending` forever and no fork is ever settled.
   - **What I chose.** `PortStanding::refresh_decision` reads `mls_commit_head`. On `One(h)`, exactly the candidate on `h`'s `prev` line stands and the rest do not. `Fork`, `Empty`, `Waits`, or a head that zero or several candidates lead to, leaves every candidate waiting, so nothing moves.
   - **What stays unchanged.** `refresh_branch` is kept for its existing use (validity: the call keys).
2. **A sibling line's trees.**
   - **The problem.** The Kernel reads a Commit only over the tree its caller states for it ("Default: none stated, so the Commit does not stand"). A node on the losing branch has applied neither the winning sibling nor the deciding Commit. If it stated only its applied trees, it would read its own branch as the head and never learn it lost.
   - **What I chose.** `RoomGroup::sibling_lines()` restores the fork point the group kept, applies the sibling and every held Commit that extends it, records each tree (members and presentations), and puts storage, signer and group back. The runtime states those trees, and the vouches of their leaves, alongside its own.
3. **Commits are fed by descent, not by a re-read of everything.** The interim reads return all of a group's Commits every time. Rows older than the retained ledger would be re-fed to J8 and fill its bounded held list (`MAX_HELD_COMMITS`), evicting rows that matter. So only Commits that descend from a held row (an applied Commit, a sibling head, or a row fed in the same pass) are handed to J8.
4. **The world clock is `host().wall_ms()`, not `host().now_ms()`.** The brief says the world's time uses `sh.life.awake.host()`. That clock's `now_ms` is a monotonic reading since start (`SystemClock::now_ms` = `start.elapsed()`). A vouch's term and a row's `asserted_at` are POSIX ms, so the runtime reads `host().wall_ms()`. The rooms wire's key ages keep their own convention, unchanged.
5. **The store reads are interim.** `mls_unspent_key_packages`, `mls_welcomes_for` and `mls_commits_after` are port verbs. The persist adapter answers them on 62.0.4 by scanning the family rows (`rows_about_in_family` / `Scan`) and asking `mls_key_package_spent` per package. The cursor is accepted and ignored (`next: None`), and the runtime is idempotent over rows it has seen. Persist 62.1's reads replace the adapter bodies only.
6. **The timer and idle rounds.** The plan says "tick duties". A fixed 1 s tick that read the store would break the idle-round-is-zero-reads rule. So there are two rounds:
   - a full round on `sh.changed` (rows admitted, `store_changed`) or a host verb;
   - a 250 ms timer round that runs only rooms with something due in memory (a removal window or join deferral that ended, or a leaf at half term with a known roster head) and reads nothing otherwise.
   A join whose last pick waited (a vouch on a key) is left to the next store change.

7. **The adapter listed a chat group's Commits under the room's id.** A Commit row that states no group belongs to the chat group, whose MLS id is `mls_group_id(room)` = SHA-256 over `["CEG-mls-group/2", room]`, not `room_group_id(room)`. The adapter's `mls_commits_after` for `MlsGroupSel::Chat` now uses the MLS id. The live test `persist_adapter_the_interim_reads_list_by_group_and_by_spend` covers this.
8. **A last-resort KeyPackage failed openmls validation.** openmls 0.8.1 `KeyPackageIn::validate` refuses a package that carries the `LastResort` extension unless its leaf capabilities list that extension (`UnsupportedExtension`). `mint_key_package` now lists it. Covered by `wire_a_device_whose_only_unspent_packages_failed_is_served_its_last_resort`.
9. **A one-sided reading decides nothing.** When a sibling line cannot be read, because the fork point is gone or a line does not apply, the node's reading holds only its own branch. `commit_head` over that reading would name its own branch as the head and drop the sibling. So the runtime does not decide on that reading. It waits, and it tells `RejoinRequested` only once a read Commit names its head as decided against (in `further_prev`).

## Open questions, in one place (each self-contained, for CC, persist or the project owner)

Edge takes the conservative reading on each until answered; what it does now is said with each.

**For CC (and persist where the answer becomes a read):**

- **C1. Can a member that joined by Welcome settle a fork?** Under the Kernel (0.6.12/0.6.13 `mls::branch_standing` / `commit_head`), a Commit stands only if every Commit it names stands back to the group's first, read over trees the caller states. A member that joined at Commit X from a Welcome holds no tree for any Commit before X, so on its own reading nothing on its line stands and it can never decide a fork. Should the Welcome carry the ancestor trees, or should persist/Kernel accept a stated floor ("the rows before my join, as they were when I joined")? Edge now: such a member's forks stay undecided and it waits; the founder and members holding the whole line are unaffected.
- **C2. Is a last-resort KeyPackage reusable after it is spent?** RFC 9420 lets a last-resort package be used more than once. Persist records no last-resort flag, so `Engine::mls_key_package_spent` reads a used last-resort package as spent and it leaves `mls_unspent_key_packages`. Is it meant to stay servable after use? If yes, persist needs the flag on the row. Edge now: the pool mints a new last resort once the old one is spent.
- **C3. Should a rejoin request be a row?** Today `RejoinRequested` is told only to the stranded device's own host; a standing member re-adds only when its host calls `mls_readd(room, member)`, so how the request travels between members is the host's business. Should CC define a signed request row (e.g. an `mls:rejoin_request` the stranded member places, citing the Commit it cannot follow) that a standing member's runtime reads and acts on? Edge now: host verb only, no row.
- **C4. "Stranded": removed, or cannot follow?** J8's `Stranded` covers both "the deciding line removes me" and "I cannot follow the deciding line". Edge separates them by the trees it read: the deciding line's last tree lacks the member → `Left`; otherwise → `RejoinRequested`. Is that the intended split, and should CC name the two outcomes?

**For persist:**

- **P1. The KeyPackage serve gate (Q1 (b)).** `Engine::mls_key_package_servable(package, trees)` (engine/mls_doors.rs) → `ask::mls::spent_package_withheld` (ask/mls.rs) withholds only a SPENT package, and with `Trees::Unstated` it withholds nothing. It is not applied inside `ask::audience::may_receive`; the doc says the host's serve path asks it beside `may_receive`. Edge's J10 `MlsRows::may_serve_key_package` exists and has no caller this release (Q1 ruling (a)+(c): consume-once is met at the committer, and gating a joiner's own fresh package on group state it does not hold would deadlock the invite). Question: should persist apply the spent-package withhold inside `may_receive` (or a serve verb that wraps both) over the serving node's own trees, so every host gets it without wiring, and what should a node with `Trees::Unstated` (the joiner itself, a relay) do — serve, as now?
- **P2. Should KeyPackage rows read through the port carry `asserted_at`?** `store_port::mls::KeyPackageRow` (from `mls_unspent_key_packages`) has `row`, `member`, `message`, `kem_xwing_pubkey`, but no assertion time. Edge picks "the next unspent" by store order. Should the read return `asserted_at` so "next" is the oldest (or the newest) by the member's own clock, and so an expired package can be skipped before decoding? Edge now: store order; the vouch check at use is what refuses an expired leaf.
- **P3. The interim reads.** `mls_unspent_key_packages`, `mls_welcomes_for` and `mls_commits_after` are answered on 62.0.4 by scanning family rows; the cursor is accepted and ignored. Which persist release brings the indexed reads (named in the plan as 62.1)? Edge swaps the adapter bodies only.
- **P4. Door refusals counted again in a dry run.** When edge reads a sibling line by dry run, a line the leaf door refuses counts the door's refusal on each full round while the fork is open. Should the door expose a non-counting check for dry runs, or is the repeat count intended?

**For the project owner:**

- **O1. Who asks for a re-add?** With C3 unanswered, a stranded device's `RejoinRequested` reaches only its own host; the server must carry it to a standing member's host, which calls `mls_readd`. Is that the server's job in this release, or should re-add wait for a CC row (C3)?
- **O2. Observation, no answer needed unless you want one:** on `MemNet` a link to a stopped node still answers `knows_peer` at the survivor until the link closes, so "attributed again" is not a restart condition; the witness now settles on the `ShapedPair::settled` condition.
- **O3 (for the lead / edge transport; possibly a bug). A restarted node attributes only once its clock moves.** In the two-node MLS witness, after bob's node stops and starts over the same store, alice attributes the new link at once but bob does not until the clocks advance (both frozen: never). The first bring-up attributes on frozen clocks. Is a timer wait on the restarting side intended (a handshake retry), or should the restarted side attribute on the first exchange as a fresh node does? The fixture now advances clocks during bring-up, as the person fixture does.

## Not done, and why

- **Part B** (call groups: `call_group_start` / `call_group_join`, `CallWireConfig.keys` ← J9's `MlsCallKeys`) waits for J9 to land.
- **The serve gate is not wired, by ruling** (Q1: (a)+(c)). Consume-once is met at the committer (both checks at use, the failed set, last resort counted). `MlsRows::may_serve_key_package` stays without a caller; persist question P1.
- **Automatic stale-leaf detection.** Re-add is driven by the host (`mls_readd`), per the Q2 ruling; nothing in edge detects a stale leaf on its own, and the request between members is not a row (C3, O1).
- **A non-retryable Commit refusal** leaves the group at `HeadNotPlaced`, reported once as `CommitRefused`. There is no automatic recovery.
- **`refresh_removal`** (a removal pending, for call media) is part B's.

## Tests, with red-first evidence

Method:
- Each test was first seen red during development, against the code before its fix. The reds seen: t2.log had 10 failures before the chat-id, last-resort and store-order fixes, and the rejoin test failed before the unreadable-line fix.
- After commit, each behaviour was reddened on purpose. A mutation build (`scratchpad/s47-j11/mutate.py <set>`) removes the one line or disables the one check. Each set groups mutations that reach different tests. The filtered tests are then run, and the tree is restored with `git checkout -- <files>`.
- Green is the committed head (see Gates).

Mutation sets (logs `mut_<set>.log`; set M1 was discarded, see below):

| Set | Mutations |
|---|---|
| X | **a**: a timer round reads like a full round (still counted as a timer round). **c2**: patience reads the host's world clock |
| Y | **b**: no wait for wake after a change seen while quiet. **c1**: world time reads the awake clock |
| M2 | **d**: no deferral to the proposer. **e**: a failed package not added to the failed set. **f**: a waiting vouch treated as a pass. **g**: no group-mismatch check. **h**: no `MLS_COMMIT_PUT_REFUSED` bump. **i**: `KeyPackagesWanted` told on every round. **j**: no replenish count. **l**: a one-sided reading decides. **m**: a removed member never reported `Left` |
| M3 | **k**: per-candidate `refresh_branch` (validity) instead of `refresh_decision`. **n**: an unplaced Commit is re-signed on replay. **o**: an unopened Welcome not marked seen. **p**: no `LastResort` capability. **q**: the adapter lists chat Commits under `room_group_id`. **r**: no removal window |
| M4 | **u**: a public room's join does not take the KeyPackage's X-Wing key |
| M5 | **t**: a leaf is never renewed |
| M6 | **v**: a package with no vouch passes check (ii) |

| Test | Red (mutation: message) | Green |
|---|---|---|
| `node_mls_a_welcome_is_joined_on_a_store_change_and_the_host_is_told` | a: `a timer round reads no Welcome` | head |
| `node_mls_an_idle_round_reads_nothing` | a: `no store read in an idle round` (left 16, right 8) | head |
| `node_mls_the_removal_window_ends_on_the_awake_clock` | c2: `the window has not ended` (2 vs 1); r: same | head |
| `node_mls_a_leaf_is_renewed_at_half_term_on_the_hosts_clock` | c1: `never told: the renewal`; t: same | head |
| `node_mls_parks_while_suspended_and_reads_the_change_on_resume` | b: `no round while suspended` (left (3,1), right (2,1)) | head |
| `wire_a_founder_adds_a_joiner_who_opens_its_welcome_and_both_hold_one_epoch` | u: `one Add` (left 0) | head |
| `wire_a_public_room_welcome_is_sealed_to_the_key_packages_xwing_key` | u: `bob joined from its Welcome` | head |
| `wire_a_welcome_that_does_not_open_is_counted_once_and_waited_past` | o: count 2 vs 1 | head |
| `wire_three_removals_in_one_window_make_one_commit` | r: `nothing before the window ends` (5 vs 3) | head |
| `wire_the_proposer_of_the_roster_head_commits_first` | d: 3 Commits vs 2 | head |
| `wire_a_failed_key_package_is_never_tried_again` | e: tried 2 vs 1 | head |
| `wire_a_device_whose_only_unspent_packages_failed_is_served_its_last_resort` | p: no last resort to serve (`unwrap` on `None`) | head |
| `wire_an_add_with_no_usable_key_package_is_not_made_and_is_counted` | i: `counted once` (2 vs 1) | head |
| `wire_a_key_package_whose_vouch_waits_is_skipped_not_failed` | f: 0 vs 1 | head |
| `wire_a_refused_commit_is_counted_by_name_told_and_offered_again` | h: 0 vs 1 | head |
| `wire_a_restart_replays_an_unplaced_commit` | n: drafts 3 vs 2 (re-signed) | head |
| `wire_a_vouch_is_renewed_at_half_term_by_an_update` | t: 0 vs 1 (M5 alone; in M4 this was masked by u) | head |
| `wire_a_spent_room_key_package_is_replenished` | j: 0 vs 1 (p also reddens it: 2 vs 1) | head |
| `wire_a_commit_whose_group_differs_from_its_message_is_not_applied` | g: 0 vs 1 | head |
| `wire_a_fork_is_decided_by_the_next_commit_naming_both_and_the_other_branch_follows_it` | k: the losing member keeps its own head | head |
| `wire_a_member_the_deciding_line_removes_has_left` | m: told `RejoinRequested` not `Left`; k: told nothing | head |
| `wire_a_member_that_cannot_follow_the_deciding_line_asks_to_rejoin` | l: `a one-sided reading drops no branch` (the sibling was dropped) | head |
| `wire_a_last_resort_key_package_reads_back_as_one` | p: `KeyPackageBuildFailed("validate: UnsupportedExtension")` | head |
| `persist_adapter_the_interim_reads_list_by_group_and_by_spend` | q: `the chat group's Commits` (left []) | head |
| `wire_a_key_package_failing_either_check_is_never_committed_or_cited` | v (M6, a package with no vouch passes check (ii)): the test fails at mls_tests.rs:860 (`unwrap` on `None`). The package was cited, so the case that expects none fails. Check (i) is openmls's own validation inside parsing, so no one-line mutation removes it; it is covered by this test's bad-signature case and by openmls | head |
| `the_wire_tokens_are_distinct` | a structural check; no mutation run | head |

Set M1 (the first attempt) is not used. Its first mutation stopped the timer-round counter, so every witness that waits on timer rounds failed for that reason alone and the other mutations' reds could not be told apart. Its suspend-witness red (`no round while suspended`) matches set Y's.

After each set the tree was restored with `git checkout -- <files>`, and `git status` was clean at `47c633ae`.


## Gates

### At `d513aa89` (12-04, the head to merge)

One guarded job (grace-sched 171904-0b8572, log `scratchpad/s47-j11/gate2.log`, which shows `ciris-edge v47.0.1 (~/CIRISEdge-47j11)`), on the tree committed as `d513aa89` (that commit only reformats the failure message clippy refused in the first attempt, `gate_fc26.log`):

| Gate | Result |
|---|---|
| `cargo fmt --all` | applied; the hook's `cargo fmt --check` passed on every commit |
| `cargo clippy --all-targets --features transport-reticulum,mesh-harness,test-anchor,rooms-mls -- -D warnings` | rc 0 |
| `cargo clippy --all-targets -- -D warnings` (default features, no `rooms-mls`) | rc 0 |
| `RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --features transport-reticulum,mesh-harness,test-anchor,rooms-mls` | rc 0 |
| `python3 -I tools/token_list.py` then `check` | unchanged since `a8b7d12c` (+2 tokens there); `check` rc 0 |
| `python3 -I tools/log_citations.py check` | rc 0 |
| `cargo test --lib --features transport-reticulum,mesh-harness,test-anchor,rooms-mls -- wire::mls:: node_mls_ rooms:: store_port persist_adapter mesh:: node_ call` | `test result: ok. 1710 passed; 0 failed; 5 ignored; 0 measured; 191 filtered out; finished in 79.60s`, rc 0 |

Earlier: at `ddad85df` the same set gave 1709 passed (rc 0); the +1 is the refusal witness.

### At `47c633ae` (first part-A head)


All of these ran on the final code, which is the tree committed as `47c633ae`. Each build went through cargo_guard, in the foreground, one at a time, and each log shows `ciris-edge v47.0.1 (~/CIRISEdge-47j11)`.

| Gate | Result |
|---|---|
| `cargo fmt --all` | applied; the hook's `cargo fmt --check` passed on all 4 commits |
| `cargo clippy --all-targets -- -D warnings` (default features, no `rooms-mls`) | rc 0 (grace-sched 035510-f85914) |
| `cargo clippy --all-targets --features transport-reticulum,mesh-harness,test-anchor,rooms-mls -- -D warnings` | rc 0 (grace-sched 035338-00ea4a) |
| `RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --features "transport-reticulum mesh-harness test-anchor rooms-mls"` | rc 0 (grace-sched 035914-8170d9) |
| `python3 -I tools/token_list.py` then `check` | regenerated: +27 tokens, 722 → 749; committed in `47c633ae`; `check` rc 0 |
| `python3 -I tools/log_citations.py check` | rc 0 |
| `cargo test --lib --features transport-reticulum,mesh-harness,test-anchor,rooms-mls -- wire::mls:: node_mls_ rooms:: store_port persist_adapter mesh:: node_ call` | `test result: ok. 1706 passed; 0 failed; 5 ignored; 0 measured; 191 filtered out; finished in 101.92s`, rc 0. The 5 ignored tests were already there; this job adds no `#[ignore]` |


## Review F1–F14 (12-04, in progress; commits and reds to follow)

### F3: the two readings, kept apart (CC's answer)
(a) **The line moved on without me** (`moved_on`, `src/mesh/wire/mls.rs`; CC 5.1 quoted above it). The code
checks exactly this: an admitted `mls:commit` row that this node lists for the group, whose message carries
the group's id (the group check: that is how edge reads "the same `gen` and `call`" until A6 puts `gen` in the
id), names in `refs.further_prev` a Commit this node applied, and in `refs.prev` one it did not. It is read
after the fork reading (a line J8 applied is not told), told once per such row (`moved_on_told`), never to
a member the line removed, and changes no group state.
(b) **Recording a fork** (and naming it in an authored Commit's `further_prev`) needs the sibling to process
at its fork point with the door (`sibling_reads`, `src/rooms/mls/group.rs`).
**Is "the cost of being wrong is a needless request, not a lost group" true of this code?** Only in part,
until R5. The event alone weakens nothing. But a group this node follows does give way to a Welcome whose
cited Commit lies on a line read as moved on (`replaceable`), so a made-up deciding row *plus* a Welcome
from a leaf the door passes, citing a Commit on that line, would replace the group. R5 (the cited Commit
stands, and the Welcome's signer is that Commit's committer) closes it. Until R5 is in, the sentence holds
against a party with no vouched leaf, not against a vouched member.

### CC's answer 2 (who re-adds)
Part A does not notice on its own: a member on the deciding line re-adds only when its host calls
`MlsWire::readd` (`MeshHandle::mls_readd`). And from the tree alone it cannot notice: a stranded member
still holds its leaf in the deciding line's tree (its pre-fork leaf), so "a seated device with no leaf"
does not describe it. The detection that would work needs a row from the stranded side, which CC rules out.
The case with no possible re-add: the stranded device has no unspent ordinary and no last-resort
KeyPackage at the room's scope (its last resort spent where persist counts it spent, see answer 3); then
the device places a new KeyPackage row (CC's answer), which keep_pool does on its next read round only if it
sees its pool short.

### CC's answer 3 (last resort reused)
To check against persist: the double counts a last resort spent once a standing Commit cites it, so the
pool re-mints a last resort. If persist (per CC) does not count it spent, `keep_pool` sees `last == 1` and
mints nothing new after a last-resort use. Owed: read `mls_key_package_spent_by` on the last resort and
mint fresh ordinary packages when it is non-empty; witness after the double is made to match.

### C1, for CC (two sentences)
A member that joined by Welcome holds trees only from the Commit its Welcome cites onward, so under "a node
that holds no tree has none to check: the Commit does not stand" it reads every earlier Commit as not
standing. Failing case: such a member cannot settle a fork whose fork point predates its join, and its
reading of which of its own KeyPackages are spent misses spends by Commits before its join.

### F7: the persist read's cost (for persist to rank its indexed read)
Per seated room per read round, `mls_commits_after_impl` runs `Scan::of` over every row the store holds (all
families) and loads every `mls:commit` row of every room. At a store of 1,000,000 rows holding 10,000
Commit rows: 1,000,000 row summaries + 10,000 row loads per room per round. Read rounds are now at most one
per 250 ms (`MLS_READ_GAP_MS`), so up to 4 a second while rows arrive: 4M summaries/s per room. The indexed
read that removes it: `rows_naming_role(row, "prev")` from the head and fork heads, or persist's family index.

### R3 note
The second-suite form (ratchet-tree extension off, tree as a blob named in `evidence_refs`) is not built;
it belongs to the migration release (P6), not the roll.

### R5 in part A (12-04; uncommitted, run pending)
Built in `open_welcome` (`src/mesh/wire/mls.rs`) before any key material is used:
- the cited Commit not in the room's listed Commit rows → the Welcome waits, `mls_welcome_waits_commit`
  (once per row), replaces nothing;
- WelcomeRow.committer ≠ the cited CommitRow.committer → refused for good, `mls_welcome_not_by_committer`
  (+ `mls_welcome_refused`);
- the GroupInfo signer leaf is door-checked with member = the cited committer (`JoinCandidate::stage(...,
  committer)`), so a leaf another member vouched is refused with Verify's `leaf_vouch_not_by_member`.
Witnesses: `wire_a_welcome_not_by_the_cited_committer_is_refused`,
`wire_a_welcome_whose_group_info_leaf_another_member_vouched_is_refused`,
`wire_a_welcome_waits_for_the_commit_it_cites`.
**Standing clause: not built.** `mls_branch_standing` needs stated trees for the cited Commit and every
ancestor; a joiner (or a member replacing after losing its fork point) states none, so the answer is
`Answer(false)`, not `Waits`: gating on it makes every Welcome wait forever (C1). Sent to the lead for a ruling.
**The hole, re-checked:** a followed group is replaced only by a Welcome (i) whose cited Commit is listed and on
a line read as moved on, (ii) whose row is by that Commit's committer, (iii) whose GroupInfo is signed by a
leaf that committer vouched. A made-up deciding row by mallory plus a Welcome needs mallory to hold a vouched
leaf in the room (a member). What is left: a *member* can still make up a deciding row and Welcome a peer out
of its followed group onto her own line; that needs the standing clause (or R1's persons) to close.

### Narrowed rejoin event
`cannot_follow` (mls.rs): walking back from the deciding row's `prev` over listed rows: a recorded fork →
tell only if its line is unreadable; a row refused for good (sibling unrecorded, fork point gone) → tell; a row
applied or not listed → no tell (pending). Witness:
`wire_a_line_past_the_retained_window_asks_once_and_a_pending_one_never`.

### Pool rule
Joining from material X writes a mark `NS_KP_USED/<room>/<X>` (sealed store, survives restart, dropped when
the store no longer lists X); `keep_pool` counts marked rows as used, so a used last resort gets a fresh one
beside it and used ordinary ones are replaced. Witness: `wire_a_node_added_from_its_last_resort_mints_a_fresh_one`.
Open: a used ordinary package stays *listed* to other members' readers that cannot see its spend (C1), so an
adder can pick it and its Welcome opens under no material (`mls_welcome_unopened`, next pick on retry).

### Commits and reds (12-04)
Commits on s47/mls-runtime (not pushed): `27de761b` (all review fixes, R5's two checks, narrowed rejoin,
pool marks), `b68adafd` (F2 witness on the replaceable path). The fixes share `mls.rs` and could not be
split into per-finding commits that each compile; each finding's red is shown by mutation of the committed
tree (scratchpad/s47-j11/mutate.py sets V1–V5; logs red_V*.log):
| finding | mutation | witness → red |
|---|---|---|
| F2 | drop the held group before staging (V2) | `wire_a_welcome_that_may_replace_but_does_not_join_keeps_the_group` → "bob's group is kept: left None" |
| F3 | no dry run at the fork point (V1) | `wire_rows_naming_a_made_up_fork_leave_a_member_following_its_group` → "no fork recorded" |
| F4 | Absent final (V1) | `wire_a_commit_whose_vouch_arrives_later_is_applied_when_it_arrives` → 0 ≠ 1 |
| F4 token | old `mls_leaf_vouch_ended` (V1) | `a_leaf_refusal_is_counted_under_verifys_token` |
| pool | no used marks (V1) | last-resort, spent-replenished, restart-refill witnesses (3 red) |
| R5a | no committer check (V3) | `wire_a_welcome_not_by_the_cited_committer_is_refused` → Joined |
| R5b | GroupInfo leaf member None (V4) | `wire_a_welcome_whose_group_info_leaf_another_member_vouched_is_refused` → Joined |
| R5c | not-listed does not wait (V5) | `wire_a_welcome_waits_for_the_commit_it_cites` → Joined |
| narrowed | no `cannot_follow` (V3) / bad row ignored (V4) | `wire_a_line_past_the_retained_window_asks_once_and_a_pending_one_never` → told while pending / never told |
Note: the two older F2 witnesses (own old Welcome after restart; non-member Welcome) no longer go red under
the V2 mutation: `NS_WELCOME_DONE`, R5 and `replaceable` now stop those Welcomes before staging. They stay as
regression tests; the new witness exercises the one path where a Welcome reaches staging with a group it may
replace.
Full filtered run on 27de761b's tree: 1735 passed, 1 failed: the restart node witness, a mesh dedup bug under
load that also fails on a2d39301 (reported to the lead).

### M13, M12 interim, the 0.6.21 reader seam (12-04, commit 47769a8b)
- `joiner_concludes` (mls.rs) holds CC M13's seven items as named arms. Built: (1) cited Commit held and by the
  Welcome's signer (`mls_welcome_not_by_committer`); (3) it cites the KeyPackage the Welcome opened under
  (`mls_welcome_not_for_package`, edge's token, marked DELETE AT THE PIN); (4) GroupInfo signer leaf vouched by
  that committer; (7) every leaf of the joined tree through the leaf door (`JoinCandidate::stage`). Waiting:
  (2) seat + `mls` = Kernel `welcome_counts` (persist head on Kernel 0.6.21, `mls` row member); (5) group id /
  suite from the Commit's `mls` (the `mls` row member); (6) removed-member / vouch-end leaves in the Commit's
  past (Kernel 0.6.21, `mls_leaf_vouches` at `at`).
- (7) runs today: the door reads each member's presented vouch as it reads a Commit's leaf; a vouch the joiner
  does not hold yet reads Absent and the Welcome is re-read when it arrives.
- M12 interim: `unspent_with_last_resort` (store_port/mls.rs), used by the persist adapter and the double: a
  last-resort package a standing Commit cites is listed while no other package of the device is unspent.
  Waiting on CC: the `last_resort` row member; then the door checks member == extension (same outcome and
  token as a suite inequality).
- Reader seam: `MlsState.me`; the double reads a Commit that a Welcome counting for `me` cites against its own
  tree (`commit_stands_alone`); persist's adapter does not pass `me` until its head is on 0.6.21.
- Reds (V6, red_V6.log): item 3 off → joins; item 7 off → joins; M12 off → listed `[]`; starts off → "carol's
  start" Answer(false).
- Not changed: the leaf door still reads a withdrawal as held (`LeafDoorPort::verified` has no `at`). Nothing
  re-judges an applied Commit when a withdrawal arrives (rows refused or waiting are re-fed; applied ones are
  not). Reading a vouch's end in the Commit's past waits on `mls_leaf_vouches(room, leaf_key, at)`.

### After the roll
- A used ordinary package stays listed to readers that cannot see its spend (C1); an adder may pick it and the
  Welcome opens under no material (`mls_welcome_unopened`), next pick on retry.
- The device side of M11″ (fresh vouch + KeyPackage + room-scope `withdraws`).

## Second review: item A (the door reads a vouch's end in the applied Commit's past)

Rule: CC M11'' / FSD section 10, row "The end of a vouch is read in a Commit's past".

**Port.** `LeafDoorPort::verified(presentation, at: DoorAt) -> (VerifiedRow, VouchEnd { ended, at_ms })`.
- `DoorAt::Commit(row)` means three things:
  - the vouch itself is read as held (not held → `leaf_vouch_absent`, re-run on arrival);
  - its end counts only where it is in that row's causal past;
  - its term is read at that row's asserted instant.
- `DoorAt::Now` covers this node's own acts: Adds, re-adds, renewals, a KeyPackage at use, its own leaf at create and load.
- The trait no longer has `now_ms`, and nothing in the door reads a wall clock.
- At the pin, the host's impl is persist's `mls_leaf_vouches(room, leaf_key, at)`. It takes the entry for this vouch's row: `NotLive` gives `ended`, and the row's asserted time gives `at_ms`.

**Where each read point is used.**
- `apply_one(row)`, `sibling_reads(row)` and `read_sibling_lines` (fork head row, held row) read at `DoorAt::Commit(row)`.
- `JoinCandidate::stage` reads the signer leaf and every leaf (M13 item 7) at `DoorAt::Commit(cited)`. This also gives M13 item 6 for vouch ends. The half about removed members' leaves still waits on the pin.
- Commits this node makes read at `Now`.

**The converse.** A Commit whose tree, after merge, still carries a leaf whose vouch's end is in its past does not stand.
- The error is `RoomGroupError::CarriesEndedLeaf`. It maps to `Outcome::NotApplied(mls_commit_carries_ended_leaf)`: final, counted once, not a door refusal.
- `not_applied` now counts a NotApplied under its own token.

**The double.** `NodeDoor` computes the causal past from the refs each row states: prev, further_prev, refs.head, refs.also.cites, and a withdrawal's target.
- A vouch's end in that past is one of two things: a `withdraws` row by the vouch's signer, or a later vouch by the same signer for the same room.
- A Commit's instant is the asserted time from its draft.
- A Commit whose instant the double does not hold reads `DoorRead::Waiting`.
- The group-level `TestDoor` holds no rows. A withdrawal it was told of counts in every past, and its instant is its clock.

**Reds.** Run on the tree with the double's rows and the tests but no fix (red_A.log):
- (a) `wire_a_withdrawal_not_in_a_commits_past_leaves_it_applied`: `leaf_vouch_ended` was counted 1, expected 0.
- (b) `wire_a_commit_read_after_its_vouchs_term_applies_at_its_own_instant`: `leaf_vouch_ended` was counted 1, expected 0.
- (c) `wire_a_commit_whose_past_withdraws_a_leaf_it_keeps_is_not_applied`: the Commit was applied, epoch Some(3) against Some(2).

**Green.** The wire and rooms suites (green_A.log) ran 244 passed, 0 failed. The full gate is in a_*.log.

**Cost.**
- The converse reads every leaf's vouch once per Commit applied, so N leaves give N port reads.
- At the pin each of those is a persist read, so the runtime will want to prefetch one `mls_leaf_vouches` answer per leaf per Commit before calling apply. The door port is synchronous.

## Item B: a device's start, the replace rule, the join row, the device's wait, the narrowed second start

Rule: CC v1.0-rc23-pre16, FSD/CLASSICAL_SIGNATURES.md row "Which Welcome gives a device a start", duties 1-6; Kernel 0.6.22 `welcome_starts`.

**The one start reading.**
- Port: `StorePort::mls_welcome_starts(room, group, &WelcomeRow, trees) -> MlsRead<bool>`. The default answers Unavailable, which is a wait.
- The device's wait is not part of it (pre16).
- The double's reading is `src/mesh/wire/mls_model.rs`. The arms are Joiner, Asked and Acknowledged; Asked uses the pre16 "answered" and reads the ask as an accept row or the reader's withdrawal of its own vouch. The model also holds `welcome_counts`, standing with the downgrade rule, and the head where a start that stands only as a start shadows none.
- The wire double's standing, head, spent and welcome_starts all map its rows onto that model (`Store::model`):
  - a Commit's leaves are the tree the reader states, and only where the Commit names a roster head;
  - a vouch is for its signer's leaf;
  - everyone is seated;
  - every Commit is of generation 0.
- The Kernel fixture is kernel-v0.6.22 `mls_m13.json` (commit 69bcd6a, sha256 ce2a7f89...6aa96de), copied unedited to `src/mesh/wire/vectors/` with a PROVENANCE file.
  - All 60 cases run through the model (welcome 3, standing 11, heads 44, delta 2). None is unmapped and all match.
  - Seating comes from `seated`. `seat_by` is null everywhere, and a non-null one fails by name.
  - The loader (`mls_model_kernel.rs`) is separate from the rules. At the pin it is replaced by the Kernel's functions.
- One mutation per rule, each run on its own, and each turned the fixture red:

  | Rule switched off | Cases that differ |
  |---|---|
  | acknowledged arm | 11 |
  | joiner arm | 6 |
  | signed_after | 8 |
  | "a start that stands only as a start shadows none" | 4 |
  | downgrade rule | 1 |
  | "answered" | 3 |

- Persist adapter, interim until the 62.0.5 pin: a start only where `me` signed no Commit of the group (the first half of Joiner); no `me` stated is a wait.
  - It gives a start where the Kernel would not: a device that signed only a join row, which 62.0.4 cannot carry anyway.

**Where the runtime reads it.**
- In `open_welcome`, once every check has passed (committer, package, the door at stage, the joiner's conclusions) and before anything held changes. Staging changes nothing.
- "No start" (`mls_welcome_no_start`) and a waiting start (`mls_welcome_waits_start`) each keep the row unread and the group untouched. Each is counted once per row and read again as rows arrive.
- Reading the start after edge's own checks keeps their refusals named. Reading it before staging hid NOT_FOR_PACKAGE and the door refusals behind "no start".

**The replace rule.**
- `replaceable(held) = held.stranded() || !held.is_active()`, and adopting also needs the start.
- `moved_on_line` is gone from the replace rule, from the ingest filter and from room_tick's early Welcome read. It still drives the RejoinRequested event only.

**The join row.**
- `KeyPackageDraft.cites_commit: Option<RowId>` (`refs.also.cites`, exactly one).
- The persist adapter answers Unavailable for `Some` until 62.0.5.
- Order of events:
  1. `adopt_welcome` writes the owed mark (`NS_JOIN_OWED`, by room, valued with the joined Commit) BEFORE `adopt`.
  2. It places the join row (a fresh ordinary KeyPackage) right after the adopt, in the same round.
  3. `room_tick` places a still-owed one first, before any duty, so a restart completes it.
- A mark naming a Commit the held group does not hold is dropped and counted (`mls_join_row_mark_dropped`). The node stopped between mark and adopt; the Welcome is not marked done and is read again.
  - Limit: if the joined Commit leaves the group's applied ledger before the row is placed, the mark is dropped too.
- Never an Update Commit.
- The join row now refills the pool slot the join used, so keep_pool mints one fewer after a join.
- The double:
  - holds a KeyPackage citing an unheld row as a wait at put;
  - does not list it to a node that does not hold the cited row;
  - so the adder skips it, or waits under `mls_add_no_usable_key_package`.

**The device's wait.**
- `cited_commit` now lists every row and reports the first `prev`/`further_prev` row the store does not list.
- A start whose cited Commit names one waits (`mls_welcome_waits_prev`): nothing is applied, sent or named, and it is never a refusal.
- A group's first Commit names none.
- Unapplied waiting start: a device with no group holds no fork table, and the witness shows it sends nothing. A device that holds a group gets a start only through Asked or Acknowledged, so the "no fork-table slot" witness for it comes with C.

**The narrowed second start.**
- Host event: `MlsOut::StartsForked { group, cause: StartsForkedCause::{SecondStart, ForeignLine} }`.
- Tokens: `mls_welcome_second_start`, `mls_foreign_line`.
- Told once per group and start, whatever the cause: `NS_FORK_TOLD` by room, valued with the start (`NS_START`, the joined Commit), which stands in for the generation until persist states it.
- Window case: where a read lists two or more new Welcomes, the starting ones are read first, in the order (a) prev rows held, (b) named in `prev` by a held Commit of another committer, (c) store order.
  - Once one joins, another starting one in that room is left unread with no state kept, and the group's sends are held.
- Foreign line (`foreign_line`, its own walk of `prev`/`further_prev`): a Commit by another committer that this node has not applied, that does not descend from its start, and that is not in the past of its start or of any Commit it applied.
- The send hold lives in the group's ledger (`sends_held`, persisted with the group, `#[serde(default)]`), so a group that replaces it starts without it.
  - While held, `call_key_allowed` refuses (`mls_call_key_refused_sends_held`), and room_tick skips replay, renewal, removals, joins and readds.
  - The join row and keep_pool still run.
  - It is released (`mls_sends_released`) when `ingest_commits` applies a Commit by another committer. "Another committer" is the signer string now and the person at the pin.

**Reds.** Each is one mutation, each run on its own; logs are in s47-j11/mutb_*.log, mutb2_*.log and mut_repl.log.

| Witness | Mutation | Red |
|---|---|---|
| `wire_a_joiner_places_one_join_row_naming_its_joined_commit_first` | no mark written | "one join row: []" |
| `wire_a_join_row_owed_at_a_restart_is_placed_once_and_the_start_still_reads` | no placement in room_tick | NOT_PLACED 1 != 2 (see note below) |
| `wire_a_welcome_after_the_join_row_that_answers_no_ask_gives_no_start` | "no start" ignored | Joined epoch 3 |
| `wire_a_welcome_whose_commit_names_an_unheld_prev_waits_until_it_is_held` | the wait off | Joined |
| `wire_an_adder_does_not_pick_a_package_waiting_on_its_cited_row` | the double lists it | "no Add" |
| `wire_an_honest_join_into_a_quiet_room_sends_at_once` | hold on every adoption | Some(1) != None |
| `wire_a_second_start_in_the_window_adopts_one_and_tells_the_host_once` | second-start branch off | told [ForeignLine], not [SecondStart] |
| `wire_a_foreign_line_holds_sends_once_and_another_committers_commit_releases_them` | foreign check off | told [] |
| the same test | release off | released 0 != 1 |
| `wire_a_followed_group_gives_way_to_no_welcome_even_one_that_starts` (the replace check's own red) | `replaceable` true | Joined epoch 1: bob rolled back |

Note on the restart row: the mutation also removes the in-round retry, so the red lands on that assertion before the restart.

**Reviewer inputs, red on the item-A tree (b7c78af8) and green now.**
- Mallory A, `wire_a_forged_line_naming_a_following_members_head_leaves_its_group`: on b7c78af8 bob Joined Mallory's group at epoch 1 (malA_old.log). Now bob is untouched, and D waits at bob as at alice.
- The merely-pending line, `wire_a_merely_pending_line_lets_no_welcome_replace_the_group`: on b7c78af8 bob Joined at epoch 4 (pend_old.log). Now he is untouched.

**Witness only.** `wire_a_commit_never_names_a_waiting_commit` has no red. It holds by construction: the runtime feeds no row whose prev it does not hold, and a Commit names only the fork table.

**Existing witnesses B changes.**
- The two F2 witnesses (`welcome_sealed_by_a_non_member`, `welcome_that_may_replace_but_does_not_join`) were ported to a removed bob (`bob_removed`). bob_stranded's group is "cannot follow" by the moved-on reading and is no longer replaceable. The same assertions now hold on a group that may give way.
- Seven depend on today's readd (Remove+Add from a pool package with no ask). Under pre16, a device that placed its join row gets "no start" from them. They move to s47-j11/lifecycle_red.patch and come back rewritten in C:
  - replenished
  - readd_on_request
  - readd_never_asked
  - removed_member_joins_again
  - last_resort_mints_fresh
  - pool_refilled_after_restart
  - the re-add half of own_old_welcome_after_restart
- The NS_WELCOME_DONE red is owed with C (it is in the patch as text). It needs a device whose group may give way after a restart:
  - a removed device's restart fails install_seat today: `SignerMissing`, because a group with no own leaf cannot load;
  - J8's own `stranded` is not reached at the wire by deleting the fork-point state (the sibling's line stays unreadable, so the moved-on path answers).
  C's seated-and-out device needs that load fixed anyway.

**Silences, read conservatively.**
- Telling both causes for one fork: told once per group and start.
- Gen: the start row stands in for the generation until persist states it.
- The foreign line excludes rows its own line decided against (named in an applied Commit's past).

**Gates (commit 4c7ebda0).**
- fmt: pass.
- clippy wide (`--all-targets --features transport-reticulum,mesh-harness,test-anchor,rooms-mls -- -D warnings`): rc 0.
- clippy default: rc 0.
- doc with `-D warnings`: rc 0.
- token_list (regenerated `docs/TELEMETRY_TOKENS.md`): check passes. log_citations check passes.
- The filtered set: 1751 passed, 0 failed, 5 ignored (all of them existed before). Logs are b_full.log, b_clippy_*.log and b_doc.log.
- The linkfold restart test (`node_mls_two_running_nodes_..._restart...`) PASSED in this run. It failed in item A's. It is still linkfold's race and I have not touched it.
- `on_tick` and `on_timer` box their round future. The round grew past clippy's large-futures bound for the test helpers that await several ticks.

## Re-pin list (persist 62.0.5; build at the re-pin, not before)

P1–P5, P7 as the lead listed them (CommitDraft `call`/`voice`; no `group` on Commit rows; LeafDoor signer key; last resort never spent; group-id tests replay Verify's leaf_vouch_suites_v1.json).

- P6: `Engine::mls_welcome_starts(&self, room: &GroupId32, me: &[Key], trees: Trees<'_>) -> Result<BTreeSet<RowId>, MlsError>`. The joiner states the staged tree of the cited Commit in `Trees::Stated` (R1 already does this in `open_welcome` and `start_key`). `Trees::Unstated` answers empty. `me` is the device's keys (A5).
- P8: two shapes of wait, `MlsError::Ask(AskError::Waiting { lacks, .. })` and `MlsError::Waiting(row)`, map to one counted wait. The count names the lacked row and since when the room has waited on it. A wait is never a refusal, never read as "no end", and never silent. On 62.0.5 only `mls_leaf_vouches`, `mls_vouch_ends` and `mls_vouch_ends_draft` read just their own causal past. Every other read gathers the whole room (persist #1298, fixed in 62.0.6). While in that wait the runtime holds its duties and retries on store change with the count's backoff. It does not spend tries, drop a Welcome, mark a start refused, or give up a join row.
- P9: `commit_parents(&facts)` omits the voice row (persist #1299). At the single call site: parents = `commit_parents(&facts)` plus the voice row id that `facts.voice` states, with a TODO citing persist #1299 and the edge issue. A test asserts that the draft's parents equal the placed Commit's parents for a Commit with a voice row.
- P10: the withdrawal producer is `Engine::mls_leaf_vouch_withdrawal(pen, vouch_statement, room, asserted_at_ms) -> Draft`. It refuses a second withdrawal of a vouch that already has an unanswered one. C reads that refusal as "already withdrawn", not as an error to retry.

### Which door readings are edge's own today, and which become persist's (lead, 12-05)

| Reading | Today (62.0.4 pin; the wire double) | At the re-pin |
|---|---|---|
| Welcome start (`mls_welcome_starts`) | interim in the persist adapter; the double runs edge's model | persist `Engine::mls_welcome_starts` (Kernel 0.6.22; reads a revoked device key, M13.3) |
| Standing for the call key (`mls_branch_standing`) | the double's model; the adapter calls persist | persist (Kernel) |
| Leaf door `verified` → `VouchEnd{ended}` at a Commit (`DoorAt::Commit`) | the double reads withdrawals in the Commit's past; the host supplies the production door | `mls_vouch_ends` (`how: Withdrawn \| Lapsed`) and `mls_leaf_vouches` (`Live \| Lapsed \| NotLive`) |
| `tree_keeps_no_ended_leaf` (CarriesEndedLeaf on apply) | edge, over the door's `ended` | edge, over the door's `ended`, which comes from `mls_vouch_ends` |
| `JoinCandidate::stage` leaf checks | edge's door | edge's door |

Persist 5b8f2b1e `vouch_ends_over` says explicitly: "a vouch that is not live for another reason (device revoked, member not seated, not yet valid) is not an end of either kind and is not reported."

### R11 (lead, 12-05): the Kernel's standing alone moves the epoch. Build after R1 and R2, before A2.

**How the staged tree of a remote Commit is read without merging (openmls 0.8.1, crates.io).**
1. `MlsGroup::process_message` gives `ProcessedMessageContent::StagedCommitMessage(staged)`.
2. `StagedCommit::export_ratchet_tree(provider.crypto(), group.export_ratchet_tree())` returns `Some(RatchetTree)` for a member's staged commit (`StagedCommitState::GroupMember`): the staged diff applied to the original tree. The public state gives `None`, which edge never sees because it is always a member.
3. Its leaves' credentials map through `Names::of` to the identity references the store takes.
4. The staged commit is not merged until `mls_branch_standing` answers Stands.
5. Processing a private message consumes a secret-tree generation, so the provider storage snapshot and restore that `process_and_merge_commit` already does still apply on a refusal or a wait. That restores the processing step. Nothing that was merged is rolled back.

### A2's removal set on 62.0.5 (persist's answer, 12-05)
- A draft has only `mls_vouch_ends_draft`: withdrawn or lapsed vouches over the draft's parents.
- Seat end and device revocation can be read only at a placed Commit. The full draft-time set comes in 62.0.6 (`roster_now` and standing).
- The choke point builds the removal set from two sources: the draft's vouch ends, and the removals in the roster delta. It carries a TODO citing edge #1074.
- R11(c) catches any miss as a counted refusal of the node's own Commit.
