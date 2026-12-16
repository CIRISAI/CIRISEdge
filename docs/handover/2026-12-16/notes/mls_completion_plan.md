# MLS completion plan for edge 47.5.0 (scoping only)

Drafted 2026-12-15, read-only. Nothing in this plan was edited or built.

Sources read:
- CC `origin/main` at a5678d72 (tags up to v1.0-rc24-pre2). Part 5 lines are `P5:n`, Part 2 `P2:n`, Part 3 `P3:n`.
- Edge `origin/next/47.5` at 372c6ed5, which pins persist v63.0.0 and Verify v24.1.0.
- Persist 63.0.0 checkout `4c34a51`, plus the `63.1.0` commits on persist `release/v63`.
- Verify `origin/main` at b4209f8.
- Server `~/CIRISServer-07` at f0e64c11, which builds edge v47.4.4.

## 0. The headline

The scope is smaller than "about 11k lines unfinished" suggests, and the work lands somewhere different.

**The chat group is mostly built.** The pieces that exist:
- the MLS state machine (`src/rooms/mls/group.rs`, 6154 lines);
- the runtime (`src/mesh/wire/mls.rs`, 3589 lines, with 67 tests in `mls_tests.rs` and a 10-test mesh witness in `src/mesh/node/wire_witness_mls.rs`);
- the persist adapter (`src/store_port/persist/mls.rs`).

These already use a fresh per-device leaf key and a vouch-presentation credential. They refuse a node-key signer by name. They wrap Welcomes per CC 5.4.4, read starts and standing through persist, coalesce removals and keep a KeyPackage pool. The `Cargo.toml:90-92` comment ("group.rs still uses the node key as the leaf credential") is stale: see `group.rs:1168-1176` and `rows.rs` `MLS_SIGNER_IS_NODE_KEY`.

**What is wrong or missing is at the edges of the chat group:**
1. **No call groups and no MLS-keyed calls.** Calls key from flat room epoch keys (`src/call/keys.rs:146-170`, `src/rooms/keys.rs:30`, label `CEG-stream-dek/1`, which is not in CC). CC 5.1 and 5.3.3.5 require the call group's exporter.
2. **No production `LeafDoorPort`.** The only impls are in tests (`mls_tests.rs:764`, `test_support.rs:216`, `group.rs:1372` `Uncounted`). Nothing can turn MLS on in production.
3. **The member's door is incomplete.** Missing: the sender-is-signer's-party check, the check that each Add is a cited KeyPackage, the M10 voice refs, and the joiner's seated/ended-leaf checks.
4. **The end-of-vouch lifecycle is missing on the committer and device side.** No withdrawal is ever cited (`follows: Vec::new()`, `wire/mls.rs:3165`) and none is ever placed.
5. **Only one suite and one generation.** Suite 0x004D and gen 0 are hard-coded (`store_port/persist/mls.rs:62,66`; `rooms/mls/ids.rs:32`). There is no 0xF04D and no successor group.
6. **The CC 5.4.6 destination is derived from the flat room key, not the MLS exporter** (`src/mesh/hidden/derive.rs:1-10`, label `CEG-scope-dest/1`, also not in CC).
7. **CI never runs an MLS test.** `ci.yml:43-44` only runs clippy with `rooms-mls`, and `cargo test --lib` (`ci.yml:67-68`) omits the feature. About 226 `#[test]`s under `src/rooms/mls` and `src/mesh/wire/mls_tests.rs` are never executed in CI.
8. **Server has no MLS host surface.** It builds edge without the feature (`CIRISServer-07/Cargo.toml:134`) and states "0.6 rev 18: no MLS on day one (standing ruling)" (`src/compose.rs:485`, `src/rooms.rs:22`). Its `VoiceKeys` and `EngineBindingSigner` (`src/call_wire.rs:1-23`) are built on the flat-key, node-addressed call.

## 1. CC conformance matrix

Status key: **done** means code exists and is witnessed at unit or mesh level. **partial** means some of it is there. **missing** means absent. **wrong** means present but contradicting CC.

| # | CC (section, line) | Requirement | Edge today (file:line at next/47.5) | Status | Persist 63 |
|---|---|---|---|---|---|
| R1 | 5.1 P5:61 | Rekey is RFC 9420 TreeKEM under the X-Wing suite | openmls 0.8.1 + CIRISAI libcrux fork; `rooms/mls/mod.rs:39-46` | done | n/a |
| R2 | 5.1 P5:56 | Removals within T=2 s make one Commit | `wire/mls.rs:89` `MLS_COALESCE_MS`; `group.rs` `remove_members` | done | standing reads removals |
| R3 | 5.1 P5:58 | A public community's live stream does not rotate on removal; gated rosters do | no call group exists, so nothing reads it | missing | n/a |
| R4 | 5.1 P5:63 | A live call's epoch DEK is derived from the call group's exporter, with no second key | `call/keys.rs:146-170` `RoomsKeys` derives from the publisher's flat room epoch key; Server `call_wire.rs:19-21` likewise | **wrong** | n/a |
| R5 | 5.1 P5:65-74 | `DEK = HKDF(MLS-Exporter("ciris-stream-dek/v1"), "", label‖stream_id‖epoch_be8)` | `rooms/mls/stream_key.rs:34-55` over Verify's `stream_dek`; KAT vendored, sha `67a6009a` = Verify main | done (library only, unwired) | n/a |
| R6 | 5.1 P5:63, P5:76-78 | `key_grant:stream:v1` wraps the per-stream DEK only for a kept stream; an unkept call leaves no durable wrap | calls open under room epoch keys that persist durably as `key_grant:epoch:v1`, so every call is openable by any later epoch-grant holder | **wrong** | producer exists (`key_grant`) |
| R7 | 5.1 P5:80 | Suite 0x004D (X-Wing / ChaCha20-Poly1305 / SHA-256 / Ed25519) | `mod.rs:39` `CIPHERSUITE_ID = 0x004D` | done | 77 |
| R8 | 5.1 P5:80 | Suite 0xF04D: composite leaf signature, scheme 0xFE4D, context `CEG-mls-sign/1` | absent: `SUITE: u64 = 77` (`store_port/persist/mls.rs:62`); `leaf.rs:276` passes 0x004D | missing | drafts accept 61517; **reads hard-code entry suite 77** (`ask/mls.rs:688-691`) |
| R9 | 5.1 P5:80 | No MLS application message; a proposal outside a row is refused | `group.rs:3383-3397` `check_commit_frame` (Commit only, external refused) | done | n/a |
| R10 | 5.1 P5:80 | Leaf key is fresh per device and room; never a device, node or room key; a leaf equal to the signer's Ed25519 half is refused | `group.rs:1168-1176` `mint_leaf_signer`; `rows.rs` `MLS_SIGNER_IS_NODE_KEY`; Verify `leaf_vouch.rs:166,206` | done | n/a |
| R11 | 5.1 P5:82 | Vouch row: `suite`, term ≤ 30 d, `leaves` padded to 1/8/32; renew at half term | persist `produce::mls::leaf_vouch`; edge places one entry at room scope (Q-CC-10); `wire/mls.rs:13-15` `MLS_VOUCH_RENEWED` | done | producer |
| R12 | 5.1 P5:84 | Stop of 0x004D: a vouch past the stop is `leaf_vouch_suite_retired` | `leaf.rs:284` `classical_stop_ms: None` | missing (release decision) | n/a |
| R13 | 5.1 P5:84 | LeafNode credential is `basic`, identity = the presented vouch with one disclosure | `leaf.rs` `credential_for` / `presentation_of` | done | n/a |
| R14 | 5.1 P5:84 | Every Add/Update/Commit leaf passes the door; six refusals in CC order | logic is Verify's `check_leaf_at_door` via `leaf.rs:245-290`; **no production `LeafDoorPort`** | partial | `mls_leaf_vouches`, `mls_vouch_ends` exist; edge calls neither |
| R15 | 5.1 P5:84 | A vouch covers its room's chat and call groups; the door recomputes the group id | `ids.rs:83-91,130-140` | done | n/a |
| R16 | 5.1 P5:84 | A withdrawal at room scope ends a vouch; a Commit with it in its past stands only without that leaf | reader side counted (`wire/mls.rs:228` `MLS_COMMIT_CARRIES_ENDED_LEAF`); committer never cites (`wire/mls.rs:3165` `follows: Vec::new()`) | partial | `mls_uncited_withdrawals`, `mls_vouch_ends_draft` unused |
| R17 | 5.1 P5:84 | A committer MUST remove every leaf whose vouch ended (term or withdrawal) | absent | missing | `mls_vouch_ends(_draft)` |
| R18 | 5.1 P5:84 | Ask to be added again: fresh vouch + KeyPackage + withdrawal; at most one unanswered | host-driven `readd` (`wire/mls.rs:964-998`); the device places no withdrawal | partial | `mls_leaf_vouch_withdrawal` (enforces one) unused |
| R19 | 5.1 P5:84 | A lapsed leaf signs only the Update replacing it | renewal exists; lapsed-Update acceptance hangs on the missing port's `VouchEnd`; not witnessed | partial | `VouchStatus::Lapsed` |
| R20 | 5.1 P5:91 | KeyPackage, Commit and Welcome ride `mls:*` rows; applied only from rows | wire reads rows via `StorePort`; nothing else feeds `group.rs` | done | families + drafts |
| R21 | 5.1 P5:93 | Door: group id inside `message` = derived from the row's room, `mls.gen` and `call`; suite = `mls.suite` | checked for gen 0 / chat / 77 only (`group.rs:2433-2442` on Welcome) | partial | n/a (persist reads no MLS byte) |
| R22 | 5.1 P5:93 | The MLS sender is a leaf vouched by the party the row's signer speaks for, read at that row | `wire/mls.rs:1791` calls `apply_remote_commit(message,row,prev)` with no committer, so the tie is absent | missing | `mls_signer_voice` |
| R23 | 5.1 P5:93; P2 MLS rows | A row signed by a self's roster key names its key-roster head under `also.voice` (M10) | `store_port/persist/mls.rs:68-73`: "edge does not yet read `Engine::mls_signer_voice`", so a person's MLS rows speak for no party | missing | `RoomVoice::Roster` + `mls_signer_voice` exist |
| R24 | 5.1 P5:95 | KeyPackage checks at use (signature, live vouch, suite, `last_resort`); pool; last resort served | `wire/mls.rs:29-35,94`; `store_port/mls.rs:392-420` | done | spent/servable/spent_by used |
| R25 | 5.1 P5:95 | A joiner's KeyPackage is placed as its acceptance and cited by it; `kem_xwing_pubkey` | `MlsWire::accept_invitation` (`wire/mls.rs:953`); `wire/mls.rs:140-146` | done (host must cite) | producer |
| R26 | 5.1 P5:97 | Commit row refs: `head`, `prev`, `further_prev`, `cites`; `mls`; `call` | drafted (`store_port/persist/mls.rs:179-194`), chat gen 0 | done (chat) | producer |
| R27 | 5.1 P5:97 | Each Add in `message` equals a cited KeyPackage byte for byte; otherwise the Commit does not stand | not checked on apply | missing | n/a |
| R28 | 5.1 P5:97 | A Commit stands only where it realises every concluded removal | `rows.rs` `PortStanding::refresh_removal` | done | standing |
| R29 | 5.1 P5:99 | Call group: Adds spend seated members' room-scope KeyPackages; any leaf commits; `refs.head` = the room's head | no `GroupRef::Call` in the runtime (one match, `wire/mls.rs:1518`) | missing | `MlsGroup::Of(id)` reads exist |
| R30 | 5.1 P5:101; P2:845 | Roster `mls {gen,suite}`; Commit `mls` = head's; gen monotone; a suite change is a new gen | constants `GEN=0`, `SUITE=77` (`store_port/persist/mls.rs:62-66`) | partial | founding states 0/77; **no producer for a higher gen or 61517** (`ask/produce.rs:419-427`) |
| R31 | 5.1 P5:103 | End of a group: successor gen, created fresh, no ReInit | absent | missing | standing reads gen |
| R32 | 5.1 P5:105 | Forks: both stand; `further_prev` decides; rejoin rules; no external commit | `group.rs` fork table / `resolve_forks`; `branch_tests.rs` (18) | done | `mls_commit_head` |
| R33 | 5.1 P5:107 | Welcome by the committer, `sub` = joiner, at `self`, cites one Commit; GroupInfo signer = the committer's vouched leaf | `wire/mls.rs:3391-3398`; `group.rs:2445-2460` | done | producer |
| R34 | 5.1 P5:107 | A Welcome counts only where the joiner is seated at the head; its tree has no removed or ended leaf, and every leaf is vouched | `wire/mls.rs:3400-3429`: arms `SeatedAtHead`, `GroupAndSuite` and `NoRemovedOrEndedLeaf` are empty | partial | `mls_welcome_counts`, `mls_vouch_ends` exist |
| R35 | 5.1 P5:109 | Reader's start: Joiner / Asked / Acknowledged; wait on prev; a join row naming the Commit before any other row | starts from persist `mls_welcome_starts` (`store_port/persist/mls.rs:565-590`); `MLS_JOIN_ROW_PLACED`, `MLS_WELCOME_WAITS_PREV` | partial ("Asked" by withdrawal unreachable, R18) | Kernel 0.7.0 `welcome_starts` |
| R36 | 5.1 P5:113 | Member tree: in the Welcome under 0x004D; under 0xF04D a blob named by `evidence_refs` | 0x004D ratchet-tree extension (`group.rs:2209-2212`); no blob path | partial | `CommitFacts.tree` exists |
| R37 | 5.1 P5:125 | MLS never keys a chat body | `rooms/keys.rs` flat cascade | done | n/a |
| R38 | 5.4.1 P5:913-930 | `S_record` exporter → `K_record_id` / `K_symbol` by bare HKDF-Expand | `group.rs:2914` `record_secret` exists, unused (addressing was cut, `state.rs` doc) | partial | n/a |
| R39 | 5.4.4 P5:1095-1112 | Welcome wrap: HPKE base, X-Wing 0x647a, AES-256-GCM; info `["CEG-mls-welcome/2",gid,joiner]`; aad = Commit row id; `[enc,ct]` | `welcome_wrap.rs` (copied bodies); vector sha `4eaaf8ee` = Verify main | done (J12 swap pending) | Verify `check_mls_welcome` |
| R40 | 5.4.4 P5:1110 | Static key: a private room's room-key record, else the KeyPackage row's `kem_xwing_pubkey`; keygen from seed | `MlsSeat` X-Wing secret; `wire/mls.rs:140-146` | done | n/a |
| R41 | 5.4.4 P5:1114 | An unopened Welcome concludes nothing (`mls_welcome_unopened`) | `welcome_wrap.rs` `MLS_WELCOME_UNOPENED` | done | n/a |
| R42 | 5.4.6 P5:1161-1175 | Destination = HKDF over `S_dest` = MLS-Exporter("ciris-scope-destination-v1") per (group, epoch) | `mesh/hidden/derive.rs:1-10,32` derives S from the flat room key under `CEG-scope-dest/1` | **wrong** | n/a |
| R43 | 5.3.3.5 P5:506,521 | A call is keyed by its call group; binding `epoch` = the call group's epoch; publisher is a leaf; binding signed by the member's key, never a node key | flat key epoch; Server signs bindings with the engine key (`call_wire.rs:22`) | **wrong** | n/a |
| R44 | 2.6.1.11 P2:1905 | Group ids `CEG-mls-group/3` / `CEG-mls-call-group/3` with gen | `ids.rs` over Verify; `vectors/mls_group_ids_v3.json` copied from `leaf_vouch_suites_v1.json` sha `5496b0a3` = Verify main | done (doc at `ids.rs:7-8` still says `/2`) | `mls_group_id` |
| R45 | formal/key_roles R16 | MLS state keyed by the room member's key | per-member `MlsSeat`; signer is the member's | done | n/a |

**Counts (45 requirements): done 22, partial 10, missing 9, wrong 4.**

## 2. Persist 63: what it gives and what it lacks

**It gives** (`src/engine/mls_doors.rs`, `src/ask/mls.rs`, `src/ask/produce/mls.rs`, Kernel 0.7.0):
- **Drafts** for the four row families. They include `suite` (77 or 61517), `last_resort`, `kem_xwing_pubkey`, `joined_at`, Commit `mls{gen,suite}`, `call`, `tree` (61517 only), `follows` (withdrawals) and `RoomVoice::{Public,Private,Roster}`.
- **Leaf vouch withdrawal drafts:** `leaf_vouch_withdraw` and `leaf_vouch_withdrawal`.
- **Commit-graph reads:** `mls_commit_head`, `mls_branch_standing` and `mls_commit_delta`.
- **KeyPackage reads:** `mls_key_package_spent(_by)` and `mls_key_package_servable`.
- **Welcome reads:** `mls_welcome_counts` and `mls_welcome_starts`.
- **Vouch and voice reads:** `mls_signer_voice`, `mls_leaf_vouches`, `mls_vouch_ends(_draft)`, `mls_uncited_withdrawals` and `mls_leaf_vouch_withdrawal`.
- **Group ids** for every gen.

**Edge uses only:** commit_head, branch_standing, commit_delta, the KeyPackage reads and welcome_starts. Six doors exist and are unused: signer_voice, leaf_vouches, vouch_ends(_draft), uncited_withdrawals, leaf_vouch_withdrawal and welcome_counts. These six close R14, R16-R18, R22-R23 and R34 with no persist change.

**Persist must add:**
- **P1. Read a vouch entry's suite.** `LeafVouchAt.suite` is pinned by `const ENTRY_SUITE: u16 = 77` (`ask/mls.rs:688-691`, with a doc citing Verify 23.13). Persist already pins Verify 24.1, whose entry is `[leaf_key, room, suite]`. Needed for 0xF04D (R8). This is a small change and a good fit for 63.1.0.
- **P2. A roster-version producer that states a higher `gen` and/or suite 61517.** Today founding writes 0/77 and later versions restate the head (`ask/produce.rs:419-427`). Needed for R30, R31 and the 0xF04D move. Whether 63.1.0 carries it depends on the maintainer ruling that 47.5 ships successor groups or 0xF04D.
- **P3 (verify, don't assume).** Persist's agent-voice doc says an agent "signs with `RoomVoice::Public`, and speaks for no party" (`ask/produce.rs:110-111`). CC P5:93 says "an agent key [speaks] for itself". If persist's sender reading treats an agent as no party, agents cannot run MLS. This needs a persist witness, or a fix in 63.1.0.
- **P4.** 63.1.0 already moves voice reading to Kernel 0.7.1 ("a statement's voice is the Kernel's answer", `716409f7`, `f15058da`, `df3c6101` on `release/v63`). Edge's M10 work (W3) should target 63.1.0's `mls_signer_voice`, not 63.0.0's.

**Verify and other dependencies:**
- **V1.** Verify v24.1.0 already ships the Welcome functions (`mls_welcome_info`, `seal_mls_welcome_with_rng`, `open_mls_welcome`), so J12 (`welcome_wrap.rs:20-28`) is unblocked.
- **V2. 0xF04D needs an openmls signature provider for scheme 0xFE4D.** It would wrap ciris-crypto's composite with context `CEG-mls-sign/1`. That is work in the CIRISAI/openmls fork (or a custom `OpenMlsCrypto`), not in Verify. Verify supplies the composite primitive.
- **No Verify change is needed** for the 0x004D path.

## 3. Work items, in dependency order

Sizes are S (<300 lines), M (300-1000) or L (>1000), counting new and changed lines. Per standing rule, there are no time estimates. Items on the same row of the graph can run in parallel.

```
W0 ──┬── W1 ──┬── W3 ── W4 ── W5 ──┐
     │        └── W2 ──────────────┤
     ├── W6 ── W7 ─────────────────┼── W10 (turn on + Server)
     └── W11 (J12)                 │
W8 (5.4.6/5.4.1) after W6 ─────────┘
W9 (0xF04D + successor gen): blocked on P1, P2, V2 and a CC/the maintainer decision; not on the 47.5 critical path unless ruled
```

### W0. Make the feature honest and tested (S; no dependencies)
- Fix the stale `Cargo.toml:90-92` comment, and the `ids.rs:7-8` doc (`/2` → `/3` with `gen`).
- Add a CI lane: `cargo test --lib --features "transport-reticulum mesh-harness test-anchor rooms-mls"`. Also build with `rooms-mls` on the iOS and Android targets that CI already builds.
- Re-vendor the kernel MLS vector (`src/mesh/wire/vectors/kernel-0.6.22-mls_m13.json`) at persist's Kernel 0.7.x. Vendor the CC `formal/mls_commit` cases as fixtures.
- Re-check the cargo-deny ignore for RUSTSEC-2026-0330/0331 (`crypto_panic.rs`) against the libcrux-kem 0.0.10 pin.
- **Witness:** the new lane runs all ~226 MLS tests green, and iOS/Android builds with the feature.

### W1. Production `LeafDoorPort` in edge, over persist + Verify (M; after W0)
- Implement `LeafDoorPort::verified` (`leaf.rs:186-215`) in `store_port/persist`. It should:
  - verify the presented statement with Verify `verify_row_statement` against the engine's key directory;
  - read its end and term at `DoorAt` via `Engine::mls_leaf_vouches` / `mls_vouch_ends`;
  - map `MlsError::Waiting` to `DoorRead::Waiting`.
- Ship it in edge, so Server supplies none of it. This closes the "who reads a presentation" seam (Q-P-4/Q-V-3).
- **Witnesses:**
  - Verify's `leaf_vouch_suites_v1.json` `leaf_door` cases (30) driven through the edge port: every 77 case matches its `expect`, and every 61517 case is refused `leaf_vouch_other_leaf` until W9.
  - A vouch withdrawn in a Commit's causal past gives `leaf_vouch_ended`.
  - A vouch before `valid_from` gives `leaf_vouch_absent`.
  - An unheld withdrawal row gives `Waiting`, never "no end".
  - A node-key-signed vouch is refused (formal `leaf_vouch` P7).

### W2. M10 voice refs on all four MLS rows (S; after W0, against persist 63.1.0)
- Read `Engine::mls_signer_voice(signer)`. Pass `RoomVoice::Roster(head)` for a self's roster key, `Private` for a room key, and `Public` for an agent.
- **Witnesses:**
  - A Commit, KeyPackage, vouch and Welcome signed by a person's roster key each carry `also.voice` = the newest head seating that key.
  - Plant (omit the voice): the second node's sender check refuses it, and the Commit does not stand.
  - A second device of the same person carries that person's Commit (P5:93).

### W3. Complete the member's door on apply (M; after W1)
- Pass `committer`, `spends`, `mls` and `call` from the `CommitRow` into `apply_remote_commit`. Check:
  - (a) the MLS sender's leaf vouch is by the party the row's signer speaks for, read at that row (R22);
  - (b) each Add's KeyPackage equals byte for byte a cited `mls:key_package` row's `message` (R27);
  - (c) the group id and suite inside `message` are those derived from the row's `mls.gen`, `call` and room (R21).
- **Witnesses** (each a planted Commit that must not stand and must change no state):
  - A's Commit carried in B's row.
  - An Add of an uncited KeyPackage.
  - A message for gen 1 in a gen-0 row.
  - A message of suite 0x004D in a row stating 61517.

### W4. Joiner checks via persist (S-M; after W1)
- Replace the empty arms at `wire/mls.rs:3400-3429` with `Engine::mls_welcome_counts` (items 2, 3 and 5). Delete edge's own `MLS_WELCOME_NOT_FOR_PACKAGE` reading, as the comment there asks.
- Fill item 6 with the door over every leaf of the staged tree (`mls_vouch_ends` at the cited Commit).
- **Witnesses** (the CC formal `mls_commit` cases at P5:115-121):
  - a Welcome whose Commit does not name the joiner's KeyPackage;
  - a joiner not seated at the cited head;
  - a tree carrying a removed member's leaf;
  - a tree carrying a leaf whose withdrawal is in the Commit's past.

### W5. End-of-vouch lifecycle (M-L; after W3, W4)
- **Committer:**
  - fill `follows` from `mls_uncited_withdrawals` (oldest first);
  - remove every leaf whose term is over at the Commit's instant or whose withdrawal is in its past (`mls_vouch_ends_draft` over `commit_parents`);
  - never name a withdrawal while keeping its leaf.
- **Device:** when it holds its seat and has (a) applied a Commit removing its leaf, (b) been asked by its host, or (c) cannot follow its line, it places a fresh vouch, then a fresh KeyPackage, then `mls_leaf_vouch_withdrawal` (persist refuses a second unanswered one). That makes the "Asked" start reachable (R35).
- A lapsed leaf signs only the Update that replaces it (R19).
- **Witnesses:**
  - formal `leaf_vouch` life witnesses: offline past the end then back by its own Update; members remove a leaf that stays lapsed; a live leaf is not removed as lapsed; after a removal the device returns by another member's Add;
  - a Commit citing a withdrawal and removing the leaf stands, and one citing it and keeping the leaf does not (`MLS_COMMIT_CARRIES_ENDED_LEAF`);
  - a second unanswered withdrawal is refused `mls_withdrawal_unanswered`.

### W6. Call groups (L; after W0; can run beside W1-W5)
- Add `GroupRef::Call` to the runtime:
  - a call group is created at call start from the host-minted 32-byte call id (Q-CC-1 encoding);
  - Adds spend seated members' room-scope KeyPackages;
  - any leaf may commit, with `refs.head` = the room's roster head and `mls` = that version's;
  - removals are coalesced;
  - standing and starts are read with `MlsGroup::Of(id)`.
- Under the public-broadcast exemption (R3), removal does not force rotation for a public community's live stream. Gated rosters do rotate.
- **Witnesses:**
  - a two-node call group forms over rows;
  - an Add or Remove advances the epoch on both nodes;
  - a call group exists with no chat group (P5:521);
  - a removed member's leaf is gone within T of the producer holding the removal;
  - a public-community stream does not rotate on removal.

### W7. Calls keyed by the call group's exporter (M-L; after W6)
- Add a `CallKeys` impl over `MlsWire` that uses `stream_key::stream_dek`. `KeyName.epoch` and the binding's `epoch` become the call group's epoch.
- Delete `RoomsKeys` as a live path (`call/keys.rs:146-170`) and the `CEG-stream-dek/1` derivation (`rooms/keys.rs:30`).
- Issue `key_grant:stream:v1` wraps of the per-stream DEK only for a kept stream (`history_on_join: full`, or a producer that wraps), from the current epoch forward.
- A key is derived only from a standing branch (P5:105).
- **Witnesses:**
  - Verify `stream_dek_vectors.json` through the call path;
  - two nodes derive the same DEK independently and a chunk opens;
  - after a removal, the removed member cannot open the next epoch;
  - an unkept call writes zero `key_grant` rows;
  - a kept stream's wrap opens exactly one stream and not a sibling stream in the same epoch;
  - a forked call group derives no key until a branch stands.

### W8. Exporter-keyed addressing, CC 5.4.6 and 5.4.1 (M; after W6)
- Replace `S` in `mesh/hidden/derive.rs` with `S_dest = MLS-Exporter("ciris-scope-destination-v1")` from the group, per (group, epoch), installed before activation so an epoch advance never silences a group.
- Use `record_secret` for `K_record_id` / `K_symbol` if record addressing is in scope.
- **Witness:** CC's golden vector "published with the release" (P5:1161), and two members get unrelated destinations. **Open:** is this in 47.5 at all (Q7)?

### W9. Suite 0xF04D and successor generations (L; blocked on P1, P2, V2 and a ruling)
- Composite leaf signer and verifier for openmls (0xFE4D, `CEG-mls-sign/1`).
- 1984-byte leaf keys through `leaf.rs`.
- Tree blob placed and named in `evidence_refs`; the joiner checks the blob's hash against the GroupInfo tree hash.
- `GEN` and `SUITE` read from the roster head.
- A successor group created fresh at a higher gen.
- A `classical_stop_ms` from the release.
- **Witnesses:**
  - `leaf_vouch_suites_v1.json` `leaf_door` 61517 cases pass;
  - its `roster_mls` (10) and `row_statements` (6) are read through persist;
  - the formal `mls_commit` cases for a suite changed in place, concurrent successors and an earlier-group Commit beside a successor head;
  - a Welcome of a 0xF04D Commit with no tree blob does not count.

### W10. Turn it on, with the Server changes (M edge, L Server; after W1-W5 and W7)
- **Edge:** remove the "OFF by default" hazard by making `rooms-mls` a default feature (or dropping the feature). Keep the runtime switch as `WireConfig::mls: Option<MlsWireConfig>` (host opt-in) with the W1 door as the default door.
- **Server must:**
  1. build edge with MLS;
  2. set `WireConfig::mls`;
  3. `mls_install_seat` per seated room at every start, with the member's signer (a person's roster key on that device, or the room key in a private room; never the node or engine key) and the X-Wing seed;
  4. call `mls_note_roster` for every roster head read;
  5. cite the `KeyPackageOut` row in each acceptance it drafts;
  6. consume `mls_events` (`RejoinRequested` → `mls_readd`, epochs, group left);
  7. swap `VoiceKeys` for edge's MLS `CallKeys` and the node-addressed call book for leaf-addressed publishers;
  8. sign stream bindings with the publishing member's key, not `EngineBindingSigner` (R43).
- Server's "no MLS on day one" ruling (`compose.rs:485`) has to be lifted explicitly.
- **Witnesses:**
  - a Server two-home mesh run: a room's chat group forms; an invite → acceptance → Welcome → join; a removal rotates; a restart replays the outbox (`MLS_OUTBOX_REPLAYED`);
  - a call between the two homes keys from the call group (W7's witnesses at Server level).

### W11. J12: Welcome wrap on Verify's functions (S; no dependencies)
- Replace the copied bodies in `welcome_wrap.rs` with Verify v24.1 calls.
- **Witness:** the same vector file (sha `4eaaf8ee…`) passes unchanged.

## 4. Test vectors

| Vector | Where | Matches? |
|---|---|---|
| `mls_welcome_v1.json` | edge `src/rooms/mls/vectors/` | byte-identical to Verify main (sha256 `4eaaf8ee…`) |
| `mls_xwing_derive_keypair_v1.json` | edge | identical (`b536f3a1…`) |
| `stream_dek_vectors.json` | edge | identical (`67a6009a…`); exercised only by `stream_key.rs` tests, never by a call |
| `mls_group_ids_v3.json` | edge, "the two group-id sections" of Verify's `leaf_vouch_suites_v1.json` | source sha `5496b0a3…` = Verify main |
| `leaf_vouch_suites_v1.json` other sections | Verify only: `leaf_door` 30, `roster_mls` 10, `row_statements` 6 | **not run by edge**. Edge's `check_leaf` hard-codes suite 0x004D and no stop (`leaf.rs:276,284`), so the composite cases cannot pass through edge |
| `private_room_v1.json` | edge; Verify has a same-named file | not compared here |
| `kernel-0.6.22-mls_m13.json` | edge | stale: persist runs Kernel 0.7.0 (63.0.0) / 0.7.1 (63.1.0) |
| CC `formal/mls_commit` (TLA+) and `formal/leaf_vouch` (enumeration plus `leaf_vouch_expected.tsv`) | CC | models, not byte vectors; CC says its fixture is "not yet vendored". Use their named cases as W4/W5 witnesses |
| CC 5.4.6 destination golden vector | "published with the release" (P5:1161) | not found in CC or Verify main. Needed for W8 |

Caveat: the vendored vectors pass in edge's own unit tests, but CI never runs those tests (W0).

## 5. Risks

1. **Server is the long pole.** W10's Server work (seats, roster notes, acceptance cites, call re-plumb, binding signer) touches the call bridge, which is node-addressed today. It also reverses a standing ruling.
2. **The call key change is a wire break for calls.** A 47.4 peer keys calls from flat room keys and a 47.5 peer from the call group. Calls across that split fail. Decide between a flag-day and a dual-keyed overlap (Q4).
3. **iOS and Android with openmls/libcrux are unbuilt in CI.** Phones must hold leaves (people, not infrastructure, join), so this is on the critical path for any mobile member.
4. **Persist's agent-voice reading (P3).** If agents read as "no party", the agent cannot join any MLS group.
5. **0x004D residual.** Until 0xF04D, a Welcome's tree is Ed25519-only (P5:113). That is acceptable per CC, but it must be stated in release notes.
6. **The openmls fork's custom signature scheme (W9)** is the riskiest code. Keep it off the 47.5 critical path unless the maintainer rules it on.
7. **Snapshot-of-MemoryStorage persistence** (`group.rs:15-29`) depends on a public field of `openmls_memory_storage`. An openmls bump for W9 could break it.
8. **Test volume and host safety.** Turning on ~226 tests plus mesh witnesses in CI raises runner load. Locally, keep to filtered runs under the grace scheduler (no unfiltered `cargo test`).

## 6. Open spec questions (listed, not decided)

- **Q1 (Q-CC-1).** CC leaves open how the call id is encoded outside a public room's call body (P2:1905 "an open encoding", 2.6.1.12). Edge assumes the 32 raw bytes (`ids.rs:60-66`).
- **Q2.** Is 0xF04D, and with it the stop of 0x004D (P5:84 "The release states the instant"), in 47.5? If not, 47.5 states no stop, and P1 and P2 can wait.
- **Q3.** Do successor generations ship in 47.5, given that nothing in edge or Server today raises a roster's `gen`?
- **Q4.** The cut-over for call keys from flat room keys to call-group keys: flag-day or overlap? CC does not address a mixed fleet.
- **Q5.** Agent voice: CC P5:93 says "an agent key speaks for itself" and a row signed by a key in no roster names no voice. Persist's doc reads the same row as speaking for "no party". Which reading does the sender check use for an agent?
- **Q6.** Vouch placement: edge places one entry per room at room scope (Q-CC-10). CC allows a multi-room `self` row. Is single-entry acceptable for 47.5? It leaks the room count only as "1".
- **Q7.** Are CC 5.4.6 (destinations from the exporter) and 5.4.1 (`record_id`) in scope for 47.5 (W8)? Edge's hidden-address path is "wrong" against CC today, but it is a separate plane from rooms MLS, and no golden vector exists.
- **Q8.** The public-broadcast exemption (P5:58) for call groups: does "no rotation on removal" mean the call group skips the Remove Commit, or commits it without rekey? MLS cannot remove a leaf without advancing the epoch.
- **Q9.** The CC `mls_commit` model fixture "is not yet vendored in this tree" (P5:111,121). Which artifact is the conformance target for W4/W5: the TLA+ configs, or the Kernel's `welcome_counts` / `welcome_starts`?

## 7. Rulings received after scoping (2026-12-15)

**the maintainer (lead session):** Q2 and Q3: 0xF04D and successor generations ARE in 47.5. Q4: call-key cut-over is a FLAG DAY (no overlap path). Q7: 5.4.6 and 5.4.1 ARE in 47.5 (W8 in scope; edge writes the first 5.4.6 golden vectors). Hidden groups are kept.

**Persist (63.2.0, building on 63.1.0's tip):**
- P1: `LeafVouchAt.suite` comes from the vouch entry's stated suite (77 or 61517).
- P2: the group:roster producer takes `mls.gen` and `suite`.
- P3: CC is right. An agent-signed mls:* row with no `also.voice` reads `SpeaksFor(agent)` and is admitted. A person's roster key whose row names no voice head speaks for no party and is refused.
- P4 (Q5): for a person's MLS rows, use the kernel's `statement_voice_at` over the row's own causal past (63.1.0, kernel 0.7.2). `also.voice` names the newest head of the self's key roster that seats the signing key. A further statement on someone else's row has no past of its own, so the co-signer's seating must be in that row's past. Until kernel 0.7.3, a rotated key's statement as its person counts for no one.

**CC questions filed:** CIRISAI/CIRISConstitution#280 (Q1 call id encoding, Q6 vouch placement, Q8 public-broadcast Remove, Q9 commit-model target). Build to the current reading; adjust when they're ruled.

## 8. CC's answers to #280 (CC session, rc24 at b7cec6ee, 2026-12-15)

1. **Call id.** Fixed by CC 2.6.1.11: the call group id = SHA-256 over the deterministic encoding of `["CEG-mls-call-group/3", room, call, gen]`, where `call` is the 32 bytes the call's host mints, entered as a CBOR BYTE STRING (never hex text). Only the MEMBER that carries the call id outside a public room's call body is open, and edge owns it (2.6.1.12 table): edge chooses it and submits it to CC.
2. **Vouch placement.** A single entry per room at room scope is conformant (CC 5.1: array length exactly 1, 8 or 32; a multi-room row goes at `self`). The cost is one row and one renewal per room per term. A presentation discloses exactly one entry.
3. **Public-broadcast exemption.** It lifts the producer's duty to stop using the key after T and to place a Commit because of the removal. It does NOT let a Commit keep the leaf: the removed leaf goes in the next Commit placed for any reason, the epoch advances then, and the DEK changes with it (as with time/bytes hygiene rotation). The publisher gate is the seat (`av_binding_publisher_not_member`). The exemption is written for a `live_stream` of a `public` community only. CC's reading: a call is not covered, so **build calls as gated** (they rotate on removal). CC owes a sentence; mark the spot with #280.
4. **Conformance target.** The Kernel's commit model through its crate: call the Kernel's `welcome_counts` / `welcome_starts`, and don't re-implement them (the maintainer's standing rule: whatever is a function of the rows held is the Kernel's). The fixture is vendored at the next kernel re-pin on rc24.

Caution: CC 2.6.1.7 (which key signs as whom) has text in flight on rc24 this week. CC will say when it lands; it does not change 1–4.
