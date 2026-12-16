# Edge MLS release: implementation plan (for the pre12 mesh roll)

Read-only design. No cargo was run. Sources, as read on 2026-12-02:

| Source | Where | State |
|---|---|---|
| CC | `~/CIRISConstitution`, tag `v1.0-rc23-pre12` (annotated tag f626e0f4 → commit **8bf8e0d98156bb157e80cc65fa1bc1e3ecbc95a6**, matches) | read with `git show` |
| CC hashes | `manifests/family_payloads_v2.cddl` = `abe96759…421d4e3e`; `manifests/family_placement.tsv` = `bd7b713a…f1aa5146760a730168bca92f65afe9aa46f1ab3c6987bf980b1351f` | **both match** the brief |
| Edge int | `~/CIRISEdge-471` `int/47.0.1-build` 0954ff89 | pins persist **tag v62.0.2**, verify **v23.9.0** (Cargo.toml:15-19) |
| Edge bulk | `~/CIRISEdge-47n` `s47/bulk-sender` 4ba39306 | NOT merged into int: Jobs P-U (c85ba7b7, 55af3a5a, 4ba39306 …) are missing from 0954ff89. Pins persist rev **0ca6844f**, verify **v23.10.0** |
| Persist staging | `~/.cargo/git/checkouts/cirispersist-ee17113474614f52/0ca6844` (Kernel 0.6.10, CC pre11). **MLS producers** are on persist branch `v62.0.3-lane-mls` (not on staging yet), in `ciris_persist::ask::produce::mls` (persist's answer to Q-P-1, 12-02). |
| **Persist 62.0.3 candidate** | PR #1288, `release/v62.0.3` head **63cb80bd** (CI running, **untagged**), read via `git show 63cb80bd:` in `~/CIRISPersist`. Its Cargo.toml pins `ciris-kernel` `kernel-v0.6.12` (:712) and `ciris-verify-core` `v23.12.0` (:697, :1042), on CC pre12. The caller table is `FSD/v62_release/ADOPTION_62.md` §62.0.3. The xwing agent is re-pinning int to it. | Not in the cut: elections, recall, agent re-seating, `moderation::vote_of`. Named limits that touch edge: a node with `Trees::Unstated` spends no KeyPackage and may serve a used one; a contested members' vote changes nothing (`MembersCount.contested`). |
| Persist lane-mls | `v62.0.3-lane-mls` head **5b599b3a**, local and unpushed, worktree `~/CIRISPersist-lane-mls`, on CC pre12 with Kernel 0.6.11 | Has: the four `ask::produce::mls` producers, `Trees::Stated`/`Unstated`, and `mls_key_package_servable`. Not yet (they come at persist's integration): the staged `group` / `kem_xwing_pubkey` facts, `statement_for_peer_by_statement`, and `person_rows` returning (statement id, `EngineFeedClass`). |
| Kernel 0.6.12 | **TAGGED** `kernel-v0.6.12` = f5d2c588a00d9d1205ebf096b16b9fa458ba2f62 (tag object e1f4b428), on pre12. Read in `~/CIRISKernel` via `git show kernel-v0.6.12:` | New for edge: `mls::members_for_commit` (mls.rs:277; a Commit's tree is checked against the vouches **held**, which edge presents with the tree, and a Commit need not name them); `AudienceRow::recipient()` (audience.rs:413; a row stating `self` that names one recipient, such as a Welcome's `sub`, is placed as self plus that recipient); a row stating no placement is refused `edition2_payload_invalid` / `cohort_scope` (no longer `placement_unstated`). The K-3 allowance (previous key valid for up to T) is **not** in 0.6.12; it comes in the first cut after the roll. |
| Verify 23.12.0 (the roll's Verify) | **TAGGED** `v23.12.0` = f146f9d0e266edfa2294a509313afbed464834a9, read via `git show v23.12.0:` in `~/CIRISVerify-23.11` | On Kernel 0.6.12: its CLAUDE.md:243 entry is "The mesh roll's verify on Kernel 0.6.12 (kernel-v0.6.12 f5d2c58, on CIRISConstitution v1.0-rc23-pre12 8bf8e0d; the door is 23.11.0's, unchanged)". Verify has no Cargo dependency on `ciris-kernel`; "on 0.6.12" means it replays Kernel's conformance cases minted at that tag. New files under `src/ciris-verify-core/tests/vectors/edition2/room/`: `mls_xwing_derive_keypair_v1.json` (sha256 `b536f3a1c0014508…`; X-Wing revision 11 DeriveKeyPair and the MLS node-key derivation under 0x004D) and `private_room_rows_v3.json` (sha256 `b0cc8742c39e6680…`; replaces v2: one-room vouches are placed in the room, no verdict moves, one new case). Edge replays neither today. |
| **Roll pins (Q-P-7 answered 12-02)** | CC `v1.0-rc23-pre12` (8bf8e0d), Kernel `kernel-v0.6.12` (f5d2c58), Verify `v23.12.0` (f146f9d0), Persist **62.0.3 candidate 63cb80bd** (PR #1288; the tag follows). the maintainer held the roll for Kernel 0.6.12. | Edge pins exactly what persist 62.0.3 pins. J12 moves both persist lines from the candidate to the tag. |
| Kernel 0.6.11 | **TAGGED** `kernel-v0.6.11`: main 0b1ba7f, tag object b411524c, pinned to CC pre12 8bf8e0d. Read in `~/CIRISKernel` via `git show 0b1ba7f:` | `crates/ciris-kernel/src/mls.rs` public items: `leaf_vouch_live` :218, `members_at` :239, `delta` :264, `CommitRow::commit_leaves` :307, `CommitHead` :314, `branch_standing` :393, `commit_head` :414, `commit_delta` :461, `key_package_spent_by` :483, `key_package_spent` :512. Placements: `mls:commit` and `mls:key_package` are targeted room, `mls:welcome` is addressed. `audience::placement_of` reads accord rows at federation and never waits; a row stating no placement is refused (`placement_unstated` at 0.6.11; **`edition2_payload_invalid` / `cohort_scope` from 0.6.12**), except the genesis key record or seat binding, which waits for a Valid first bundle. |
| Verify 23.11 Welcome + chat vectors | `~/CIRISVerify` (also `~/CIRISVerify-23.11`, `-2381`) holds tag **v23.11.0 = a51f237d0519e4efa76861762a5fda1e31d72d75** (on pre12; vector files byte-identical to v23.11.0, sha256 rechecked; room.rs line numbers unchanged, now at `src/ciris-verify-core/src/edition2/room.rs`), read with `git show v23.11.0:`. Adds `edition2::room::{mls_welcome_info (room.rs:1032), mls_welcome_parts (:1044), seal_mls_welcome_with_rng (:1520), open_mls_welcome (:1549), MlsWelcomeUnopened}` and the chat body seal (`chat_body_aad :1003`, `chat_key_info :1018`, `chat_content_key :1424`, `seal_chat_body[_with_nonce] :1450/:1474`, `open_chat_body :1492`). Vectors in `src/ciris-verify-core/tests/vectors/edition2/room/`: `mls_welcome_v1.json` (sha256 `4eaaf8ee6e3720c081323b1deedcbf369f1e1cf30b8811ba68e260ac482abad2`; cases `chat_group`, `call_group_long`, each with `joiner_seed_hex`, `joiner_pk_hex`, `group_id_hex`, `joiner`, `commit_row_id_hex`, `eseed_hex` (64 B: ML-KEM m = first 32, X25519 ephemeral = last 32, per `gen_mls_welcome_v1.py:35-40`), `info_hex`, `welcome_hex`, `message_hex`; seven refusals on base `chat_group`: `other_group`, `other_joiner`, `other_commit`, `other_key`, `ct_flipped`, `enc_short`, `not_an_array`) and `chat_body_v1.json` (sha256 `9e40e084054fae8bc5f8adcfee26a32151329bfa75499db2443125daf12e53da`; cases `edge_v47` (edge v47.0.0's own answer), `group_and_identity_refs`, `large_epoch`; eight refusals `other_family`, `other_epoch`, `other_minter`, `other_author`, `other_kid`, `other_room_key`, `tag_flipped`, `truncated`). Both files cite `v1.0-rc23-pre12 8bf8e0d` and CC 5.4.4 and CC 3.1.3.2 respectively. |
| Verify 23.11 | **tag v23.11.0 a51f237d** (read via `git show v23.11.0:`; supersedes the c74a34f worktree reading). `stream_dek` crypto/stream_dek.rs:124, `check_leaf_at_door` edition2/leaf_vouch.rs:138, `mls_group_id` edition2/room.rs:316, `mls_call_group_id` :333 | `edition2/room.rs:298` `mls_group_id`, `:315` `mls_call_group_id`; `ciris-crypto/src/stream_dek.rs:124` `stream_dek` (feature `stream-dek`, Cargo.toml:74); `edition2/leaf_vouch.rs:102` `leaf_vouch_entry_value`, `:138` `check_leaf_at_door`; `ciris-crypto/src/hpke.rs` X-Wing 0x647a base mode (`seal_base`, `open_base`); vectors `ciris-crypto/tests/vectors/{stream_dek,xwing}/…`, `ciris-verify-core/tests/vectors/edition2/room/private_room_v1.json` (carries `mls_group_id`, `mls_call_group_id` answers) |

**Base branch for every job:** merge `s47/bulk-sender` (4ba39306) into `int/47.0.1-build` first and branch from that merge. The persist APIs this release needs (`statement_for_peer`, `disclosures_wanted_since`, `apply_replicated_statement_from`, the chunk doors, `may_offer_blob`/`may_receive_blob`/`own_receipt`) exist at 0ca6844f, which only the bulk branch pins.

---

## 1. Every pre12 rule that touches edge

Citations are `file:line` at the pre12 tag. "Edge must" is what this release does; "not this release" is said where it applies.

### 1a. MLS: keys, groups, leaves (CC 5.1)

| # | Rule | Cite | Edge must |
|---|---|---|---|
| R1 | MLS keys exactly two things: addressing (record/destination secrets) and live call media (stream DEK seed under `ciris-stream-dek/v1`). | part_5:86-89 | Use the call group's exporter only for call media. Addressing is not in 47 (no scope-native addressing), so no exporter read for it this release. Never key a chat body from MLS. |
| R2 | "The MLS group never keys a chat body"; mechanism by content class. | part_5:109 | Leave `src/rooms/keys.rs` chat seal and `key_grant` cascade untouched. |
| R3 | Suite 0x004D (X-Wing, ChaCha20-Poly1305, SHA-256, Ed25519), provisional, private; MLS messages authenticated by Ed25519 only. | part_5:80, part_5:23 | Keep `CIPHERSUITE_ID` (`src/rooms/mls/mod.rs:26`). |
| R4 | Rekey is TreeKEM, commit signed once, RFC 9420 blank/unmerged-leaf handling. | part_5:61 | openmls does this; no change. |
| R5 | Per-stream DEK = HKDF-SHA256(ikm = MLS-Exporter("ciris-stream-dek/v1", "", 32), salt "", info = label ‖ stream_id_utf8 ‖ epoch_be8). stream_id_utf8 is 67 bytes (`av-`+64 hex) for a call. KAT published with the release. | part_5:63-74 | Derive with `ciris_crypto::stream_dek::stream_dek` (enable ciris-crypto feature `stream-dek`; edge Cargo.toml:18 lacks it). The lift's `stream_key_seed` (`group.rs:2160`) returns the raw seed only. Run verify's KAT `tests/vectors/stream_dek/stream_dek_vectors.json`. |
| R6 | One DEK per (stream_id, epoch); MLS is the live distributor; wraps (`key_grant:stream:v1`) only for kept streams. | part_5:63 | Replace the 47 call-key path (`src/call/keys.rs:1-22`, `RoomsKeys` HKDF over the publisher's room key, `CEG-stream-dek/1`) for live calls. Kept-stream wraps are not this release (no kept streams in scope). |
| R7 | Member removal: MANDATORY rotation, coalesced in T = 2 s, one Commit per window; public-broadcast live streams exempt. | part_5:53, :57, :59 | Coalesce removals per group into one Commit per 2 s window (same constant as `RoomsWire` `COALESCE_MS`, `src/mesh/wire/rooms.rs:57`). |
| R8 | A leaf is one per device; its signature key is a separate Ed25519 key the device's MLS library holds; the device key (roster key / agent key / room key in a private room) signs one vouch row and no MLS message; a node key is never a leaf and never vouches; no room kind excepted. | part_5:80 | Mint a fresh Ed25519 leaf key per (device, room) — already true in `mint_room_key_material` (`group.rs:1021`) — but stop stamping the node key id into the credential (`group.rs:1040`, `:1610-1613`). A guard refuses a node-key signer for any MLS row. |
| R9 | Vouch row `mls:leaf_vouch`: suite 77, `valid_from`, required `valid_until` ≤ 30 days later (`leaf_vouch_max_secs`, constants.tsv:46), `leaves` blinded, length exactly 1/8/32, each entry discloses `[leaf_key, room, suite]`; renew at half term; >32 rooms → more rows; private room: room key signs a row of one entry. | part_5:82; cddl:264-275; part_2:1216-1227 | Supply the leaf key (32 bytes) and room to persist's vouch producer; renew at half term with a fresh leaf key by an MLS Update (R11). |
| R10 | The LeafNode credential carries the vouch row and that room's one disclosure. Every Add, Update and Commit path checks the vouch; refusals in order `leaf_vouch_presentation_invalid`, `leaf_vouch_absent`, `_ended`, `_other_room`, `_other_leaf`, `_not_by_member`; half-open term; the vouch covers the room's chat group and its call groups; a door recomputes from the group id that the group is the vouch's room. | part_5:84; refusal_tokens.tsv (`leaf_vouch_*`) | Credential bytes = the presented vouch statement (one disclosure). Call `check_leaf_at_door` (verify `leaf_vouch.rs:138`) on every Add (KeyPackage leaf), Update and Commit (committer's leaf) before merging; recompute `mls_group_id`/`mls_call_group_id` from the room the vouch names and compare with the group's id. Count each refusal under its CC token. |
| R11 | Renewal: new leaf key installed by an Update signed by the old leaf key; a lapsed leaf's signature is accepted on exactly an Update that replaces it; its application messages are refused, not held; members MAY remove a leaf that stays lapsed. | part_5:84 | Allow a lapsed committer only for a self-Update that replaces its own leaf. Edge sends no MLS application messages (calls use the exporter), so "application messages refused" has no edge path. |
| R12 | Group ids: chat = SHA-256(CDE(["CEG-mls-group/2", room])); call = SHA-256(CDE(["CEG-mls-call-group/2", room, call])); a group whose id is neither is a group of no room. | part_2:1710 | Replace `room_group_id` (`group.rs:980-985`, `"ciris-cohort:" ‖ room`) with verify's functions. `room` must pass `is_group_ref` (`group-` + 43 b64url), or verify answers `RoomError::Room`. |
| R13 | "The member that carries a call's id, which a call group's MLS group id is derived from" is an **open encoding owned by edge**. | part_2:1442, :1733 | **CC answered (Q-CC-1):** `call` = the 32 bytes of `CallId` (`src/call/types.rs:17`); the public-room chat body's `call_id` tstr (part_2:1281) = 64 lowercase hex of those bytes. |
| R14 | PCS off by default; a deployment MAY require periodic self-Updates. | part_5:111 | Not this release. |

### 1b. MLS: the handshake as rows (CC 5.1, 3.1.4)

| # | Rule | Cite | Edge must |
|---|---|---|---|
| R15 | KeyPackage, Commit, Welcome each ride an authored `scores` row (`mls:key_package:v1`, `mls:commit:v1`, `mls:welcome:v1`); `message` is one byte string, a sealed (never blind) member. | part_5:91; part_3:493-495; cddl:277-313; signed_object_v2.tsv:304-325 | Supply `message` bytes to persist's producers; sign the drafts with the member's device key (never the node key). |
| R16 | KeyPackage row authored by the device key; KeyPackage signed by the vouched leaf key; door checks the KP signature (RFC 9420 §10) and a live vouch by the same member for the room at 0x004D. | part_5:93 | Persist cannot parse MLS: see Q-P-3. Edge checks both at Add time regardless (R10). |
| R17 | A seated member's KP row is placed at the room's scope; a person not seated publishes none ahead of an invitation; a joiner's KP is placed as its `membership:acceptance` is placed and the acceptance names it under `refs.also.cites`; the adding Commit spends that KP and no other; an acceptance naming no KP seats with no leaf, and the leaf follows when a room-scope KP is committed. | part_5:93; placement tsv:132 (`targeted_room`) | Mint the KP when the host accepts an invitation and hand its bytes before the acceptance is drafted; mint seated members' KPs at room scope. |
| R18 | Spent = cited by a standing Commit; a node serves no spent KP; a `last_resort` KP (RFC 9420 extension) is served while no other KP of that device is unspent, and use does not spend it. | part_5:93 | Keep a per-(device, room) pool: ≥1 ordinary unspent KP plus one last-resort KP; never Add from a spent KP (Kernel `key_package_spent`). |
| R19 | Commit row: authored by one member's device, never counted, decides nobody's membership; placed at room scope; `refs.head` = roster head it realises; `refs.prev` = Commit it extends (absent on a group's first); `refs.also.cites` = each KP it spends. A Commit stands only where it realises every removal concluded in its head's past. | part_5:95; cddl:290-301; placement tsv:131 | Supply `message`, the `prev` this node's group state extends, the KPs spent, and the roster head realised; never commit at a head whose concluded removals the tree still holds. |
| R20 | Two Commits on one predecessor are two branches; **no instant, arrival or digest ranks them**; a later Commit naming both (`refs.prev` + `refs.further_prev`) decides; members of the branch not extended rejoin by Welcome or external commit; **a call's media key is derived only from a standing branch**; a producer SHOULD let the proposer of the roster head commit first (convention, never validity). | part_5:97; formal/mls_commit/RULE.md rows 2-7 | **Remove** the lift's earliest-claim contest (`CommitClaim::wins_over` `group.rs:587`, `apply_remote_commit_claimed` `:2307`, `contest` `:2385`, module doc `:47-58`): it ranks by instant, which RULE.md plants `rank_by_instant` to fail. Replace with branch tracking + Kernel standing (R21). Name every sibling branch head this node holds in `further_prev` on its next Commit. Defer to the head's proposer for one window before committing a removal itself. |
| R21 | (Kernel 0.6.11 reading; at 0.6.12 the tree check is `members_for_commit`: vouches as held, presented with the tree, not named by the Commit) a Commit stands where every row it names is held, every Commit it names stands, it states a head and its tree, and its tree holds no leaf that is not a leaf at its head; a node refuses the call key under an epoch while `delta` from that epoch's head to the current head holds a removal. | kernel `mls.rs:33-37`, `:60-72`, `:389-412` | Gate `stream_dek` on `branch_standing(this epoch's Commit)` and on `delta(epoch head, current head).removes` being empty. |
| R22 | Welcome row authored by the committer; `sub` = the one joiner; placed at `self` with the joiner named (placement `addressed`); held by committer's nodes and joiner alone; cites the Commit it follows (exactly one, else `edition2_payload_invalid`); `message` = CDE([enc (1120 B), ct]); the row signature is the sender authentication. | part_5:99; cddl:303-313; placement tsv:134; part_5:1095 | Build `message` per R23; supply the Commit row id it cites. |

### 1c. The Welcome wrap (CC 5.4.4)

| # | Rule | Cite | Edge must |
|---|---|---|---|
| R23 | HPKE `mode_base`, KEM X-Wing (kem_id 0x647a, draft-connolly-cfrg-xwing-kem **revision 11**), HKDF-SHA256, AES-256-GCM; suite_id `HPKE\x64\x7a\x00\x01\x00\x02`; `enc` = 1120 bytes; static key generated from its 32-byte seed by X-Wing keygen, never `DeriveKeyPair`; the only Welcome construction, for chat and call groups alike. In a private room the invitee key is the room key record's `kem_xwing_pubkey`. | part_5:1076-1093 | Use `ciris_crypto::hpke::{seal_base, open_base}` (verify hpke.rs, already 0x647a). Delete edge's own info label `ciris-edge/scope-privacy/welcome-wrap/v1` (`welcome_wrap.rs:37` area) and the ML-DSA-65 signature over `encap_signing_bytes` (`welcome_wrap.rs:107-131`). |
| R24 | `info` = CDE(["CEG-mls-welcome/2", group_id (32 B), joiner]) with joiner = the row's `sub`; `aad` = the cited Commit's row id. A Welcome that does not open under its own row's info/aad concludes nothing at the joiner, `mls_welcome_unopened`, and the row stays Valid for every holder. | part_5:1095-1097 (CC **5.4.4**, as verify cites it; CC 5.1 part_5:99 states only the row: author, `sub`, placement, cite, and that `message` is "the Welcome wrapped as CC 5.4.4 states". Both are pre12; the seal's inputs live in 5.4.4.) | Use verify's `mls_welcome_info` / `open_mls_welcome` once edge pins a verify that has them (v23.11.0, a51f237d). Until then build the same bytes with `ciris_verify_core::cde` + `ciris_crypto::hpke` and prove them byte-for-byte against `mls_welcome_v1.json`. On open failure count `mls_welcome_unopened` and keep waiting for another Welcome; never refuse the row. |
| R25 | Part 8 still lists "The Welcome's signed bytes and HPKE context" and "One KEM named at two revisions" as **OPEN**. | part_8:258-259 | Conflict with R23/R24, which now pin both: Q-CC-2. |

### 1d. Calls under MLS (CC 5.3.3)

| # | Rule | Cite | Edge must |
|---|---|---|---|
| R26 | SFrame-style per-chunk AEAD; nonce prefix = HKDF(epoch_dek; "ciris-stream-nonce/v1" ‖ stream_id_utf8 ‖ epoch_be8)[0..7]; keys per MLS epoch; one sender per (stream_id, epoch). | part_5:372-386 | Unchanged code path (`src/call/inner.rs`); only the DEK source changes. |
| R27 | StreamKeyBinding `epoch` = "the room's MLS epoch"; receiver checks "the publisher is in the room's MLS group"; nodes dial "only the room's MLS members"; at every epoch roll, in a fixed order under one lock: derive the new DEK, mint key + binding, roll, swap, remove departed legs, send the binding. | part_5:490, :482-503 | **CC answered (Q-CC-3):** binding epoch = the **call group's** epoch; the publisher is a leaf of the call group; a call group may exist with no chat group; membership check against the call group's vouched members; drive the existing roll (`src/call/core.rs:1580` `use_key`) from the group's epoch change. |
| R28 | "A call runs at the current epoch of its room's group. A member behind that epoch rolls to it on its own." | part_5:505 | Same reading as R27 (Q-CC-3 answered). |
| R29 | Removal path to each producer is OPEN (removed member may be a relay parent). | part_8:252 | Note as risk; no edge rule to build. |

### 1e. The rest of the release (not MLS)

| # | Rule | Cite | Edge must |
|---|---|---|---|
| R30 | A disclosure set ≤ 16,384 B is presented beside its statement in `sd_claims` (label 17) on any link to a peer who may see it; a non-reader gets the bare statement; larger sets move on the bytes plane; a set counts toward the row's encoded length; a holder of a withdrawal/notice/tombstone presents none and keeps none presented. | part_2:1606; part_5:1056 | Serve rows through `Engine::statement_for_peer` (persist engine.rs:6011); receive through `apply_replicated_statement_from` (engine.rs:5977); route by the length of the bytes actually sent, not the bare length. |
| R31 | A late reader re-wants rows held bare whose set it may now read. | persist `disclosures_wanted_since` (engine.rs:6036), CHUNKED_SIGS.md | Bounded re-want loop with a cursor. |
| R32 | Re-offer of a tombstoned row is refused `purge_tombstoned`: final. | refusal_tokens.tsv (`purge_tombstoned`, part_4:1697) | Already final by string in bulk Job R/S; keep and stop retrying the id across sessions. |
| R33 | No blob moves without a receipt: offer only where a standing file row names the digest, the peer is in its audience, the plane allows it at the whole size, and the node holds its own receipt (`own_receipt_pending` wait, `no_file_row`, `bytes_not_held`); receive only with a standing file row (`unsolicited_blob`) and a sender receipt (`sender_no_receipt`, never held); `wait_row`; after the bytes verify, sign own `here`; sign `none` on cut. | part_3:421-427 | Ask persist `may_offer_blob`/`may_receive_blob` (ask/blobs.rs:708, :763) every time; draft `own_receipt` (:808) and sign it (node key at clear scope; room key in a private room, part_3:431). |
| R34 | A file ≤ 16,384 B is carried in its row; a blob request for it is answered `bytes_in_row`, and neither gate is asked. | part_3:426, :456 | Never pull or serve a blob for an in-row file; answer `bytes_in_row`. |
| R35 | A large file (> 16 KiB whole size) never crosses a shaped link, whole or in chunks; a shaped-only node refuses with the string "This file is too large to access over shaped links"; a failed bulk dial never falls back to shaped frames. | part_5:1031, :1056 | Already built (bulk Jobs N/O: `mesh_shape_file_too_large`, `mesh_blob_on_shaped_link`). Chunked files must reuse the same guard. |
| R36 | Shaped links carry rows only; bulk and media ride unshaped links. | part_5:1056 | Chunks and manifests ride plane 1 (bulk link) only. |

---

## 2. Job list

### Rules for every implementation agent (from the session's memory; give each agent these verbatim)

- Read-only on `~/CIRISEdge-471`; each job works in its own worktree off the base merge. Never `git stash`. Commit before any `reset --hard`.
- Builds: `GRACE_SCHED_OWNER=edge nice ionice ~/CIRISGrace/bin/cargo_guard.sh cargo …`, `CARGO_INCREMENTAL=0`. Never an unfiltered `cargo test`; run the job's named tests plus every suite the change can reach (grep by area). `cargo test | grep` hides the exit code: check `${PIPESTATUS[0]}`.
- Before each commit: `cargo fmt --all`; both clippy lanes with `-D warnings` (`--features transport-reticulum,mesh-harness,test-anchor,rooms-mls` and default); `token_list.py` and `log_citations.py` (regenerate `docs/TELEMETRY_TOKENS.md` when tokens change). Never `--no-verify`. Do not push (the pre-push hook runs unbounded clippy).
- Scratch files under the agent's own named subdirectory of the scratchpad.
- Note for the lead: memory records the maintainer's instruction (2026-11-04) to pass `model: opus` on every Agent spawn. The brief says sonnet; settle that before spawning.

### Waves (at most 4 at once; 3 heavy builds plus one light)

| Wave | Jobs | Blocked on |
|---|---|---|
| 1 | J1 (retire 14.4), J2 (call telemetry + F1 over the `CallGauges` seam; files disjoint from J1's), J3 (X-Wing comments + KAT, light), J7 (MLS core A) | nothing |
| 2 | J2m (mesh telemetry, after J1), J4 (disclosures), J5 (blob gates, receipts, in-row files), J8 (MLS core B, after J7) | nothing external |
| 3 | J6 (chunked files, after J5), J9 (calls on the call group, after J7+J8), J10 (MLS row port, after J8; pinned to persist lane-mls 5b599b3a, staged inputs behind a seam), J13 (PERSON_ROWS, after J4 and the **persist 62.0.3 `person_rows` signatures**) | J10: none external (lane-mls 5b599b3a is local); J13: persist 62.0.3 signatures |
| 4 | J11 (MLS runtime, after J9+J10; CC answered), J12 (release pins and gate) | persist 62.0.3 tag (on Kernel 0.6.12 and Verify v23.12.0) |

File ownership, to keep parallel jobs from colliding: J1 owns `src/{observability,telemetry,link_census,decision_rows,log_throttle}.rs`, `src/telemetry/`, `src/load_ladder.rs`, `src/call/tree/{selector,room,labels}.rs`. J3 owns `src/onion/`, `src/rooms/mls/crypto_panic.rs` comment lines, and the test module of `src/rooms/keys.rs` plus `src/rooms/vectors/chat_body_v1.json`. J5 and J6 own `src/mesh/wire/blob*`, `src/store_port/persist/blobs.rs` (J6 starts after J5 merges). J4 owns `src/mesh/driver.rs`, `src/mesh/replicate.rs`, the `get`/`apply` arms of `src/store_port/persist.rs`, and the new `DisclosureFetch` arm of the bulk session (`src/mesh/bulk.rs`), with Blob frames on plane 1 only. J6 also sends Blob frames there and starts after J5, so it rebases on J4's arm. J7/J8 own `src/rooms/mls/` (except crypto_panic.rs comments) and the `stream-dek` line of `Cargo.toml`. J2 owns `src/call/{api,core,recv,send,types}.rs`, `src/mesh/wire/call.rs` and two one-line hooks in `node.rs` (:3242, :2381). J2m owns `src/mesh/{gauge,metrics,pace,budget}.rs`, `src/mesh/wire/direct.rs`, `src/mesh/node/lifecycle.rs`, the event mapping and `rtt_ms` in `src/mesh/rns.rs`, and the `node.rs` arms at 957, 2379-2398 (J2's :2381 line lands first), 2725, 3044 and 3233. J9 later edits `wire/call.rs` (`MlsCallKeys` install) after J2 merges. Both J4 and J5/J6 add `StorePort` verbs in `src/store_port.rs`: each appends its verbs in its own block at the end of the trait.

---

> **Done: Verify v23.12.0 shipped `private_room_rows_v3`**, which places one-room vouches in the room; no verdict moves and there is one new case. Edge replays neither v2 nor v3, so nothing moves. The note below stays for history.
>
> **Verify `private_room_rows_v2` (v23.11.0) has a known placement mismatch.** v2 places a one-room `mls:leaf_vouch` at `self`. CC 5.1 and placement tsv:133 (`self_collective|targeted_room`) put a one-room vouch in that room; only a vouch covering several rooms sits at `self`. No door verdict depends on this, and Verify 23.12 re-mints the file as `private_room_rows_v3`. Rules for every job:
> - Never assert a vouch's placement from v2. Edge does not place the vouch anyway; persist's producer does (J10).
> - Edge has no test that replays v2 today (no `private_room_rows` in src/ or tests/). Any test that adds a v2 replay carries the comment `// known mismatch: v2 places a one-room leaf vouch at self (CC 5.1: in the room); re-minted in verify 23.12 as private_room_rows_v3`, and asserts nothing about placement.
> - Moving to v3 is a follow-up when 23.12 lands. It is not a roll pin and blocks no job.

### J1. Retire 14.4 (the carried observability and telemetry modules)

**Dependencies:** none. Folded into this release by the maintainer's decision (MLS_SCOPE.md, "Decision 2026-12-01").

**What exists:** `docs/FEATURES.md:267` row 14.4 = `src/observability.rs` (3598 lines), `src/telemetry.rs` (1255) + `src/telemetry/{call_legs.rs,tests.rs}`, witness `every_bundle_field_has_exactly_one_row_and_every_row_a_field`. Only these depend on them: `src/link_census.rs:61-62`, `src/decision_rows.rs:204,224`, `src/log_throttle.rs:18` (doc), `src/load_ladder.rs:629,650` (`attach_telemetry`), `src/call/tree/selector.rs:230,636,1612`, `src/call/tree/room.rs:501,503,3249,5780` and `labels.rs:1` (`FailoverCause`), `src/mesh/shape/book.rs:127` (doc). `link_census`, `decision_rows`, `log_throttle` are used by nothing but telemetry/observability. The server uses none of them (only comments: CIRISServer-06 `src/degradation.rs:1235`, `src/telemetry_otlp.rs:7,24`).

**Do:**
- Move `FailoverCause` (from `src/telemetry.rs`) into `src/call/tree/labels.rs` with the same variants and tokens; repoint selector.rs/room.rs.
- Delete `attach_telemetry` and its `OnceLock` field from `src/load_ladder.rs` (keep the ladder; CIRISServer-06 `src/edge_hooks.rs:125-196` uses `load_ladder::LoadPressure`).
- Delete `src/observability.rs`, `src/telemetry.rs`, `src/telemetry/`, `src/link_census.rs`, `src/decision_rows.rs`, `src/log_throttle.rs`, their `pub mod` lines in `src/lib.rs:14-21,32`, `docs/TELEMETRY_CATALOGUE.md`; fix doc links in `src/mesh/shape/book.rs:127`. Check `src/wire_bytes.rs` (referenced from observability's doc) for other users before deciding to keep it.
- `docs/FEATURES.md`: 14.4 → RETIRED with a one-line reason; regenerate `docs/TELEMETRY_TOKENS.md`.

**Tests:** no new test. Gate: `cargo test --lib call::tree`, `load_ladder`, `shape`, both clippy lanes. **Tokens:** removes the bundle's tokens; adds none.

### J2. Call telemetry and the F1 fix: `leg_stats`, `stream_stats`, leg events, refusals feed, end summary, budget feeding

**Spec:** `/tmp/claude-1000/-home-emoore-CIRISEdge/5aada876-b698-4ddb-b67b-6f4aba443cf2/scratchpad/lead/FIELD_TELEMETRY.md` §0 (F1, F3), §3, §4, §6 to §8 (M-3, M-4, M-6, M-7, M-8, the call half of M-5). Give the agent that file. Its type shapes and test names are normative for this job.

**Dependencies:** **may start now, beside J1**: their files don't overlap, and no J2 file imports a module J1 deletes (checked on s47/bulk-sender). J2 defines the `CallGauges` seam and tests against a fake, so it does not wait on J2m.

**F1 is a real bug (confirmed by the lead):** nothing calls `Call::estimate` (`src/call/api.rs:428`), `Call::rtt` (`:446`) or `CoreIn::Leg` (`core.rs:1123`, no `Cmd`). As a result:
- `CallEvent::TargetBitrate` is never emitted (`core.rs:1143-1161`);
- the tree's G8 shed and uplink-stall verdicts never see `backlog_ms`, `stall` or `queue_ms` (`call/tree/room.rs:3328-3343`);
- `LegStats.rtt_ms` would always be `None`.

**Name (confirmed by the absence of a `CallHandle`):** `Call::leg_stats(&self) -> Vec<LegStats>` and `CallWire::call_leg_stats(&self) -> Vec<LegStats>`, which delegates and is empty when no call runs.

**Do:**
1. **`LegStats`** in `src/call/types.rs`, read from state the core already keeps, accumulated per second and never per chunk, published through the driver's `Shared` map, capped at 64 rows (`CALL_LEG_ROWS_MAX`, `call_leg_stats_overflow`). Fields:
   - `member: PeerRef`, `stream: Option<StreamId>`
   - `path: LegPath` (`Direct | Forwarded { hops } | Neighbour | Unknown`, from M-3)
   - `rtt_ms: Option<f64>`, `send_bps`, `recv_bps`, `frames_lost`, `chunks_skipped`
   - `jitter_ms: Option<f64>` (RFC 3550 on the trailer's `source_ms`), `reorder_window: u32`
   - `codec: Option<u8>` and `codec_class: CodecClass`
   - from §4: `datagrams_lost` and `datagrams_replayed` (from `LinkRx.highest`, `recv.rs:378`); `media_congested`, `media_in_shed` and `media_open_failed` (folded from `MediaPort::counters()`, `media.rs:403`)
   - `paused_ms` (J11's removal pause)
2. **M-3, leg events.**
   - `CallEvent::{LegUp, LegDown, LegPathChanged}`, with every call event wrapped as `WireEvent::Call { at_ms, event }`.
   - `CallLinkInput` (`wire/call.rs:347`) gains `path: PathKind` and `dialled_at_ms: Option<u64>`.
   - `CallWire::on_path_changed(link, path)`.
   - **The two `node.rs` hooks belong to J2**, one line each:
     - pass `sh.layer.path_of(link, dest)` and the `MediaState.dialling` instant into `CallLinkInput` at `node.rs:3242`;
     - call `on_path_changed` from `direct_notice` at `node.rs:2381`.
3. **M-4, `Call::stream_stats()` / `CallWire::call_stream_stats()`:**
   - per-stream `StreamStats` as §3 specifies, including `top_layer` received;
   - per-stream `ReorderCounts` (today only aggregated, `recv.rs:532`);
   - fps from capture or source time, not arrival;
   - an ended stream kept 30 s;
   - capped at 64 rows (`call_stream_stats_overflow`).
4. **M-6, split tokens:**
   - `call_control_refused` becomes `call_control_busy` / `call_control_closed`;
   - `call_input_shed` becomes `call_input_shed_datagram` / `_control` / `_released`.
5. **M-7, call refusals feed:** `CallWire` gets its own `gauge::RefusalFeed`, read through `CallWire::refusals()`. `Shared::bump` takes `refusal: bool`. Only refusals go on the feed, never waits or plain counts.
6. **M-8, end summary:** `WireEvent::Ended(Box<CallSummary>)`, emitted after the `END_DRAIN` task joins the driver, with the final `call_counters` included (F3).
   - `CallSummary` has the fields §8 lists, including `paused_ms` and leg time split by path kind.
   - `retry_pending`'s not-a-member end (`wire/call.rs:813`) gives a summary with `cause = call_not_a_member`.
7. **F1, budget feeding (the call half of M-5), through a seam J2 defines.**
   - The seam: `pub trait CallGauges: Send + Sync { fn budget(&self) -> Option<CallBudget>; fn rtt_ms(&self, link: LinkHandle) -> Option<u32>; fn queue_age_ms(&self, link: LinkHandle) -> Option<u64>; }`, with `CallBudget { at_ms, rate_bps, media_bps, backlog_ms, stall, estimate_age_ms }`.
   - `CallWire::set_gauges(Arc<dyn CallGauges>)` installs it.
   - A `CallWire` task polls `budget()` every 250 ms and calls `call.estimate(..)` when it changes. It polls `rtt_ms` and `queue_age_ms` once a second per leg, calling `call.rtt(member, ..)` and sending a new `Cmd::Leg` that reaches `CoreIn::Leg`.
   - With no gauges set, nothing is fed. That is the 47 behaviour, counted `call_gauges_unset` once per call.
   - J2 tests this with a fake `CallGauges`, so it no longer waits on J2m. J2m supplies the real adapter.

**Tests** (in `src/call/api_tests.rs` and `core_tests.rs`, with witnesses in the mesh harness):

`leg_stats`:
- `leg_stats_names_each_live_leg_once_and_none_after_it_goes_down`
- `leg_stats_rtt_is_the_last_smoothed_rtt_the_link_layer_gave`
- `leg_stats_bitrate_counts_plaintext_payload_each_way_per_second`
- `leg_stats_jitter_reads_the_publishers_signed_source_time`
- `leg_stats_counts_datagrams_lost_and_replayed_per_leg`
- `leg_stats_folds_the_media_ports_congested_shed_and_open_failed`
- `leg_stats_is_capped_at_64_rows_and_counts_the_overflow`
- `call_wire_leg_stats_is_empty_with_no_call`

M-3:
- `leg_up_event_names_the_path_and_the_open_latency_from_the_media_dial`
- `leg_path_changed_when_the_media_link_goes_direct_and_back`
- `leg_down_event_states_how_long_the_leg_was_up`
- `every_wire_event_carries_the_call_clock_time`

M-4:
- `stream_stats_counts_own_chunks_bytes_and_frames_per_session`
- `stream_stats_reorder_skips_are_per_stream`
- `stream_stats_fps_reads_capture_time_not_arrival`
- `stream_stats_keep_an_ended_stream_for_thirty_seconds`

M-6:
- `control_send_to_a_full_link_queue_counts_busy_not_closed`
- `a_full_driver_queue_names_which_input_was_shed`

M-7:
- `call_refusals_reach_a_timestamped_feed_and_waits_do_not`

M-8:
- `ended_event_carries_a_summary_with_the_final_counts_after_the_drain`
- `a_short_session_is_in_the_summary_even_after_its_stream_ended`
- `summary_leg_time_is_split_by_path_kind`

F1:
- **`a_running_call_hears_the_budget_and_emits_target_bitrate`**: a call fed by a fake `CallGauges` whose budget is past the bound must see `CallEvent::TargetBitrate` and `alm_uplink_stall` / `alm_shed`. **It gates the roll** (J12).
- `with_no_gauges_set_nothing_is_fed_and_it_is_counted`
- `call_core_hears_rtt_from_the_link_layer`
- `a_leg_command_reaches_the_tree_with_backlog_and_stall`

**Tokens:**
- `call_leg_stats_overflow`, `call_stream_stats_overflow`
- `call_control_busy`, `call_control_closed`
- `call_gauges_unset`
- `call_input_shed_datagram`, `call_input_shed_control`, `call_input_shed_released`

These replace `call_control_refused` and `call_input_shed`. Update the token list and the log citations in the same commit.

**File ownership:** `src/call/{api,core,recv,send,types}.rs`, `src/mesh/wire/call.rs`, and the two one-line hooks at `node.rs:3242` and `:2381`. The `:2381` hook falls inside J2m's `node.rs` range (2379-2398), so **J2 lands that line first and J2m rebases on it**. Not edge's to report: resolution, decoded fps, codec name and ring state (the server's `call_ring.rs`).

### J2m. Mesh-side telemetry: path events, egress budget reading, tier changes

**Spec:** the same file, §2, §5 and §7 (M-2, the mesh half of M-5, tier_changes, `mesh_media_dial_window_expired`).

**Dependencies:** **after J1 merges** (J1 deletes `attach_telemetry` in `load_ladder.rs`, which J2m must not touch). The adapter and the end-to-end witness also need J2's `CallGauges` trait merged.

**Do:**
1. **M-2:** `MeshHandle::path_events() -> Option<mpsc::Receiver<PathEvent>>`.
   - Bounded at 256, never blocks; a full feed counts `mesh_path_events_dropped`.
   - Variants: `NatProbed`, `DirectProposed`, `DirectUp`, `DirectFailed`, `DirectDown`, `PathChanged`. Each carries `at_ms`, `peer: Option<PeerRef>` and `link`, **never an address**.
   - Emitted from `DirectWireTask::handle`/`exec` (`wire/direct.rs:436-597`) and from `rns.rs:1324-1399`. `LinkEvent::DirectUp`/`DirectFailed` carry `PunchCounts` and the probe fields, and there is a new `LinkEvent::DirectProbed`.
   - Count `direct_up`, `direct_down`, `direct_proposed` and `direct_accepted` under the peer scope: the count closure at `node.rs:957` becomes `sh.scope_of(link)`.
   - Split `direct_failed_rejected` into `_not_yet` / `_holding` / `_other`.
2. **M-5, mesh half:** `PacerTask` publishes `watch::Receiver<BudgetReading>` each observe tick (100 ms), with the fields §5 lists.
   - The host reads it through `MeshHandle::egress()`.
   - Budget transitions go on the M-2 feed as `EgressEvent::{BudgetEngaged, BudgetCut, BudgetLifted}`, counted `mesh_budget_engaged` / `mesh_budget_cut` / `mesh_budget_lifted`.
   - `LinkLayer::rtt_ms(link) -> Option<u32>` in `rns.rs` is read from the leviculum link's RTT. J2's F1 step polls it.
3. **Tier changes:** `MeshHandle::tier_changes() -> Vec<TierChange>` over `sh.life.ladder.changes()`, and each change is pushed on the feed. J1 deletes the only drain today.
4. **`mesh_media_dial_window_expired`:** counted at `node.rs:2437` before the silent re-try.
5. **The `CallGauges` adapter** (J2 defines the trait). `impl CallGauges for MeshCallGauges` in `src/mesh/budget.rs`:
   - `budget()` reads the `PacerTask` watch and maps `BudgetReading` to `CallBudget`, with `estimate_age_ms` = now − `at_ms`;
   - `rtt_ms(link)` reads `LinkLayer::rtt_ms`;
   - `queue_age_ms(link)` reads the link's oldest unproved Channel age.

   The `node.rs` call `call_wire.set_gauges(Arc::new(MeshCallGauges::new(..)))` belongs to J2m, where `CallWire` is opened.

**Tests:**

M-2:
- `direct_up_event_names_the_side_that_proposed_and_the_time_to_establish`
- `direct_failed_event_keeps_the_reject_reason_byte_and_the_next_retry`
- `direct_down_event_names_the_relayed_path_it_fell_back_to_and_how_long_it_was_up`
- `nat_probe_event_carries_the_class_and_evidence_and_never_an_address`
- `path_event_feed_full_drops_and_counts_never_blocks`

M-5:
- `pacer_publishes_a_budget_reading_each_observe_tick`
- `budget_cut_event_carries_backlog_and_rate`
- `the_link_layer_reports_the_leviculum_links_rtt`

Tier changes and dial window:
- `tier_changes_are_readable_from_the_mesh_handle_with_cause`
- `a_media_dial_past_its_window_is_counted_before_the_retry`

Gauges adapter:
- `the_call_gauges_adapter_maps_the_pacer_reading_and_its_age`
- `the_call_gauges_adapter_reads_rtt_and_queue_age_per_link`
- **`node_a_running_call_hears_the_pacer_budget_and_emits_target_bitrate`**: the **end-to-end** node witness. A mesh-harness call is pushed over the pacer's budget (`MemEgress::forced_age`), and it must see `CallEvent::TargetBitrate` and `alm_uplink_stall` / `alm_shed` through the real pacer → adapter → `CallWire` → core path. **It gates the roll** (J12), together with J2's unit witness.

**Tokens:**
- `mesh_path_events_dropped`
- `mesh_budget_engaged`, `mesh_budget_cut`, `mesh_budget_lifted`
- `direct_failed_rejected_not_yet`, `direct_failed_rejected_holding`, `direct_failed_rejected_other`
- `mesh_media_dial_window_expired`

**File ownership:**
- `src/mesh/{gauge,metrics,pace,budget}.rs`, `src/mesh/wire/direct.rs`, `src/mesh/node/lifecycle.rs`
- the event mapping and `rtt_ms` in `src/mesh/rns.rs`
- the `node.rs` arms at 957, 2379-2398 (except J2's one line at 2381), 2725, 3044 and 3233, plus the `set_gauges` call where `CallWire` is opened

**Follow-up for the call-stats agent (J2's finding, recorded by the lead 12-02):** `RoomTree::withholding_media()` has no reader, so own media is never withheld under drain. The tree decides to withhold, but nothing in `call/core.rs` or `wire/call.rs` acts on it. This is not fixed in J2 or J2m. It is filed as a follow-up owned by the call-stats agent, with the witness `a_draining_tree_withholds_own_media_and_counts_it` to come with the fix. This joins F1's risk below: with the budget now fed, drain can be entered in the field, and own media still flows during it.

Leave as found: `ladder_tick` reports `EdgeLoadSignals::default()` (`lifecycle.rs:172`), so edge-side load causes never fire. This is out of scope here; J2m records it in its report.

### J3. X-Wing comments state revision 11; X-Wing and chat-body known-answer cross-checks

**Dependencies:** none (vectors are in local verify checkouts: the X-Wing file at v23.10.0, `chat_body_v1.json` at v23.11.0, read with `git show`).

**Do:** comments only, the identifier `onion_xwing06_…` (`src/onion/packet.rs:3`, `:74` `CONSTRUCTION_ID`) is a wire name and does not change. Rewrite "draft-06" as "draft-connolly-cfrg-xwing-kem revision 11 (libcrux names the algorithm `XWingKemDraft06`; `06` in `onion_xwing06…` is the identifier's name)" at `src/onion/packet.rs:22`, `:77`, `:154`, `:214`, `:242`, `:296`, `:362`, `:1274`; `src/onion/hop_key.rs:4`; `src/rooms/mls/crypto_panic.rs:196`, `:358`. Leave `Cargo.toml:57-59` (it names the openmls fork's algorithm, and Q-CC-6 asks about the MLS-internal derive).

**Test:** copy `CIRISVerify …/ciris-crypto/tests/vectors/xwing/draft-connolly-cfrg-xwing-kem-11.json` (records `seed, sk, pk, eseed, ct, ss`) to `src/onion/vectors/` with its sha256 in the test; `xwing_libcrux_draft06_matches_the_revision_11_known_answers` (keygen from `seed` via `libcrux_kem::key_gen_derand(XWingKemDraft06, …)`, encapsulate derandomised with `eseed`, decapsulate; compare `pk`, `ct`, `ss`). If libcrux cannot encapsulate derandomised publicly, compare `pk` and decapsulation of `ct` to `ss` (say which in the commit). Verify's own xwing.rs:15 says the draft-06 crate's output bytes were compared with the draft-11 answers. **Tokens:** none.

**Chat body cross-check (CC 3.1.3.2; the chat seal stays as it is).** Vendor `git show v23.11.0:src/ciris-verify-core/tests/vectors/edition2/room/chat_body_v1.json` to `src/rooms/vectors/chat_body_v1.json` (the directory `src/rooms/vectors` already exists). Its first case, `edge_v47`, is edge v47.0.0's own answer, so edge's existing `the_chat_body_suite_has_this_known_answer` (`src/rooms/keys.rs`, ~line 2267 on s47/bulk-sender, built from `kat_text`) must agree with verify's independent generator byte for byte. Tests in `src/rooms/keys.rs`:
  - `the_vendored_chat_body_vectors_are_verifys_v23_11_0_file`: sha256 `9e40e084054fae8bc5f8adcfee26a32151329bfa75499db2443125daf12e53da`.
  - `edges_v47_chat_body_answer_is_verifys_edge_v47_case`: `chat_key_info` equals `key_info_hex`, the content key equals `content_key_hex`, `chat_aad` (`src/mesh/wire/rooms.rs:214`) equals `aad_hex`, and `seal_with_nonce` over `nonce_hex` and `plaintext_hex` equals `sealed_hex`, for the case `edge_v47`. Also check the case's inputs equal `kat_text`'s (room key 00..1f, kid 40..5f, nonce a0..ab, "hello").
  - `every_published_chat_body_case_seals_and_opens_with_edges_code`: the same for `group_and_identity_refs` and `large_epoch` (an epoch past 2^32), and each opens back to `plaintext_hex`.
  - `every_published_chat_body_refusal_does_not_open`: one assertion per refusal, by id, `other_family`, `other_epoch`, `other_minter`, `other_author`, `other_kid`, `other_room_key`, `tag_flipped` and `truncated`, plus an assertion that the file lists exactly these eight.

If any case disagrees, stop and report it to the lead. Do not change edge's seal to match, because chat bodies are already on the wire under edge's bytes.


### J4. Disclosure serving, late readers, presenter on apply

**Dependencies:** persist staging 0ca6844f for `apply_replicated_statement_from`, `disclosures_wanted_since` and `statement_for_peer`; 62.0.3 for `statement_for_peer_by_statement` (built) and `fetch_disclosures` (built); the by-statement read's key-record and bundle-voice cover (merged on persist's integration branch, not yet pushed); `put_disclosures` for a fetched set (Q-P-15 answered). No Kernel.

**Do:**
- `StorePort` gains `get_for_peer(&self, peer: &PeerRef, id: &StatementId) -> Result<Option<Statement>, PortError>` (default: `get`).
  - **Persist adapter:** `Engine::statement_for_peer_by_statement(&self, peer: &Key, statement_id: &[u8;32]) -> Result<Option<Vec<u8>>, DisclosureError>` (built in 62.0.3). It returns `None` unless `may_receive` is Yes, with `sd_claims` when the peer may read a set of at most 16 KiB. Each statement of a multi-signer row comes back by its own id.
  - **Every Want is served through it.** `src/mesh/driver.rs:555` `Action::Get` calls it (`peer` is in scope there).
  - **`None` is opaque.** An unknown id, a peer outside the audience and a row still waiting all look the same. Edge answers each identically: the existing not-held path, one token `mesh_get_not_served`, never a reason. `DisclosureError` maps to `PortError::Unavailable` (`mesh_get_unavailable`).
  - **Key records and bundle voices (merged on persist's integration branch 12-02):** the by-statement read now also covers key records (placed at the commons, served to any peer) and genesis and accord bundle voices. **There is no plain-`get` fallback**: every Want, key records included, goes through `statement_for_peer_by_statement`. Tests: `every_want_including_a_key_record_is_served_through_statement_for_peer_by_statement` and `a_genesis_bundle_voice_is_served_by_its_own_statement_id`.
- `apply` (`persist.rs:1045`) calls `apply_replicated_statement_from(statement, offered_row_id, &Key(from))` instead of `apply_replicated_statement` (the `_from` arg is currently ignored).
- Large-row routing (bulk Job R, `FeedItem.size`) must use the length of the bytes this peer will be sent; if the feed item's size is the bare length, compute lane at serve time from `get_for_peer`'s length (CC part_5:1056).
- **Disclosure sets over 16 KiB (Q-P-10 closed 12-02).** A set over `PRESENTED_SET_MAX = 16_384` B moves on the **bytes plane** (CC 2.6.1.10), **not** through `may_offer_blob`. Persist's door is `Engine::fetch_disclosures(peer, row)`: a member gets the set, and a stranger gets `Fetched::No`.
  - **Serving side:** a new bulk-session exchange. The row travels bare in the normal Deliver. A member that holds the row bare and wants its set sends `DisclosureFetch { row }` on the **bulk link only** (never on a shaped link: rows only there).
    - The holder calls `fetch_disclosures(&Key(peer), &row)`. On a set it answers with the bytes as `Frame::Blob` frames on plane 1, under the bulk session's existing bounds.
    - On `Fetched::No` it answers the same empty refusal for every case, so a stranger learns nothing.
    - With no bulk link, the fetch ends by name, `mesh_disclosure_fetch_no_bulk_link`, and the late-reader re-want retries later within its bound.
  - **Receiving side (Q-P-15 answered):** the requester calls `Engine::put_disclosures(&self, presenter: &Key, row: &RowId, set: &DisclosureSet) -> Result<KeepOutcome, DisclosureError>` with `presenter` = the peer that handed the set over.
    - The presenter must be in the row's audience. Persist checks the set against the row's commitment, and keeps nothing under a tombstone or a held withdrawal.
    - A refusal is counted `mesh_disclosure_set_refused` and never retried from the same presenter for that row. The late-reader bound still applies.
    - The persist-live test is unblocked.
  - The late-reader task (below) is what triggers a fetch: for an id that `disclosures_wanted_since` returns and whose set is over 16 KiB, it fetches instead of re-wanting.
  - **Tokens:** `mesh_disclosure_fetch_sent`, `mesh_disclosure_fetch_served`, `mesh_disclosure_fetch_refused`, `mesh_disclosure_fetch_no_bulk_link`.
  - **Tests:** `a_member_fetches_a_set_over_16_kib_on_the_bulk_link_and_persist_admits_it` (persist live, through `put_disclosures` with the holder as presenter), `a_fetched_set_from_a_presenter_outside_the_audience_is_refused_and_not_retried`, `a_fetched_set_under_a_tombstone_is_not_kept`, `a_stranger_fetching_a_set_gets_the_same_refusal_as_an_unknown_row`, `no_disclosure_fetch_is_sent_on_a_shaped_link`, `a_disclosure_fetch_without_a_bulk_link_ends_by_name`.
- Late reader: `StorePort::disclosures_wanted_since(cursor, limit) -> (Vec<RowId>, Option<[u8;32]>)`; a task in the replication layer pages it (limit 256) after each `StoreChanged` and on a slow tick (60 s), wants each id again from peers that hold it, at most 3 re-wants per id per 24 h (bounded retry; ids in a bounded LRU of 4096), cursor kept in memory (restart rescans from None).
- `purge_tombstoned` stays final and is remembered across sessions in the same bounded set (bulk Job R limit).

**Tests:** `get_for_peer_presents_the_set_to_a_reader_and_the_bare_statement_to_a_holder`, `an_unknown_id_a_non_audience_peer_and_a_waiting_row_are_answered_identically`, `each_signer_of_a_multi_signer_row_is_served_by_its_own_statement_id` (MemStore + persist live variant `persist_adapter_a_disclosure_set_reaches_a_reader_and_not_a_holder`), `apply_names_the_peer_as_presenter`, `a_late_reader_wants_a_row_again_once_its_disclosure_is_readable`, `a_late_reader_re_want_is_bounded_per_row`, `a_tombstoned_row_is_not_wanted_again_from_any_peer`, `a_row_whose_presented_set_crosses_64_kib_rides_the_bulk_session`. **Tokens:** `mesh_disclosure_presented`, `mesh_disclosure_bare`, `mesh_disclosure_rewant`, `mesh_disclosure_rewant_capped`, `mesh_row_purge_tombstoned_final`, `mesh_get_not_served`, `mesh_get_unavailable`, plus the four `mesh_disclosure_fetch_*` tokens above and `mesh_disclosure_set_refused`.

### J5. Blob receipt gates, custody receipts, in-row small files

**Dependencies:** persist staging 0ca6844f (`ask::blobs::{may_offer_blob, may_receive_blob, own_receipt}`, ask/blobs.rs:708/763/808; `produce::custody_ack`). Neither is called by edge today (grep on s47/bulk-sender: only `file_row_of`, persist/blobs.rs:341).

**Do:**
- **62.0.3 change at the re-pin:** `ask::blobs::cut_if_withdrawn(dir, row, node_key)` gains `node_key`, so the signer keeps their own file bytes. Edge's one call site (`src/store_port/persist/blobs.rs:714` in int) passes this node's key. Test: `a_withdrawn_files_signer_keeps_its_own_bytes`.
- `StorePort`: `may_offer_blob(peer, sha, link: LinkFacts, bytes_held) -> BlobVerdict`, `may_receive_blob(from, sha, link) -> BlobVerdict` (`go` | wait `own_receipt_pending`/`wait_row` | refusal `no_file_row`/`bytes_not_held`/`unsolicited_blob`/`sender_no_receipt`/`bytes_in_row`, the Kernel word verbatim), `own_blob_receipt(row, sha, state: Here|None) -> Draft`.
- Blob wire (`src/mesh/wire/blob.rs`): ask `may_offer_blob` before every offer/serve and `may_receive_blob` before every pull and again when the bytes arrive (CC: "asked before the pull and again when the bytes arrive"); a refusal ends the pull by name; a wait re-asks on `StoreChanged`. The link facts must be the real shaping of the link (bulk report: `link_facts` hard-coded `shaped: false` at 47.0.0 node.rs:2064; check it is real on the merge base).
- After bytes verify against the digest: draft `here`, sign it (node key at a clear scope via `Engine::sign_draft`; a private room's receipt is signed by the room key the node keeps, which edge does not hold: emit `BlobEvent::ReceiptToSign { row, sha, draft }` to the host), `put` it. On cut (`cut_if_withdrawn`, eviction) draft `none`.
- In-row files (≤ 16,384 B): the blob plan for such a row answers `bytes_in_row` without asking either gate; the host reads bytes from the row (persist `file_row` already carries `bytes`, bulk Job R).

**Tests:** `an_offer_waits_for_the_nodes_own_receipt`, `a_pull_from_a_sender_without_a_receipt_is_refused_and_nothing_is_held`, `an_unsolicited_blob_is_refused_by_name`, `a_received_blob_is_followed_by_a_signed_here_receipt`, `a_cut_blob_is_followed_by_a_none_receipt`, `a_file_of_16384_bytes_is_never_pulled_as_a_blob`, `a_file_of_16385_bytes_is_pulled_on_the_bulk_link`, persist live `persist_adapter_a_blob_moves_only_between_receipt_holders`. **Tokens:** `mesh_blob_gate_go`, `mesh_blob_gate_wait`, `mesh_blob_refused_<word>` for each Kernel word (closed list above), `mesh_blob_receipt_here_signed`, `mesh_blob_receipt_none_signed`, `mesh_blob_receipt_to_host`, `mesh_blob_bytes_in_row`.

### J6. Chunked files on the bulk link only

**Dependencies:** after J5. Persist staging 0ca6844f chunk doors (`src/engine/chunk_doors.rs:53-175`). **Confirmed by persist (Q-P-6):** `put_file_manifest(row, manifest, head: &SignedTreeHead)` takes 3 arguments and `file_head(row)` exists (CHUNKED_SIGS.md's two-argument form is stale).

**Do:**
- Sender of an own large file: `ask::chunks::plan_file(stream_id, bytes, DEFAULT_CHUNK_BYTES = 512 KiB, key)` (chunks.rs:419); the head signed with `Engine::sign_stream_sth` over the plan's leaves; `put_file_manifest` + `put_file_chunk` per chunk locally.
- Serve: manifest and head first (`file_manifest`, `file_head`), then chunks (`file_chunk`), each gated by `may_offer_file_blob(me, peer, stream_id, sha, link, bytes_held)`; receive gated by `may_receive_file_blob`; `put_file_chunk` outcomes: `NoManifest` = wait, `NotTheChunk`/`Withdrawn` = refused by name.
- Pull planning from `file_holdings(row).missing()`; per-chunk receipts via `own_file_blob_receipt` (J5's signing path).
- Plane: chunks and manifests are `Frame::Blob` on plane 1 only; the shaper already refuses blob frames on a shaped link (`Carriage::Never`, shaper.rs:236); a shaped-only end ends the pull `mesh_shape_file_too_large` (bulk Job O).
- Host read: `read_file(row, keys)` with `StreamKey { dek, epoch }` from the room-key store (private rooms; the file stream's DEK is a `key_grant:stream:v1` wrap, not MLS).

**Tests:** `a_chunked_file_moves_manifest_first_then_chunks_over_the_bulk_link`, `a_chunk_before_its_manifest_waits`, `a_chunk_that_is_not_the_manifests_is_refused_by_name`, `a_withdrawn_chunked_file_stops_serving_its_chunks`, `no_chunk_frame_is_offered_to_a_shaped_link`, `a_puller_resumes_from_its_missing_chunks_after_a_link_drop`, persist live `persist_adapter_a_2_mib_file_moves_in_chunks_between_two_offering_nodes`. **Tokens:** `mesh_chunk_manifest_held`, `mesh_chunk_held`, `mesh_chunk_wait_manifest`, `mesh_chunk_refused_not_the_chunk`, `mesh_chunk_refused_withdrawn`, `mesh_chunk_served`.

### J7. MLS core A: ids, stream DEK, Welcome wrap, leaf key and door (no wire)

**Dependencies:** none external (verify v23.10.0 on the base already ships `mls_group_id`, `mls_call_group_id`, `check_leaf_at_door`, `stream_dek`; checked: `stream-dek` is a ciris-crypto feature at v23.10.0 (51861af, Cargo.toml:74), and the X-Wing rev-11 and room vectors are there too). Feature `rooms-mls` stays off until J12.

**Do (src/rooms/mls/):**
- `ids.rs`: `pub enum GroupRef { Chat { room: String }, Call { room: String, call: CallId } }`, `fn group_id(&self) -> Result<[u8;32], RoomGroupError>` via verify. Replace `room_group_id` (`group.rs:980`). `RoomGroups` (`group.rs:2649`) and `RoomState` slots (`state.rs:20-34`, `mls/{room}/…`) key by the hex group id, not `room_id`; `join` step 5 (`group.rs` doc at `:1700-1709`) compares against `GroupRef::group_id`.
- `stream_key.rs`: `fn stream_dek(group: &RoomGroup, stream: StreamId) -> (epoch, StreamDek)` = `ciris_crypto::stream_dek::stream_dek(exporter_seed, &stream_label(stream), epoch)`, exporter read and epoch under one lock (as `stream_key_seed`, `group.rs:2160`). Add `stream-dek` to ciris-crypto's features in Cargo.toml:18. Import `STREAM_DEK_LABEL` from verify and delete edge's copy (`group.rs:125`).
- `welcome_wrap.rs` rewrite: `wrap_welcome(invitee: &XWingPublicKey, group_id: &[u8;32], joiner: &str, commit_row_id: &[u8;32], welcome: &[u8]) -> Vec<u8>` returning CDE([enc, ct]); `wrap_welcome_with_rng(…, rng)` for the known answers; `unwrap_welcome(sk, group_id, joiner, commit_row_id, message) -> Result<Zeroizing<Vec<u8>>, WelcomeError>`; a malformed `message` (not a 2-array, enc ≠ 1120) is `edition2_payload_invalid` when persist's door reads the row, and at the joiner it is simply unopened (verify's `open_mls_welcome` returns `MlsWelcomeUnopened` for a bad shape too, room.rs:1549-1560); an open failure is `mls_welcome_unopened`. Remove `FederationDirectoryEntry`, the ML-DSA signer/verifier and the directory lookup (`welcome_wrap.rs:49-216`).
  - **Verify pin.** Verify's own `mls_welcome_info`, `mls_welcome_parts`, `seal_mls_welcome_with_rng` and `open_mls_welcome` ship in verify v23.11.0 (tagged a51f237d). Persist 0ca6844f pins verify v23.10.0, so pinning edge alone to v23.11.0 would put two verify versions in the tree. So J7 builds the same functions over v23.10.0's `ciris_crypto::hpke::{seal_base_with_rng, open_base}` and `ciris_verify_core::cde`. J12 replaces edge's bodies with calls to verify's functions once persist and edge both pin 23.11.0, and the known-answer tests below stay unchanged across the switch.
  - **Vendoring.** Copy `mls_welcome_v1.json` to `src/rooms/mls/vectors/mls_welcome_v1.json` with `git show v23.11.0:src/ciris-verify-core/tests/vectors/edition2/room/mls_welcome_v1.json`, and have the test assert its sha256 is `4eaaf8ee6e3720c081323b1deedcbf369f1e1cf30b8811ba68e260ac482abad2`.
  - **eseed.** `eseed_hex` is 64 bytes: ML-KEM's `m` is the first 32 and the X25519 ephemeral secret the last 32 (`gen_mls_welcome_v1.py:35-40`). The seal test feeds them through a fixed RNG in the order `XWingPublicKey::encapsulate_with_rng` (ciris-crypto xwing.rs:229) draws them. Copy that order from verify's own test of `seal_mls_welcome_with_rng`. If the draw order differs from the generator's, the seal test fails. In that case do not weaken it: report to the lead.
- `leaf.rs`: the credential. `LeafPresentation(Vec<u8>)` = the presented vouch statement (COSE with exactly one disclosure in `sd_claims`), carried as RFC 9420 `basic` credential identity bytes: the presented vouch COSE_Sign1 with exactly one `sd_claims` disclosure (**Q-CC-4 answered**). **Leaf bound for the roll:** `MLS_MAX_LEAVES = 130` per group (chat or call). An Add past it is refused before any Commit is built: `RoomGroupError::TooManyLeaves`, token `mls_group_leaf_bound`. A received Commit or Welcome whose tree exceeds it is not applied (same token). Tests: `an_add_past_130_leaves_is_refused_by_name`, `a_commit_whose_tree_exceeds_130_leaves_is_not_applied`, `the_credential_identity_is_the_presented_vouch_with_one_disclosure`. `mint_room_key_material(presentation, leaf_signer)` takes the leaf signer (fresh Ed25519) and the presentation; nothing takes a node key id. `create`/`join`/`add_member` take the presentation. Reading the presentation (V-2/V-3 answered 12-02): edge calls verify v23.11.0's `edition2::verify_row_statement(bytes, keys: &dyn KeyDirectory) -> Verdict` (edition2/mod.rs:968; `Verdict::{Valid(Box<VerifiedRow>), Invalid(Invalid), Waiting { missing: Vec<MissingKey> }}` :308) over a key directory the host supplies through a seam: `pub trait LeafKeys: Send + Sync { fn directory(&self) -> Arc<dyn KeyDirectory>; fn withdrawn(&self, vouch_row: &RowId) -> bool; }` (the host builds it from verify's `KeyRecordDirectory` over the rows it holds). Three outcomes, never two: `Valid` → `check_leaf_at_door(row, LeafDoor { room, leaf_key, member, now_ms, withdrawn })`; `Invalid` → `mls_leaf_vouch_presentation_invalid`, merges nothing; **`Waiting` is its own outcome** → the handshake message is held (bounded, `MLS_LEAF_WAITING_MAX = 64` per group, oldest dropped and counted) and read again when the host reports a key row arriving; counted `mls_leaf_vouch_waiting`, never a refusal and never a merge. Before every merge of an Add (each new leaf), an Update and a Commit (the committer's leaf): `check_leaf_at_door(row, LeafDoor { room, leaf_key, member, now_ms, withdrawn })`, then recompute the group id from the vouch's room and compare. A refusal returns `RoomGroupError::LeafRefused(token)` and merges nothing.
- **DeriveKeyPair inside the tree (Q-CC-6 answered: it must be revision 11's, and the fork conforms only if the bytes are identical). File landed: Verify v23.12.0 `mls_xwing_derive_keypair_v1.json`, sha256 `b536f3a1c0014508…`.** The test `the_trees_xwing_derive_key_pair_matches_verifys_known_answer` is now unblocked. It is written in the commit that vendors that file (`git show v23.12.0:src/ciris-verify-core/tests/vectors/edition2/room/mls_xwing_derive_keypair_v1.json`), with a hash test `the_vendored_xwing_derive_vectors_are_verifys_v23_12_0_file`. It is added live, never `#[ignore]` (edge allows no ignored tests beyond the original five), in the same commit that vendors the file. It replays every case through the openmls fork's ciphersuite-0x004D `derive_key_pair` (the crypto provider's `HpkeCrypto` path) and compares (ikm → public key, private key) byte for byte. **Change nothing in the fork until it compares.** If it disagrees, report the first differing case to the lead, and do not patch the fork without a ruling: a derive change breaks every existing tree. J7 does not wait on this; the test is a follow-up commit listed under "Waiting on Verify".
- Leave the contest code for J8 (do not delete it here).

**Tests:** `a_chat_group_id_is_verifys_derivation_for_the_room`, `a_call_group_id_is_verifys_derivation_for_the_room_and_call` (answers from `private_room_v1.json`), `a_room_that_is_not_a_group_ref_has_no_group`, `two_calls_in_one_room_are_two_groups_with_their_own_state`, `the_stream_dek_matches_the_published_known_answers` (verify's `stream_dek_vectors.json`), `two_members_of_a_call_group_derive_one_dek_per_stream_and_epoch`, `the_dek_changes_with_the_epoch_and_the_stream`, Welcome known answers from the vendored `mls_welcome_v1.json`, one test per case and per refusal:
  - `the_vendored_welcome_vectors_are_verifys_v23_11_0_file`: the sha256 above.
  - `the_chat_group_welcome_info_is_the_published_bytes` and `the_call_group_long_welcome_info_is_the_published_bytes`: `info_hex`, byte for byte.
  - `the_chat_group_welcome_seals_to_the_published_message` and `the_call_group_long_welcome_seals_to_the_published_message`: joiner key from `joiner_seed_hex` (`XWingSecretKey::from_seed`, xwing.rs:81), public key equal to `joiner_pk_hex`, sealed under `eseed_hex` to exactly `message_hex`.
  - `the_chat_group_welcome_opens_to_the_published_body` and `the_call_group_long_welcome_opens_to_the_published_body`: `message_hex` opens to exactly `welcome_hex`.
  - One test per refusal, each failing to open with `mls_welcome_unopened` and opening nothing: `a_welcome_for_another_group_does_not_open` (`other_group`), `a_welcome_for_another_joiner_does_not_open` (`other_joiner`), `a_welcome_citing_another_commit_does_not_open` (`other_commit`), `a_welcome_under_another_joiners_key_does_not_open` (`other_key`), `a_welcome_with_a_flipped_ciphertext_does_not_open` (`ct_flipped`), `a_welcome_with_a_short_enc_does_not_open` (`enc_short`), `a_welcome_message_that_is_not_an_array_does_not_open` (`not_an_array`).
  - `every_published_welcome_refusal_is_tested_by_name`: the file lists exactly these seven ids, so a new refusal in a later vector file fails until it gets its own test.
  - `a_welcome_that_does_not_open_is_not_a_row_refusal`: no `PutOutcome::Refused` is ever made from it.
  - The other J7 tests: `a_node_key_is_never_a_leaf_credential`, and one door test per refusal in CC order: `an_add_without_a_vouch_is_leaf_vouch_absent`, `…_presentation_invalid`, `…_ended`, `…_other_room`, `…_other_leaf`, `…_not_by_member`, plus `a_vouch_for_the_room_covers_its_call_groups` and `a_vouch_before_its_valid_from_is_absent`. Rewrite `group_id_is_domain_separated_per_community` (`group.rs:3769`) and the eight `welcome_wrap.rs` tests (`:233-363`). **Tokens:** `mls_leaf_vouch_presentation_invalid`, `mls_leaf_vouch_absent`, `mls_leaf_vouch_ended`, `mls_leaf_vouch_other_room`, `mls_leaf_vouch_other_leaf`, `mls_leaf_vouch_not_by_member` (aggregate `mls_leaf_refused`), `mls_welcome_unopened`, `mls_welcome_payload_invalid`, `mls_group_not_of_room`, `mls_leaf_vouch_waiting`, `mls_leaf_waiting_dropped`. Extra tests: `a_presented_vouch_whose_signer_is_not_held_waits_and_merges_nothing`, `a_waiting_add_merges_once_the_signers_record_arrives`, `a_waiting_presentation_is_never_counted_as_a_refusal`, `the_waiting_hold_is_bounded_per_group`.

### J8. MLS core B: branches, not ranks

**Dependencies:** after J7. The Kernel readings (tagged at 0.6.12, f5d2c58; the tree check is `mls::members_for_commit`) reach edge only through persist's reads, which take edge's `Trees::Stated(&MlsState)` (Q-P-3): build against a port trait with an in-memory fake; J10 wires the real one.

**Do:**
- Delete `CommitClaim` ranking (`group.rs:556-640` `wins_over`), `apply_remote_commit_claimed`'s contest and rollback/re-propose (`:2307-2380`, `contest` `:2385`), `ClaimedApplyOutcome::Superseded`, and their tests (`:4492`, `:4688`, `:4851`, `:4898`, `:4947`, `:4988`, `:5013`). Keep the ordering invariant (merge → persist → emit; `persist_and_seal`) and the outbox (`unplaced_commits`/`mark_placed`, `:2045`, `:2075`).
- Commits are identified by their carrier row id. The group records, per applied Commit, `(row_id, epoch, prev_row_id)`; `RoomCommit` exposes `prev()` (the row id this node's state extends; `None` for the first) and `further_prev()` (sibling branch heads this node holds, from the fork table).
- `apply_remote_commit(commit_bytes, row_id, prev: Option<RowId>)`: applies only when `prev` equals this node's current head row id (or is `None` and the group has no Commit); a Commit whose `prev` is behind the head is a sibling: record it in a bounded fork table (≤ 8 heads per group), apply nothing; a `prev` this node has not applied is held (≤ `MAX_HELD_COMMITS`, keyed by `prev`).
- A port the runtime supplies (J10 backs it with 62.0.3's `mls_commit_head(room, MlsGroup, trees)` / `mls_branch_standing` / `mls_commit_delta`; each read takes the group as `MlsGroup::Chat` or `MlsGroup::Of(&id)`): `pub trait Standing { fn branch(&self, group: &GroupRef, commit: &RowId) -> StandingAnswer /* Stands | DoesNot | Waits(RowId) */; fn removal_pending(&self, group: &GroupRef, epoch_head: &RowId) -> bool; }` (Kernel `branch_standing`, `delta(..).removes`). `stream_dek` (J7) answers `None` and counts `mls_call_key_refused_not_standing` / `mls_call_key_refused_removal_pending` unless the current epoch's Commit stands and no removal is pending.
- Fork resolution (**Q-CC-5 answered**). The earliest-instant settling is gone; CC confirms it breaks 5.1.
  - (a) A member that kept the fork point's state and whose own leaf is in the deciding line **applies the deciding line** (it rolls back to the retained fork point, then applies the deciding Commits in `prev` order). Token `mls_fork_deciding_line_applied`.
  - (b) A member whose leaf is not in the deciding line marks the group `Stranded`. Any member on a standing branch then **removes the stale leaf and re-adds it** from an unspent or last-resort KeyPackage of that device, and sends the Welcome. J8 emits this as an output, and J11 runs it. Tokens `mls_group_stranded`, `mls_stale_leaf_readded`.
  - (c) There are **no external commits** at pre12. Edge never builds or accepts one; a received external commit is refused `mls_external_commit_refused`.
  - Retention: keep the fork point's state (the group snapshot at the last common Commit) until a deciding Commit stands. Bounded to one snapshot per open fork per group, at most `MLS_FORK_TABLE_MAX` (the existing fork table bound).
- `commit_leaves` (K-1 ruled for the roll: a Commit carries **no signed leaf set**). Edge's `CommitRow` answers `commit_leaves` from its own tree only: `Some(keys)` when this node applied that Commit (the device keys of every leaf's presentation in the resulting tree), `None` when it holds no tree for it. With `None` the kernel reads the Commit as not standing **here**; that is correct, not an error, and branch disagreement between nodes on two branches is the accepted cost. Counted `mls_commit_no_tree_here`.

**Tests:** `two_commits_on_one_predecessor_both_stand_until_one_names_both`, `no_instant_decides_a_fork` (two orders of claimed instants, same outcome), `arrival_order_does_not_decide_a_fork`, `a_commit_naming_a_head_not_applied_here_is_held_not_applied`, `the_next_own_commit_names_every_sibling_head_in_further_prev`, `no_call_key_from_a_branch_that_does_not_stand`, `no_call_key_while_a_removal_is_pending_at_the_epochs_head`, `a_stranded_member_asks_for_a_welcome_and_derives_no_key`, `a_member_whose_leaf_is_in_the_deciding_line_applies_it_from_the_fork_point`, `a_standing_member_removes_a_stale_leaf_and_readds_it_from_an_unspent_key_package`, `an_external_commit_is_refused`, `the_fork_point_snapshot_is_dropped_once_a_deciding_commit_stands`, `the_commit_reports_the_device_keys_its_tree_holds`, `a_commit_whose_tree_this_node_does_not_hold_states_no_leaves_and_does_not_stand_here`, `the_commit_row_carries_no_leaf_set`, `an_applied_commit_survives_a_restart_with_its_prev` (replaces `a_won_contest_survives_a_restart`). **Tokens:** `mls_commit_applied`, `mls_commit_sibling_recorded`, `mls_commit_held`, `mls_commit_fork_table_full`, `mls_call_key_refused_not_standing`, `mls_call_key_refused_removal_pending`, `mls_group_stranded`, `mls_commit_no_tree_here`, `mls_fork_deciding_line_applied`, `mls_stale_leaf_readded`, `mls_external_commit_refused`.

### J9. Calls on the call group's exporter

**Dependencies:** after J7 + J8. No persist (two in-process groups exchange bytes directly in tests).

**Do:**
- `MlsCallKeys` implementing `CallKeys` (`src/call/keys.rs:40-47`): a synchronous `RwLock<HashMap<(call group id, epoch), Zeroizing<[u8;32]>>>` of exporter seeds, two newest epochs per group, filled by the group on each standing epoch (the trait is sync; the group is behind a tokio mutex). `stream_dek(key, stream)` = `ciris_crypto::stream_dek::stream_dek(seed[(group, key.epoch)], &stream_label(stream), key.epoch)`; `KeyName.minter` is ignored (document it); `holds` = seed present.
- Binding `epoch` (CC part_5:490) = the call group's epoch; the core's roll (`core.rs:1580` `use_key`, `HostCmd::UseKey`) is driven by the group's epoch change, in the CC order (derive, mint key + binding, roll, swap, remove departed legs, send binding).
- `av_binding_publisher_not_member` and "a node dials only the room's MLS members" read the call group's vouched members (vouch `member`, not the leaf key).
- Keep `RoomsKeys` for tests and the kept-stream path only; production `CallWireConfig.keys` (`src/mesh/wire/call.rs:13-14`, `:247`) becomes `MlsCallKeys`.

**Tests:** `two_members_open_each_others_chunks_under_the_call_groups_dek`, `a_member_removed_at_the_next_epoch_cannot_open_its_chunks`, `the_binding_epoch_is_the_call_groups_epoch`, `a_binding_from_a_publisher_outside_the_call_group_is_refused`, `an_older_epoch_binding_is_accepted_while_both_epochs_are_held_and_no_removal_is_pending`, `no_epochs_key_is_used_to_seal_or_open_while_a_removal_is_pending_from_its_head` (K-3 strict: no fallback to the previous epoch's key), `a_call_key_is_not_held_on_a_branch_that_does_not_stand`. **Tokens:** `call_key_mls_seed_installed`, `call_key_mls_seed_evicted` (existing `call_key_not_held` stays the miss), `call_key_paused_removal_pending` (counted once per call per pause, at the moment `delta` first holds a removal; distinct from `call_key_not_held` so the pause is visible, never folded into a miss). **K-3 (ruled for the roll):** the kernel's strict reading ships. From the moment `delta(epoch head, current head)` holds a removal until a Commit stands at the new head, `MlsCallKeys` answers no key for that call: nothing is sealed or opened, no previous-epoch key is used, no grace window. J9 must not paper over the pause. (Kernel's allowance, under which the previous key stays valid for up to T, comes in the first cut after the roll, not now.)

### J10. MLS rows through the store port (blocked)

**Dependencies:** **can start now, on the 62.0.3 candidate** (PR #1288, head 63cb80bd; pre12, Kernel 0.6.12, Verify 23.12.0), which int is being re-pinned to. Earlier work against lane-mls 5b599b3a moves to it. **Staged inputs: CC has confirmed them to persist, and persist has merged them on its integration branch** as `CommitFacts.group: Option<&[u8;32]>` and `KeyPackageFacts.kem_xwing_pubkey: Option<&[u8]>`, which must be exactly `KEM_XWING_PUBKEY_LEN` = 1216 bytes or persist returns `InvalidArgument`. Both are in the candidate, so the seam that carried them at lane-mls 5b599b3a **becomes direct inputs now**, and the seam type is deleted in the same commit. The old seam: an edge-side `StagedFacts { group: [u8;32], kem_xwing_pubkey: Option<Box<[u8;1216]>> }` is carried on every Commit and KeyPackage draft request, and the adapter drops it until `CommitFacts.group` / `KeyPackageFacts.kem_xwing_pubkey` exist, then passes it through in one line each. At the next pin: edge **always passes `Some(group)`** on a Commit, and passes `kem_xwing_pubkey` as `Some(&key[..])` only in a public room. Edge checks the length before calling (`mls_key_package_welcome_key_length`), so an `InvalidArgument` from persist cannot come from edge. The check that `group` equals the MLS message's group id stays edge's. Test: `a_welcome_key_of_any_length_but_1216_is_refused_before_persist`. Tests that assert the staged members on the row (`persist_adapter_a_commit_states_its_group`, the public-room Welcome-key test) land with that switch, never as ignored tests. J12 moves the pin to the 62.0.3 tag. The staged members `group` / `kem_xwing_pubkey` arrive in 62.0.3. **Kernel 0.6.12** (tagged f5d2c58) through persist; lane-mls 5b599b3a is still on 0.6.11, so `members_for_commit` and `recipient()` arrive with persist's integration (`commit_head`, `branch_standing`, `members_at`, `delta`, `key_package_spent_by`, and the mls family placements: `mls:commit`/`mls:key_package` targeted room, `mls:welcome` addressed, `mls:leaf_vouch` in the room for one room and at `self` only when it covers several (placement tsv:133)), Q-P-1 to Q-P-4 are answered.

**Group member (Q-CC-9 answered, STAGED `group` bstr 32 on `mls:commit`; Kernel 0.6.12 (tagged) needs no API change for per-group gathering).**
- Edge **always states** `group` on every Commit draft. An absent `group` is read as the chat group.
- **Per-group reads (62.0.3, CHANGED):** `mls_commit_head(room, group: MlsGroup<'_>, trees)`.
  - `MlsGroup::Chat` covers Commits with no `group` and those stating `mls_group_id(room)`. `MlsGroup::Of(&[u8;32])` is a call group.
  - `mls_branch_standing` and `mls_commit_delta` are unchanged and read in the Commit's own group. `mls_key_package_spent_by` spans every group of the room.
  - **Persist gathers by group itself.** Persist has witnessed that a call group's first Commit does not fork the chat head, so edge's own per-group filter is **removed**. Edge calls `mls_commit_head` once per group it holds (`Chat`, plus `Of(id)` for each call group).
- Before a Commit is used (applied, ranked or counted toward standing), edge parses its MLS message and checks that `group` equals the message's group id. A mismatch is refused `edition2_payload_invalid:group` (token `mls_commit_group_mismatch`) and never applied.
- This check (that `group` equals the MLS message's group id) stays edge's, because it needs MLS parsing. It lives in J10's read path and in J11's apply path. It is a validity check on the Commit, not a filter: gathering is persist's.
- Tests: `persist_adapter_a_commit_states_its_group`, `a_commit_whose_group_differs_from_its_mls_group_id_is_refused_before_use`, `a_commit_with_no_group_is_read_as_the_chat_groups`, `persist_adapter_a_call_groups_first_commit_does_not_fork_the_chat_head`, `persist_adapter_key_package_spent_by_spans_every_group_of_the_room`.

**Do (producers per persist's Q-P-1/Q-P-2 answers, `ciris_persist::ask::produce::mls`, pure and unsigned):**
- `Pen { kid: <the signer's thumbprint>, iss: <the member's identity ref> }`.
- `key_package(&Pen, &KeyPackageFacts { room: MlsRoom { kind, group }, message, voice: RoomVoice, asserted_at_ms, kem_xwing_pubkey /*62.0.3: bstr 1216, public room only; Q-CC-8*/ }) -> Draft`. The joiner's KeyPackage is placed as its acceptance (Q-CC-10).
- `commit(&Pen, &CommitFacts { room, message, head /*room's roster head, also for call groups*/, prev: Option<RowId>, further_prev: &[Digest32], spends: &[RowId /*KeyPackage rows*/], voice, asserted_at_ms, group /*62.0.3: bstr 32, always stated*/ }) -> Draft`.
  - **`prev` and `further_prev` come from edge**: J8's fork table supplies them.
  - `cites` holds only the spent KeyPackages, never vouches. No leaf set (K-1).
- `welcome(&Pen, &WelcomeFacts { joiner, message /*CDE([enc, ct]) from J7*/, commit /*row id*/, asserted_at_ms }) -> Draft`. Persist places it: cohort_scope `self`, `sub` = joiner, no `for_key_id`. The message is sealed to the private room key record's `kem_xwing_pubkey`, or in a public room to the spent KeyPackage's staged `kem_xwing_pubkey`.
- `leaf_vouch(&Pen, &LeafVouchFacts { rooms: &[(leaf_key [u8;32], room_group)] /*1..=32 distinct*/, valid_from_ms, valid_until_ms /*≤ 30 d after valid_from*/, placement: SelfCollective | Room(MlsRoom), voice, asserted_at_ms }) -> BlindDraft`.
  - The entries are blind. Edge keeps the returned disclosures (sealed, in `SealedKv`), and a `LeafPresentation` is the signed statement plus exactly the one disclosure for that room (Q-CC-4).
  - Placement is `Room` for a one-room vouch and `SelfCollective` only for several rooms (placement tsv:133). A joiner's vouch is one entry, placed as its acceptance (Q-CC-10).
  - J11 renews at half term; the vouch's term is ≤ 30 d. Edge refuses to draft over 32 rooms or a term over 30 d before calling persist (`mls_vouch_out_of_bounds`).
- **Signing (Q-P-2):** sign `draft.sig_structure` with the **member's** signer the host installs (`MlsSigners::set(member, Arc<dyn HardwareSigner>)`), then `draft.assemble(sig)`, then put. **Never `Engine::sign_draft`**: it signs with the node key, and a node-signed Commit is admitted but never stands. Edge refuses a node-key signer before signing (`mls_signer_is_node_key`). For `BlindDraft`, the same with the blind draft's sig_structure.
- **Trees for persist's reads (Q-P-3 answered (c); matches Kernel 0.6.12's `members_for_commit`, which checks a Commit's tree against the vouches presented with it, not vouches the Commit names):** persist's MLS reads take `Trees::Stated(&MlsState { trees, vouches })` from edge. `vouches` must be **every** live `mls:leaf_vouch` edge holds for the group's room (a room only ever sees its own presentation of a multi-room vouch), never only those the Commit's leaves came from. Test: `persist_adapter_a_commit_stands_on_vouches_presented_with_the_tree_that_it_does_not_name`. The trees are built from J8's groups (each applied Commit's tree as device keys, plus the vouches edge holds). With `Trees::Unstated`, no Commit stands there. Edge always passes `Stated` for a group it holds and `Unstated` for one it does not (that is K-1's "states none"). New port verb `mls_state(group) -> MlsState`, supplied by J8's group store.
- **Serving KeyPackages:** on the serve path, beside the existing `may_receive` gate, edge calls `Engine::mls_key_package_servable(package, trees)` and does not serve a spent package (kernel: never serve a spent KeyPackage). Token `mls_key_package_not_servable`.
- **KeyPackage checks:** persist does not run them and builds no parser callback. CC ruled (12-02, recorded as a departure from the text) that edge runs both, the inner signature and the live vouch, **at use**, in J11.
- **Reads (names as in 62.0.3):**
  - `mls_commit_head(room, MlsGroup, trees)`, `mls_branch_standing(..)`, `mls_commit_delta(..)`, `mls_key_package_spent_by(..)`, `mls_key_package_servable(package, trees)`;
  - `unspent_key_packages(room, device)`, `welcomes_for(joiner)`, `commits_after(group, cursor)`;
  - `members_count -> MembersCount { vote, contested }`, which is only for the host's display. Edge reads no vote and does not wrap it.

  Implement J8's `Standing` over these.
- **Unstated trees (62.0.3 named limit):** a node with `Trees::Unstated` for a group spends no KeyPackage and may serve a used one. Edge therefore serves a room's KeyPackages only when it holds that room's chat-group state (`Stated`). Otherwise it does not answer KeyPackage Wants for that room, and counts `mls_key_package_not_served_unstated`. Test: `a_node_without_the_rooms_mls_state_serves_no_key_package`.

**Tests (persist live, `src/store_port/persist/live_mls.rs`):** `persist_adapter_a_key_package_row_round_trips_its_message`, `persist_adapter_a_commit_names_head_prev_and_spent_packages`, `persist_adapter_a_welcome_reaches_the_joiner_and_no_other_member` (needs persist's `AudienceRow::recipient()`, Q-P-11), `persist_adapter_a_row_stating_no_placement_is_refused_edition2_payload_invalid_cohort_scope`, `persist_adapter_two_commits_on_one_prev_are_a_fork_until_named`, `persist_adapter_a_spent_key_package_is_not_served`, `persist_adapter_a_commit_signed_by_a_node_key_is_admitted_but_never_stands` (persist's behaviour), `edge_refuses_to_sign_an_mls_draft_with_the_node_key`, `persist_adapter_a_commit_cites_only_the_spent_key_packages`, `persist_adapter_a_welcome_is_placed_at_self_for_the_joiner_with_no_for_key_id`, `persist_adapter_a_leaf_vouch_presents_exactly_one_rooms_disclosure`, `persist_adapter_a_vouch_over_32_rooms_or_30_days_is_not_drafted`, `persist_adapter_with_trees_unstated_no_commit_stands`, `persist_adapter_a_spent_key_package_is_not_servable`, **Tokens:** `mls_row_drafted`, `mls_row_put`, `mls_signer_is_node_key`, `mls_store_waits`, `mls_vouch_out_of_bounds`, `mls_key_package_not_servable`, `mls_key_package_welcome_key_length`, `mls_key_package_not_served_unstated`.

### J11. The MLS runtime (blocked)

**Dependencies:** J9, J10. CC questions all answered 12-02. The STAGED members (`kem_xwing_pubkey` on `mls:key_package`, `group` on `mls:commit`) join persist's producer facts in 62.0.3, and Verify's shape checks admit them. CC has confirmed them to persist, and persist has merged them on its integration branch (Q-P-9). J11 uses them directly from the next pin.

**Do:** `MlsWire` in `src/mesh/wire/mls.rs`, shaped like `RoomsWire` (`src/mesh/wire/rooms.rs:14-44`): opened in `Mesh::start` beside `RoomsWire::open` (`src/mesh/node.rs:953`) over the same `SealedKv` (`store_port/persist.rs:255-341`); host verbs on `MeshHandle`: `mls_accept_invitation(room) -> KeyPackageBytes`, `call_group_start(room, call)` (the caller makes the first Commit, `refs.head` = the room's roster head; a call group may exist with no chat group), `call_group_join(room, call)` (a joiner is added on request; any leaf may commit the Add), `call_group_leave`, `note_roster_head(room, head)`; tick-driven duties: vouch renewal at half term (fresh leaf key, Update), KP pool per (device, room): several unspent room-scope KeyPackages plus one last-resort (**Q-CC-7 answered**: a call Add spends a seated member's room-scope KeyPackage; the last-resort one is served while no other is unspent and is not spent by use, so a device keeps `MLS_KP_POOL_TARGET = 4` unspent and replenishes on each spend, token `mls_key_package_replenished`), removal coalescing (one Commit per group per 2 s window; defer one window to the roster head's proposer, then commit), Welcome to each added joiner, sealed per Q-CC-8 (private room: the room key record's `kem_xwing_pubkey`; public room: the staged `kem_xwing_pubkey` on the spent KeyPackage; a public-room KeyPackage without it cannot be added, token `mls_key_package_no_welcome_key`), run the KeyPackage door's two checks **at use** (CC ruling 12-02 for the roll, recorded as a departure from the text: the door does not refuse, and persist builds no parser callback; see the duties below), apply incoming Commits in `prev` order, open Welcomes (a Welcome is placed as `self` plus the joiner from 0.6.12, so it is served to the joiner's nodes and the committer's own; edge does not route it by hand), stranded rejoin request, outbox replay after restart. Wire the call: `CallWire::join` takes the call group; `MlsCallKeys` installed.

**KeyPackage checks at use (CC ruling 12-02).** Before a KeyPackage is put into an Add, edge runs both of the door's checks:
- (i) the KeyPackage's RFC 9420 inner signature verifies under its leaf key;
- (ii) a live `mls:leaf_vouch` by the same member names that leaf key for this room, at ciphersuite 0x004D (J7's leaf door through `verify_row_statement` and `check_leaf_at_door`; a `Waiting` vouch is not a pass, so the package is skipped for now and not marked failed).

The duties:
1. **A package that fails either check is never committed and never cited**, so it is never spent. It goes into a bounded per-device failed set (`MLS_FAILED_KP_MAX = 256` ids per group, oldest evicted, counted) and is never tried again.
   - Tokens: `mls_key_package_signature_invalid`, `mls_key_package_vouch_absent`, `mls_key_package_failed_at_use`.
   - Test: `a_key_package_failing_either_check_is_never_committed_or_cited`.
2. **Use the device's next unspent package, then its last-resort one.** The next unspent package is in persist's order, skipping failed ones. Token `mls_key_package_next_tried`.
   - Test: `a_failed_key_package_is_followed_by_the_devices_next_unspent_one_then_its_last_resort`.
3. **A failed package does not count as "an unspent KeyPackage of that device"** when deciding whether to serve the last-resort one: the serve gate (`mls_key_package_servable`, J10) is fed the device's unspent set less the failed set. Token `mls_key_package_last_resort_served_over_failed`.
   - Test: `a_device_whose_only_unspent_packages_failed_is_served_its_last_resort`.

If even the last-resort package fails, the Add is not made. It is counted `mls_add_no_usable_key_package`, and the joiner's device is asked to publish fresh packages through the host's event.
- Test: `an_add_with_no_usable_key_package_is_not_made_and_is_counted`.

**Tests (mesh-harness witnesses in `src/mesh/node/wire_witness_mls.rs`):** `node_a_call_between_two_members_runs_on_the_call_groups_keys`, `node_a_removal_rotates_the_call_within_one_coalescing_window`, `node_a_removal_pauses_call_media_until_a_commit_stands_at_the_new_head_and_counts_the_pause`, `node_no_media_crosses_during_the_removal_pause`, `node_three_removals_in_one_window_make_one_commit`, `node_the_proposer_of_the_roster_head_commits_first`, `node_a_fork_is_decided_by_the_next_commit_and_the_stranded_member_rejoins`, `node_a_restart_replays_an_unplaced_commit`, `node_a_vouch_is_renewed_at_half_term_by_an_update`, `node_a_last_resort_key_package_is_served_when_no_other_is_unspent`, `node_the_caller_makes_the_call_groups_first_commit_at_the_rooms_roster_head`, `node_any_leaf_adds_a_joiner_on_request`, `node_a_call_in_a_room_with_no_chat_group_runs`, `node_a_public_room_welcome_is_sealed_to_the_key_packages_xwing_key`, `node_the_removal_rule_rotates_a_call_group`, `node_a_stale_leaf_is_readded_by_a_standing_member_after_a_fork`, `node_a_spent_room_key_package_is_replenished`. **Tokens:** `mls_removal_coalesced`, `mls_commit_deferred_to_proposer`, `mls_vouch_renewed`, `mls_key_package_minted`, `mls_key_package_last_resort_served`, `mls_welcome_sent`, `mls_welcome_opened`, `mls_rejoin_requested`, `mls_outbox_replayed`, `call_media_paused_removal_pending`, `mls_key_package_replenished`, `mls_key_package_no_welcome_key`, `mls_key_package_signature_invalid`, `mls_key_package_vouch_absent`, `mls_key_package_failed_at_use`, `mls_key_package_next_tried`, `mls_key_package_last_resort_served_over_failed`, `mls_add_no_usable_key_package`, `call_media_resumed_commit_stands` (with the pause length in ms as the event's value; `leg_stats` (J2) gains `paused_ms`).

### J12. Release

**Dependencies:** all of the above, plus the persist 62.0.3 tag. That tag pins CC pre12, **Kernel 0.6.12** and **Verify v23.12.0** (f146f9d0, on Kernel 0.6.12). the maintainer holds the roll for 0.6.12.

**Do:** pin persist tag v62.0.3 (both Cargo.toml lines, :15 and :116) and the Verify tag persist 62.0.3 pins (three lines; one Verify in the tree, never a second); re-run J3's and J7's vendored-file hash tests at that Verify tag, and if a file moved, vendor the new bytes and replay them (never edit expected values by hand); check Kernel 0.6.12's third-device adds and counted evictions for any edge call site (expected none: edge reads seats only through persist); grep edge's source, token list and tests for `placement_unstated` and move any to `edition2_payload_invalid` / `cohort_scope` (none in s47/bulk-sender today); replace J7's Welcome bodies with calls to verify's `mls_welcome_info` / `seal_mls_welcome_with_rng` / `open_mls_welcome` (J7's and J3's known-answer tests must pass unchanged); add **M-1** `ciris_edge::version::build_info() -> BuildInfo { edge, git_sha, dirty, features, persist, verify, kernel, leviculum, profile }` from a new `build.rs` (reads `Cargo.lock` for the four pins with name, version and git rev, plus `CARGO_FEATURE_*`), with a `MeshHandle::build_info()` passthrough; test `build_info_names_the_locked_persist_verify_kernel_and_leviculum_and_every_enabled_feature` (spec §1 of FIELD_TELEMETRY.md); **roll gate: both F1 witnesses pass**, J2's `a_running_call_hears_the_budget_and_emits_target_bitrate` and J2m's end-to-end `node_a_running_call_hears_the_pacer_budget_and_emits_target_bitrate`; check `cargo tree -d` shows one kernel (0.6.12 = f5d2c58) and one of each verify crate; vendor CC pre12 `family_payloads_v2.cddl` and `family_placement.tsv` hash check into a test (`the_cc_manifests_are_pre12`, expected sha256 above); turn `rooms-mls` on in release builds and delete the "OFF by default" reason (`Cargo.toml:90-93`, `src/rooms/mls/mod.rs:1`); FEATURES.md rows for MLS/calls/chunked/receipts/disclosures; RELEASE_NOTES; evidence TSV regenerated for the version bump (memory: a Cargo.toml version bump MUST regenerate it); size check of mobile builds with openmls+libcrux linked (MLS_SCOPE §3 item 12). Version: a 47.x minor (the maintainer 12-01: every edge release stays minor until server and agent ship, even a wire break). The call key derivation and the binding's epoch change, so old and new call peers do not interoperate; RELEASE_NOTES says so. Gate: CI's `RUSTFLAGS=-D warnings` over all four feature sets before tagging.

### J13. PERSON_ROWS: fetch a person's rows by identity (contact add by V4 code or bare FED ID)

**Why:** CIRISServer#920 / #921 (server 0.6.0). Persist 62.0.3 adds `person_directory(identity)` (a read) and, on the serving side, `person_rows(identity, peer, limit, cursor)` (settled by persist 12-02; exact Rust types arrive with the 62.0.3 signatures).
- It returns the ids of that person's key record, live occurrences and owner bindings, already filtered to what `peer` may be sent by the same audience check the Want path uses.
- Results are ordered by row id. A continuation cursor comes back while more remain, and `None` when done.
- An answer carries at most 256 ids.
- All of these rows are placed at `federation` under pre12. Edge's part is the mesh fetch.

**One call per code (persist):**
- A **user code** makes one fetch, for the owner's identity. The owner's nodes come back through the owner bindings, including their key records and route rows.
- A **node code** makes one fetch, for the node key.
- Edge never fans out per node.

**Dependencies:**
- The **persist 62.0.3 signatures** for `person_rows` and `person_directory`. They are not at 0ca6844f, so the job does not start before they arrive.
- **J4**, which makes `StorePort::apply` pass the peer as presenter through `apply_replicated_statement_from`.
- No Kernel and no MLS dependency. Runs in wave 3.

**What exists (int tree 0954ff89):**
- `MeshHandle::on_request(kind, handler)` is at `src/mesh/node.rs:4379`. `MeshHandle::request(target, recipient_kid, kind, payload, timeout) -> (Status, Vec<u8>)` is at `:4426`; it dials, waits for keying, and closes a link it opened only for this request unless the link became attributed.
- `RequestHandler::handle(IncomingRequest) -> (Status, Vec<u8>)` is at `:258`. `IncomingRequest` carries `peer: Option<PeerRef>` (None for a stranger) and `sender_key_id` as the verifier returned it.
- The door's checks and limits are at `src/mesh/request.rs:13-20` and `:47-62`. The kinds in use are `JOIN_REQUEST_KIND = 2` (`node.rs:180`) and `BULK_STATEMENT_KIND = 0x4255_4c4b` (`src/mesh/bulk.rs:29`).
- **Payload cap:** request and response payloads are each limited to `MAX_OPAQUE_PAYLOAD = 8 KiB` (`src/mesh/frame.rs:36`, enforced at `:753/:779/:934/:963`).
- Replication wants by **statement id** with a serving class (`HaveEntry { id, class }` at `frame.rs:150-157`; `on_have` at `src/mesh/replicate.rs:2076`). A replication session runs **only on an attributed link** (`start_replication`, `node.rs:3427/3465/3622`).

**Wire (edge defines it as a new request kind):**
- `PERSON_ROWS_KIND: u32 = 0x5052_4f57` ("PROW"), defined in a new `src/mesh/person_rows.rs`.
- Request payload: `CDE([identity, cursor])`. `identity` is the identity-reference text. `cursor` is `null` on the first page, otherwise edge's **wire cursor** `[row_cursor, last_sid]`: `row_cursor` is persist's row cursor (a 32-byte row-id bstr, or `null` for the start), and `last_sid` is the **last statement id sent** from a lone oversize row (a 32-byte bstr), or `null`. The lead's `CDE([identity])` becomes this with a null cursor.
  - If the text is not an identity reference (`crate::store_port::peer_thumbprint`), or the payload has any other shape, the answer is `Refused("person_rows_malformed")`.
- Answer on `Status::Ok`: `CDE([entries, next])`.
  - `entries` is `[[id bstr 32, class uint], …]`, with no row bytes. `id` is a **statement id** (persist answered Q-P-8): one per held voice the peer may receive, so a counted row with several voices gives several entries. `class` is persist's `EngineFeedClass`, mapped to 0/1/2 by edge's existing `serving_class` (`src/store_port/persist.rs:971`).
  - `next` is the next wire cursor `[row_cursor, last_sid]`, or `null` when done.
- **Page size vs the 8 KiB payload:**
  - **62.0.3 page shape (candidate 63cb80bd):** `PersonPage { rows: Vec<PersonRow { row, statements, class: FeedClass }>, next, work: PersonWork { store_reads, candidates } }`, with `statements` in ascending order. The plan's `next_cursor` and `statement_ids` below are `next` and `statements`.
    - **Persist's `limit` counts statement ids** (Q-P-14 answered). Persist cuts on row boundaries itself, and it returns a lone row that exceeds the cap **alone**.
    - There is **no per-row bound**: a row carries one statement per signer, and counted rows (a quorum unseat, cosigned seat or membership rows) can carry many.
  - **Order (Q-P-14b answered):** a row's statement ids come back in **ascending statement-id order**, stable for the same held set. A cosigner admitted between calls is inserted in order.
  - **Fit:**
    - An entry is `[bstr 32, uint]`, 36 B in CDE.
    - The frame adds about 73 B: the outer array, the entries-array header, and `next` = `[bstr 32, bstr 32]`.
    - So 8,192 B holds at most **225 entries**.
    - Edge passes **`limit = PERSON_ROWS_PAGE = 192` ids**, which leaves 33 entries of margin.
  - **Ordinary page** (`last_sid` null, and persist's page is within 192 ids): send all its entries; `next = [page.next_cursor, null]`, or `null` when `next_cursor` is `None`.
  - **Lone oversize row** (persist returns exactly one row with more than 192 ids):
    - Edge sends the first 192 ids **greater than `last_sid`** (all of them when `last_sid` is null), in ascending order.
    - While ids greater than the last one sent remain, `next = [the same row_cursor, the last id sent]`, so the next request re-asks persist for the same row. Once none remain, `next = [page.next_cursor, null]`.
    - **Nothing is truncated.** A 500-signer row arrives whole over three answers (192 + 192 + 116).
    - Keying on the id, not on a position, removes the old from-zero fallback and the repeat case.
  - **A cosigner admitted mid-fetch.** If its id is above `last_sid`, the next answer includes it, sent once. If its id is **below** `last_sid`, this fetch has already passed its place and does not send it. It reaches the asker as an ordinary replication Have/Want of a row the asker now holds, so it is neither repeated nor lost, but it does not travel in this fetch. The test pins both cases. **Accepted by the lead (12-02): no re-scan below `last_sid`.** The fetch guarantees no repeats and no loss only together with ordinary replication. `PERSON_ROWS` alone does not carry such a cosigner, and the job's doc comment on the handler says so.
  - If a request carries a `last_sid` but persist's page is no longer a lone oversize row (the row was withdrawn or shrank under the cap), the handler sends that page's ids greater than `last_sid` for that row, and all ids of any later rows. Nothing is sent twice.
  - The limit edge passes is the same for every identity, so paging changes no store work.
  - The encoder is unit-tested against the frame cap at the page size.
- Other statuses:
  - **No `person_rows_unknown`** (removed per CC's 12-02 ruling, below): an unknown identity and an unreachable one get the same `Ok` empty answer.
  - `Busy` when the store answers `Unavailable` or a wait.

**Serving side (`PersonRowsHandler`, edge-provided; the server installs it with `on_request(PERSON_ROWS_KIND, …)`):**
- Adds the verb `StorePort::person_rows(identity: &str, peer: &PeerRef, limit: u32, cursor: Option<&RowId>) -> Result<PersonPage, PortError>`. The persist adapter maps it 1:1 onto 62.0.3's `Engine::person_rows(identity, peer, limit, cursor: Option<&RowId>) -> PersonPage { rows: Vec<PersonRow { row, statements /*ascending*/, class: FeedClass }>, next, work: PersonWork { store_reads, candidates } }`. The default answer is `Unavailable`.
- `peer` is the attributed peer. On a stranger link it is the requester's verified `sender_key_id`, never claimed bytes.
- The handler always passes `limit = PERSON_ROWS_PAGE` (192 statement ids) and persist's `row_cursor`, whatever is asked. It applies the `last_sid` rules above, then encodes and counts `mesh_person_rows_served`. A `last_sid` at or past the row's greatest id means the row is done, so the handler continues with `[page.next_cursor, null]`.
- **Reachability first (CC 5.4.6 ruling, 12-02, CIRISServer#921).** Adding by bare FED ID works only for B's **announced** nodes, whose owner-binding, occurrence and route are federation-placed and served by a seat. For an unannounced B there is no first contact without a V4 code, and no mailbox.
  - On the first page (`cursor` null), the handler asks persist whether, among the rows this `peer` may receive, there is a federation-placed owner-binding **and** a route for at least one of B's nodes (Q-P-12: `person_reachable(identity, peer) -> bool`, or the same answer from `person_directory`).
  - If not, it answers `Ok` with `entries = []` and `next = null`. That is byte for byte the answer for an identity the store has never seen.
  - **Persist fixes the timing in 62.0.3 (the maintainer's ruling on Q-P-12, 12-02):** `person_rows` does **constant work for a stranger** whether the identity is self-only or unknown, so the same answer comes from the same store work. Edge adds no delay of its own; there is no answer floor and no per-page cost. Never page a key record alone to a requester who cannot reach B.

**Asking side:**
- `MeshHandle::fetch_person(target, recipient_kid, identity) -> Result<PersonFetch, MeshError>` loops over pages:
  - request `[identity, cursor]`;
  - hand the page's entries to that peer's replication session as an offer;
  - continue with `next` until `next` is `null`.
- The offer is a new session input that runs the same path as `on_have`: has → may_receive → Want, lowest class first, under the session's `max_backlog` bound.
  - Each row arrives as an ordinary Deliver and enters persist's door through `apply` with the peer as presenter (J4).
  - Each Want is checked again on the way in, so the answer is never trusted as content.
  - A listed id the peer never serves is an ordinary timed-out want.
- **Safety cap on total answers:** `PERSON_ROWS_MAX_PAGES = 32` answers (pages and intra-row chunks together), which is at most 6,144 statement ids at 192 per answer.
  - CC sets no per-person bound, so the cap exists only to stop a runaway or looping server.
  - When the cap is hit with `next` still set, the fetch stops, counts `mesh_person_rows_page_cap`, and returns `PersonFetch { complete: false, .. }` with the last cursor, so the host can see it and resume.
  - Nothing is ever truncated silently.
- A cursor that repeats the one before it stops the fetch, counted `mesh_person_rows_cursor_stuck`.
- **Rate pacing:** every page is one request, and the door allows a key 3 requests per 60 s.
  - PERSON_ROWS has its **own budget lane** in the door (below), so pages never spend JOIN's or BULK's budget.
  - The asking side paces pages within that lane. On `Refused` with a `mesh_request_person_rows_*` token or `Busy` it waits out the window and asks again for the same cursor, counted `mesh_person_rows_paced`.
  - A large person fetches at 6 pages a minute (1,152 ids a minute).
- **Not reachable without a code.** A first page with no entries and `next = null` ends the fetch at once with `PersonFetch::NotReachableWithoutCode`, counted `mesh_person_not_reachable_without_code`.
  - This is decided from the answer alone, before any Want or session check. No further request, Want or wait follows, so the asker spends exactly one round whether B is self-only or does not exist.
  - A self-only B and a nonexistent identity are indistinguishable to the asker and to an observer of its traffic.
  - The host's only way forward is a V4 code (`dial_contact_code`).
- If no replication session runs to that peer yet (the link is keyed but not attributed), the page's entries are kept as owed for that destination for up to 60 s and offered when the session starts. Otherwise the fetch ends `PersonFetch::NoSession`, counted `mesh_person_rows_no_session`. The contact-code path (bulk Job S: `admit_dialled_hello` → Anchored) attributes the link first, so the host asks after that.
- The result is `enum PersonFetch { Fetched { pages, offered, already_held, complete, resume: Option<cursor> }, NotReachableWithoutCode, NoSession }`. The host learns that the rows have landed from `StoreChanged` and `person_directory(identity)`, not from edge.
- **After `Fetched`: the contact request (CC 5.4.6).** The host addresses the contact request to B. It carries A's occurrence and owner-binding **sealed inside**, and it is sent with the existing `MeshHandle::send_sealed(id, recipient = B's identity-key thumbprint, ttl_s, SealedScope::Stranger, bytes)` (`src/mesh/node.rs:4964`). It reaches B's announced node through the route rows just fetched.
  - B's acceptance comes back the same way (`SealedScope::Stranger`), carrying **B's addressed rows sealed** inside. The host opens them and admits them through persist, with the peer as presenter.
  - Edge adds no verb and never looks inside the envelope. It carries it and reports the outcome. The server host builds the seal (Q-E-2 answered).
  - There is no fallback to a mailbox or a held envelope for an unannounced B: the ruling says no mailbox, so `NotReachableWithoutCode` is terminal for that path.

**Its own budget lane in `RequestDoor` (lead decision Q-E-1, 12-02: contact lookups must never delay JOIN or the BULK agreement):**
- `RequestDoorConfig` gains `lanes: Vec<(u32 /*kind*/, LaneBudget)>`, with `LaneBudget { per_key_per_window: u32, per_link_per_window: u32, max_pending: usize }`. The default holds one lane, for `PERSON_ROWS_KIND`. A kind with no lane uses the shared budget exactly as today, so JOIN and BULK are unchanged.
- A lane has its own per-link and per-key charge maps (bounded by the same `max_tracked_links` / `max_tracked_keys`, so the door's worst-case memory doubles to 2 × 4,096 entries each), its own pending count, and its own one-pending-per-key rule.
  - A pending person lookup never refuses a JOIN or BULK request from the same key, and the reverse holds too.
  - Its pending entries do not count toward the shared `max_pending = 32`.
- Unchanged and shared across lanes: the window (`DEFAULT_WINDOW_MS = 60 s`), the duplicate-id check, the gate (a `Slow(mult)` divides the lane's own per-link allowance), the signature, and the pending TTL (30 s).
- The kind is read from the frame before the signature. A forger who claims `PERSON_ROWS_KIND` spends only the person lane, and the per-key charge still comes after the signature.
- Check order inside the door is unchanged, with each charge going to the request's lane: per-link, pending ceiling, duplicate id, gate, signature, per-key, one-pending-per-key.
- **Constants** (`src/mesh/request.rs`):
  - `PERSON_ROWS_PER_KEY_PER_WINDOW = 6`
  - `PERSON_ROWS_PER_LINK_PER_WINDOW = 12`
  - `PERSON_ROWS_MAX_PENDING = 8`
- **Tokens:**
  - `mesh_request_person_rows_rate_key`
  - `mesh_request_person_rows_rate_link`
  - `mesh_request_person_rows_pending_full`
  - `mesh_request_person_rows_key_pending`

  The shared tokens (`mesh_request_rate_key`, etc.) keep meaning the shared budget only.
- On the asker: `DEFAULT_ASK_MAX = 16` outstanding and `DEFAULT_ASK_TIMEOUT_MS = 30 s` are unchanged. J13 adds one rule: at most one fetch in flight per (target, identity), and a completed identity is not fetched again from the same target within 60 s (`mesh_person_rows_reask_suppressed`).
- **Lane tests** (`src/mesh/request.rs` unit tests):
  - `a_burst_of_person_lookups_leaves_a_bulk_request_admitted`: 20 PERSON_ROWS requests from one key and link in one window, then a `BULK_STATEMENT_KIND` request from the same key and link is `Deliver`.
  - `a_burst_of_person_lookups_leaves_a_join_request_admitted`
  - `a_pending_person_lookup_does_not_refuse_a_bulk_request_from_the_same_key`
  - `person_lookups_past_their_lane_are_refused_by_the_lanes_own_token`
  - `a_flood_of_join_requests_does_not_spend_the_person_rows_lane`
  - `person_rows_pending_does_not_count_toward_the_shared_ceiling`
  - `a_forged_person_rows_request_spends_only_the_person_lanes_link_budget`
  - `a_kind_without_a_lane_behaves_as_before` (the existing door tests pass unchanged)
- **Node witness:** `node_a_burst_of_person_fetches_leaves_the_bulk_agreement_answered_ok`.

**Tests (unit tests in `src/mesh/person_rows.rs`; node witnesses in `src/mesh/node/`):**
- `the_person_rows_request_is_the_cde_of_identity_and_cursor`
- `the_first_page_request_carries_a_null_cursor`
- `a_malformed_person_rows_request_is_refused_by_name`
- `a_page_of_192_entries_and_a_row_id_cursor_fits_the_opaque_payload_cap` (and 226 entries is the computed limit: 227 must fail the frame encoder)
- `entries_are_flattened_from_each_rows_statement_ids_with_its_class`
- `the_wire_cursor_is_the_row_cursor_and_the_last_statement_id_sent`
- `an_ordinary_page_passes_persists_cursor_with_a_null_last_sid`
- **`node_a_500_signer_row_arrives_whole_over_three_answers`**: 192 + 192 + 116 ids in ascending statement-id order. Each answer starts strictly after the previous answer's last id, persist is re-asked for the same row, and every statement id is Wanted exactly once.
- **`node_a_cosigner_admitted_mid_fetch_is_neither_skipped_nor_repeated`**, two cases:
  - an id inserted above `last_sid` arrives in the next answer, once;
  - an id inserted below `last_sid` is not in any later answer, and arrives by ordinary replication within the session's want timeout.

  In both cases no id is Wanted twice.
- `a_last_sid_at_the_rows_end_moves_to_the_next_row`
- `a_row_that_shrinks_under_the_cap_mid_fetch_sends_only_ids_after_last_sid`
- `the_handler_clamps_a_larger_asked_limit_to_the_page`
- `the_answer_carries_ids_and_classes_and_no_row_bytes`
- `node_a_person_fetch_pages_until_the_cursor_is_none`
- `node_a_person_fetch_stops_at_the_page_cap_by_name_and_returns_the_resume_cursor`
- `node_a_repeated_cursor_stops_the_fetch_by_name`
- `node_a_rate_refused_page_is_asked_again_with_the_same_cursor_after_the_window`
- `node_a_person_fetch_wants_the_answered_ids_and_the_rows_arrive_with_the_peer_as_presenter`
- `node_a_person_fetch_on_a_link_not_yet_attributed_is_offered_when_the_session_starts`
- `node_a_person_fetch_without_a_session_ends_by_name`
- `node_a_fetch_for_a_self_only_person_ends_not_reachable_without_code`
- `node_a_fetch_for_a_nonexistent_identity_ends_not_reachable_without_code`
- **`a_self_only_person_and_a_nonexistent_identity_cannot_be_told_apart`** (unit test, counting fake store): one handler serves both. The test asserts:
  - the same `PersonFetch` value;
  - byte-identical `Response` payloads;
  - the same token deltas;
  - **equal store read counts** for the two identities, so the handler itself adds no branch that costs more for one.
- **`node_a_self_only_person_and_a_nonexistent_identity_cannot_be_told_apart`** (persist-live witness against 62.0.3's `person_rows`): one serving node backed by persist. The test asserts:
  - the same outcome;
  - byte-identical answers;
  - the same frames each way (one request, one response, no Want);
  - the same token deltas on both nodes;
  - **equal `PersonRowsPage.work`** (`PersonWork { store_reads, candidates }`) for the two identities. This mirrors persist's own witness `person_rows_does_equal_work_for_unknown_and_self_only`.

  This pins the maintainer's ruling against the release.
- `not_reachable_without_code_is_decided_before_any_session_check`
- `node_after_a_fetch_a_sealed_contact_request_reaches_bs_announced_node_and_the_sealed_acceptance_returns`
- `node_an_id_the_answer_lists_but_the_peer_never_serves_times_out_as_an_ordinary_want`
- `node_the_same_identity_is_not_re_fetched_from_one_target_within_60_s`
- Persist live tests:
  - `persist_adapter_a_user_code_fetch_brings_the_owner_key_record_bindings_and_each_node_key_and_route`
  - `persist_adapter_a_node_code_fetch_brings_the_node_key_record`
  - `persist_adapter_a_stranger_is_sent_only_ids_the_want_path_would_let_it_have`

**Tokens:**
- `mesh_person_rows_served`
- `mesh_person_not_reachable_without_code`
- `mesh_person_rows_malformed`
- `mesh_person_rows_offered`
- `mesh_person_rows_page_cap`
- `mesh_person_rows_cursor_stuck`
- `mesh_person_rows_paced`
- `mesh_person_rows_no_session`
- `mesh_person_rows_reask_suppressed`
- the four `mesh_request_person_rows_*` lane tokens above

The door's shared `mesh_request_*` tokens are unchanged.

**File ownership:**
- `src/mesh/person_rows.rs` (new).
- `fetch_person` in `src/mesh/node.rs`.
- One offer input in `src/mesh/replicate.rs`. J4 also edits this file, so J13 starts after J4 merges.
- One `StorePort` verb in its own block.
- The lane in `src/mesh/request.rs` (`RequestDoorConfig`, `RequestDoor::on_request`) and its wiring at `src/mesh/node.rs:1025`. No other job edits request.rs.


### Waiting on Verify (tests that do not exist until their file lands)

These are never written as `#[ignore]`: edge allows no ignored tests beyond the original five. Each test is added live, in the same commit that vendors its file.

| Test | Waits on | Job that owns it |
|---|---|---|
| `the_trees_xwing_derive_key_pair_matches_verifys_known_answer` | **Landed in v23.12.0** (`mls_xwing_derive_keypair_v1.json`, b536f3a1…): unblocked, to be written by the J7 follow-up. Verify's X-Wing DeriveKeyPair (revision 11) known-answer file (CC Q-CC-6). Verify expects revision 11's derive to equal draft-06's, so the fork should compare unchanged. | J7 follow-up commit |
| ~~move from `private_room_rows_v2` to `v3`~~ | **Done**: v23.12.0 ships `private_room_rows_v3.json` (b0cc8742…). Edge replays neither file. | none |

---

## 3. Open questions (send as-is)

### To CC

- **Q-CC-1 (answered 12-02).** The `call` input is the 32-byte host CallId as bstr; a public-room `call_id` is its 64 lowercase hex digits. In J7 (`mls_call_group_id`) and J11.
- **Q-CC-2 (answered 12-02).** The part 8 items are closed as stale.
- **Q-CC-3 (answered 12-02).** A call uses the call group's epoch. The publisher is a leaf of the call group, and a call group may exist with no chat group. In J9 and J11.
- **Q-CC-4 (answered 12-02).** The credential is RFC 9420 basic; its identity is the presented vouch (COSE_Sign1 with exactly one `sd_claims` disclosure). About 130 leaves is the roll's limit: `MLS_MAX_LEAVES = 130`, token `mls_group_leaf_bound`. In J7.
- **Q-CC-5 (answered 12-02).** (a) A member whose leaf is in the deciding line applies that line. (b) Any standing-branch member removes the stale leaf, re-adds it from an unspent or last-resort KeyPackage, and sends the Welcome. (c) No external commit at pre12. CC confirms that earliest-instant settling breaks 5.1. In J8 and J11.
- **Q-CC-6 (answered 12-02).** The tree's DeriveKeyPair must be revision 11's, and the fork conforms only if its bytes are identical. Verify will mint a known answer; J7's test waits on that file, and nothing changes until it compares.
- **Q-CC-7 (answered 12-02).** A call Add spends a seated member's room-scope KeyPackage. The last-resort KeyPackage is served only while no other is unspent and is not spent by use. Any leaf may commit an Add; the caller makes the first Commit and a joiner is added on request. `refs.head` = the room's roster head, and the removal rule applies to call groups too. In J11.
- **Q-CC-8 (answered 12-02, STAGED).** A public-room Welcome is sealed to `kem_xwing_pubkey` (bstr 1216) on `mls:key_package`: the device's static X-Wing key, derived from its own seed. A private room keeps the room key record's key. In J10 and J11.
- **Q-CC-9 (answered 12-02, STAGED).** `group` (bstr 32) on `mls:commit` must equal the MLS group id, else `edition2_payload_invalid:group`. A missing `group` means the chat group; edge always states it. Kernel needs no change. In J10 and J11.
- **Q-CC-10 (answered 12-02).** A joiner's vouch is one entry, placed exactly as its acceptance and KeyPackage are. In J10.

- **Q-CC-11 (answered 12-02, CC ruling for the roll).** Edge runs the KeyPackage door's two checks at use (the inner signature under the leaf key, and a live vouch by the same member naming the leaf for the room at 0x004D). This is recorded as a departure from the text; the door does not refuse. Folded into J11's three at-use duties.

### To Persist

- **Q-P-1 (answered 12-02).** The producers are in `ciris_persist::ask::produce::mls` on branch `v62.0.3-lane-mls`: `key_package`, `commit`, `welcome`, `leaf_vouch` (returns a `BlindDraft`), all pure and unsigned. Folded into J10.
- **Q-P-2 (answered 12-02).** Sign `draft.sig_structure` with the member's signer, then `draft.assemble(sig)`. Never `Engine::sign_draft`: a node-signed Commit is admitted but never stands. Folded into J10.
- **Q-P-3 (answered 12-02, option (c)).** Persist's reads take `Trees::Stated(&MlsState { trees, vouches })` from edge; with `Unstated`, no Commit stands there. Edge's serve path calls `Engine::mls_key_package_servable(package, trees)` beside `may_receive`. Persist does not run the KeyPackage checks; edge runs them at use (Q-CC-11).
- **Q-P-4 (closed by Q-V-3).** Edge verifies the presented vouch with verify's `verify_row_statement` over the host's key directory. Persist only needs to supply the held key rows and withdrawals through the host seam, which its existing reads already cover.
- **Q-P-5 (answered 12-02).** 62.0.3 adds `statement_for_peer_by_statement(peer, statement_id)`, used in J4.
- **Q-P-6 (answered 12-02, one part open).** `put_file_manifest` takes 3 arguments (with `head: &SignedTreeHead`), and `file_head(row)` exists. A disclosure set over `PRESENTED_SET_MAX = 16_384` moves on the bytes plane. Whether it is offered through `may_offer_blob` is still open: Q-P-10.
- **Q-P-8 (answered 12-02; shape refined).** In 62.0.3, `person_rows` returns rows, each with its row id, statement ids (one per held voice the peer may receive) and `FeedClass`, plus `next_cursor` (a row id) and `work`. `limit` counts rows. Edge flattens to (statement id, class) entries, caps a page at 192 entries cut at row boundaries, and maps the class with `serving_class` (persist.rs:971). Folded into J13.
- **Q-P-14 (answered 12-02, with 14b).** There is no per-row bound. `limit` counts statement ids, persist cuts on row boundaries, and a lone oversize row comes back alone. A row's statement ids come back in ascending statement-id order, stable for the same held set, and a cosigner admitted between calls inserts in order. J13 keys its intra-row cursor on the last statement id sent.
- **Q-E-2 (answered 12-02, lead).** The server host builds the contact request's seal. Edge only carries it (`send_sealed`, `SealedScope::Stranger`) and never opens it. J13 adds no seal code.
- **Q-E-1 (answered 12-02, lead).** PERSON_ROWS gets its own per-kind budget lane in `RequestDoor`, folded into J13.
- **Q-P-9 (answered 12-02; merged on persist's integration branch).** CC confirmed both staged members to persist: `CommitFacts.group: Option<&[u8;32]>` and `KeyPackageFacts.kem_xwing_pubkey: Option<&[u8]>` (exactly 1216 bytes, else `InvalidArgument`). J10 passes them directly from the next pin. Still to come before persist's tag: persist gathering a room's Commits by `group`, and `person_rows`' new page shape (J13).
- **Q-P-10 (closed 12-02).** A disclosure set over 16 KiB does not go through `may_offer_blob`. The door is `Engine::fetch_disclosures(peer, row)`: a member gets the set, a stranger gets `Fetched::No`. Folded into J4.
- **Q-P-15 (answered 12-02).** `Engine::put_disclosures(presenter, row, set) -> Result<KeepOutcome, DisclosureError>`: the presenter must be in the row's audience; the set is checked against the row's commitment; nothing is kept under a tombstone or a held withdrawal. Folded into J4. The key-record and bundle-voice cover of `statement_for_peer_by_statement` is merged on persist's integration branch.
- **Q-P-11 (Welcome placement, Kernel 0.6.12).** *(Sent to persist 12-02 by the lead; awaiting answer.)* Kernel 0.6.12 places a row that states `self` and names one recipient as self plus that recipient, through `AudienceRow::recipient()` (audience.rs:413; default `None`, which keeps refusing `PlacementNotAllowed`). Edge has no `AudienceRow` impl: persist's decoded row type is the implementer, as with `FileRow` (kernel ADOPTING.md:108-112). Will 62.0.3 present `recipient()` as the row's `for_key_id`, else its `sub`, so that an `mls:welcome` reaches the joiner? Edge's J10 test depends on it.
- **Q-P-12 (answered 12-02: persist fixes in 62.0.3).** Per the maintainer's ruling, `person_rows` does constant work for a stranger whether the identity is self-only or unknown, inside 62.0.3. J13 pins it with an equal-store-work witness; edge adds no answer floor. The counter is the page's `work: PersonWork { store_reads, candidates }`, so no test hook is needed. For a peer that is not one of the person's own keys or nodes, persist never reads self-placed rows: candidates are the non-self rows plus rows addressed to the peer, by index. Persist suggested also keeping edge's 400 ms floor; the maintainer's ruling was to fix the work, not add delay, so edge has no floor.
- **Q-P-7 (answered 12-02; Kernel 0.6.12 tagged f5d2c58).** the maintainer holds the roll for Kernel 0.6.12. 62.0.3 pins CC pre12, Kernel 0.6.12 and Verify v23.12.0 (f146f9d0). Room elections and recall are out of the roll.

### To Kernel

- **Q-K-1 (answered 12-02, CC for the roll).** A Commit carries no signed leaf set. A node with no tree for a Commit states none, and the Commit does not stand there; branch disagreement is the accepted cost. Folded into J8 and J10.
- **Q-K-2 (answered 12-02).** kernel-v0.6.11 is tagged at 0b1ba7f. At the tag, `members_at` and `delta` are public (mls.rs:239, :264), along with `commit_head`, `branch_standing`, `commit_delta`, `key_package_spent` and `key_package_spent_by`. The remaining ask goes to persist (Q-P-7): pin it on staging. Kernel's 12-02 rules that J8/J11 must honour: a Commit naming an unheld row is no candidate; `Waits` only when no Commit stands; a spent KeyPackage is never served.
- **Q-K-4 (0.6.12 tokens: edge needs neither).** Answer to kernel's 0.6.12 question. `mls_welcome_unopened` is `concludes_nothing` at CC 5.4.4 (part_5:1097; refusal_tokens.tsv:266). Only the joiner holds the key, so the outcome is the joiner's own and the row stays Valid for every holder. Edge opens the Welcome itself (J7), so this is a local edge token emitted where `open_mls_welcome` fails, and there is nothing for the kernel to read. `acceptance_other_scope` is a build-manifest standing verdict (CC 3.1.2.1, part_3:151: the build grant's acceptance is not placed at `federation`). Edge reads no build-manifest standing (no `build_manifest` reader in src/), and it is not the MLS `membership:acceptance`. Kernel need not add either reading for edge.
- **Q-K-3 (answered 12-02, kernel strict reading ships).** The call key is refused from the moment `delta` holds a removal until a Commit stands at the new head. J9 and J11 show the pause by named tokens (`call_key_paused_removal_pending`, `call_media_paused_removal_pending`, `call_media_resumed_commit_stands`) and never use an older epoch's key during it.

### To Verify

- **Q-V-1 (answered: tagged).** v23.11.0 = a51f237d carries `stream_dek` (ciris-crypto stream_dek.rs:124), `mls_group_id` (room.rs:316), `mls_call_group_id` (:333) and `check_leaf_at_door` (leaf_vouch.rs:138). J7 tests these against the tag.
- **Q-V-2 (answered 12-02).** The Welcome functions ship in v23.11.0 and carry forward into v23.12.0 (the door is 23.11.0's, unchanged), which persist 62.0.3 pins and J12 pins to match. Edge reads a malformed `message` as unopened at the joiner, and persist's door refuses the row as `edition2_payload_invalid`.
- **Q-V-3 (answered 12-02).** `edition2::verify_row_statement` (v23.11.0 mod.rs:968) plus a host key-directory seam (`LeafKeys`, from verify's `KeyRecordDirectory`), with `Waiting` as its own outcome. Folded into J7. This also answers Q-P-4: edge verifies the presentation itself, and persist exposes nothing new for it.

---

## 4. Risks

**Wire**
- Persist 62.0.3 is a candidate (63cb80bd, CI running). Per-group gathering and `person_rows`' page shape are in it, so edge builds against the candidate. If the tag differs from the candidate, J12 re-checks the ADOPTION_62.md table and re-fits.
- Drain does not withhold own media (`RoomTree::withholding_media()` has no reader; a follow-up for the call-stats agent). Once F1 feeds the budget, a node can enter drain in the field and keep publishing its own streams, which deepens the backlog drain is meant to clear.
- PERSON_ROWS existence leak: indistinguishability rests on persist 62.0.3's constant-work stranger path (the maintainer's ruling). Edge adds no delay of its own. If a later persist regresses it, J13's persist-live witness (equal store work) fails the gate. Wall-clock jitter on a loaded seat is not pinned.
- F1 turns on behaviour that 47 has never run in the field. Once the budget reaches the call core, `TargetBitrate` events start, and the tree's G8 shed and uplink-stall verdicts start acting on real `backlog_ms`, `stall` and `queue_ms`. A wrong threshold now sheds layers or changes parents in live calls. The F1 witness proves that the signals arrive, not that the thresholds are right. The first field call after the roll should be read against the 45.3.1 baseline using J2 and J2m's new events.
- Calls are not compatible across the cut: the DEK source (publisher room key → call group exporter) and the binding's `epoch` meaning both change. Old and new call peers cannot open each other's chunks. It stays a 47.x minor (no shipped peer yet, per the maintainer 12-01), but it needs a roll in which every call participant moves together.
- Instant ranking removed (J8): the lift's convergent tie-break is gone, so an undecided fork leaves members on two keys; RULE.md's `W_KeyOnFork` allows a key on each branch. A fork splits the call into two audiences until the next Commit names both. Mitigation: every node names every sibling head it holds in `further_prev` on its next Commit, and the proposer-first convention lowers the fork rate.
- Removal pause (Q-K-3, ruled strict). Every removal pauses all media in the call from the moment `delta` holds the removal until a Commit stands at the new head: at least one coalescing window (T = 2 s) plus row propagation, and longer on a slow or forked path. This is accepted for the roll. It is made visible (pause and resume tokens, `leg_stats.paused_ms`), never hidden. A stranded or forked group can pause until its rejoin completes.
- Large MLS rows: a Welcome with a ratchet tree and ~5 KB credentials (Q-CC-4) passes 64 KiB at about 10 leaves. Rows over 64 KiB ride the bulk session (bulk Job R) only between an offering pair with a bulk link; toward a shaped-only peer such a row is refused `mesh_plane_refused_no_bulk_link`. Calls already need an unshaped link, so call members have one, but the Welcome row travels the row plane to the joiner's nodes. The 1 MiB statement cap bounds a call group near 130 leaves. CC made that the roll's bound: `MLS_MAX_LEAVES = 130`, refused by name (`mls_group_leaf_bound`).
- MLS rows need the member's device key to sign. On a server node the member is an agent; on a phone it is the roster key in the keyring. A host that installs no member signer gets no MLS (named, `mls_signer_is_node_key` or a missing-signer wait), never a node-key row.
- KeyPackage checks at use (Q-CC-11, a departure from the text for the roll): a bad package is admitted and can be served, and only edge's at-use checks keep it out of a tree. The cost is one skipped package per bad package, plus a device that may need to publish fresh packages if all of its packages fail. The failed set is bounded (256 per group) and lost on restart, which costs one re-check per package.
- X-Wing revision: J3's KAT proves libcrux `XWingKemDraft06` equals revision 11 for keygen/encaps/decaps. It does not cover the MLS-internal `DeriveKeyPair`. CC ruled (Q-CC-6) that it must be revision 11's, and the fork conforms only if the bytes are identical. Verify's known answer has landed (v23.12.0); until edge's test compares against it, edge's conformance there is unproven. If it disagrees, every tree built before a fix breaks at the fix. The test is listed under "Waiting on Verify" and lands with the file.
- Welcome known answers: the seal half of J7's vector tests depends on ciris-crypto drawing the 64-byte `eseed` in the generator's order (ML-KEM `m`, then the X25519 ephemeral). The open half and all seven refusals do not depend on it. If only the seal half fails, that is a fact to report, not a reason to loosen the test.
- PERSON_ROWS has its own door lane, so it cannot delay JOIN or BULK. The cost is a second set of bounded charge maps (memory doubles to 2 × 4,096 entries for keys and for links). A peer paging a very large person is limited to 6 pages a minute per key. Without the named page cap, a server whose cursor never ends would hold a fetch open; `PERSON_ROWS_MAX_PAGES` and the stuck-cursor check close that.
- PERSON_ROWS on a first contact: rows travel only over a replication session, which runs only on an attributed link. A fetch on a link that never attributes ends `mesh_person_rows_no_session` rather than carrying rows outside replication.
- Staging API drift: J4-J6 build on 0ca6844f; one signature already differs from the persist note (`put_file_manifest`). Expect a re-fit at the tag (J12).

**Concurrency**
- `CallKeys` is synchronous; the group lives behind a tokio mutex. J9's seed cache must be filled at the epoch change, under the same lock that advances the epoch, or a chunk can be sealed under a seed the receiver's cache does not yet hold (counted `call_key_not_held`, a wait, so not a refusal, but visible as media loss).
- The CC's roll order (part_5:482-503: derive, mint, roll, swap, remove legs, send binding, under one lock) now spans the MLS group lock and the call core's lock. Take the group's epoch and seed first, then hand one `UseKey` to the core; never hold the group mutex across the core's await.
- Two actors commit in one process: the coalescing tick and the host's Add. One `RoomGroup` mutex already serialises them per group; the deferral to the proposer must not hold it across the 2 s wait.
- Fork table and held commits are bounded (8 each). An adversarial member can fill the fork table by committing on old predecessors; past the bound a sibling is dropped and counted (`mls_commit_fork_table_full`), and standing comes from the Kernel, so a dropped sibling does not change the verdict, only this node's `further_prev`.
- Late-reader re-want (J4) runs against the same replication sessions as normal wants; it needs its own budget or a large backlog of newly readable rows can starve live replication.

**Memory**
- Group state: the lift snapshots the whole openmls `MemoryStorage` per epoch and retains 4 epochs (`DEFAULT_RETAINED_EPOCHS`, `group.rs:173`). Each leaf costs about 2.4 KB of X-Wing keys plus about 5 KB of credential. A 50-leaf call group is about 400 KB per snapshot, 1.6 MB retained, and at one Commit per 2 s under churn that is about 200 KB/s written to the sealed KV. With J8 removing rollback, retention can drop to 2 epochs (the binding accepts one older epoch, part_5:503).
- One group per call: a node in many calls holds a group each. Evict a call group's state when the call ends (`RoomGroups::evict`, `group.rs:2844`) and forget its slots.
- KeyPackage pool: each KeyPackage keeps its private material (`pending_join`, `state.rs`) until spent. Bound the pool per (device, room) to 2 ordinary + 1 last-resort and expire unspent ordinary ones with their vouch.
- Build memory: turning `rooms-mls` on puts openmls and libcrux in every build; the host's OOM history argues for at most 3 heavy cargo jobs at once.
