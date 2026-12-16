# Conditions and rulings, 2026-12-16 (read this first)

**Edge must not switch MLS rooms on before persist reports a vouch whose signing key was ended to the committer**
(`mls_vouch_ends`, `mls_vouch_ends_draft`). Until then a removed device keeps its leaf until its vouch's term runs out.

**CC's final rules for a vouch's early end**
1. Only the key that SIGNED a vouch withdraws it. No other device of the person can. The withdrawal is also the ask.
   A lost device's vouch ends with the removal of its key, and its leaf with the next Commit.
2. A withdrawal is answered when a Commit that STANDS on the branch the committer extends has it in its PAST, cited
   directly or not. A Commit that lost, or stands on another branch, answers nothing: the withdrawal is owed again.
3. Where a removal is undone, the device comes back with a NEW vouch. The old one isn't revived.

**Where edge depends on the wide or narrow reading of rule 1** (persist's 63.1 branch lists the wide one, with `vouch_signer`):
- `store_port/persist/mls.rs`, `mls_uncited_withdrawals_impl`: takes persist's `signer` as the device. Under the wide list it
  must keep only rows where `signer == vouch_signer`, or persist must not list the others.
- `store_port/persist/mls.rs`, the stopgap for a withdrawn vouch that isn't held: already matches the vouch's own signer.
- `mesh/wire/mls_ends.rs`, `plan_asks` and `note_asked`: treat every listed withdrawal as an ask by the device it names.
  Right under the narrow rule, wrong under the wide one.
- Tests: the negative tests named in the commit for these rules.

**For Server's host-work list:** `mls_ask_again(room)` (the host asks for this device to be added again) and
`MlsOut::AskPlaced` (the ask is placed and waits for a committer).

# The full W5 report (`a9fb0b40`)

- **Committer:** before every Commit, edge asks the store which vouches are at their end for it. It removes exactly those
  leaves, device by device, and names the withdrawals it follows. This covers removals, joins, re-adds and renewals; with
  none of those due, it makes a Commit just for the ended leaves. `note_roster`'s `removed` list is not used for this.
- **Who commits:** the proposer of the roster head first, each later member one more window later.
- **Asking device:** a fresh vouch, a fresh KeyPackage, then the withdrawal of its earlier vouch. The next committer replaces
  its leaf in one Commit. With no fresh package it removes the leaf and adds the device once a package arrives. A restart
  midway resumes the ask.
- **Receiver:** refuses a Commit that keeps a leaf whose term is over.
- **Host API:** `mls_ask_again(room)`, `MlsOut::AskPlaced`.
- **Cost:** two more store reads per room on each full round.
- **One existing test's setup changed:** `a_lapsed_leaf_that_renews_its_leaf_is_accepted`. Its clock jump also lapsed Bob's
  vouch, so the new rule refused the Commit. Bob now has a longer term; the assertions are unchanged.

Persist must change (c99cf889, `src/ask/mls.rs`):
1. `vouch_ends_over` (line 1051) must report a vouch whose signing key was ended.
2. Line 750 answers "not held" for a withdrawn vouch. It should say withdrawn and give the withdrawal's row id.
3. `uncited` (around line 1180) compares the signing device with the vouch's author, a person, so a second device's ask is
   never listed. Under rule 1 it must compare with the key that signed the vouch.
4. `uncited` counts an ask as answered by ANY held Commit of the room that names it. That is looser than CC, see below.
Kernel: `mls::welcome_counts` blocks welcoming a second device (0.7.4).

**The text behind point 4** (CC rc24 at `c36b42a3`, part 5, line 109, "A reader's start"):

> An ask is answered where a row the reader signed has it in its causal past. It is answered too where a Commit naming a
> KeyPackage row of the reader has it in its past. That Commit is one that stands for the reader by the reading that uses no
> start, or one in the cited Commit's past.

So the text asks for a Commit that stands, or is in the past of the one the reader starts from. Persist asks only whether a
held Commit names the row, whether or not it stands, and reads only the direct cite. This is the READER's side; rule 2 above
now gives the committer's side.

Spec points, as settled by the lead:
- After a removal-only Commit the device doesn't ask again; committers remember it. Accepted.
- A Welcome's `sub` is the member. CC ruled; committed as `92c95624`.
- Where the line moved on by rows alone, edge tells the host and doesn't ask by itself, because any member can make up those
  rows. Accepted.

**Public text:** the private point is worded neutrally in the commit message and in that ignored test's comment. The code and
some test names still speak of a device whose key was ended, so read them before anything is pushed.

## Update, later on 2026-12-16

- The Welcome `sub` correction is committed (the member, never the device). CC still asks to hear before anything that changes `info` ships.
- The first two-device cases are committed as test code; the table is `kernel_device_cases.md`. Next: lost-device cases, then E1 to E3.

# State on 2026-12-16 (read this first; the rest below is 2026-12-15)

**Blocked:** Welcome to a further device (Kernel 0.7.4 `mls::welcome_counts`); a vouch whose signing key ended, a withdrawn
vouch's row id, and withdrawals by a further device (persist 63.1.0, `src/ask/mls.rs`).

- Commits on `mls/47.5`, none pushed: `604a7d91` persist pin, `fa1955c8` W2, `a9fb0b40` W5.
- **W5 is paused but not WIP.** It was finished and committed on `mls/47.5` before the pause message arrived, so there is no
  WIP branch or patch. No test fails: 539 passed, 3 ignored. The ignored ones wait on the two items above.
  Scope and checks are in the W5 report. After the test run only comments and one ignore reason changed.
- On hold with W5: fixes A and B (a signer with no occurrence held yet; pool packages that speak for no party), and adding
  a seated member's further devices with no roster change. Edge today adds a member once, by its first package.
- Not run on any of the commits: `cargo doc`, Android, the Python lane.
- Question with CC: "has signed no Commit of that group" for a joiner. If that means the member, a further device of someone
  who has committed could not start from its own Welcome.

# MLS 47.5 status (mls/47.5, worktree ~/edge-wt-mls)

Written 2026-12-15 at spin-down.

## Last commit and tree
- Last commit: `e1526155` feat(mls): edge's own leaf door, and the member's and joiner's checks (W1, W3, W4).
- Before it: `6e7c14d8` (W11, J12), `15d6bb53` (W0). Base 372c6ed5 (origin/next/47.5).
- The tree is clean: nothing uncommitted. Nothing pushed.
- Gate on e1526155:
  - `cargo fmt --check` passes.
  - Clippy `-D warnings --all-targets` is clean on the default, `transport-reticulum`, and three-features-plus-`rooms-mls` lanes.
  - `cargo doc` with `-D warnings` is clean with and without `rooms-mls`.
  - MLS lane tests (`rooms::mls`, `mesh::wire::mls`, `mesh::node::wire_witness_mls`, `store_port::persist::live_mls`, `store_port::mem`): 283 passed, 0 failed.
  - `token_list` and `log_citations` checks pass.
- W1, W3 and W4 are one commit because they share the door seam and the apply path.
- Scratch files (helper scripts, drafts) are in `<scratch>/mls-core/`. The helpers are `cg.sh` (cargo through grace) and `gate.sh`.

## Done
- **W0**: the CI MLS test lane, the CI doc lane, Android and iOS builds with `rooms-mls`, the Kernel fixture renamed for 0.7.0, the CC formal cases vendored and mapped in `src/rooms/mls/cc_formal.rs`, stale docs fixed, and the timing race in the admissions witness fixed.
- **W11**: `welcome_wrap.rs` now calls Verify v24.1's Welcome functions.
- **W1**:
  - New store read `StorePort::mls_door_read` (persist adapter in `src/store_port/persist/mls.rs`).
  - `StoreDoor` in `src/rooms/mls/store_door.rs`, plus `LeafDoorPort::prime` and the round re-pass in `MlsWire::run`.
  - `DoorGroup` carries the group's suite and the classical stop.
  - Verify's 30 `leaf_door` vectors pass through edge's door.
- **W3**: `CommitRowFacts` checks the row's signer against the committer's leaf and that each Add is a KeyPackage the row cites; the row's suite is compared with the group's.
- **W4**: Welcomes are judged by persist's `mls_welcome_counts`; edge's own KeyPackage reading is deleted.

## W3 and W4 witnesses (the part of the report that was cut off)
- W3 (`src/mesh/wire/mls_tests.rs`), each with no state change at the reader:
  - `wire_a_commit_carried_in_another_members_row_does_not_stand`: refused `leaf_vouch_not_by_member`; the same message in its signer's own row applies.
  - `wire_an_add_of_an_uncited_key_package_does_not_stand`: counted `mls_commit_add_not_cited`; the same message in a row that cites the package applies.
  - `wire_a_message_for_gen_1_in_a_gen_0_row_does_not_stand`: counted `mls_commit_group_mismatch`.
  - `wire_a_0x004d_message_in_a_row_stating_61517_does_not_stand`: counted `mls_commit_suite_mismatch`.
- W4:
  - `wire_a_welcome_whose_commit_cites_not_the_joiners_package_is_refused`: now `mls_welcome_does_not_count`.
  - `wire_a_welcome_to_a_joiner_not_seated_at_the_cited_head_does_not_count`: uses a new `World::unseat` plant in the test store.
  - `wire_a_welcome_into_a_tree_carrying_a_removed_members_leaf_does_not_count`: renamed from `..._gives_no_start`; the store's `welcome_counts` now refuses it first.
  - `wire_a_welcome_into_a_tree_with_a_leaf_withdrawn_in_its_past_is_refused`: the door reads the vouch as `leaf_vouch_ended` at the cited Commit.
  - `wire_a_commit_naming_an_unheld_withdrawal_waits_until_it_is_held`: now counts `mls_commit_waits_cited`. All cited rows are now read before apply; this assertion was not loosened, and the behaviour is the same.

## Persist read found missing (for 63.2.0)
- **Where**: persist 63.0 `src/ask/mls.rs:749` (`read_presented`).
- **What breaks**: a vouch row whose withdrawal has been admitted loads as `Loaded::Absent`. `mls_leaf_vouches`, `mls_vouch_ends` and `mls_vouch_ends_draft` then answer "the vouch row is not held" at every anchor, including Commits from before the withdrawal.
- **Needed**: read a withdrawn vouch at an anchor, so a Commit with the withdrawal in its past reads `Withdrawn` and an earlier Commit reads no end.
- **Edge's stopgap**: "now" reads a held withdrawal by the vouch's own signer as an end; at a Commit it stays a wait.
- **Witness**: `store_door_a_withdrawal_ends_the_vouch_now_and_never_reads_as_in_force_after_it`.

## Next items, in order
1. **Persist bump**: its own commit, "build(persist): pin v63.2 at 01d27bc6".
   - Pin rev 01d27bc6 on both the dependency and dev-dependency lines.
   - Add `onion_relay_opt_out: false` to the three `BindTransport` literals (`live_call.rs:1283`, `live_tests.rs:572` and `:1199`).
   - Grep the persist call sites for swallowed refusals.
   - Gate `store_port::persist`, the `live_*` suites and the MLS lane. Report any witness that flips; do not loosen it.
   - Tell the lead the commit hash; the wiring branch will cherry-pick it.
2. **W2** (voice heads, on 63.2):
   - Always name the voice head (`mls_signer_voice`) on a person's rows.
   - The sender check uses `Engine::mls_row_voice`.
   - Move the W3 committer check from "row signer's identity" to the party the signer speaks for.
   - Owed witness: the agent key (`cc_formal`).
3. **W5**, end-of-vouch lifecycle. Nothing started.
   - Committer side: read `mls_uncited_withdrawals` (and `mls_vouch_ends_draft` for leaves whose vouch ended); a new duty runs before joins and renewals and removes those leaves in one Commit with `follows` set; carry `follows` in the intent so it survives replay (`place_commit` currently has `follows: Vec::new()`).
   - Device side: to ask to be added again, place a fresh vouch, then a fresh KeyPackage, then the withdrawal (persist's `mls_leaf_vouch_withdrawal`).
   - The fork agent's duty (4) lands here: a failed Welcome staging spends the KeyPackage, so the device must ask again with a fresh one.
4. **W6 and W7** (CIRISEdge#1148; trace in `handover-47/call_leg_split.md`):
   - Call groups (`GroupRef::Call` in the runtime); build calls as gated, so a removal rotates (CC #280 answer 3).
   - MLS `CallKeys` from the exporter; delete `RoomsKeys` and `CEG-stream-dek/1` with no overlap (flag day).
   - Acceptance includes CIRISEdge#1148, cause 1: edge never compares call ids, so two nodes of one room in different calls get a media leg.
     - Leg admission at dial and at accept, before any frame: the peer is a leaf of this call group. This replaces `roster.index_of` in `bring_up` (`wire/call.rs:1273`) and the roster fallbacks (`node.rs:4104` and `:4132`).
     - A per-leg call hello (a new control kind) carrying the call group id and epoch. `LegUp`, `PeerUp` and bindings (`core.rs:1316-1323`) are held until it matches.
     - On a mismatch: count `call_leg_other_call`, raise `CallEvent::PeerInOtherCall { peer }`, and bar redials until join, `set_call_attendees` or `end_call`.
     - `call_id` on `LegUp` and `LegDown`, and `call_checked` on `LegUp`. Freeze these field names once landed: Server keys on `call_id`.
     - A binding whose publisher is not a group member is refused.
     - Revise the `types.rs:15` doc ("never key input").
   - #1148, cause 2 (`call_leg_split.md` section 2): the ~16 s up/down cycle. Only one side names the other as an attendee. The other side's media-link idle sweep (`node.rs:3413-3424`, `MEDIA_IDLE` 15 s) closes the link. The link lived longer than `MEDIA_EARLY_CLOSE_MS`, so the wanting side redials at once with no bar. The call hello and the redial bar above are what end it.
   - Witness: asymmetric attendees across two call ids give no `LegUp`, give `PeerInOtherCall`, and give no 16 s redial cycle.
   - Server's six `call_split` scenarios on CIRISServer branch `fix/call-split` are the Server-level acceptance for this.
5. **W8**:
   - The CC 5.4.6 destination from `MLS-Exporter("ciris-scope-destination-v1")`; delete `CEG-scope-dest/1` with no overlap (flag day). Hidden groups stay.
   - Edge writes the first golden vectors under `src/rooms/mls/vectors`.
6. **W9** (on 63.2 and the openmls fork at 3a1cf8ff):
   - Suite 0xF04D and successor generations; `GroupRef::suite()` and `GROUP_GEN` become roster-driven.
   - The fork agent's duties: (1) the tree blob in `evidence_refs`, with no ratchet-tree extension; (2) refuse a 0xF04D Welcome whose GroupInfo carries a ratchet-tree extension; (3) list 0xF04D in capabilities; (6) roster `gen`/`suite` monotonicity.
7. **W10**: turn it on, after the lead confirms.

## Merge note
- The cleanup branch changed two `cfg(any(test, feature = "mesh-harness"))` to `cfg(test)` in `src/rooms/mls/state.rs`. `mls/47.5` has not touched `state.rs`, but check that file when the two branches merge, and before W6, which may use it.

## Interpretations to confirm with CC
- **Call id carrier**: the Commit row's `call` member is the 32 raw bytes in a CBOR byte string (persist's `CommitFacts.call`). This is edge's pick, to send to CC.
- **Node-signed vouch**: refused as `leaf_vouch_not_by_member`.
- **Unheld vouch row**: a wait, not `leaf_vouch_absent`.
- **Welcome that does not count**: refused for good.

## Lead's correction (2026-12-15): #1148 has TWO causes
1. **Asymmetric attendees** (call_leg_split.md): only one side lists the other; the other side's media keeper closes the link as idle at MEDIA_IDLE = 15 s, and the first side redials about 1.8 s later.
2. **Rejoin over a held link** (Server harness, comment on #1148): a node leaves a call and joins another in the same room while its media link is still held. `CallWire::bring_up` skips the link because `rec.up_ix` is still set (`release_after_end` returns early when a new call is already active), and `media_in` was taken by the first bring_up, so frames count `call_frame_no_call`, and no LegUp comes until the link closes about 16 s later. The fix: a leave releases the link's call binding even when a new call is active, and a new call's leg never inherits `up_ix` / `media_in`.
Both must pass Server's six scenarios (CIRISServer branch fix/call-split, harness/native/ext/call_split_scenarios.py).
