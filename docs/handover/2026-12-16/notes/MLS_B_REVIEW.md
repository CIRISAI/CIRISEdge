# Item B review: f024936f (the start rule)

## Scope and method

- **Commit:** f024936f, read against b7c78af8. No edits and no builds. The files were read through `git show f024936f:<path>` into the scratchpad (s47-mlsreview/f024/).
- **Line numbers:** all are at f024936f.
- **Texts checked against:**
  - CC 5.1 "A reader's start" (pre16; the brief's pre17 statement);
  - FSD:536 (CIRISEdge-471);
  - the Kernel fixture at kernel-v0.6.22.
- **Fixture provenance:** `src/mesh/wire/vectors/kernel-0.6.22-mls_m13.json` hashes to ce2a7f89…aa96de. That matches PROVENANCE and `git show kernel-v0.6.22:crates/ciris-kernel/tests/fixtures/mls_m13.json` in ~/CIRISKernel.

**Ten findings.** Ranked, highest first. Items 9 and 10 are about the model and the tests.

---

## 1. The start reading never sees the Welcome's tree. The Kernel's tree checks are skipped at the wire, and the skip is not Kernel-verified.

- **Where:**
  - `room_state` (mls.rs:1680-1716) builds `MlsState.trees` only from the group the node **already holds** (`open_existing` → `stated_trees`).
  - `open_welcome` asks `mls_welcome_starts(.., MlsTrees::Stated(&state))` (mls.rs:2546) with that state. The cited Commit's tree exists only in the staged `JoinCandidate`, and it is never put into `state.trees`.
  - In the double, a Commit's `leaves` is `Some` only where the stated trees hold it (mls_tests.rs:183-186).
  - The model's `welcome_counts` runs its tree check only `if let Some(leaves) = leaves` (mls_model.rs:211). That check is: every leaf vouched, in force at the Commit's instant, and not ended in its past; and so M13.3, "carries a leaf removed in its head's past".
- **Sequence:** Mallory, a member, places Commit C (spending Dave's KeyPackage) whose tree still carries Eve's leaf. Eve's removal is concluded in C's head's past. Mallory then places W to Dave citing C. Dave holds no group, so `state.trees` is empty and C's `leaves` is `None`. `welcome_counts` skips the tree check and answers counts, so Dave has a start and adopts.
  - Edge's own door then checks only that each leaf's vouch is in force (group.rs, `JoinCandidate::stage`). Item 6, "no leaf of a removed member", is a no-op arm (mls.rs `joiner_concludes`, `NoRemovedOrEndedLeaf`).
- **The fixture cannot catch this.** All 87 Welcomes in the 60 cases cite a Commit with `leaves` stated (checked by script). The `None` branch is the model author's choice, not the Kernel's.
- **At the pin:**
  - If the Kernel reads an unstated tree the way the model does, M13.3 is never enforced at a joiner.
  - If it answers Wait or false instead, **no Welcome ever gives a start**, and no device joins.
- **Not a bug only if:** the Kernel's `welcome_starts` reads the candidate's tree from somewhere other than `trees`, and is verified to skip the check when it is absent. Otherwise edge must state the candidate's tree, `state.trees[cited] = candidate members`, before asking. The candidate exists by then; the start read is after the stage.

## 2. The join row is not a gate. It cannot be placed at the current persist pin, and its owed mark is dropped silently.

**(a) A failed placement does not stop sends.**
- `place_join_row` (mls.rs:2349-2384) returns `()`.
- `room_tick` calls it first (mls.rs:1144) and then runs everything else whatever the outcome:
  - `replay`, `renew_if_due`, `removals_if_due`, `joins_if_due`, `readds_now` (mls.rs:1182-1193), gated only on `sends_held`;
  - `keep_pool` (mls.rs:1195), ungated.
- `adopt_welcome` pushes `MlsOut::Joined` (mls.rs:2337) after a failed placement too, so the host is told it joined and may send.
- **The author's own world shows it:** in `wire_a_join_row_owed_at_a_restart_is_placed_once_and_the_start_still_reads` (mls_tests.rs:2921), `wait_packages = 2` makes both tries of the join row wait. The same round then reaches `keep_pool`, whose put no longer waits. Any refill KeyPackage is placed **before** the join row. No assertion covers that window: the ordering is asserted only on the success path (mls_tests.rs:2885).

**(b) At persist 62.0.4 every placement fails, by construction.**
- `put_key_package` returns `unavailable("a KeyPackage's cite needs persist 62.0.5")` for any `cites_commit` (persist/mls.rs:111-116). Until the re-pin, every join places no join row, counts `MLS_JOIN_ROW_NOT_PLACED` on every round (no backoff), and sends everything else.

**(c) The mark is dropped once the joined Commit leaves the applied list.**
- `place_join_row` drops the mark when `!g.stated_trees().contains_key(joined)` (mls.rs:2363). It is counted as `MLS_JOIN_ROW_MARK_DROPPED`, documented as "the node stopped between writing the mark and adopting".
- `stated_trees` is the `applied` list, pruned to `retained_epochs × 8` = 32 records (group.rs:783-793).
- So after 32 applied Commits with the row unplaced, the owed row is deleted: always at 62.0.4, and after any long store outage at 62.0.5. That device then never has a row with its start in its past. It stays a **Joiner for ever** (CC first half and second half both hold), which is the Kernel's M13.21w window ("before the ack row is placed: D is a start") made permanent.
- Pre-roll devices, which joined before this commit and never committed, are in the same state: nothing places a join row for a group adopted before f024936f.

**Recovery and durability:**
- The mark is written before the adopt (mls.rs:2291, then 2298), in separate writes, and a mark naming a Commit the held group lacks is dropped. That recovery is sound for a stop between the two writes.
- One edge case: when the held (old) group itself applied the cited Commit (a Remove+Add it applied before going inactive), a stop between mark and adopt makes the next round place the join row while the old group is still held. Harmless under Acknowledged, but the row precedes the adopt.

**Not a bug only if:** the persist adapter is never the store while the runtime runs before 62.0.5, and store outages never span 32 Commits. The fix is:
- treat an owed mark as a gate: no Commit duty, no pool and no `Joined` until the row is placed;
- key the drop on "the group held is not the one adopted for this mark", not on the applied-list window.

## 3. The foreign-line check counts rows that are not valid Commits, so sends can be held on an honest line, and a room can deadlock.

- **Where:**
  - `check_foreign_line` (mls.rs:1872) runs `foreign_line` (mls.rs:3215-3240) over `rows`, which is everything `ingest_commits` listed (mls.rs:1147). That includes rows that failed `commit_group_matches`, rows in `seen.bad` (garbage, `CarriesEndedLeaf`, refused), and never-named orphans.
  - The only filters are `committer != me`, not applied, not in the line's past, and not descended from the start.
  - FSD (6) qualifies the cause with "that it cannot open". Edge does not distinguish "cannot open" from "opened and invalid".
- **Sequence:**
  1. Any member places one junk Commit row in the room (or an honest orphan exists: a losing sibling whose author nobody named).
  2. Every device that joins afterwards gets `ForeignLine` on its first full round: sends held, host told.
  3. Release needs a Commit by another committer applied at that device (mls.rs:1796, 1824).
  4. In a room where the remaining committers are all held joiners (the founder offline or gone), nobody commits: `joins_if_due`, `removals_if_due`, `renew_if_due` and `readds_now` are all inside the gate (mls.rs:1182). So nothing is ever released.
  5. Renewals are held as well, so after about 30 days every held device's vouch lapses.
- **Not a bug only if:** FSD (6) intends "any Commit row by another committer, valid or not". I read "that it cannot open" as excluding rows this node read and refused. The fix is to exclude `seen.bad` and group-mismatched rows from `foreign_line`, and to consider whether an orphan older than the start (not in its past, and older than it) should count.

## 4. The hold can fail to be set: "told once" also skips the hold.

- **Where:** `starts_forked` returns early when `NS_FORK_TOLD == start` (mls.rs:1854), **before** `g.hold_sends` (mls.rs:1857).
- **Sequence:** in `wire_a_foreign_line_holds_sends_once_and_another_committers_commit_releases_them` (mls_tests.rs:3244), Carol is held and then released. If Dave forks again (a new Commit off Carol's line), `foreign_line` is true, but `told == start`, so the function returns and Carol keeps sending on a foreign line. The test's last assertion ("told once") passes, but nothing asserts that the hold is set again.
- A second way the hold is never set: `NS_START` is written after the adopt, and a failed put is only counted (mls.rs:2328-2335). `check_foreign_line` then finds no start and never runs for that group.
- **Not a bug only if:** the ruling means "stop once per start". FSD (6) says "tells its host once **and** stops sending … until another committer extends its line". I read the once as applying to the tell. Separate the two: hold on every detection, and tell once.

## 5. The persist interim answers "start" where the full rule would not (removed or unseated joiners). It also refuses a person's second device.

- **Where:** `mls_welcome_starts_impl` (persist/mls.rs:499-519) answers true where `welcome.joiner == me`, the cited Commit is listed, and no listed Commit has `committer == me`.
- **"Start" where the full rule says no:**
  - The joiner is not seated at the cited Commit's roster head. The Kernel's `welcome_counts` checks the seat; the interim does not, and edge's `SeatedAtHead` arm is a no-op (mls.rs `joiner_concludes`).
  - **Sequence:**
    1. Bob, who never committed, is removed by the roster. He applies the removal and is inactive, so his group may give way (mls.rs:2254).
    2. Any member's Welcome citing a Commit that spends one of Bob's published KeyPackages now passes items 1, 3, 4 and 7 and the interim start. That could be an honest Add racing his removal, or Mallory's own group.
    3. Bob adopts a group whose roster no longer seats him.
  - The full rule says no start (not seated).
- **Does it reach production before the re-pin?** Only if a host runs `MlsWire` over `PersistStore` with a host-supplied `LeafDoorPort`, because edge ships no production door. Low likelihood, but the interim is production code.
- **The reverse (liveness):**
  - `me` is the seat's `iss` (mls.rs:1714), the **member**, and the adapter's `committer` is `p.sub` (persist/mls.rs:480). So a person whose device A committed never gives device B a start under the interim; second devices cannot join until the pin.
  - The interim also ignores `gen`: the chat selector is per room. So it is stricter than M13.26.

## 6. A third replace input: a member's Remove makes a group replaceable, and a device without a join row is a Joiner.

- **Confirmed closed:** both earlier inputs.
  - The replace gate is now `stranded || !is_active` (mls.rs:2254), plus a start read after every check (mls.rs:2546). `moved_on_line` no longer feeds it.
  - Witnesses: `wire_a_forged_line_naming_a_following_members_head_leaves_its_group` (mls_tests.rs:3092), `wire_a_merely_pending_line_lets_no_welcome_replace_the_group` (3299), and `wire_a_followed_group_gives_way_to_no_welcome_even_one_that_starts` (3352, which proves the store says start and the gate still holds).
- **Third input. Every step is in code I read; the enabling step is pre-existing.**
  1. Mallory, a vouched member, commits a Remove of Bob on the real line. Nothing at apply gates a Remove on the roster: `ingest_commits` → `apply_remote_commit` reads no standing, and `Standing` gates only call keys (group.rs:838-847, 1823-1840). Bob applies it and is inactive.
  2. Bob has no join row:
     - at 62.0.4, by 2(b);
     - after a mark drop, by 2(c);
     - as a pre-roll device that never committed.
     So Bob is a Joiner by the full rule, and the interim says start too.
  3. Mallory founds her own group under the room's group id (deterministic) and adds Bob from one of his published KeyPackages. She places her Commit with **`prev = None`** and a Welcome citing it. The device's wait (mls.rs:2566) passes trivially, because nothing is named; FSD's "a Commit whose prev nobody holds is never joined at" does not cover a Commit that names no `prev`.
  4. Bob's checks pass (signer, package, signer leaf, every leaf vouched), the start is true, and `replace` is true, so he adopts Mallory's group.
- **Not a bug only if** one of these holds:
  - a Remove not stated by the roster never applies;
  - every device has a join row, which needs 2 fixed and a migration for pre-roll devices;
  - a cited Commit with no `prev` is accepted only as the group's genesis (no other listed Commit of that group and `gen` is older).
- The `prev = None` form is also the cheapest form of the acknowledged insider limit for a fresh joiner: Kernel M13.12 says "D is a start, the insider case", and the window order ranks it under (a) as "held".

## 7. The second start is told only when both Welcomes arrive in the same read.

- **Where:** `ingest_welcomes` sees a second start only via `joined.contains(room)` within one `window_order` pass (mls.rs:2132-2160).
- If W1 is adopted in read N and W2 (also a start: no join row yet, which is always the case at 62.0.4) arrives in read N+1, the room is held and active, so it is skipped before W2 is read (mls.rs:2104-2108). No hold and no `StartsForked`.
- FSD (6): "A device holding two Welcomes that both start … tells the host once." The window is "before its join row exists", not "in one read".
- **Not a bug only if:** the join row is always placed in the adopt round, so that W2 can no longer start by the next read. That fails whenever 2(a) or 2(b) does.

## 8. Cost.

- A Welcome that gives no start is staged again (HPKE open and an MLS `new_from_welcome`) on every full round. It returns `Later(MLS_WELCOME_NO_START)` and is never marked seen (mls.rs:2547-2553).
- For an inactive room, `room_tick` also calls `ingest_welcomes` a second time in the same round (mls.rs:1150-1155).
- With two or more fresh Welcomes, `start_key` adds one `cited_commit` full listing and one store start read per Welcome per round (mls.rs:2197-2226).
- `MLS_JOIN_ROW_NOT_PLACED` is counted every round, with no backoff (mls.rs:2378-2382).
- Bounded per round, but unbounded over time while a no-start Welcome stays listed.

## 9. The model and the Kernel loader (point 4 of the brief)

**Independence: sound.**
- The loader (mls_model_kernel.rs) only maps fixture rows to `model::Row` and compares answers. It calls no wire or rule code.
- It fails on an unknown row kind (line 91) and on `seat_by` naming an acceptance (110-118).
- It counts every case it runs, failures included (`ran == 60`, line 239).
- The duplicate-name concern is moot: no names repeat.

**Hash: not checked at test time.** `include_str!` (line 14) with no sha256 assertion. PROVENANCE's hash is correct today (verified above), but an edit to the JSON would pass silently. Add `assert_eq!(sha256(FIXTURE), "ce2a7f…")`.

**Cases skipped silently:**
- The `starts` comparison is skipped where `starts` is absent or null (line 163). That is 3 of 60 cases.
- Row fields the loader ignores without saying so:
  - commit: `head`, `tree`, `digest`, `room`, `mls.suite`;
  - accept: `answers`, `of`, `on`;
  - leaf_vouch: `member`, `room`;
  - key_package: `last_resort`, `suite`.
  - `roster_head`/`offer` with no `gen` become `Other` (line 89).
  - They matter only where they change an answer, which a diff would show, so this is acceptable today. A Kernel fixture update that adds a case depending on them would fail as a diff, not as NOT MAPPED, so the message would mislead.
- `call` is never present in the fixture (0 of 216 Commits), so call-group separation (group key "gen:call", line 39-43) is unexercised. Note too that `Value::to_string` of an explicit `null` differs from an absent call.

**Model rules the 60 cases do not exercise.** These are inferred from the fixture data by script, not by running mutants. Each mutation would survive:
- Delete `if c.signer != wr.signer { return false }` (mls_model.rs:198). No fixture Welcome has a signer different from its cited Commit's (0 of 87). At the wire edge's own `joiner_concludes` item 1 covers it, but the double's start reading does not.
- Delete the seated check (mls_model.rs:208). The only Welcome with an unseated joiner (M13.7) is for another device, and `welcome_starts` returns before `welcome_counts` (line 239). The `welcome` list cases (M13.1-3) all seat the joiner. `Seated::Wait` never occurs (0 cases).
- Make `welcome_counts` answer `false` (or Wait) when `leaves` is `None` (line 211). All fixture Welcomes state leaves, so this mutant survives the fixture (finding 1). It would be caught only by the wire tests, which all depend on the skip.

**The wire double cannot reach the Asked arm.**
- It maps no acceptance rows: `Facts` has no `Accept` (mls_tests.rs:37-58).
- It states no seats and puts every Commit at gen 0 (mls_tests.rs:165-170).
- So the Asked-by-acceptance arm and the seat check never run in any wire test, and Asked-by-withdrawal runs only where a test places one by hand.

## 10. The rewritten witnesses (point 6 of the brief)

| Witness | Verdict |
|---|---|
| `wire_an_add_without_its_ask_of_a_device_that_committed_stands_and_gives_it_no_start` (3601) | **Ruled** (M13.22). Strong: it checks that the Commit stands (Dave applies it), counted once, nothing adopted, nothing sent. |
| `wire_a_restarted_device_on_an_unstated_line_keeps_its_group_against_a_readd_without_its_ask` (3657) | The outcome (the group is kept) is ruled. But one assertion, "no `mls_welcome*` count at all", **pins the known defect** that `stranded` is not set at the wire, so the Welcome is never read. It will go red when item C fixes it. Documented in the comment; not a weakening. |
| `wire_a_readd_of_a_member_that_never_asked_gives_it_no_start` (3696) | **Ruled** (M13.22: Bob placed a join row and asked nothing, so no start; Remove+Add leaves him out, told `Left`). The old F5 assertion ("stays in the room") was the pre-ruling behaviour, so the change is correct, not weakened. |
| `wire_a_removed_member_added_back_without_its_ask_gets_no_start` (3724) | **Questionable.** In CC, the roster re-seating Bob needs his new `membership:acceptance`, which is an ask. Kernel **M13.20**: "a removed member re-admitted by an ordinary Add with a new acceptance: a start by (b-acc)". The double has no acceptance rows, so this test asserts M13.20x ("no new acceptance: no start") on a sequence that in the real system is M13.20. It will flip at the pin. Either place an acceptance in the double and assert a start, or rename the scenario as one with no acceptance. |
| `wire_a_spent_room_key_package_is_refilled_by_the_join_row_alone` (3499) | Consistent with the rule: the join row is an unspent KeyPackage. It is a different scenario from the deleted re-add witness. The re-add replenish case moves to item C. Not weakened. |
| `wire_a_node_added_from_its_last_resort_mints_a_fresh_one` (3533) | Same assertions as before, with a Joiner in place of a re-add. Not weakened. The ordinary pool ends one over target (the join row); nothing asserts the pool size. |
| `wire_a_pool_refilled_after_a_restart_is_counted_replenished` (3572) | Same assertion (`REPLENISHED == 1`). Not weakened. |
| The two F2 witnesses (moved to `bob_removed`) | This keeps the replace path reachable; under `bob_stranded` the Welcome would never be read now. Correct. The stranded variant of F2 has no witness until item C. |

---

## Checked and sound

- **Replace gate:** a start is required as well as `stranded || !active`, and it is read after every door and M13 check and before anything held changes (mls.rs:2254, 2533-2569). Both earlier inputs are closed, with witnesses.
- **The device's wait** on named `prev`/`further_prev` is a wait, never a refusal (mls.rs:2566). `cited_commit` computes `missing` over the full listing (2446-2453).
- **The join row** is a KeyPackage with exactly one cite, never an Update Commit (mls.rs:2369-2384; witness 2885 asserts no Commit by Bob). It is placed before the gate and the pool on the success path. The mark is written before the adopt. A mark that names a Commit the held group lacks is dropped and the Welcome is re-read.
- **The hold:**
  - it is persisted in the group ledger with `serde(default)` (group.rs:700-706);
  - a replacing group starts without it;
  - the call key is gated (group.rs:1826);
  - the pool, the join row, the moved-on tell and Commit ingest run outside it;
  - it is released only on an applied Commit by another committer.
- **Window order** (a)/(b)/(c) is implemented as ruled (mls.rs:2172-2195), and the adopted Welcome gets the join row.
- **The fixture** is byte-identical to the Kernel tag, and the loader is independent of the rules.
