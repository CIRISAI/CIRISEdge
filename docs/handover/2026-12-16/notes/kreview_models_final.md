# Do the three models test PAGE.md? (read only, nothing was run)

Files read: PAGE.md, models/DeviceList.tla, models/Persons.lean, models/persons_devices.py, and CC 2.4.1.1, 2.6.1.7, 2.7.5, 2.7.8, 3.1.3.2, 3.3.6.4 for terms.
"Traced" means I followed the code by hand for that input. None of it was executed.

## 0. Verdict on section 9

| Claim | Fair? | Why |
|---|---|---|
| DeviceList.tla: D1, D7, D11 by count, a thief with the first key | Partly | The two thief invariants are derived. D11, "unapproved blocks nothing", "acknowledged stands" and "removed by majority" restate the definitions (section 1). One acknowledgement only. |
| persons_devices.py: "D2, D3, D4, D9, D11 by the one-day path, D11b, and the table of section 7" | **No, for the table** | Rows 10, 11a, 11b, 12, 12a, 13, 14, 14a and 18a aren't in it. For 11a and 11b its code gives another answer than the page. D2's day isn't modelled: no landing is ever early. |
| "every expected answer agrees; 20 of 20 wrong readings caught" | Stale and narrow | The plant list at lines 344-345 has 21 entries. "Every expected answer" means the file's own table, not the page's. |
| Persons.lean: "R1 to R5, D9, F1 to F4 and rows 1 to 16 ... 18 theorems, no gaps" | **Too wide** | 18 theorems is right, and there is no `sorry` or `axiom`. It has no 11a, 11b, 12 or 12a, no agents, no R3b, no window signer rule (R1), no closing or duty-only withdrawal (F2), no late signature (F1). Most theorems unfold a definition. |
| "R6, R3b, 8c and D12 aren't there" | True | It should also list the items in the row above. |
| Statements the table leaves out without saying so | Omission | D3b, D10, D12b, D12c, D13, E1 to E3, and the room side of the stories. (D12 is partly run by the Python, which the table doesn't say.) |

## 1. DeviceList.tla

What it encodes well: `Maj` is a strict majority over the list at the change's heads; `Met` needs every earlier change met; merges of several heads are allowed; the thief signs over any heads.

**Derived results.** `Inv_AckedOwnerKeepsDevices` and `Inv_AckedOwnerNoThiefKeyBeside`. They need an argument over chains and merges, and the "rooms" plant breaks them.

**True by definition** (with the rule's own settings, Line="met", Cancel=FALSE):
- `Inv_MetChangesTogether` (D11): for ack = 0, `Behind` is `{}` and `Rival` is false, so `Counts` is `Met`. The invariant says MetSet = MetSet. D11 "both are in" is written into the model, and the plant switches that definition.
- `Inv_UnapprovedBlocksNothing`: `Draws(g, a) == Line = "any" \/ Met(g, a)`, so an unmet `a` gives `Behind = {}`, which is the ack = 0 reading.
- `Inv_AckedStands`: `Behind` excludes `a` and `Past(g, a)` by its own text.
- `Inv_RemovedByMajority`: `Counts` contains `Met`, which contains the same `Maj` expression.
- `Inv_OnlyARemovalTakesOff`: `ListOf` drops a key only through a `del` in the set.
These are useful as regression checks. They are not evidence for the rule.

**What the bounds exclude, with one case each**
- One acknowledgement, set once (`Acks == ack = 0 /\ ...`). Case: a reader that acknowledged two changes made at one head. The Python gives a wrong-looking answer there (3.2, M5).
- The thief invariants hold only for `ack = Newest`. Case: the reader acknowledged the thief's T, added at the first head beside B. Then B is behind and the owner's device is void for that reader. D7 implies this, and neither the page nor a witness states it.
- The owner "signs only removals", always with all its keys. Case: the owner adds a phone while the thief adds T, or one owner device signs alone.
- The thief always holds A, never B or C.
- No landing, revocation, withdrawal, or yes by a removal's target.

**Couldn't tell from the file:** there is no .cfg in the folder. Which invariants were on, the constants, 14,871 and 269,656 states, and "its plants are caught" can't be confirmed.

## 2. Persons.lean

**Assumed, not shown.** `adds` and `ends` are parameters "of rows in force only". So rows 15 and 16 (a one-day removal that stands, or no longer stands) are rows 4 and 3 again, and row 7 is "no end of B's key". The page does say "for rows already known to be in force".

**How much each theorem says**
- With content: `one_answer`, `unreached_none` with `after_not_reached`, `removed_twice`, `still_leaves`. `clear` is a faithful text of R3, "each removal by itself" included.
- Unfolds the definition: `any_live_device` (no ends, so the "for all ends" is empty), `reached_stands`, `added_back`, `listed_ends_own`, `unlisted_ends_nothing`, `unlisted_not_seated` (`hs.1`), `one_voice`, `both_is_none`.
- Congruence (same inputs, same output): `own_list_only`, `again_counts_once`, `apart_as_person`.
- `all_leave`: its hypothesis is its conclusion. `h` says each listed person has a withdrawal that takes their seat; the theorem says no listed person is without one.

**Easier than the page**
- L1. R4, page: "it sets the person apart, not the key". Lean: `said : R -> P -> Bool -> Prop`. There is no key in the section, so the wrong reading (apart by key) can't be written down. R4 is assumed by the type.
- L2. F4, page: "a signer who withdraws the row ends nothing, **whether or not their vote was counted**". Lean: `unlisted_ends_nothing ... (h : ¬ t.lists w)`, and for a listed signer `listed_ends_own` ends their seat in a counted row too. Case: a counted row lists P and Q, and Q's vote is on it. Q withdraws the row. Page: nothing ends. Lean: Q's seat ends.
- L3. R2 lists "a removed device, a revoked one, an agent's key, or a stranger's". Lean has only the removed one. A stranger gets `waits`.
- L4. D9, page: "The first key is never added back once it was removed". `added_back` gives any key its authority back, the first included. It relies on `adds` being filtered elsewhere.
- L5. `takes` reads persons, with no link to `authority`. Case: a removed device withdraws its person's founding signature. By R2 nothing happens. In Lean and in the Python's `seated()` the seat ends.

`SeatCount` and `proofs/Held.lean` aren't in the folder either, so H1 and H2 are "not checked here" as well.

## 3. persons_devices.py

### 3.1 Coverage of the section 7 table

| Page row | Python entry |
|---|---|
| 1 to 6, 8, 8b, 9, 9b, 9c, 11, 15, 16 | same number |
| 7, 17a | 7, 7c, 7d |
| 8a / 8c / 9a / 18 | "8t" / "8a" in ACKED / "9n" / "3w" |
| 17 | only by analogy, 7a (first key, stated moment). The Python's own "17" is another case: removed from another person's list |
| **10, 11a, 11b, 12, 12a, 13, 14, 14a, 18a** | **none** |

"Each act of R1, at each of these": there is one generic act (`kind="act"`). No act of R1 is told from another.
"Every arrival order": the answer is a function of a set, so order can't matter by construction. This says nothing of code that takes rows one at a time. `run_orders` checks something else: that "no authority" never turns into "the person's", with objections exempt, over TABLE only.

### 3.2 Where the code answers differently from the page (all traced)

- **M1. A yes and a no from one device (D8, R5, row 14).** Page D8: "unless a device of that majority also said no in a row that doesn't name its yes: that device then has no say". `voices()` adds every `yes` and never looks at the `no` rows. Rows `G, B, evict(), yes by b, no by b`: Python 2 of 2, B removed, list "a". Page: B has no say, 1 of 2, list "ab". CC 2.7.5 and 3.3.6.4 agree with the page ("One signer that answers both ways says nothing").
- **M2. A revocation by somebody else (R2, H1, D12).** Page: "A device that revokes **its own** key". Code: `if v.key == k and x.t >= v.t: return "none"`, and `base()` uses `{v.key for v in s.rows("rev") ...}`. `v.by` is never read. Rows `G, B, rev signed by a about b, act by b`: Python "none", page "the person's". A stranger's row would do it too, against H1. The thief run only revokes its own key, so it can't show this.
- **M3. Rows 11a and 11b.** 11b, B has an identity of its own and signs under it: page "nobody's"; `act()` finds B's own `gen` row and returns "person". 11a, the act names only the key: page "nobody's"; Python "wait".
- **M4. Each asks to remove the other (D12b and a whole story).** Page: "Each request is a sign of life for the other, so neither goes through." That isn't so under D3, which reads only rows "made after the newest one that the asker's waiting row cites", or that have the request in their past. Case: A signs request E (t=2), then a post Y (t=3). B has Y but not E. B asks to remove A (request F), its waiting row cites Y, it waits, it lands. A gets all that, signs a waiting row for E citing B's landing, B stays silent, A lands. E is older than Y, so it is no sign of life against F. All B's rows are no newer than the cited landing, and none has E in its past. Both landings stand and **the list is empty**. In the ordinary order the Python would give "ab". The file has no story for either order.
- **M5. Two acknowledged changes at one head (D7, D11).** `behind(c)` goes through every acknowledged `a` with neither in the other's past. With D and F both approved by a majority at head C, and both acknowledged (one receipt may name several), each puts the other behind. List: "abc", where an unacknowledging reader has "abcdf". With a removal as one of the two, the removed device is back for the very reader who acknowledged its removal. DeviceList says what is acknowledged stays in, and can't hold two.
- **M6. A trusted row that isn't held (H2, R3).** Page H2: "the answer waits and names that row". `passes()` reads `for q in e.tt if q in s.W for i in s.past(q)`: W is the world, not the held set H. Case: the removal names Y as trusted, the act X is in Y's past, the reader holds X and the removal but not Y. Python: "person", from a row the reader doesn't have. Page: wait, naming Y. No test has an act in the past of a trusted row.
- **M7. A withdrawn yes after the majority (D8).** `voices()` drops a yes whose signer withdrew it, so a met removal falls. Page: "is final, unless ... also said no". A withdrawal isn't a no. Rows `G, B, C3, a asks to remove b, yes by c, c withdraws the yes`: Python "abc", page "ac". If the withdrawal should count, the page must say so.
- **M8. A sign of life by co-signing (D3).** `life()` tests `x.by != r.key`. A row the target only co-signed (`co`) is no sign of life. Case: three devices, A asks to remove B by the day, and B meanwhile co-signs C's new phone. CC: "any signed act by a roster key". Page: "a row of the target", which needs one more word.
- **M9. An act acknowledged after the removal.** `RULE["ack"] and a in s.A` returns "person" for any acknowledged act, row 4's too. CC: "acknowledged **while the key had its authority**". Page R3 omits that condition as well.

### 3.3 Left out by bounds
- No elapsed time: held and landing rows carry no instant that is read. A landing one minute after the waiting row lands (D2, D6).
- No merges: one head for a change. At most three starting devices.
- The thief holds one key at the start and signs only additions, removals and one revocation: no answers, withdrawals or acts. The owner only objects, never having seen a landing.
- No story acknowledges a one-day change whose landing falls later. What that change had put behind it comes back.
- For a reader with no acknowledgement, only "A stolen of two" is asserted, and only that something fails. The other four lines print a "note" and can't fail the run.
- The founding function is `signed ∩ listed, minus withdrew`, which is F1 and F2 written down again. F4 isn't there.

### 3.4 The plants
All 21 look caught by a table row or story that flips (I followed most of them, not all). What a wrong reading could do with no row or plant to catch it:
1. counting a device that says yes and no (M1);
2. a revocation signed by another key (M2);
3. another device withdrawing a request, or an objection (see 5, item 2);
4. an objection made **after seeing** the landing still undoing it (D3b). No `no` row in the file names a landing. The sign-of-life half is caught by row 15;
5. a landing signed by another device than the waiting row (R1). The check is in `stands()`, with no test;
6. a one-day landing after its asker withdrew. The check is there, with no test;
7. an agent's key read as its owner's;
8. an act acknowledged after the removal (M9).

## 4. The same rule in two models

- **An addition beside a removal of the same key.** DeviceList: a removal ends only the additions in its past, "an addition beside it or after it stands". Python `fold()`: a removal ends every addition that doesn't have it in its past. Lean: a place counts only if given after the removal. Case in DeviceList with N=2 and three changes: the thief adds T at the first head, A and T remove B, A adds B again beside that. DeviceList lists B; the Python doesn't; Lean gives B's acts no authority. CC supports the Python ("less every landed eviction"; a merge keeps the key evicted). The page doesn't state it.
- **Acknowledging two changes:** M5.
- **First key added back:** refused in the Python, allowed by Lean's theorem (L4), not expressible in DeviceList.
- **Yes and no:** no voice in Lean; a yes in the Python. D8 also treats a no that names the yes differently from R5's "also when signed after seeing the first" (14a). The page should say D8 is the exception for device lists.
- **A revoked key:** the Python has it, the other two don't.
- D7's line in DeviceList (all heads in the acknowledged change's past) and in the Python (the one head) looked different for merges. I checked: a merge with a side branch has a first change on that branch that is itself behind, so the answers agree. Not a finding.

## 5. Page statements no model here covers, risky first

1. **R3b votes**: a voice read at the row's past, and "starts unfinished rows again". Nothing models it, and it decides counts after a removal.
2. **R6, who withdraws what.** Read as written, "Any live device of the same person withdraws that person's rows" with only *proposals* excepted lets a thief's device withdraw the owner's **objection**, which defeats D2. The Python does the opposite (`w.by == s.W[i].by`) with no test. The page needs the exception.
3. **D12b** and its story (M4).
4. **Agents**: section 1 item 4, R2's agent key, rows 12 and 12a.
5. **Rows 11a and 11b** (M3).
6. **R2's two exceptions**: the consent revocation that still blocks; the removed key's own answer.
7. **D3b's last clause**, and R1's "same key" for the waiting row and landing.
8. **H2** for a missing row that could matter, and **H1**, row 18a (Held.lean not in the folder).
9. **F1**: a late signature undoing a decision; a removed person signing again. **F2**: a withdrawal naming one duty; closing by the room's count. Founding together with a removed device (L5).
10. **D13** and the private-room stories; section 1 item 3's "never seated again" and "by its own withdrawal" for room keys.
11. **D12c**: withdrawing the row that added a device. The Python ignores a withdrawal of a binding once it has a majority, with no test.
12. **E1 to E3**: KeyPackages and leaves.
13. **D10**: who is told. D9 and D11's "signed again" are producer duties, also unmodelled.
14. **R4** for the author of a post, the opener and the holder concerned. **R1** act by act.
15. An open or refused request's key: R2 "on no list", R3 "waits". The Python and Lean both wait for ever; the page doesn't choose.
16. Row 17 states no moment, and D12 says that with none stated all the key's acts are void. Row 17 should say "and stated a later moment".

**Rest on the missing models alone (not checked here).** TwoPathRows: D6 (an early landing, the recount), D8 (finality), D5's "a majority already met stands", H3 for one request. SelfRoster: a thief over many requests that mix counts and one-day changes, beyond the Python's two or three changes. Held.lean: H1, H2.

## 6. The five additions

In the Python's own notation, expected answer last.

1. **Yes and no.** `[G, B, evict(), R("Yb","yes","b",on="E"), R("N","no","b",on="E")]` gives **"ab"**. Second case, the no names the yes (`refs={"Yb"}`): **"a"**. Fails today (first case). Plant: `both="yes"`.
2. **Mutual removal.** Plain: `[G, B, evict(), evict("F","b","a","B")] + one_day("E","a") + one_day("F","b")` gives **"ab"**. Late request: `E` t=2, `Y` an act by a t=3, `F` t=4, held row of F t=5 citing Y, landing t=6; then a's held row of E t=7 citing `lF`, landing t=8. Page says **"ab"**; by my trace the model gives **""**. Either D3 or D12b has to change.
3. **Whose key may end or take back.** `[G, B, R("V","rev","a",key="b"), act()]` gives **"person"** (fails today). And the thief at A withdrawing B's objection: `[G, B, add("T","a","t","B")] + one_day("T","a") + [R("N","no","b",on="T"), R("W","wd","a",on="N")]` gives **"ab"**. Plants: the signer of a revocation, and of a withdrawal, isn't read.
4. **Names and agents.** Add `R("GB","gen","b","b","b")`, `act(who="b")`: **nobody's** (11b, fails today); without `GB`: **nobody's** (11a, fails today). An agent key `g` with an owner-binding: `act(by="g")` is **the agent's own**; with a deputy edge it counts under the person's seat. Plant: the owner-binding read as a place on the device list.
5. **Two acknowledged changes.** The story "two additions, each by a majority" with acknowledgements `("D","F")` gives **"abcdf"** (by my trace "abc" today). Also one removal and one addition. In DeviceList make `ack` a set of at most two and keep `Inv_AckedStands`. The page has to say what D7 means here.

Next in line: R3b (a vote by B beside and before a removal, on a row in the removal's past), an objection that names the landing (changes nothing), and a trusted row that isn't held (waits).

## 7. Not determined without running

- That the models close, the state counts, and that every plant is caught.
- The traced answers M1 to M9 and addition 2. The code paths are short, and I'm confident of them, but they are hand traces.
- Whether `inforce()` can depend on evaluation order: it stores a provisional False while working, and results worked out meanwhile are kept. With one acknowledged chain I saw no cycle. With two concurrent acknowledged chains I couldn't rule one out, and that would break H3.
