# Two devices of one person: what the pinned code answers

PRIVATE until Kernel has tagged. Nothing here is pushed.

- Run on persist `c99cf889`, Kernel as that pin resolves it (checkout `194d8b65`), a real SQLite store, 2026-12-16.
- Expected answers: Kernel's page on persons and devices (not published yet). CC: rc24 at `c36b42a3`.
- Tests: `~/edge-wt-mls/src/store_port/persist/live_rows_by_key.rs` (only persist's public API, so it can be copied
  into persist's `tests/`). Run: `cargo test --lib --features "transport-reticulum mesh-harness test-anchor rooms-mls" -- rows_by_key_ --include-ignored --nocapture`.
- Result: 40 cases, 11 as the page expects, 29 not. The 29 are ignored under the function named below.
- "Function" was found by reading the code. No trace or patched kernel confirms it.

A is the first device (the person's name is its key), B the second, C a third. H is another member of the room.

## Accept, leave, moderate in a public room

Accept: H invites the person, the device accepts, H admits. Leave: the person joined by A, then the device resigns.
Moderate: the person founded the room with H and holds its duties; the device takes down a file and withholds a key.

| Page row | List | Signer | Expected | Accept | Leave | Moderate |
|---|---|---|---|---|---|---|
| 2 | A, B | A | person's | as expected | as expected | as expected |
| 3 | A, B | B | person's | **not admitted** | **stays a member** | **not in force** |
| 4 | B removed (by A and C) | B | none | as expected | as expected | as expected |
| 5 | A removed (by B and C) | A | none | **admitted** | **leaves** | **in force** |
| 6 | A removed (by B and C) | B | person's | **not admitted** | **stays a member** | **not in force** |
| 7 | A revoked itself, no moment stated | B | person's | **not admitted** | **already no member before the act** | **not in force** |
| 8b | removed, act doesn't name the removal | A | none | **admitted** | (same as row 5) | **in force** |
| 8b | the same | B | none | as expected | (same as row 4) | as expected |
| story 1, 2 | one of two, removed by the one-day path | the other | person's | **no answer** | **no answer** | **no answer** |

Row 3 is the same whether or not B names the list's head.
Row 4 is right for the wrong reason: B has no authority in row 3 either.
Every row is kept by the store; nothing tells the signer that its act did nothing.

Control, a private room: the one room key accepts and leaves, as expected. A **further** room key of the same voice can't
leave: the voice stays a member.

| Act | Function |
|---|---|
| Accept | Kernel `seat::admission`: `a.signer() == k` and `pr.to() == [k]`, the signing key against the invited name |
| Leave | Kernel `seat::resigned_stays` and `seat::resignation_concludes`: `w.signer()` against the seated name |
| Moderate | Kernel `seat::lone_act_rule`: `members_at(.., duty).contains(r.signer())` |
| Row 7, leave | Kernel `key_end` end rule (`before`, `Reach::All`): a revocation with no moment voids A's acceptance, so the seat goes. The page's R3a keeps the seat |
| Stories | persist `ask::seats::present_rows` (`src/ask/seats.rs`, `WHAT_LONE_PATH`): one window row over a list makes every read of that list, and of the room the person is in, answer `UndecidedAt` |

CC 3.3.6.4: "Any live roster key signs as the fedID for every owner act [...] Nothing is reserved to the genesis key."
Its list of owner acts (consent, owner-binding, root acceptance, the self room, contacts, approving the next device) doesn't
name accepting, leaving or moderating in a room. The page's R1 does.

## The list itself, with exactly two devices

| Page | Case | Expected | Answer | Function |
|---|---|---|---|---|
| D4 | B asks, A says yes to its own removal | A off | **A, B** | Kernel `seat::count_under`: the target's yes is dropped, the base stays two |
| D4 | A asks, B says yes to its own removal | B off | **A, B** | the same |
| D2 | B asks alone, a day passes | A off | **no answer** | persist `present_rows`, as above |
| D2 | A asks alone, a day passes | B off | **no answer** | the same |

So with exactly two devices, neither can be removed today, by any path. Rows 4, 5, 6 and 8b needed a third device.

## Two additions at one head

A adds B and C, each on A's record. B then signs a key package and a consent grant for the person's node, with the refs
persist gives it. Later a third addition joins both heads.

| Stated times | B is told to name | B's key package | B's consent, at once | After the join |
|---|---|---|---|---|
| B later | B's addition | the person | counts for the person | still counts |
| C later | **C's addition** | **nobody (`kid_not_of_iss`)** | **not counted at all; nothing listed as waiting** | **still not counted** |

- Signing the consent under B's own name (row 11c) gives the same two results. With C later the consent speaks for B alone.
- A consent already written this way doesn't recover when the heads are joined. B has to sign it again.
- After the join `mls_signer_voice(B)` names the joining row in both orders.
- Function: persist `ask::consent::refs_of` (`src/ask/consent.rs:277`) takes the newest occurrence row by stated time and
  never checks that it seats the signer. `consent_refs` and `mls_signer_voice` both read it.

## Where the page and CC's text differed

CC settled all three the way the page has them, so the expected answers stand.

1. Two additions at one head that each met the count are both in (D11). CC drops the rc24 sentence in 3.3.6.4 that seats
   neither. Two that landed by the ONE-DAY path: neither is in until one is signed again on top of the other.
2. The target's own yes to its removal counts (D4). Today's code doesn't count it.
3. The list of owner acts in 3.3.6.4 is examples only. Accepting an invitation, voting, moderating and leaving a room are
   owner acts, for any live device (R1).

Case for later: two additions at one head, both landed by the one-day path, seat neither. It can't run before Kernel's
release, because persist doesn't read a list's window rows yet.

## Other gaps in persist seen while writing these

- `ResignRefs::PublicRoom` has no voice, so a device leaving a public room can't name its list head or a removal. Rows 4 and 5
  for "leave" are therefore really row 8b.
- `RoomAct::refs` (`src/ask/moderation.rs`) writes only `RoomVoice::Private`; a `RoomVoice::Roster` is dropped without an error.

## Not run yet

Lost-device stories beyond the above; E1 to E3 and the MLS cases; a second device's key package with and without the link.
