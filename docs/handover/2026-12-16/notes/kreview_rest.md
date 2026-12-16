# Kernel review: election, amendment, trust_rows, conferral, route, content; and the two-device loss

Source: kernel-v0.7.3, `crates/ciris-kernel/src`. Text: Constitution rc24. PRIVATE.
**Everything here is READ. Nothing was built or run.** Where I cite a fixture, I read its committed JSON; I did not
replay it. Companion report for `seat.rs`: `kreview_seat1.md` (I agree with its reading of the two sides).

## 0. What the two sides are

- `signer()` and `cosigners()` are the KEY that signed (`kid`), never the person (WIRE_MAP.md:1022 G1, :60).
- `to()` of a member, duty or license seat, an electorate, and a removal's `target()` are the PERSON, named by the
  genesis key, i.e. the FIRST device (WIRE_MAP.md:513, :672; ADOPTING.md:838).
- On a self roster the seats are keys.
- The crate's own rule (G1): "Only key-life rules read `kid` itself; who-signed rules ... read persons(`kid`)."

So `signer() == person` holds only for the first device. One general attempt to refute every WRONG below: an older
sentence in ADOPTING.md ("The signer of every row is the voice") would make raw comparisons right. G1 withdraws it ("One
signer everywhere"), and the key view would break under it, because it looks up ends by `kid`. The refutation fails.

Text used most:
- T1, CC 3.3.6.4: "Any live roster key signs *as the fedID* for every owner act ... Nothing is reserved to the genesis key."
- T2, CC 4.5.13: "a withdrawal (CC 2.4.1.1 rule 1, the author's own, which any key of the same fedID signs)".
- T3, CC 4.5.13: "There is **one ballot per person** however many keys they hold".
- T4, CC 2.4.1.1: "The roster's eviction ends the key's voice for every row the eviction does not reach".
- T5, CC 3.3.6.4: "While a proposal is open or contested, nothing it would change has changed."

Condition on every fix (CC 2.6.1.7): a second device speaks for the person only where its occurrence is in the row's past.

## 1. The findings that matter most

1. **A contested lone eviction still evicts** (part 2, F1). `Seats` takes any concluded `landed` landing and never asks
   for the recount. The committed fixture `tests/fixtures/seat.json` pins the wrong answer.
2. **The thief with the FIRST device silences the person at once** by revoking that key (part 2, F4).
3. **One wire row cannot be presented for both paths** (F2). Presented as WIRE_MAP says, no lone landing takes effect.
4. **After a lone eviction the stolen key still speaks in three readings** (F3).
5. **An evicted first device still votes and declines as the person in an election** (election 1039, 1045).

## 2. PART 1: every place

### 2.1 seat/election.rs

**322 `vacancy`** `SeatKind::Withdraw => holders.contains(wr.signer())`
- Left: holders of the seat the election gave (persons). Right: the withdrawing key.
- Second device: the winner lays the duty down from the laptop; not seen as an end of the seat.
- WRONG in form, no effect alone. T2. The later before/after comparison reads the live seats, and the seat walk itself
  ends a seat only for `w.signer() == k` (`off_ended`, seat.rs:3745).
- Refutation tried: "the raw test does harm". It does not today, since the root fault hides it.
- Fix: match by person, together with the seat walk. If only the seat walk is fixed, `superseded` (818) misses the end and
  the old election could seat the holder again.

**420 `election_row`** (a member's leaving) `el.contains(q.signer())`
- Left: electorate (persons). Right: key.
- Second device: the member resigns from the laptop during an election; they stay a voter and a candidate.
- WRONG, inherited. CC 3.1.3.2: a resignation "that no key of the member it names signed is refused", so any key of the
  member may sign it.
- Refutation tried: CHANGELOG.md:1547 states it as a limit ("one signed by a device key ends nothing; resign under the
  genesis key"). A known limit is not the text's rule, and it is impossible once the first device is lost.
- Fix: person map here and in `stay_end`'s readers (seat.rs), together.

**428 `election_row`** (ballots, declines) raw test first, then `persons_of`
- RIGHT for a live second device: it is found through the person map. T3.
- Caveat: an evicted FIRST device's key is still the person's name in `el`, so it passes without the map. See 1039.

**493 `view`** `ballots.iter().any(|b| b.names().contains(&e) && at.contains(b.signer()))`
- Left: members at the cited end (persons). Right: the ballot's key.
- Second device: if the only ballot naming an end was cast from a second device, that end is dropped from the seating's set.
- WRONG, low. T3. Refutation tried: "dropping an end changes no winner". Mostly so; it changes which lay-downs and forks
  are read, and I found no case that flips a winner.
- Fix: `!persons_of(rows, {b.signer()}, &at).is_empty()`.

**1039 `count`** (decline) `None => el.contains(d.signer()).then(...)`
- The map is asked first; the fallback takes the key as the person where the map said "no voice".
- An evicted first device is exactly that case: `Persons::voice` gives `None` (seat.rs:6845), and the key IS the name in
  `el`. The thief's decline takes the person out of the candidates.
- WRONG (the decision falls to a key with no voice). T4. ADOPTING.md: "A genesis key its roster evicted is no voice of
  the person the room seats under that identity".
- Refutation tried: does the key view (1023, `okk`) already drop it? No. key_end.rs:305: "An eviction from the person's
  self roster is NOT an end here". Is the fallback needed for keys in no roster? No: the map returns such a key as itself.
- Fix: delete the fallback.

**Same function, not on your list:**
- **1045 `who`** `if voters.contains(k) return Some(k)`: same fault for ballots. The thief's ballot counts as the person's,
  or disagrees with theirs and cancels it. WRONG. Fix: drop the early return.
- **608-621 `closure::who`** `.unwrap_or_else(|| k)`: same fallback for receipts. WRONG, low.
- **1069** `won == winner && r.signer() == winner`: a winner who signs the acceptance on the second device is never
  seated. WRONG. CC 4.5.13: "The winner accepts by their own row, as a member accepts an invitation". Worst: after the
  first device is lost, the person can win and never take the seat. Fix: compare `pp.voice(r.signer())`, and let the seat
  walk take the seating by person.
- **441, 762, 1030** a ballot's withdrawal counts only from the key that cast it. WRONG by T2, since ballots are "folded
  exactly as a vote is". Worst: a thief's ballot on the stolen device disagrees with the owner's, the person has no
  ballot, and the owner cannot withdraw the other one. Refutation tried: rule 1's "the key that signed `T`"; its wire
  member is an identity (`attesting_key_id`), and T2 reads that same rule by person. `window::own_withdrawals` has the
  same fault.
- **189 `one_stay`**: same signer on two lay-downs. No effect today; move to persons with 322.
- **767** forks grouped by signing key: RIGHT. Two devices do not share a chain; the tally handles disagreement.
- **586, 946, 1023, 1058** key-view calls: RIGHT, they are about the key's life.

### 2.2 amendment.rs (one signer comparison)

**259 `admit`** `seats.seat(head, r.signer(), r.domain())`
- Passes the response's key to the caller's closure. ADOPTING.md:1307 gives the closure as `seat::deferral_seat_at(.., k, d)`
  with no mapping. That compares `conferrer == *k` and `recs.k == *k` (seat.rs:4713), both persons.
- Second device: the agent's steward approves an amendment on the laptop; the answer is `Unseated`.
- WRONG as documented. T1 ("must accept a live roster key" where the gate asks for the owner or steward); CC 4.3: an
  approval "is signed by the conferrer or by the person holding the unscoped seat".
- Refutation tried: a caller could map in the closure. Nothing tells it to, and `links` (seat.rs) also wants
  `at.signer() == &conferrer`, so a seat conferred from the laptop fails inside the crate too.
- Fix: map `k` with `Persons::voice` inside `deferral_seat_at`, and the same for `at.signer()`.
- Direction 2: none found. `subject()` comparisons are about the agent, not a signer: RIGHT.

### 2.3 conferral.rs (three)

**289 `key_cut`** `m.target() != Some(r.signer())`
- Left: the member removed (WIRE_MAP.md:672, person). Right: key.
- Second device: a removed co-holder's late receipt, signed on the laptop, is not cut and can keep an ended act in force.
- WRONG, direction 2 in effect: the removal reaches one device of the person. CC 3.1.3.2: "A row of that key concurrent
  with the removal counts at its own head and is not in force from the removal's head on".
- Refutation tried: the caller's `role` closure can map persons, but `target()` is compared with no closure.
- Fix: a `same_person` closure on `Standing`, used here and at 358.

**325 `role`** `(st.role)(r.signer())`
- CANNOT TELL: the caller supplies the map and its doc says only "Who each key is to the standing".
- The crate's own two callers do not map: standing.rs:464 (`Some(k) == owner`) and seat.rs:1778 (`*x == k`). For the
  owner that is WRONG by T1: the owner's receipt from a second device reads `Other` and keeps nothing.
- Fix: say in the doc that the caller maps; map in standing.rs.

**358 `say`** `q.signer() == e.signer()`
- The ender's own receipt of the act. Receipt on the phone, end on the laptop: not "one say".
- WRONG, small: the act reads as made at a later head (not counted) instead of counted and out of force. It is not in force
  either way. CC 2.4.1.1: "Where the ender holds a clean receipt of such an act concurrent with the end, the act counts".
- Fix: as 289.

### 2.4 route.rs (four)

- **257 `binds`** the key's own statement is on its binding: RIGHT. It is proof of possession, a key matter.
- **340 to 364 `in_force`** `same = a == b` into `withdraws::admits`: CANNOT TELL. The device that signed another device's
  binding can withdraw it alone and its route is gone. Placements are single-signer rows (CC 3.3.6.4: "Each is signed by
  one live roster key, is answered by no vote"), so taking one back is allowed. Where the row is the self occurrence
  itself, CC 3.3.6 says "No single occurrence evicts at once with no window". Only a route is lost, the seat stays, and the
  device binds again. By T2 another device should be able to withdraw a placement; here it cannot.
- **374** `e.signer() == key`: the key retires its own binding: RIGHT (CC 3.3.6.4, "evicts nothing").
- **381 to 383** the genesis pair: RIGHT. "An evicted genesis key is not re-established by a later assertion of the pair".

### 2.5 content.rs (by group)

- **479, 493, 571 (first half), 593, 604, 646, 690, 702, 724, 732, 735, 781** `(seat.member)(signer)`: RIGHT. CC 3.1.3.2:
  "The member's own rows are those any key of that member signs."
  One thing I could not tell: whether the caller's closure must include EVICTED keys. If it uses `person_keys` (live keys
  only), an evicted key's earlier good rows leave the member's content altogether. The doc should say.
- **492** `(seat.counted)(signer)`: CANNOT TELL. It marks rows as the count's by signer, not by row. A member whose key
  also signed a counted row could have their own end read as the count's.
- **571 (second half), 605** `removes() == Some(signer)`: RIGHT, about the key removed.
- **655 to 658, 733 to 738** withdrawal through `same_person` closures: RIGHT, matches T2.
- **924 `same_author`**: RIGHT, the closure is by person.

### 2.6 trust_rows.rs (all)

- **135 `is_the_authority`** and **177 `speaks_for`** (person arms): a second device is looked up as a holder of scope `key` over
  `Obj::Key(person)`. WIRE_MAP.md:1026 (G5) says a self roster is presented "never `Obj::Key(identity)`, never scope `key`".
  So under the documented presentation the lookup is always empty. WRONG. CC 3.2: "any live key of the person's roster signs
  it as that person". Refutation tried: the fixtures pass (`trust_rows.json`, "(a) a live key of the reader's roster signs
  the reader's edge"), but they present a row `scope: key` over the person's key, the form G5 withdrew.
  Fix: `Persons::over(rows).voice(k) == Some(x)`.
- **174 `speaks_for`** (community) `duty.iter().filter(|k| who.contains(k))`: persons against keys. A duty holder who cosigns on
  the second device is not counted, so a valid community edge can fail. WRONG. CC 4.5.13: "a tally counts fedIDs". No
  double count: the loop is over persons. Fix: `persons_of(.., who, &duty)`.
- **161, 697, 729** `declared_count(.., &voices)`: it intersects voices with members raw (`count_of`). Same verdict and fix.
- **331 `line_of`** rows the reader signed: CANNOT TELL. The line is per device. ADOPTING.md:270 calls per-device protection
  a stated cost, but for the settler, not for this walk. I found no sentence on whose line it is. Two devices of one person
  can honour different licences.
- **505 `ended_for_reader_with`** ended seat's holder in the row's voices: RIGHT for a key evicted from a roster. For a removed
  MEMBER it is WRONG in form (the second device is not cut), hidden today because 174 and 702 refuse that device anyway.
  Fix it in the same change as those.
- **589 `owner`** `on_behalf().unwrap_or(Obj::Key(signer))`: WRONG. An edge accepted on the second device belongs to that KEY,
  and a walk that starts from the person never meets it. CC 3.2: "The acceptance edge is a person's row". Refutation tried:
  the caller could set `on_behalf` to the person, as the fixtures do; WIRE_MAP.md:583 maps it to "a group id" only.
  Worst: a person who lost the first device cannot accept a trust root. Fix: the person of the signer when `on_behalf` is absent.
- **661** (the edge's withdrawal): follows 177 and 589. A second device cannot un-trust a root: WRONG, the more harmful way round.
- **688, 723**: callers of 135, same verdict.
- **702, 708** `at.stands(r.signer(), "license", ..)`: seat holder is a person. A licence issued from the second device is
  `licensure_delegator_not_authority`. WRONG. CC 2.6.1.7: such a key "MUST sign as that identity". Fix: pass the person.

## 3. PART 2: exactly two devices, one stolen

Names: D1 made the identity, D2 was added. W = 86 400 s.

### 3.1 What the text requires (the same whichever device is taken)

| Step | Text (CC 3.3.6.4) |
|---|---|
| Owner, alone, at once | Signs anything as the person. Can PROPOSE the eviction. A count needs both keys. |
| Owner, alone, after W | Held row, then landing 24 h later by the owner's own instants. It lands only if the other key signed nothing and did not object. |
| Thief does nothing | Evicted after 24 h. ("Two keys, one lost: closes") |
| Thief signs any row, or objects | Refused. One objection is all of "the others". ("Two keys, one stolen: stalls") |
| Thief evicts the owner | Same path. It can sign proposal, held row and landing in one sitting: "The window's length is the concluder's own word." Any row the owner signs without the landing in its past makes it contested. |
| Thief adds a device | Same, but the owner's ordinary rows do NOT stop it. Only an explicit objection does. If it lands, the thief has two keys of three and evicts the owner by count, at once. |
| Both act together | Two evictions: contested, neither lands. Two additions: "seat neither key until both are signed again." Disagreeing votes: no voice. |
| Undo | "A landed eviction is a revocation, and nobody withdraws it." A further device is added by the remaining key alone. |
| Others read | Open or contested: "nothing it would change has changed"; both devices are the person. Landed: the evicted key's rows that the eviction does not reach count for no one. A reader who holds only the thief's rows reads the owner as evicted. |
| Private rooms | Each room's voice evicts its own room key, per room. An evicted room key is never seated again. |

Stated bound, not a fault: "That bound is stated so a person knows it: a self SHOULD hold three keys."
So the owner's practical duty in the stalemate is to object to every proposal they did not make.

### 3.2 What the code does, step by step

1. **Propose.** `seat_rule_with` concludes a self-roster change as a proposal; `quorum_standing` reads it Open at one of two.
   Matches the text.
2. **Object or assent.** `answer_keys`, `quorum_read`: one `raised` from the other key is Refused. Matches.
3. **Held row and landing.** `window::rule_with`: roster key only, own held row, 24 h between its two instants, target silent.
   Matches. `window::outcome` recounts concurrent rows and answers Contested. Matches.
4. **Roster after the landing.** `Seats::build_r` (3938 to 3970, and 4350 for additions). **Does not match: F1, F2.**
5. **Who the key speaks for afterwards.** `Persons::voice`, `author_person_at`, `key_evictions`. **Partly: F3.**
6. **Key revocation by the thief.** `Persons::voice`. **F4.**
7. **Leaf and room key removal.** `mls::members_for_commit`, `room_removals`. **F3.**

### 3.3 Faults found on the way

**F1. A contested landing still changes the roster. WRONG, high.**
- `build_r` collects `landed0` from every concluded row whose `landing()` says `landed`. It drops only mutual evictions. It
  does not call `window::outcome` or look for a concurrent objection or a concurrent row of the target. The loop for
  additions (4350) is the same.
- Scenario: the thief signs proposal, held row and landing at once. The owner is active and has signed rows the thief left
  out. The text says contested and the owner stays. The crate's roster drops the owner. The thief is then the only key
  and can add others alone.
- Evidence in the repo: `tests/fixtures/seat.json`, `scenarios[74]` (counting from 0; three-key rosters): d3 evicts d1, d1's row `n` is concurrent, `windows` is
  `contested`, and `recs` holds only d2 and d3. Scenario 66 does the same with TWO objections. 43, 79, 264, 266, 268 and
  277 likewise.
- Refutation tried: (a) the landing does not conclude: the fixture says it does. (b) The cut voids it: only a removal or
  another landing cuts. (c) The adopter withholds it: ADOPTING.md:40 says "the lone eviction lands only under recount", an
  intent I found in no instruction to withhold the row, and ADOPTING.md ~872 says to present the landing and that it "is
  the counted change it proposes". (d) Maybe intended: T5 forbids it.
- Fix: in both loops keep a landing only where the window's outcome for its opener is `Landed("landed")`.

**F2. The same wire row needs two presentations. WRONG, high if WIRE_MAP is followed.**
- WIRE_MAP.md:272 presents an eviction as an `Unseat` with policy `self_roster_evict` AND as the window's opener. `build_r`
  (3776 to 3788) marks such a change stale while its COUNT is not met, with every row built on it. The landing is built on
  it, so the landing is stale and is skipped at 3941. The lone path then never takes effect, and at two keys it is the only
  path: a lost device can never be removed.
- It also voids, in the seat lane, any other row with the open proposal in its past, in any room: one unanswered proposal
  can make the person's later votes and admissions count for nothing. T5 forbids that too.
- Refutation tried: every lone-path case in the fixtures presents the opener as kind `open` (`SeatKind::Other`, no policy),
  which avoids this but then the count path cannot read it. I found no test with one row doing both.
- Fix: count a change as landed if either path landed it; void only rows that NAME it as a head, not all descendants.

**F3. A lone eviction is missed by three readings. WRONG, medium to high.**
- `key_evictions` (6220), `evicted_from` (5768) and `self_roster_ends` (8286) look only for an `Unseat` whose count landed. At
  two keys every eviction is a landing, so none sees it.
- Effects: `author_person_at` still gives the person for a consent grant the stolen key signs afterwards, if the thief leaves
  the eviction out of its past; and `mls::members_for_commit` can keep the stolen device's leaf, since `key_evicted` is false.
- T4 decides. Refutation tried: `person_keys` and `room_removals` do read the landing, so the older reading of the group is
  right and a `room_removals` caller is told to act. The two readings above are not covered by that.
- Fix: one function listing a roster's landed evictions of both kinds, used by all three.

**F4. Revoking D1 silences the whole person. WRONG by the text's principle, high.**
- `Persons::voice`: `[g] if !self.revoked.contains(g) -> Some(g)`, else none. `person_keys`: "A person whose genesis key
  revoked itself has no live key." So the thief with D1 signs one row, needs no window, and D2 speaks for nobody. D2 cannot
  evict D1 to get the voice back, because the test ignores eviction.
- Text: "Nothing is reserved to the genesis key. A special genesis key would be a single point of loss"; and a key's own
  revocation "evicts nothing: a seat in a self roster ends only by the roster's count".
- Refutation tried: VECTORS and CHANGELOG show it is deliberate, and I found no sentence in rc24 for it. One honest
  difficulty: a revocation with no `revoked_after` makes "every row the key signed ... void", and D1 signed the row that
  added D2. Read strictly, that too ends D2. With a `revoked_after` the rows stand and only the code silences D2. The
  Constitution should say whether revoke-all reaches the binding of another device.
- The thief with D2 cannot do this: revoking D2 ends D2 only.

**F5. Restoring D1 after its eviction.** ADOPTING.md lets the roster re-admit an evicted genesis key by count. The text: "An
evicted genesis key is not re-established by a later assertion of the pair." route.rs follows the text. CANNOT TELL whether
a counted re-admission is "a later assertion".

### 3.4 First device stolen (owner holds D2)

This is for rooms that seat identities. In a private room the same split follows whichever device made the voice's FIRST
room key there, which need not be D1.

- Owner can: vote, cosign, consent, propose, object.
- Owner cannot, because of the key-against-person comparisons: accept an invitation, resign, lay down a duty, moderate alone,
  take an elected seat, approve as a steward, issue a licence, accept or drop a trust root.
- Thief can do all of those, at once, as the person: accept and leave rooms, lay down the person's duties, un-trust roots.
- Thief can also end the person's voice with one revocation (F4), or evict the owner with forged instants (F1).
- After a clean eviction of D1 (thief silent 24 h): the owner still cannot do the listed acts, from any device, ever.
  The person can only be removed by others. The evicted D1 still votes and declines in elections (1039, 1045).

### 3.5 Second device stolen (owner holds D1)

- Owner can do everything the crate allows a person.
- Thief can: vote, cosign and consent as the person; cancel the person's votes and ballots by disagreeing, which the owner
  cannot withdraw (441, 1030); evict the owner with forged instants (F1); add a device unless the owner objects.
- Thief cannot accept or leave rooms, lay down duties or moderate. That is an accident of the same fault, not protection.
  **Fixing part 1 gives the thief with D2 these powers too**, as the text intends. F1 and F3 should be fixed first or together.

### 3.6 Where the code has no answer

- No function tells a client "you hold two keys and one is contested: object now". `quorum_standing` and `window::outcome` each
  give half of the state; nothing joins them into the text's open / contested / landed / refused.
- A self-roster eviction does not name the person's room keys. Nothing lists which private rooms still need one.
- A two-key stalemate has no exit in text or code. That is the stated bound.

## 4. Order I would fix in

1. F1 (recount), with a two-key case: forged instants, owner active.
2. F2 and F3 together: one list of landed roster changes.
3. F4: needs a ruling on revoke-all first.
4. Election 1039 and 1045: delete two fallbacks.
5. The person comparisons, gates and readings together, with `seat.rs` (see `kreview_seat1.md` section 5).

## 5. What I could not determine

- Which presentation real adopters use for a self-roster proposal, so whether they meet F1 or F2. With one, F1; with the
  other, F2. I did not read persist's adapter.
- Whether a store puts each signer's occurrence in every row's past (needed by every person fix).
- Whether the Python model has the same faults. The fixtures come from it, so agreement between the two is no evidence.
