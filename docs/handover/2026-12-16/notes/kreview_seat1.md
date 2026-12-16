# Kernel review, seat.rs first half: key comparisons against the person

Source: kernel-v0.7.3, `crates/ciris-kernel/src/seat.rs`. Text: Constitution rc24, parts 2 to 5.
Everything here is READ. Nothing was built or run. PRIVATE.

## 1. What the two sides are

| Thing | What the caller is documented to pass | Evidence |
|---|---|---|
| `signer()` | the KEY that signed (`kid`), as an identity reference. Never the person. | WIRE_MAP.md:59-60 ("`iss` ... Not `Row::signer` [G1]"), :114, :132, :502 |
| `cosigners()` | KEYS (`kid` of each further verified statement) | WIRE_MAP.md:115, :518 |
| `to()` on a member, duty or founder seat | the PERSON (the identity reference, i.e. the genesis key); in a private room the VOICE (its first room key) | WIRE_MAP.md:513 (`member`, `members[].key`, `sub`); CC 2.6.1.4 roster table: "The member's identity, never an occurrence"; ADOPTING.md:838 "seat a room's member as its person's genesis key ... and a device key of that person signs for it" |
| `to()` on a self-roster, voice-roster or `registered` row | a KEY (the occurrence key, the registered key) | WIRE_MAP.md:513 |
| `to()` on an owner-binding | a KEY (the `kid` of the owner's statement); the person is `author()` | WIRE_MAP.md:513, seat.rs:203-208 |
| `Live::k` | a copy of an element of `to()`, so whatever the seat's `to()` is | seat.rs:4153-4160, 4342 |

So the caller has NOT mapped the signer to its person, and is told not to. On a room seat, `signer() == k` compares a
key with a person. It is true only for the first device. The crate's own rule (ADOPTING.md:841-842) is: "Only key-life
rules read a key itself (its own revocation, its records); who-signed rules read its person."

Text that decides most places:

- CC 3.3.6.4: "Any live roster key signs *as the fedID* for every owner act ... Nothing is reserved to the genesis key."
- CC 4.5.13 (One vote per person): "a withdrawal (CC 2.4.1.1 rule 1, the author's own, which any key of the same
  fedID signs)"; private room: "the author's own withdrawal is signed under any room key of the same voice."
- CC 2.6.1.4: a resignation's `author` is "The leaving member, who alone signs; equal to member". `author` is an
  identity, not a `kid`.
- CC 2.7.5: "Any bound voice ends the relation alone, and no third key ends it without a cut."
- CC 2.6.1.7, a CONDITION on every fix: "A row that leaves its signer's chain or occurrence out of its past does not
  speak for the identity." A second device is read as the person only where its occurrence is in the row's own past. In
  a private room `refs.also.voice` puts it there. In a public room the row must reach it (for example under `cites`).

CC 2.4.1.1's rule 1 says "the key that signed `T` (`T.attesting_key_id`)". That looks like a key rule, but
`attesting_key_id` is the wire member `author`, an identity; CC 4.5.13 reads the same rule by person; and the crate's
`withdraws.rs` reads rule 1 as "any key of the author". seat.rs is the lane that differs.

**Partly known upstream.** CHANGELOG.md:1547 (0.5.1 limits) says "A resignation is matched by its signing key".
WIRE_MAP.md L-RK5 states the same for a voice and names the target: "a resignation signed by any live room key of the
voice ends the voice's seat", "fixed in 0.5.3". At 0.7.3 the code still compares keys (3484, 3512). I found no note of
the other consequences below.

## 2. The three failures that matter most

**A. After a person loses their first device, they cannot leave, lay down a duty, accept a seat, or be admitted.**
Every one of those gates wants the signer to BE the genesis key (3484, 3512, 8909, 9313, 10429). CC 3.3.6.4 lets a self
evict its genesis key and keep its name. From then on no legitimate key matches. Today the person can only be removed by
others. (WIRE_MAP.md says this of a voice; it holds for a public-room person too.)

**B. A founder's second device can end every founder's seat (3745, second arm).** See 3745. This one is not stated
anywhere I found, and it is the worst in the listed range.

**C. An author can reverse the takedown of their own content from another device (1963, not on the list).** See section 4.

## 3. The listed places

### 2777 `overseer_cut` (and 2782) - comparison WRONG in form, harmless today; the fault is at 2719
- Left: `wr.signer()`, a key. Right: `k`, from `countersigners` (2719): a SIGNING key of the act that also equals the
  official named or a seated `review` holder. So `k` is both the kid and the seat's name: always a first device.
- Second device: an overseer who withdraws their review seat from a second device is refused at the gate (9313), so no
  such row reaches 2777. The hole would open when the gate is fixed: the ex-overseer's countersign would go on counting.
- **The live fault is 2719**: `off == Some(k) || overseers.contains(k)` with `k` a kid. The designated official
  countersigning from a laptop is not eligible. Worse, 2210 then requires EVERY voice on the row to be the officer or
  an eligible countersigner, so that extra statement makes the whole act conclude nothing.
- Text: CC 4.4.3.12: "That key is the designated official the record names ... or a holder of `review`", and "Counts
  are over persons: two officer keys of one person are one officer." With CC 3.3.6.4 above.
- The other direction is right: 2707 removes the officer's own other devices by person (`officer_key`).
- Fix: in 2719 map each outside key with `pp.voice(k)` and return the seat's name; 2757 then compares names; in 2777
  compare the withdrawal's person (helper in section 5). 2782 compares two seat names and is right.
- Refutation tried: "That key" could mean one exact key. Rejected: the record names an identity reference, and the
  sentence before the model note counts persons.

### 3036 `signed_by` - the function is RIGHT; several callers use it WRONGLY
- It answers exactly "did key `k` sign this row". Keep it. The fault is asking it about a person.

| Caller | `k` is | Verdict |
|---|---|---|
| 4154 seat walk, and through it 4071 and 3257 (does the offer carry the holder's consent) | person | WRONG. A duty conferral the holder signs from a second device seats nobody. CC 4.5.4: such a seat "is accepted by the holder's own statement over the same payload." |
| 4301 the owner's signature on an agent's duty seat | kid of the owner's statement on the binding | WRONG. The owner bound the agent on the phone and cosigns the duty on the laptop: the seat does not stand. CC 3.2: "Any live key of the owner's roster signs as the owner." |
| 9313, 3387, 3430, 4060 withdrawal and its consent | the withdrawing kid against signing kids | WRONG for a second device, as at 3745 |
| 9928 a pending offer by the lone holder | person | WRONG, small: an offer the new holder signed from a second device still blocks the lone holder's next conferral |
| 4367 self-roster addition | key | RIGHT: a key's own proof of possession |
| 1640, 5207, 10562, 10776 | person, through `seat_scopes` | same fault as 4154 wherever the row is a founding record |

- **Founding records: CANNOT TELL for a public room.** CC 3.1.3.2: "A founding record seats a listed member iff that
  member signed the record", and any live roster key signs as the member. But the first version carries no `refs` (CC
  2.6.1.4: `refs` "on every version after the first"), so it cannot hold the device's occurrence in its past, and CC
  2.6.1.7 then says the statement does not speak for the identity. The code's answer (not seated) fits that reading.
  The text should say it. In a private room WIRE_MAP gives the founding row `also.voice`, so there it would be WRONG.

### 3390 `consented` - WRONG
- Left: `a.signer()`, the key that signed an acceptance. Right: `k`, which its callers pass as the WITHDRAWAL's signer
  (3454, 3485), also a key. So it asks "was it the same device", where the text asks "was it the same member".
- Scenario: Ann accepts from her phone and resigns from her laptop. The resignation is read as made by someone who never
  consented, so it ends nothing. Today it is also stopped earlier: 10429 refuses an acceptance not signed by the genesis key.
- Text: CC 4.5.13 ("which any key of the same fedID signs"); CC 2.6.1.4 (author "equal to member").
- Fix: pass the seat's name as `k` and compare by person.
- Refutation tried: a decline must not end a stay. True, but a decline is by a person who never consented, not a device.

### 3745-3749 `off_ended` - WRONG, both directions
Sides: `w.signer()` is a key. `k` and `o.to()` are persons (room seats) or keys (self-roster seats).

**3745 first arm, and 3749 (a twin seating): the second device is refused.** Ann's laptop withdraws her acceptance or lays
down her duty. `withdrawal_admitted` (9313) already answers no, so the row concludes nothing; if it did conclude, 3745
would not match. She stays a moderator. For 3749, withdrawing a twin seating of the same election fails the same way.

**3745 second arm: the second device is read as the CONFERRER.** The arm says: a withdrawer not listed in `to`, on an
offer that is not counted and is no duty seat, ends the offer for EVERY key it seats. A person's second device is never in
`to`.
1. Founding record F: `to` = [Ann, Bob], `Conf::Own`. Signer Ann; cosigners Bob and Bob's laptop B2 (or B2 alone).
2. B2 withdraws F, or lays down `moderate` by a withdrawal of F with that scope (the form WIRE_MAP N2 gives a lay-down).
3. Gate: `signed_by(F, B2)` is true, so 9313 admits it. F is the room and is named, so the head check (10463) passes.
4. For Ann: `w.signer() == k` is no; `!to.contains(B2)` yes; `Conf::Own` is not `Group`; `eq(F)` is false because
   `duty_seat` returns false for a founding row (3324). **Ann's seat ends.** So does every founder's.
With no scope the room is emptied. With scope `moderate` every founding moderator is laid down, and the room locks. If
Bob's first device does the same, only Bob's seat ends. A stray cosigner who is nobody's device has the same power. The
code closes this for owner-bindings only (3743: "a cosigner presented beside them ends nothing").
- Text: CC 2.7.5: "no third key ends it without a cut"; CC 4.5.4: "no holder unseats a lone one"; CC 2.4.1.1 rule 0:
  "a quorum's act is undone only by a quorum."
- Refutation tried: (a) does the founding row conclude with an extra cosigner? Yes, 10329 returns `is_offer`, and the
  gates before it read no cosigner list except for agents. (b) Would the caller drop B2? No: the duty is only that
  cosigners are "keys whose own statement over the row's payload the store has verified" (ADOPTING.md), and B2's is. (c)
  Is it `stale` or cut? 3699 takes every concluded withdrawal. (d) A store's door MAY refuse a one-signature
  `withdraws` of a cosigned row under rule 0; the crate does not ask for that, and a lay-down needs the same shape. So the
  reach depends on the store, but the crate's answer is wrong. This one deserves a test first.
- The holder-ends-own arm is RIGHT where the seat is a key's (self roster, voice roster, `registered`): the person map
  already returns keys there (`Persons::keys`).
- 3744 `binding_voice` reads the person and is the pattern to copy, with one fault (section 4).
- Fix: first arm and 3749: compare by person over the withdrawal's own past (`past_rows`, 9323). Second arm: not where the
  withdrawer's person is in `to`, and never on a founding row.

### 4959 `count_holds` in `fold_of` - WRONG in form; I found no way to reach it with a second device
- Left sets `seated`, `union`: persons. Right: `r.signer()`, the key that signed an uncounted offer.
- The line means "the conferrer is seated in the fold, or was never in question". For a second device
  `!union.contains(signer)` is always true, so the check is skipped. The second device would get MORE than the first: an
  offer by someone another tip removed would hold.
- Reachability: an uncounted offer by a second device is refused earlier (10350, 10944, 10714). Root offers are by
  someone outside the group, where the second arm is right. So it is latent, and opens when those gates are fixed.
- Text: CC 2.7.8: a key one line admits and another removes is out; CC 3.3.6.4 for the person.
- Fix: map the signer with `Persons::over(..).voice` over `r`'s past, then compare. The branch below it (4998) does this.

### 5514-5567 `removal_in_force`
`m` is the remover. 8086 makes it a seat name, so always a first device. `duty` is a set of seat names.

- **5506, the line that feeds 5514 - WRONG, both directions.** `duty.contains(qr.signer())`.
  (1) Bob holds a duty and receipts Ann's removal of an agent from his laptop: no receipt. When Ann later leaves the
  duty, the agent is back in the room. (2) `duty.remove(m)` (5489) sets the remover apart by key. If one person holds two
  seats in the room (a device seated under its own name before it joined the person's roster; the crate's person map is
  built to merge that case), the second receipts the first's act. Text: CC 2.4.1.1: the receipt is "never the act's own
  signer's". The counted receipt does this properly: 5245 sets the remover apart with `pp.count(.., &[xr.signer()])`.
  Case (2) needs the double seat, so it is narrow.
- **5514, 5518 - RIGHT as long as 5506 stands**: the signer is then a seat name, as `to()` is. When 5506 is fixed, pass
  the seat name here, or the end of a receipter's seat stops voiding receipts made from a second device.
- **5538 `lifts` - WRONG, narrow.** `!t.to().contains(er.signer())` is meant to say "the conferrer, not the holder". A
  holder's second device that signed the offer passes as the conferrer, so a holder's own end lifts receipts. CC 2.4.1.1: "An
  end by the one whose standing it is lifts nothing." The door should refuse it first (`lifts_on_own_end`), and the end must
  also pass 5567, which excludes rooms with duty holders. Fix: exclude every key of a person in `to`.
- **5566, 5567 - WRONG**, the same two arms as 3745. In a room with duty holders, the second device's withdrawal is
  neither the holder's nor the conferrer's: ignored.
- **5569, 5570, 5573 - WRONG, same cause, refused at the gate today.** An acceptance or resignation from another device is
  not seen as the remover's. If only the gate is fixed, an ended moderator's lone removals would stay in force. Fix together.
- Fix for all: carry `m` and the holders as names; map every signer with one person map over that row's past; use
  `apart_keys` for the remover. 5599 has the same comparison (an acceptance after the end).

### 5760 `revoked_itself` - RIGHT
- Both sides are the same KEY: its `registered` seat, over itself, signed by itself.
- A second device cannot revoke another key this way, and must not. The person's remedy is the roster's eviction.
- Text: CC 2.4.1.1: "Only the key's own revocation ends its liveness"; CC 2.7.5: "no row of another key enters that reading."
- Not about persons: 5832 also requires that the row is not counted (`conf() != Group`), and says it is "the one
  definition". 5760 and 6789 omit that clause. I did not find a counted row of this shape that concludes.

### 5831 `registered_self_unseat` - RIGHT
- Same comparison and text. The extra clause (lone act) is correct.

### 6789 `Persons::over_fresh`, the revoked set - RIGHT
- `to`, `obj` and `signer` are one key. It also must be a key reading: it feeds the person map, so it cannot use it.

## 4. Similar comparisons nearby, not on the list

| Line | Finding | Direction |
|---|---|---|
| **1963** `reconsideration_rule` | WRONG. `act_targets` returns the KEY that signed the content (1851). An author who holds `review` posts from a phone and signs the reversal from the laptop: the check passes and the takedown of their own content is reversed. CC 4.5.4: "A reviewer is recused from a reconsideration of an act they took, of an item they authored or reported, and of an act that names them." Fix: `pp.apart_keys(targets)` against the reviewer's person. The same function does not check "an act they took" at all, by key or person. | 2 |
| **9347** `binding_voice` | WRONG after a genesis eviction. It compares `voice(signer)` with `voice(author)`. For an evicted genesis key `voice` is `None` (6845), so no live device can withdraw the person's owner-binding, while 9340 still accepts the evicted key itself. CC 3.3.6.4: "The string survives as the self's name if that key is later evicted." Compare `voice(signer)` with `member(author)`. | 1, and an ended key keeps a power |
| **10429** Accept gate; **8909**, 8855, 8840, 8869 admission replies | WRONG. An acceptance, a decline, and the withdrawal of a reply or of a proposal count only from the same key. 8889-8892, in the same file, already lets a device EMIT a proposal for its person. | 1 |
| **9313** `withdrawal_admitted`; **3484**, **3512** resignation; 3435, 7641-7664, 7660-7661, 10818 | WRONG, the same cause as 3390 and 3745. | 1 |
| 8086 `lone_removal`; 1925 `lone_act_rule`; 1973; 10350; 10928; 10944; 10955 | WRONG. A moderator, a duty holder or a reviewer can act only from the first device. | 1 |
| 1887 release of a quarantine | WRONG by CC 3.3.6.4. "only the holder that withheld releases it": a holder is a person. | 1 |
| 8274 counted receipts `m.contains(qr.signer())` | WRONG. A member's receipt from a second device is missed; two seats of one person would count twice. | 1 and 2 |
| 7156, 7174 `void_changes_in` | CANNOT TELL. Voices are filtered by key against seat names, so device voices drop out of the fork test. I did not work through the rule. | - |
| 2325 `one_batch` | CANNOT TELL. The ruling quoted says "One key's". | - |
| 3156, 3165, 5805 the reader's own line | RIGHT. The line is per device by design (ADOPTING.md:272). | - |
| 6847 a genesis key that revoked itself silences every device | CANNOT TELL, worth a ruling. Deliberate in the crate (ADOPTING.md:886). But CC 3.3.6.4 says "The genesis key is roster key one and nothing more" and calls a special genesis key "a single point of loss". | 1 |
| 5319 agent removing agent | RIGHT. An agent's key is its own voice. | - |

**An evicted genesis key.** Because `signer == k` holds for the bare genesis key, 3512, 9313 and 10429 do not ask whether
the self has evicted it. ADOPTING.md:842 warns of exactly this: "must never treat kid == the identity's thumbprint as
proof that the key speaks for the person". So a stolen first device that was evicted may still resign its owner from
rooms. I could not determine whether the store's statement check (CC 2.6.1.8 step 8) always stops it.

**Not about devices, found on the way (10533 `end_of_ended`).** In a room with duty holders, a lone conferrer's withdrawal
of its own duty offer concludes but ends nothing (3736-3739). `ends_of` (10510) still lists it as an end of the holder's
seat. So the holder's LATER lay-down, with that withdrawal in its past, is refused as a second end, and the holder keeps the
duty. Resigning from the room still works. By reading only; it needs a run before anyone relies on it.

## 5. The smallest change

One helper, used at every "did the holder sign this" place:

    /// key `s` speaks for the seat's holder `k`, over the row's own past
    fn speaks_for(pp: &Persons<'_, R>, s: &R::Key, k: &R::Key) -> bool
        { !pp.voices(&{s}, &{k}).is_empty() }

- `Persons::voices` (6939) exists and is what `proposal_vouched` uses (8892). Build `pp` with
  `Persons::over(past rows, law, spec, Some(obj), kv)`. With `Some(obj)` a self roster, voice roster or key object
  compares keys, so those seats do not change.
- It compares `voice(s)` with `member(k)`, so it works after a genesis eviction, and it refuses the evicted key. Do NOT
  keep `s == k ||` in front of it for a person's seat. Keep `s == k` for an agent's key.
- Setting a person apart: `Persons::apart_keys` (6926), as 5245 and the recall do.
- Cost: inside `Seats::build` a person map builds seats again over a strict past. `binding_voice` already does so, so it
  ends, but use `over_in` with the cache.
- **Fix the gates and the readings together.** Today the gates (9313, 10429, 3512, 8086, 10944) hide the faults at 2777,
  3390, 4959, 5514 and 5569-5573. Opening a gate alone creates rows that conclude and end nothing.
- The 3745 second arm needs its own change (never on a founding row). It does not depend on the rest and can go first.
- The Python model has the same expression (`models/causal_kernel/seat.py:2908`), so model and crate agreeing is no
  evidence here. Fix both.

## 6. What I could not determine
- Whether stores put a public-room signer's occurrence in each row's past. Without it no fix helps that row.
- Whether a store refuses a one-signature withdrawal of a cosigned founding record before the crate sees it.
- How often one person really holds two seats in a public room. Nothing in the files I read forbids it in the crate.
