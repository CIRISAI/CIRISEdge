# Key versus person in seat.rs, second half

Read-only review. EVERY finding here is "read": nothing was built, run or tested.
Code: kernel/crates/ciris-kernel/src/seat.rs. Text: cc/part_{2,3,4}_*.md (file:line given).
All under <scratch>/kreview/.

## 1. Result

| Line | Function | Verdict | Direction | Reachable now? |
|---|---|---|---|---|
| 7065 (7059) | completing | WRONG | 1 | masked by 10429 and 10433ff |
| 7661 (7660) | left_in_past | WRONG | 1 | masked by withdrawal_admitted (9312) |
| 7764 | answer_keys | RIGHT | - | - |
| 9304 | owner_is_person | WRONG | 1 | yes |
| 9923-9930 | lone_offer_stands | WRONG against the crate's own rule; the text does not say | 2 (9923), 1 (9930) | 9923 yes; 9930 masked |
| 10342 | seat_rule, Conf::Own | RIGHT over a key; WRONG over a founding row | 1 | yes |
| 10350 | seat_rule, Conf::Seat | WRONG | 1 | yes |
| 10509 | ends_of | WRONG | 1, and it ends other people's seats on paper | mostly masked |
| 10818 | room_key_ended | WRONG | 1 (a final end is missed) | masked |
| 10928 | authority_gate_read | WRONG | 1 | yes |
| 10944 | lone | WRONG | 1 | yes, with another route open |
| 10955 (10964, last line) | ender | WRONG, low weight | 1 | yes, with another route open |
| 11130 | roster_change | WRONG | 1 (wrong label) | masked |
| NOT LISTED: 1963 | reconsideration_rule | WRONG | 2: a person judges the takedown of their own content | yes |

The most serious finding is the unlisted one, 1963 (section 4.1).

"Masked" means: the code at the line is wrong, but an earlier gate already refuses the device's row, so the line is
never reached with one. Fixing the gate alone makes the masked lines live. They must be changed together.

## 2. What each side is

**signer() and cosigners() are signing keys (kid), not persons.**
- WIRE_MAP.md:1022 [G1]: "The person is derived by the persons map"; "Only key-life rules read `kid` itself; who-signed
  rules (standing, counts by person, `author`, "any key of that member") read persons(`kid`)."
- ADOPTING.md ~579-584: present each row "with its signing key as signer"; "Do not collapse keys in the adapter."
- ADOPTING.md ~838-842: a member is seated "as its person's genesis key", and "a device key of that person signs for it".

**to() and the seat's key are the identity:** the genesis key, or in a private room the voice's first room key.

So an unmapped `to().contains(signer())` compares an identity with a device. It holds only when the genesis key signs.

**One document disagrees.** ADOPTING.md ~910 says of a private room: "The signer of every row is the voice, not the room
key that signed." G1 supersedes it. An adapter that follows 910 literally would never show the private-room faults
(10818, and the private half of the others), and would lose the key-life rules. I could not see the adapter, so which
one is followed is not determined.

**Trap:** the free function `persons(m, agents)` (3184) only removes agents' keys. It does not join devices. The comment
in `lone`, "the holders are persons", is therefore not true.

**Text that decides most places**
- CC 3.3.6.4 (part_3:2243): "Any live roster key signs *as the fedID* for every owner act"; "Nothing is reserved to the
  genesis key"; "A gate that asks whether the author is the owner or steward MUST accept a live roster key of the same
  fedID".
- CC 2.6.1.7 (part_2:1765): a bound key "MUST sign as that identity: its statement's `iss` is the identity's reference,
  and its `kid` is its own". So a correct device row always carries a kid that is not the seated key.
- CC 3.1.3.2 (part_3 ~407): "The member's own rows are those any key of that member signs."

**The crate concedes part of this.** CHANGELOG.md:1547: "A resignation is matched by its signing key: one signed by a
device key ends nothing; resign under the genesis key." WIRE_MAP.md:440 (L-RK5) says the private-room case is "fixed in
0.5.3". In the code read here the comparison is still by signer, and I found no CHANGELOG entry naming L-RK5.
A stated limit is not the text's rule, so I did not change a verdict for it.

**The Python model has the same comparisons** in lone_offer_stands (1996), completing (4519), left_in_past (5308),
room_key_ended (5775) and roster_change (6730). Agreement between model and crate is therefore no evidence for either.
Fixes have to go into both.

## 3. The listed places

Cast: A is a person's genesis key (the seat). B is A's live second device. C, D are other people.

### 7065 completing - WRONG (masked)
- Sides: `k = a.signer()`, already required to be in `o.to()` at 7059, so k is a seated identity; against `q.signer()`, a
  signing key.
- Scenario: A is offered a seat and accepts with the genesis key. A then leaves, signing on B. The end is not read, and
  the old acceptance still completes the seat. Also 7059: an acceptance signed on B completes nothing.
- Text: CC 3.3.4 (part_3:1847) refuses a resignation only where "no key of the member it names signed"; CC 3.1.3.2
  (part_3:336): the signer "resolves (`signer_acts_for`...)" to the invitee.
- Refutation tried: a device's row never concludes upstream. True today (10429; resignation_concludes 3494). That makes
  it masked, not right.
- Fix: compare `pp.voice(q.signer()) == pp.voice(k)` with `Persons::over`, as `binding_voice` does. At 7059 find the
  seated key in `o.to()` that the signer speaks for, and use that as k.

### 7661 left_in_past - WRONG (masked)
- Sides: `t.to()` identities, against `w.signer()` a key. 7660 compares two signing keys (accepted on A, withdrawn on B).
- Scenario: A lays the seat down on B. A stays in the base, so every later majority needs a voice that has left.
- Text: CC 4.5.13 (part_4:2297): the author's own withdrawal is one "which any key of the same fedID signs".
- Refutation tried: withdrawal_admitted refuses it first. Masked only.
- Fix: the voice comparison, inserting the SEATED key and not `w.signer()`. Inserting the device would remove nobody.
- Limit of the fix: only where the object is a community. In a self or voice roster each key is its own seat, so there the
  key comparison is right. The same holds for 10509, 10818 and 11130.

### 7764 answer_keys - RIGHT
- Sides: k is the answer's object, the roster named by its identity (`cohort_key_id`); `f.signer()` is the key that signed
  the founding row, the genesis key. It is identity against identity. The voter is not in this comparison.
- A second device's answer carries the same cohort_key_id and passes. It then counts as its own voice, correct here.
- Text: CC 3.3.6.4: "A key counts once, however many answers it signs"; "every key is the same person's"; the fedID
  "keeps naming the self" after the genesis key is evicted, so it still holds then.
- Tried to break it: genesis key evicted (founding signer unchanged); the voter being B (not compared). Neither breaks it.

### 9304 owner_is_person - WRONG (reachable)
- Sides: `w.signer()` a key, against the binding's signer (a key), `to()` (owner identity), `author()` (an identity).
- Scenario: user key U was bound to steward S. S withdraws the binding on a second device. `seat_rule` admits and
  concludes the withdrawal through `binding_voice` (called at 10435), which does map persons. This function ignores it.
  U still reads as steward-bound, so U is no owner, and nodes U owns read as ownerless.
- Text: CC 3.2 (part_3:1202): "Any live key of the owner's roster signs as the owner".
- Refutation tried: the row might not conclude (it does); author() might cover it (it names the genesis identity, not the
  device). Narrow: it needs a `user` key that was itself bound. Fails closed.
- Fix: call `binding_voice(law, spec, q, w, past of w)`. `spec` and w's own past must be passed in (`past_rows` exists).
- The neighbours at 9285 and 9298 (`q.signer() == owner`) are right: the key's own record and its own statement.

### 9923-9930 lone_offer_stands - WRONG against the crate's rule; the text does not say
- Sides: `mem` holds identities (by person from count_under 10183; seat keys from `lone` and 4989), against `o.signer()`
  a key. 9926-9930 compare the offered identity with signers and with `a.signer()`.
- Scenario, direction 2: A is the lone holder. A signs a counted conferral to C on B. `pp.count` takes B as A's voice, so
  it concludes. A then confers on D. `mem.contains(B)` is false, the standing offer to C is not seen, and the second
  lone conferral concludes. Signed on A both times, the second is refused.
- Scenario, direction 1 (9930): C accepts on C's other device; the offer still reads as standing and A is blocked.
  Masked by 10429 for a separate Accept row. A cosignature by C's device on the offer is missed by `signed_by` too.
- Text: no sentence found for "one standing offer". It comes from a ruling recorded at CHANGELOG.md ~3241. CC 4.5.4
  (part_4:1788) says only "A lone duty holder confers alone", and part_2:2426 states "A lone duty holder can confer any
  number of seats, each with its holder's acceptance." The consequence is therefore small by the text.
- Refutation tried: B's conferral might not conclude. Through Conf::Own it does not (`lone`). Through Conf::Group it does.
- Fix: build Persons over p; test `mem` by voice for `o.signer()`, and compare the acceptor and cosigners by voice.

### 10342 Conf::Own - RIGHT over a key, WRONG over a founding row
- Sides: `own_keys(obj)` against `r.signer()`.
- Over `Obj::Key` (a registration, the owned key's own half of a binding): RIGHT. The statement must be that key's own.
- Over `Obj::Row`: own_keys are the founding signers and subjects, so identities. Scenario: the sole founder A confers on
  B and is refused; `lone` (10944) refuses it as well.
- CANNOT TELL for `self:delegates_to act=own` "over the signer's own key" (WIRE_MAP.md:237): whether the adapter presents
  the device or the identity as the object is not stated. If the identity, a device is refused.
- Text: CC 3.3.6.4, "Nothing is reserved to the genesis key."
- Fix: for `Obj::Row` only, compare by `pp.voice`. Leave `Obj::Key` as it is.

### 10350 Conf::Seat - WRONG (reachable)
- Sides: `u.to()` the seat holder's identity, against `r.signer()` a key.
- Scenario: A owns a node and grants an operator seat under the owner seat, signing on B. It concludes nothing.
- Text: CC 3.2, "Any live key of the owner's roster signs as the owner"; CC 3.3.6.4, the MUST on owner gates.
- Refutation tried: the caller may map (G1 says no); another route may exist (none seen for a non-duty grant).
- Fix: compare by voice here, AND in the seat walk, which looks up `held.get(&(u, o.signer()))` (4204) and
  `authored_under` (5654, `k == o.signer()`). Fixing only 10350 concludes a row that then seats nobody.

### 10509 ends_of - WRONG (mostly masked)
- Sides: `t.to()` identities, against `r.signer()` a key. 10502 compares two signing keys.
- Scenario: a founding row seats A, C and D. A leaves, signing on B. The signer is not in `to`, so the next arm reads the
  row as the CONFERRER ending the seats of A, C and D. `end_of_ended` can then refuse C's real leave as a second end.
- Today withdrawal_admitted refuses the row unless B also cosigned the target. If only that gate is fixed, this is live.
- Text: CC 3.1.3.2: "The member's own rows are those any key of that member signs."
- Fix: return the seated key the signer speaks for, and take the "every key" arm only when there is none.
  `end_never_revived` (1833, `k == r.signer()`) reads this list and needs the same treatment.

### 10818 room_key_ended - WRONG (masked)
- Sides: k the voice's name (its first room key), against `w.signer()`, any room key.
- Scenario: voice A resigns under its further room key B. The end is not found, so the seat is not final and the same voice
  can be seated again.
- Text: CC 3.1.3.2 (part_3 ~421-431): "This holds of every end of the seat, a resignation included. The person returns
  only under a new room key."
- What is RIGHT here: finality stays per seat key. A person returning under a new room key must not be refused.
- Fix: compare by voice, read over w's own past. This is L-RK5.

### 10928 authority_gate_read - WRONG (reachable)
- Sides: `authority_body` returns raw seat keys (`holders`, 4492), against `r.signer()` a key.
- Scenario 1: A is an affiliation's only officer and signs an officer or licence seat on B: refused.
- Scenario 2: one person seated under two keys gives `len() == 2`, so neither key may act alone.
- Text: CC 3.3.6.4; CC 2.6.1.9: "A fold counts the statements by person".
- Refutation tried: this file answers the same question the other way. `needs_countersign` and the affiliation count use
  `pp.base(&seats).len() == 1` and `officer_key`.
- Fix: those two helpers, here.

### 10944 lone - WRONG (reachable, another route open)
- Sides: `persons(holders, agents)` raw keys less agents, against `r.signer()` a key.
- Scenario: A, the lone duty holder, confers on B with an own or seat row: refused. The counted form (Conf::Group,
  DutyConfer) signed on B is accepted, so the same act by the same device has two answers.
- Text: CC 4.5.4 (part_4:1739): "A lone duty holder confers alone, with the new holder's acceptance." The holder is a
  person (part_4:1788: "The holder concerned is its person").
- Fix: `pp.base(&held).len() == 1` and the signer's voice in that base. Fix 9923 in the same change.

### 10955 ender - WRONG, low weight
- The table settles the scope: `ends` has one entry, `owner` ends `owner` (tables.rs:128). So this is only an owner
  ending its own ownership by an Unseat row.
- Sides: `up.to()`, `r.to()[0]` and `sole.one(..)` are the owner identity; each is compared with `r.signer()`.
- Scenario: the owner gives up a node, signing the Unseat on B: refused. A Withdraw of the binding on B is accepted
  (`binding_voice`), so the owner has a working route.
- Text: CC 3.2, "Any live key of the owner's roster signs as the owner".
- Fix: compare the voice of the signer with the owner at all three tests.

### 11130 roster_change - WRONG (masked)
- Sides: `removed` holds seated identities, against `xr.signer()` a key.
- Scenario: A leaves, signing on B. The change is reported as Removal, not Resignation, and a caller treats a voluntary
  leave as an expulsion.
- Text: CC 3.3.4 (part_3:1847): "its leaf says what it is, whoever else has signed anything."
- Fix: where the room is a community, compare by voice and return the SEATED key. A conferrer withdrawing an offer that
  seats someone else must stay a Removal.

## 4. Not listed

### 4.1 Line 1963, reconsideration_rule - WRONG, direction 2, reachable
    if act_targets(t, ..).contains(r.signer()) { return false; }
- Sides: for a takedown, `act_targets` (1848) returns the content row's `signer()`, the device key that wrote it. The other
  side is the reviewer's signing key.
- Scenario: A holds `review`. A posts from B. C takes the post down. A signs a reconsideration with outcome `reversed`
  under A. The target set is {B}, A is not in it, A holds `review`, and it concludes. `act_in_force` (2060) then reads
  the takedown as reversed. A has overturned the takedown of their own post.
- Text: CC 4.5.4 (part_4:1797): "A reviewer is recused from a reconsideration of an act they took, of an item they
  authored or reported, and of an act that names them."
- Refutation tried: the adapter may map (G1 and ADOPTING 580 say it must not); a later gate may recuse (act_in_force reads
  only the cite and the outcome); the seat test may catch it (A does hold the seat). None holds.
- Fix: `pp.voice(target) == pp.voice(r.signer())`, or `pp.apart_keys(&targets)`. The affiliation count at ~2215 already sets
  the same targets apart by person.
- Same sentence, not a key question: recusal from "an act they took" and an item they "reported" is not tested in this
  function at all, even for one key. I did not look for that test elsewhere.

### 4.2 Gates behind the masked lines (direction 1)
- **10429**, Accept: `o.to().contains(r.signer())`. An invitation cannot be accepted on a second device.
- **9312 withdrawal_admitted**: a device cannot withdraw its person's acceptance, seat or duty.
- **stay_end (3410), resigned_stays, resignation_concludes (3494)**: a device cannot resign for its person.
- **Seat walk** ~4050 and ~4085 (off_ended, accepted) and the resignation map: keyed by signer.
- **admission (8909), cites_any (9084), contested_pairs (9170)**: `a.signer() == k`, an acceptance on another device.
These are the root. Change them in one step with 7059/7065, 7661, 9930, 10509, 10818 and 11130.

### 4.3 Others, all direction 1
- **1925 lone_act_rule**: a duty holder's second device cannot quarantine, slash or take down.
- **1887**, same function: `w.signer() != r.signer()`; a withhold cannot be released from another device.
- **reconsideration_rule**, last line: a `review` holder's second device cannot reconsider.
- **lone_removal** (8086): a moderator's second device cannot remove an agent.
- **5506 removal_in_force**, `duty.contains(qr.signer())`: another holder's receipt signed on a device keeps nothing.
- **8869 proposal_withdrawn**: the inviter cannot withdraw an invitation on another device, though `proposal_vouched` just
  below lets that device send one.
- **confirmation_rule (1939)**: holders and signers are counted by key. CANNOT TELL: I did not establish how an accord
  holder's devices are seated.

### 4.4 Checked for direction 2
- **Receipts (5489)**: `duty.remove(m)` removes only the remover's key. The remover's own device B still cannot receipt the
  act, because B is not in `duty`. The hole opens only if one person holds the duty under two seat keys. CC 2.4.1.1: a
  receipt is "never the act's own signer's". Make it `pp.apart_keys` when the line is next changed.
- **Counts** in count_under go through `pp.count`. I found no double count there.

### 4.5 Right, and usable as models
`binding_voice` (9332), `owner_revoked` (4653), `proposal_vouched` (8876), `officer_key` and `needs_countersign`, every
`pp.count` site, and the tests of a key revoking itself.

## 5. Consequence overall, and order of work
A person who has lost or evicted the genesis key can still vote, but cannot accept an invitation, resign, lay down a
duty, use a lone holder's own row, or moderate. That is what "nothing is reserved to the genesis key" excludes.

1. 1963: small, separate, and the only place found where a person judges their own case.
2. 9304, 10350 (with the walk), 10928, 10944 with 9923: reachable now, independent of the rest.
3. The gates in 4.2 with the masked lines, as one change, in crate and model together.
4. 10342 (row half), 10955, 4.3.

Cases to add: a device accepts; resigns; lays down a duty; confers alone twice; a reviewer reverses the takedown of a
post written on another device. By case NAME I found none of these in the fixtures. That search was not exhaustive.

## 6. Not determined
- What the real adapter passes as signer in a private room (G1 or ADOPTING 910).
- Whether L-RK5 was meant to be closed by a release later than the notes I read.
- Lines given with "~" are approximate.
