# S8: held-inert rows at the edge (design page)

Branch `seat/load`. The design is built on the release head 1eaa021. It includes the constitution's
corrections A1–A4 and the lead's S8 ruling.

## Rule

- When admission refuses a row only because a row it names is not held, edge KEEPS the row's
  bytes, inert, and does not refuse it. When that missing row lands, edge submits the kept copy to
  admission again, with no re-fetch.
- A row that is bad on its own form is still refused and is not kept: malformed, deserialize
  failure, `SignatureInvalid`, `FederationTierUnverified`, `SignerDoesNotActFor{GenesisEvicted}`,
  or any typed terminal.
- A row whose cure is structurally impossible (P10, proven case by case from persist's code) is
  booked terminal and not kept.
- A `key:record` never waits this way. Persist admits it by proof of possession.

| class | persist 4ca2a28b | verified? | cure (release key) |
|---|---|---|---|
| `KeyUnknown` | `Error::AttesterKeyUnknown { attesting_key_id, .. }` (mod.rs:10729) | **no**: the signer is a claim | the Key row of `attesting_key_id` (`key:<id>`) |
| `ActsFor` | `Error::SignerDoesNotActFor { attesting_key_id, identity_key_id, reason: NotBound, .. }` (:10769) | yes | any admitted owner binding or occurrence whose bound key is the signer (`signer:<id>`; `newly_bound_signer_of`, bridge.rs) |
| `RowUnheld` | `Error::WithdrawsTargetUnheld { attestation_id, target_attestation_id }` (:10925) | yes | the target row or an alias of it (`row:<id>`, the #1252 key) |

## The store (new `src/replication/inert.rs`)

- `InertStore` maps `(EnvelopeKind, wire ref) → InertRow { bytes: Arc<[u8]>, class, cure_key,
  claimed_signer, from_peer, held_at, row_end, resubmits }`.
- It has a reverse index `cure_key → [row]`, and per-key counters for the bounds.
- It **subsumes** the existing parks:
  - the #679 absent-key park;
  - the #776/#858 held-signer index;
  - the #1252 withdraws park (`park_on_absent_row`).

  Those three call sites in `park_or_release` call `InertStore::hold` instead of
  `RefusalBackoff::park_booked_at` / `index_held_signer_at`. `RefusalBackoff` keeps only the #544
  ordinary windows and the `not_in_audience` park, which is a refusal and not an ordering gap.
- `release_and_kick` stays the one release path. For held rows it queues a re-submission and sends
  no kick.

## Re-submission

One task, one permit, a queue (no recursion). It calls `apply_envelope_bytes(kind, bytes,
Some(from_peer))` with `Origin::Inert`. A re-submission can end five ways:

- **Admitted.** The row is forgotten. Admitting it may cure others; those go back on the queue.
- **The same class again** (another link is still missing). The row is kept.
- **A terminal refusal** (for example the key landed and the signature fails). The row is refused
  and `inert.forged_after_cure{peer}` is counted.
- **`RateLimited`** (persist's per-peer budget). The row is kept for the backstop.
- **Admission refuses it with a token that is not one of the three classes.** The row is dropped
  and goes back to today's refusal ladder.

## Release triggers

Each trigger is checked, and each has a witness.

1. **The apply choke** (replicated rows). On an `Admitted` row:
   - `key_of_record_row` releases `key:`;
   - `newly_bound_signer_of` releases `signer:`;
   - `attestation_id_of` releases `row:`.
2. **The host hook** `release_bound_signer`, for local writes the host reports.
3. **The store feed** (`store_feed::distribute`). The same three extractors run on every row the
   serve cursor delivers, so a local write that no door sees releases within the feed spacing
   (5 s).
4. **A backstop.** Each held row is re-submitted once at 30 min and once at 2 h.

## Drop

A held row is dropped at whichever comes first:

- 6 h;
- the row's own stated end;
- a bound.

**A drop is a node choice, not a verdict (A4).** The row leaves the store with no terminal mark
and no backoff entry keyed on its hash. It goes back to today's behaviour: it is re-fetchable,
and it concludes normally if its cure arrives later.

## Bounds

Memory only; nothing is written to persist.

| class | bound keys | values |
|---|---|---|
| `KeyUnknown` (unverified, A1) | per delivering peer; per **(delivering peer, claimed signer)** | 512 rows / 2 MiB; 128 rows |
| `ActsFor`, `RowUnheld` (verified) | per delivering peer; per **signer** | 512 rows / 2 MiB; 128 rows |
| all | global | 16,384 rows / 64 MiB; at most 256 KiB per row |

- **At a bound, the oldest row under that bound's key is dropped** (lead's ruling) and counted:
  `inert.dropped.{peer, peer_signer, signer, global}`. Dropping follows the rule above.
- For the unverified class the signer bound is per (peer, claimed signer). Peer P flooding forged
  rows that name X therefore evicts only P's own rows that name X. X's honest rows delivered by
  another peer are untouched.
- Unattributed deliveries (`source_peer = None`) are never held.

## Not observable

An inert row's presence is visible to nobody but its signer, in four ways:

- **Never offered.** The row is not in persist, not in the holdings index, not in any Summary or
  offer, not in a Pull answer, and no gate reads it.
- **Asked for by hash** (Fetch, or a Diff for a hash the seat never listed), the seat gives the
  answer persist gives for a hash it does not hold: unfetchable.
- **The want schedule is the terminal schedule.** A held row is suppressed from the want, but it is
  re-asked on exactly the schedule a terminally refused row is: 30 min doubling to 6 h. A re-push
  or a re-ask is matched in memory, with no verify and no persist call. To a peer, "held, cure
  absent", "refused terminal" and "parked" therefore look the same, so pushing a forged row that
  names key K cannot tell the peer whether the seat holds K.
  - This deviates from "never wanted again", deliberately. A never-re-asked row would differ from a
    refused one by its re-ask timing, and that difference would be an oracle.
- **At release (A2).** The re-submission is local and no frame goes to anyone. The admitted row then
  travels only through its own audience gates. A peer that supplied the cure but is outside the
  row's audience sees nothing new: no Summary entry, offer, fetch answer or Pull answer.

Counters: `inert.*` are aggregate per class, in the host's `metrics_snapshot()`. No peer reads
them, and none is keyed per row or per key.

## Module doc statement: why the re-ask schedules are equal (constitution, confirmed)

The re-ask schedule of a held-inert row equals that of a forged-and-refused row and of a parked
row at every step of the ladder. Timing would otherwise reveal whether the seat holds:
- an owner binding or occurrence that a signer's standing depends on; or
- a withdrawal's private target.

The ladder may later be shortened, but only for all these look-alike cases together.

## Module doc statement (A3)

The forged-count penalty (`inert.forged_after_cure{peer}`, and any later policy built on it) is
sound only because an honest edge offers a held row to nobody. A deliverer of an unverifiable row
is therefore its origin or misbehaving, never an honest relay. A change that forwards held-inert
rows would turn the penalty against relays, and must remove or re-key it first.

## Witnesses

A two-node test is noted `[2n]`; a bridge-level test is `[b]`. Each test is listed with the
mutation that makes it red.

| # | witness | red today because | mutation that reds it |
|---|---|---|---|
| H1 [2n] | `an_acts_for_row_is_admitted_when_its_binding_lands_with_no_further_frame`: A pushes an IO and a route before the owner binding; B (or a local write) supplies the binding; A's rows are admitted; A sends no frame after its first | today the rows are refused and re-fetched | skip the re-submission on release |
| H2 [2n] | `a_key_unknown_row_is_admitted_when_its_key_lands` | re-fetch | same |
| H3 [b] | `a_forged_key_unknown_row_is_refused_when_its_key_lands_and_charged_to_its_peer` | no store today | treat a terminal refusal on re-submission as a re-hold |
| H4 [b] | `a_re_pushed_inert_row_costs_no_persist_call` (counting directory: 0 calls) | re-verified today | remove the in-memory match before persist |
| H5 [b] | `a_flood_of_forged_rows_naming_x_does_not_evict_xs_honest_row_from_another_peer` (A1) | - | key the unverified signer bound on the signer alone |
| H6 [b] | `bounds_drop_the_oldest_under_their_own_key_and_return_it_to_the_ladder` | - | drop the newest; or drop from another key |
| H7 [b] | `a_dropped_row_is_refetchable_and_concludes_when_its_cure_arrives_later` (A4: no terminal mark, no backoff residue) | - | leave a terminal backoff entry on drop |
| H8 [b] | `a_cure_written_behind_edge_releases_through_the_feed` (a local write, no host call) | today it waits for the ladder | remove the feed extractor hook |
| H9 [b] | `an_inert_row_is_in_no_summary_offer_pull_answer_or_fetch_and_a_fetch_answers_as_unheld` | - | list the store in `local_refs` |
| H10 [b] | `the_want_schedule_of_an_inert_row_equals_the_terminal_schedule`: compares held-inert, forged-and-refused and parked rows at EVERY ladder step (first window, each doubling, the 6 h cap) | - | suppress the want forever; or give any one class its own step |
| H11 [2n] | `a_cure_from_a_peer_outside_the_rows_audience_learns_nothing_at_release` (A2): C supplies the binding, C is outside the row's audience, and C's next rounds show no Summary entry, offer, fetch or Pull answer for it; an in-audience peer D does see it | - | kick the delivering or curing peer on release |
| H12 [b] | `a_bad_on_its_own_form_row_is_refused_and_not_kept` (malformed, `SignatureInvalid`, `GenesisEvicted`) | - | hold every `Refused` |
| H13 [b] | `a_held_row_past_its_stated_end_is_dropped_without_a_verdict` | - | book a terminal on drop |
| H14 [b] | the #1252 withdraws witnesses, migrated: a withdraws is applied when its target lands, with no re-ask | - | the withdraws path still parks without bytes |
| H15 [b] | `inert_counters_move` (held, released, re-submitted by outcome, dropped by reason, forged after cure; gauges for rows and bytes) | - | - |

## Open, for the constitution's reading

- The want schedule is equalised with the terminal ladder instead of "never wanted again" (see
  "Not observable", third point).
- P10 (structurally uncurable, booked terminal) adds a class only where persist's code proves that
  no later row cures it. Until each case is proven, it stays in this store.
