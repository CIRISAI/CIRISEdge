# F3 / S6: push only what the responder's last Diff asked for (R1: build)

## Rule (initiator side, `Session::start_round`, session.rs)

Today an initiator with `proactive_publish` pushes each ref of its own offer that is missing from
the responder's last Summary, and re-pushes it every 20 rounds (`PROACTIVE_REFRESH_ROUNDS`).

**The fault.** The responder's Summary is its send-gated OFFER, not what it holds. So every row the
responder holds but does not offer back is re-pushed forever. Toward the seat that is all of a
first-contact peer's own rows.

**New rule.** Keep `last_remote_want: Option<(round_counter, HashSet<[u8;32]>)>`, the want of the
responder's most recent Diff to us (set in `on_diff` when `role == Initiator`). Then:

- **A Diff seen within the last K = 3 of our rounds:** the push candidates are
  `{refs in that want} ∪ {refs whose seq > the highest seq we had advertised when that Diff
  arrived}`.
  - The first set is what the responder said it lacks.
  - The second is what is new since it last answered. It has had no chance to want those rows,
    which keeps the first-contact path (#927) for new rows.
  - The 20-round refresh and the 256 KiB budget apply as today.
- **No Diff within K rounds:** today's rule, unchanged. This is the carrier-NAT case #927 exists
  for: the Diff never traverses back.

The responder's want already omits:

- rows it holds;
- rows its refusal memory suppresses;
- rows it holds inert (S8).

So rows the responder refused, or holds inert, stop being pushed too. They return when the
responder's ladder re-asks, through its Diff.

## Mixed pairs

Nothing on the wire changes: the same messages and fields in the same order. I checked that the
change touches only `Session` state and the choice of push candidates in `start_round`;
`protocol.rs` and `wire_frame.rs` are untouched.

| initiator | responder | what happens |
|---|---|---|
| new | v45.0.x | A v45.0.x responder answers a Summary with Summary_R + Diff_R (its want; the #634 shape). The new initiator reads that Diff, so the filter works fully. |
| v45.0.x | new | The initiator pushes as today, re-pushing withheld rows every 20 rounds. The seat answers without persist: S3 (exact bytes the index holds → `Duplicate` from memory) and S8 (an inert row matched in memory). Cost: wire bytes and a hash per row, no store read, no verify. The seat does not depend on the peer having F3. |
| new | new | Full saving on both sides. |
| any, NAT'd initiator | any | No Diff within K rounds, so today's rule; behaviour is unchanged. When a Diff gets through once, the filter applies for K rounds and then falls back again. |
| new | hash-first responder (#552) | Its Diff want is empty, so only refs newer than its last answer are pushed. It drops unrequested bodies anyway (`on_deliver`); this saves the wire. |

## Witnesses (two-node)

- **S6.1** `a_row_the_responder_holds_but_does_not_offer_back_is_not_re_pushed`: over 25 rounds,
  zero re-pushes; today one every 20 rounds.
- **S6.2** `a_row_the_responder_lacks_and_asked_for_is_pushed`.
- **S6.3** `a_new_row_is_pushed_before_any_diff_names_it`.
- **S6.4** `with_diffs_dropped_the_push_falls_back_to_todays_rule_after_k_rounds` (the NAT case).
- **S6.5** `a_v45_initiator_re_pushing_held_rows_costs_the_seat_no_persist_call` (the seat-side
  defence; S3's witness is at the bridge level, this one is two-node).

Mutation that turns S6.1 red: build the candidates from `last_remote_summary` again.
