# Persist 63.2.0: onion opt-out (Edge #1142)

## `BindTransport.onion_relay_opt_out: bool`
`ciris_persist::ceremony::BindTransport` (= `federation::edition2::occurrence::BindTransport`) has a new last field, `onion_relay_opt_out: bool`. Name it in every literal; `false` gives today's row.
- `true`: the bind's payload carries exactly `"onion_relay": {"opt_out": true}` (CC 3.3.6.2).
- `true` together with `onion_hop_xwing_pubkey: Some(_)` is refused by the producer (`bind_payload`, `bind_draft`, `publish_bind`) with `edition2_payload_invalid`. The marker and the withdrawn hop key go on the same superseding row, so set `onion_hop_xwing_pubkey: None`.
- The door does not enforce the pairing. CC states it as the node's duty, not as a refusal, and the route read already ignores a hop key under the marker (`hop_key_ignored_under_opt_out`). A row with the marker alone is read as opted out by `ask::route` (`onion_relay_opt_out`) and `ask::relay` (`NodeFacts.opted_out`).
- Only `BindTransport` changed. `ask::produce::OccurrenceTransport` (a device add's transport members) has no opt-out.
- CC 5.4.6: a serve seat MUST NOT opt out (`seat_opted_out`); persist does not stop a producer from writing the marker for one. That is the conformance read's job.

## Owner age for relay selection
Not built, by CC's ruling (12-15). The term has no axis, bound or charter member, and it goes to the Anonymous Tier topology design pass. Edge's release must name the stub "a filter not yet applied". Only "at most one relay per owner" is computable today; Kernel offers it as a kernel answer.

## Onion exit publication pair (CC 5.4.6 item 9), through `Engine::apply_replicated_statement`
Witness: `tests/pseudonym_pair.rs`, both backends. No persist code was changed for it.
- Record first, then row: the self-signed `key:record:v1` of `identity_type ["pseudonym"]` is `Admitted`; the federation-scope row it signs is then `Admitted` and its voice status is `Seated`. The row reads as a stranger's: `party_at` gives the pseudonym itself, and `bound_identity` is `None`.
- Row first: the door returns `Ok(Admitted(Pending))` (not an `Err`); the row's `voice_status` is `Waiting` until the record arrives, then `Seated`. Re-sending is not needed. The first statement's outcome is not an error, so do not treat `Pending` as a failure.
- Owner: a node bound to a pseudonym key has no owner (`owner_of(..).owner` is `None`); a node bound to a `user` key does (control).
- Known gap, not fixed: a person's roster can seat a pseudonym key as a device (`bound_identity` returns the person). Only the Kernel's seat law could refuse it. Confer and count were not witnessed.
