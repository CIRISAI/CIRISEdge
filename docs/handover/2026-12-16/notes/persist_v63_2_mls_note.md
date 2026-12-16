# Persist 63.2.0: MLS adopter note for Edge

All three are in `ciris_persist`, branch `v63.2`. Rules are CC 5.1.

## `Engine::mls_row_voice(&self, row: &RowId) -> Result<MlsRowVoice, MlsError>`
(`ask::mls_voice::{row_voice, MlsRowVoice}`). Who the signer of a held `mls:commit`, `mls:key_package`, `mls:welcome` or `mls:leaf_vouch` row speaks for AT THAT ROW. It is the Kernel's `statement_voice_at` over the row's own causal past.
- `MlsRowVoice::SpeaksFor(key)`: admitted. A person's roster key whose row names the roster head that seats it (`refs.also.voice`) speaks for the person. An agent key, naming none, speaks for itself. A room key speaks for its voice.
- `MlsRowVoice::NoParty { why }`: refused. A roster key whose row names no head, and any other Kernel answer except SpeaksFor. `why` is `kid_not_of_iss`, `seated_key_signs_as_itself`, `own_row` or `no_voice`. A vouch of such a row is not in force.
- `.party()` and `.admitted()` helpers.
- Errors: `MlsError::Waiting(row)` (the row or a row its past names is not held), `MlsError::NotRow` (not one of the four mls:* families).
- Use it for the sender check instead of `party_at`. Sign as the identity: a seated key's `iss` is the identity (`signer_pen`), `kid` its own. Name the head from `mls_signer_voice` via `RoomVoice::Roster`. An agent signs with `RoomVoice::Public`.
- Known limit, with Kernel: a bound device signing as its own key with no head reads as that key.

## `produce::found_room_suite(pen, &Founding, suite: u64) -> Result<FoundedRoom, Error>`
`found_room` with the first version's `mls = {gen: 0, suite}`. `found_room` is suite 77. Refuses a suite other than 77 or 61517 (`InvalidArgument`).

## `produce::roster_successor(pen, &RecordChange, RosterMls { gen, suite }) -> Result<Draft, Error>`
The next `group:roster` version stating `mls = {gen, suite}`, descending from `change.head_statement` by `refs.head` (that is the link between the groups; no ReInit). Refuses (`InvalidArgument`):
- a suite other than 77 or 61517;
- a head with no `mls`;
- `gen` below the head's;
- the head's `gen` under another suite (a change of suite is a new group, so raise `gen`);
- suite 77 once the head states 61517.
Allowed: higher `gen` under either suite (not 77 after 61517); the same `gen` and suite. Plain `roster_version` restates the head's `mls`. Only the producer enforces the descent rules; the door checks that `mls` is a closed `{gen, suite}` map of 77 or 61517. A counted row still needs the members' voices as for any roster version.

## Also changed
`LeafVouchAt.suite` is the suite the vouch entry states (77 or 61517). Read at a Commit stating `mls`, a vouch of the other suite is `NotLive`.
