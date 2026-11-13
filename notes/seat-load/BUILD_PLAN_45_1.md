# Edge 45.1.0 build plan: held-inert refusals, reach-pruned advertise, first-sync, instrumentation, stated ends

Companion to `SEAT_LOAD_2026-11-13.md` (the analysis; its §1–§8 facts stand). This document is the
BUILD PLAN the lead asked for. No code was written and no worktree was touched.

Acknowledged rulings and inputs:

- **Owner's ruling (relayed):** all three fixes go into 45.1.0 on persist 61.4.0. The fixes are
  (1) the refusal loop as held-inert-with-a-cure; (2) do not list what the peer cannot be offered;
  (3) first-sync ordering. The store floor goes to the constitution's maintainers; the facts stay in
  §D of the analysis, with the stated-end findings in §5 here.
- **Persist's answers (a) and (b): verified at 4ca2a28b.**
  - `Error::AttesterKeyUnknown { attesting_key_id, plane }` is at `federation/mod.rs:10729`, with
    token `federation_attester_key_unknown`.
  - `Error::SignerDoesNotActFor { attesting_key_id, identity_key_id, plane, reason }` is at
    `:10769-10782`, with token `federation_signer_not_acting_for` (`:13429`).
  - `Error::WithdrawsTargetUnheld { attestation_id, target_attestation_id }` is at `:10925-10935`.
  - `send_set_for` is per key (`self_collective.rs:165`).
  - No listing read takes a recipient or a scope. The only filtered since-read is
    `list_attestations_since_by_prefixes` (`:5823`).
  - Nothing below requires a change to 61.4.0.
- **Additions:** instrumentation (§4) and stated ends (§5) are in the plan.

Coordinates:

- The release branch HEAD read is `58e5091` (adopt614). The four #1252 pieces are in `4281d1c` and
  `69a8986`.
- Line numbers marked `@614` are at that HEAD. Unmarked ones are at `v45.0.0`.
- The other agent's work is moving. The lead says "HeldEquivalent recorded as held in the holdings
  index" is in progress. At `58e5091`, HeldEquivalent is still a separate `HeldEquivalentRefs` set
  (`wire_ref.rs`, filtered in `holdings_want` `bridge.rs:5098@614`). The plan below hooks into
  whichever of the two lands.

---

## 0. Build order

The order is set by dependencies; no durations are given.

| step | piece | depends on | why here |
|---|---|---|---|
| S0 | **Instrumentation (§4)**, with the duplicate/refused split first | nothing | the owner's rule: a fix whose effect cannot be read is not done. Every later witness reads these counters |
| S1 | **Stated ends (§5)**: one predicate, applied at six sites | S0 | small, independent of the rest, and a defect today; it shrinks the walk sets S4 works on |
| S2 | **Held-inert store (§1)**, built on the #1252 park; withdraws migrate onto it first | S0; the #1252 park merged on the release branch | the shared code is the park index; the withdraws piece is its first user |
| S3 | **Held-inert for `AttesterKeyUnknown` and `SignerDoesNotActFor{NotBound}`**, release from the store feed, the duplicate short-circuit | S2 | the operator's loop (A) |
| S4 | **First sync (§3)**: same-round double delivery, cure rows first, the first-sync event | S0 (the event), S3 (dependent rows release locally) | the event is the witness for S3 as well |
| S5 | **Reach-pruned advertise (§2)**, edge-side scope index, equivalence harness, lever | S0, S1 | the largest change to read paths; it goes last so its A/B reads the S0 counters with S1–S4 already in |
| S6 (optional) | adopt the persist 61.4.1 reads if tagged (§6) | S5 | "better with it", never required |

Every step lands as its own commit on a branch cut from the release branch's HEAD at that time.
Each step leaves the tree green. New code goes in new modules (`replication/inert.rs`,
`replication/scope_index.rs`, `replication/sync_progress.rs`) with thin hooks in `bridge.rs`,
`session.rs` and `summary.rs`, to keep conflicts with the other agent small.

---

## 1. The refusal loop, as held-inert with a cure

### 1.1 The rule, as built

These follow the kernel rule from the lead.

- **R1. Kept on its own form.** A row that persist refuses only because another row is absent is
  held inert by edge. It is not refused. The rows this covers:
  - `AttesterKeyUnknown`: the cure is the Key row of `attesting_key_id`.
  - `SignerDoesNotActFor{reason: NotBound}`: the cure is any owner binding or active occurrence
    linking the signer to the identity.
  - `WithdrawsTargetUnheld`: the cure is the target row, or an alias of it.
- **R2. A row bad on its own form is still refused.** That means:
  - `Deserialize`, `MalformedRow`, `SignatureInvalid`, `FederationTierUnverified`;
  - `SignerDoesNotActFor{GenesisEvicted}`;
  - every typed terminal (`typed_terminal_verdict`, `bridge.rs:519`).

  Behaviour for these is unchanged.
- **R3. Not concluded means offered to nobody and conferring nothing.** A held row is in edge
  memory only. It is not in persist, not in the holdings index, not listed, not served, not
  answered to a Pull, and no gate reads it. That is stricter than the rule's "nobody but its
  signers", because a signer already holds its own row.
- **R4. The cure moves within the cure's own audience.** When a cure lands, the held row is applied
  again locally at this node. Today `release_and_kick` instead kicks a round toward the peer that
  offered the row (`bridge.rs:5845-5895`). For a held row no kick and no fetch happens, so nothing
  is sent to the waiter's peer because of the cure. The cure row itself still reaches any peer only
  through its own gates, unchanged.

Not covered in this release: the roster-ordering transients
(`federation_write_scope_refused`, roster not landed, `SelfRosterNotLanded{pending}`,
`RosterChangeNotLanded`). They have no typed cure id, so they stay on the transient ladder.
`not_in_audience` stays a refusal and keeps its park, because this node may not hold the row.

### 1.2 The data structure, sharing code with the #1252 withdraws park

**What exists at `58e5091`.**

- The park index is `RefusalBackoff.by_signer: HashMap<String, Vec<RowKey>>` (`refusal_backoff.rs`
  @614, unchanged from v45). Its keys already form a namespace:
  - a bare key id (absent Key, or held signer);
  - `row:<attestation_id>` (withdraws target; `row_wait_key`, `bridge.rs:32184@614`);
  - `audience:group:<id>` and `audience:owner:<key>`.
- Every release goes through `release_and_kick(key, cause)` (`bridge.rs:5845`). It is called from
  the apply choke (`park_or_release`, `bridge.rs:6180-6200@614`) and from the host hook
  `release_bound_signer` (`bridge.rs:5985-6007@614`).
- The withdraws piece parks through `park_on_absent_row` → `park_booked_at` (`bridge.rs:6340@614`)
  and is released on `ReleaseCause::RowLanded`.

**Design: one index, bytes beside it.** Held-inert is the existing park plus the row's bytes. It
does not get a second index next to the park.

- **New `replication/inert.rs`, `InertStore`.** It is owned by `RefusalBackoff`, so the cure index
  stays the one `by_signer` map (renamed `by_cure` in a follow-up, not in this release, to spare the
  other agent a rename).

  ```rust
  pub(crate) enum Cure {                // the park key namespace, typed
      Key(String),                      // key id        -> index key "<key_id>"
      ActsFor { signer: String, identity: String }, // index key "<signer>" (#776 index)
      Row(String),                      // attestation id -> "row:<id>" (#1252)
  }
  struct InertRow {
      bytes: Arc<[u8]>, cure: Cure, from_peer: String,   // attributed only
      held_at: Instant, row_end: Option<DateTime<Utc>>,  // the row's stated end (§5)
      retries: u8,
  }
  pub(crate) struct InertStore {
      rows: HashMap<RowKey, InertRow>,          // RowKey = (EnvelopeKind, wire ref)
      per_peer: HashMap<String, (u32, u64)>,    // rows, bytes
      per_signer: HashMap<String, u32>,
      total: (u32, u64),
      order: VecDeque<(Instant, RowKey)>,       // TTL sweep, oldest first
  }
  ```

  The row key is the adopt614 `wire_ref::envelope_ref(kind, bytes)` (the act ref), so it agrees
  with `remember_outcome_under` @614.
- **Holding.** `RefusalBackoff::park_booked_at` / `index_held_signer_at` / `index_waiting_on` gain
  a sibling `hold_inert(key, cure, bytes, from_peer, now) -> Held | Capped(reason)`. It runs the
  existing park with the TERMINAL schedule (see §1.4 for why) and stores the bytes when the bounds
  allow. Capped means today's behaviour exactly: parked, no bytes, re-asked on the ladder.
- **Releasing.** `release_signer_rows` (`refusal_backoff.rs:716`) already returns `(plane, peer,
  row)`. It also returns the held bytes. `release_and_kick` splits the released rows:
  - rows with bytes go to `reapply_queue`;
  - rows without bytes keep today's `released_asks` and kick.

  The withdraws piece's `park_on_absent_row` changes in one line, to call `hold_inert` with
  `Cure::Row(target)`. Its witnesses in `cosign_1252_tests.rs` then change from "re-asked and
  admitted" to "admitted with no further frame".

### 1.3 Re-apply and release

- **`reapply_queue`.** An `mpsc` queue drained by one spawned task under a 1-permit semaphore.
  Re-applies never run inline in the apply that cured them (no re-entrancy into
  `apply_envelope_bytes`), and they are serial.
- **The call.** `apply_envelope_bytes(kind, bytes, Some(from_peer))` with an
  `ApplyOrigin::InertRelease` marker. The marker:
  - skips `delivery_log`;
  - books `inert.released{cure}` and the outcome;
  - keeps cascades bounded: a re-applied row that is itself a cure (an owner binding that was held
    on its owner's Key) enqueues its own release. The queue is the worklist, so there is no
    recursion.
- **Outcomes of a re-apply.**
  - `Admitted`: done.
  - Refused again with the same cure class (another link still missing): held again, with
    `retries` incremented.
  - Any terminal refusal (for example a key-unknown row whose signature fails once the key is
    present, i.e. a forgery): refused and booked as today, plus `inert.forged_after_cure{peer}`.
  - `RateLimited` (persist PeerBurst / AV-76 on the original peer): stays held and is retried on
    the backstop.
- **Release triggers.**
  1. **The apply choke.** This is the existing `park_or_release` `None` arm: `newly_bound_signer_of`
     (owner binding → bound node; occurrence → occurrence key; `bridge.rs:32035`),
     `key_of_record_row`, and `attestation_id_of` @614. No change beyond the bytes.
  2. **The host hook `release_bound_signer`.** Already covers local writes the host reports.
  3. **New: the store feed.** `store_feed::distribute(&Attestation)` (`store_feed.rs:216`) already
     sees every row any door wrote, local writes included, within `FEED_PROBE_SPACING` (5 s). Run
     the same three extractors on each distributed row and release. This closes the "local writes
     bypass the choke" hole for held rows. The cost is a substring scan per fed row, as
     `newly_bound_signer_of` already does.
  4. **Backstop.** A sweep at `TERMINAL_BASE` (30 min) re-applies each held row once, then again
     at 2 h. A row is dropped at `TERMINAL_CAP` (6 h), or at its own stated end (§5) if that comes
     first. A dropped row returns to today's ladder: the peer re-pushes, or this node re-asks.
- **Restart** loses held rows. Re-push or re-ask restores them, which is today's behaviour.

### 1.4 Bounds, fill, probing

**Bounds.** Memory only; nothing is written to persist.

| cap | value | at the cap |
|---|---|---|
| per authenticated source peer | 512 rows / 2 MiB | the new row is not held; it is refused-and-parked as today; `inert.capped{peer}` |
| per signer (`Key` or `ActsFor` signer) | 128 rows | same; `inert.capped{signer}` |
| global | 16,384 rows / 64 MiB | same; `inert.capped{global}` |
| one row | 256 KiB | not held; today's path |

- **No eviction across peers.** A row from peer A never evicts a row held for peer B, so one peer
  cannot flush another's waits. Within one peer the cap refuses the new row (no front-drop),
  because front-dropping would let a peer cycle junk through the store.
- **Unattributed deliveries** (`source_peer = None`, #402 bootstrap receipt) are never held. Their
  path is unchanged.

**Store-fill.** The seat's persist store gains nothing. Memory is bounded by the table, per
identity that the transport authenticated. Rows of type `AttesterKeyUnknown` cannot be checked
until their key lands, so they cost memory up to the per-peer cap. When the cure lands, forgeries
are refused and counted against the peer (`inert.forged_after_cure{peer}`). An optional ruling
(not built unless asked): stop holding for a peer after N forgeries.

**Probing.** A peer must not learn from the seat's behaviour whether the seat holds a key or a
binding (the cure).

- What a peer can observe of a row it delivered is only the seat's later Diffs: whether, and when,
  the seat asks for the row again.
- The design makes a held row's want suppression follow **exactly the terminal schedule** that a
  refused row gets today (30 min doubling to 6 h; `index_held_signer_at` from the first refusal).
  When the window opens and the seat asks, and the peer delivers, the held copy matches in memory
  and nothing is called.
- So, toward any peer, three cases look identical: "held, cure absent", "refused terminal, key
  present but forged", and "parked, no bytes".
- The one observable difference is that the row eventually appears in the seat's offer once
  admitted. That reveals only what the admitted row's own audience gates allow, which is today's
  rule for any admitted row.
- Round-timing differences (a memory hit against a persist call) are below the round timeout and
  carry no row identity. Noted, not mitigated.

### 1.5 The duplicate half of loop (A), here because it shares the choke

- **D1. Index short-circuit.** In `apply_envelope_bytes` (`bridge.rs:5413`), before
  `dispatch_apply`, check two things:
  - `InertStore` holds the `(kind, act ref)`: return `ApplyOutcome::Inert` with no persist call.
  - The holdings index is `Ready` and holds `plain_ref(bytes)`: return `Duplicate` with no persist
    call.

  The second check is the seat-side defence against long-soak peers that re-push held rows; their
  push filter reads the seat's send-gated Summary (analysis §2.2). In status `Suspect` or
  `Unbooted`, the row goes to persist.
- **D2. Duplicate-unheld recorded as held.**
  - Whatever mechanism the other agent lands ("HeldEquivalent recorded as held in the holdings
    index") is also applied from `holdings_write_through`'s `Duplicate` arm, when the index lacks
    the hash (`bridge.rs:8812-8817`, the `duplicate_unheld` site).
  - Persist answered "no state change", so the offered ref is an alias of a held row. A superseding
    version would be `Admitted`, never `Duplicate`, so nothing is hidden.
  - TransportDestination keeps its `stale_routes` arm.
  - Cleared on audit `drift_extra` (a purge), as `drop_stale_marks_on_route_removal` does
    (`bridge.rs:8771`).
- **`ApplyOutcome::Inert { cure: CureKind }`.** A new variant in `summary.rs`. `session.rs`'s apply
  loop counts it as `held`, not `refused` (§4.1). Coordinate with the other agent: they touched
  `ApplyOutcome` @614 for `AwaitedSigner::Row`.

### 1.6 What it needs from persist

**Nothing in 61.4.0.** Every cure comes from typed fields that exist at 4ca2a28b.

Optional additive ask for 61.4.1, so that edge stops interpreting a relation:

```rust
impl Error {
    /// The rows whose arrival may change this verdict, or None if none can.
    pub fn awaited(&self) -> Option<Awaited>;
}
pub enum Awaited {
    Key { key_id: String },
    ActsFor { signer: String, identity: String,
              cured_by: &'static [&'static str] /* "owner_binding", "occurrence" */ },
    Row { attestation_id: String },
}
```

**This release does not depend on it.**

### 1.7 Witnesses (each red at v45.0.0 and at 58e5091)

- W1.1 `an_acts_for_row_is_admitted_when_its_binding_lands_with_no_further_frame`. Peer A delivers
  IO + TD rows before the owner binding; peer B, or a local write, delivers the binding. Assert:
  - the rows admit;
  - zero frames from A after the first;
  - the counting directory shows one admission call per row plus one re-apply.
- W1.2 `a_key_unknown_row_is_admitted_when_the_key_lands` and
  `a_forged_key_unknown_row_is_refused_when_the_key_lands_and_charged_to_its_peer`.
- W1.3 `a_re_pushed_inert_row_costs_no_persist_call` (counting directory, `edge.apply` caller = 0).
- W1.4 `the_want_schedule_of_an_inert_row_equals_the_terminal_schedule` (the no-oracle witness).
- W1.5 `inert_bounds_per_peer_signer_global_fall_back_to_park_and_never_evict_another_peer`.
- W1.6 `a_cure_written_behind_edge_releases_through_the_feed`. Write the binding straight to the
  store; it is admitted within the feed spacing.
- W1.7 `an_inert_row_is_never_listed_served_pull_answered_or_held`. Inert rows are absent from the
  holdings index, the advertise, `serve_fetch` and the subject Pull.
- W1.8 The withdraws piece, migrated: `a_withdraws_is_applied_when_its_target_lands_with_no_reask`.
- W1.9 `a_pushed_row_the_index_holds_costs_no_persist_call` (D1) and
  `a_decoration_variant_ref_is_wanted_once` (D2).

---

## 2. The advertise: do not list what the peer cannot be offered

### 2.1 What can be pruned without changing any answer

A row's offer verdict toward peer P is a conjunction of gates (`offer_rows`,
`bridge.rs:12162-12420`). One conjunct, the early **reach half** (`bridge.rs:12278-12305` →
`reach_withholds`, `:10602-10690`), withholds a row when `!reach(P).admits(audience(row))`.

- `audience(row)` is a pure function of the row's `cohort_scope` and `cohort_target`
  (`audience_of_view`, `bridge.rs:10294-10307`). Both are immutable for a given wire ref.
- Group-plane rows (`is_group_plane_row`) skip the reach half.
- So the predicate `prune(P, row) := !is_group_plane(row) ∧ !reach(P).admits(audience(row))`
  implies "not offered", whatever the other gates say. Skipping a row on `prune` therefore leaves
  the offered set unchanged. It only changes which rows are read and booked.

Scope of the saving:

- It applies to reaches `SelfCollective` and `Family` (and `FirstContact`, which gets no walk
  anyway). `Consent` admits everything, so nothing is pruned for it.
- If the five peers turn out to be Consent with shared principals (analysis §8.4), the 86% is the
  row half (`may_receive`). Then this prune saves nothing there, and §2.5's persist read with an
  owner predicate is what would. The S0 counter `advertise.withheld.reach` against
  `.row_audience` tells which before S5 lands.

### 2.2 Without a new persist read: an edge-side scope index

- **New `replication/scope_index.rs`, `ScopeIndex`.** A per-row side table for the Attestation
  plane:
  `BTreeMap<(ServePos, AttestationId), Entry { wire_ref: [u8;32], class: AudienceClass, group_plane: bool, end: Option<DateTime> }>`,
  where `AudienceClass` is the closed set from `Audience::from_cohort_scope`.
  - It is fed by the same paths that keep the holdings index equal to `signed_wire_index`: the
    warm walk, the boot drain, write-through on admit, `store_feed` deltas, and the 60 s audit.
    Each of these already has the row in hand.
  - About 100 B per row. On the canonical (about 86 pages × 500 = about 43k Attestation rows,
    v45.0.0 CHANGELOG) that is about 4 MB.
  - It lives in its own module and does not extend the holdings index's set type, so it does not
    collide with the other agent's HeldEquivalent change. Only its feed hooks are shared.
- **Walk, for a pruning reach only.** The head page and the re-sweep page go through
  `ScopeIndex::runs(since, admitted_classes, budget)`.
  - The result is the maximal runs of consecutive admitted entries in `(pos, id)` order.
  - Each run is read with `list_attestations_since(since = pos_before_run, limit = run_len)`.
    That is the same door and serve rule as today, so persist still decides tombstones, tier and
    registered type.
  - The same per-row gate stack then runs on what comes back.
  - The cursor advances over pruned entries without reading them.
  - The budget counts rows *considered*, both read and pruned, so a cycle covers the same plane
    span per round as today.
  - Each skipped row is booked `advertise.pruned.reach` (one counter add per run, not per row).
- **Fallback.** If the index is not `Ready` (Unbooted or Suspect), or the reach is `Consent`, or
  the lever is off, the walk is today's.
- **Watermark change.** `PlaneWatermark` records the reach it last walked under. When the reach
  changes, both cursors reset to `None` with `caught_up = false`: a full catch-up, as for a new
  peer, because rows pruned under a narrower reach were never read.
- **Lever.** `BridgeConfig::advertise_reach_prune` (default on), env
  `CIRIS_EDGE_ADVERTISE_REACH_PRUNE=0`, for an A/B on the seat.
- **Cost model** [I]. In the operator's numbers, the 86% withheld toward the five peers is not
  decoded. When self/family rows are scattered, the run reads become several small reads per
  round. So the saving is in rows decoded and bytes. The read count can rise; persist's per-caller
  counters (§4.6) measure that trade. §2.5's read removes it.

### 2.3 How equivalence is tested

The answer must be identical for every row and peer.

- **E1. Soundness of the prune.** An exhaustive unit test over the closed product: every `Reach` ×
  every `cohort_scope` value × target present or absent × group-plane or not. It asserts
  `prune(reach, row) ⇒ reach_withholds(...) == true`, calling the real `reach_withholds` on a
  synthetic row view. If persist adds a cohort scope, `Audience::from_cohort_scope` fails to match
  and the test fails.
- **E2. Differential offer test.**
  - The fixture store holds about 2k rows covering every scope, group-plane rows, tombstoned rows,
    unregistered types, not-advertisable rows, `trace:*` rows and expired rows.
  - Peers: one per reach, plus a seat pair (Commons).
  - The test runs both walks (lever off and lever on) for whole re-sweep cycles. Between rounds it
    inserts rows, purges one, and changes one peer's reach (SelfCollective → Consent).
  - It asserts:
    1. the union of refs offered per peer per cycle is identical;
    2. every row inserted between rounds is offered in the same round under both;
    3. per row, the first round in which it is offered differs by at most the cycle-length
       difference (pruned rows advance the cursor faster);
    4. withheld-by-other-gate counts are identical, and the reach count equals
       `pruned.reach + withheld.reach`.
- **E3. Agreement with the fetch twin.** For every row the new walk offers, `serve_fetch` serves it.
  For every row it does not offer, the result matches today's fetch. This guards the #429 class.
- **E4. Red today.** `an_advertise_round_toward_a_self_collective_peer_decodes_no_federation_rows`:
  the counting directory's `rows` for `edge.advertise.history` equals the admitted-class rows.

### 2.4 The receive half and other listings

No change. The holdings index and the key-plane listings are not touched by (2); stated ends are
§5.

### 2.5 A narrow persist read for 61.4.1 (optional; edge works without it)

```rust
/// list_attestations_since, restricted to rows whose cohort_scope is in `scopes`,
/// plus (when `include_group_plane`) the rows group_plane::is_group_plane_row selects.
/// Same serve rule, same (pos, id) order and ResumeCursor semantics, same Door accounting.
async fn list_attestations_since_by_scopes(
    &self,
    since: Option<(DateTime<Utc>, String)>,
    scopes: &[&str],
    include_group_plane: bool,
    limit: u32,
) -> Result<Vec<ServedAttestation>, Error>;   // default impl: Err(Unsupported)
```

- **What it saves** [I]. It replaces §2.2's run reads with one page read per page of admitted rows.
  Toward a SelfCollective peer, in the operator's numbers, about 1.35M rows listed a day become the
  roughly 14% not withheld, about 184k rows: about 1.16M fewer rows decoded a day, and one read a
  page instead of one read a run.
- **The other read.** The lead's "rows at scope S whose principals intersect owners_of(P)" would
  push the row half too. It is worth asking only if S0 shows the withholds come from `may_receive`.
  Its signature would add `principals: &[&str]` matched against persist's own
  principal-of-attester fold. I have not proposed its SQL: it depends on persist's index on
  principal.

---

## 3. First-sync ordering

### 3.1 Changes

- **F1. One delivery per row per round.**
  - In the initiator's `on_diff` (`session.rs:980`), remove from `diff.want` every hash pushed in
    *this* round (`proactive_sent[h] == round_counter`, `session.rs:489-498`) before
    `pack_bounded_deliver`.
  - If the push frame was lost, the responder's next round asks again (one round later).
  - On the responder, D1 already makes any duplicate that does arrive cost no persist call.
- **F2. Cures ride first.**
  - In `start_round`'s push (`session.rs:500-560`), candidates are sorted with the node's own
    *cure rows* first: its `key:record:v1`, its owner binding, its occurrences. Then oldest-`seq`
    as today.
  - The recogniser is the same pure extractor family as §1.3 (`key_of_record_row`,
    `newly_bound_signer_of`), run on the publish set's own rows. The test is "the signer is one of
    my own keys".
  - Planes stay independent; nothing waits on another plane. With §1, a dependent row that arrives
    first is held and applied the moment its cure lands. Order becomes a latency optimisation, not
    a correctness requirement.
- **F3. The push filter (needs the ruling noted in the analysis, P6).**
  - Push only refs the responder's last *Diff* asked for, plus refs newer than its last Summary.
    Today's filter is "not in its send-gated Summary".
  - When a Diff never arrives (the carrier-NAT case #927 exists for), fall back to today's rule.
  - This removes the long-soak duplicate pushes at their source, for upgraded peers only. D1 is
    the seat-side half.
  - I recommend building it in 45.1.0 behind a ruling, because it changes the sender's wire
    behaviour.

### 3.2 Best case after the change [I]

- One round per plane, the planes concurrent.
- A dependent row that arrives before its cure is held and applied locally in the same round its
  cure lands.
- So a fresh node's own rows are all admitted at the seat within its first round on each plane,
  plus the time to the latest cure's plane.
- Today's floor is two rounds on each dependent plane plus duplicate applies.
- The first-sync event (§4.4) measures this directly.

### 3.3 Witnesses (red today)

- W3.1 `a_fresh_nodes_first_round_applies_each_pushed_row_once`. Today the duplicate count equals
  the pushed count.
- W3.2 `dependent_rows_are_admitted_in_the_round_their_cure_lands`. Today it takes a second round
  on the dependent plane.
- W3.3 `a_nodes_cure_rows_lead_its_push`.
- W3.4 `first_sync_complete_fires_once_per_peer_and_plane_with_rounds_rows_bytes` (§4.4).

---

## 4. Instrumentation (S0), all in the existing `metrics_snapshot()` maps

`EdgeMetricsSnapshot` is `counters: HashMap<String,u64>`, `gauges: HashMap<String,f64>` and
`events` (`ffi/uniffi_types.rs:176-187@614`). Every addition is a key in those maps, under the
existing dotted prefixes. A host needs no new call.

Cost: hot-path additions are relaxed atomic adds, or one add per round or per run, keyed by a
static label array indexed by `EnvelopeKind`. They take no locks and allocate nothing.

### 4.1 Counts that say what happened

- **`RoundReport` gains `duplicate` and `held`.** `refused` stops counting duplicates
  (`session.rs:1224`, `coordinator.rs:126`). The responder completion line prints all four.
- **`replication.apply.<kind>.{admitted, duplicate, refused, held, deserialize}`** extends the
  existing `inc_applied` / `inc_duplicate` / `inc_apply_refusal_kind` (`observability.rs:3934-3955`).
- **`replication.apply.refused.<token>`.** The persist `kind()` token, or the Attestation
  `reason.as_str()`, which is already a closed set.
- **`replication.inert.{held.<cure>, released.<cure>, reapplied.<outcome>, capped.<peer|signer|global>, dropped.<ttl|row_end>, forged_after_cure}`**,
  plus gauges `replication_inert.{rows, bytes}`.

### 4.2 Responder rounds by what opened them

`responder_rounds.opened_by.<kind>.<summary|pull|cursor_pull|fetch|bare_deliver>`. It is counted
when `responder_round_clock` (`runtime.rs:607`) rebinds to a new round id, from the inbound
message's type. This answers "whole-plane Summary or subject Pull".

### 4.3 Rows and bytes in and out per plane, replication frames included

- **`replication.rows.<kind>.<in|out>.<deliver|push|summary_refs|diff_want>`**, counted at:
  - `start_round` (push);
  - `on_diff` / `pack_bounded_deliver` (out);
  - `on_deliver` (in);
  - the Summary and Diff build.
- **`replication.bytes.<kind>.<in|out>`**: the encoded frame length at the coordinator's send and
  at `feed_inbound_bytes`.
- **`replication.deliver_bytes.<kind>`**: a fixed-bucket histogram as counters (`le_16k`, `le_64k`,
  `le_256k`, `le_512k`, `gt`).
- The existing transport byte counters exclude replication frames (the lead's finding). These add
  replication frames, by plane.

### 4.4 The first-sync event

New `replication/sync_progress.rs`.

- **What it tracks.** Per `(peer, plane)`: first seen (the first frame either way), rounds, rows and
  bytes in and out since then. It is an LRU map with 8,192 entries, like `SweepCursors`.
- **When it fires.** The event `replication.first_sync_complete` fires once per process per
  `(peer, plane)` at the first round in which all three hold:
  1. this node's Diff wanted nothing (staleness `InSync`, or want empty after suppression);
  2. the peer's Diff wanted nothing (this side's Deliver was empty);
  3. no row was held inert or refused on that plane in the round.
- **Payload.** `{peer, kind, elapsed_ms, rounds, rows_in, rows_out, bytes_in, bytes_out}`.
- Counter `replication.first_sync_complete.<kind>`.
- Gauge `replication_first_sync_pending`: pairs seen but not yet complete.

### 4.5 Advertise as counters, not only the throttled line

`advertise.rows.{listed, not_advertisable, withheld.<reason>, withheld.reach, withheld.row_audience, pruned.reach, duplicate, awaits_request, offered}`,
added once per round from `AdvertiseRoundSummary` (`bridge.rs:11960-11990`).

- `withheld.reach` against `withheld.row_audience` splits `recipient_not_in_send_set` by arm. It is
  set in `reach_withholds` against `audience_withholds`.
- The existing `withholds` ledger and its token are unchanged.

### 4.6 Verifies, the blocking pool, and persist's read counters

**Verifies.**

- Edge counts its own hybrid-verify call sites as `edge.verifies.<site>`: `verify.rs` envelope
  verify, `attestation_bind`, `av_chunk_auth`, `self_route`, `bundle_gate`, `manifest`.
- The replication-admission verifies happen inside persist's doors, and **only persist can count
  them.** Persist's catalogue at 4ca2a28b has no verify counter (grep of `observe/catalog.rs`).
- Edge derives a lower bound from outcomes:
  - `SignerDoesNotActFor` means one verify was done;
  - an admitted signed row means at least one;
  - an Attestation `Duplicate` means none;
  - `AttesterKeyUnknown` means none.

  It reports this as `replication.apply.implied_verifies.<kind>`.
- The additive ask for 61.4.1: `TelemetrySnapshot.verifies: Vec<VerifyCount { door, outcome, count }>`.

**The blocking pool.**

- Tokio 1.53.3 has `num_blocking_threads`, `num_idle_blocking_threads` and `blocking_queue_depth`
  only under `--cfg tokio_unstable` (`tokio-1.53.3/src/runtime/metrics/runtime.rs`: the
  `cfg_unstable_metrics!` block opens at line 249; the functions are at 276, 309 and 571).
- Stable ones exist and are exposed: `num_workers`, `num_alive_tasks` (`:74`) and
  `global_queue_depth` (`:100`), as gauges `runtime.{workers, alive_tasks, global_queue_depth}`.
- Edge also adds its own in-flight gauge around its `spawn_blocking` sites:
  `runtime.edge_blocking_in_flight`.
- Persist's SQLite reader pool is persist's own. Its occupancy is persist's to expose.

**Persist's per-caller reads.**

- `ciris_persist::observe::snapshot().callers` (`observe/mod.rs:739-800`@4ca2a28b) can be projected
  into `persist.reads.<door>.<caller>.{reads, rows, bytes}` at snapshot time. That is off the hot
  path, about 60 entries.
- **Caveat** [I, verify before relying on it]. This reads the counters of the persist copy linked
  into edge's binary.
  - In a single-binary host (CIRISServer, so the canonical), that is the real one.
  - In the two-wheel Python case, the store runs in persist's `.so`, so edge's copy reads zero.
    Persist's `carry_caller` (`directory_capsule.rs:2901`) reads persist-`.so`'s task-local, which
    edge's scope may not have set. The host would then need `Engine.telemetry_snapshot()`
    (persist `ffi/pyo3.rs:4219`), and edge's labels may land as unattributed.
  - A witness in the two-wheel suite settles it.

### 4.7 Witnesses

- `metrics_snapshot_carries_every_new_family`.
- A loopback round asserting each counter moves by the expected amount.
- The per-round advertise counters equal the log line's numbers (`listed = not_advertisable +
  withheld + duplicate + offered + pruned`).

---

## 5. Stated ends at v45.0.0: a defect, fixed in S1

**The rule** (constitution maintainers, via the lead): key records, identity occurrences and owner
bindings honour their stated end. Since persist v59 all three are Attestation-plane rows
(`key_plane_rows.rs:1-17`). A key record states `valid_until` (`types.rs:1365` KeyRecord), an
occurrence states `valid_until` (`types.rs:2937`), and every row has `expires_at`.

**Findings [F].**

| site | honours the end? | anchor |
|---|---|---|
| Attestation advertise, walking peers (ByReach / Commons) | **No.** Expired rows are filtered only on the `RequiredOrAppropriate` path (`retired_of` inside the unasked check) | `bridge.rs:12432-12460`; `retired_of` `:13089-13135` |
| Attestation advertise, contacts (`RequiredOrAppropriate`) | Yes, for row `expires_at` only | same |
| Key-plane listing (Key, IO; also Revocation, IOR) | **No.** `key_record_rows` and `occurrence_rows_*` filter by family and id only, not by `expires_at` or the record's `valid_until` | `key_plane_rows.rs:66-140`; listing `bridge.rs:7664`, `:7985` |
| Key-plane walk (subjects) | **No.** Subjects come from the publish selector, the self set and the Global set, with no end check, so expired keys still cost a per-subject read on each memo refresh | `bridge.rs:7664-7760`, `runtime.rs:1130-1140` |
| `serve_fetch` / Deliver packing | **No end check found.** The persist point read's serve rule is tier, registered type and tombstone (persist `read_plan.rs` `serve_rule_parts`) | `bridge.rs:5548-5600` |
| Subject Pull answer, required set | **No end check found by grep** (verify per site in S1), except live grants (`bridge.rs:10081-10088`) and the announced owner-binding liveness (`:2598`) | `bridge.rs:5244`, `:12597` |
| Holdings index | Holds expired rows' refs. That is correct as "held", and it means an expired row is never re-wanted | `holdings_index.rs` |
| First contact | Honours `expires_at` | `first_contact.rs:934` |

**Fix (S1).**

- One predicate in a new `replication/stated_end.rs`:
  `stated_end_passed(row, now) = row.expires_at ≤ now ∨ key_record_of_row(row).valid_until ≤ now ∨ occurrence_of_row(row).valid_until ≤ now`.
  It uses persist's typed readers only.
- Applied at six sites:
  1. `offer_rows`, for every reach, before the gates, booked `advertise.rows.ended`;
  2. key-plane listing, filtered at read time from the memo so the 10-minute TTL does not matter;
  3. key-plane subject enumeration (a subject whose record has ended is skipped);
  4. `serve_fetch`;
  5. the subject Pull answer;
  6. `required_rows`.
- The `ScopeIndex` entry carries `end`, so §2's walk also skips ended rows unread.

**Effect on the store-floor cost [I].** After a node's stated end:

- its rows cost the seat nothing in listing, offering or serving;
- they still cost the O(rows) holdings and scope-index memory and the 60 s audit drains, until
  something deletes them;
- deleting them is the constitution's and persist's question (analysis §5).

**Open [?].** Whether persist admits an incoming row whose stated end has already passed. If it
does, edge should not want such rows either. A Summary ref carries no end, so this can only be
decided at apply. Ask persist.

**Witnesses (red today):**

- `an_expired_key_record_is_not_listed_served_or_walked`;
- `an_expired_owner_binding_is_not_offered_to_a_walking_peer`;
- `an_occurrence_past_valid_until_is_not_pull_answered`.

---

## 6. What needs persist

Everything here is optional; nothing touches 61.4.0.

| ask | for | release depends on it? |
|---|---|---|
| `list_attestations_since_by_scopes(since, scopes, include_group_plane, limit)` (§2.5) | (2) better | no: edge-side `ScopeIndex` |
| `Error::awaited() -> Option<Awaited>` (§1.6) | (1) cleaner | no: typed fields suffice |
| `TelemetrySnapshot.verifies` (§4.6) | instrumentation | no: edge reports an implied lower bound |
| Does admission refuse a row past its stated end? (§5) | stated ends | no: edge stops listing and serving regardless |

## 7. Risks to rule on

1. **F3 (push filter from the Diff)** changes sender wire behaviour, with a #927 fallback. Build it
   or leave it?
2. **Holding `AttesterKeyUnknown` rows**, which cannot be verified until the key lands. They are
   bounded and charged to their peer; forgeries are counted after the cure. Accept, or hold only
   `ActsFor` and `Row` cures in 45.1.0?
3. **The reach-change watermark reset** costs a full catch-up walk on each reach change. That is
   rare; accept?
4. **`ApplyOutcome::Inert`** is a new variant in a file the other agent is editing. Sequence it
   after their `summary.rs` change lands.
