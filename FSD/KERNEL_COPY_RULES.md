# Kernel copy rules: what edge decides about moving rows, and what it keeps

Status: DESIGN, not built. Written 2026-11-12 on `release/45.0.2` (`35bf004`, edge 45.0.2, persist pin v61.2.3
`9873c0f4`). No code changed and nothing was compiled. This is the transport twin of persist's
`FSD/KERNEL_SEAMS.md` (branch `fsd/kernel-seams`, `9976b44d`), and uses its section discipline and its
vocabulary (`Answer`, `reads`, `DepKey`, `Verdict::{Live, Inert, Unserved}`, `Placement::{Hold, Park, Discard}`).

Inputs read: edge `src/` at `35bf004`; `CHANGELOG.md` (44.1.1 to 45.0.2); `evidence/CIRISEdge.cc_impl.tsv`;
CIRISConstitution tip `8694fc1` (`constitution/part_5_transport_substrate.md` §5.2,
`part_4_composition_governance.md` §4.4.3.4.1 and the state-processor text of §4.5.13,
`manifests/family_model.json`, `formal/kernel_world/README.md`); persist `src/` at `9873c0f4` (key-grant paths
only); the CEWP twin at `/home/emoore/CEWP-twin/globe` (`crates/cewp-sim/src/capacity.rs`, `energy.rs`,
`micro.rs`, `FSD/SIMULATION_ENGINE.md`, `FSD/twin/energy.md`, `FSD/twin/media.md`), read only.

How claims are marked:

- **[T]**: tested, meaning I read the code or text at the anchor given.
- **[D]**: read at the anchor by a delegated reading pass over the same commit, which recorded the line; I did not
  re-read it. Every census row is [D] unless marked [T]. Section 2.1 lists the anchors I re-read.
- **[B]**: believed: inferred, relayed by another session, or not run.

No number here comes from running anything. Every number names its file and line, and its status: **measured**
(on the fleet, as the repo records it), **derived** (from code constants), or **model** (an assumption, usually
the twin's). Where no figure exists the cell says "no figure".

---

## 0. The answer

**Can the kernel decide what edge copies?** It can decide the **rule** half of every copy decision, and edge
already computes most of that half as functions of held rows and the peer's identity. It cannot decide the
transport half (links, paths, shaping, pacing, retry, reassembly), and that half is most of edge's code by
line count.

What blocks the premise on edge's side is not the gates. Section 2's census has 357 decision sites; 142 are
pure rule and 114 mix a rule with transport. The rule gates mostly read only the directory and the peer's id, as
CC 5.2 asks. What breaks order-independence is
the machinery **around** the gates: 54 memos, cursors, latches, first-sighting baselines, receipt ledgers,
boot drains and wall-clock windows (§5.3). They decide **when** a rule's answer is asked, and therefore what moves.
Most of them exist because a rule answer costs store reads. A kernel answer that carries its read set makes them
redundant: the cache becomes the kernel's, keyed by what it read.

Three findings shape everything after this point.

1. **The copy decision factors.** Every audience gate in the census has the form "the row's audience
   (a function of the row and held rows about the row) meets the peer's principals (a function of held rows about
   the peer)". So the kernel answer for (row, peer) need not be cached per pair. It is a join of two cached
   halves: `audience(row)` and `reach(peer)`. Memory is O(rows + peers), not O(rows × peers) (§6.3).
2. **Edge's copy rules depend on one input CC's processor excludes.** CC's processor "does not model … transport
   [and] what other nodes hold" (`part_4_composition_governance.md:2197-2203` [T]). Edge's offer is a set
   difference against what the peer holds (Summary, receipts, `last_remote_summary`). The kernel can answer "may
   move, must move, may be asked for". It cannot answer "is already there". That stays edge's, as a transport
   fact (§3.4).
3. **The unit of copying is the cost.** Self and family file writes mint one signed `key_grant:content` row per
   recipient device per write (§7.3, confirmed in code). Each row carries a 3,373-byte hybrid signature for a
   1,180-byte wrap. Chat and community content do **not** pay this per message. The multi-row item that would
   change the ledger is one signed header over a set of per-device leaves (§7.5).
4. **Custody re-acknowledgement outranks key grants on the wire in steady state.** Every holder re-signs one
   `custody:ack` per file per day and sends it to the rest of the audience. A family phone therefore receives
   B × 14 claims a day for B family files, against one grant per file written. Custody wins once the archive
   exceeds about a tenth of a day's writes (§7.4).
5. **The largest wire factor is the Deliver's encoding, not the signature.** `envelopes: Vec<Vec<u8>>` under
   `serde_json` costs about 3.5× (`session.rs:90`). Fixing it is a transport change that no kernel item
   matches (§7.1).

---

## 1. Purpose

The copy-rule work exists so that **what is copied, when, and to whom** becomes something that can be optimised.
Today the answer is spread over 357 sites in five areas. Each has its own cache and its own timer, so nobody can
say what a walk costs per row and per peer, or which rows dominate the bytes, without reading the whole crate.
Once every copy decision is a kernel answer from the same tables as admission, three things become possible.

- **Measure.** The answer names the rule cell, so bytes and decision time can be booked per family and per rule.
  The cost ledger (§7) is the first pass at that table and shows how many of its cells are still empty.
- **Choose units.** A rule over sets can carry a set. The census shows where one act fans out into many rows
  (grants, custody claims, per-chunk keys). A multi-row item (a signed header with leaves, a set claim, a batch
  frame) can then be designed as a kernel object with its own read set. It does not have to be a transport trick
  that the rules cannot see (§7.4).
- **Delete.** The caches edge built to make rule answers cheap become one invalidation index (§4.3). The modules
  listed in §5.2 go.

The aim is not that the kernel moves bytes faster. It is that edge stops paying to re-decide what has not
changed, and that the system can pick the cheapest unit that still obeys the rule.

---

## 2. Census: edge's copy decisions

### 2.1 How the census was taken

Five reading passes covered the five areas below, each over named files at `35bf004`. Each pass recorded, per
decision site:

- the function and line;
- the verb: offer, serve on request, relay, pull, hold, park, discard, forward or refuse;
- the inputs, in three buckets:
  - **R**: rows this node holds;
  - **P**: the peer's identity, and rows held about the peer;
  - **X**: anything else, named;
- whether the site is already a pure function of (R, P), with the reason;
- the CC section the code cites;
- the side of the line (§3).

I re-read these anchors myself [T]:

- `bridge.rs`: 1010-1030 (tip margin and history page), 1225-1247 (stale-route marks), 2450-2500
  (`IdentityRowReach`), 12552-12600 (`unasked_offer`, `required_rows` doc), 12885-12930
  (`group_history_backfill`), 12964-13035 (`moves_unasked`), 14189-14237 (`unowned_reach`).
- `files.rs:2234-2280` (`row_lifecycle`, `retraction_counts`).
- `blob_swarm/revocation.rs:453-480` (`resolve_withdraws_target`).
- `chat.rs:20-40` and `:980-995` (chat seals at `community`).
- `files.rs:1060-1075`.
- persist `at_rest_cascade.rs:3560-3610` (key-grant axes).
- `CHANGELOG.md:51-353` (45.0.0).

Each matched the pass's record.

**Column key.** "f?" means the site is already a function of (R, P), apart from a memo in front of it. "Side" is
RULE, TRANSPORT or MIXED (§3). In area A, a bare line number is in `src/replication/bridge.rs`.

### 2.2 Area A: replication offer and serve (bridge.rs, resolved_state.rs, serve_tier.rs, summary.rs)

| # | site | verb | R | P | X | f? | CC | side |
|---|---|---|---|---|---|---|---|---|
| A1 | `list_envelope_refs_for_peer` 4946 / 4967-4983 | offer (plane dispatch) | – | peer or none | serve-tier cache 60 s; watermark vs full window | no | – | MIXED |
| A2 | `list_attestations` 11699 / 11739-11744 (plane withheld if recipient unresolved) | offer / refuse | consent projection | peer | consent memo 10 s (3150); single-flight | no (memo) | 5.2 | MIXED |
| A3 | same, no-walk decision 11840-11853 | offer (start point) | – | reach, `moves` | `Utc::now() − tip_margin` (60 s, 1017 [T]); first sighting of (peer, plane) | no | 5.2 | MIXED |
| A4 | same, required rows before the walk 11857-11878 | offer | required reads | principals | page budgets | yes, budgets aside | 5.2 | RULE |
| A5 | history page gate 11906-11908, 11928-11932 | offer (pacing) | – | – | `history_due` Instant; 60 s (1024 [T]) | no | 5.2 | TRANSPORT |
| A6 | `offer_rows` 12162, dedupe via `ctx.judged` 12186-12191 | offer | – | – | order within one sweep | yes in a round | – | TRANSPORT |
| A7 | projection gate 12222 → `attestation_is_advertised` 9037 / 9052, 9069-9080 | refuse | row fields; own keys | – | – | **yes** | 3.1, 3.3.6 (tsv) | RULE |
| A8 | receipt suppression 12258-12265 → `receipted_by_peer` 3460 | refuse (re-offer) | file row → stream | peer | receipt ledger hydrated once per process | no | 5.3.3.6 | TRANSPORT |
| A9 | trace pause 12272-12278; `trace_plane_paused` 4482 | refuse | signed `mesh_config` relief rows | – | relief TTL cache | no (cache) | 4.2.1 | RULE |
| A10 | early reach 12296-12316 → `audience_reach_half` 10711 | refuse | row | reach | per-sweep memo | yes | 5.4.6 | RULE |
| A11 | `author_quarantine_withholds` 10121 / 10133, 10177-10193 | refuse | quarantine markers | – | `Utc::now`; read error fails closed | no (clock) | – | RULE |
| A12 | `accord_relay_withholds` 3872 / 3883, 3904-3935; site 12344-12362 | refuse | row, roster, trust edge | – | verdict cache (`RELAY_VERDICT_TTL`); gate installed | no (cache) | 4.2.1 | RULE |
| A13 | `peer_has_serve_capability` 9631 / legs 9657-9683, 9686-9742 | refuse (`trace:*`) | accord role; trust-root walk | peer | `local_key_id` config | yes | 5.3.3.5 (tsv) | RULE |
| A14 | `attestation_requires_serve` 9504 / 9514 | classify | dimension | – | `family_gates` table | yes | – | RULE |
| A15 | `recipient_capability_withholds` 9774 / 9827-9852 | refuse | producer's consent grants | peer's accord role | per-sweep cache | yes | 5.3.2.4 (tsv) | RULE |
| A16 | `audience_withholds` 10747 (unreadable 10762; group plane 10784-10807; `may_receive` 10828-10849; Rooted floor 10891-10925) | refuse | row; `may_receive`; `rooted_with` | peer, reach | per-sweep memos | yes | 5.2, 5.4.6, 6.1.5.3, 3.1.3.2 | RULE |
| A17 | `reach_withholds` 10603 / 10621; first-contact shape 10658-10685 | refuse | allegiance fact, relayed announce, grant naming peer | reach | – | yes | 5.4.6 | RULE |
| A18 | `Reach::admits`, `resolved_state.rs:106` | refuse | – | reach | – | **yes** | – | RULE |
| A19 | `first_contact_membership_serves` 10977 / 10986-10990 | serve (carve-out) | `may_receive` = RefersTo | peer | – | yes | – | RULE |
| A20 | `attestation_is_allegiance_fact` 10376 / 10391-10415 | classify | row; `trusted_roots_of(attester, now)` | – | wall clock | yes given `now` | 3.2, 4.4.3.8 | RULE |
| A21 | `attestation_is_relayed_announce` 10485 / 10521-10573 | relay | owner-binding liveness; trusted roots | – | host `kind_publish_selector` (10492, 10525, 10555) | no (config) | 5.4.6, 4.4.3.8 | MIXED |
| A22 | `consent_grant_names` 10447 / 10462-10482 | relay | grant subjects; `owner_of(peer)` | peer | per-round memo | yes | – | RULE |
| A23 | `trace_recipient_withholds` 9911 / 9920-9936 (→ 9987, 10014, 10068) | refuse | egress grants; owners | peer, peer's owner | `Utc::now` 10072; `consent_subject_key_ids` config | no | 3.2 | RULE |
| A24 | `resolve_attestation_recipient` 10993 / 10998, 11011, 11023-11111 | refuse / mint first contact | consent set; owner and collective sets | peer | consent memo TTL | no (memo) | – | RULE |
| A25 | `ResolvedPeerSet::recipient`, `resolved_state.rs:256` | refuse / admit | – | membership | – | **yes** | – | RULE |
| A26 | `read_peer_set` 11426 / 11446-11478; `nodes_owned_by_grant_subjects` 11549 (narrows on error 11568-11602) | refuse (fail-closed narrowing) | grants; `nodes_owned_by` | – | partial result memoized 10 s | no | – | RULE |
| A27 | `unasked_offer` 12552 / 12565-12576 [T] | offer mode (Commons / ByReach / RequiredOrAppropriate) | seat roster | principals | host `recognised_seats` | no (config) | 5.2 | MIXED |
| A28 | `required_rows` 12597 / 12620-12692 | offer (required) | grants, rows to and by peer, `delegates_to`, ceremony | principals, reach | `REQUIRED_READ_PAGE` 64 (2214) | no (truncation) | 5.2, 5.4.6 | MIXED |
| A29 | `peer_authored_query` 12736 / 12744-12757 | offer | – | peer, reach | – | yes | – | RULE |
| A30 | `invitations_naming` 12770 / 12778-12812 | offer (required) | proposals naming principal | principals | `SUBJECT_READ_BUDGET` 256 (2221); newest first | no (budget) | 5.2 | MIXED |
| A31 | `grant_withdrawals` 12707 | offer (required) | composers of grants | – | – | yes | – | RULE |
| A32 | `required_group_rows` 12827 / 12844-12876 | offer | roster and membership rows | peer's groups | `groups_changed` memo; `REQUIRED_GROUPS` 32 | no | 5.2 | MIXED |
| A33 | `group_history_backfill` 12885 [T] (#968); `SweepCursors::groups_changed` 1997 / 2011 | offer (late joiner) | history families placed in the group | peer's groups | in-memory cursor; first sighting is the baseline; `GROUP_BACKFILL_PAGE` 256 | **no** | (#968) | MIXED |
| A34 | `moves_unasked` 12964 / 12973-13029 [T] | offer vs await request | projection, `may_receive`, group plane, type, charter, appointment, allegiance, relayed announce, grant, trace consent | principals | per-sweep memos | yes | 5.2, 5.4.6, 3.3.7 | RULE |
| A35 | `placed_in_a_group_of` 13050 | offer | active members | principals | – | yes | 5.2 | RULE |
| A36 | `retired_of` 13089 / 13110-13131 (site 12447-12461) | refuse (stale) | composers; `retired_ids`; `expires_at` | – | `Utc::now` (13095) | no (clock) | 5.2 | RULE |
| A37 | `content_hash_of` failure 12463-12472; seen dedupe 12473 | refuse / dedupe | – | – | – | yes | – | TRANSPORT |
| A38 | `serve_fetch` 5546 / pull-offer reach 5553-5557 | serve on request | – | peer | `pull_offers` memo 120 s (`subject_pull.rs:36`) | **no** | 5.4.6 | MIXED |
| A39 | `serve_fetch_gated` 5569 (12 twins: 5584, 5597-5605, 5617, 5621, 5631, 5658, 5673, 5697-5730, 5759-5766, 5772, 5790, 5801) | serve on request / refuse | as A7-A24 | peer | `ServeMemos` per Deliver (2319) | as each gate | 5.2 | RULE |
| A40 | `fetch_envelope_bytes` 4900 / 4925-4939 | serve / refuse | wire index; occurrence-revocation verdict | – | – | yes | – | RULE |
| A41 | `fetch_is_first_party` 10243; `attestation_is_first_party_to` 10226 | serve (carve-out) | row; `may_receive` for key grants | peer | – | yes | – | RULE |
| A42 | `row_has_audience_gate` 10329 (unattributed fetch) | refuse | audience | none | – | yes | – | RULE |
| A43 | `list_identity_plane_for_peer` 7952 / 7958-7967 | offer / refuse | – | peer | host selector (`self_own_subjects` 7465) | no (config) | – | MIXED |
| A44 | `identity_row_reach` 13985 / 13995-14039 → `IdentityRowReach::withholds` 2483 [T] | refuse (#682, #971) | `owner_of`; `node_is_announced`; `nodes_owned_by` | peer | announce memo 30 s (3168) | no (memo) | 5.4.6 | RULE |
| A45 | `unowned_reach` 14189 [T] / 14213 Everyone; 14216-14221 non-node keys (#897) → Everyone; 14225-14237 OccurrenceUnowned | refuse | occurrence bindings; `identity_type`; own sets | – | own-set memo 30 s | no (memo) | 5.4.6, 3.2 | RULE |
| A46 | `identity_row_fetch_withholds` 14118; `identity_row_pull_withholds` 14296 | refuse | as A44 | peer | – | as A44 | – | RULE |
| A47 | `list_transport_destinations_page` 8035 / 8050-8054; `relayable_signed_route` 8023 / 8027-8030 | offer / relay | the route row | – | own or host subject set | **yes** | 5.3.4, 3.3.6.2 | RULE |
| A48 | `key_plane_listing` 7664 / 7675; budget 7739-7765 | offer | key-plane rows | – | memo epoch and TTL; read budget; feed dirt | no | – | TRANSPORT (changes the offered set) |
| A49 | `list_revocation_rows` 13152; `list_occurrence_withdrawal_rows` 13170 | offer | revocations | – | cohort provider (config) | no | – | MIXED |
| A50 | `list_location_proofs` 14414 / 14430 → `cohort_set_with_owners` 13265 | offer | proof subject; `owner_of` | – | cohort provider; owner memo | no | – | MIXED |
| A51 | `advertise_page_into` 7532 / 7546-7570 | offer | – | – | – | yes | – | TRANSPORT |
| A52 | `sweep_paged` 4326 (head 4424-4445, backfill 4446-4476) | offer (pacing) | – | peer key | `SweepCursors`; permits; budget | no | – | TRANSPORT |
| A53 | `accord_evidence_since` 5081 / 5093 | serve on request | evidence bundles | – | watermark; `CURSOR_PAGE_BUDGET_BYTES` (2407) | no peer gate (public) | – | TRANSPORT |
| A54 | `subject_pull_answer` 5244 / 5266-5273, 5302-5318, 5326-5368 | serve on request / refuse | – | requester vs subject | `is_public_subject_pull`; `local_key_id` | yes, limiter aside | 5.4.6 | RULE |
| A55 | `admit_third_party_pull` 9263 / 9271, 9285 → `charge_subject_pull` 9320 | refuse / throttle | `trusted_roots_of` | requester | rate limiter, wall clock, quotas 9451-9479 | no | 4 | MIXED |
| A56 | `announced_testimony_holdings` 6520 / 6546-6586 | serve on request | subject-authored bindings and acceptances | requester | writes the `pull_offers` memo | no | 5.4.6 | RULE (memo is order state) |
| A57 | `subject_holdings_inner` 6600 (6681, 6702, 6737-6827) | serve on request | per-subject reads | requester | read failure → empty for the round | yes | – | RULE |
| A58 | `pull_ref_is_serveable` 6859 / 6876-6929 | refuse | pause, cap, quarantine, accord, `may_receive` | requester | relief cache | mostly | – | RULE |
| A59 | `is_non_retainable_score` 6971 | refuse | dimension allowlist | – | – | yes | – | RULE |
| A60 | `kick_on_miss` 9399 / 9409-9429 | forward (kick a round) | `nodes_owned_by` | – | `miss_kicks` 60 s window; cap 8 | no | – | TRANSPORT |
| A61 | `names_only_required_subjects` 13797 / 13803-13812; `is_no_consent_seat` 13765; used by `take_missing_signer_for` 4809 | refuse (naming a subject to a seat) | – | peer | host `bundle_seats` / `consent_peers` | no (config) | 5.4.6 | MIXED |
| A62 | `note_known_hashes` 4858 / 4876 | hold (hash only) | – | advertiser | `CachedServeTier` 60 s (`serve_tier.rs:255`) | no | – | TRANSPORT |
| A63 | `ServeTier::holds_hash_directory` / `answers_identifier_lookups`, `serve_tier.rs:59/87` | hold / serve | tier fact | – | cache | yes over tier | 4 | MIXED |
| A64 | `diff_refs` / `diff_refs_against`, `summary.rs:681/693` | pull (want) | holdings | remote refs | – | yes | – | TRANSPORT |
| A65 | `round_ended` 5504 → `SweepCursors::round_ended` 1900 | offer (re-list up to 3 lost rounds, 1635) | – | – | link outcome | no | – | TRANSPORT |

Not covered in area A: `accord_evidence_page` internals (4213-4290), the receive side `list_holdings` and feed
catch-up (8126-8905), the apply and park paths (5845-7400, 14440+), the resweep diagnostics (11991-12128),
`widen_cohort_by_owners` (13309+), and the `bridge/tests` bodies.

### 2.3 Area B: walks, pulls and backoff (src/replication, outside bridge.rs)

| # | site | verb | R | P | X | f? | CC | side |
|---|---|---|---|---|---|---|---|---|
| B1 | `Session::start_round` `session.rs:419` (cursor 441, Summary 450) | offer | `local_refs` (the bridge's gated offer) | via provider | `is_cursor_served` | yes | – | RULE |
| B2 | proactive push `session.rs:482-565` | offer (unsolicited Deliver) | own refs | `last_remote_summary` | `proactive_sent` ledger, 20-round refresh, 256 KiB budget | no | – | MIXED |
| B3 | initiator-final completion `session.rs:546-558` | discard | – | – | `last_remote_summary` memo | no | – | TRANSPORT |
| B4 | `Session::on_cursor_pull` `session.rs:621` | serve on request | `accord_evidence_since` | – | `since`; responder watermark | partly | – | MIXED |
| B5 | `Session::on_pull` `session.rs:741` (throttle 756-765) | serve / refuse (`SubjectPullThrottled`) | subject refs | requester | lookup charges, window | no | – | MIXED |
| B6 | `on_summary` want `session.rs:813` | pull | `local_want` (index or drain) | peer's refs | – | yes when index Ready | – | RULE |
| B7 | `on_summary` suppression `session.rs:824` | refuse to re-ask | – | – | `retry_suppressed` (RefusalBackoff) | no | – | MIXED |
| B8 | hash-first `session.rs:874-889` | hold hash only | – | – | retention config; `pull_exempt_rounds` | no | – | RULE + order window |
| B9 | responder Summary `session.rs:897-906` | offer | `local_refs` | via provider | – | yes | – | RULE |
| B10 | `pack_bounded_deliver` `session.rs:952` / `on_diff` 980 | serve on request | `fetch_envelope_in` (serve gate) | requester | 512 KiB budget; want order | rule part yes | – | MIXED |
| B11 | `on_fetch` `session.rs:1043` | serve on request | as B10 | requester | as B10 | as B10 | – | MIXED |
| B12 | solicited / unsolicited classification `session.rs:1137-1179` | (log) | – | – | `diff_want_count`, `awaiting_cursor_deliver` | no | – | TRANSPORT |
| B13 | hash-first gate in `on_deliver` `session.rs:1200-1215` | discard (hash learned, body not applied) | – | – | `pending_bodies` (3 rounds); retention | no | – | MIXED |
| B14 | `applier.apply_envelope` `session.rs:1217` | hold / refuse | persist gates | – | – | (persist) | – | RULE |
| B15 | re-expect after transient refusal `session.rs:1272-1279` | pull | – | – | `pending_bodies` | no | – | MIXED |
| B16 | `note_missing_signer` `session.rs:1310-1314` | pull (queue key recovery) | row bytes or signer named | `source_peer` | queue | no | – | MIXED |
| B17 | report held until Diff_R `session.rs:1388, 1406` | (round end) | – | – | frame order across pooled links | no | – | TRANSPORT |
| B18 | `Session::reset` `session.rs:383` (395, 401-404) | expire request windows | – | – | round count | no | – | TRANSPORT |
| B19 | `deliver_reply` `coordinator.rs:504` | refuse (reply dropped) | – | – | round ids; inbox | no | – | TRANSPORT |
| B20 | `deliver_inbound` `coordinator.rs:409`, `_framed` 440 | refuse (inbox full) | – | – | channel capacity 8 | no | – | TRANSPORT |
| B21 | responder rebind `coordinator.rs:777` (799-812) | discard prior round | – | – | v3 round ids | no | – | TRANSPORT |
| B22 | `send_recovery_pull` `coordinator.rs:1110` | pull (Key Pull for queued signer) | queued name | `peer_key_id` | queue taken once | no | – | MIXED |
| B23 | `send_recovery_ask` `coordinator.rs:1126` | pull (Fetch released rows) | – | – | released-rows memo | no | – | MIXED |
| B24 | throttle hold-back `coordinator.rs:1200` | refuse to ask | – | – | `pull_retry_at_secs`, hint ≤ 3600 s | no | – | TRANSPORT |
| B25 | `InFlight` / `TooManyPulls` `coordinator.rs:1219, 1222` | refuse to ask | – | – | 8 in flight | no | – | TRANSPORT |
| B26 | late answer `coordinator.rs:1367-1379`; `pull_went_late` 1287 | hold | – | – | `PULL_LATE_WINDOW` 2 min, 16 | no | – | TRANSPORT |
| B27 | throttled answer recorded `coordinator.rs:1410-1414` | refuse further asks | – | – | wall clock | no | – | TRANSPORT |
| B28 | `offer_missing` `coordinator.rs:1441` | offer own rows about the subject | `subject_refs` | rows the answer lists | 512 KiB budget | yes (rule part) | 5.2 (runtime.rs:1111) | MIXED |
| B29 | `peer_holds_offered` latch `coordinator.rs:1468` | gates later legs | – | – | AtomicBool, never cleared | no | – | MIXED |
| B30 | `start_pull` 1495, `start_fetch` 1530 `coordinator.rs` | pull | – | – | expectation windows | no | – | TRANSPORT |
| B31 | `GatedRound::run` backoff admit `scheduler.rs:1458` | refuse (skip round) | – | – | `NoRouteBackoff` | no | – | TRANSPORT |
| B32 | `round_carriable` `scheduler.rs:1467` | refuse (round not started) | – | – | link and path state | no | 5.3.3.5 E1 | TRANSPORT |
| B33 | `RoundGate::enter` `scheduler.rs:235`; overtaken 1473 | pace | – | – | semaphore | no | – | TRANSPORT |
| B34 | recovery replaces round `scheduler.rs:1780`, `run_one_recovery_round` 2066 | pull instead of offer | – | – | queued signer or released rows | no | – | MIXED |
| B35 | `hold_for_bootstrap` `scheduler.rs:564` (577) | park first Attestation round | – | peer's empty-Diff count | 5 s / 250 ms / 8 holds | no | – | MIXED |
| B36 | kick held behind re-dial `scheduler.rs:1229` | refuse (hold kick) | – | – | `redial_at` | no | 5.4.6 | TRANSPORT |
| B37 | cadence from relief, stretch, pacing `scheduler.rs:1280-1321` | offer timing | – | – | relief, walk lever, frame gap | no | 5.4.3 | TRANSPORT |
| B38 | `FirstContactRetry::next_wait` `scheduler.rs:1654`; `peer_answers_elsewhere` 1677 | retry | – | – | other planes' completion, jitter | no | – | TRANSPORT |
| B39 | `draw_redial` 1371 / `redial_delay` 1388 `scheduler.rs` | retry timing | – | – | randomness | no | 5.4.6 | TRANSPORT |
| B40 | `propagate_kick` `scheduler.rs:2009` (debounce `runtime.rs:583`) | forward (offer to every other peer now) | – | – | admitted > 0; 500 ms | no | – | MIXED |
| B41 | `wake_kick` 1995, `round_now_kick` 1948, `kick_one` 1936 `scheduler.rs` | offer timing | – | – | backoff exit, host kick | no | – | TRANSPORT |
| B42 | `remove_initiator` `scheduler.rs:1968` | drop peer from send set | – | – | host command | no | – | TRANSPORT |
| B43 | `NoRouteBackoff::admit` 307, `record` 331, `note_reachable` 398 `no_route_backoff.rs` | refuse (skip) | – | – | 30 s → 15 min, jitter | no | – | TRANSPORT |
| B44 | `RefusalBackoff::suppressed_at` `refusal_backoff.rs:813` | refuse to re-ask | – | – | `retry_at` | no | – | MIXED |
| B45 | `record_tracked_at` `refusal_backoff.rs:501` (transient → terminal 519) | schedule | – | – | attempts, cap hits, 4096 ring | no | – | MIXED |
| B46 | `park_booked_at` 599 / `park_locked` 617; `record_waiting_on_at` 576 | park | signer key absent | `from_peer` | 30 min → 6 h; ring 65,536 | no | – | MIXED |
| B47 | `index_held_signer_at` `refusal_backoff.rs:678` | park | – | – | `attempts ≥ 2` | no | – | MIXED |
| B48 | `release_signer_from` 743 / `release_signer_rows` 716 | release, then pull from `waiting_from` | – | – | `by_signer` index | no | – | MIXED |
| B49 | `bundle_bootstrap_peers_held` `runtime.rs:1033` | choose peers | `lookup_public_key(seat)` | – | test trust root, opt-out | partly | 5.2 (1111) | MIXED |
| B50 | `recheck_bundle_peers` `runtime.rs:1088` | choose peers | – | – | latched skip list | no | – | MIXED |
| B51 | `BundlePull::cycle` `runtime.rs:1550` (1577, 1605, 1620-1626) | pull (self, seat, owner legs); offer own rows | `owner_of_node(local)` | seat id; `attributed` latch | `CycleCause` | no | 5.2 | MIXED |
| B52 | `BundlePull::kick_wrote` 1422; `spawn_bundle_pull` 1683 (1711-1723) | timing | – | – | local write, kick, 10 min jittered, 30 s, 6 tries | no | – | TRANSPORT |
| B53 | `HomedPeers::register` `runtime.rs:1243` | choose peer | – | – | homed events | no | 5.4.3 | MIXED |
| B54 | `without_retired_planes` `runtime.rs:972` | refuse to schedule | kind | – | – | yes | – | RULE |
| B55 | shed in `spawn_responder_drive` `runtime.rs:678` | refuse | – | – | lane jobs and bytes | no | – | TRANSPORT |
| B56 | `round_now` 2426 / `round_now_all` 2445; `sync_and_await` 2473 | timing; memo invalidation | – | – | host call | no | – | TRANSPORT |
| B57 | `pull_subject_testimony` `runtime.rs:2545` | pull | – | – | host call | – | – | TRANSPORT |
| B58 | `set_peers` `runtime.rs:2637` | choose the send set | – | – | host-supplied `desired`, bundle and homed peers | no | – | MIXED |
| B59 | `release_signer` 2742, `release_bound_signer` 2754, `note_local_write` 2778 | release / kick after a local write | – | – | host call | no | – | MIXED |
| B60 | `route_inbound_bytes_on` self refusal `registry.rs:548` | refuse | – | identity | – | yes | – | RULE |
| B61 | reply routing `registry.rs:567-598` | refuse (drop reply) | – | – | round ids | no | – | TRANSPORT |
| B62 | `responder_or_build` `registry.rs:489` | serve (a responder per peer) | – | – | factory installed | yes | – | RULE |
| B63 | `note_unattributed_drop` 261 / `note_attributed` 287 `registry.rs` | kick | – | – | 10 min memo, cap 1024 | no | – | TRANSPORT |
| B64 | `ReplyLane::has_room_for` 226, `enqueue` 266, expiry 301 | refuse / discard reply | – | – | 8 jobs, 2 MiB lane, 64 MiB node | no | – | TRANSPORT |
| B65 | `retention_for` `retention.rs:51` | hold bodies vs hash only | kind | – | retention config | yes | – | RULE |
| B66 | `missing_signer_of` `missing_signer.rs:74` | pull target | bytes | – | – | yes | – | RULE |
| B67 | `is_relayed_route` `missing_signer.rs:104` | refuse to ask | – | `source_peer` vs signer | – | yes | 5.3.4 | MIXED |
| B68 | `wakes_key_grant_emitter` `key_grant_emitter.rs:86` | trigger emit | bytes | – | – | yes | – | RULE |
| B69 | `emitter_loop` `key_grant_emitter.rs:216` | forward (emit KeyGrant rows) | – | – | wake, 250 ms debounce, 30 s backstop, dirty ledger | no | – | MIXED |
| B70 | `AccordRelayGate::decide` `accord_relay_gate.rs:683` | relay / refuse | persist verdict (seated signer; `delegates_to(self → root)`) | – | 10 s TTL; prime first | verdict yes, cache no | 4.2.1 | RULE |
| B71 | `prime` `accord_relay_gate.rs:720` (744-755) | resolve | – | – | resolver errors not cached | no | – | RULE + cache |
| B72 | `accord_relay_enforced` flag `runtime.rs:930` | withhold | – | – | flag | no | 4.2.1 | RULE |
| B73 | `share_plan` `attestation_bind.rs:959` | forward / refuse | row | – | – | yes | 4.4.3.3.1 | RULE |
| B74 | `custody_for` `attestation_bind.rs:772` | forward / park (`AwaitingActor`) | row | – | signers in hand | no | 5.3.2.2 | RULE |
| B75 | `keep_local` `attestation_bind.rs:1138` | hold local / refuse | row | – | – | yes | 5.3.2.2 | RULE |
| B76 | `RoutesTo::of` `attestation_bind.rs:873` | route | audience | – | – | yes | 5.2 | RULE |
| B77 | `HoldingsIndex::want` 635; `drain_due` 510; `finish_drain` 580 `holdings_index.rs` | pull source | mirror of `signed_wire_index` | – | Ready / Booting / Suspect; 1 min audit | yes when Ready | – | RULE (as a cache) |
| B78 | `Position::covers` 175; `FeedState::distribute` 216 `store_feed.rs` | when the held set is re-read | – | – | 5 s spacing, dirt, 4096 inbox | no | – | TRANSPORT |
| B79 | `dirt_of` 240; `lookup` 512; `revalidate` 462; `cached_listing` 550 `key_plane_memo.rs` | offer listing source | per-subject reads | – | TTL 10 min, budget 256, generation | no | – | MIXED |
| B80 | `SubjectPullCharges::prior_verdict` 135; `PullOffers` 172; `MissKicks` 175 `subject_pull.rs` | serve / refuse; reach survival; kick | – | – | 120 s offer TTL, 24 answers, 60 s, cap 16,384 | no | 5.4.6 | MIXED |
| B81 | `MeshConfigReader::relief` `mesh_config.rs:246` | cadence, page limit, trace pause | signed `mesh_config` rows | – | 30 s cache | rows yes, cache no | 4.2.1 | MIXED |
| B82 | protocol predicates `protocol.rs:262, 333, 394, 435, 466, 489` | classify | kind | – | – | yes | – | RULE (`walk_stretches` is TRANSPORT) |
| B83 | `retired_framed_refusal` `key_plane_rows.rs:56` | refuse | kind | – | – | yes | – | RULE |
| B84 | `consumption_by_scope` `storage_contention.rs:58` | hold / evict input | held fountain meta | – | – | yes | 6.1.5.2 | RULE |

Not covered in area B: `summary.rs`, `serve_policy.rs`, `known_hashes.rs`, `convergence.rs`, `wire_frame.rs`,
`sim.rs` beyond grep; `attestation_bind.rs:1-500`; `emit_pass`'s body; the test bodies.

### 2.4 Area C: blobs, DAGs, custody and byte retention

| # | site | verb | R | P | X | f? | CC | side |
|---|---|---|---|---|---|---|---|---|
| C1 | `PullSink::offer` `blob_swarm/pull.rs:117` (121-132) | pull (enqueue) / discard when full | row references a sha | – | channel full (256) | **no**: a dropped offer is never re-offered | – | MIXED |
| C2 | `PullSink::key_grant_admitted` `pull.rs:162` (167-190) | pull (wake a parked DAG) | grant admission | recipient == local | KeyWaits register | no | – | MIXED |
| C3 | `BlobPuller::run` `pull.rs:1608` (1640-1687) | pull dispatch | – | – | 5 s tick, 15 min durability timer, levers, 4 in flight | no | – | TRANSPORT |
| C4 | `hold_back` `pull.rs:297` | park (throttle) | – | – | bulk lever | no | – | TRANSPORT |
| C5 | `pull_one` dedupe `pull.rs:2281` (2287) | refuse (`InFlight`) | – | – | in-flight set | no | – | TRANSPORT |
| C6 | `pull_one_inner` held check `pull.rs:2425` (2437-2460) | discard (`AlreadyHeld`) / resume DAG | `has_blob`, head kind and tier | – | – | yes | 6.1.5.3 | RULE |
| C7 | `BlobPuller::project` `pull.rs:2723` → `BlobMeaning::project_with` `meaning.rs:245` | refuse (`NoMeaning`) / park (`AuthorUnresolved`) | the row | author → identity | retry ladder | projection yes; wait no | 3.3.6, 4.4.3.2.4.1(b) | MIXED |
| C8 | `epoch_refusal` `pull.rs:428` | refuse (`NoEpoch`) | row | – | – | yes | – | RULE |
| C9 | `holders_for` `pull.rs:2328` (2341-2421) | pull source selection | tier, custody claims | author's nodes; deficit `live_here` | `Utc::now` (2399); retry | no | 5.2, 4.4.3.2.4.1(b), 6.1.5.3 | MIXED |
| C10 | `store_admission_with` `blob_swarm/mod.rs:925` (939, 985-1006, 1030-1049) | refuse / hold (Announce vs LocalOnly) | `BlobMeaning` | each holder's standing | operator consent, commons allowlist | no (config) | 5.2 | RULE |
| C11 | `admit_blob_store` `store_gate.rs:384` (402-438) | refuse / hold | standings, consent | – | – | yes over inputs | 5.2 | RULE |
| C12 | `sender_authorised` 343; `announce_is_possible` 324 `store_gate.rs` | refuse / hold | scope, standing | – | – | yes | 5.2 | RULE |
| C13 | `sender_standing` `persist_store_policy.rs:278` | (input) | local rosters | holder's principal and rosters | commons allowlist | yes, allowlist aside | – | RULE |
| C14 | `audience_standing` `persist_store_policy.rs:356` | (input) | local memberships | – | – | yes | – | RULE |
| C15 | `gate_refused` `pull.rs:1869` (1878) | park (axes 1-2) / refuse (0, 3) | – | – | retry ladder | no | – | MIXED |
| C16 | `BlobScopeRouter::route` `blob_swarm/scope.rs:408` via `resolve_holder_routes` `mod.rs:1601` | refuse a holder | content scope | holder in address table | `ScopeAddressTable` (MLS epochs); unarmed → all routes federation | no | 5.4.3 | RULE + table |
| C17 | `fetch_blob_scoped_with_disposition` `mod.rs:1157` (1276, 1340, 1360, 1363-1378, 1388, 1419, 1439, `pick_peer` 1665) | pull (which holder serves which chunk) | – | per-peer answers | RTT EWMA, strikes, HashMap order | no | – | TRANSPORT (Withdrawn abort is rule) |
| C18 | `choose_scoped_carrier` `blob_swarm/scope.rs:624` (625-638) | forward (derived address vs identity link) | – | – | path table (hops, next hop) | no | 5.4.6 (tsv) | MIXED |
| C19 | `size_refusal` 1383 / `declared_stored_len` 1417 `pull.rs` | refuse | row + received length | – | – | yes | 5.3.2.5 | RULE |
| C20 | `check_dag_plan` `pull.rs:685` (690-770) | refuse DAG | manifest | – | persist caps | yes | – | RULE |
| C21 | sealed manifest open `pull.rs:3228` (3236-3256) | park (`DagAwaitingKey`) | wrap held | – | KeyWaits, ladder | decision yes | – | MIXED |
| C22 | DAG repair readiness `pull.rs:3273-3292` | pull (lost chunks) | `sealed_dag_readiness` | – | – | yes | 6.1.5.3 | RULE |
| C23 | pre-promote chunk-key readiness `pull.rs:3635-3674` (1307, 1182, 1221) | park until every chunk opens | missing keys | – | `chunk_keys_progressed` memo (1799) | no | – | MIXED |
| C24 | `remediate_community_bound_chunks` `pull.rs:2966` | discard and re-pull | epoch binding | – | – | yes | – | RULE |
| C25 | `pipeline_admits` 1123, `adopt_batch_*` 1144/1162, `same_epoch_run` 1316 | pacing / batching | – | – | budgets | yes | – | TRANSPORT |
| C26 | `book_retry` 1820; `due_retries` 1778; `woken_dags` 1724; `settle_key_wait` 1747 | park / discard (ladder spent) | – | – | attempts, backoff, capacity | no | – | TRANSPORT |
| C27 | `store_whole` `pull.rs:2540` | hold (door by tier) | row | – | – | yes | 5.3.3.6 | RULE |
| C28 | `report_here` `pull.rs:2582` | offer (custody `here`, self and family) | row | – | – | yes | 6.1.5.3, 3.1.3.3, 5.2 | RULE |
| C29 | `durability_sweep_at` `pull.rs:1935` (1963-2034) | schedule | – | – | in-memory cursor, page, timer | no | 6.1.5.3 | TRANSPORT |
| C30 | `durability_of_file` `pull.rs:2173` (2197-2271) | offer `here`/`none`; pull (repair); refuse | row, custody acks, deficit | – | `now` vs 24 h refresh and 72 h liveness | no (rule deadline on a clock) | 6.1.5.3 | RULE |
| C31 | `withheld_in_pass` 2100; `book_custody_report` 2128 `pull.rs` | refuse under takedown | `deficit.withheld` | – | – | yes | – | RULE |
| C32 | `row_deficit` `durability.rs:94`; `PassCustody::row_deficit` 301 | (audience, deficit) | directory | – | `now`; per-pass memo | yes given `now` | 6.1.5.3 | RULE |
| C33 | `rarest_first` `durability.rs:357` | order of pulls | row | – | – | yes | 6.1.5.3 | RULE |
| C34 | `holds_whole` `durability.rs:397` | (hold test) | row | – | – | yes | – | RULE |
| C35 | `file_custody` `durability.rs:458` (466-479) | refuse `here` for a withdrawn file | via `row_lifecycle` | – | – | inherits #985 | 2.3, 3.1.3.3 | RULE |
| C36 | `scoped_arrival` `blob_swarm/scope.rs:528` (caller `edge.rs:7188`) | refuse | – | – | arrival address, own table | no | 5.4.6 | MIXED |
| C37 | `admit_blob_serve` `blob_swarm/scope.rs:832` (837-875; caller `edge.rs:7213`) | serve / refuse | content scope | – | arrival address; armed or not | no | (#499) | RULE fed by transport |
| C38 | `ChunkWaits::begin_serve` `chunk_waits.rs:184` | refuse (coalesce) | – | requester | 2 min cap | no | – | TRANSPORT |
| C39 | `SERVE_PERMITS` `chunk_waits.rs:86` | park a serve | – | – | permits | no | – | TRANSPORT |
| C40 | `PersistBlobChunkSource::read_chunk` `persist_source.rs:403` (418-491) | serve / refuse | bytes, DAG link | requester (ignored by persist) | RevocationRegister | no (register) | 2.3 | RULE + memo |
| C41 | `chunk_in_named_dag` `persist_source.rs:177` (187-255) | refuse | row | – | – | yes | 2.3 | RULE |
| C42 | `serve_result_to_chunk` `mod.rs:621` (627-709) | serve / refuse mapping | persist verdict | – | disk pressure (690) | mapping yes | 2.3 | RULE + TRANSPORT arm |
| C43 | `ChunkWaits::wait` 110 / `expire` 132 / `answer` 149 | hold late answer / discard unsolicited | – | – | keep window | no | – | TRANSPORT |
| C44 | `revocation::observe` `revocation.rs:366` | classify | row | – | – | yes | 2.3 | RULE |
| C45 | `apply_observation` `revocation.rs:391` (398-418) | discard bytes | row | – | register, pending queue | no | 2.3 | RULE + memo |
| C46 | `resolve_withdraws_target` `revocation.rs:453` [T] (465-475) | park the `withdraws` (target not held) | – | – | arrival order; pending cap 4096 | no | – | RULE deferred via memo |
| C47 | `authorized_rule` `revocation.rs:513` | gate eviction | target, admission depth | – | – | yes [B: depth is a stored column] | – | RULE |
| C48 | `complete_known_references` `revocation.rs:550` | (reference set) | binding index | – | – | yes | – | RULE |
| C49 | `RevocationRegister::note_withdrawn` 245; `verdict` 267; `consent_for` 287 | discard decision | – | – | known set = rows seen since process start | no | – | RULE over a memo |
| C50 | `evict_revoked` `revocation.rs:588`; `BlobEvictor` 142 | discard | row | – | – | yes | – | RULE |
| C51 | `files::row_lifecycle` `files.rs:2234` [T] (2246-2266); `retraction_counts` 2277 [T] | (Withdrawn / Recanted / Superseded / Live) | composers + stored `withdraws_admission_rule` | – | – | **no** (#985) | 2, 2.3 | RULE |
| C52 | `publish_tick` `swarm/runtime.rs:986` (1013-1076) | offer a holding claim to each cohort peer | held fountain content | peer | cohort callback, cadence, signer present | no | – | MIXED |
| C53 | `HoldingsScopeGate::admits` `swarm/scope.rs:551` | offer / refuse a holding | `resolve_projection_recipients` | peer | address table | no | 5.2, 6.1.5.3 | RULE + table |
| C54 | `cohort_admits` 750; `read_verdict` 847 `swarm/scope.rs` | refuse / offer | via persist | via persist | – | yes | 5.2, 6.1.5.3 | RULE |
| C55 | `register_observed_claim` `runtime.rs:781`; `admit_claim_and_book` `swarm/scope.rs:987` | hold (count claim) / refuse | – | claimant | observed map | no | 6.1.5.3 | RULE |
| C56 | `ObservedClaims::upsert` 467 / `prune_expired` 480 `swarm/runtime.rs` | hold / discard a claim | – | – | `Instant`, 10 min TTL | no | – | TRANSPORT (a rule deadline) |
| C57 | `weighted_holder_equivalents` `swarm/runtime.rs:531` | (count) | claims | – | – | yes | – | RULE |
| C58 | `converger_tick` `swarm/runtime.rs:1323` (1451-1625) | discard (tier / hard) / repair | local holdings | – | ephemeral claims, RTT, relief, register | no | 6.1.5.3 | MIXED |
| C59 | `full_holding_audience` `swarm/runtime.rs:1267` | keep / repair target | audience | – | – | yes | 6.1.5.3 | RULE |
| C60 | `should_eject_above_target` `holonomic/swarm_rarity.rs:579` | discard / keep | counts, policy, consent | – | – | yes | – | RULE |
| C61 | `should_eject_with_diversity` `swarm_rarity.rs:660`; `diversity_contribution` `swarm/diversity.rs:195` | keep (veto) | – | – | RTT | no | – | TRANSPORT |
| C62 | `compute_consent_aware_rarity` `swarm_rarity.rs:780` | keep / evict eligible | claims, consent | – | – | yes [B: not called by the converger] | – | RULE |
| C63 | `with_mesh_relief` 271 / `shrink_to` 235 `swarm/runtime.rs` | bound policy | – | – | mesh-config TTL row | no | – | TRANSPORT |
| C64 | `PersistGroupContentStore::seal` `group_content/persist_store.rs:396` | hold; persist mints grants per encrypted write (96-99) | tier | – | – | yes | – | RULE |
| C65 | `seal_chunked_stream` 492; `write_chunks` 857 `persist_store.rs` | hold; one stream DEK per (stream, epoch) (#969); edge writes epoch 0 (381-388) | row | – | – | yes | 5.3.3.1 | RULE |
| C66 | `evict_unsealed` `persist_store.rs:943` | discard chunks of a refused write | row | – | – | yes | – | RULE |
| C67 | `spawn_holding_claim_reack` `persist_store.rs:239` | re-offer `here` claims | – | – | hourly sweeper, renew > 1 day, lapse 72 h | no | 3.1.3.3 | RULE deadline |
| C68 | `seal_file` `files.rs:997` (1023); `must_chunk` 1251 | hold shape: inline vs DAG | declared length | – | – | yes | 2.6.1.3, 5.3.3.1 | RULE |
| C69 | `sealed_body_members` `chat.rs:975` (1023) | refuse a write nobody can read | grants | – | – | yes | – | RULE |
| C70 | `chat_row_shaped` `chat.rs:813` (851-856) | offer shape (born `self` then widened, or `community`) | row | – | – | yes | 5.2 | RULE |
| C71 | `on_file_pulled` 800; `emit_receipt` 734 `receipts.rs` | offer a receipt at the file's cohort | row | – | dedupe list cap 4096 | yes | 5.3.3.6 | RULE |
| C72 | `admit_receipt_row` `receipts.rs:980` (995-1102) | refuse / hold a receipt | row | signer's principal | – | yes | 5.3.3.6, 3.3.6 | RULE |
| C73 | `ReceiptLedger::is_receipted` 1170, `hydrate` 1177 `receipts.rs` (used `bridge.rs:3475`) | refuse a re-offer | – | peer has receipted | in-process ledger | no | – | MIXED |
| C74 | `coalesce_fresh_as_of` `touch_claim.rs:191`; `produce_*_touch` 506/530/542 | offer a liveness claim | – | – | `Utc::now`, 60 s bucket | no | 3.2 | RULE deadline |
| C75 | `ensure_content_occurrence` `content_occurrence.rs:222` | (makes this node a grant target) | occurrences | occurrences | – | – (header only) | – | RULE |

Not covered in area C: the responder body `edge.rs:7188-7330` beyond the call sites; persist's
`serve_blob_to_peer`, key-grant minting and purge predicate; `pull.rs` 3305-3620, 3815-3973, 4016-4100;
`meaning.rs` 549-740; the bodies of `content_occurrence.rs` and `touch_claim.rs`.

### 2.5 Area D: transport relay, forward and announce (src/transport, announce_suppression.rs)

In this table `R/` = `src/transport/reticulum.rs` and `T/` = `src/transport/`.

| # | site | verb | R | P | X | f? | CC | side |
|---|---|---|---|---|---|---|---|---|
| D1 | `listen_active` `R/:11457` (11506-11514, 11769-11779, 11845-11867) | offer (unsealed RNS announce) | own attestation | – | 300 s interval (2200), 10 s on-event min (1104), link-up event | no | 5.3.3.5 E1 | TRANSPORT |
| D2 | `federation_visible` branch `R/:4134` | offer / refuse (announce at all) | – | – | config `federation_visible` (2064) | no | – | RULE as a config lever |
| D3 | `ScopePrivacyAnnouncePolicy::decide` `announce_suppression.rs:183` | refuse (suppress) | – | – | dest→scope table, registration order; unknown suppresses (192) | over (dest, scope), not rows | 5.4.6 (tsv) | RULE |
| D4 | `should_suppress_announce` `announce_suppression.rs:49` | refuse | scope | – | – | yes | – | RULE |
| D5 | `spawn_first_words` `R/:18135` (identity plane only 18157-18160); `push_own_announce_frame` 20108, `push_own_bundle_frames` 20234 | offer (own CANN + CBND on keyed responder link) | own announce, bundle | – | plane, MDU, delay | no | 5.3.3.5 E1 | MIXED |
| D6 | `push_own_owner_binding` `R/:20169` | offer own owner binding (links we dialled) | own binding | – | link direction | no | – | MIXED |
| D7 | `receive_announce` `R/:20726` (lane 20710; 20772-20802) | hold (Advisory bind) / discard (queue full) | signed attestation | peers-map entry | first-seen memo, queues 256/64, arrival order | no | – | MIXED |
| D8 | `handle_announce_frame` `R/:20628` (20653, 20669) | discard (CANN not bound to link) | – | link identity | dialled-link record | yes over (frame, link id) | – | MIXED |
| D9 | `answer_route_request` `R/:16720` (16738, 16742, 16762-16774) | serve on request (own route row + key record) | own live route row with pair; own key record | requested key; `holds_key_record` | link plane, MDU | rule part yes | 5.3.3.5 E1 | MIXED |
| D10 | `LinkSeals::admit_route_request` `T/link_seal.rs:1541` (1548-1553) | refuse | – | – | once per link; 4 per 10 s per sender; 32 per 10 s node | no | 5.3.3.5 | TRANSPORT |
| D11 | `fetch_route_over_link` `R/:14351` (from 13913-13918) | pull (peer's own route) | held key record? (14366) | – | 30 s budget, 3 s timeout | no | 5.3.3.5 E1 | MIXED |
| D12 | `verify_route_answer` `R/:16625` (16637, 16649-16670) | discard / hold | held key record or ML-DSA key | – | `pqc_anchor` registry | mostly yes | 5.3.3.5 | RULE |
| D13 | `PeerTransitResolver::resolve_authenticated` `T/transit_kex_peer.rs:124` (129, 145) | refuse dial if no pair | Rooted bindings; self-signed route | – | `pqc_anchor::pending` (135) | yes, anchor aside | 3.3.6.2 | RULE |
| D14 | `dial_transit_pair` `R/:13354` (13375, 13384) | pull vs refuse | pair rows | – | `has_path` | no | 5.3.3.5 E1 | MIXED |
| D15 | `undialable_now` `R/:10097` → `send_live` 11918 | refuse (replication frame) | pair rows | – | live link, path | no | 5.3.3.5 E1 | MIXED |
| D16 | `link_is_forwarded` `R/:560` | (input) | – | – | interface, hops | no | 5.4.3 | TRANSPORT |
| D17 | `offer_withheld` `R/:14176` | refuse offer | – | seat / layer | forwarded, shaped count | no | 5.4.3 | TRANSPORT |
| D18 | `answer_shaping_offer` `R/:17381` (17402-17456) | serve / refuse with referrals | – | attributed key, seat, layer, obligation | plane, tier, counts | no | 5.4.3, 5.4.6 | MIXED |
| D19 | `LinkShapers::at_bound_for` `T/link_shaping.rs:3185` | refuse | – | `is_seat_link` 2867, `is_layer_peer` 2921 | counted links, `max_links` | no | 5.4.3 | MIXED |
| D20 | `refresh_active_seats` `T/link_shaping.rs:2805` (from `R/:17883`, tick 11720) | discard (close seat link off roster) | – | seat roster via timer cache | timer | no | 5.4.3 | MIXED |
| D21 | `load_refuses` 2502; `next_shed` 2512 → `shed_one_shaped_link` `R/:17859` | refuse / discard | – | `obligation_of` | service tier | no | – | MIXED |
| D22 | `asked_links_idle` `T/link_shaping.rs:3297` → `R/:17938` | discard (close) | – | – | idle 10 min TTL, jitter | no | 5.4.3 | TRANSPORT |
| D23 | `agree` `T/link_shaping.rs:1295` | negotiate | – | – | two offers | yes (not rows) | 5.4.3 | TRANSPORT |
| D24 | `Lane::of` `T/link_shaping.rs:623` (652, 668, 719) | priority contact vs sync | row type | – | – | yes | 5.4.3 (#962) | MIXED |
| D25 | `needs_bulk_plane` 3647; `is_bulk_payload` 509; `reply_link_for` `R/:10177` | forward (plane) | type, size | – | `reach_frames` | no | 5.4.3 | TRANSPORT |
| D26 | `bulk_dial_refused` `R/:10259`; `send_live` 12065 | refuse | – | – | shaped link, 2 min memo (346) | no | 5.4.3 | TRANSPORT |
| D27 | `row_refused_off_direct` `R/:10210` | refuse row | – | – | `require_shaped_links`, punched iface, hops | no | 5.4.3 | TRANSPORT |
| D28 | homed-elsewhere refusal `R/:12056` | refuse row | – | – | 2 min memo | no | 5.4.3 | TRANSPORT |
| D29 | `referral_frames` `R/:17635`; `pick_referrals` 17594; `referable_route` `T/shaping_referral.rs:157` | offer (third parties' route rows + key records) | referee's live route, key record, `node_announced` | – | `peer_capacity` reports, random tiebreak, 2 s, 8 reads | rule half yes (157-176) | 5.4.3, 5.4.6 | MIXED |
| D30 | `home_on_referrals` `R/:14058`; `install_referred` 13989 (first held wins 14022-14028) | pull / hold (Advisory) | verified referral row | – | homed link, TTL, path | no | 5.4.3 | MIXED |
| D31 | `accept_referral_part` `T/link_shaping.rs:3125` | discard unless offer pending | – | – | pending state | no | 5.4.3 | TRANSPORT |
| D32 | `handle_onion_frame` `R/:17768` (17791, 17824, 17825) | forward / discard | – | – | shaped link to next hop, delay, period | no | 5.4.6 | TRANSPORT |
| D33 | `LinkSeals::inbound` `T/link_seal.rs:1392` (1405, 1423, 1437) | refuse | – | – | link state | no | 5.3.3.5 E1 | TRANSPORT |
| D34 | `LinkSeals::open` 1630; `hold_before_keys` 1765 | hold / discard | – | – | 32 frames, 8 MiB + 25 per link | no | 5.3.3.5 | TRANSPORT |
| D35 | `hold_for_attribution` `T/link_seal.rs:1843`; `attribution_expired` 1904; caller `R/:15669-15706` | park, discard at 5 s | – | binding names the link yet | 5 s budget (213), 100 ms tick | no | 5.3.3.5 E1 | MIXED |
| D36 | `admit_unattributed_frame` `T/link_seal.rs:2112` | refuse / admit (first contact) | frame (signer, carried key record) | claimed initiator | – | **yes** | 3.2, 5.3.3.5 | RULE |
| D37 | pinned-link check `R/:15709` | refuse | frame class | – | pin state | no | 3.2 | MIXED |
| D38 | `gate_handshake` `R/:17047`; `identity_has_standing` 16996; `binding_has_standing` 16975; `admit_handshake` 17028 | refuse handshake | – | Rooted binding or owns_key + seat/room/contact | persisted-standing table, rates, 1 s grace | no | 5.3.3.5 | MIXED |
| D39 | `bound_keyed_strangers` `R/:16938` | discard (oldest past 512) | – | standing | age order | no | – | MIXED |
| D40 | `close_evicted` 16963; `park_while_keying` 17109; frame after close 17195 | discard / park | – | – | caps, keying | no | 5.3.3.5 | TRANSPORT |
| D41 | `shaped_inbound` `R/:17271` | discard cover / refuse kind | – | – | shaper state | no | 5.4.3 | TRANSPORT |
| D42 | `attribute_and_deliver` `R/:15221` (15256-15752) | discard / hold / route | frame | peers map, link identity, bindings | reassembler, plane record | no | 5.3.3.5, 3.2 | MIXED |
| D43 | `gate_attribution` `R/:15856` (15884-15916; heal 15958-15981) | refuse attribution | hybrid `SignedTransportDestination` | peers map | 3 s cache (1133), log throttle | no | (#393) | RULE + cache |
| D44 | `process_peer_bundle_frame` `R/:20438` | hold (Rooted) / refuse | announced commitment, bundle | link binding | 64 KiB cap | yes | – | RULE |
| D45 | `send_live` `R/:11894` (11918, 11980-11992, 11995, 12010, 12029, 12077, 12137) | offer / park / refuse | – | candidates from peers map and routes | delivery config, blackhole, link, path | no | 5.3.3.5, 5.4.3 | MIXED |
| D46 | `send_on_reply_path_live` 12159; `_only_live` 12196 | forward on arrival link | – | – | link liveness | no | – | TRANSPORT |
| D47 | relay steer `connect_and_key` `R/:13794`; `roster_relays_first` `T/relay_tier.rs:73` | relay choice | – | roster key | relay routes, hops, seeded draw | no | – | MIXED |
| D48 | `ForwardAdmission::decide` `T/relay_tier.rs:238` (248-251) | relay for others / refuse | – | – | forwarded-link ledger, capacity, exempt set | no | – | TRANSPORT |
| D49 | `ask_for_paths` 19618; `ask_through_landed_routes` 19661 | pull (path request) | landed route | – | wanted set, 20 s memo | no | – | MIXED |
| D50 | `direct_link_requested` `R/:19180`; `accepts_direct` `T/direct_path.rs:474`; `waits_for_standing` 499 | serve / refuse (disclose address) | – | shares room / contact (`direct_standing` 14603) | accept config, poll | no | (#805) | MIXED |
| D51 | `DirectPathTracker::admit` `T/direct_path.rs:646`; `dispatch_proposal` `R/:14557` | offer proposal | – | – | backoff | no | 5.4.6 (doc) | TRANSPORT |
| D52 | `SelfSignedRouteProducer::ensure` `T/self_route.rs:202` (212, 232, 247, 280) | offer own route row | own stored signed row | – | fingerprint memo, epoch config, tick | no | 3.3.6.2 | RULE + memo |
| D53 | `LxmfServeNode::serve_get` `T/lxmf_serve.rs:618` (626-668) | serve / refuse | – | requester destination | audience roster via address table, limits | no | – | MIXED |
| D54 | `download` `T/lxmf_serve.rs:695` (707, 725) | serve / withhold | – | – | mailbox, caps | no | – | MIXED |
| D55 | `acknowledge` `T/lxmf_serve.rs:748` | discard (own mailbox) | – | requester | – | yes | – | RULE |
| D56 | `serve_upload` 801; `park` 901 (919-936) | hold / refuse | – | recipient from ciphertext | roster, PoW stamp, caps | no | – | MIXED |
| D57 | `MailboxState::sweep` `T/lxmf_serve.rs:470` | discard (168 h) | – | – | arrival `Instant` | no | – | MIXED |
| D58 | `LxmfPropagationNode::validate_and_store` 250; `fetch` 312 | hold / serve | – | – | stamp, capacity; **unscoped** (doc 196-201) | no | – | RULE gap |
| D59 | `MemoryStoreAndForward::queue` `T/store_and_forward.rs:165`; `drain` 231 | hold / discard / serve | – | – | `SystemTime`, arrival order, caps | no | – | TRANSPORT |
| D60 | `ReceiverLayerPolicy::admits` `T/realtime_av.rs:292` | forward / discard by layer | – | – | receiver cap, chunk header | yes (not rows) | 5.3.3.2.4 (tsv) | TRANSPORT |
| D61 | `RealtimeFanout::plan` 963; `plan_layered` 1040 | forward subset | – | – | reachability history | no | 5.3.3.4 (tsv) | TRANSPORT |
| D62 | `RelayNode::forward` `T/realtime_av_relay.rs:566`; `subscribe` 403 | relay | – | – | subscriber roster, layer, seq ledger | no | – | TRANSPORT |
| D63 | `Admission::request` `T/realtime_av_alm/controller/admission.rs:663` (674-788) | relay admit / refuse / preempt | – | room membership, ancestry | capacity, ledger order, tier, rng | no | 5.4.6, 6.1.6 | MIXED |
| D64 | `AlmState::forward_exclude` `T/av_call/alm.rs:747` | relay | – | – | selector, ledger, dedupe | no | – | TRANSPORT |
| D65 | `forward` `T/av_call.rs:4749` (4775) | relay (legacy) | – | – | `opts.relay`, caps | no | – | TRANSPORT |
| D66 | `own_exclude_on` `T/av_call/alm.rs:636` | offer own stream | – | – | role, window | no | – | TRANSPORT |
| D67 | `depth_zero_refusal` `T/av_call/alm.rs:555` | discard OFFER | bound publisher (in memory) | – | – | mostly | – | RULE |
| D68 | `send_v2_bindings_to` `T/av_call.rs:4691` (4706) | offer / relay bindings | – | – | `opts.relay`, caps | no | – | MIXED |
| D69 | `AvRelay` `T/realtime_av_runtime.rs:642` (650-656) | relay without a ChunkAuth check ("Dormant") | – | – | – | – | – | TRANSPORT (gap) |

Not covered in area D: `realtime_av_alm` sim, heal, join, delivered, transit gate and `controller/selector.rs`;
`realtime_av_dispatcher.rs`, `realtime_av_mls.rs`, `realtime_av_session.rs`; most of `av_call.rs`; the bodies of
`resolve_announce_cold_start`, `heal_or_report_attribution_miss`, `send_via_reverse_path`, the
`resolve_link_attribution*` family and `deliver_av_frame`; the scoped-lease and `prime_peer` paths; the
reassembler internals.

### 2.6 Area E: gate modules and inbound dispatch (edge.rs, first_contact.rs, verify.rs and neighbours)

| # | site | verb | R | P | X | f? | CC | side |
|---|---|---|---|---|---|---|---|---|
| E1 | `drain_inbound` `edge.rs:964` (982-985) | discard | – | – | 256 dispatch slots | no | – | TRANSPORT |
| E2 | `route_replication_frame` `edge.rs:6157` (6191-6242) | discard / forward to coordinator | – | `source_key_id`, `link_key_id` | attribution state; #968 drop memo | no | – | MIXED |
| E3 | `bootstrap_carve_out_source` `edge.rs:6459` | hold (un-attributed Key / IdentityOccurrence) | – | link identity | link | no | – | MIXED |
| E4 | `route_attributed_frame` `edge.rs:6361` (6404-6426) | discard | – | – | round state, inbox | no | – | TRANSPORT |
| E5 | `admit_first_contact` `first_contact.rs:1096` (1110-1142) | hold / refuse a key row | held key rows | signer, carried row | rate gate | no (budget) | (FSD FIRST_CONTACT §2.2) | MIXED |
| E6 | `FirstContactGate::admit` `first_contact.rs:250` | refuse | – | sender, link bucket | windows over `received_at`; 32/h node | no | – | TRANSPORT |
| E7 | `FirstContactOutcome::drops` `first_contact.rs:175` | discard | outcome | – | – | yes | – | RULE |
| E8 | introductions solicitation `edge.rs:6684-6704` | hold / discard introduced keys | – | signer | `opaque_request_pending` | no | – | MIXED |
| E9 | `admit_introduced_keys` `first_contact.rs:1159` (1179-1194) | hold / refuse | key rows | – | index cap 8 | no | – | MIXED |
| E10 | `admit_introduced_attestations` `first_contact.rs:1204` | hold / refuse | – | – | index cap 16 | no | – | MIXED |
| E11 | `OwnerBindingCarveOut::admit_*` `first_contact.rs:601, 680, 754` | hold / refuse | `owner_of(local)`, owner key row | attester | un-attributed frame, cap 4 | mostly | 3.2 | RULE |
| E12 | owner-binding answer `first_contact.rs:626-639`, `answer_on` 643 | offer own binding on reply path | own binding | sibling | only on NEW admission (799 vs 800) | no (first-held event) | – | MIXED |
| E13 | `own_owner_binding` `first_contact.rs:860` (927-937) | offer on dial | rows about self | – | `Utc::now` (926) | yes modulo now | – | RULE |
| E14 | `VerifyPipeline::verify` `verify.rs:1519` (1525-1588) | discard | signer key row | – | replay LRU with `Utc::now`, size cap | no | 2.6.4 (tsv) | MIXED |
| E15 | consumer cohort-scope check `edge.rs:6830` (6856-6907) | discard | owner / node rows | `policy_blob.cohort_scope` (operator metadata, not a row) | enforcement Strict / WarnOnly / Off | no | 1.13.3.3, 3.2 | RULE + lever |
| E16 | `key_is_own_node` `edge.rs:5989` | predicate | `owner_of`, `nodes_stewarded_by` | – | – | yes | 1.13.3.3, 3.2 | RULE |
| E17 | trust short-circuit `edge.rs:6931` (6951-6974) | discard | – | persist `trust_score(signer)` | threshold, enabled flag | no | – | MIXED |
| E18 | ContentBody gate `edge.rs:7006` | discard | – | – | `max_content_body_bytes` | partly | – | MIXED |
| E19 | ContentBody / Miss correlation `edge.rs:7031-7071` | hold / drop | – | – | pending map | no | – | TRANSPORT |
| E20 | BlobChunkBody / Miss `edge.rs:7090-7115` | hold / discard | – | – | pending map, size | no | – | TRANSPORT |
| E21 | BlobChunkFetch scope admission `edge.rs:7137` (7188-7287) | serve on request / refuse | content scope | requester | arrival scope, epoch address | no | 5.4.6 | MIXED |
| E22 | serve coalescing `edge.rs:7299-7307` | discard repeat | – | – | `ServeInFlight` | no | – | TRANSPORT |
| E23 | serve permits `edge.rs:7310-7316` | hold / drop | – | – | semaphore | no | – | TRANSPORT |
| E24 | `read_chunk` outcome `edge.rs:7321` (7343, 7424, 7434) | serve / refuse | chunk held, DAG membership | – | – | partly | – | MIXED |
| E25 | no chunk source `edge.rs:7598-7606` | discard | – | – | wiring | – | – | TRANSPORT |
| E26 | AccordCarrier multi-sig gate `edge.rs:7628` (7631-7673) | refuse, emit refusal row | `list_accord_holders` | multi-sig | read fault → refuse | ~yes | (FSD §4.5) | RULE |
| E27 | DeliveryAttestation emit `edge.rs:7792` | offer (emit row) | message type | – | – | yes | – | RULE |
| E28 | ContentMiss → `emit_withdraws` `edge.rs:7757` | offer a `withdraws` | – | holder | the miss arriving | no | (CEG §10.1.2) | MIXED |
| E29 | ACK matching `edge.rs:7825` (7830-7852) | discard reply with no outbound row | – | – | outbound queue state | no | – | TRANSPORT |
| E30 | delegation authority gate `edge.rs:7869` (→ 10331; 7878-7930) | refuse + emit refusal | `delegates_to` chain | signer | gate flag, operator trust roots, depth | no | (CEG §8.1.12.7) | RULE + levers |
| E31 | OpaqueEvent fan-out 7964; OpaqueResponse 7986 | forward locally / discard | – | – | subscribers, pending | no | – | TRANSPORT |
| E32 | OpaqueRequest answer `edge.rs:8112` (8123-8205) | serve (adds own `key:record`) | own key record | requester | handler, first-contact outcome, reply path | no | – | MIXED |
| E33 | L1-CDN prefetch `edge.rs:8349` | pull (external) | – | – | `agent_mode`, flag, URI | no | – | TRANSPORT |
| E34 | handler dispatch `edge.rs:8404-8440` | discard if no handler | – | – | registry | – | – | TRANSPORT |
| E35 | `enforce_federation_class_scope` `edge.rs:5869` | refuse offer | envelope scope | – | enforcement config | yes over config | (#48-A) | RULE |
| E36 | `enforce_point_to_point_scope` `edge.rs:5914` | refuse offer | owner rows | recipient `policy_blob` | config | no | 3.2 | RULE |
| E37 | `send_mandatory_with_cohort_scope` `edge.rs:3536` (3577-3617) | offer to every peer | – | – | operator `PeerDirectory::list_recipients` | no | – | MIXED |
| E38 | `send_federation` `edge.rs:3801`; `current_stewards` `outbound.rs:130` | offer to stewards | steward key rows | – | – | yes | – | RULE |
| E39 | `CohortScope::allows_recipient_scope` `cohort_scope.rs:164` | predicate | scopes | – | – | yes | – | RULE |
| E40 | `CohortScope::default_for_audience` `cohort_scope.rs:238` | sets scope at authoring | context | – | – | yes | – | RULE |
| E41 | `family_gates::gates_for` `family_gates.rs:162` | selects gates | dimension | – | – | yes | 4.2.1 | RULE |
| E42 | `contextual_integrity::parameter_of*` 195 / 412 / 463 | label only | reason | – | – | yes | 4.2.1, 5.4.6 | RULE (labels) |
| E43 | `self_room::decide_with_republished` `self_room.rs:199` | membership action (who can address self/family bytes) | roster, rival claim, KeyPackages | – | held MLS tree | yes over inputs | 4.4.3.2.4.1(a), 5.4.6 | RULE |
| E44 | `republished_from` `self_room.rs:294` | input to E43 | – | – | local `member_joins` instants, 5 s skew | no | – | MIXED |
| E45 | `family_room::roster` / `families_of` 79 / 107 | input to E43 | family members, owners | – | – | yes | – | RULE |
| E46 | `delivery_mode::decide` `delivery_mode.rs:105` | deliver / drop / fail loud | `delivery_mode` field | – | `path_reachable` | yes | 5.3.3 (tsv) | MIXED; **no production caller** |
| E47 | `gated_save_provenance` `bundle_gate.rs:565` (574-658; callers `R/:20586, 21731`) | hold binding Rooted / downgrade Advisory | presenter and pipeline key rows, `infra:attest` grants | presenter's bundle | gate mode (default Off), verdict cache, faults | no | 3.1.2.1, 3.3 | MIXED |
| E48 | `PeerBundleStore::register` `bundle_gate.rs:224` | hold / refuse bundle bytes | – | – | 64 KiB, 256-peer cap (arrival order) | no | – | TRANSPORT |
| E49 | `pipeline_blessing` `bundle_gate.rs:493` | standing predicate | capability walk, co-scrub rows | – | – | yes (reader-relative) | 3.1.2.1 | RULE |
| E50 | `holds_active_seat` 63 / `active_seat_roster` 89 `peer_obligation.rs` | predicate | tombstones, role rows, baked bundle | – | `recognised` set (config) | no | – | RULE |
| E51 | `LivePeerObligations::read` / `obligation_of` `peer_obligation.rs:206 / 252` | protect from shedding | own devices, seats, send set | – | memo 10 s, budget 1 s, backoff 5 s | no | (FSD MESH §7) | MIXED |
| E52 | `LoadLevers::walk_stretch` 324; `page_budget` 340; `bulk_in_flight` 347; `durability_every` 353 | hold (stretch, page, throttle) | – | obligation | lever lease | no | – | TRANSPORT |
| E53 | `ServiceTier::lever` `load_ladder.rs:192` | shed / refuse / stretch | – | – | tier, hysteresis | no | – | MIXED (never-shed set is rule) |
| E54 | `ObligationSet::class_of` `load_ladder.rs:761` | input to E53 | – | – | event memo; unknown → Ordinary | no | – | MIXED |
| E55 | `dispatch_one` `outbound.rs:543` (568-729); `preferred_transport_index` 758 | forward / retry / park | – | – | reachability, backoff with jitter, `Utc::now` | no | 5.3.3.5 (label) | TRANSPORT |
| E56 | `run_sweeps_beating` `outbound.rs:794` | discard (ack timeout, TTL) | – | – | timers | no | – | TRANSPORT |
| E57 | `ScopeAddressTable::accepts_inbound` 999; `plane_of` 1012 | accept / refuse arrival | – | – | installed epochs, retired memory | no | – | TRANSPORT |
| E58 | `ScopeLifecycle::seal_due` 738 / `seal_group_due` 357 / `epoch_advanced` 513 / `members_refreshed` 621 / `leave` 691 | stop accepting an address | – | – | 5 min timer (116), epoch order | no | 5.4.6 | MIXED |
| E59 | `contact::resolve_inner` `contact.rs:186`; `PersistLens::request_key_body` 1403 | pull (queue a Key Pull) | key, owner rows | – | caller-driven lookup, queue | no | – | MIXED |
| E60 | `RootingDirectory::node_announced` `verify.rs:934` | predicate (feeds A44) | `owner_of`, announcing rows | – | – | yes | 5.4.6 | RULE |
| E61 | `binding_stands` `verify.rs:1127` | predicate | route rows, revocations | – | `Utc::now` vs `effective_at` | yes modulo now | – | RULE |
| E62 | `authenticated_self_signed_transit_pair` `verify.rs:721` | refuse a link seal | route rows, key row | – | `pqc_anchor` memo | no | 3.3.6.2, 5.3.3.5 | TRANSPORT |
| E63 | `InviteGate::admit` `invite_gate.rs:148` | refuse (presentation) | – | – | rate window | no | – | TRANSPORT; not called in edge |
| E64 | `bundle_bootstrap_peers_held` (as B49), pyo3 kwarg `ffi/pyo3.rs:2972` | pull-peer selection | key record held | – | opt-out, latch | no | 5.2 | MIXED |

Operator levers that change a copy decision in area E: `cohort_scope_enforcement` (`edge.rs:437`, default
Strict at 633), `trust_threshold` and `trust_short_circuit_enabled` (454, 461),
`delegation_authority_gate_enabled` and its depth (535, 542), `baked_canonical_genesis_enabled` (565),
`l1_cdn_edge_enabled` and `agent_mode` (502, 392), `BundleSaveGateMode` (`bundle_gate.rs:124`), the peer
`policy_blob.cohort_scope`, host load levers, and `disable_bundle_bootstrap_peers`. None is an environment
variable in these files. Not covered in area E: the bodies of `verify_accord_carrier` past `edge.rs:10039` and of
`send`/`send_durable`; `rate_limit::make_room`; the `scope_addressing` install internals; `membership.rs`,
`community_roster.rs` and `cohort_addressing.rs` were skimmed and hold no copy decision.

### 2.7 Totals

Counted from the tables above. "Pure" counts a site whose f? cell is yes, including "yes, memo aside" and "yes
modulo now". "Rule-side" counts RULE plus the rule half of MIXED.

| area | sites | RULE | MIXED | TRANSPORT | already a function of (R, P), memo or `now` aside |
|---|---:|---:|---:|---:|---:|
| A offer and serve | 65 | 37 | 16 | 12 | 30 |
| B walks, pulls, backoff | 84 | 22 | 32 | 30 | 21 |
| C blobs and custody | 75 | 50 | 12 | 13 | 38 |
| D transport relay | 69 | 12 | 30 | 27 | 13 |
| E gates and inbound | 64 | 21 | 24 | 19 | 18 |
| **total** | **357** | **142** | **114** | **101** | **120** |

How the counts were taken is in the appendix. They were counted by a short script over the side and f? columns of these tables; a "partly" does not count as
pure.

What the totals say:

- About three sites in four (256 of 357) contain a rule.
- Nearly half of those (114) are mixed with transport.
- Only 120 sites are already pure over (R, P). The other rule-side sites need a memo, a clock, a config set or a
  link fact to answer, and §5 names each.

---

## 3. The line between rules and transport

### 3.0 The seam (normative for this design)

> **What the peer already holds is not a kernel input.** For a row (or a blob) and a peer, the kernel answers
> one of: **must move** (the peer is in the row's audience and the row is required for it, CC 5.2), **may move**
> (in the audience and appropriate, but neither requested nor required), **may be asked for** (in the audience;
> served only against an open request), or **never** (not in the audience), each with a reason token. For this
> node's own keeping it answers **hold**, **park** or **discard** (persist §5.9). **Is already there** is edge's:
> a transport fact, learned from the link (Summary, Diff, receipts in flight), subtracted after the kernel's
> answer and never fed back into it.

These words are used unchanged in the answer type (§4). An offer is the kernel's "must move" or "may move" minus
"is already there". A Deliver in answer to a Fetch is "may be asked for". A pull is this node's "hold" for a key
it does not yet satisfy (§4.4).

### 3.1 The line

Persist's document drew bytes and crypto against decisions. For edge the line is between **who may or must
receive a row** and **how and when it gets there**.

| stays edge's (transport) | why | moves to the kernel (rule) |
|---|---|---|
| links, paths, dialling, the E1 seal, reassembly, fragmentation (`frame_fragment.rs`, `link_seal.rs`, `reticulum.rs` send path) | properties of a connection, not of a row | nothing. **Constraint:** a transport refusal is always retryable, or the held set cannot converge (persist §2.1 states the same) |
| shaping, pacing, lanes, cadence, batching, page budgets (`link_shaping.rs`, `scheduler.rs`, `session.rs` budgets) | rate is a property of the link and the device class | the **priority class** of a row (`Lane::of`, D24: contact vs sync) is a property of the row's family, and is the kernel's |
| retry, backoff, round ids, inboxes, reply lanes (`no_route_backoff.rs`, `coordinator.rs`, `reply_lane.rs`) | failure handling of a transport | nothing |
| what the peer already holds (Summary refs, `last_remote_summary`, the receipt ledger) | learned from the link, not from signed rows; CC's processor excludes "what other nodes hold" (`part_4_composition_governance.md:2197-2203` [T]) | nothing. The kernel answers "may move / must move"; edge subtracts what the peer has |
| the store read path, indexes, cursors (`holdings_index.rs`, `store_feed.rs`) | storage | nothing; they become the `HeldSource` (persist §5.4) |
| A/V media forwarding, ALM capacity, layer policy | real-time, not rows | ALM membership and class refusals (D63's rule half) |
| abuse rate limits (first-contact budgets, route-request limits, subject-Pull charges) | transport defence | see the hard cases (§3.3) |
| **rules** | the same for every node | the audience rule of CC 5.2; scope and cohort (CC 3.1, 3.3.6); reach and the consent-free required set (CC 5.4.6); consent; custody and durability targets (CC 6.1.5.3); standing (Rooted, seated, owner); retention class (hash-first vs bodies); revocation, `withdraws` and takedown eviction (CC 2.3); first-contact admission of a self-authenticating row |

### 3.2 The mixed sites and how they split

Mixed sites (114) take one of five shapes. Each splits the same way.

| shape | example sites | split |
|---|---|---|
| **rule answer behind a budget or page** | A28, A30, A32, B10, B28, C9 | the kernel returns the owed **set** (ordered by a rule key, e.g. CC 5.2 required before appropriate); edge pages it under its budget. Today truncation is newest-first by `asserted_at` and a no-walk peer never reaches the rest (A28-A30; §5) |
| **rule answer behind a host or operator set** | A21 (`kind_publish_selector`), A27 (`recognised_seats`), A43, A49-A50 (cohort provider), A61, E15/E36 (`policy_blob`), E50 | the set becomes either rows (the host signs what it asserts), or one of the kernel's three non-row inputs (`me`: the node's own keys and the identities it speaks for). An operator setting that changes a verdict is persist's breaker class (g); edge has nine (§5) |
| **rule answer behind a link fact** | C18, C36-C37, D5, D35, D38, D42, E2-E3, E21 | the kernel answers given an attribution (who the frame is from); transport supplies the attribution. The 5 s attribution hold (D35) and the arrival-scope proof (C37) stay transport |
| **rule state behind a timer** | A36, C30, C56, C67, C74, D57, E58 | the deadline is a rule (a clock in `reactions.json`); the kernel returns `valid_until`, and edge wakes then (persist §5.4) |
| **rule answer behind a retry ladder** | B44-B48, C7, C15, C21, C23, C26 | "waits on a row not yet held" is the kernel's `Inert { retry: WhenAny(keys) }`; the ladder becomes an invalidation, and only the ask rate stays edge's |

### 3.3 The hard cases

- **PeerBurst and first-contact budgets are abuse rules and rate limits at once.** Persist 61.2.2's PeerBurst (600
  rows per window per attester [B: relayed in memory, cited only by test
  `bridge/tests/revocation_round_reads_971.rs:125`, "one attester's 1,100 rows trip `PeerBurst`" [T]]) and edge's
  `FirstContactGate` (E6, 32/h node-wide) refuse rows on arrival history. Under the kernel they must become
  **retryable transport refusals**: a refused row is not held, and the next offer re-presents it. They must not be
  inert verdicts, because an inert verdict over arrival history is order-dependent by construction. The cost is
  stated, not hidden: a burst of honest rows over the limit arrives later, never "for good".
- **Refusal backoff is a transport ladder wrapped around a rule.** The transient and terminal windows
  (`refusal_backoff.rs:144-183`, 20 s to 6 h) exist because edge cannot tell **when** the missing dependency will
  be held. With a read set it can. The terminal window survives only for a peer that keeps re-offering a row the
  kernel calls `Retry::Never` (malformed, unverifiable). That is a pure transport defence.
- **"Requested or required, and appropriate" (CC 5.2) is three different inputs.** CC 5.2's table
  (`part_5_transport_substrate.md:129-135` [T]) defines the three terms:
  - **appropriate**: a function of the row and the peer, so the kernel's.
  - **required**: a function of the peer's cohorts and CC 5.4.6's consent-free set, so also the kernel's.
  - **requested**: an event, "the peer itself pulls … an automatic diff is not a request". A request is not a
    row.

  So the kernel cannot answer "moves" without an input saying "a request for subject S is open from peer P".
  Edge carries that today as the 120 s `pull_offers` memo (A38, B80). A Pull is not a row: `PullMessage` is `{ kind, subject_key_id }`, unsigned, inside a
  sealed link frame (`protocol.rs:729-735` [T]). Either a Pull becomes a held row of the requester, or "requested" stays an edge input and the kernel's answer
  is `ServeOnRequest`, which edge turns into `Offer` while a request is open (§4.1).
- **Shaping leaks membership if it is per cohort.** `Lane::of` (D24) is per family (contact vs sync), which leaks
  nothing beyond the frame's existence. `is_seat_link` and `is_layer_peer` (D19) make bounds differ by peer
  class, and a per-cohort lane would let a link observer infer cohort traffic. The kernel may say what class a
  row is; it must not say which cohort a lane serves. Shaping stays a function of the link, never of the rule's
  read set.
- **Timers that are really rule deadlines:**
  - custody `here` 24 h refresh and 72 h liveness (C30, C67);
  - the 10 min holding-claim TTL (C56);
  - the 60 s touch bucket (C74);
  - the LXMF 168 h retention (D57);
  - the 5 min seal timer that keeps a removed member's previous-epoch address answering (E58);
  - the 120 s pull-offer window (A38);
  - `retired_of`'s `expires_at` (A36).

  The first six run from an **arrival instant held in memory**, not from a first-held instant held with the
  row, so they reset on restart. The kernel version reads the first-held instant of the row that opened the
  window, so a restart does not reopen it.
- **The tip margin is a rule in disguise.** A no-walk peer starts 60 s behind now (A3, `bridge.rs:1017` [T]), so
  what a stranger is offered unasked depends on the instant its link came up. CC 5.2 has no such window. The
  required set and the walk are the rule, and the tip is a cost optimisation that changes the set (§5).

### 3.4 What the kernel cannot see

The kernel's inputs are rows, first-held instants, the reader's trust set and the node's own keys (persist §1).
Three things edge decides with are none of these.

1. **What the peer holds.** It is learned from Summary refs, receipts and Pull answers. A copy that is
   appropriate but already held should not move. That subtraction is edge's, after the kernel's answer. The one
   exception is a receipt, which is a signed row (`receipts.rs:980`, C72). The kernel could read a receipt as
   "the peer holds the stream", and the receipt ledger (A8, C73) would become a kernel answer.
2. **Attribution.** "Which key this frame is from" is a link fact (D42-D43, E2). The kernel takes it as given.
3. **Open requests.** As above.

### 3.5 Where the factoring fails

§0 claims that each audience gate factors as `audience(row) ⋈ reach(peer)`. Here `reach(peer)` is computed
relative to `me` (the node's own keys), so "shares a room with me" and "is my owner's node" still factor. I
checked every RULE and MIXED gate row in the census: A7-A61, B28, B49-B51, B67, B73-B76, C6-C16, C28-C41,
C52-C55, C72-C73, D9-D13, D18-D19, D29, D36, D38, D44, D50, D53-D56, D63, D67, E5, E11-E13, E15-E16, E21,
E26, E30, E35-E39, E43, E47, E50. I checked them against their census record. I re-read the code only for the
[T] anchors in §2.1, so this list is [D] apart from those.

The sites that do **not** factor fall into four classes. Each class is where a new rule, or a new input, would
be needed.

| class | sites | what the answer needs beyond `audience(row)` and `reach(peer)` | what it would take |
|---|---|---|---|
| **a row the peer signed about this row** | A8 / C73 (receipt suppression, `receipted_by_peer` `bridge.rs:3460`, `ReceiptLedger::is_receipted` `receipts.rs:1170`); C9 (`holders_for` `pull.rs:2328`, custody claims by holder) | the pair (row, peer) through a third row: the peer's receipt or `custody:ack` naming the content | it is a signed row, so the kernel can read it with `DepKey::Refs(content)` filtered by signer. Under §3.0 it is **"is already there"** in signed form. Recommended: keep it on edge's side of the seam, and let edge read the receipt index, not the kernel |
| **an open request** | A38 (`serve_fetch` pull-offer reach, `bridge.rs:5553-5557`); A54-A56 (`subject_pull_answer` `5244`, `admit_third_party_pull` `9263`, `announced_testimony_holdings` `6520`); B5, B80 | the request's subject (a third party) and its window (120 s, `subject_pull.rs:36`) | a Pull is not a row (`protocol.rs:729-735` [T]). Either CC makes a request a signed row (it then factors), or "may be asked for" plus an edge-held request table stays the split (§3.3) |
| **history between this node and that peer** | A3 (tip margin, first sighting); A33 (`group_history_backfill`, first-sighting baseline); A61 (`names_only_required_subjects`: "a signer of a row **that seat delivered**"); B67 (`is_relayed_route`: `source_peer` vs signer); B29 (`peer_holds_offered` latch); E12 (owner binding answered only on a **new** admission) | **provenance**: which peer delivered which row, and when this node first saw the peer. Neither is a row, a first-held instant, the trust set or the node's keys | a new input: **first-held-from** (the peer a row first arrived from, written once beside first-held). Or a ruling that these are transport cost rules and change no audience. A33 needs neither: "a member is owed its group's history" is a set rule (§5) |
| **a link fact** | C36-C37 / E21 (`scoped_arrival`, `admit_blob_serve`: the request arrived on the group's derived address); D35, D42-D43 (attribution) | the address a frame arrived on proves possession of the group secret; attribution names the sender | stays transport (§3.4). The kernel answers given the attribution and the arrival scope as caller-supplied facts |

So the factoring holds for every audience, scope, consent, custody-target, standing and reach gate in the census.
It fails only where edge consults the peer's own claims, an open request, provenance, or the link. None of these
is an audience rule.

---

## 4. The answer type

### 4.1 One rule set, one answer type

Persist's §5.9 answers **what this node keeps**: `Placement::{Hold, Park, Discard}`. Edge asks **to whom a held
row goes**. Both are verdicts over the same tables:

- `family_model.json`'s `replication` column is already `{tier, audience, non_recipient, held}` per family. Its
  coverage is 176 `mixed`, 5 `code-v61`, 3 `gap` of 184 [T, `_meta.coverage`].
- `placement` is the column persist's §5.9 reads.

So **one answer type carries both**. Keeping is the answer for the pair (row, `me`), and moving is the answer
for (row, peer). The kernel computes both from the same `audience` fold.

```rust
/// CC 5.2, as §3.0 defines it. Ordered: a stronger answer implies the weaker ones.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd)]
pub enum Move {
    Never,          // the peer is not in the row's audience
    MayBeAskedFor,  // in the audience; moves only against an open request
    MayMove,        // in the audience and appropriate (addressed to, about, or placed in a cohort of the peer)
    MustMove,       // required: the peer must hold it to seal, address and take part (CC 5.4.6 set, its cohorts)
}

/// Carrying sealed bytes for someone else is not being in their audience (CC 5.2, "who may carry is the
/// rule of CC 5.4.6"). A separate verdict, read by relay, ALM, LXMF and onion forwarding.
pub enum Carry { May, MayNot }

/// What this node does with a row it holds or is offered: persist §5.9 unchanged.
pub enum Placement { Hold, Park { until: KeySet }, Discard }

pub struct CopyVerdict {
    pub keep: Placement,          // for `me`
    pub to: Move,                 // for the peer asked about (Never when the peer is `me`)
    pub why: Token,               // the reason for the weakest bound that applied
    pub class: RowClass,          // contact | sync (today's Lane::of, link_shaping.rs:623): a property of the family
    pub retention: Retention,     // Body | HashOnly (today's retention_for, retention.rs:51)
}

impl Kernel {
    /// Half one: a function of the row and rows about the row. Symbolic where it can be
    /// (Audience::Roster(g) rather than the expanded member list), so a roster change does not touch it.
    pub fn audience(&self, src: &dyn HeldSource, row: &RowView, ctx: &Ctx) -> Answer<Audience>;
    /// Half two: a function of held rows about the peer, relative to `ctx.me`.
    pub fn reach(&self, src: &dyn HeldSource, peer: &KeyId, ctx: &Ctx) -> Answer<Reach>;
    /// The join. No store reads; `reads` is the union of the two halves' reads.
    pub fn route(&self, a: &Answer<Audience>, r: &Answer<Reach>) -> Answer<CopyVerdict>;
    /// What this node must hold that it does not: the pull side, expressed as keys (subjects, groups,
    /// contents), because the kernel cannot judge a row it has not seen.
    pub fn wants(&self, src: &dyn HeldSource, ctx: &Ctx) -> Answer<KeySet>;
    pub fn carry(&self, src: &dyn HeldSource, frame: &SealedFrameMeta, from: &KeyId, ctx: &Ctx) -> Answer<Carry>;
}
```

Edge's verbs map onto it like this:

- **offer** = `to ∈ {MustMove, MayMove}`, minus "is already there", paged by transport. `MustMove` goes first.
  That is what `required_rows` does today (A28).
- **serve on request** = `to ≥ MayBeAskedFor` while an edge-held request is open.
- **relay / forward** = `Carry::May`.
- **pull** = `wants`, resolved by transport to hashes.
- **hold / park / discard** = `keep`.

**A Fetch for a row this node holds, from a peer for which `to == Never`, is refused under the token of the
`Never`. Today it is refused by the twelve fetch twins of A39, which the kernel's single `route` replaces.**

### 4.2 Reason tokens

Edge's `WithholdReason` has 56 variants (`observability.rs:645-700` [T]). Under the kernel they split three
ways.

| fate | tokens | why |
|---|---|---|
| **survive as `Never` / `MayBeAskedFor` tokens** | `recipient_not_in_send_set`, `recipient_not_rooted`, `recipient_capability_restriction`, `serve_capability_missing`, `serve_capability_not_rooted`, `trace_not_consented_to_recipient`, `quarantined_author`, `group_record_not_member_or_invitee`, `identity_row_node_not_announced`, `identity_row_occurrence_unowned`, `accord_relay_signer_not_seated`, `accord_relay_no_trust_edge`, `accord_relay_object_not_accord`, `accord_relay_object_root_unnamed`, `accord_relay_object_root_disagrees`, `accord_relay_mirror_unbound`, `chunk_not_in_named_dag`, `holding_scope_public_group`, `holding_scope_peer_not_in_roster`, `holding_scope_projection_unsupported`, `lxmf_destination_not_served`, `lxmf_mailbox_scope_mismatch` | each names an audience, reach, standing or scope rule. Kept byte for byte, as persist keeps its tokens (persist §5.3) |
| **become `Unserved` or a `SourceError`, not a verdict** | `send_set_unresolved`, `serve_capability_read_error`, `trust_root_walk_error`, `trace_consent_read_error`, `quarantine_read_error`, `identity_row_announce_unresolved`, `accord_relay_roster_unresolvable`, `accord_relay_unresolved`, `accord_relay_object_unreadable`, `holding_scope_undeterminable`, `holding_scope_directory_missing`, `holding_scope_authority_unresolved`, `holding_scope_recipient_set_unresolved`, `holding_scope_recipient_read_error`, `blob_scope_undeterminable`, `local_identity_missing` | a read failure is not a rule outcome. Today these fail closed and are memoized as if they were verdicts (A26: a partial owner walk is kept 10 s). Under the kernel a `HeldSource` error yields no answer and no cache entry. Fail-closed stays the transport's behaviour |
| **transport tokens, unchanged and outside the kernel** | `envelope_unfetchable`, `row_not_serializable`, `row_hash_undecodable`, `config_paused` (operator lever, see §5), `blob_arrival_scope_insufficient`, `blob_arrival_group_mismatch`, `blob_discriminator_unheld`, `blob_discriminator_on_derived_address` (link facts, §3.5), `lxmf_propagation_disabled`, `lxmf_requester_unidentified`, `lxmf_stamp_below_cost`, `lxmf_wire_unparseable`, `lxmf_peer_sync_unsupported`, `lxmf_frame_oversized`, `lxmf_mailbox_full`, `lxmf_retention_expired` | bytes, links, capacity, operator |

### 4.3 The read set, and the granularity edge needs

`Answer.reads` uses persist's `DepKey` (persist §5.4). Edge's caches today invalidate at three granularities, and
the kernel's keys must be at least as fine as each.

| edge cache today | granularity | invalidated by | `DepKey` that replaces it |
|---|---|---|---|
| consent send-set memo (`bridge.rs:3150`) | per peer | any door's apply event, or 10 s TTL | `Slot{consent:*, attested=peer}` ∪ `Keys(owner_of(peer))` |
| announce / owner memo (`bridge.rs:3168`), own-set memo (`:14245`) | per subject | ownership events (`invalidate_owner_memo :13446`), 30 s TTL | `Keys(subject)` ∪ `Object(owner_binding(subject))` |
| key-plane memo (`key_plane_memo.rs`) | per plane **generation** + per subject entry | feed dirt (any write on the plane), 10 min TTL | `Keys(subject)` per entry. The plane generation becomes "the union of the entries' keys", so one key-plane write invalidates one entry, not the plane |
| holdings index (`holdings_index.rs`) | the whole held set per plane | write-through + 60 s audit | not a cache of a rule: it is `HeldSource` itself |
| accord relay verdict (`accord_relay_gate.rs:171`) | per object | apply events, 10 s TTL | `Roster(accord)` ∪ `Standing(signer)` ∪ `Refs(object)` |
| relief (`mesh_config.rs:246`) | node-wide | 30 s TTL | `Object(mesh_config)` |

Edge needs **per subject** (`Keys`, `Standing`) and **per group** (`Roster`) on the reach side, and **per row**
(`Object`, `Refs`) on the audience side. It never needs per (row, peer), because of the factoring (§3.5). It
never needs per plane generation once the per-subject keys exist. The generation was the cheap substitute for
not knowing what a listing read.

### 4.4 Deadlines

A deadline is `Answer.valid_until` (persist §5.3). For each deadline in the census, it is the first-held
instant of the row that opened the window, plus the named window.

| deadline today | where | kernel form |
|---|---|---|
| a custody `here` lapses at 72 h; re-file at 24 h | `durability.rs:17, 388`; persist `holding_claim.rs:634` | `valid_until = asserted_at(claim) + 72 h` on the holder's `audience` answer for the content. The re-file is an `Effect` due at +24 h (persist §5.6) |
| a kept share or a subject Pull's widened reach (120 s) | `subject_pull.rs:36` | request state, not a deadline of a row (§3.3) |
| a hold lapsing (attribution 5 s, seal hold) | `link_seal.rs:213` | transport; not the kernel's |
| a memo TTL (10 s, 30 s, 10 min) | §5.3 table | **deleted**. A TTL is a guess at `valid_until` when the read set is unknown |
| a terminal refusal window (30 min to 6 h) | `refusal_backoff.rs:150` | `Retry::WhenAny(keys)` for a missing dependency. `Retry::Never` keeps a transport backoff only against a peer that keeps re-offering it |
| a consent grant's `expires_at`; `retired_of`'s expiry | `bridge.rs:13095`, `:10072` | `valid_until = expires_at`. Note this reads a **signed** instant, which persist's rule forbids inside a gate. It is allowed here only as the grant's own stated lifetime, and is an open question (§8) |
| the LXMF 168 h mailbox, store-and-forward 7 days | `lxmf_serve.rs:456`, `store_and_forward.rs:83-85` | transport retention, but it should run from a first-held instant written with the item, not an in-memory `Instant` that a restart resets |

### 4.5 Three worked examples

**(1) A stranger asks for an identity row under the reach gate.** Peer S (first contact, no consent) sends a
Fetch for the `IdentityOccurrence` row of node N. N is held as the active occurrence of person X, and no
owner-binding for N is held. Today that is `unowned_reach` → `OccurrenceUnowned({X} ∪ own(X))`, which withholds
`identity_row_occurrence_unowned` (`bridge.rs:14225-14237`, `:2497` [T]).

```text
audience(row = io(N))    = Answer { value: Audience::OwnSet(X),          // symbolic: X's own nodes + X's active occurrences
                                    reads: { Keys(N), Keys(X), Object(owner_binding(N)) },
                                    valid_until: None }
reach(peer = S)          = Answer { value: Reach { principals: {S}, cohorts: {}, first_contact: true },
                                    reads: { Keys(S), Slot{consent:*, attested=S} } }
route(..)                = CopyVerdict { keep: Hold, to: Never, why: identity_row_occurrence_unowned,
                                         class: Contact, retention: Body }
```

What invalidates it: an owner-binding for N at `federation` (`Object(owner_binding(N))` → `Everyone`); X adding S
to its own set (`Keys(X)`); S becoming X's node. Nothing else. Today the same answer is re-derived per 30 s memo
per subject (`bridge.rs:3168`) at 1.5 store reads per unowned subject (twin `ReachReadsPerUnownedSubject`,
`capacity.rs`, model).

The #897 carve-out (agent-type keys stay `Everyone`, `bridge.rs:14216-14221` [T]) is a departure from CC 5.4.6's
letter recorded in the code. In the kernel it would be a typed cell, or it is `Unserved` until CC rules (§8).

**(2) A community-scoped attestation offered during a walk.** Row r is placed at `community` in room G, and peer
P is a claimed node of a member of G.

```text
audience(r) = Answer { value: Audience::Roster(G),                    // symbolic
                       reads: { Object(r), Refs(r) } }                // its own lifecycle: withdraws/recants of r
reach(P)    = Answer { value: Reach { cohorts: {G, ...}, ... },
                       reads: { Roster(G), Keys(owner_of(P)) } }
route       = CopyVerdict { keep: Hold, to: MayMove,                  // "placed in a cohort it is in" (CC 5.2 table)
                            why: appropriate_cohort, class: Sync, retention: Body }
```

Edge then subtracts "is already there" (P's Summary), pages, and shapes. If r had been a roster or membership row
of G, `to` would be `MustMove`: "the rows of the cohorts it belongs to" are required (CC 5.2 table [T]). Today
that distinction is `required_group_rows` (A32) against the walk.

What invalidates it: a `withdraws` of r (`Refs(r)`), or P's owner leaving G (`Roster(G)`). Because `audience(r)`
is symbolic, G's roster change touches only `reach`, not each of G's rows. That is the arithmetic of §6.3.

**(3) A blob chunk request for content under a `withdraws` that arrived before its target.** Peer Q asks for
chunk c of file F, and the `withdraws` w naming F's row arrived before F's row did. Today two answers disagree
(edge #985):

- `files::row_lifecycle` trusts persist's stored `withdraws_admission_rule`, which is `None` when w arrived first
  (`files.rs:2249-2253`, `retraction_counts` `:2277` [T]), so F reads Live and `file_custody` files `here`.
- `revocation.rs` parks w until F lands and recomputes (`resolve_withdraws_target` `:465-475` [T]), so the bytes
  can be evicted while the drive shows F Live.

In the kernel:

```text
audience(F.row) = Answer { value: Audience::Roster(G) with lifecycle Withdrawn(by w, rule = owner),
                           reads: { Object(F.row), Refs(F.row), Standing(w.signer) } }
keep(chunk c)   = Placement::Discard  + Effect::DestroyBytes { content: F.digest }   // persist §5.6, acknowledged by `purged`
route(c, Q)     = CopyVerdict { keep: Discard, to: Never, why: withdrawn, ... }
```

The entitlement of w is a fold at read time (persist B2). So the order w-then-F and the order F-then-w give the
same verdict. Q gets `MissReason::Withdrawn` (`messages/mod.rs:1815-1829`).

Under the takedown ruling relayed this week the screen sequence is: `withheld` (under a cover, while the window
is open), then `gone`, or `not_on_this_node` if the bytes were destroyed here and a reversal has since restored
the row's standing (`formal/kernel_world/README.md:13-15` [T]). A copy rule follows from that.
`not_on_this_node` is `keep: Hold` of the **row** with no bytes, and the chunk is `wants` again. So the content
is pulled anew from a holder whose bytes survived. It is not served from here, because there is nothing to
serve.

---

## 5. What breaks order-independence on edge's side

### 5.1 The breakers

Each row below is a place where something other than (held rows, first-held instants, trust set, own keys)
decides what moves. Classes follow persist §3 where they fit. Two classes are new: **(m) memo standing in for a
read set**, and **(p) provenance**.

| id | class | anchor | what decides the outcome besides the held set | does a kernel answer remove it? |
|---|---|---|---|---|
| E-B1 | m, c | tip margin and first sighting: `BridgeConfig::DEFAULT_TIP_MARGIN` `bridge.rs:1017` [T]; `start_at_tip` `:1982`; no-walk decision `:11840-11853` | a no-walk peer is offered unasked only rows newer than `now − 60 s` at first sighting; older rows only through required reads or one history page a minute (`:1024` [T]). A stranger therefore reads from a tip 60 s back, and what it gets depends on when its link came up | **yes** for the set: what a no-walk peer is owed is `MustMove` ∪ (`MayMove` ∩ requested). The tip stays only as a paging start |
| E-B2 | a, p | v45 serves owned routes only to the owner's set; `IdentityRowReach::OwnersNodes` `bridge.rs:2464-2466` [T]; route handed by owner (CHANGELOG 45.0.0, #972) | an owned node's route reaches a stranger only via the owner, so whether a stranger can dial depends on whether the owner's binding has arrived at the server it asks | yes: it is a `Keys(N) ∪ Object(owner_binding)` read set; the answer flips when the binding arrives, with no memo |
| E-B3 | k, a | reach gate leaves agent-type keys open: `unowned_reach` `bridge.rs:14216-14221` [T] (#897); unannounced node rows | a node key that is not node-type is `Everyone`; whether a key is node-type depends on whether its key record has arrived (`lookup_public_key` `:14214`; `Ok(None)` falls through to the occurrence branch) | partly. The kernel makes it a function of held rows. The **rule** for agent keys is CC's to type (§8) |
| E-B4 | e, m | stale-route marks: `STALE_ROUTE_MARKS` `bridge.rs:1244` [T]; `mark_stale_route` `:8729`; suppression `:5524` | an older route is re-fetched once per terminal window (30 min to 6 h) rather than every round, while 4,096 marks fit; the mark is in memory, front-drop | **yes**. "A route older than the one held for the same subject" is `Placement::Discard` with `why: superseded`, a fold over `Object(route subject)`. A superseded hash need not be wanted at all |
| E-B5 | e, c | refusal backoff and terminal memos: `refusal_backoff.rs:122-183, 501-551, 599-761` | re-asking a refused row depends on refusal history, wall-clock windows, a 4,096-entry ring and the transient-to-terminal escalation after 3 cap hits | **yes** for a dependency (`Inert { retry: WhenAny }`); the ring stays only for `Retry::Never` re-offers |
| E-B6 | m | holdings index boot drain: `holdings_index.rs:25-55, 510-603` | before the boot drain completes, the want comes from a drain; purged hashes stay "held" until the next audit (≤ 1 min) | yes: the index **is** the held set, written through. A boot drain is a cold cache, not a rule |
| E-B7 | m, c | local writes bypass the choke unless kicked: `note_local_write` `runtime.rs:2778`; `invalidate_send_set_memos` `bridge.rs:13621`; CHANGELOG 45.0.0 ("up to 5 s later") | a host write that no door sees reaches the offer only after `FEED_PROBE_SPACING` (5 s, `store_feed.rs`) or a kick; #968 found a send set memoized 56 ms before a grant write | **yes**: a write's `touches` invalidates the answers whatever door it came through, provided persist reports every write (persist §5.4: one index, every row declares its write set) |
| E-B8 | c, e | PeerBurst per-peer windows (persist 61.2.2; cited by `bridge/tests/revocation_round_reads_971.rs:125` [T]); `FirstContactGate` `first_contact.rs:250` | a burst over the window is refused on arrival history | **no**; it must become a retryable transport refusal (§3.3). The breaker is that today it can drop for good |
| E-B9 | a, i | `withdraws` before its target: `files.rs:2249-2253` vs `revocation.rs:465-475` [T] (edge #985) | the stored `withdraws_admission_rule` is stamped only when the target is held at the `withdraws`'s arrival (persist B2); edge has two readers that disagree | **yes** (example 3, §4.5) |
| E-B10 | m, c | late joiner's history offer: `group_history_backfill` `bridge.rs:12885` [T]; `groups_changed` `:1997-2024` | groups present at the first sighting of the peer are the baseline and are **never** backfilled; a group the peer joins later is. So whether a member gets its group's history depends on whether this node first saw it before or after it joined | **yes**: "a member is owed its group's history" is `MustMove` over `Roster(G)` ∩ history families |
| E-B11 | m | required-read truncation: `REQUIRED_READ_PAGE` 64, `SUBJECT_READ_BUDGET` 256, `REQUIRED_GROUPS` 32 (`bridge.rs:2214-2224`) | newest-first by signed instant; past the budget a row waits for a walk, and a no-walk peer has none | yes for the owed set; the budget becomes pacing over a kernel-ordered set |
| E-B12 | p | provenance: `names_only_required_subjects` `bridge.rs:13797`; `is_relayed_route` `missing_signer.rs:104`; the owner-binding answer on a **new** admission only (`first_contact.rs:799-801`) | which peer delivered a row, and whether this node first held a row on this exchange | needs the first-held-from input (§3.5) or a ruling that these are cost rules |
| E-B13 | m | `pull_offers` 120 s (`subject_pull.rs:36`; `bridge.rs:5553-5557`) | a prior Pull widens a later fetch by hash for 120 s | no, unless a request becomes a row (§3.3) |
| E-B14 | m | revocation register never hydrated at boot: `revocation.rs:51-54, 161-177, 232-234, 306-316` | "known references" are rows seen since process start; after a restart the verdict is `Unknown` and bytes are served again on that path | **yes** |
| E-B15 | a | `PullSink::offer` drops on a full channel (`pull.rs:121-131`); retry ladder drop-oldest (`pull.rs:1821-1844`, `key_wake.rs:113-128`) | a dropped blob offer is never re-offered; a spent ladder kills community and commons pulls | yes: `wants` is a standing answer, not an event |
| E-B16 | m, c | eviction counts holding claims seen in the last 10 min as ephemeral messages (`swarm/runtime.rs:467-494`) | claims that are not held rows | yes, if claims are rows (custody `here` already is) |
| E-B17 | g | scope from operator metadata: `policy_blob.cohort_scope` (`edge.rs:6833-6838`, `:5939`); host sets: `kind_publish_selector`, `recognised_seats`, cohort provider, `consent_peers` (A21, A27, A43, A49-A50, A61) | a host's set decides a copy verdict and is not a row | yes if the set is rows or `me`; otherwise each is persist's breaker class (g) |
| E-B18 | c | memo TTLs in front of rule answers (§5.3 table, 25 entries) | a rule answer is up to one TTL stale: 10 s consent, 30 s owner, 10 min key plane | **yes**: all deleted |
| E-B19 | m | persisted standing boot drain (`persisted_standing.rs:24-41`; `reticulum.rs:11594-11613`, 10 s budget) | handshakes in the first seconds after start are judged as strangers | yes |
| E-B20 | m, a | announce intake queue and first-seen memo (`reticulum.rs:20710-20714, 20772-20802`) | a full Stage 2 queue sheds an announce; rooting depends on queue depth | partly: shedding stays transport, but it must be retryable (the next announce re-presents) |
| E-B21 | c | attribution 5 s hold (`link_seal.rs:213, 1843-1914`) | a frame is admitted only if the binding row lands within 5 s | no (transport). It must stay retryable: the peer's next round re-sends |
| E-B22 | h | `install_referred`: first-held peer entry wins (`reticulum.rs:14022-14028`) | of two referrals for one node, the first wins | yes: hold both, read `conflict` (persist B11's law) |
| E-B23 | c | `retired_of` and trace grants read `Utc::now` against signed `expires_at` (`bridge.rs:13095`, `:10072`); `binding_stands` (`verify.rs:1157-1160`) | the evaluation instant against a signed instant | yes with `at` as the kernel's input; whether a signed `expires_at` may be read is §8 Q3 |
| E-B24 | e | `scope_lifecycle.rs:555-600`: a second rotation inside the 5 min window evicts an older epoch early | epoch order | no (addressing) |
| E-B25 | m | fragment reassembly id is the first 8 bytes of `sha256(frame)` (`frame_fragment.rs:202-204` [T]) | two distinct frames colliding on the 8-byte prefix are merged | no rule involved. I found no "8-byte fragment marker pending KATs" in edge (grep of `frame_fragment.rs`, `realtime_av*.rs`, `CHANGELOG.md` [T]). The nearest is this id, and it has no known-answer vectors. If the brief meant a marker in another repo, it is not covered here |

### 5.2 What edge would be glad to delete

Line counts from `wc -l` at `35bf004` [T]. "Mostly" means the rule part and its memo go, and a transport stub
remains.

| what | lines | fate |
|---|---:|---|
| `replication/resolved_state.rs` | 468 | all (send set and reach are `reach()`) |
| `replication/serve_policy.rs` | 562 | mostly (the advertise policy hash becomes `RuleVersion`) |
| `replication/serve_tier.rs` | 391 | the cache half |
| `replication/holdings_index.rs` | 922 | all (it is `HeldSource`) |
| `replication/key_plane_memo.rs` | 912 | all |
| `replication/store_feed.rs` | 336 | all |
| `replication/single_flight.rs` | 217 | all |
| `replication/refusal_backoff.rs` | 1,322 | mostly (a thin `Retry::Never` limiter stays) |
| `replication/missing_signer.rs` | 194 | mostly |
| `replication/accord_relay_gate.rs` | 2,168 | the cache and prime/decide split |
| `replication/subject_pull.rs` | 237 | `PullOffers`, `MissKicks`; charges stay |
| `replication/counting_directory_930.rs` | 1,482 | all (a test read counter for memos that are gone) |
| `replication/bridge.rs` gate stack, reach, required set, fetch twins, subject-pull serving, memo structs | ~5,800 of 32,102 (ranges: 9001-11611, 11699-13143, 13946-14325, 5542-5836, 5165-5380 + 6458-7000, 2155-2501) [D] | mostly |
| `blob_swarm/revocation.rs` | 875 | mostly (the eviction door stays) |
| `blob_swarm/key_wake.rs` | 321 | all |
| `blob_swarm/durability.rs` | 560 | mostly (`file_custody` stays) |
| `blob_swarm/store_gate.rs`, `persist_store_policy.rs` | 891 + 782 | the rule part |
| `transport/persisted_standing.rs` | 1,092 | mostly |
| `announce_suppression.rs` | 345 | mostly |
| `transport/transit_kex_peer.rs` | 341 | mostly |
| `transport/lxmf_propagation.rs` | 697 | the unscoped host core (202-365), superseded by `lxmf_serve` |
| `family_gates.rs`, `contextual_integrity.rs` | 577 + 919 | mostly (reason labels become kernel tokens) |
| `peer_obligation.rs`, `decision_rows.rs` | 302 + 490 | mostly |
| `delivery_mode.rs` | 212 | all today: it has no production caller (only `field_conformance.rs:1554-1568`) [D] |
| tests that pin memo behaviour | `park_fresh_858` 861, `typed_refusal_858` 551, `occurrence_before_binding_776` 713, `key_plane_memo_930` 707, `key_plane_cache_971` 727, `holdings_index_971` 1,185, `holdings_doors_971` 887, `stale_route_971` 289 | they become kernel vectors or go |

Excluding `bridge.rs`, the listed modules total 17,892 lines, tests not included (`wc -l` total [T]). Not all of
that goes. A fair reading is that about 12,000 lines of module code and about 6,000 in `bridge.rs` would be
deleted or reduced to stubs [B: the per-module fractions are judgements, not counts].

### 5.3 The memo table

Every memo, cursor, latch, first-sighting baseline, receipt ledger, boot drain and wall-clock window that stands
around a copy decision. This table is the argument for the read-set interface. Each entry exists because the
rule answer behind it costs reads and edge cannot tell when it changes.

Column guide:

- **saves**: the reads the code says the entry saves, where it says so. "no figure" means no count is
  recorded.
- **read set**: the `DepKey`s that would replace the entry's invalidation (persist §5.4 names).

In the anchor column, `B:` = `src/replication/bridge.rs`, `R:` = `src/transport/reticulum.rs` and `T:` =
`src/transport/`.

| # | entry | anchor | remembers | key | lifetime / invalidation | stands in front of | saves | read set that replaces it |
|---|---|---|---|---|---|---|---|---|
| M1 | consent send-set memo | `B:3150`, `:11410`; invalidate `:13621` | the resolved send set | peer | 10 s TTL; any apply event; host kick | A2, A24-A26 | one `read_peer_set` per round per peer (`consent_set_reads` atomic `:11428`); twin: ≥ 6 send-set reads a minute at the seat (`capacity.rs` `SendSetMemoTtlS`, derived) | `Slot{consent:*, attested=peer}`, `Keys(owner_of(peer))` |
| M2 | partial owner walk | `B:11317-11326` | a narrowed set after a read error | peer | 10 s | A26 | no figure | none: a read error is not cached |
| M3 | owner / announce memo | `B:3168`, `:13985` | `IdentityRowReach` | subject | 30 s; ownership events `:13446` | A44 | `announce_reads` (`:13994`); twin 1.5 reads per unowned subject (model) | `Keys(subject)`, `Object(owner_binding(subject))` |
| M4 | own-set memo | `B:14245` | an identity's nodes and active occurrences | identity | 30 s | A45 | 2 reads per identity (twin, model) | `Keys(identity)` |
| M5 | per-sweep audience memos (`ctx.audience`) | `B:10706`, `AttestationSweepCtx` | `may_receive`, allegiance, relayed announce, grant names | (row, peer) per round | one sweep | A10-A22, A34 | no figure | none (the kernel's batch memo, persist §5.5) |
| M6 | `ServeMemos` | `B:2319` | the same, per Deliver | per Deliver | one Deliver | A39 | no figure | as M5 |
| M7 | `ctx.judged`, `round_withholds` | `B:12186`, `:11834` | first gate a row was booked under | row | one sweep | labelling | none | none |
| M8 | receipt ledger | `receipts.rs:1170, 1177`; `B:3460` | peers that have receipted a stream | (peer, stream) | hydrated once per process, cap 65,536 | A8, C73 | re-offer bytes; `RE_OFFER_SUPPRESSED_RECEIPTED` counts it | edge-side "is already there" (§3.5); if read by the kernel, `Refs(stream)` by signer |
| M9 | `CachedServeTier` | `serve_tier.rs:255-325` | this node's serve tier | node | `None` until first resolve; 60 s | A1, A62-A63 | no figure | `Keys(me)` ∪ seat rows `Standing(me)` |
| M10 | accord relay verdict cache | `accord_relay_gate.rs:171, 683-755` | `RelayVerdict` | object | 10 s; apply events; errors uncached | A12, B70 | no figure | `Roster(accord)`, `Standing(signer)`, `Refs(object)` |
| M11 | mesh-config relief | `mesh_config.rs:73, 246` | cadence, page limit, trace pause | node | 30 s | A9, B37, B81 | no figure | `Object(mesh_config)` |
| M12 | key-plane memo | `key_plane_memo.rs:97, 296, 462, 512, 550` | per-subject key-plane listings | (plane, subject); plane epoch | 10 min TTL; feed dirt; budget 256 a listing | A48, B79 | before it: 143,824 `attestation_query` and 10,484 `list_composers_referencing_any` in 3 min, about 800 indexed reads/s (`:7-11`) | `Keys(subject)` per entry |
| M13 | holdings index | `holdings_index.rs:6-11, 222, 234-243` | the content-hash set per plane | plane | boot drain; write-through; 60 s audit; drift > max(16, n/1000) → Suspect | B6, B77 | about 190 index pages per 30 s round per device before v45 (`:6-11`); "an idle round costs no store read at all" after (`:44-50`, CHANGELOG 45.0.0) | not a memo: it becomes `HeldSource` |
| M14 | serve-cursor feed | `store_feed.rs:42-86` | last probe position, dirt | plane cursor | 5 s spacing; door dirt | M12, M13 | ≤ 0.4 indexed reads/s idle (`:79-86`) | the write set of each row (`touches`) |
| M15 | stale-route marks | `B:1244`, `:8729`, `:5524` | hashes of superseded routes | route hash | 4,096 front-drop; 30 min → 6 h | B6 want | 10,710 of 24,949 routes served were stale, about 2.8/s (`B:1231-1238` [T]) | `Object(route subject)`: superseded is a fold |
| M16 | `SweepCursors` / `PlaneWatermark` | `B:1559, 1808, 1828` | read position | (peer, plane) | LRU 8,192; per process | A52, A65 | no figure | none: transport paging over a kernel-ordered set |
| M17 | tip start | `B:1982`, `:11849-11851` | `now − 60 s` at first sighting | (peer, plane) | per process | A3 | the walk of older rows | none: E-B1 |
| M18 | `groups_seen` baseline / `JoinBackfill` | `B:1997-2024`, `:1610` | groups the peer was in at first sighting | peer | per process | A32-A33 | no figure | `Roster(G)` for each G the peer is in |
| M19 | `history_due` | `B:2061-2070` | next history page time | (peer, plane) | 60 s | A5 | no figure | none (pacing) |
| M20 | `pull_offers` | `subject_pull.rs:36, 172`; `B:5553-5557, 6574-6581` | reach widened by a Pull | (peer, subject) | 120 s | A38, A56 | none (it widens) | none: request state (§3.3) |
| M21 | `MissKicks` | `subject_pull.rs:175`; `B:9399-9434` | recent miss kicks | peer | 60 s, cap 8 per miss | A60 | no figure | none (transport) |
| M22 | `SubjectPullCharges` | `subject_pull.rs:87, 135`; `B:9320` | lookup charges | requester | windows; 60/min, 600/h, 2,000/day (`runtime.rs:1145-1148`) | A55, B5 | none (a limiter) | none (transport) |
| M23 | `RefusalBackoff` (ordinary + park) | `refusal_backoff.rs:122-183, 501-761, 813` | per-row refusal history | (kind, hash) | 20 s → 5 min transient; 30 min → 6 h terminal; ring 4,096; park 65,536 | B7, B44-B48 | 120 asks/h → ≤ 12 (`:147-148`); a park ~4 asks/day (`:570-571`) | `Inert { retry: WhenAny(Keys(signer)) }` |
| M24 | missing-signer queue | `coordinator.rs:1100-1119` | one signer name per peer | peer | taken once | B16, B22 | no figure | `wants` over `Keys(signer)` |
| M25 | `peer_holds_offered` / `attributed` latch | `coordinator.rs:262-266, 1468`; `runtime.rs:1620-1626` | the peer held our key and route at some answer | peer | never cleared | B29, B51 | no figure | "is already there" (edge's) |
| M26 | bundle-peer latch | `runtime.rs:1080-1105` | a seat's key record was seen | seat | process life; re-read only at `set_peers` | B49-B50 | "zero reads once held" (CHANGELOG 45.0.0) | `Keys(seat)` |
| M27 | `pending_bodies`, `pull_exempt_rounds` | `session.rs:182-191, 395-404, 852-870` | which bodies this node asked for | hash | 3 rounds | B8, B13, B15 | no figure | `wants` + retention class (hash-first is a rule) |
| M28 | `proactive_sent`, `last_remote_summary` | `session.rs:230-238, 476-498` | what was pushed; what the peer last claimed | (peer, hash) | 20 rounds | B2-B3 | push bytes | "is already there" (edge's) |
| M29 | unattributed-drop memo | `registry.rs:256-312`; `edge.rs:6194, 6225` | peers whose replies were dropped unattributed | peer | 10 min, cap 1,024 | B63, E2 | a 15 s round timeout (CHANGELOG 45.0.0) | none (transport) |
| M30 | key-grant emitter dirty ledger | `key_grant_emitter.rs:216-270` | epochs to re-emit | (community, minter, epoch) | 250 ms debounce, 30 s backstop | B69 | ~131 ms per no-op sweep at 100 rooms (`:27-28`) | the drafts of a `react` over `Roster(G)`, `Keys(member)` (persist §5.7) |
| M31 | `RevocationRegister` | `revocation.rs:51-54, 92-98, 161-177, 245-316` | known references, pending `withdraws` | content, target id | process life; never hydrated; 65,536 / 4,096 caps | C40, C45-C49, C58 | no figure | `Refs(target)`, `Content(digest)` |
| M32 | KeyWaits park register | `key_wake.rs:113-128`; `pull.rs:162-190` | DAGs waiting on a grant | DAG | drop-oldest at 256 | C2, C21 | no figure | `Inert { retry: WhenAny(Slot{key_grant, recipient=me, content}) }` |
| M33 | `chunk_keys_missing` | `pull.rs:1799-1809` | progress of chunk keys | DAG | cleared at capacity | C23 | no figure | as M32 |
| M34 | durability resume cursor | `pull.rs:1963-2034` | position in the file list | node | process life | C29 | 64 a page, 4,096 a pass (`:1942-1944`) | none (pacing); the due set is `valid_until` per file |
| M35 | blob pull retry ladder, `PullSink` | `pull.rs:117-131, 1778-1844` | queued and retrying pulls | sha | 256 cap, 5 attempts, drop-oldest | C1, C26 | no figure | `wants` |
| M36 | `ObservedClaims` | `swarm/runtime.rs:467-494` | holding claims seen | (holder, content) | 10 min TTL | C55-C58 | no figure | `Refs(content)` custody rows |
| M37 | persisted standing table | `T:persisted_standing.rs:24-41, 72-75, 190-219`; `R:11594-11613` | handshake standing per peer | peer | boot drain 10 s; `UNPROVEN_TTL`; `STALE_AFTER` | D38 | a store read per handshake (inferred) | `Standing(peer)`, `Keys(peer)` |
| M38 | self-route fingerprint memo | `T:self_route.rs:211-213, 325-337`; `R:11784-11802` | last route emitted | node | announce tick | D52 | a sign per tick | `Keys(me)`, `Object(own route)` |
| M39 | announce first-seen memo | `R:20710-20714` | announces already seen | dest | process | D7 | no figure | none (queue priority) |
| M40 | binding verdict cache | `R:15069-15100`, `:1133` | hybrid-binding check | peer | 3 s | D43 | twin: one store read per device per 30 s round at a 3 s cache (`AttributionReadsPerCadence`, derived) | `Keys(peer)`, `Object(route(peer))` |
| M41 | attribution-heal log throttle | `R:15958-15981` | last WARN per key | key | throttle window | D43 | none | none: a heal must not ride a log throttle (a defect) |
| M42 | seat roster timer cache | `T:link_shaping.rs:2805-2852`; `R:11720`; `peer_obligation.rs:75`; `load_ladder.rs:311-315` | the active seat roster | node | 30 s tick; last roster stands on failure | D19-D20, E50 | no figure | `Roster(seats)` |
| M43 | peer obligation memo | `peer_obligation.rs:44-51, 187-204, 252-275` | obligation class | peer | 10 s TTL, 1 s budget, 5 s backoff | D21, E51 | no figure | `Keys(peer)`, `Roster(seats)`, `Slot{consent:*}` |
| M44 | obligation classes | `load_ladder.rs:741-766` | class per peer | peer | change events | E53-E54 | no figure | as M43 |
| M45 | negative TTL memos (bulk dial, homed elsewhere) | `R:346`, `:10142-10159`, `:14075-14080` | failed dials | peer | 2 min | D26, D28 | dials | none (transport) |
| M46 | `pqc_anchor` registry | `T:transit_kex_peer.rs:135-142`; `verify.rs:823-827`; `R:16665` | commitments from codes | key | cleared on first use | D12-D13, E62 | none | a held commitment row, if CC makes one |
| M47 | landed-route wanted set | `T:persisted_standing.rs:190-219`; `R:11729-11738` | routes wanted after failed sends | peer | drained on the seat tick | D49 | no figure | `wants` over `Keys(peer)` |
| M48 | bundle-gate verdict cache | `bundle_gate.rs:177-196` | Rooted save verdict | bundle sha | process; refusals uncached | E47 | no figure | `Keys(presenter)`, `Standing(pipeline)` |
| M49 | `opaque_request_pending` | `edge.rs:6684-6692` | outstanding introductions | (signer, transport) | request life | E8 | none | none: a self-authenticating key row is admissible on validity alone |
| M50 | replay LRU | `verify.rs:1567-1573, 1680-1711` | (signer, nonce) | nonce | wall-clock window | E14 | none | none (envelope dedup, transport) |
| M51 | decision-rows cursor | `decision_rows.rs:7-14, 117-119, 341-353` | last emitted event | node | 5 s margin; broadcast lag | host events | no figure | `touches` of each admitted row |
| M52 | MLS `member_joins` instants | `self_room.rs:294-307` | local add instants | member | MLS state | E43-E44 | none | first-held instants of the KeyPackage rows |
| M53 | scope seal timer | `scope_lifecycle.rs:116, 738-761` | previous-epoch addresses still accepted | (group, epoch) | 5 min | E58, C37 | none | none for the address grace (transport); membership is `Roster(G)` |
| M54 | serve-in-flight, permits | `edge.rs:7299-7316`; `chunk_waits.rs:86-198` | serves in progress | (requester, chunk) | 2 min | C38-C39, E22-E23 | duplicate reads | none (transport) |

**Count:** 54 entries. Of these:

- **33 would be replaced by a read set**: M1, M3-M6, M9-M15, M18, M23-M24, M26-M27, M30-M33, M35-M38, M40,
  M42-M44, M47-M48, M51-M52.
- **4 go with no replacement**: M2, M7, M41, M49.
- **4 are edge's "is already there" or request state**: M8, M20, M25, M28.
- **13 are transport and stay**: M16, M17 (shrinks to paging), M19, M21-M22, M29, M34, M39, M45, M46, M50,
  M53, M54.

Of the 33, only M12 and M13 have a recorded count of what they save. Both counts were large enough that edge
built a release around them (v45, #971). For the rest the saving is "a read per round per peer per subject",
with no counter behind it. The read-set interface turns all 33 into one inverted index whose hit rate can be
measured.

---

## 6. Performance

### 6.1 What deciding costs today

| figure | value | source | status |
|---|---|---|---|
| idle round store reads, v45 | 0 ("an idle round costs no store read at all") | `holdings_index.rs:44-50`; `store_feed.rs:42-43`; CHANGELOG 45.0.0 | derived (code), witnessed by tests named in the CHANGELOG |
| idle round before v45 | ~190 index pages of 1,024 hashes per 30 s round per device (42 pages Attestation at 42,520 rows, 18 TransportDestination) | `holdings_index.rs:6-11` | measured (seat-1) |
| key-plane reads before the memo | 143,824 `attestation_query` + 10,484 composer lookups in 3 min; ~800 indexed reads/s; 7,226 keys | `key_plane_memo.rs:7-11` | measured |
| one directory read | ~2 ms; 16 s for 8,211 Key subjects; 11-22 s for 5,652 occurrence subjects | `key_plane_memo.rs:283-289` | measured (debug or release not stated) |
| rows withheld per Attestation round at the seat | 2,078 per 10 rounds (window A); 2,263 a minute (window B) | twin `capacity.rs` `RefusedRowsPerAttRound`, `TodayPeersBooked` | measured |
| queries per withheld row | 19,550 / 2,078 = 9.4 (window A); 8.73 (B) | twin `QueriesPerRefusedRow` | measured |
| rows returned per query | 147,410 / 19,550 = 7.54 | twin `RowsPerAttQuery` | measured |
| composer lookups per Attestation round | 386.7 (A) to 451.2 (B) | twin `ComposerPerAttRound` | measured |
| share of withholds that are first-contact | 0.884; v45 removes them ("~2,000 a minute") | twin `FirstContactWithholdShare`; `bridge.rs` `required_rows` doc (`:12594` [T]) | derived |
| stale routes re-delivered | 2.8/s; 10,710 of 24,949 | `bridge.rs:1231-1238` [T] | measured |
| seat process CPU, window B | 0.652 cores | twin `CpuWindowBCores` | measured |

**Per peer, per row, during a walk, before v45** [derived, B]: a withheld row cost about 9.4 queries. At ~2 ms a
directory read (`key_plane_memo.rs:283-289`) that is ~19 ms of store time per withheld row per peer, with the
caveat that the 2 ms is a key-plane read, not necessarily an attestation query. v45 moved the reach half ahead
of the store-reading gates, so a reach-refused row now costs no reads (CHANGELOG 45.0.0, "a row refused by
several gates is booked under the first one"). The rows the row half (`may_receive`) refuses still pay full
price, and their share is not measured (twin `RefusedReadsLeftAfterFix`, model, upper bound 1).

**Offered rows per walk: no figure.** The bridge counts `offers_built` (`bridge.rs:13680`) and
`advertise_awaits_request`, `advertise_not_advertisable` (`observability.rs:1379-1382`), but no recorded value
is in the repo. So the ratio "rows decided : rows moved" per walk cannot be computed from repo data. §7.2 gives
the half that is known.

### 6.2 What read-set invalidation saves

With answers cached under their read sets, a walk's decision work is the number of answers whose reads met a
row admitted since the last walk. On an idle round that is zero, and v45 already achieves zero **store reads**
on an idle round. The kernel extends the same zero to the **decision** work: no gate re-runs, because no answer
was invalidated. Today every walk re-runs every gate on every page it lists, behind memos with TTLs (§5.3).

### 6.3 What it costs: memory, with the arithmetic

Assumptions, named:

- Rows held at the seat: 42,520 Attestation + 18,313 routes + 8,698 keys = 69,531 (twin `capacity.rs:240-242`,
  measured).
- Peers per walk:
  - P = 130 is the design figure in `scheduler.rs:55-56` (130 peers × 14 planes), derived.
  - P = 1,024 is the live-link cap (twin `LiveLinkCap`, provisional).
- An answer entry is 16 B: verb and token as `u8`s, `valid_until` as an epoch-relative `u32`, row and peer as
  interned `u32`s, padding. This is an assumption.
- A read-set edge is 40 B: a 32-byte key hash, a tag, and a `u32` answer id. This is an assumption.

**Per (row, peer):**

- P = 130: 69,531 × 130 × 16 B = 144.6 MB.
- P = 1,024: 69,531 × 1,024 × 16 B = 1.14 GB.

With ~4 read-set edges per answer the inverted index adds 2.5×. **This does not fit** the 1 GB canonical
(`reply_lane.rs:35-36` names "a 1 GB canonical").

**Factored (§3.5), audience and reach cached separately:**

- Audience: 69,531 × (16 B + 3 edges × 40 B) = 9.5 MB.
- Reach: P × (16 B + 4 edges × 40 B) = 23 KB at P = 130, or 180 KB at P = 1,024.
- The join is computed at walk time, not stored. For a symbolic audience (`Roster(G)`, `OwnSet(X)`,
  `Addressee(k)`) it is a set-membership test against `reach.principals` / `reach.cohorts`: O(1) with a hash
  set, or O(log k).

**~10 MB against 145 MB to 1.14 GB.** For comparison, the key-plane memo is ~140 B an entry and ~1 MB a plane
(`key_plane_memo.rs:346-352`), and the stale-route marks ~400 KiB (`bridge.rs:1242`).

### 6.4 Lower bounds, and what cannot be bounded

- **Idle: zero.** An unchanged held set and unchanged rows about the peer mean no answer is invalidated. The walk
  does no decision work, only the "is already there" subtraction, which is transport's and already zero-read in
  v45.
- **A new row r:**
  - one `audience(r)` evaluation, at a cost of O(its gates);
  - then O(P) membership tests to place it in each peer's offer;
  - plus invalidation of the answers whose reads meet `touches(r)`.

  For a non-roster row that is O(1) answers (its own `Object`/`Refs`). This is the floor: every peer must be
  told or not told about r.
- **A roster change of group G:** with symbolic audiences, only `reach` of the affected peers is invalidated:
  O(members changed). Without symbolic audiences it would be O(rows placed in G).
- **Cannot be bounded:**
  - **First contact with a new peer**: O(rows in its audience), unavoidably, because the peer is owed them.
  - **A rule-version change**: drop and recompute everything (persist §5.8).
  - **A read-set key that many answers share**: e.g. `Standing(steward)` read by every accord answer. This is
    the "CX" persist §4 counts.

  The bound for those is per rule cost class (persist §11.2), not per walk.
- **The WASM ratio.** The decision functions in the census are integer and set operations over ids. No census
  site does float arithmetic in a copy decision except the A/V capacity controller (`realtime_av_alm`), which is
  transport. So the kernel's copy half has no `libm` exposure (persist §11.3c) [B: checked by census reading,
  not by grep for `f64` in each site].

---

## 7. Cost ledger (transport side)

### 7.1 Per record family: what one row costs on the wire

**Sizes from code.**

| item | bytes | source | status |
|---|---:|---|---|
| Ed25519 signature | 64 raw, 88 base64 | `messages/mod.rs:1389, 1426` | derived |
| ML-DSA-65 signature | 3,309 raw, ~4,412 base64 | `messages/mod.rs:1390, 1429`; `av_chunk_auth.rs:125` | derived |
| hybrid row signature as stored | ~4,500 (88 + 4,412 base64) | persist KERNEL_SEAMS §13.2 (store S) | measured (test store) |
| ML-DSA-65 public key | 1,952 | persist `types.rs:1350` | derived |
| v2 key wrap (X25519 32 + ML-KEM-768 ct 1,088 + nonce 12 + AEAD(32 B DEK) + tag) | ~1,180 raw, ~1.7 KB base64 JSON | `ciris-crypto key_grant.rs:183-194`; persist `at_rest_cascade.rs:958-965` | derived [B on the JSON size] |
| `key_grant` row | 7,641, ~59% hybrid signature | relayed from persist v61.3.0 [B]; consistent with 4,500 / 7,641 = 58.9% | relayed |
| `custody:ack` row | 5,331 mean, signature ~4,390 (82%) | persist KERNEL_SEAMS §13.2 (store S: 41 rows, 0.22 MB, signature 0.18 MB) | measured (test store) |
| **Deliver wire inflation** | **~3.5×**: "512 KiB raw → ~1.8 MB JSON-wire" | `session.rs:90` [T]; `DeliverMessage.envelopes: Vec<Vec<u8>>` under `serde_json` (`protocol.rs:765-772`, `:29-36` [T]), with no `serde_bytes` and no compression (grep [T]) | derived |
| E1 seal per frame | 25 (1 + 8 header, 16 tag) | `link_seal.rs:137-149` | derived |
| link MDU at base MTU 500 | 431 → Channel 425 → 400 B plaintext | `reticulum.rs:467-472` | derived |
| CFRG fragment header | 16; Channel-first up to 8 fragments, then a Resource | `frame_fragment.rs:95-98`; `reticulum.rs:445` | derived |
| shaped frame | 1,400, transport header and proof ~15% | `link_shaping.rs:89`; CHANGELOG 44.1.1 | derived |
| media frame budget | 246 of a 402 B datagram (402 = 427 − 25 seal; 246 = 402 − 84 header − 72 chunk auth) | `realtime_av.rs:848`; `av_chunk_auth.rs:113-121`; `link_seal.rs:137-145`; twin `FSD/twin/media.md:65-68` | derived |
| Summary ref | ~90 per ref | twin `capacity.rs` `RefBytes` | derived (witness pending) |
| key record / occurrence / route | 7,500 / 1,500 / 600 | twin `KeyRecordBytes`, `OccurrenceRecordBytes`, `RouteRecordBytes` | derived / model / model |

**Where a row's bytes go on the wire.** Take one delivery of a small row: a 600 B envelope (consent, trust,
capacity, ownership average 527-646 B, persist §13.2a, measured production aggregates). With its hybrid
signature the stored row is about 5.1 KB. Through a Deliver at ~3.5× it is about 18 KB on the wire, before the
25 B per frame seal and the RNS header.

| part | share |
|---|---|
| hybrid signature | ~88% of the stored row |
| payload | ~12% of the stored row |
| JSON-of-bytes encoding | ~2.5 of every 3.5 wire bytes |

The **largest single wire factor in edge is not the signature but the encoding of the Deliver**. Encoding
`envelopes` as bytes (CBOR, or `serde_bytes` with base64) would take it to 1.0-1.33×. That is a transport change
with no kernel involvement, and it is credited to transport, as persist §11.4 credits store-side wins to the
store.

**Per family, bytes per day for a phone and a serve node: no figure.** The repo records no per-family wire
counter. What exists:

| quantity | value | source | status |
|---|---|---|---|
| idle phone, v45 required-set Pull | 634 B per cadence each way; 3.1 MB/day both ways | twin `FSD/SIMULATION_ENGINE.md:1003-1022` | derived + model |
| the same as a whole-plane diff at 8,698 refs | 6.29 GB/day | same | derived (not shipped) |
| Pull reply | 562 B per device per 10 min cycle | twin `PullReplyBytesPerCycle` | measured (debug) |
| subject Pull legs | 1,426 per device per day | `SIMULATION_ENGINE.md:1038` | derived + model |
| Revocation rounds | one per device per 30 s = 2,880/day | `SIMULATION_ENGINE.md` (1M-device table) | derived |
| new federation rows per device per day | 20 | twin `NewRowsPerDeviceDay` | model |

**Top ten families by bytes** (stored, not wire, canonical production aggregates, persist §13.2a):

1. `scores/key` 88.0 MB
2. `scores/trace` 84.0 MB
3. `scores/identity` 50.4 MB
4. `supersedes/trace` 40.5 MB
5. `scores/capacity` 4.7 MB
6. `scores/consent` 3.3 MB
7. `delegates_to/trust` 1.6 MB
8. `delegates_to/ownership` 0.85 MB
9. `supersedes/consent` 0.45 MB
10. `delegates_to/self` 0.43 MB

Wire bytes follow stored bytes × deliveries × 3.5, but deliveries per family are not counted.

**Top families by round trips:** the bootstrap planes, Key, IdentityOccurrence, TransportDestination and
IdentityOccurrenceRevocation, by subject Pull every 10 min, plus the Revocation round every 30 s (CHANGELOG
45.0.0). These are per device. Per family within the Attestation plane: no figure.

### 7.2 Per walk: deciding against moving

| quantity | value | source | status |
|---|---|---|---|
| rows read per Attestation round at the seat | 19,550 queries × 7.54 rows / 10 rounds ≈ 14,741 rows read per round | twin (window A) | measured |
| rows withheld per Attestation round | 2,078 / 10 ≈ 208 | twin (window A) | measured |
| responder finals per minute at seat-1 | 10 / 11 / 10 / 11 (Attestation / occurrence / key / route) | twin `TodayPeersBooked` | measured |
| rows moved per round | no figure | `offers_built` exists (`bridge.rs:13680`), not recorded | — |
| v45 change | first-contact withholds (88.4%) no longer read; first-contact required read narrowed to 3 shapes | CHANGELOG 45.0.0; twin | derived |

So before v45 a seat read about 71 rows (14,741 / 208) for every row it withheld. The withheld rows were the
rows it **decided not to move**. The count of rows it did move is not recorded. **Deciding dominated:** reads
per round were about 70× the withholds, and the withholds were a reach rule that v45 then made free. What remains
per walk after v45 is the row half (`may_receive`) for non-first-contact peers, and its count is not measured.

### 7.3 Where one act fans out: `key_grant`, confirmed and refuted

Grant rows are one signed `scores` row per wrap per recipient occurrence (a device), on three axes:
`key_grant:content:v1`, `key_grant:epoch:v1` and `key_grant:stream:v1` (persist `key_grant.rs:1-38, 119-128`
[D]). CC 4.4.3.4.1 makes one row per wrap at every sealed write and a re-key walk over every earlier DEK for a
self or family newcomer (`part_4_composition_governance.md:939-957` [D]).

What edge's code produces:

| content class | seal path in edge | DEK | grant rows | verdict on the hypothesis |
|---|---|---|---|---|
| **self / family file ≤ 1 MiB** | `files.rs:1064-1073` [T] seals at `write.room.row_scope_token()` (`self`/`family`) | fresh per write (`at_rest_cascade.rs:3567-3573` [T]: "a fresh per-write DEK is always a new set") | `key_grant:content`, one per recipient device **per write**. 5 members × 3 devices = **15 signed rows per write**, ~115 KB stored, ~400 KB on the wire at 3.5× | **confirmed** |
| **self / family file > 1 MiB** (chunk DAG) | `files.rs:1023`; `persist_store.rs:492, 857` | manifest: per write; chunks: one stream DEK per (stream, epoch), edge writes epoch 0 (`persist_store.rs:381-388` [D]) | one Content set (manifest) + one Stream set per file: **~2 × devices rows per file** [B] | confirmed, ×2 |
| **chat message** (any room) | `chat.rs:988-991` [T] seals at `COMMUNITY` | the room's community DEK, per (community, minter, epoch) (`chat.rs:26-36` [T]) | `key_grant:epoch` **only when the fan-out changed** (`at_rest_cascade.rs:3600-3607` [T]); **none per message** | **refuted for chat.** The pre-v24 HKDF RoomKey is deleted (#604); MLS is the addressing root only, not the body key (`chat.rs:20-40` [T]) |
| **community file** | as chat | community DEK; streams per (stream, epoch) | per epoch change, per minter | refuted per write; per removal × minters stands |
| **family join** | persist `rekey_for_newcomers` (`at_rest_cascade.rs:1555-1593` [D]) | every earlier blob's DEK | **H × D** rows (H earlier blobs, D newcomer devices) | confirmed |
| **removal at community / epoch** | persist rotation per (community, minter) | new epoch per minter | **W × remaining devices** per removal (W active minters) [B] | confirmed |
| **late device** | `rewrap_after_admission`; edge's emitter loop signs (`key_grant_emitter.rs:1-51, 141, 158` [D]) | every epoch the member's other devices hold | per device × epochs held | confirmed |
| **live A/V** | `realtime_av_mls.rs` (no `key_grant` use found by grep [D]) | MLS-keyed | none | not a grant cost |

**So, precisely:**

- Per-recipient-device grants **per write** are paid by self and family **files** only.
- Community content pays **per epoch change**, once per minter.
- Chat in any room pays per epoch change, never per message.
- Joins pay per history at self and family scope.

The constitution session's expectation that `key_grant:content` at self and family dominates holds for
**family file sharing**. It does not hold for messaging, which is the higher-rate act (twin
`msg_mean_interval_s` 480 s, `micro.rs:154`, model).

Who receives a grant row: its `replication.audience` is `addressee` (`family_model.json` `key_grant:{axis}` row
[T]). So each of the 15 rows goes to **one** device, not to the family. On the wire a write costs 15 deliveries
of ~7.6 KB = ~115 KB stored-equivalent, or ~400 KB at the Deliver's 3.5×.

### 7.4 Custody re-acknowledgement

**Where it is minted.**

- **Edge's durability pass** files `here` for self and family files: `report_here` (`pull.rs:2582`, only for
  `is_cohort_delivered` rows, `:2589-2591` [T]) and `durability_of_file` (`pull.rs:2173`). Each is re-filed when
  older than `CUSTODY_REFRESH` = 24 h (`durability.rs:386-388` [T]), and is live for 72 h (`durability.rs:17`).
  The pass runs every 15 min, 64 files a page, 4,096 a pass (`pull.rs:317, 1942-1944` [D]).
- **Persist's re-ack sweeper** renews every own holding claim older than 24 h
  (`HOLDING_CLAIM_REACK_AFTER_SECS`, persist `holding_claim.rs:634` [T]). It wakes hourly (`:642` [T]) and signs
  at most 256 per pass (`:662` [T]), so about 12,000 claims stay live (`:655-661` [T]: 48 hourly passes between
  24 h and 72 h × 256 = 12,288).
- **Edge starts the sweeper**: `spawn_holding_claim_reack` (`persist_store.rs:239` [T]), called from
  `bin/edge_node.rs:2415` [T]. A library host must start it itself (`persist_store.rs:231-237` [T]).

[B] Two minters renew the same claim class for self and family files. Whichever runs first leaves the claim
fresh for the other, so I expect no double signing, but I have not checked that both read the same "older than
24 h" fact.

**Size and replication.** 5,331 B stored, ~82% signature (persist §13.2, test store, measured). It is placed at
the content's scope and replicated to the cohort's members only (CC 5.2, "The `custody:ack:v1` report is placed
at the content's scope and replicated to members only", `part_5_transport_substrate.md:119` [T]). For a self or
family file below 26 audience nodes, **every audience node is a full holder** (`durability.rs:24-26`, `:56`
[D]). So each audience node signs one claim per file per day and sends it to every other audience node.

**Bytes per day, as a function of blobs held** [derived, assumptions named]:

- A = audience nodes of a file (family 5 × 3 = 15; self, one person's devices, e.g. 3).
- B = files held per node (every audience node holds every file below 26).
- s = 5,331 B stored per claim; w = 3.5 wire factor (`session.rs:90`).

Then:

- **Signed per node per day:** B rows, capped at ~12,288 live by persist's pass cap.
- **Received per node per day:** B × (A − 1) rows = B × (A − 1) × s stored-equivalent, × w on the wire.
- **Sent per node per day:** at least B × s × w (one hop to one neighbour), at most B × (A − 1) × s × w if it
  delivers its own claim to every audience node directly. Gossip spreads this, so the per-node mean of sent
  equals received.

| case | A | B | received per node per day (stored) | on the wire (×3.5) |
|---|---:|---:|---:|---:|
| phone, family of 5 × 3, 1,000 family files | 15 | 1,000 | 14,000 × 5,331 = 74.6 MB | ~261 MB |
| phone, family, 100 files | 15 | 100 | 7.5 MB | ~26 MB |
| phone, self only (3 devices), 1,000 files | 3 | 1,000 | 10.7 MB | ~37 MB |
| serve node in a family's audience (a server-class node of the owner is in neither audience: `durability.rs:10-14` [D]) | – | – | 0 for self and family | 0 |
| serve node holding community content | the claims of community holding reach the roster (CC 5.2); A, B: no figure | | no figure | no figure |

**Against `key_grant:content` on the wire.** Let F be family file writes per day across the family. Each write
sends one 7,641 B grant row to each of the 15 devices, so a phone receives F × 7,641 B a day. Custody gives a
phone B × 14 × 5,331 B a day. Custody outranks grants when

```text
B × 14 × 5,331  >  F × 7,641   ⇔   B > 0.102 × F
```

That is, custody outranks grants **once the family holds more than about one file for every ten written per
day**. Grants grow with the write rate. Custody grows with **everything ever kept**, every day, for ever. Any
family whose archive is larger than a tenth of a day's writes (all of them, after the first day) pays more for
custody.

**Custody re-ack outranks `key_grant:content` on the wire in steady state** [derived from the constants above;
F and B are not measured; no production store holds either row today (persist §13.2a point 4)].

It also has a ceiling that grants do not have. Persist's 256-per-pass cap keeps about 12,288 claims live per
node (`holding_claim.rs:655-662` [T]). A phone holding more family files than that lets claims lapse, and the
durability pass then sees a deficit and **repairs**: it pulls bytes the audience already has. This is persist's
A1, seen from the wire. A lapsed claim costs a repair pull, not just a missing row [B: I did not trace
`deficit_over` to confirm a lapsed self-claim triggers a pull from this node].

### 7.5 The multi-row items to carry instead

Persist §13.5 defines I1 (set claim), I2 (group KEK), I3 (history grant) and I4 (sign-once wrap set). From the
transport side:

| item | replaces | fragmenting | partial delivery | held header, missing leaves | copy decisions that change | kernel read set for the set object |
|---|---|---|---|---|---|---|
| **I1 set claim** (one signed row per device per scope per day: Merkle root over held digests + list or delta) | 7.4: B × (A−1) rows a day per node | one row of 4.5 KB signature + 32 B per digest (1,000 files: ~36.5 KB, 1 Deliver frame set, ~92 Channel fragments at 400 B, i.e. Resource) or a delta of a few KB | the row is one envelope: delivered whole or not at all. A delta chain tolerates a missing link: held, inert on `Refs(prev_root)` | n/a (no leaves travel separately) | C28, C30, C52-C55, C67 (custody report, durability, holding claims) become one row per device per day; C9 (`holders_for`) probes an index of the list | `touches = {Content(d) for d in list}`; `pick = chain(prev_root)`; `reads` of a durability answer = `Content(d)` |
| **I2 group KEK** (self/family DEK wrapped once to the epoch KEK inside the content row) | 7.3: 15 grant rows per family file write | removes the grant rows; the content row grows ~60 B | – | – | B68-B69 (emitter) fire per epoch, not per write; A41 (key grants first-party) unchanged | grants: `{Roster(group), Keys(member devices)}` per epoch |
| **I4 sign-once wrap set** (header + per-device leaves with inclusion proofs) | per epoch, W × devices rows | header 4.5 KB once; each leaf ~1.7 KB + log₂(n) × 32 B path, sent **only to its addressee** | a leaf without its header is held `Inert { retry: WhenAny(Refs(root)) }` (persist §13.6 rule 1) | the header is held; each leaf is complete for its recipient alone (persist §13.6 rule 2) | the offer of a leaf to its addressee is `MustMove`; the header `MustMove` to every addressee; nobody else gets either. Today's A41 (`attestation_is_first_party_to` for key grants) becomes per leaf | header `Refs(root)`; per leaf `Keys(recipient)` |
| **batch frame** (many small rows of one signer in one Deliver under one signature: persist S5 "signer batches") | small rows at 88% signature (§7.1) | one envelope; fragments like any large envelope | whole or nothing per batch | leaves are not independently checkable unless batched as I4's shape | none: a batch is a transport unit; the kernel judges each row in it as a leaf | per leaf, as its own row |

**What the unit change does to the census.** When the unit is a set, `route(item, peer)` is per leaf, and edge
batches the header with the leaves it sends (persist §13.6 rule 5). The audience of a set object is the union of
its leaves' audiences, and that union decides who gets the header. A leaf's verdict is its own. So the factoring
of §3.5 survives sets. The only new copy rule is "a header moves wherever any of its leaves must move".

**Not a kernel item, but bigger than any of them on the wire:** re-encoding the Deliver (§7.1). For every family
it takes ~3.5× to ~1.0-1.33×.

### 7.6 What is copied that need not be

| what | evidence it moves | why a peer could compute it | saving |
|---|---|---|---|
| **superseded routes** | 10,710 of 24,949 routes served in one process life were older versions of a route the peer already held (`bridge.rs:1231-1238` [T]) | a peer holding the newer route can fold the older to superseded; it never needed the bytes | E-B4: ~2.8 deliveries/s at the canonical; the v45 mark is a cache of the rule |
| **`consent:state:expired`** | a node-signed replicable row since persist's consent-expiry sweep (persist `consent_expiry.rs:1-45` [D]); rides the Attestation plane as an ordinary row (no edge special case [D]) | the fold treats a passed `valid_until` as Expired without the row (persist `hard_case.rs:444` [D]); CC's one-emitter rule says every other node "re-derives the verdict from the rows it holds and emits nothing" (`part_4_composition_governance.md:2175` [T]), but the record still replicates | one signed row per lapsed grant per holder; the row is a marker, not a cause (CC text) |
| **node-emitted `hard_case:*`** | 19 local, unsigned rows on the canonical (persist §13.2a) | persist W6: these become notices | small today |
| **custody re-ack, daily** | 7.4 | liveness is not derivable (it asserts the bytes are still here), but the **daily re-signing** is derivable from a set claim's chain: an unchanged set needs no new signature, only a new instant | I1 |
| **nested signed copies in `key:record` / `identity:occurrence`** | persist §13.2b: the nested key record and occurrence signatures are stored twice and travel inside every `key:record` row | a peer that holds the typed record could verify the attestation by reference | persist S3; on the wire it is the Key plane, the top family by bytes |

The candidate column in CC's tables is `family_model.json` `derived`, which is `gap` for all 184 families [T].
Typing it would let the kernel say per family: derivable, so never `MustMove`.

### 7.7 The sign-once wrap set on the twin

The twin is the instrument for exploring I2 and I4 against seat and phone byte budgets. It has **no `key_grant`
term today**: no grant rows, epochs or re-key walks in `crates/cewp-sim` [D].

An exploration would **read** these parameters:

| parameter | file | value | status |
|---|---|---|---|
| `bytes_per_act` | `energy.rs:311` | 1,000 / 5,000 / 50,000 | model |
| `phone.j_per_sig_op` | `energy.rs:186`, charged per act sent and per copy received `:959, :988-992` | | model |
| `msg_mean_interval_s` | `micro.rs:154` | 480 | model |
| `family_share` / `community_share` | `micro.rs:156-157` | 0.65 / 0.30 | model |
| `persons_per_household` | `micro.rs:139` | 2.5 | model |
| `new_rows_per_device_day` | `capacity.rs` | 20 | model |
| `row_bytes` | `capacity.rs` | 800 | derived |
| `hybrid_verify_cpu_s` | `capacity.rs` | 0.0015 | model |
| `frame_overhead_bytes` | `capacity.rs` | 100 | model |
| `ref_bytes` | `capacity.rs` | 90 | derived |
| `phone_awake_share` | `capacity.rs` | 0.85 | model |

It would **add**:

- a per-act grant term, (devices per family) × (header + leaf) against N × (full row);
- a sign-op count per act;
- re-key walk and epoch-rotation event rates (joins, removals, device revocations per family per day);
- a custody term (B × (A−1) × s per day) with persist's 12,288 cap;
- the Deliver wire factor (3.5, `session.rs:90`) as a parameter, so the encoding fix and the item can be
  compared on one budget.

---

## 8. Open questions and hazards

### 8.1 For the constitution

- **Q1. Is a request a row?** CC 5.2 makes "requested" one of the two reasons a row moves. A Pull is unsigned
  link state today (`protocol.rs:729-735` [T]). If a request stays transport, the kernel's answer for an asked
  row is `MayBeAskedFor`, and "requested" is edge's input. If it becomes a row, A38 and A54-A56 factor and the
  120 s memo goes.
- **Q2. Provenance (§3.5).** Three edge rules depend on which peer delivered a row: signer recovery toward a seat
  (A61), relayed-route refusal (B67), and the owner-binding answer (E12). Are these cost rules, outside the
  audience? Or does CC want a first-held-from input?
- **Q3. Signed `expires_at` in a copy rule.** A grant's or a row's own stated lifetime decides whether it is
  served (A23, A36). Persist's rule: a gate never compares a signed instant to `at`. Is a row's own `expires_at`
  the exception, or is its lapse a clock in `reactions.json` running from first-held?
- **Q4. Agent-type keys and the active-occurrence clause.** These are two recorded departures from CC 5.4.6
  (CHANGELOG 45.0.0; `bridge.rs:14216-14221` [T]). Each needs a typed cell, or the kernel answers `Unserved`.
- **Q5. `family_model.json` `replication.non_recipient`** is `gap` for `key_grant:{axis}` ("s2: drop (#1148)")
  [T]. That cell is exactly "what a node does with a grant row addressed to someone else". It is a copy rule the
  kernel needs typed.
- **Q6. `derived`** is `gap` for 184 of 184 families [T]. Typing it lets the kernel refuse to move what a peer can
  compute (§7.6).
- **Q7. The wrap set.** CC rc7 retired the key-grant set carrier (persist §13.5, `SetRetired`). I2 and I4 need it
  re-admitted in the per-leaf form.

### 8.2 For persist

- `HeldSource` must report **every** write, including host writes that bypass edge's doors. Otherwise E-B7
  (local writes need a kick) survives as a kernel bug instead of an edge one.
- The per-subject keys of §4.3 (`Keys`, `Standing`, `Slot{consent, attested}`) must be indexed for edge's reach
  side. The key-plane memo's per-subject listing is the access pattern.
- The receipt and custody indexes stay readable to edge as "is already there", outside the kernel (§3.5).

### 8.3 Hazards

- **"What this node holds about the peer" is itself order-dependent.** `reach(peer)` depends on when the peer's
  owner binding, consent grants and roster rows arrive. So the copy answer can differ between two nodes that
  hold different rows about the peer, and it does today. The kernel does not remove that. It removes the
  **additional** order-dependence of memos and first sightings, so two nodes **holding the same rows** give the
  same answer. That is the property persist's §3 asks for, and nothing more.
- **Standing at the signed instant (the ruling relayed this week).** Standing is judged at a row's signed
  instant, and the instant is trusted only if the row was first held within W of it
  (`formal/kernel_world/README.md`, "Signed instants" [T]; CC 3.3.4, 4.5.13). For edge this means:
  - a row whose signer's standing is judged at `asserted_at` keeps its copy answer however late its relay arrives;
  - a row first held later than W after its signed instant counts nowhere. Edge must still **carry** it, because a
    peer may have held it in time. So `Move` cannot be withdrawn on lateness. Only the keep and standing verdicts
    can be.

  The model expects the late case to fail (`KernelWorldSigned_late.cfg`): two nodes holding the same rows may
  differ when one held a lift in time and the other did not. For copy rules this is the one case where the
  factoring is exact but the inputs differ by design.
- **Takedown screen states.** Persist and CC now name four states: `populated`, `withheld`, `gone`,
  `not_on_this_node` (`formal/kernel_world/README.md:13-15` [T]). Edge's copy consequences:
  - `withheld`: the row moves (its cover is a fact the audience must see), the bytes do not (`keep` of the
    content is Hold, `to` of the content is Never with `why: withheld`).
  - `gone`: neither row bytes nor content serve.
  - `not_on_this_node`: the row moves and the content is a `want` again (§4.5 example 3).

  Today edge has `withheld_in_pass` (C31) and `MissReason::Withdrawn`/`Revoked` and no state for
  `not_on_this_node`.
- **A memo deleted before the index exists is a regression.** v45 exists because the memos saved reads
  (`key_plane_memo.rs:7-11`; `holdings_index.rs:6-11`). The order is persist's §6.2: shadow first, cut over per
  family, delete the memo in the same change as its family moves.

### 8.4 KERNEL_SEAMS §7 (converging with the CEWP kernel), where it touches transport

- **cewp-sim's `Mesh` is a host** (persist §7 path item 4). For copy rules this means the sim must supply what
  edge supplies: attribution, "is already there", open requests and first-held instants. Otherwise the sim
  cannot test a copy answer. The twin's capacity model (`capacity.rs`) already books edge's read paths by name
  and commit. It is the natural host for differential tests of `route`.
- **The reference kernel drops** (persist B20). For transport this matters at the door edge calls (`apply`). A
  converged kernel that never drops lets edge delete the park, release and recovery ladder (M23, M24, B44-B48)
  instead of keeping it as an adapter.
- **One table set.** Edge vendors nothing from CC's manifests today. Its CC knowledge is in code comments and
  `evidence/CIRISEdge.cc_impl.tsv` (51 rows, 16 of them on CC 5.2, 5.4.3 and 5.4.6 [T]). Edge would
  consume `RuleVersion` from the shared kernel crate, and its `SERVE_ADVERTISE_POLICY_HASH` re-pin (named in
  `protocol.rs:751` [T]) becomes a `RuleVersion` comparison.

---

## Appendix: how the counts were taken

| count | how |
|---|---|
| 357 census sites, side and pure counts | a short Python pass over §2's tables: one row per `\| Xn \|`, side from the last cell's first word, pure if the f? cell starts with yes, mostly, ~yes, or an "X yes" form; "partly" not counted |
| 56 `WithholdReason` tokens | `observability.rs:645-700`, one `Self::` arm per line [T] |
| 54 memo entries | §5.3, from the census passes' order-dependence lists plus §2; deduplicated by anchor |
| module line counts | `wc -l` at `35bf004` [T] |
| `family_model.json` coverage | Python over `_meta.coverage` at CIRISConstitution `8694fc1` [T] |
| 51 evidence rows | `evidence/CIRISEdge.cc_impl.tsv`: non-`#` lines less the column header [T] |
| arithmetic in §6.3, §7.3, §7.4 | shown inline; every input is cited with its status |
