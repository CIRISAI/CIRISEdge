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
the machinery **around** the gates: about 40 memos, cursors, latches, first-sighting baselines, receipt ledgers,
boot drains and wall-clock windows (§5). They decide **when** a rule's answer is asked, and therefore what moves.
Most of them exist because a rule answer costs store reads. A kernel answer that carries its read set makes them
redundant: the cache becomes the kernel's, keyed by what it read.

Three findings shape everything after this point.

1. **The copy decision factors.** Every audience gate in the census has the form "the row's audience
   (a function of the row and held rows about the row) meets the peer's principals (a function of held rows about
   the peer)". So the kernel answer for (row, peer) need not be cached per pair. It is a join of two cached
   halves: `audience(row)` and `reach(peer)`. Memory is O(rows + peers), not O(rows × peers) (§6.3).
2. **Edge's copy rules depend on one input CC's processor excludes.** CC's processor "does not model … transport
   [and] what other nodes hold" (`part_4_composition_governance.md:2200-2203` [T]). Edge's offer is a set
   difference against what the peer holds (Summary, receipts, `last_remote_summary`). The kernel can answer "may
   move, must move, may be asked for". It cannot answer "is already there". That stays edge's, as a transport
   fact (§3.4).
3. **The unit of copying is the cost.** Self and family file writes mint one signed `key_grant:content` row per
   recipient device per write (§7.3, confirmed in code). Each row carries a 3,373-byte hybrid signature for a
   1,180-byte wrap. Chat and community content do **not** pay this per message. The multi-row item that would
   change the ledger is one signed header over a set of per-device leaves (§7.4).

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

### 3.1 The line

Persist's document drew bytes and crypto against decisions. For edge the line is between **who may or must
receive a row** and **how and when it gets there**.

| stays edge's (transport) | why | moves to the kernel (rule) |
|---|---|---|
| links, paths, dialling, the E1 seal, reassembly, fragmentation (`frame_fragment.rs`, `link_seal.rs`, `reticulum.rs` send path) | properties of a connection, not of a row | nothing. **Constraint:** a transport refusal is always retryable, or the held set cannot converge (persist §2.1 states the same) |
| shaping, pacing, lanes, cadence, batching, page budgets (`link_shaping.rs`, `scheduler.rs`, `session.rs` budgets) | rate is a property of the link and the device class | the **priority class** of a row (`Lane::of`, D24: contact vs sync) is a property of the row's family, and is the kernel's |
| retry, backoff, round ids, inboxes, reply lanes (`no_route_backoff.rs`, `coordinator.rs`, `reply_lane.rs`) | failure handling of a transport | nothing |
| what the peer already holds (Summary refs, `last_remote_summary`, the receipt ledger) | learned from the link, not from signed rows; CC's processor excludes "what other nodes hold" (`part_4:2200-2203` [T]) | nothing. The kernel answers "may move / must move"; edge subtracts what the peer has |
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

---
