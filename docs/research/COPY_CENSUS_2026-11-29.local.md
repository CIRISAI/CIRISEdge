# Census of edge copy decisions (v45.3.1 source), 2026-11-29

**LOCAL ONLY. Not pushed. It lists candidate fail-open sites and audience gaps that are not yet verified or triaged.** Taken read-only by search; rows were not all re-read.

This is read-only: nothing was built, run or modified. I read the replication slice myself. Four parallel readers each took one slice: transport, blob/swarm/lxmf/onion, A/V, and edge.rs plus the small gates; their rows are included as reported and I did not re-verify every one. About 265 rows in all, ordered by directory: replication (R), transport/reticulum (T), blob_swarm/swarm/lxmf/onion (B), edge.rs and gates (E), A/V (V). Paths are under `src/`.

## Findings that matter most

1. **R5 / T18 / T34: route rows reach strangers outside the #682 gate.**
   - Advertise: `list_transport_destinations_page` (bridge.rs:8963-8966) offers every `relayable_signed_route` of a third party. The #682 announce withhold (R4) is applied only to publish-set subjects.
   - Fetch: the fetch twin (R3, 6335) withholds an unannounced owned node's route, so the row is advertised and then cannot be fetched.
   - Transport: T18 and T34 hand our own and third parties' routes and key records to a dialler, with no audience check.
2. **Persist's `may_receive` is called in only three places:** bridge (R13, R14, R17, R24, R34, cached at 11986), `wrap_courier.rs:290` (R49), and `fetch_is_first_party` for key grants. It is never called from transport, edge.rs, blob or A/V. Those slices decide audience with the ScopeAddressTable, the MLS leaves, a `policy_blob` cohort_scope, or host lists.
3. **"Rooted" has three definitions:**
   - bridge `rooted_with` (10208): owners' common root, checked with `trust_root_valid`;
   - bridge `shares_a_trust_root_with` (10287): raw keys, `trusted_roots_of` only, no validity check, no owner resolution;
   - transport T14/T19: the announce chain verifies and every link is PQ.
4. **Fail-open spots:**
   - E16: no directory means the delegation gate is bypassed.
   - E18: no directory means a stranger's key-carrying request is not dropped.
   - R11: no accord gate installed means every `accord:*` row is carried.
   - B5: no scope table means every blob is served.
   - B48: past the revocation register cap of 65,536, a withdrawn blob is still served.
   - V5: if the owner read fails, the stale member list is used.
5. **B25 / B26:** one holder's `Withdrawn` or `Revoked` answer ends a blob pull federation-wide, and no other holder is asked.

## Replication (`replication/bridge.rs` unless a file is named)

| # | site | decides | party | reads | arm | refusal |
|---|---|---|---|---|---|---|
| R1 | 12827 `list_attestations` → 12046 `resolve_attestation_recipient` (+12396 `resolved_peer_set`, 12514 `read_peer_set`, 12608) | whether the Attestation plane goes to the peer at all; assigns its Reach (Consent / OwnerRouted / SelfCollective / FirstContact) | peer / stranger | (R) `consent_peers_by_principals`, `nodes_owned_by`, `self_collective::send_set_for`; (L) `local_key_id` wired, host `consent_subject_key_ids`, 10 s consent memo `CONSENT_SEND_SET_MEMO_TTL` (3533) | Discard whole plane / Reach input | retryable; `local_identity_missing`, `send_set_unresolved`, `recipient_not_in_send_set` |
| R2 | 6322 `serve_fetch_gated` | the hash does not resolve to bytes | peer | (R) `fetch_envelope_bytes` | Discard | retryable; `envelope_unfetchable` |
| R3 | 6335 → 15434 `identity_row_fetch_withholds`, 15279 `identity_row_reach`, 15505 `unowned_reach` | IdentityOccurrence / TransportDestination fetch: announced owned node → everyone; unannounced → the owner's nodes; unowned occurrence bound to identities → those identities' own sets | peer | (R) `owner_of`, `live_announcing_rows`, `nodes_owned_by`, `list_identity_occurrences_by_occurrence_key`, `lookup_public_key`.identity_type, `list_identity_occurrences_active`; (L) `announce_cache` / `own_set_cache` (`OWNER_BINDING_MEMO_TTL`) | Serve / Discard | retryable; `identity_row_node_not_announced` / `_occurrence_unowned` / `_announce_unresolved` |
| R4 | 8871 `list_identity_plane_for_peer` | advertise twin of R3 over the publish-set subjects | peer | as R3; (L) `self_own_subjects` = `KindPublishSelector` or `self_provider` | Offer / Discard | as R3 |
| R5 | 8963-8966 `list_transport_destinations_page` + 8936 `relayable_signed_route` | offers a route if its subject is in the publish set OR it is any third party's unretired, reticulum, occurrence-self-signed route with a transit pair. R4 is not applied to the second arm | peer (third party's row) | (F) row fields; (L) publish set | Offer | none. Conflicts with R3: advertised, then not fetchable |
| R6 | 7268, 8481, 8898, 8557 `key_plane_listing`; 14384 / 14403 revocation planes | Key / IdOcc rows offered only for publish-set subjects; Revocation / OccWithdrawal for self ∪ cohort. Subjects past `key_plane_read_budget` (8614-8640) are not read this round | peer | (L) `KindPublishSelector`, `self_provider`, host `cohort()`, read budget, key-plane memo; (R) `key_plane_rows` | Offer | none |
| R7 | 15803 `list_location_proofs` (+14494) | LocationProof offered only for subjects in the host cohort widened by owners | peer | (L) `cohort()`; (R) `owner_of` (memo) | Offer | unresolved owner booked `send_set_unresolved` |
| R8 | 4637 `accord_evidence_page` (session.rs:696 `on_cursor_pull`) | accord quorum evidence served to any requester, no peer gate | any | (R) `list_signed_accord_quorum_evidence_since` | Serve | none |
| R9 | 6355 / 13393 / 7746 → 4906 `trace_plane_paused` | trace:* (and unknown families) withheld while a mesh-config relief pauses them | peer | (R/L) `mesh_config.relief().trace_replication_paused` (cached relief) | Park{relief expiry} | retryable; `config_paused` |
| R10 | 6359 / 13440 / 7761 → 11165 `author_quarantine_withholds` | the author is under live `quarantine:withheld` (marker dimensions pass) | peer | (R) `quarantine::is_withheld`; per-sweep memo | Park{release marker} | retryable; `quarantined_author` / `quarantine_read_error` |
| R11 | 6369 / 13465 / 7774 → 4296; accord_relay_gate.rs:768 `decide`, 805 `prime` | accord:* carried only if persist `may_relay_accord_attestation` says so | peer | (R) that call; (L) `VerdictCache` (`RELAY_VERDICT_TTL`, generation); gate installed? (none → carry) | Relay / Discard | retryable; 10 `accord_relay_*` tokens, `unresolved` on read error |
| R12 | 6396-6428; 13343 `offer_rows` → 10081 `attestation_is_advertised`, 10591 projection | a SelfOwn-projecting row goes only if a self-set key authored it, unless the peer is a first party; empty cohort_scope declined | peer | (F) dimension, cohort_scope, attester; registry `projection_for` / `authority_for`; (L) `self_provider` | Discard | terminal at this holder; `not_advertisable` / `recipient_not_in_send_set` ("projection") |
| R13 | 11270 `attestation_is_first_party_to`, 11287 `fetch_is_first_party` | first party = author / attested / subject_key_ids. A key_grant set qualifies only if `may_receive` admits it. This bypasses R12, the audience gates, R20 and R21 | peer | (K) link peer; (F) row; (R) `may_receive` (key_grant only) | Serve (carve) | none |
| R14 | 11834 `audience_withholds` (group-plane arm) | group:roster / membership:* rows: persist decides alone, with no reach and no Rooted floor | peer | (R) `may_receive` (memo; error → No) | Serve / Discard | retryable; `group_record_not_member_or_invitee` |
| R15 | 11665 `reach_withholds` | a SelfCollective reach carries only rows of its own scope | peer | (L) Reach from R1 (10 s memo); (F) audience scope | Discard | retryable; `recipient_not_in_send_set` |
| R16 | 11705 `reach_withholds` (FirstContact); 11420 allegiance, 11529 relayed announce, 11491 `consent_grant_names`, 12030 membership carve | a stranger gets only: our allegiance facts, live owner-bindings / acceptances of publish-set nodes (or any, on a subject pull), consent grants naming the peer or its owner, the membership ceremony addressed to it | stranger | (R) `trusted_roots_of`, `owner_of`, `live_announcing_rows`, `nodes_owned_by`, `may_receive == RefersTo`; (L) `self_provider`, `KindPublishSelector`, `subject_pull` flag (R35) | Serve / Discard | retryable; `recipient_not_in_send_set` |
| R17 | 11878 `audience_withholds` row half (11986 `may_receive_cached`) | persist `may_receive(peer, row)` | peer | (R) `may_receive` (per-sweep memo; error → No) | Serve / Discard | retryable; `recipient_not_in_send_set` |
| R18 | 11944-11978 Rooted floor | after `may_receive` says yes, still withheld unless Rooted, or self-authored ∧ (cohort-delivered ∨ attested == peer ∨ allegiance fact), or the first-contact membership carve | peer | (R) `owner_of`, `trusted_roots_of`, `trust_root_valid`; (L) `self_provider` | Discard | retryable; `recipient_not_rooted` |
| R19 | 6510 / 13496 / 7756 → 10675 `peer_has_serve_capability` | trace:* (and any unknown family, via family_gates) only to a peer with accord-conferred `infra:serve` AND `capability_roots_to_trusted_root` | peer | (R) `has_accord_conferred_role`, `capability_roots_to_trusted_root`; (L) `local_key_id` | Discard | retryable; `serve_capability_missing` / `_read_error` / `_not_rooted`, `trust_root_walk_error`, `local_identity_missing` |
| R20 | 6528 / 13508 → 10818 `recipient_capability_withholds` | a producer grant's RecipientCapability restriction must be held by the peer | peer | (R) `list_live_consent_grants_by`, `parse_grant_payload`, `covers`, `has_accord_conferred_role` | Discard | retryable; `recipient_capability_restriction` |
| R21 | 6539 / 13537 → 10955 `trace_recipient_withholds` | a trace:* row authored by us or our owner, outside a cohort placement, needs a live consent grant naming the peer or its owner that covers the dimension | peer | (R) `live_egress_grants_by_principals`, `owner_of`; (F) author | Discard | retryable; `trace_not_consented_to_recipient` / `trace_consent_read_error` |
| R22 | 13379 → 3862 `receipted_by_peer` | a file-stream row the peer already receipted is not re-offered | peer | (R) stream receipt log (hydrate); (L) in-memory receipts | Discard (offer) | none |
| R23 | 13686 `unasked_offer` (13657 `holds_seat`) | seat ↔ seat: Commons (offer everything). Consent reach with no shared principal: RequiredOrAppropriate. Else ByReach | peer | (R) `holds_active_seat`, `principals_of`; (L) `recognised_seats`, `serve_tier_subject` | Offer mode | none |
| R24 | 13553 → 14193 `moves_unasked` (14265, 14279) | under RequiredOrAppropriate a row is offered unasked only in listed shapes (accord / global / capability, `may_receive` Origin/RefersTo/Cohort, names a peer principal, group plane, composers, charter, appointment, shared group member, allegiance / announce / consent, own trace with a grant); otherwise it waits for a pull | peer | (R) `may_receive`, `active_*_members`, trust roots, grants | Offer / Hold (awaits pull) | `awaits_request` |
| R25 | 13568 → 14318 `retired_of` | retired or expired rows are not offered unasked | peer | (R) `list_composers_referencing_any`, `precedence::retired_ids`; (F) `expires_at`; clock | Discard (offer) | none |
| R26 | 12959 → 13718 `required_rows` (13830, 13859, 13893) | the "required" set, offered first | peer | (R) about 10 query shapes; (L) `REQUIRED_READ_PAGE`, `SUBJECT_READ_BUDGET` caps truncate | Offer | none |
| R27 | 13970 `required_group_rows`, 14019 `joiners_welcomes`, 14082 `group_history_backfill`, 14155 `joiner_can_use` | roster / membership re-listed only when the peer's group set changed; Welcomes only for watched groups; backfill after a join; KeyPackage never; Commit only above the join epoch | peer | (R) `active_*_key_ids_for`, `list_targeted_by_dimension_prefix`, `list_attestations_since_by_prefixes`; (L) `sweep_cursors` `groups_changed` / `welcome_watch` / `join_backfill`, page lever | Offer / Discard | none |
| R28 | 12928-12949, 13013 `list_attestations` (no_walk) | RequiredOrAppropriate or first contact: the sweep starts at tip − `tip_margin`, history only when due | peer | (L) `tip_margin`, `history_page_every`, cursors | edge's (when); older rows reach the peer only through history pages | none |
| R29 | 5906-5997 `subject_pull_answer` | requester == subject → full answer. Public kinds with local == subject → own record. Third party: Attestation → announced testimony only (R31); public kinds → full after R30; otherwise nothing | peer | (K) requester; (F) subject | Serve / Discard | silent empty |
| R30 | 10315 `admit_third_party_pull` (10287, 10364 `charge_subject_pull`) | a third-party pull needs a common trusted root (raw keys) and quota: 60/min, 600/h, 2000/day; announced testimony 12/120/400 | peer | (R) `trusted_roots_of`; (L) `lookup_limiter`, `announced_testimony_limiter`, `subject_pull_charges` | Serve / Discard | no root: silent empty; quota: retryable `SubjectPullAnswer::throttled` |
| R31 | 7413-7421, 7429 `announced_testimony_holdings` | a stranger gets only the subject's federation owner-bindings and trust:accepts rows, each through the full fetch gate; recorded in `pull_offers` | stranger | (R) `AttestationQuery::by`, `is_owner_binding_envelope`; (L) `PULL_OFFER_TTL_SECS` | Serve | none |
| R32 | 7548 / 7569 `identity_row_pull_withholds` | R3 on a subject pull | peer | as R3 | Discard | as R3 |
| R33 | 7638 `is_non_retainable_score` | G2: scores that are not subject-retainable are carved from the data-subject axis | peer | (F) dimension; persist `is_subject_retainable` | Discard | terminal |
| R34 | 7726 `pull_ref_is_serveable` | per row on a subject pull: R9, R19, R10, R11, key_grant `may_receive`; no audience / Rooted / consent gate. Note it is called with `subject_key_id` as requester (7646 / 7684), which holds only when requester == subject | peer (subject) | as those | Serve / Discard | as those |
| R35 | 6291 `serve_fetch` | a fetch gets the subject-pull carve only if this requester was offered the hash in a pull within the TTL | peer | (L) `pull_offers` | Serve | none |
| R36 | 6090 → 9729 `duplicate_from_index` | an inbound row is Duplicate (not applied) if the holdings index says held | peer → me | (L) `holdings_index` | Hold (skip apply) | none |
| R37 | 8317 `refuse_retired_framed` | retired framed kinds are refused | peer | (F) kind | Discard | terminal; `federation_envelope_kind_retired` |
| R38 | 15839, 15998-16019 `apply_key_grant` / `apply_attestation` | no engine: the key grant is refused, or stored unprojected through the general door | peer | (L) engine installed | Discard / Hold | transient |
| R39 | 15930-15949 `apply_key_grant` | persist KeyGrantRefused NotInAudience is forced Transient | peer | (R) persist error | Park | transient; `not_in_audience` |
| R40 | 16141 / 16152 `apply_attestation` | attributed → `put_attestation_synced(peer)`; unattributed → `apply_replicated_attestation` | peer | (K) `source_peer` | Hold | persist tokens |
| R41 | 7869 `refuse`; 374 `ApplyRefusalClass::classify`; 576 `typed_terminal_verdict`; 911 | edge maps persist errors to Transient / Terminal; an unmapped error is Transient (summary.rs:594) | peer | (R) error | Park / Discard | per mapping (list D) |
| R42 | 6157 → 6867 `park_or_release`, 7008 `park_on_audience`, 7061 | a refused row is parked on its gating key (audience, roster, signer, absent row, key) and released when a matching row is admitted | peer | (R) `lookup_public_key`; (L) refusal_backoff park ring (`DEFAULT_MAX_PARKED` 65,536) | Park{until gate row} | eviction → re-ask |
| R43 | session.rs:919 `want.retain` → 6254 `retry_suppressed` | do not ask for a hash this node refused, or a stale route | peer | (L) refusal_backoff (20 s–5 min transient, 30 min–6 h terminal; goes terminal after 3 cap hits), `stale_routes` | Park{window} | retryable after the window |
| R44 | session.rs:1335 (hash-first) | a body this node did not ask for is learned (hash only), not applied | peer | (L) `pending_bodies`, retention | Discard body | re-asked |
| R45 | 5286 `retention` + retention.rs:51 `retention_for` | bodies vs hashes kept for Key / IdOcc / TransportDestination | me | (L) `serve_tier().holds_hash_directory()` (resolver, `refresh_if_stale`) | Hold (hash) / Hold (body) | none |
| R46 | session.rs:556-600 proactive push | pushes refs not in the peer's last Summary and not pushed within `PROACTIVE_REFRESH_ROUNDS`; only when `self_provider` is set | peer | (L) `last_remote_summary`, `proactive_sent`, `proactive_publish` | Offer (fetch gates still apply) | mostly edge's |
| R47 | session.rs:1271-1316 | an unsolicited Deliver is applied on every plane (non-bootstrap is a WARN only) | peer | (F) `is_bootstrap` | Hold | none |
| R48 | wrap_courier.rs:214-228, 290, 385 | courier carries our own key-grant wraps to recipients that `may_receive`; caps on recipients and rows per recipient; gives up after `MAX_ATTEMPTS` and remembers it | peer | (R) `may_receive`; (L) caps, attempts, done set, an existing Initiator suppresses the courier | Relay{courier} / Discard | give-up lasts until restart |
| R49 | 15091 `names_only_required_subjects`, 5445 `take_missing_signer_for`, 15115 | to a no-consent bundle seat, only these signer names go: the seat itself, routed_by the seat, the local key, the local owner | peer (seat) | (L) `bundle_seats`, `consent_peers` (host), `local_owner` | Discard (name) | stays queued |
| R50 | 5302 `note_missing_signer` | a relayed route's signer is not chased unless it is in the send set | peer | (L) `sends_to` (10 s memo) | Discard | none |
| R51 | runtime.rs:2753-2764 `set_peers`, 1443 `targets` | which peers get Initiator rounds (host list) and which seats are asked by Pull | peer | (L) host desired set, bundle recheck | Offer (rounds) | none |
| R52 | reply_lane.rs:243 `shed`, 231 `has_room_for` | a reply is dropped when the lane budget has no room | peer | (L) `ReplyBudget` | edge's (capacity), but drops | retryable (re-ask) |

(`serve_policy.rs:22` `policy_for` is a manifest only, with no runtime decision. `egress_class.rs` is ordering, so edge's.)

## Transport (`transport/`)

| # | site | decides | party | reads | arm | refusal |
|---|---|---|---|---|---|---|
| T1 | reticulum.rs:16756 `attribute_and_deliver` | an identity-plane frame on a Scoped link is dropped | peer | (L) `classify_link_plane` / `scope_addresses` | Discard | terminal; `DROP_IDENTITY_FRAME_ON_SCOPED_LINK` |
| T2 | reticulum.rs:16842 / 16438 `drop_resolved_to_self` | a frame attributed to our own key is dropped | me | (K) link identity, `local_key_id` | Discard | terminal |
| T3 | reticulum.rs:16810-16915 `resolve_link_attribution_on_plane` / `choose_attribution` | which key a frame is credited to | peer / stranger | (K) link identity; (L) `dialed_link_dest`, peers map | party input | none |
| T4 | reticulum.rs:16921 / 17105 / 18635 `claim_contradicted` (17945 reattribute) | claimed initiator ≠ proven key → drop and tear down | peer | (K); (L) peers map | Discard | terminal; `SealRefusal::Handshake` |
| T5 | reticulum.rs:17024 → identity_model.rs:193 `decide_bootstrap_door` | a bootstrap Deliver binds the link to the key whose held binding matches | stranger | (K); (R) `transport_binding_of` | party input | none |
| T6 | reticulum.rs:17126-17163; link_seal.rs:2415 / 2146 | an unattributed frame passes only as an OpaqueRequest signed by the claimed key; otherwise held | stranger | (K); (L) `HELD_FRAMES_MAX` / `_BYTES_MAX` | Park / Discard | `FirstContactOnly`, `FirstContactSignerMismatch` |
| T7 | reticulum.rs:17166 (link_seal.rs:2348) | a pinned link carries only Opaque{Req,Resp} | stranger | (L) pin state | Discard | terminal; `FirstContactOnly` |
| T8 | reticulum.rs:17313 `gate_attribution` (mod.rs:537) | credited only if owns_key ∧ a hybrid SignedTransportDestination binds (peer, dest) | peer | (K); (R) `hybrid_transport_binding_exists`; (L) `BINDING_CACHE_TTL`, rooting dir wired | party input | retryable (21560) |
| T9 | reticulum.rs:17540 `deliver_av_frame` | an A/V frame needs T8 or our own dial | peer | as T8; (L) `av_dialed_peer` | Discard | `DROP_AV_FRAME_UNATTRIBUTED` |
| T10 | reticulum.rs:17990 `route_now` | a Resource on an AV-plane link is dropped | peer | (L) plane | Discard | terminal |
| T11 / T12 | reticulum.rs:17711 / 17746; link_seal.rs:2207 | frames held until attribution; overflow or expiry refuses the link | stranger | (L) hold caps, clock | Park → Discard | terminal for the link |
| T13 | reticulum.rs:18540; link_keying.rs:162 | handshake queues split by standing; per-sender and node rates | peer / stranger | (K); (L) T14, rate counters | rule (split) + edge's (rate) | `HandshakeSenderRate` / `NodeRate` |
| T14 | reticulum.rs:18468 / 18489 `identity_has_standing` | stranger vs standing: Rooted ∨ (owns_key ∧ (seat ∨ direct_standing)) | peer | (K); T19 Rooted; (L) `shapers.is_seat`, scope table, contacts, `persisted_standing` | rule input | none |
| T15 / T16 | reticulum.rs:18431 / 18456 | keyed-stranger cap and awaiting caps close links | stranger | (L) caps | Discard (link) | retryable; `StrangerCap`, `AwaitingCap` |
| T17 | reticulum.rs:18602 `park_while_keying` | frames parked during keying | peer | (L) caps | Park (mostly pacing) | retryable |
| T18 | reticulum.rs:18212 `answer_route_request` (route_fetch.rs:87, 122) | serves our signed route plus our key record to any identity-plane dialler; no audience or announce check | stranger | (L) plane, `holds_key_record` flag, limiter; (R) `signed_reticulum_route`, `own_key_record_row` | Serve | `OffIdentityPlane` / `NotOurs` terminal; `Unavailable` retryable |
| T19 | reticulum.rs:22947 `resolve_announce_cold_start` | Rooted (chain ∧ all links PQ; `hybrid_policy_accepts` 23654 ignores its policy argument) or Advisory | peer | (R) rooting chain; (K) | standing input | bad self-signature terminal |
| T20 | reticulum.rs:22621 `stage1_bind_announce` | Advisory bind; a dest mismatch is skipped only under RequireTransportBinding | peer | (K); (L) `transport_binding_enforcement` (default Advisory) | party input | retryable |
| T21 | reticulum.rs:22300 `handle_announce_frame` | an in-band announce binds only the proven identity | peer | (K) | Discard | retryable |
| T22 | reticulum.rs:22482 `handle_peer_bundle_frame` | a bundle frame needs attribution and a rooting dir (then E30) | peer | (K); (R); (L) `bundle_save_gate` | Hold / Discard | `LINK_UP_BUNDLE_REFUSED` |
| T23 | reticulum.rs:13064 / 6047 | body over `MAX_BODY_BYTES` | peer | (L) const | Discard | terminal |
| T24 | reticulum.rs:13082 → 10934 `undialable_now` | no link, path or transit pair → refused | peer | (L) link, `has_path`; (R) `resolve_pair` | edge's, but refuses | retryable; `NoRouteToPeer` |
| T25 | reticulum.rs:13144; store_and_forward.rs:165 / 143 | non-replication frame queued to SAF; evicted by bytes or TTL | peer | (L) mode, budget, TTL | Park / Discard | eviction silent |
| T26 | reticulum.rs:10086 `check_blackhole` | no send to a blackholed identity | peer | (L) operator blackhole store + cache | Discard | after `until`; `PeerBlackholed` |
| T27 | reticulum.rs:11235 `row_refused_off_direct` (13185, 13288) | `require_shaped_links` refuses rows over an unshaped forwarded link | peer | (L) flag, link state | edge's (path), but refuses | `LINK_SHAPING_NO_DIRECT_PATH` |
| T28 | reticulum.rs:13220 / 11167 | peer refused our row link → non-bulk rows refused for `BULK_DIAL_NEGATIVE_TTL` | peer | (L) memory, TTL | Discard (temporary) | `LINK_SHAPING_HOME_ELSEWHERE` |
| T29 | reticulum.rs:13229 / 11284 / 11313 | bulk never rides a shaped link; refused after a failed bulk dial | peer | (L) | edge's | `LINK_SHAPING_BULK_REFUSED` |
| T30 / T31 | link_shaping.rs:629 `Lane::of`, 725; 3662, 515 | lane and bulk classification | peer | frame bytes; (L) | edge's (order / link) | none |
| T32 | link_shaping.rs:2508 `load_refuses` | new shaped link refused under load unless the peer's obligation keeps it | peer | (L) tier; obligation (E37) | edge's + rule | retryable |
| T33 | link_shaping.rs:3191 / 3342 / 3375 | at the link bound, anonymous or shaped-only nodes refuse | peer | (L) bound, mode | edge's | `HomeElsewhere` |
| T34 | reticulum.rs:19090 `pick_referrals`; shaping_referral.rs:141 / 157; link_shaping.rs:3094 | hands up to `MAX_REFERRALS` third parties' routes and key records to a refused peer; the third party is not asked | stranger (third party's row) | (L) `peer_capacity` reports, peers map; (R) `node_announced`, `signed_reticulum_route`, `own_key_record_row` | Serve | silent; `LINK_SHAPING_REFERRAL_WITHHELD` |
| T35 | link_shaping.rs:3131 `accept_referral_part` | referrals accepted only with our offer pending | peer | (L) | Discard | terminal per frame |
| T36 | reticulum.rs:16038 `direct_standing` | `shares_group_with` (scope_addressing.rs:1134) ∨ host contact | peer | (L) scope table, host contacts | rule input | none |
| T37 | reticulum.rs:16050 `may_show_address` (15988, 11039 / 11047, 7417) | reveal our address: onion `may_reveal_address` ∧ T36 | peer | (L) | Serve / Discard (address) | `ANONYMOUS_NO_DIRECT`, `DIRECT_LINK_SKIPPED_NO_STANDING` |
| T38 / T39 | reticulum.rs:7409, direct_path.rs:625; reticulum.rs:7212, direct_path.rs:829 | accept / propose a direct link | peer | (L) `DirectAccept`, T36 / T37, hops, tracker | rule + edge's backoff | retryable |
| T40 | reticulum.rs:14375; relay_tier.rs:73 (15116) | a relay is eligible only as a live peer with T36 standing ≠ dest | relay | (L) | Relay (eligibility); order = edge's | none |
| T41 | relay_tier.rs:238 `ForwardAdmission::decide` (reticulum.rs:4317) | forward for others only if `enable_transport` (default false); refused above `link_limit`; exempt arm has no caller | stranger (as relay) | (L) only | Relay / Discard | `FORWARD_REFUSED_CAPACITY` |
| T42 | reticulum.rs:7746 → av_leg_choice.rs:273 `relay_admits` (= V12) | A/V relay admits a live member of the dialled group | peer | (L) scope table | Relay / Discard | `AV_RELAY_DIALLER_REFUSED` |
| T43 | reticulum.rs:8904 / 8782 | no media under the onion refusal or shaped-only | any | (L) | Discard | `SHAPED_ONLY_NO_MEDIA` / onion token |
| T44 | reticulum.rs:5884 / 5923 | a scoped send makes no audience check (caller decides) | peer | (L) T26 | caller's | `Unreachable` |
| T45 | reticulum.rs:6515 `send_first_contact_pinned` | first contact goes out only as an OpaqueRequest signed by our occurrence key | stranger | (K); (L) T26 | Serve | `SealRefusal`, terminal |
| T46 | reticulum.rs:20545 | no LXMF serve answer on an unsealed link | peer | (L) seal | Discard | `LINK_SEAL_REFUSED_UNSEALED_SEND` |
| T47 | lxmf_propagation.rs:250 `validate_and_store` | kept iff the stamp meets `stamp_cost` and the store is not full | stranger | (L) | Hold / Discard | `StampRejected` terminal; `StoreFull` retryable |
| T48 | reticulum.rs:18688 `seal_inbound` | frame on an unknown / unestablished link dropped | stranger | (L) | Discard | terminal |
| T49 | reticulum.rs:19264 / 19289 / 19323 `handle_onion_frame` | onion transit: unroutable next hop, exit pending persist | relay | (L) | Relay / Park / Discard | `NEXT_HOP_UNROUTABLE` |

## Blob / swarm / lxmf / onion / files

| # | site | decides | party | reads | arm | refusal |
|---|---|---|---|---|---|---|
| B1 | edge.rs:7386 → blob_swarm/scope.rs:552 `scoped_arrival` | an in-link discriminator must name our own derived address | peer | (K); (L) ScopeAddressTable reverse index | Serve / Discard | `blob_discriminator_unheld` / `_on_derived_address` |
| B2–B4 | scope.rs:856 / 866 / 887-899 `admit_blob_serve` (edge.rs:7411) | content scope must be allowed by the arrival scope; groups must match; unknown scope refused when scope-native | peer | (K); (L) `scope_native`, table; content scope | Serve / Discard | `blob_arrival_scope_insufficient` / `_group_mismatch` / `blob_scope_undeterminable` |
| B5 | scope.rs:861 | no table installed → admit every serve | peer | (L) | Serve | warn once |
| B6 | persist_source.rs:520 `chunk_scope` | the library source always answers None, so B4 refuses every scope-native serve (only `bin/edge_node` wires `serve_scope`) | peer | none | Discard via B4 | as B4 |
| B7 | edge.rs:7395 | content scope consulted only when scope-native | peer | (L) | edge's | none |
| B8 | persist_source.rs:418 `read_chunk` | blob withdrawn by every referencing row | peer | (L) RevocationRegister cache of (R) withdraws | Discard{Withdrawn} | terminal |
| B9 | persist_source.rs:187 | named DAG binding withdrawn | peer | (R) `blob_tombstone::binding_state` | Discard | terminal |
| B10 / B11 | persist_source.rs:203-256 / 310 | the chunk must belong to the named DAG (with a legacy fallback) | peer | (R) `dag_contains_chunk`, `chunks_of_manifest`, `blob_head`, `serve_blob_to_peer`, referencing rows | Serve / Discard | `chunk_not_in_named_dag` (edge.rs:7632) |
| B12 | persist_source.rs:471 → mod.rs:620 | persist's gated door (quarantine, NotGranted, disk, evicted, external) | peer | (R) `Engine::serve_blob_to_peer` | Serve / Discard | NotHeld / Evicted are a miss; `PolicyDenied`; `DiskPressure` |
| B13 | persist_source.rs:491 | the bytes must hash to the requested sha | peer | (F) | Discard | terminal |
| B14 | edge.rs:7541 | chunk over the AV-13 ceiling answered "not held" | peer | (L) `max_content_body_bytes` | Discard | `NotHeld` |
| B15 | edge.rs:7497-7505; chunk_waits.rs:192 | duplicate in-flight serve gets no answer | peer | (L) | edge's | silent |
| B16 | meaning.rs:517 / 537 | serve scope = the first referencing row that projects | peer | (R) referencing rows | feeds B2 | read error → B4 |
| B17 | mod.rs:965 `store_admission_with` | no meaning row → no fetch or store | me | (R) | Discard | terminal; `ScopeUndeterminable` |
| B18 | mod.rs:1009-1030 | every listed holder needs sender standing; the first failure refuses the whole pull | holder | (R) B21; (L) holder list (caller-supplied) | Discard | retried (B39) |
| B19 | store_gate.rs:384 axes 1–2 | sender standing; the local node must be in the audience | me / peer | B21 / B22 | Hold / Discard | `SenderNotApprovedForTier`, `NotInAudience`, … |
| B20 | store_gate.rs:427-439, 324 | operator consent per scope (Decline / LocalOnly / Announce); no announce where the tier is invisible | me | (L) `OperatorStoreConsent` (default declines commons); (R) `is_structurally_invisible` | Hold / Offer / Discard | Decline terminal; `OperatorDeclined` |
| B21 / B22 | persist_store_policy.rs:278 / 356 | sender standing and local audience: commons allowlist; community cohort; family = ANY common family / ANY family; self = principal | peer / me | (L) `commons_allowlist`; (R) `list_*_for_member_active`, `admission_identity_for_writer` | input to B19 | Undeterminable on error |
| B23 / B24 | blob_swarm/scope.rs:432 / 445 `BlobScopeRouter::route` | which holders may be asked for scoped content | holder | (L) table `send_address` / `member_status`, `is_scope_native` | Offer / Park / Discard | GroupNotInstalled parks; `ScopeUnroutable` |
| B25 / B26 | mod.rs:1405; pull.rs:1077-1088 | one holder's Withdrawn / Revoked miss ends the whole blob / DAG | peer → me | (K) peer miss string | Discard{gone} | terminal; `GoneFederationWide` |
| B27 | pull.rs:117 `PullSink::offer` | full queue → the row's blob is never fetched until the row is re-offered | me | (L) mpsc capacity | Discard | counter `dropped` |
| B28–B31 | pull.rs:162, 435, 2860-2883, 2537-2563 | wake on own grant; no epoch → never pulled; no meaning; already held | me | (R) | Park / Discard / Hold | `NoEpoch`, `NoMeaning` terminal |
| B32 / B33 | pull.rs:2432-2525 `holders_for` | invisible tier asks only the author's nodes plus the deficit | holder | (R) claim index, contact ladder, `row_deficit` | Offer / Park / Discard | permanent stall terminal |
| B34–B36 | pull.rs:3365-3385, 3409, 3773-3790 | sealed DAG: NotGranted parks; already held stops; chunk keys missing park | me | (R) `open_sealed_manifest_as`, `sealed_dag_readiness`; (L) progress memo | Park / Hold | retryable |
| B37 / B38 | pull.rs:696, 3958 | DAG plan mismatch or caps; LocalOnly plaintext DAG refused | me | (R); (L) caps | Discard | terminal |
| B39 / B40 / B41 | pull.rs:1924 / 1973; key_wake.rs:136-170; pull.rs:1482 | retry until `max_attempts`; at capacity evict; parked DAGs bounded | me | (L) | Park / Discard | terminal by exhaustion |
| B42 / B43 / B44 / B45 | pull.rs:2301 (durability.rs:72), 2312 (durability.rs:335), 2316, 2347-2375 | repair only self/family, only if in persist `content_audience`, not when takedown-withheld; custody claim "here" / "none" | me | (R) `content_audience`, `deficit_over`, `blob_head`, custody fold; (F) `reported_at` | Hold / Offer / Discard | takedown terminal |
| B46 | pull.rs:2160 / 2048 / 1648 / 1702 | which rooms and files are swept (`interval: None` disables repair) | me | (R); (L) | edge's (mixed) | none |
| B47 | files.rs:2119 / 2189 | which file rows the drive sees | me | (R) `list_attestations` under CallerScope; edge's `belongs_to` | listing | none |
| B48–B50 | revocation.rs:228 / 245 / 404, 513 / 550, 588 | register caps (65,536 / 4,096; past the cap a blob is Unknown, so served and kept); a withdraws counts only if persist re-derives its authority; eviction only if an evictor is installed | me / peers | (R) `check_withdraws_admission_as_admitted`; (L) caps, evictor | Serve / Discard / Hold | over cap: never revoked |
| B51–B53 | swarm/scope.rs:551 (943, runtime.rs:1033), 631-656 / 796 / 847, 683-733 | holding claim to a peer: unarmed → announce; federation / self / family need persist recipients; community needs the local table | peer | (L) table, directory wired; (R) `holdings_authority`, `resolve_projection_recipients(FountainContent)` | Offer / Discard | `holding_scope_*`, `peer_not_in_roster` |
| B54 | swarm/scope.rs:987; runtime.rs:781 | accept a self / family claim only from an audience member; other scopes unchecked | peer (inbound) | as B52 | Hold / Discard | none |
| B55 | swarm/runtime.rs:986-1017 | claims go to host `cohort()` as the retired FountainHoldingClaim kind, which receivers drop at decode (messages/mod.rs:262) | peer | (L) | Offer | dropped at the receiver |
| B56 | swarm/runtime.rs:1340 / 1457 / 1490-1630, 1273; swarm_rarity.rs:660 | keep / tier / hard-delete the local copy | me | (L) observed claims and TTL, RTT diversity, FountainPolicy; (R) `audience_nodes` (self/family only) | Hold / Discard | delete is terminal |
| B57–B60 | lxmf_serve.rs:618-680, 709 / 765, 801-952, 470 | mailbox serve / upload only for roster destinations; no cross-destination; stamp and caps; retention delete | peer | (L) PropagationAudience roster snapshot (from the table), stamp cost, caps, clock | Serve / Relay{mailbox} / Discard | `lxmf_*` tokens; `MailboxFull` retryable |
| B61 | onion/policy.rs:110 (runtime.rs:224 / 307) | relay at all | relay | (L) OnionPolicy, DeviceState, hop key | Relay / Discard | `relay_dormant` / `_opted_out` / `_device_policy` |
| B62 | onion/relay.rs:261-304 `accept` | shaped link only, period, replay, hold bound | peer | (L); (K) hop key | Relay / Hold / Discard | replay / period terminal |
| B63–B66 | onion/sender.rs:54; runtime.rs:233 / 246, 257, 328 | answering-relay floor; anonymous tier: no media, no address; exit queue bound | relay / peer | (L) | Relay / Discard | `unavailable_floor`, `anonymous_no_media` |
| B67 | files.rs:842 / 862 `publish_stream` | refuse a file sealed with zero grantees | audience | (R) seal granted / excluded, `family_room::roster` | Discard (write) | terminal; `ReadableByNobody` |
| B68 | group_content/persist_store.rs:239 | claims renew only if the host started the sweeper (expire after 72 h) | peers | (L) | Offer | silent expiry |

## edge.rs and small gates

| # | site | decides | party | reads | arm | refusal |
|---|---|---|---|---|---|---|
| E1–E3 | edge.rs:6107 `enforce_point_to_point_scope` (2950, 3257), 6182 `key_is_own_node`; cohort_scope.rs:164 | restricted-scope envelope to a recipient: SelfOnly needs our own node; Family / Cohort need an exact `policy_blob` scope match | peer | (R) `peer_metadata_for().policy_blob`, `owner_of`, `nodes_stewarded_by`; (L) `cohort_scope_enforcement` (Strict) | Offer / Discard | terminal; `CohortScopeRefusedRecipient` |
| E4 | edge.rs:6062 (3614, 3821) | any restricted scope on a fan-out is refused | all | (F); (L) flag | Discard | terminal |
| E5 / E6 | edge.rs:3674 / 3647 | Mandatory audience = host `PeerDirectory::list_recipients()` | listed peers | (L) host | Offer / Discard | `Config` |
| E7 / E8 | edge.rs:3871 / 3876 / 3898 → 5703 | Federation audience = host `current_stewards()`, filtered by host subscription filter | stewards | (L) host | Offer / Discard | `NoStewards`; silent skip |
| E9 | edge.rs:7028-7105 `dispatch_inbound` | inbound claiming a restricted scope must match the sender's recorded scope | peer | (F); (R) `policy_blob`, E2; (L) flag | Discard | terminal |
| E10 | edge.rs:7129-7172 | low trust score drops inbound | peer | (R) `trust_score`; (L) threshold, enable flag | Discard | retryable |
| E11–E13 | verify.rs:1637 / 1589 / 1643 / 1650-1662 | misrouted, oversized, replay, hybrid signature | peer | (F) / (K); (L) caps, window, policy | Discard | `Misrouted`, `ReplayDetected`, `SignatureMismatch` terminal; `UnknownKey` retryable |
| E14 | edge.rs:8023-8050 | a reply with no matching outbound row is dropped | peer | (L) outbound queue | Discard | terminal |
| E15 | edge.rs:7826-7871 → 10267 | AccordCarrier needs m-of-n | peer | (R / K) `list_accord_holders` | Discard (+ refusal row) | terminal |
| E16 | edge.rs:8067-8116 → 10425 | scoped types need a delegation path to a root; no directory → BYPASS | peer | (R) delegation graph; (L) gate flag, local `delegation_trust_roots`, depth | Discard | `MissingScope` etc. terminal |
| E17 / E18 | edge.rs:6840-6869 → first_contact.rs:1103; 1110 / 175 | a stranger's self-signed key-record row; no directory → not dropped | stranger | (K), (F), (R) `lookup_public_key`; (L) doors wired | Hold / Discard / Serve | `record_not_self_signed`, … |
| E19 | first_contact.rs:250 `FirstContactGate::admit` | per-sender / link / node budgets | stranger | (L) | Discard | `SenderBudgetSpent`, … retryable |
| E20 | first_contact.rs:340 `admit_key` | proof of possession, then the Key door | stranger | (R) `verify_key_registration` | Hold | `ProofOfPossessionFailed` terminal |
| E21 | edge.rs:8310-8370 | answer any OpaqueRequest; hand our key row to an admitted stranger | stranger | (L) handler registry; (R) `key_record_rows` | Serve | none |
| E22–E24 | edge.rs:6879-6923; first_contact.rs:1166 / 1211 | introductions only if solicited; caps 8 keys / 16 attestations | third party | (L) pending, caps; (R) door | Hold / Discard | over cap terminal |
| E25 | edge.rs:6384-6435; replication/mod.rs:299 `routing_source` | unattributed CRPL dropped unless a bootstrap kind or the carve-out takes it | stranger | (K), (F) | Discard / Hold | `DROP_REPLICATION_UNATTRIBUTED` |
| E26 / E27 | first_contact.rs:688 / 765 | owner-binding push: at most 4 rows, by our owner, hybrid-verified | stranger (sibling) | (L) cap; (R) `owner_of`, `verify_row_hybrid_signature` | Hold / Discard | `NotOwnOwner` / `SignatureInvalid` terminal |
| E28 | first_contact.rs:640 `answer_on` / 867 | send our own live owner-binding to an unattributed sibling | stranger | (R) `owner_of`, `retired_ids`, expiry | Serve | retryable |
| E29 | edge.rs:6614 | self-sourced frame | me | (K) | Discard | `RefusedSelf` |
| E30 / E31 | bundle_gate.rs:565 / 224 | Rooted saved only with a verified bundle with standing (gate default Off); bundle store caps | peer | (L) mode, store; (R) `pipeline_standing` | Hold (downgraded) | retryable / `TooLarge` |
| E32 / E33 | invite_gate.rs:148; delivery_mode.rs:105 | stranger invites; best-effort drop. **No production caller for either** | stranger | (L) | Discard / Park | not wired |
| E34 | announce_suppression.rs:49 / 183 | non-Public destinations not announced; an unregistered dest is suppressed | peers | (L) scope map | Discard / Offer (announce) | none |
| E35 | family_gates.rs:162 `gates_for` | per-family gates; unknown family maximally gated | peer | (F) | input | none |
| E36 / E37 | peer_obligation.rs:63 / 89 / 206 / 252 | seat-ness and obligation class (a read timeout means Unresolved, so nothing is shed) | peer | (R) `is_canonical`, withdrawals, `send_set_reaches`; (L) recognised seats, budget | input | none |
| E38 | load_ladder.rs:137 / 145 | tier ≥ 1: no new relay or shaped work for non-obligation peers | peer | (L) tier | edge's, but removes eligibility | retryable |
| E39 / E40 | cohort_addressing.rs:130 (contact.rs:186); scope_addressing.rs:1086 + scope_lifecycle.rs:357 | who enters a group's address table; a removed member stays addressable until the seal deadline | members / ex-member | (L) MLS leaves, seal timer; (R) `nodes_owned_by` | Serve / Discard | `SealedOut` |

## A/V and rooms (`transport/` unless a file is named)

| # | site | decides | party | reads | arm | refusal |
|---|---|---|---|---|---|---|
| V1–V4 | av_call.rs:3886 / 3897 / 3900 / 3911-3918 `admit` | we may join only if we, or our owner, are an MLS leaf, the attendee is us or our owner, and the attendee is an active community member | me | (L) MLS leaves; (R) `nodes_owned_by`, `owner_of`, `is_active_community_member` | Discard | `NotARoomMember` / `ConsentMissing` |
| V5 | av_call.rs:4611-4627 `current_members` | the call member list (feeds every member gate); if the owner read fails, the stale list is kept | members | (L) leaves, stale `shared.members`; (R) `nodes_owned_by` | Serve / Discard | serves stale, log only |
| V6–V8 | av_call.rs:4711 / 4800 / 4891 | on an epoch move, drop legs of the departed and dial the joined | peer | (L) | Offer / Discard | none |
| V9 | av_call.rs:5380 `serve_inbound` | A/V link from a non-member closed | peer | (K); (L) members | Discard | no counter |
| V10 / V29 | reticulum.rs:6877; av_call.rs:7084 → reticulum.rs:8904 | no A/V while onion or shaped-only refuses | all | (L) | Discard | media-refusal token |
| V11 | reticulum.rs:6888-6894 → av_transit_handshake.rs:505 | claim = proof, link sealed | peer | (K); (L) | Discard | terminal |
| V12 / V13 | reticulum.rs:7758 → av_leg_choice.rs:273; `RelayAdmissions::admit` | relay subscriber must be in the group (±1 epoch); transit pair not already in use | peer | (L) table `member_status`, ledger | Relay / Discard | `AV_RELAY_DIALLER_REFUSED`; `TransitPairInUse` |
| V14–V20 | av_chunk_auth.rs:1331 / 1332 / 1335 / 1351 / 1719 / 1769 / 1779 / 1788 | binding: same room, derived stream id, publisher is a member, hybrid signature, not ended, epoch window, no codec change | publisher | (F); (K) directory key; (L) members, `held.ended` (capped), epochs | Discard | mostly terminal; V16 / V17 retryable, not remembered |
| V21–V26 | av_chunk_auth.rs:2041 / 2046 / 2058 / 2072 / 2076 / 2087 / 1926 / 1938; av_call.rs:6175 | chunk: bound, trailer signed, class listed and decodable, not past end, stamp | peer | (K); (F); (L) | Discard | `av_chunk_*` |
| V27 / V28 | av_call.rs:6338 / 6340-6372 | which bindings are relayed onward and to whom | relay → peers | (L) `relay_on`, caps, ALM children | Relay (+ edge's pacing) | none |
| V30 | av_call.rs:6993 | our attendance row write (refusal latched) | me | (R) persist | Hold | `AV_CALL_RECORD_REFUSED` |
| V31 / V38 | av_call/alm.rs:1912-1923 / 2119-2127 | a serve seat relays only its own streams; offers from a seat refused unless it is the publisher | peer | (L) `serve_seats()`, const `CANONICAL_AV_FALLBACK` | Discard | `relay_class_refused:video`, `ALM_OFFER_REFUSED_SERVE_SEAT` |
| V32–V36 | realtime_av_alm/controller/admission.rs:984-1013; av_call/alm.rs:1984 | child admitted only if a member; `max_children` booked under the NotMember token; class video; load / loop / depth | peer | (L) members, ClassPolicy, tier | Relay / Discard; capacity = edge's | `relay_nonmember_fanout` (also the `max_children` case), `load_refuse:*` |
| V37 / V39–V43 | av_call/alm.rs:2114, 1339 / 2129, 1307, 2593 / 2655 / 1288, 1145, 2157 | offers only from members; depth-0 only from the bound publisher; prune non-members; layer caps | peer | (L) members; (F) binding | Discard / Offer | `ALM_OFFER_REFUSED_NOT_PUBLISHER` |
| V44 / V45 | av_spine.rs:854 / 1266 | SUBSCRIBE only for roster members; stranded epoch | peer | (L) | Discard / Park | `NotAMember`, `Stranded` |
| V46 / V47 | realtime_av_alm/transit_gate.rs:201 / 190 | transit hop per persist eligibility (negative cached 30 s); plane paused by mesh config | relay / all | (R) `resolve_transit_eligibility`, relief; (L) cache | Relay / Discard | retryable |
| V48 | realtime_av_mls.rs:1231 | Welcome needs the inviter's ML-DSA signature | inviter | (K) | Discard | terminal |
| V49 | av_keep.rs:421 / 446 | DEK kept; a refusal latches | me | (L) flag, latch; (R) `register_stream_epoch_dek` | Hold | `av_keep_refused` |
| V50 | realtime_av_alm/delivered.rs:473-535 | delivery row withheld: empty window, self-emission, no analyze grant | me (row) | (F); (K); (R) `resolve_scoped_consent` | Hold / Discard | `ConsentNotGranted` etc. |
| V51–V54 | self_room.rs:199-280; family_room.rs:59-100; membership.rs:583-662; chat.rs:1278-1291 | self / family room rosters (key recipients); acceptance widens the roster or needs a cosign; reply / file must be in the same room | own devices / family / joiner / me | (R) `nodes_owned_by`, `active_family_members`, roster door; (L) MLS held | Serve keys / Hold / Discard | `NeedsCosign`; `ChatRefusal::*` |

## A. Sites that read only (R), (K), (F): pure candidates for a route call

- **Replication:** R2, R10, R12 (apart from the self set), R13, R14, R17, R20, R21, R25, R33, R37, R40, R41 (the mapping itself).
- **Transport:** T2, T3 (K half), T4, T5, T18 (row filter), T19 (minus the unused policy arg), T21, T45.
- **Blob:** B9–B13, B17, B21 / B22 (minus the allowlist), B28–B35, B37, B42–B45, B47, B49, B52, B67.
- **Edge:** E2, E3, E11, E13, E15, E17, E20, E23 / E24 (door half), E27, E28, E29, E35, E36 (minus the recognised set).
- **A/V:** V3, V11, V14, V15, V17, V22, V23 (class half), V24, V39, V48, V50, V53, V54.

## B. Local inputs that change WHETHER something may go

These rules are stated nowhere but in edge.

**Replication**
- R1: the 10 s send-set memo, host `consent_subject_key_ids`, and `local_key_id` (missing means the whole plane is dark).
- R3 / R32: the announce and own-set memos keep a stale announce verdict for `OWNER_BINDING_MEMO_TTL`.
- R4 / R6 / R7: host `KindPublishSelector`, `self_provider` and `cohort()` choose whose Key / IdOcc / Route / Revocation / LocationProof rows are offered at all.
- R6: `key_plane_read_budget` leaves subjects unread this round.
- R9: mesh-config relief pauses trace.
- R11: the accord verdict cache; with no gate installed, everything is carried.
- R12 / R18: `self_provider` decides SelfOwn visibility and the Rooted-floor exemption.
- R16: with no `KindPublishSelector`, there are no relayed announces to strangers.
- R16 / R35: the `pull_offers` TTL decides whether the subject-pull carve applies to a fetch.
- R22: receipt memory.
- R23: `recognised_seats` turns on Commons (offer everything).
- R27: `sweep_cursors` (`groups_changed`, `welcome_watch`, `join_backfill`) decides whether roster rows and Welcomes are listed.
- R28: tip start and `history_page_every`.
- R30: the lookup quotas.
- R36: the holdings index can declare a row Duplicate without persist.
- R38: whether an engine is installed.
- R42: the park ring cap.
- R43: refusal backoff and stale-route suppression of the ask.
- R44: `pending_bodies`.
- R45: the serve tier decides body vs hash custody.
- R46: `proactive_publish` and `proactive_sent`.
- R48: courier caps, attempts and the done set.
- R49 / R50: bundle seats, host consent peers and `local_owner` gate which names go to a seat.
- R51: the host peer list decides who gets rounds.
- R52: reply budget shedding.

**Transport**
- T8: binding cache TTL.
- T13–T16: standing comes from seat set, scope table, host contacts and `persisted_standing`; caps close stranger links.
- T20: `TransportBindingEnforcement`.
- T25: SAF eviction.
- T26: operator blackhole.
- T27–T29: shaping flags and refusal memory.
- T34: referral eligibility from local capacity reports.
- T36–T40: address reveal, direct contact and relay eligibility from the scope table, host contacts, onion tier and `DirectAccept`.
- T41: `enable_transport` / `link_limit`.
- T43: onion / shaped-only media.
- T47: `stamp_cost`.
- T7: pin state.

**Blob**
- B5 / B7 / B24 / B51: whether a scope table is installed.
- B6: the library `chunk_scope` returns None.
- B23 / B53: community membership from the local table.
- B57 / B59: the LXMF roster snapshot.
- B8 / B48: the register cap.
- B50: evictor presence.
- B14: body ceiling.
- B27, B39, B40: queue, retry and park caps.
- B20: `OperatorStoreConsent`.
- B21: commons allowlist.
- B56: observed-claim thresholds delete local copies.
- B46: repair interval.
- B55: host `cohort()`.
- B60: retention clock.
- B61–B66: onion state.
- B68: sweeper started.
- B18: caller-supplied holder list.

**Edge**
- E1 / E4 / E9: `cohort_scope_enforcement`.
- E5 / E7 / E8: host recipient, steward and filter traits.
- E10: trust threshold.
- E16: delegation gate flag, local trust roots, and no directory meaning bypass.
- E14: outbound queue.
- E18: no directory means fail-open.
- E19 / E23 / E24 / E26: budgets and caps.
- E22: pending request.
- E30: `BundleSaveGateMode` and the bundle store.
- E34: registered scope map.
- E37: read budget and timeout meaning Unresolved.
- E38: service tier.
- E39 / E40: MLS leaves and the seal timer.

**A/V**
- V5: stale member list on a read error.
- V10 / V29: onion and shaped-only.
- V31 / V38: `serve_seats()` plus `CANONICAL_AV_FALLBACK`.
- V34: `ClassPolicy.video`.
- V33: `max_children` reported as non-membership.
- V12: table epochs ±1.
- V18–V20: in-memory ended set and epoch window (a restart can re-admit an ended stream).
- V46: 30 s negative cache.
- V49: keep flag and latch.
- V27: `relay_on`.

## C. Edge re-derives what persist already answers, and adds its own condition

**Advertise and fetch of an Attestation.** Persist `may_receive` (R17) is bracketed by edge's own conditions:
- Before it: R12 (SelfOwn projection plus the self set), R9 (pause), R10 (quarantine), R11 (accord relay), R1 / R15 (the send-set reach: a 10 s-memo union of consent, owner-bound and self-collective), R16 (first-contact shape narrowing).
- After it: R18 (the Rooted floor, with three carve-outs), R19 (serve capability AND trust-root walk), R20 (producer's recipient capability), R21 (per-recipient trace consent).
- Advertise only: R24 narrows further (`may_receive` Yes{Origin, RefersTo, Cohort} plus edge shape list).

**Carve-outs and mismatches:**
- R13 is a bypass rather than an extra condition: a first party is served even when `may_receive` says No, except for key_grant sets.
- R34 / R29: a subject pull skips `may_receive` entirely, except for key grants.
- R39: persist's KeyGrant NotInAudience is forced Transient.
- R30 uses `trusted_roots_of` without `trust_root_valid`, unlike R18.

**Other slices:**
- B22 / B21: family audience means ANY family, weaker than `content_audience`.
- B42: narrows `content_audience` to self/family.
- B53: replaces `resolve_projection_recipients` with the local table for community.
- B56: uses `audience_nodes` only for self/family Full.
- B16: first projecting row wins.
- B12 + B10 / B11 / B13: `serve_blob_to_peer` plus DAG membership plus hash.
- E1 / E9: a `policy_blob` exact match instead of `may_receive`.
- E36: `is_canonical` OR the host set.
- V1 + V4, V16 / V32, V51: `nodes_owned_by` over MLS leaves instead of `may_receive`.
- V46: `resolve_transit_eligibility` AND a local key AND the TTL cache.
- V50: `resolve_scoped_consent` AND self-emission AND window checks.
- T14 / T19: Rooted adds all-PQ.
- T36 / T40 / T42: the scope table, not persist membership.
- T34: peers map AND `node_announced`.

## D. Refusals that are terminal (not retryable), and why

**Replication**
- R12: structural; the row is never advertisable by this holder.
- R33: the G2 carve.
- R37: retired kind.
- R41: edge sets Terminal for:
  - `RosterAuthorityUnauthorized` (except not-established and consensus-insufficient);
  - `CohortStandingRefused` (`third_party_row`);
  - non-retryable `MembershipAcceptanceRefused`;
  - everything in `typed_terminal_verdict` (576): licensure, nonce reuse, purge, malformed / retired / dissolved, non-retryable dimension, unregistered type, terminal key-grant, `AssertedAtStale`, non-pending self-roster, cosign `InvalidArgument`.
- R43: even "terminal" is a 30 min–6 h re-ask schedule, never permanent; transient becomes terminal after 3 cap hits.
- R48: courier give-up until restart.

**Transport:** T1, T2, T4, T7, T10, T12 / T15 (link torn down), T18 (`OffIdentityPlane` / `NotOurs`), T19 (bad self-signature), T23, T25 (silent SAF eviction), T35, T48, T47 (`StampRejected`).

**Blob**
- B25 / B26: one peer's miss string, the trust-one-peer terminal.
- B29, B30 (NoMeaning), B37, B38, B20 (Decline), B33, B44, B45, B56 (delete), B60, B62, B67.
- Terminal by exhaustion: B27, B39, B40, B66.

**Edge:** E1 / E4, E6, E11 / E12, E13 (mismatch / strict), E14, E15, E16 (`MissingScope` / `RetractedAtRoot` / `BeyondDepthCap` / `NoTrustRoots`), E17, E20, E22–E24, E26, E27, E29, E31, E40.

**A/V**
- Terminal: V3, V11, V14, V15, V18–V20, V22–V24, V48, V49 (latch), V54, V7.
- V16 / V17 are retryable but deliberately not remembered.

## E. Duplicated decisions: the same question at several sites with different code

- **Rooted / common root:** bridge `rooted_with` (10208: owners plus `trust_root_valid`), bridge `shares_a_trust_root_with` (10287: raw keys, no validity), transport T14 / T19 (chain plus all-PQ), and E30 bundle-gated Rooted.
- **Route rows:**
  - R3 (fetch: #682 announce gate), R4 (advertise: publish-set subjects only), R5 (advertise relayable third-party routes with no #682 check), T18 (serves our own route to any dialler), T34 (serves third parties' routes, needs `node_announced`).
  - The R5 / T34 relayable filters (`relayable_signed_route` vs `referable_route`) are separate code.
- **First party:**
  - `attestation_is_first_party_to` (11270), used bare by R21;
  - `fetch_is_first_party` (11287), which adds `may_receive` for key grants;
  - `pull_ref_is_serveable` (7726), evaluated against the subject.
- **Advertise vs fetch gate order:**
  - advertise: R12, R22, R9, early reach, R10, R11, R19, R20, audience, R21, R24;
  - fetch: R3, R9, R10, R11, R12 / first party, audience, R19, R20, R21.
  - A row several gates refuse is booked under a different first reason on each path.
- **Cohort-delivered:** bridge.rs:10905 (self | family | community | affiliations) vs durability.rs:72 (self | family).
- **"Is X my own node":**
  - E2 (`nodes_stewarded_by`);
  - E37 own devices;
  - bridge `send_set_for(SELF)` (R1);
  - `owner_of` + `nodes_owned_by` in R3 / V1.
- **Membership / audience of a group:**
  - persist `may_receive_group_plane` (R14);
  - ScopeAddressTable (B23, B53, B57, T36, T40, V12 with ±1 epoch);
  - `resolve_projection_recipients` (B52);
  - edge roster walk (B21 / B22);
  - MLS leaves plus owner (V1–V5, V16, V32, E39);
  - `AvSpine::is_member` (V44);
  - `policy_blob` scope (E1 / E9).
- **Consent:** R1 send set (`consent_peers_by_principals`), R21 per-recipient trace grants, R16 `consent_grant_names`, R26 required grants, R20 recipient capability, V50 `resolve_scoped_consent`, B20 operator store consent.
- **Withdrawn / revoked blob:** B8 / B48 register, B9 / B12 persist, B25 / B26 peer miss string.
- **Seat-ness:** E36 `holds_active_seat` (used by R23), transport `shapers.is_seat` (T14), `serve_seats()` (V31 / V38), bridge `bundle_seats` (R49).
- **Stranger first contact:** E17 + E19, E26 / E27, E32 (unwired), T6 / T7 (transport), R16 (replication first-contact reach). Five doors, each with its own budget or shape.
- **Media allowed:** T43 / V10 `media_refusal` vs V29 `media_refused_now`. V47 mesh pause is read on the runtime path only, not by av_call.
- **Unknown scope:** B4 / B5, B24, B51, each behind the same table-installed switch in separate code.
- **NotMember token:** used for both real non-membership (V32) and `max_children` overflow (V33).

---

## Triage of the candidate gaps (lead session, 2026-11-29, each read in the source at v45.3.1)

| Candidate | Read at | Verdict | Class |
|---|---|---|---|
| E16 delegation gate bypassed with no directory | `edge.rs:8060-8118` | Deliberate and documented: the gate is opt-in, default off, and "substrate not wired" bypasses. Not a new gap | Staged state |
| B5 no scope table means every blob is served | `blob_swarm/scope.rs:845-865` | Deliberate and documented ("production rides it"), warns once, pinned by a test | Staged state |
| R5 / T18 / T34 route rows offered outside the announce gate | `replication/bridge.rs:8905-8970` | Deliberate: CC 5.3.4 / 3.3.6.2 says a held signed route is relayed, or two nodes that only hear announces can never seal. The fetch gate still withholds an unannounced node's row. What is offered to a stranger is the row's reference, not the row. The real defect is a mismatch: such a row is advertised and then refused on fetch, which costs asks and books refusals | Inefficiency; no disclosure of the route found. The transport sites T18 and T34 were not re-read |
| B48 past the register cap a withdrawn blob is still served | `blob_swarm/revocation.rs:40-47, 89-92, 228-262`; `persist_source.rs:409-428` | Confirmed, and documented as intended: at 65,536 tracked blobs the register stops indexing, the blob reads `Unknown`, and `Unknown` is served ("fail-closed toward retention"), with a WARN. So on a node past the cap a withdrawal that the register could not index does not stop serving from this path | A stated residual on a consent rule (CC 2.3). To put to the Constitution: is "serve" the right direction at the cap |
| B25 / B26 one holder's "Withdrawn" ends the pull everywhere | `blob_swarm/pull.rs:1074-1088`; `blob_swarm/mod.rs:1396-1407`; rationale at `persist_source.rs:409-417` | Confirmed. The puller matches the words "Withdrawn" or "Revoked" in one holder's miss reason, ends the pull with no retry, and asks no other holder. The reason is the peer's unauthenticated word; no withdrawal row is required as proof | **A real availability weakness:** one holder that lies (or is wrong) denies the blob to the puller. Not a disclosure. Fix: a denial needs proof (the withdrawal row, checked locally) or it is that holder's miss and the next holder is asked |
| V5 a call keeps a stale member list if the owner read fails | `transport/av_call.rs:4607-4628` | Confirmed and documented in the function's comment. A removed member stays in the list while reads fail; an added member is not yet in it. The room's key roll still cuts a removed member off from content. Logged at WARN only, no counter, no bound on how long | A stated residual. Wants a counter and a bound |

Not re-read: E18, R11, T18, T34. None of the six read is a disclosure of content to a party
outside its audience.
