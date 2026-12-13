# Edge 47.0.0: replication counters for operators

The per-link and per-peer counter tokens of replication and the accord set, read from the code
at `ae8f53ac`. Every token here is a name the code books; nothing is added for this page.

## Where to read them

- `MeshHandle::metrics_snapshot()` returns every count keyed by `(token, scope)`.
  `MeshHandle::metrics_totals()` sums each token over its scopes, and
  `MeshHandle::refusal_totals()` gives the refusals alone. `MeshHandle::events()` streams one
  event per refusal.
- **Scope.** The `mesh_accord_*` counters are booked under the link that carried the set
  (`Scope::Link`). The other replication counters of an attributed link are booked under its
  peer (`Scope::Peer`). The `mesh_node_repl_*` counters are booked under the link. A closed
  link's entries fold into the node scope 60 s after it closes (`CLOSED_LINK_GRACE_MS`), and the node
  totals keep every count
  (`src/mesh/node.rs`, `src/mesh/metrics.rs`).
- **"Count (by amount)"** adds a quantity (ids, statements or bytes) in one step; the others add
  one per event.
- A scope is a local link handle or a peer's identity reference. No counter holds an address,
  a row's contents or key material.

## The tokens

| Token | Defined in | What it counts |
|---|---|---|
| `mesh_accord_already_held` | `src/mesh/replicate.rs` | Count (by amount): accord statements the store already held, found by a check that verifies no signature (`id_of`, then `has`). They never reach the store's door and are not charged to the accord budget. |
| `mesh_accord_budget_bytes` | `src/mesh/replicate.rs` | Count: an accord frame from an unattributed link dropped because the node-wide budget for buffered accord bytes was spent. |
| `mesh_accord_budget_statements` | `src/mesh/replicate.rs` | Count (by amount): accord statements from an unattributed link dropped because the node-wide accord budget for the window was spent. |
| `mesh_accord_cited_other` | `src/mesh/accord.rs` | Count (by amount): rows a bundle cites that belong to another node. |
| `mesh_accord_intake_backlog` | `src/mesh/node.rs` | A refusal: an accord item from a link was dropped because the node's accord intake queue was full. |
| `mesh_accord_intake_orphan` | `src/mesh/replicate.rs` | Count: a held-check answer arrived for an intake the session no longer holds (its window was cleared first). |
| `mesh_accord_lacks` | `src/mesh/accord.rs` | Count (by amount): rows a bundle cites that the node does not hold. |
| `mesh_accord_object_applied` | `src/mesh/replicate.rs` | Count: the store admitted an accord object (or already held it). |
| `mesh_accord_object_dropped` | `src/mesh/replicate.rs` | Count: an accord object still answered a wait at the end of the window and was dropped. |
| `mesh_accord_object_orphan_answer` | `src/mesh/replicate.rs` | Count: the store answered for an accord object the session no longer holds (the window was cleared first). |
| `mesh_accord_object_outside_window` | `src/mesh/replicate.rs` | Count: an `Object` frame outside the first-frames window was dropped. |
| `mesh_accord_object_over_bound` | `src/mesh/replicate.rs` | Count: an accord object past the window's bounds was dropped. |
| `mesh_accord_object_received` | `src/mesh/replicate.rs` | Count: an accord `Object` frame arrived in the first-frames window and was handed to the store's `apply_object`. |
| `mesh_accord_object_refused` | `src/mesh/replicate.rs` | Count: the store refused an accord object for good. |
| `mesh_accord_object_sent` | `src/mesh/driver.rs` | Count: accord `Object` frames handed to a link as its first frames. |
| `mesh_accord_object_too_large` | `src/mesh/accord.rs` | Count: an object (a bundle) was too large for one frame and was not sent. A store fault: an object is never split. |
| `mesh_accord_row_applied` | `src/mesh/replicate.rs` | Count: the store kept an accord `Row` (admitted, already held or held). |
| `mesh_accord_row_not_kept` | `src/mesh/replicate.rs` | Count: the store did not keep an accord `Row` (waiting or refused); normal replication carries it later if it can. |
| `mesh_accord_row_over_bound` | `src/mesh/replicate.rs` | Count: an accord `Row` arrived past the accord bounds and was dropped. |
| `mesh_accord_row_received` | `src/mesh/replicate.rs` | Count: an accord `Row` arrived in the first frames, before the peer's first `Have`, and was handed to the store's door. |
| `mesh_accord_row_sent` | `src/mesh/driver.rs` | Count: accord `Row` frames handed to a link as its first frames. |
| `mesh_accord_store_empty` | `src/mesh/accord.rs` | Count (by amount): empty statements the store gave; never sent. |
| `mesh_accord_store_over_bound` | `src/mesh/accord.rs` | Count (by amount): items the store gave beyond the bounds it was handed. A store fault: edge cut the tail of the store's order. |
| `mesh_accord_truncated` | `src/mesh/accord.rs` | Count (by amount): items the STORE left out to meet the bounds, as it said. |
| `mesh_accord_unavailable` | `src/mesh/accord.rs` | Count: the store has no accord read; nothing was sent. |
| `mesh_accord_waiting_dropped` | `src/mesh/node.rs` | Count (by amount): accord statements still waiting after the last retry pass, dropped. |
| `mesh_accord_window_opened` | `src/mesh/replicate.rs` | Count: an accord window was opened: one per link, by `LinkUp`. A new link reopens it with fresh counts, so the bound on windows is link admission's rate, not the session's. |
| `mesh_advertise_ids_class0` | `src/mesh/replicate.rs` | Count (by amount): ids advertised to this peer that are class 0, in any phase. |
| `mesh_advertise_ids_first_sync` | `src/mesh/replicate.rs` | Count (by amount): ids advertised to this peer before the first repeating pass: the first sync. |
| `mesh_advertise_ids_live` | `src/mesh/replicate.rs` | Count (by amount): ids advertised to this peer after the first pass, outside any pass: new rows as they arrive, and what a new link repeats. |
| `mesh_node_repl_backlog` | `src/mesh/node.rs` | Count: a frame for replication was dropped because its task is behind. |
| `mesh_node_repl_closed` | `src/mesh/node.rs` | Count: a replication frame arrived for a task that had already closed. |
| `mesh_node_repl_ended` | `src/mesh/node.rs` | Count: a replication task ended. |
| `mesh_node_repl_fed_have` | `src/mesh/node.rs` | Count: a `Have` frame handed to the link's replication task. |
| `mesh_node_repl_fed_miss` | `src/mesh/node.rs` | Count: a `Miss` frame handed to the link's replication task. |
| `mesh_node_repl_fed_object` | `src/mesh/node.rs` | Count: an `Object` frame handed to the link's replication task. |
| `mesh_node_repl_fed_row` | `src/mesh/node.rs` | Count: a `Row` frame handed to the link's replication task. |
| `mesh_node_repl_fed_want` | `src/mesh/node.rs` | Count: a `Want` frame handed to the link's replication task. |
| `mesh_node_repl_kept_evicted` | `src/mesh/kept.rs` | Count: a kept replication session was dropped because the lane's kept map was full (the least recently kept goes first). The peer's next session starts from the feed's start. |
| `mesh_node_repl_kept_expired` | `src/mesh/kept.rs` | Count: a kept replication session was dropped because it had been kept longer than the idle bound. |
| `mesh_node_repl_skipped` | `src/mesh/node.rs` | Count: a link was attributed and the dial policy ordered it closed, so no replication session was started on it. |
| `mesh_node_repl_started` | `src/mesh/node.rs` | Count: a replication task started on an attributed link. |
| `mesh_node_repl_unattributed` | `src/mesh/node.rs` | Count: a replication frame arrived on a link that is not attributed. |
| `mesh_readvertise_cycle_passes` | `src/mesh/replicate.rs` | Count (by amount): how many passes the last full cycle over the old range took. Fires each time every class's slice has wrapped; a gauge in effect. |
| `mesh_readvertise_ids` | `src/mesh/replicate.rs` | Count (by amount): the ids a repeating re-advertisement pass sent in `Have` frames, added as they go out. |
| `mesh_readvertise_ids_slice` | `src/mesh/replicate.rs` | Count (by amount): ids a repeating pass sent from its slice of the old range (classes 1 and 2). |
| `mesh_readvertise_ids_young` | `src/mesh/replicate.rs` | Count (by amount): ids a repeating pass sent from the YOUNG range: class 0 in full, and rows added since the previous pass began. |
| `mesh_readvertise_pass` | `src/mesh/replicate.rs` | Count: one repeating re-advertisement pass began. Each pass re-reads the feed from its start, so this makes the cost visible. |
| `mesh_relief_candidates_unavailable` | `src/mesh/node/relief.rs` | Count: the store could not list its announced nodes (`relay_candidates` answered an error, `Unavailable` until persist 62.12.0). Only the roster's serve seats are named until the next refresh, 60 s on. Node scope. |
| `mesh_relief_pull_shed` | `src/mesh/replicate.rs` | Count: a class 2 want answered with a `Miss` because the relief lever's lease holds (`MeshHandle::pull_shed_pulls`) and a referral can name a node; the referral follows the batch's misses. Classes 0 and 1 are never shed, and with no node to name the pull is served. |
| `mesh_relief_referral_empty` | `src/mesh/node/relief.rs` | Count: a refusal that may refer found no eligible node with a usable route and the rows the asker may have, so it went bare. Node scope. |
| `mesh_relief_referral_malformed` | `src/mesh/node/relief.rs` | Count: a `Busy` payload or a `CSHR` from this peer that does not decode as a referral; it was dropped and the link stays up. |
| `mesh_relief_referral_received` | `src/mesh/node/relief.rs` | Count: a `CSRI` referral from this peer was kept (the last per peer, at most 256 peers). |
| `mesh_relief_referral_repeat_held` | `src/mesh/node/relief.rs` | Count: an asker already referred inside the last 600 s got a bare refusal (one referral per asker per window). Node scope. |
| `mesh_relief_referral_rows_offered` | `src/mesh/node/relief.rs` | Count (by amount): ids a received referral named that this node lacks, offered to the referring peer's replication session to be wanted. |
| `mesh_relief_referred` | `src/mesh/node/relief.rs` | Count: a refusal (request-plane `Busy`, a shed pull, or a shaping `off`) sent to this peer carried a referral naming one to three nodes. |
| `mesh_relief_shed_unreferred` | `src/mesh/node/relief.rs` | Count: a pull the relief lever shed found no node to name at the store (no usable route, or no row the asker may have); that asker is served for the next 600 s. |
| `mesh_relief_slot_report` | `src/mesh/node/relief.rs` | Count: a peer's free-slot report (its relay offer) was kept in the referrer's table, memory only, with no store write (a report older than 600 s makes no node eligible). Node scope. |
| `mesh_relief_slot_report_anonymous` | `src/mesh/node/relief.rs` | Count: a relay offer (slot report) from an identity the store lists as anonymous was refused (CC 5.4.6). Node scope. |
| `mesh_relief_slot_stale` | `src/mesh/node/relief.rs` | Count (by amount): reports older than 600 s pruned from the referrer's table on the 60 s tick. Node scope. |
| `mesh_relief_slot_table_full` | `src/mesh/node/relief.rs` | Count: a new peer's report was not kept because the slot table (4,096 peers, memory only) is full of fresh reports. A newcomer takes only a stale report's place. Node scope. |
| `mesh_relief_supply_short` | `src/mesh/node/relief.rs` | Count: a referral was built while under a third of the eligible slots were on homes or servers (the informative supply rule; `MeshHandle::relief_supply_milli` reads the share). Nothing is refused for it. Node scope. |
| `mesh_revocation_check` | `src/mesh/node/relief.rs` | Count: a revocation check ran (every 15 min by default, `MeshConfig::relief.revocation_check_interval_ms`; 0 turns it off). Node scope. |
| `mesh_revocation_check_no_source` | `src/mesh/node/relief.rs` | Count: a revocation check found no attributed source to ask. Node scope. |
| `mesh_revocation_check_one_source` | `src/mesh/node/relief.rs` | Count: a revocation check could ask only one source, not the two the rule wants (a reachable serve seat and a peer). Node scope. |
| `mesh_revocation_ids_malformed` | `src/mesh/node/relief.rs` | Count: a revocation-ids request or answer that does not decode (`CRVQ`/`CRVA`); the request is refused, the answer dropped. |
| `mesh_revocation_ids_offered` | `src/mesh/node/relief.rs` | Count (by amount): revocation ids a source listed that this node lacks, offered to that source's replication session to be wanted. |
| `mesh_revocation_ids_served` | `src/mesh/node/relief.rs` | Count: a page of revocation ids served to a checking peer. Node scope. |
| `mesh_revocation_source_refused` | `src/mesh/node/relief.rs` | Count: this source refused the revocation-ids request (an old peer with no handler); the check goes on with its other source. |
| `mesh_revocation_source_unanswered` | `src/mesh/node/relief.rs` | Count: this source answered the revocation-ids request `Busy` or not at all within 30 s. |
| `mesh_row_admitted` | `src/mesh/replicate.rs` | Count: the store admitted a received row. |
| `mesh_row_duplicate` | `src/mesh/replicate.rs` | Count: a `Row` with the same id and the same bytes as one being applied, or a late second copy of a row this session already took (the peer served two Wants for it). Not a fault and not unsolicited. |
| `mesh_row_header_variant` | `src/mesh/replicate.rs` | Count: a `Row` with the same id and different bytes; both go to the store. |
| `mesh_row_held` | `src/mesh/replicate.rs` | Count: the store kept a received row held. Not a refusal. |
| `mesh_row_received` | `src/mesh/replicate.rs` | Count: a wanted row received from this peer. |
| `mesh_row_received_bytes` | `src/mesh/replicate.rs` | Count (by amount): body bytes of the wanted rows received from this peer. |
| `mesh_row_refused` | `src/mesh/replicate.rs` | Count: the store refused a received row for good. |
| `mesh_row_retry` | `src/mesh/replicate.rs` | Count: a retryable refusal; the row will be wanted again. |
| `mesh_row_served` | `src/mesh/replicate.rs` | Count: a row served to this peer. |
| `mesh_row_served_bytes` | `src/mesh/replicate.rs` | Count (by amount): body bytes of the rows served to this peer. |
| `mesh_row_slow` | `src/mesh/replicate.rs` | Count: a statement reached `max_retries` attempts. It keeps being tried at the capped backoff; this fires once, where the backoff stops doubling. |
| `mesh_row_unsolicited` | `src/mesh/replicate.rs` | Count: a `Row` arrived that this session had not wanted. |
| `mesh_row_wait_kept` | `src/mesh/replicate.rs` | Count: a statement the store answered `Waiting` for turned out to be held (the new door keeps it and admits it by itself), so it was not wanted again. |
| `mesh_row_waiting` | `src/mesh/replicate.rs` | Count: the store kept nothing and is waiting for something it does not hold. The statement is owed and is wanted again. Not a refusal. |
| `mesh_shape_referral_bare` | `src/mesh/node.rs` | Count: a shaping refusal on a link that closes at once (shaped-only) went without a referral: no shaped dialler decodes `CSHR` yet, and the link is gone before a `CSRI` could follow. |
| `mesh_shape_referral_received` | `src/mesh/node/relief.rs` | Count: a `CSHR` (a referral inline, before a shaping refusal) from this peer was decoded and kept. This release receives `CSHR` and sends none. |
| `mesh_shape_referral_unshaped` | `src/mesh/peer.rs` | Count: a `CSHR` arrived on a node with shaping off; it was dropped and the link stays up. Booked under the link, or its peer once attributed. |

The `mesh_relief_*`, `mesh_revocation_*` and `mesh_shape_referral_bare` rows are seat relief
(`docs/design/SEAT_RELIEF_REFERRALS.md`). The full set of tokens the library books (link
bring-up, the request door, the mailbox, calls, the blob plane, shaping) is larger; each is a `TOKEN_*` constant or a literal beside the code
that books it.
