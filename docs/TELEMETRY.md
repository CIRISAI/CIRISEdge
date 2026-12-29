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
| `mesh_advertise_commons_unnamed` | `src/mesh/replicate.rs` | Count (by amount): feed rows placed for everyone, off the key plane, that name none of this peer's required identities were advertised to it. The required-set rule narrows the key plane only; this sizes what narrowing the other families would cut. |
| `mesh_advertise_ids_class0` | `src/mesh/replicate.rs` | Count (by amount): ids advertised to this peer that are class 0, in any phase. |
| `mesh_advertise_ids_first_sync` | `src/mesh/replicate.rs` | Count (by amount): ids advertised to this peer before the first repeating pass: the first sync. |
| `mesh_advertise_ids_live` | `src/mesh/replicate.rs` | Count (by amount): ids advertised to this peer after the first pass, outside any pass: new rows as they arrive, and what a new link repeats. |
| `mesh_advertise_not_required` | `src/mesh/replicate.rs` | Count (by amount): key-plane feed rows placed for everyone (key records, occurrences, owner bindings) that this peer does not require were not advertised to it: not asked about, not withheld, no `Have` (CC 5.2; a peer that is not a serve seat is offered only what it requires, and a seat is offered everything). |
| `mesh_advertise_proof_full` | `src/mesh/replicate.rs` | Count: a signer was not added to a peer's required set because the session's proof set is full; the peer asks for that person's rows itself (PERSON_ROWS). |
| `mesh_advertise_proof_ids` | `src/mesh/replicate.rs` | Count (by amount): signer-proof rows (a signer's key records, occurrences, owner bindings) put into this peer's `Have`s. |
| `mesh_advertise_proof_signer` | `src/mesh/replicate.rs` | Count: a signer of a row advertised to this peer joined the identities it requires, and the store's key-plane rows about that signer were read to be offered (signer proofs). |
| `mesh_have_not_required` | `src/mesh/required.rs` | Count (by amount): ids in a `Have` naming rows this node already did not take on the link; they were not wanted again. |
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
| `mesh_node_suspend_closes_cut` | `src/mesh/pressure.rs` | Count: `suspend` reached its deadline with link closes still running (they run all at once); they were cut and the transport stop closes those links. |
| `mesh_node_suspend_stop_late` | `src/mesh/pressure.rs` | Count: the transport stop of a `suspend` ran past the deadline; `suspend` returned on time, not quiescent, and the stop finished on its own task, which the next `resume` waits for. |
| `mesh_owner_rows_put_back` | `src/mesh/owner_rows.rs` | Count: the owner rows a dialler sent of itself were put back, the limit on strangers' rows being reached. The dialler is told, and sends them again on its next link. |
| `mesh_peer_apply_put_back` | `src/mesh/peer.rs` | Count: a row of a hello, or an accord row, was put back by the limit on strangers' rows. It did not reach the store. |
| `mesh_reach_grew` | `src/mesh/required.rs` | Count (by amount): identities joined a link's required set on a later reading (a fresh owner binding, a new device); the rows about each are offered. |
| `mesh_reach_kept_applied` | `src/mesh/required.rs` | Count: a row not taken earlier was applied from its kept bytes (bounded) because a row received later named its identity: a proof that crossed before the row it proves does not cross twice. |
| `mesh_reach_proof_unavailable` | `src/mesh/required.rs` | Count: reading the rows held about a signer (`person_rows`) failed; the feed walk still advertises what the peer requires. |
| `mesh_reach_read` | `src/mesh/required.rs` | Count: a link's required set was read: at the start of the session, then while the store changes, 30 s after a row from the peer or a reading that found something new, backing off to 15 minutes. |
| `mesh_reach_reoffered` | `src/mesh/required.rs` | Count (by amount): rows not taken earlier were wanted again because a row received later named one of their identities (its signer). |
| `mesh_reach_seat_link` | `src/mesh/required.rs` | Count: the peer of a link is a serve seat of the bundle in force: it is advertised everything its audience allows. |
| `mesh_reach_signers_full` | `src/mesh/required.rs` | Count: a signer was not added to what this node takes from the link, the set being full. |
| `mesh_reach_unavailable` | `src/mesh/required.rs` | Count: the store could not name its serve seats; the link keeps the whole diff both ways and the reading is tried again. |
| `mesh_readvertise_cycle_passes` | `src/mesh/replicate.rs` | Count (by amount): how many passes the last full cycle over the old range took. Fires each time every class's slice has wrapped; a gauge in effect. |
| `mesh_readvertise_ids` | `src/mesh/replicate.rs` | Count (by amount): the ids a repeating re-advertisement pass sent in `Have` frames, added as they go out. |
| `mesh_readvertise_ids_slice` | `src/mesh/replicate.rs` | Count (by amount): ids a repeating pass sent from its slice of the old range (classes 1 and 2). |
| `mesh_readvertise_ids_young` | `src/mesh/replicate.rs` | Count (by amount): ids a repeating pass sent from the YOUNG range: class 0 in full, and rows added since the previous pass began. |
| `mesh_readvertise_pass` | `src/mesh/replicate.rs` | Count: one repeating re-advertisement pass began. Each pass re-reads the feed from its start, so this makes the cost visible. |
| `mesh_row_admitted` | `src/mesh/replicate.rs` | Count: the store admitted a received row. |
| `mesh_row_duplicate` | `src/mesh/replicate.rs` | Count: a `Row` with the same id and the same bytes as one being applied, or a late second copy of a row this session already took (the peer served two Wants for it). Not a fault and not unsolicited. |
| `mesh_row_header_variant` | `src/mesh/replicate.rs` | Count: a `Row` with the same id and different bytes; both go to the store. |
| `mesh_row_held` | `src/mesh/replicate.rs` | Count: the store kept a received row held. Not a refusal. |
| `mesh_row_not_required` | `src/mesh/replicate.rs` | Count: a wanted key-plane row placed for everyone that this node (not a seat) neither requires nor asked for was not applied: no verify, no write. Its id is remembered and not wanted again on the link. |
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
| `mesh_stranger_hello_unstored` | `src/mesh/strangers.rs` | Count: a link was brought up with a hello that was checked and kept with the link, not stored. |
| `mesh_stranger_rows_file_failed` | `src/mesh/strangers.rs` | Count: the file that keeps the limit's count over a restart could not be read or written. |
| `mesh_stranger_rows_full` | `src/mesh/strangers.rs` | Count: a stranger's row was put back because the limit on strangers' rows is reached. Not a refusal: the peer offers it again. Rising all day on a node in normal use, the limit is set too low. |
| `mesh_stranger_rows_link_gone` | `src/mesh/strangers.rs` | Count: a stranger's row came to the limit on strangers' rows after its link was gone, for example a duplicate link closed while its first rows were still on their way to the store. It is put back and the peer offers it again on the link that is left. It says nothing about the limit. |
| `mesh_stranger_rows_over` | `src/mesh/strangers.rs` | Count: a stranger's row was taken although the limit on strangers' rows is reached: it takes something out of what this node holds, or a trusted key names it. It fills the limit further. |

The full set of tokens the library books (link bring-up, the request door, the mailbox, calls,
the blob plane, shaping) is larger; each is a `TOKEN_*` constant or a literal beside the code
that books it.
