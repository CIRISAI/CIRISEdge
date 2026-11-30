//! Per-link replication counters, as the runtime hands them to the table.
//!
//! RUNTIME HOOKUP
//!
//! The session and the driver already count by token, once per event, through
//! `Counters` (driver.rs). Bytes are counted by amount, so the sink must take an
//! amount. Everything the runtime must do:
//!
//! 1. **metrics.rs / `Recorder`.** Add `Recorder::count_by(&self, token: &'static str,
//!    scope: Scope, n: u64)`: the body of `count` with `n` added in one step (the
//!    refusal stream still gets one event per refusal token).
//! 2. **node.rs `start_replication`.** Replace
//!    `Counters::forwarding(Arc::new(move |token| { host.add(token); rec.count(token, scope.clone()); }))`
//!    with
//!    `Counters::forwarding_by(Arc::new(move |token, n| { host.add_by(token, n); rec.count_by(token, scope.clone(), n); }))`.
//!    `forwarding` still compiles (it loops one call per unit) but would make a
//!    bytes count 64,000 calls.
//! 3. **Scope.** `start_replication` runs on attributed links and passes
//!    `Scope::Peer(peer)`. For the accord-only session of an unattributed link
//!    (not started today) pass `Scope::Link(link)`. Never an address or key id.
//! 4. **Node totals.** `host_counters` (the `Counters` the host reads) is fed by the
//!    same sink and is never evicted: it IS the node-scope twin, and a closed
//!    link's counts stay in it forever. The table's closed-link entries fold into
//!    the node scope after `FOLD_AFTER_MS`. So the node total survives both.
//! 5. **Accord sent.** Where the runtime sends the first frames, call
//!    `driver::accord_frames_to_send_first(store, &counters)` with the SAME link
//!    `Counters` so `mesh_accord_row_sent` / `mesh_accord_object_sent` carry the
//!    link.
//!
//! # Tokens, per link
//!
//! Already existed (replicate.rs, driver.rs):
//! `mesh_readvertise_pass`, `mesh_readvertise_cycle_passes`, `mesh_readvertise_ids`,
//! `mesh_readvertise_ids_young`, `mesh_readvertise_ids_slice`, `mesh_miss_received`,
//! `mesh_serve_miss`, `mesh_serve_overflow`, `mesh_serve_too_large`,
//! `mesh_row_admitted`, `mesh_row_held`, `mesh_row_refused`, `mesh_row_waiting`,
//! `mesh_accord_row_received`, `mesh_accord_object_received`,
//! `mesh_accord_row_applied`, `mesh_accord_object_applied`, `mesh_accord_already_held`,
//! `mesh_accord_budget_statements`, `mesh_accord_budget_bytes`, `mesh_accord_window_opened`.
//!
//! Added with this change:
//!
//! | what | token |
//! |---|---|
//! | ids advertised, class 0 (any phase) | `mesh_advertise_ids_class0` |
//! | ids advertised before the first pass (first sync) | `mesh_advertise_ids_first_sync` |
//! | ids advertised after it, outside a pass (live) | `mesh_advertise_ids_live` |
//! | ids in Wants received / sent | `mesh_want_ids_received` / `mesh_want_ids_sent` |
//! | rows served: count, body bytes | `mesh_row_served`, `mesh_row_served_bytes` |
//! | rows received (wanted): count, body bytes | `mesh_row_received`, `mesh_row_received_bytes` |
//! | wanted but not given: not held / No / Waiting | `mesh_serve_not_found`, `mesh_serve_no`, `mesh_serve_waiting` |
//! | accord frames sent | `mesh_accord_row_sent`, `mesh_accord_object_sent` |
//!
//! Young and slice ids come from the repeating pass (`mesh_readvertise_ids_young`,
//! `_slice`); the first-sync and live ids are the rest, so the four-way split is
//! class 0 / young / slice / first sync, with live as the fifth bucket.
