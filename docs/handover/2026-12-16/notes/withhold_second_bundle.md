# Holding a second trust-root bundle back from old peers (PRIVATE until a fixed release is out)

Design note, 2026-12-16. From reading v47.4.4, persist v62.10.0 and verify v23.16.0. Nothing was run. NOT approved; proposed for the release AFTER 47.4.5 (the persist 63.1 one).

**Why.** A node on edge <= 47.4.4 that holds two genesis bundles refuses to start its mesh (`mesh_node_own_route_waiting`). No peer states its version, so absence of a signal has to mean "old".

**Signal.** One unsolicited `Response` with a reserved id, on identity links only, through the link's normal `frames_out` queue, just before the accord set. v47.4.4 drops it uncounted and keeps the link (node.rs:5172). Sent outside that queue it can CLOSE the link: before keying (peer.rs:1140-1157), before the dialler's confirmation or after a promotion re-key (:1402, :1475, :1518), or bare on a shaped link (:1528). Keep the signal per LINK, never per peer, so a downgrade is safe. Don't use announce app data or CLNK.

**Checks.**
- Accord set, the only push path: `send_accord_first` (node.rs:4901; call sites :4543, :4652). Send the set without the newer bundle; send the newer bundle as a late `Object` once the peer's signal arrives.
- Want by statement id (driver.rs:977): persist serves a bundle voice to anyone. An old node can't store it from that answer (edition2/door.rs:325-335), but keep the check.
- The new release must ACCEPT a late `Object`: today one arriving after the sender's first Have/Want/Miss is dropped (replicate.rs:3404, :3790).
- A bundle admitted mid-link is not sent today (the set goes out only at link-up): add a send on admission.
- Edge can't tell which bundle is newer: persist must name the object ids to withhold.

**Costs and risks.** Any node holding v2 WITHOUT these checks passes it to every peer, so every release able to hold it needs both. Old peers never learn the new root, and rows that depend on it may wait there; rows the bundle cites still replicate. Not traced: the host's own import and serve paths (CIRISServer) and persist's serve path.

**Proof needed.** A real v47.4.4 node against the new one, shaped and unshaped, both dial directions: links stay up, the old node never holds v2, and it restarts.

**Also needed before a v2 seat counts on edge:** pass `Engine::node_root_reader()` instead of `None` to route_of_node / route_admission_set (store_port/persist.rs:2615, :1574); with `None`, edge reads v1's seats only.

## Ways a 47.4.5 node could still come to hold v2, and what closes each
1. ROLLBACK from the withholding release with the same store. Closed if that release is the persist 63.1 one: 62.10.x refuses a store with V311 (Persist, 12-16). It reopens if the withholding release ships on persist 62.10.x, or if a person restores a store copied before the upgrade and then re-imports v2.
2. BAKED GENESIS: persist imports its built-in genesis at open when the node holds none (engine.rs:966-996). No persist version that edge 47.4.5 pins may bake v2.
3. A shared or copied store opened by a 47.4.5 process.
4. Any node WITHOUT the checks that gets v2 by host import sends it to everyone, the seat-change calls included (persist engine.rs:8382, :8447).

RULE: nobody imports v2 until the nodes that will hold it run the withholding release; canonical seats first, since they link to the most peers.

The agent suggested putting the two checks in 47.4.5 as well, to close the rollback gap. Lead's decision: not needed while the next release is the one-way persist 63.1 one; revisit if that order changes.

## Server's paths (traced by Server at next/0.7.2, source read, 2026-12-16)
- One import path in Server: `POST /v1/trust-root/import`, loopback only. Persist's wheel also exposes `put_genesis_bundle`; the Client app can call the import route on its own node.
- Nothing is pushed. Public GETs serve it: /v1/trust-root/statements (full, v2 included); on 0.6.x /v1/trust-root/bundle is live too, and the Client can read then import it, so canonical-1 (0.6.15) must move before it holds v2.
- Row paths go through doors that refuse an object typ; the voice and binding doors were not read down to that check.
- REMAINING GAP: a local operator can fetch /statements and import it into an OLD node, which then passes it on. Covered by the ceremony notes only.
- `node_root_reader()` is edge's to pass. Every Engine with v2 in reach needs its node key set, or persist answers `node_identity_unknown`; Server is to confirm that for its tools and the wheel.

## Persist's rule and reads (2026-12-16; from code, not run)
- SIMPLER FILTER: to a peer that hasn't shown it can read several bundles, send only the bundle whose object_id is the baked one (`federation::edition2::genesis::baked_genesis_anchor()`, in 62.10.0 too; `reader_anchor()` under test-anchor, 62.10.1 and 63.x). No lineage order needed. Default: don't send.
- Persist won't bake v2 into any 62.10.x; none planned for 63.x.
- To check: a row that NAMES v2's object id (an owner's acceptance, a post-ceremony manifest) must not make edge fetch or send the object for an old peer.
- Reads that take the node's reader (`Engine::node_root_reader()`): route_of_node (persist.rs:2615), route_admission_set (:1572), nodes_at (:2698), and relay_candidates on 63.x. Read it fresh, or drop a cached one when an acceptance lands.
- Reads with no reader that list v2's seats as soon as v2 arrives, accepted or not: serve_seats (:2479, genesis_in_force) and bootstrap_hints (:2566). For "which nodes are canonical for me" use `Engine::seats_in_force_for_node()` (63.1.0): decide this for serve_seats, since the #1131 key-plane rule reads the seats there.

## Checked by the lead at v47.4.4 (code read)
- replicate.rs:4026 is the RECEIVE match. The only production Object send is mesh/accord.rs:281, fed by `accord_set` (store_port/persist.rs:2225 → `accord_out` :846). The push filter fits there; the other exit is driver.rs `Action::Get` → `get_for_peer`.
- serve_seats → `seats_in_force_for_node()` in the 63.1 release: an unaccepted v2 must not widen the #1131 key-plane rule.
- OPTION for 47.4.5, NOT decided: ship the baked-only filter alone (two checks, no signal) as its own commit. It stops a 47.4.5 node that gets v2 by accident (a hand import) from passing it to older nodes.

## Server's two checks closed (2026-12-16, read at persist v62.10.0)
- Row doors: submit_voice, submit_owner_binding and put_edition2_statement all reach `ask::admit`, which answers NOT_A_ROW for an object typ (src/ask/admit.rs:305; cite this, not door.rs).
- Node key: the Engine constructors set it at open, SILENTLY leaving it unset if the signer can't name itself. The running node sets it again in `arm_backend_node_key` (Server compose.rs:2960) and refuses to boot if it doesn't stick. On a split home the directory carries the AGENT's key before that step. Edge's root reader must therefore be read after it, and fresh. Python hosts that build an Engine: not traced.
- Server's import route will refuse a second bundle unless the request says it's intended (63.1 release).
- Server boot sets the node key before MeshRuntime::start (compose.rs 672 → 983). The wheel's Python `start_mesh` (python.rs:513) doesn't: on a split home it would run the mesh AND the root reader as the agent's key. No caller known; Server closes it in the 63.1 release.

## REPRODUCED by Server (2026-12-16; isolated nodes, throwaway root, persist 62.10.0 / edge 47.4.4)
- A canonical holding v1 + v2, restarted: no mesh.
- Spread: nothing crossed on live links (60 s and 30 s); after the two other nodes restarted and reconnected, both held v2 within about 2 s. So v2 moves at link-up.
- The reverse dial direction was still running when reported. Asked Server to add: upgrade the stuck node in place (the recovery path), and repeated restarts of old nodes beside a hold-back node.

## A second use for the signal: device removal (PRIVATE, 2026-12-16)
Persist: a one-day removal of a lost device uses rows that 62.10.0 can't read. Once a 62.10.0 node holds one, its whole answer for that room is undecided (`wrap_to()` included). So it must not be used until every member's node runs 63.1.0, and today nobody can see that. IDEA, not approved: the signal states what the node can read, edge tells the host per member node whether it was seen ("not seen" = old), and the app refuses or warns. Host read for removals: `ask::seats::concluded_room(dir, &gid).await?.removals()` (a full list, not one-shot). `mls_vouch_ends` for a removed key: to be confirmed against the next kernel.
- Persist traced it (read, not run): the effect on an un-updated member is an OUTAGE, not a leak. Server 0.7.1 answers 503 `community.undecided` before any write in that room; updating to 63.1.0 should recover it from the rows held (to be tested with a 62.10.0-written store). RULING (Persist): do NOT hold removal rows back from old nodes; silence would turn the outage into a privacy gap. The hold-back applies to the second trust-root bundle only. 63.1.0 won't depend on the signal.

## DROPPED 2026-12-16 (the maintainer: ~30 users, build the features correctly)
Everyone updates, then the ceremony. Do not build the hold-back or the signal.

KEPT (still needed): pass the node root reader to every route/seat read, own commit on the 63.1 branch.
