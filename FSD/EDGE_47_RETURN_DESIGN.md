# Edge 47: hardening, shaping and NAT on the new link layer (design for three build briefs)

Read-only design, 2026-11-29. Old tree `138f5afa` (`/home/emoore/CIRISEdge-saf`, read with
`git show`); new tree `s47/link`, `s47/peer`, `s47/replicate`; survivors on `work/47.0`; leviculum at
the pin `1af9a23e` (v0.34.0+ciris.5). Nothing was built or run. Each group below is
self-contained: findings with citations, rules with numbers, the design, tests named as sentences,
open questions, and the build split.

## 0. How the three groups fit together (read first)

1. **One path query serves all three.** Group 3 adds `LinkLayer::path_of(link, peer) -> PathKind`
   (`Neighbour | Forwarded{hops} | Direct | Unknown`). Group 2's `is_direct(link)` *is* `path_of !=
   Forwarded` (and `Unknown` reads as not direct, so nothing is shaped on a guess). Build T1 of
   Group 3 once; Group 2 T5 is that task.
2. **Planes and "one link per peer".** Group 2 proposes `CLNK` v2 with a plane byte and a dialer keyed
   by `(destination, plane)`, needed only if a separate unshaped bulk link exists (Group 2 open
   questions e.1, e.2). Group 3 assumes one link per peer. Until e.1/e.2 are ruled, build one plane:
   `CLNK` v1, one link per peer, Group 3's D16 tie-break (direct beats relayed). The plane byte is a
   later, additive change to `peer.rs` and `dialer.rs`.
3. **Shaped chat between two devices waits on direct links.** A shaped link is one hop (CC 5.4.3).
   Device to seat is one hop over the device's TCP connection; device to device is forwarded. So if
   the plan's "chat rides the shaped tier" stands for 47.0, Group 3 T1-T5 are on the critical path of
   device-to-device chat.
4. **Idle and stall on a shaped link.** Cover is traffic to `rns.rs`, so Group 1's idle reaper (H4)
   never closes a shaped link; the shaper's real-idle (Group 2 S17) owns that. Cover sends land, so
   the stall guard (H11) still sees a dead shaped link. A stalled direct link is retired to the relay
   first (H11 = Group 3 D11), and a shaped link whose path becomes forwarded closes (Group 2 S2,
   Group 3 D17).
5. **What a send error means in `LinkTask`.** Group 1 H18 closes the link on a send error; Group 3
   D10 adds `LinkError::PathChanged`, which is *resent*, never closed; Group 1 H11 makes a single
   `SendStalled` non-fatal. The one rule: close on `Closed`/`Layer`/`MessageTooLarge`; resend once on
   `PathChanged`; count `SendStalled` and let the layer's stall verdict decide.
6. **Start conditions.** Replication starts at `Attributed` (H10) and, on an identity link, after
   shaping resolves (Group 2 S12). Direct-link policy starts at `Attributed` (Group 3
   `LinkAttributed`). One `Ready{peer: Some}` event from `peer.rs` feeds the dialler, the shaping book
   and the direct core.
7. **Store port verbs the three groups add.** `may_show_address(peer)` (Group 3), `send_class(id)`,
   `seat_of(peer)`, `obligation_of(peer)` (Group 2), and a live read of `own_rows()` for the `Hello`
   (Group 1 H2). Each answers `Waiting` on `Unavailable`, never `No`.
8. **The node driver is the hub.** Groups 1-3 each need `run_links` to fan events out (announces,
   attribution, raw-closed, direct events, network change) to pure cores it owns. Build that hub once
   (Group 1 H-T9) and let Groups 2 (T6) and 3 (T5) add their arms to it.

9. **The formal models govern.** Section M (at the end) maps every rule to the TLA+ spec and property
   that covers it, or marks it NO MODEL with the property and wrong variant a new spec must check;
   lists the twelve places a spec overrides the design or the old code (three already applied: H9, H13,
   new H19; three are changes to Group 2: chat on the Contact lane, the referral asks the audience,
   oversize rows are not advertised on a shaped link); and puts the spec tasks M-0..M-6 before the
   build tasks they gate. M-0 (TLC-check Dialer, LinkBringUp, RequestDoor, RowCarrier, Replication,
   written but unchecked) comes first.

Suggested order across groups (superseded by M.5 where they differ): Group 1 H-T1/H-T4/H-T6/H-T7/H-T11, Group 2 T1/T4, Group 3 T1/T2/T4
start at once; then the `rns.rs` tasks in sequence (H-T2, H-T3, H-T5, Group 3 T3, never two at once on
one file); then the hub (H-T9), Group 3 T5, Group 2 T6; witnesses last.

---

# Group 1: field hardening the old driver carried, on the new link layer

Sources: `138f5afa` in /home/emoore/CIRISEdge-saf. Abbreviations: `RET` = `src/transport/reticulum.rs`,
`LS` = `src/transport/link_seal.rs`, `LK` = `src/transport/link_keying.rs`, `RF` =
`src/transport/route_fetch.rs`, `SCH` = `src/replication/scheduler.rs`. The new tree: `rns.rs`,
`dialer.rs`, `link.rs` on `s47/link`; `peer.rs`, `driver.rs`, `replicate.rs` on `s47/peer`. Survivors on
`work/47.0`: `LST` = `src/transport/link_stall.rs`, `FF` = `src/transport/frame_fragment.rs`,
`LC` = `src/transport/lifecycle.rs`. Leviculum pin `1af9a23e` (v0.34.0+ciris.5), checkout
`~/.cargo/git/checkouts/leviculum-151b2aae733ae767/1af9a23/` (`ls/` = `leviculum-std/src`, `lc/` =
`leviculum-core/src`).

Each finding gives the incident, where the old protection lived, its witness, and the new tree's
status: **by construction** (and exactly why), or **needs code** (and where).

## (a) Findings

### F1. A seated node always announces (CIRISEdge#876, CIRISServer#788; CC 5.3 rc9 `CLM-serve-seat-announced`)
- **Incident.** For about a month, fresh nodes never keyed with the production canonical. The canonical
  was owned and never announced. Edge's #682 `IdentityRowReach` gave a node's own route rows reach
  Everyone only when the node was announced or unowned, so the canonical's route was never offered,
  and the fresh node's want was empty (memory `project_seated_canonical_must_announce`).
- **Old code.** The transport announce: initial `RET:12611-12636`, periodic `RET:12931-12940`
  (`announce_interval`, default 5 min, `RET:2188`, `RET:2310`), event-driven on link-up
  `RET:13024-13040`, gated by `EVENT_ANNOUNCE_MIN_INTERVAL` = 10 s (`RET:1176-1189`). The reach rule
  that caused the outage was edge's own selector (`replication/bridge.rs`). Witnesses:
  `bridge.rs:27543 an_unannounced_nodes_route_reaches_only_its_owners_nodes_682`,
  `:27602 an_announced_nodes_route_reaches_a_stranger_682`, `:28322`;
  `tests/owned_devices_route_682.rs:727, :768`.
- **New tree, mostly by construction.**
  - The selector is gone (plan rule 4). Who may have a route row is the store's answer.
  - The route row does not depend on reach at all. The dialled end hands its own key record, roster
    rows and route row as the link's first frame (`peer.rs` bring-up step 1, plain `Hello`). A fresh
    node that reaches a seat's destination gets the seat's route on that link, whatever the seat's
    announce or owner state.
  - `Dialer` announces unconditionally at `Start`, every `announce_every_ms` (300 s), and after
    `OwnRouteChanged`, with a 10 s gap (`dialer.rs` rule 5). Nothing in it reads seat, owner or pin
    state.
- **Needs code (two small pieces).**
  - (i) **The link-up announce is missing.** `Dialer` has no "a peer just connected" trigger. The old
    #336 fast heal (`RET:1176-1189`, `RET:13024-13040`) announced on every link-up, at most once per
    10 s, so a peer that connected just after a periodic tick is not left waiting up to 5 min. Add it
    as a change-pending mark on `LinkAttributed`.
  - (ii) **A pinned seat still announces.** `OwnRoute::Pinned` means "never publish or supersede the
    route row" (plan 3.3). It must never be read as "do not announce". This needs a test, not code.
  - The conferral refusal for an unannounced seat belongs to the conferrer (persist or the server
    bundle), not edge.

### F2. Contact information is live, never last-stamped (owner, 2026-10-13)
- **Ruling.** "When we provide transit info it is our live contact info, not whatever we last stamped:
  our IP or transport may change at any time" (memory `feedback_live_contact_info`). The examples given
  were the self-route producer's emit-only-on-change flag (`self_route.rs:23-33` at 138f5afa), a cached
  punch endpoint, and the 1 h punch-failed backoff.
- **Old code.** No network-change entry point was found. I grepped 138f5afa `src/` for
  `network_changed`, `on_network`, `address_changed`, `notify_network` and `fn reannounce`, with no
  hits. The direct-path backoff comment says "a network change shows up as a new link anyway" (commit
  `f1482632`, `DIRECT_PUNCH_FAILED_BACKOFF`). Suspend and resume (`LC` module docs) is the only
  lifecycle hook.
- **New tree, partly by construction.**
  - The route row carries no address. Its `transport_destination` is keys plus the recomputed
    destination hash (plan 3.2), so it is location-independent.
  - Reachability is Reticulum's announces and path tables, which are live by nature.
- **Needs code (three pieces).**
  - (i) **The `Hello` set is a boot-time snapshot.** `NodeIdentity.hello: Vec<(RowId, Arc<[u8]>)>`
    (`peer.rs:253`) is built once and shared by every link (`peer.rs:1353`). After an own-row change
    (a device added to or evicted from the self roster, a route supersession, a key record re-sign),
    every new link hands the stale set until restart. The `Hello` must be read when the link comes up.
  - (ii) **No network-change event exists.** Add one: a host call `network_changed()` (and `resume`)
    becomes `DialEvent::NetworkChanged`. It announces now (inside the 10 s gap), clears every dial
    backoff, and, from Group 3, resets punch backoff and re-proposes direct paths.
  - (iii) **`dial_hints` stay stable.** The route row's optional `dial_hints` must never carry a roaming
    node's current address. Only a host-configured stable listen address (a seat's public TCP
    endpoint) goes there, and a change is a supersession by the host, never a memo (open question G1.1).

### F3. A dead or idle link is reaped on BOTH sides (#819 then #853)
- **Incident.** #819 (v40.0.7 to v40.0.9) closed idle links only in the dialling node's pools. The
  canonical, which is the responder for everyone, kept every inbound link alive while the initiator's
  keepalives ran. In the field, `reticulum_link_count` went from 78 to 529 in 5 min with
  `link_pool_links = 0` (memory `feedback_fix_both_sides_of_the_wire`).
- **Old code.**
  - Pool reaper: `RET:5139-5262` (`reap_idle_pooled_links`, `shrink_identity_pool`).
  - Responder reaper: `RET:4666-4810` (`reap_idle_inbound_links`). Its busy set covers transfer in
    flight, inbound progress, outbound ship, sender progress, LXMF serve, and a punched link under a
    call.
  - The pure verdict `inbound_link_idle_expired` (`RET:14092-14116`): the idle clock runs from
    max(last inbound, last outbound, established). An unidentified link is exempt for
    `LINK_ESTABLISH_TIMEOUT` = 30 s. A link closes only on the **second** consecutive identical idle
    observation (`RET:4766-4797`, Codex on #854).
  - `reconcile_vanished_links` (`RET:4846-4905`) handles a link the node lost while edge still held
    it, after `VANISH_GRACE` = 2 s.
  - Bounds (`RET:29355-29396`): pool idle 120 s, idle cap 4 per destination, inbound idle 120 s (the
    same clock on both ends), minimum 1 s. The cadence is a quarter of the bound, clamped to
    [250 ms, 30 s] (`RET:12639-12652`).
  - Witnesses: `tests/inbound_reap_853.rs` (all nine, for example
    `a_quiet_inbound_link_is_closed_by_the_responder_and_the_initiator_redials_853`,
    `a_link_is_reaped_only_on_the_second_idle_observation_854`,
    `a_link_whose_establish_event_was_lost_is_recovered_and_reaped_854`,
    `a_link_that_leaves_silently_is_counted_vanished_853`) and `tests/link_pool_819.rs`.
- **New tree, largely by construction.**
  - There is one link table and one reaper per node, and they ignore direction. `RnsLink::reap` closes
    any link idle past `idle_timeout` (`rns.rs:563-580`). Idle is stamped on every inbound message
    (`rns.rs:540`) and every send (`rns.rs:607`), at the initiator and the responder alike. Both ends
    run the same code with the same default (5 min, `rns.rs:127`).
  - There are no pools. `Dialer` rule 1 keeps one link per peer, and both ends close the same
    duplicate without talking.
  - Responder capacity: an unwanted inbound link at `max_links` is closed `mesh_dial_full`
    (`dialer.rs` rule 4).
- **Needs code (five gaps).**
  - (i) **Ghost records.** `on_data` makes a record for any unknown link id (`rns.rs:530-561`). Data
    that races a `LinkClosed` leaves a record only the idle bound clears. So does a `LinkClosed` that
    leviculum's control plane dropped (control drops when full: `ls/driver/mod.rs:370-425`). The 46
    reconciliation is needed: each reaper pass drops records for which `node.link_is_established(id)`
    has been false for 2 s (`ls/driver/mod.rs:3540`) and emits `Closed`. A `ControlPlaneOverflow`
    event (now swallowed by `_ => {}`, `rns.rs:526`) runs a pass at once.
  - (ii) **Second-observation rule.** The reaper task and the event task are separate, so a message
    queued in leviculum's data plane is not yet stamped when the reaper looks. Close only on the second
    consecutive idle observation with an unchanged stamp, as `RET:4766-4797` did.
  - (iii) **Long sends.** `rec.last` is stamped once when a send starts (`rns.rs:607`). A 2 MiB message
    over a slow Channel can outlast the idle bound mid-send. Stamp it on every fragment that lands.
  - (iv) **Keyed-unattributed links are unbounded** at the responder. The dialler never sees them
    (`Dialer` learns a link only at `LinkAttributed`), and `peer.rs` gives them no deadline (rule 5:
    "the layer above owns idle links"). A stranger who sends one `CREQ` a minute holds the link
    forever, and a thousand strangers hold a thousand. 46 bounded these at
    `STRANGER_KEYED_LINKS_MAX` = 512, closing the oldest, and raw awaiting links at
    `AWAITING_LINKS_MAX` = 1024 (`LS:178-188`). The new home is `LinkAdmission` (c.3).
  - (v) **Leviculum's link table is unbounded.** `ReticulumNodeBuilder::max_links` defaults to `None`
    (`ls/driver/builder.rs:829-837`, `ls/config.rs:645`), and neither the old nor the new driver sets
    it. Set it as the hard backstop under edge's own caps.
- **A send failure leaves the link open.** In `LinkTask`, a `layer.send` error sets `done = true` and
  returns without closing (`peer.rs:1440`, `peer.rs:1506`). The task is gone but the link stays in both
  tables, and the dialler sees no `LinkClosed`, so it never redials. It lingers until the peer's next
  message overflows the dead task's channel (`peer.rs:1367-1372`) or the idle bound passes. Close it.

### F4. Link reuse is idle-only over a pool with a dial gate (#532, #531)
- **Incident.** `connect_awaited` builds a new link on every call. Every send that could not ride an
  inbound link dialled, at 29 establishes a minute on a 3-peer mesh. The first fix (one link per peer)
  regressed at M=4, because Reticulum runs one Resource per link: "the churn was also the
  parallelism" (memory `project_531_532_cpu_cut`).
- **Old code.** `reusable_dialed_link` and `link_in_flight` (`RET:3156-3187`). `dial_gate` is a
  per-destination semaphore with `MAX_CONCURRENT_DIALS_PER_DEST` = 4 (`RET:3247`, `RET:10697-10700`,
  `RET:29397-29406`), with compile-time asserts that it is neither 1 nor 29 or more
  (`RET:29419-29431`). The dial path is `RET:10714-10890`. Witnesses: the `link_reuse_tests` module
  (`RET:29471` on) and `tests/link_pool_819.rs`.
- **New tree, by construction.**
  - The reason for the pool is gone. `rns.rs` sends Channel messages only, never Resources ("Left
    out", `rns.rs` module docs). Parallelism on one link comes from the Channel window, not from more
    links.
  - One link per peer (`dialer.rs` rule 1). No double dials, and a cap on dials in flight across the
    node, `max_dials_in_flight` = 4 (rule 2).
  - Messages never interleave on a link: one `send_gate` per link, held across a whole message
    (`rns.rs` `Rec.send_gate`).
  - The pool, the claim set, the per-destination semaphore and its asserts are dropped. They were
    the answer to one Resource per link.
- **Needs code: a raw-link double dial in `Dialer`.** After `DialResult{ok: true}`, the dialler clears
  `in_flight` and allows a redial after `redial_min_ms` = 1 s of grace (`dialer.rs:460-470`). The link
  is raw until the handshake attributes it, and the handshake may take up to 15 s
  (`DEFAULT_HANDSHAKE_TIMEOUT_MS`, `peer.rs:142`). `Dialer` does not track raw links (only
  `LinkAttributed` enters `links`), so 1 s after a dial succeeds it dials the same peer again while
  the first link is still keying. That is the #532 churn, rebuilt, at up to one dial a second. Fixed in
  c.2 (rule H6).

### F5. A dial that published its lane before it was claimed raced with sends (#853/#859, v40.0.12)
- **Incident.** `dial_and_identify` published a fresh lane unclaimed. A concurrent send reserved it,
  and the dialling send shipped anyway, so two Resources rode one link and leviculum answered
  `TransferInProgress` (memory `reference_dial_publish_claim_race`).
- **Old code.** `LinkClaim` (`RET:14118-14140`), released on Drop. A refusal on a failed claim is
  counted (`RET:6078-6080`, `unclaimed_ship_refused`). Witnesses: `link_pool_819.rs`
  `a_dialled_lane_is_published_claimed_853`, `a_cancelled_send_gives_its_lane_back_853`,
  `a_lane_handed_out_is_not_trimmed_before_its_sender_claims_it_819`.
- **New tree, by construction.**
  - There is no lane to claim.
  - A link reaches a sender only as `LinkUp.frames_out`, which `peer.rs` hands upward on
    `SessionAction::Ready`, after keying (`peer.rs` `ready()`). Before that the link has no sender.
  - Every message goes through the link's own `send_gate`.
  - The rule that survives is cancel safety at message granularity. A send future dropped
    mid-message leaves a torn message on the wire. The receiver must discard a partial message when
    the next one begins (F8).
- **Needs a test, not code: the dial id and the event id agree.** `Inner::dial` records the link
  under `node.wire_link_id(&connect_id)` (`rns.rs` `dial`, "an establishment retry can leave the link
  under a fresh wire id"). The `LinkEstablished` event's `link_id` must be the same id, or one link
  gets two records and two `Up`s. 46 handled the same rekey in the dial path. A test must pin this.

### F6. The seal's before-keys hold was bounded at 256 KiB and dropped first large messages (v43.3.0, `96d37c4a`)
- **Incident.** On a fresh link a Resource could overtake the last handshake part, because the two
  rode different event planes. `LinkSeals::open` held the frame sealed until keying, under
  `HELD_BYTES_MAX` = 256 KiB per link. A first Resource over 256 KiB was dropped
  (`link_seal_dropped_before_keys`) after the sender had counted it delivered. It showed only on slow
  macOS CI, as `link_pool_819`'s 14 x 256 KiB burst (memory `reference_seal_hold_bound`).
- **Old code.** `LS:161-213`, after the fix: `HELD_FRAMES_MAX` 32; `HELD_BYTES_MAX` =
  `MAX_BODY_BYTES` + `SEAL_OVERHEAD`; `HELD_BYTES_NODE_MAX` 8x that; `AWAITING_LINKS_MAX` 1024;
  `STRANGER_KEYED_LINKS_MAX` 512; `AWAITING_BYTES_MAX` 2 MiB; `KEYING_HELD_FRAMES_MAX` 256;
  `DEFERRED_HANDSHAKES_MAX` 128. The hold is at `LS:1325-1337` and `LS:2066`. Witness:
  `a_whole_envelope_that_overtakes_the_handshake_is_held_and_opens`.
- **New tree, by construction. There is no hold, and none is needed.**
  - Everything edge sends on a link, from `CLNK` and the handshake parts to every sealed frame, goes
    through `RnsLink::send` on the one Channel of that link. The Channel is ordered and reliable.
  - Inbound, leviculum's reliable Channel deliveries are never dropped on a full data plane. They are
    held and retried ahead of later data, "so a channel's sequence order is preserved"
    (`ls/driver/mod.rs:345-347`, Codeberg #280).
  - So no sealed frame can arrive before the handshake part sent ahead of it. `peer.rs` rule 1 makes
    that an invariant: anything else before keying closes the link
    (`mesh_peer_unexpected_before_keyed`).
  - At the sender, no row frame can be sealed before keying (`seal_frame` refuses `NotKeyed`). At a
    first-contact dialler, `Have`, `Want`, `Row` and `Miss` are refused until attribution
    (`NotYetAttributed`).
- **Needs code: one residual.** The refused frame is counted and dropped (`peer.rs` `send_frame`), so
  the replication driver must not be started on a link until its watch state reads `Attributed`.
  Otherwise its first `Have`s are dropped locally and wait for the 30 s re-advertise. `run_peer` is
  started from `LinkUp`, whose `peer` is `Some` at a first-contact dialler before the promotion
  finishes. This is a start condition, not a hold (rule H10).
- **Dropped.** All of `LS:161-213` except the two link-count bounds, which move to `LinkAdmission`.

### F7. A live-link table evicting FIFO at 1,024 behind one registry mutex wedged a busy node (CIRISEdge#508)
- **Incident.** On a 2-vCPU canonical, links accumulated about 2:1 (306 established to 149 closed in
  34 min). Past `ESTABLISHED_MIRROR_CAP` = 1024, leviculum's completion mirror evicted the oldest
  live link. Every link and resource event took one `Mutex<RegistryInner>`, the 256-deep control
  channel flooded, and HTTP starved (memory `project_edge_508_canonical_wedge`).
- **Old code.** Item (d), the control-channel knob: `RET:258-345` (config, then env
  `CIRIS_EDGE_RETICULUM_CONTROL_CHANNEL_CAPACITY`, clamped to [16, 65,536]), applied at
  `RET:4020-4024`. The data channel was 1024 from v45 (`RET:266-280`, `RET:4054`) because a 30 KB
  keyframe lost its tail at the 128 default. Keepalive (#363, below) was the other leg.
- **Leviculum at the pin.** Fixed upstream (leviculum#56). The mirror never evicts. 1024 is "an alarm
  threshold, not an evictor", reported on a doubling ladder (`ls/driver/completions.rs:47-63`,
  `:443-475`). Control drops are counted and surfaced as `ControlPlaneOverflow`
  (`ls/driver/mod.rs:370-425`, `:558-600`).
- **New tree.**
  - **By construction (pin):** no eviction.
  - **By construction (edge's own table):** `rns.rs`'s `Table` is one `std::sync::Mutex`, but every
    guard is scoped and released before any `.await` (`rns.rs` `send`, `close`, `reap`). One gap:
    nothing stops a later edit from holding a guard across an await. Rule H14 adds the lint.
- **Needs code.**
  - (i) Neither knob is set in `rns.rs` (`RnsConfig` has no capacity field; `RnsLink::new` calls only
    `identity`, `storage_path`, `enable_transport` and the TCP adders). Add both: control channel
    capacity, and data channel capacity at 1024. The A/V reason for 1024 is calls only, but replication
    bursts of `CFRG` fragments hit the same 3/4 shed rule, so keep 1024 on day one.
  - (ii) **The edge event pump can stall leviculum's drain.** `Inner::emit` awaits a bounded
    `mpsc::Sender` of 1024 (`rns.rs:455`). `run_links` awaits per-link `tx.send(Input::Closed)`
    (`peer.rs:1376`) into a 1024-deep per-link queue. A slow link task therefore blocks `run_links`,
    which blocks `RnsLink`'s event task, which stops draining leviculum. Leviculum's control plane then
    fills and drops `LinkClosed` and `AnnounceReceived`. That is the #508 shape, rebuilt one layer up.
    The pump must never await a per-link consumer.
  - (iii) **Accumulation (#508 item b, leviculum#57)** is answered by F3 and F4: both-side reaping,
    one link per peer, and the raw-dial fix.

### F8. Fragment reassembly is bounded node-wide (CFRG; #537 class)
- **Old code.** One node-wide reassembler (TRANSPORT_INVENTORY.md, CFRG row: "node-wide
  RET:3087/4477/16712"): 256 messages in flight, 32 MiB budget, oldest evicted (`FF:139-151`,
  `FF:346`).
- **New tree.** One `Reassembler::new()` per link (`rns.rs:266`), each with the full 256-message,
  32 MiB budget. Memory is therefore links x 32 MiB: 64 attributed links plus up to 512 unattributed
  is about 18 GiB in the worst case. **Needs code.** A link has one `send_gate`, and its Channel is
  ordered, so an honest peer has at most one partial message per link. Bound each link to one partial
  message of at most `MAX_MESSAGE` (2 MiB). A fragment of a new `msg_id` while one is partial discards
  the partial (counted `link_reassembly_torn`); it was torn by a stalled or cancelled send (F5). Bound
  the node-wide partial bytes at 32 MiB, evicting the oldest partial.

### F9. A link that lands nothing is closed, and a direct one goes back to the relay first (#926)
- **Incident (2026-10-31, v43.3.0).** On the reverse-path links one peer opened, every frame stalled
  0/N landed for about 14 minutes, until `ChannelExhausted`. The likely cause was a one-sided punch
  (`LST:1-14`).
- **Old code.** `LST` on `work/47.0` (the survivor): `STALL_MAX_ZERO_SENDS` = 3, `STALL_BOUND` = 30 s
  from the start of the run's first send, prune above 256. Any landed fragment, or growth of
  leviculum's `bytes_delivered`, ends the run. A local refusal says nothing about the peer. Peer
  evidence within `PEER_ALIVE_FOR_STALL` = 2 s holds the link (`RET:155-160`). The driver's use is at
  `RET:10614-10643`; exclusion from every pick is at `RET:11107`, `:11365`, `:11450`, `:14228`,
  `:15837`. Witnesses: `tests/link_stall_926.rs:265`
  `a_link_that_lands_nothing_is_closed_and_the_next_send_redials_926`, `:341`
  `a_slow_link_that_lands_some_fragments_is_not_closed_926`, `:392`
  `a_landed_send_resets_the_stall_run_926`.
- **New tree.**
  - Leviculum's Channel exhaustion still tears a dead link down eventually.
  - The new `rns.rs` returns `SendStalled` on the first fragment that waits 3 s
    (`FRAGMENT_SEND_TIMEOUT`, `rns.rs:56`, `:622`), and `LinkTask` then ends the session
    (`peer.rs:1440`, without closing: F3). So one slow fragment on a slow but live link kills the
    session, the case `:341` forbids, while a truly dead link is never closed by edge at all.
- **Needs code.** Port `LST`'s pure `stall_step` into `rns.rs`'s send path (rule H11).
  - Drop `LST`'s "the shaper's queue is full" clause: in Group 2's design a full lane is back-pressure
    above the seal, not a send on the link.
  - The peer-alive input is now "any inbound message on this link within 2 s". The A/V evidence
    source is calls only.

### F10. A link-storm feedback loop on a starved responder (#855/#856)
- **Incident.** `dial_and_identify` pushed the announce frame, the build bundle and the owner binding
  on every new link's Channel. When the responder was slow, the Channel gave up, the link closed, and
  the next send dialled again. Each redial re-ran the responder's bundle gate (memory
  `reference_initiator_link_storm_855`). The fix pushed once per (peer, session) and logged
  ChannelExhausted and Stale pooled-link deaths.
- **New tree.**
  - **By construction:** the bring-up cost per link is one `CLNK` (37 B), one `Hello` each way (at most
    32 statements and 256 KiB, `frame.rs`), one handshake, and no per-link bundle or binding push.
  - **Needs code:** the loop is "close soon after attribution, redial at once". `Dialer` resets `fails`
    to 0 on attribution (`dialer.rs:554`) and redials a closed link after `backoff(0)` = about 1 s
    (`dialer.rs:597-608`). A link that attributes and then dies within seconds, every time, is redialled
    about once a second forever, and each redial costs the responder a handshake. Fixed in c.2
    (rule H7).

### F11. Keyed-but-unattributed bring-up needs node-wide admission (LK; #508 and EVENT_PATH_MODEL 2.6)
- **Old code.** `LK:60-116`.
  - Decapsulation runs on a pool of at most `DECAP_WORKERS_MAX` = 4 (half the cores, at least one),
    with queues of 1024 (standing) and 256 (stranger).
  - Per 10 s window (`RF:67-76`), handshakes admitted node-wide: 256 from strangers, 2048 with
    standing. Per proven identity: 16 for a stranger, 64 with standing. Unidentified links together:
    16.
  - A saturated queue closes the link, and the dialler redials.
- **New tree.** Each link runs its handshake inside its own task (`peer.rs` `LinkTask`), so the X-Wing
  decapsulation runs with no node-wide limit on concurrency or rate. A raw-link flood (each costs the
  attacker one Reticulum link request) is unbounded CPU on a 2-vCPU seat. **Needs code:**
  `LinkAdmission`, c.3 (rules H8, H9).

### F12. Keepalive long enough for a bootstrap link to finish its exchange (#363)
- **Incident.** Leviculum derives keepalive from RTT and clamps it to 5 s on fast TCP. The link went
  stale at about 10 s and was reaped at about 16 s, before a starved canonical completed the bootstrap
  rounds.
- **Old code.** `BOOTSTRAP_LINK_KEEPALIVE` = 30 s, clamped to [5, 360] s (`RET:184-243`), applied at
  `RET:3996` (`builder.link_keepalive(secs)`). A silently dead link then lingers about 65 s, a bounded
  hold.
- **New tree.** `rns.rs` does not call `link_keepalive`. The new bring-up has more round trips before
  the first row (`CLNK`, `Hello`, handshake, sealed `Hello`, promotion on first contact), so the
  original failure applies unchanged. **Needs code:** `RnsConfig::link_keepalive_secs` = 30.

### F13. A dial with no path fails fast; one with a path is patient (#336)
- **Old code.** `LINK_ESTABLISH_TIMEOUT` = 30 s when a path is held (`RET:153`).
  `NO_PATH_ESTABLISH_TIMEOUT` = 5 s otherwise (`RET:162-178`): a no-path link request is broadcast
  with hops = 1, so only a directly attached neighbour can answer. Before that, a path seek with
  `PATH_SEEK_BUDGET` = 3 s, no more often than every 20 s, tracking at most 1024 destinations
  (`RET:1164-1175`, used at `RET:10386`, `:4967`, `:14486`).
- **New tree.** `LinkLayer::dial` refuses `Unreachable` unless an announce was heard (`RnsLink::dial`
  needs `get_identity`), then waits a flat `dial_timeout` = 10 s. A relayed peer over a slow path (LoRa,
  multi-hop) is cut off at 10 s, and a known peer whose path expired waits the full 10 s for nothing.
  **Needs code** (rule H12). Leviculum provides `has_path`, `request_path` and `hops_to`
  (`ls/driver/mod.rs:3690`, `:3721`, `:3836`).

### F14. Never hold a tracing span guard across an await (#790, v38.1.0)
- **Incident.** A `span.enter()` guard held across awaits in the round loop nested every later span on
  that worker. It reached 9,495 deep, logged 0.5 MB/s, and overflowed the stack 50 min after deploy.
- **Old code.** The class gate `no_span_guard_is_bound_in_src_790` (`SCH:4037-4083`) read `src/` and
  failed on any bound `span.enter()` or `.entered()`.
- **New tree.** No guard exists today. I grepped `s47/peer`, `s47/link`, `s47/replicate` and
  `work/47.0` `src/` and `tests/` with no hits. But the gate was deleted with `scheduler.rs` (there is
  no `src/replication/` on `work/47.0`), so nothing keeps it that way. **Needs code:** re-home the gate
  (rule H14).

### F15. Announce handling is off the event loop, and safe out of order (#482 item 3, v17.4.0)
- **Old code.** Announces went to a bounded worker through `mpsc::channel(256)` with `try_send`, a
  loud tail-drop when full, and a 64-deep first-seen priority lane (`RET:1190-1203`,
  `ANNOUNCE_QUEUE_DEPTH`, `ANNOUNCE_PRIORITY_QUEUE_DEPTH`). Out-of-order handling was safe for three
  reasons: atomic in-memory supersession, a persist epoch guard, and attribution that did not depend
  on order (memory `reference_announce_offload_ordering_safety`).
- **New tree, by construction.**
  - An announce feeds only `Dialer` (`DialEvent::Announce`), a pure in-memory step with no store call.
    `run_links` currently drops announces (`peer.rs:1379`); wiring them is owed (H5).
  - Attribution never reads an announce. A route is used only when its destination hash equals the
    destination dialled (`peer.rs` bring-up step 3), and supersession is the store's causal order
    (plan 3.2).
  - So order does not matter, and there is no store round trip to head-of-line.
- **The rule that survives:** if announce handling ever needs the store, it moves to a bounded
  `try_send` worker as in 46, and never awaits in the pump.

### F16. Wait for route heal before dialling in loopback tests (#853 test setup)
- **Old shape.** B's primed route to A was healed to A's announced destination by A's first announce.
  The identity pool was keyed per destination, so sends before and after the heal used different pools
  (memory `feedback_wait_for_route_heal_in_pool_tests`).
- **New tree, by construction in the tests that exist.** `rns/tests.rs:64-90` waits until
  `a.knows(b.own_destination())`, re-announcing on a deadline, and "nothing sleeps to synchronise"
  (`rns/tests.rs:2`). There is one destination per node and no pool.
- **One leftover breaks it in production.** `RnsConfig::explicit_destination` (`rns.rs:106`, `:356`)
  makes `own_destination()` a hash that is never announced. The route row's `destination_hash` is
  recomputed from the transport keys, app name and aspects (plan 3.2), so it can only be the named
  hash. A node with an explicit hash is dialled at its announced named hash. It answers there, but its
  route row names a different hash, and the dialler finds no route at the dialled destination
  (`peer.rs` step 3), so every dial to it closes `mesh_peer_no_route_after_hello`. In 46 the explicit
  hash was "for direct-dial / prime_peer back-compat" (`RET:12611-12621`). It is compatibility code
  (plan rule 6). **Delete it.** `dial_with_key` is enough for an unannounced bootstrap peer.

### F17. Suspend and resume close everything first (mobile background, leviculum#90)
- **Old code.** `LC` (survivor) module docs steps 1-4: refuse sends with `Suspended`, close every link
  while the interfaces can still carry the `LINKCLOSE`s, park the listener (no timers, no reaper, no
  announce), then `stop_shared`. Resume rebuilds the node. Timings: `RESUME_CONNECT_WAIT` 5 s,
  `SUSPEND_FLUSH_GRACE` 100 ms, `RESUME_ANNOUNCE_WAIT` 10 s (`RET:24376-24384`, `RET:12543`).
- **New tree.** Not built. `RnsLink::shutdown` stops the node without closing links first, so the
  peer's side lingers until its own idle or keepalive bound: F3's "two lifetimes" again. **Needs code**
  (rule H15). Phones are day-one devices.

### Behaviours found and left with their own layer (not Group 1)
- #998 (responder wedge on a non-re-entrant permit) and #1020 (late replies dropped as
  `round_mismatch`): replication-layer. The new `driver.rs` runs one store call at a time per session
  and holds no lock across a store call (`driver.rs` docs). No transport rule is owed.
- #537 (body cap at or below the Resource assembly ceiling): there are no Resources. `MAX_MESSAGE`
  (2 MiB) at or above `MAX_STATEMENT_LEN` (1 MiB) plus the frame header is already true. A `const`
  assert keeps it true (H13).
- A/V reaper exemptions (an A/V leg carrying media; a punched link under a call): calls only.

## (b) The rules

H1. **Always announce.** A node announces at start, every 300 s, after its own route changes, after a
link is attributed, and after a network change, never twice within 10 s. Nothing (seat, owner, pin,
load tier) suppresses it except suspension.

H2. **The first frame is live.** The `Hello` set a link hands is read from the store when that link
comes up, never from a boot snapshot. An own-row change reaches the next link's `Hello` at once.

H3. **Location is never stamped.** No signed row edge produces carries a roaming address. A
`dial_hints` entry is a host-configured stable endpoint only. A network change (host call, or resume)
re-announces, clears dial backoffs, and resets Group 3's punch backoff.

H4. **Both ends reap, on one clock.** Every link, whatever its direction, closes when no message has
crossed it either way for `idle_timeout` (300 s), judged on two consecutive reaper observations with an
unchanged stamp. Stamps move on every inbound message and on every landed fragment. The reaper runs
every `idle_timeout / 4`, clamped to [250 ms, 30 s]. Each pass first drops records the node no longer
holds (`!link_is_established` for at least 2 s) and emits `Closed` for each. A `ControlPlaneOverflow`
runs a pass at once.

H5. **The event pump never waits on a consumer.** `RnsLink`'s event task and `run_links` await nothing
but their own receivers. Per-link hand-off is `try_send`: overflow closes that link,
`mesh_peer_backlog`, as today. `Closed` is signalled without a queue that can fill. Announces go to
`Dialer` inline, since it is pure. Any future store work on announce goes to a bounded `try_send`
worker (256).

H6. **A raw link counts as a link.** From a successful dial until attribution or close, the destination
is not dialled again. A raw link that closes before attribution counts as a failed dial: `fails + 1`,
exponential backoff.

H7. **Only a stable link forgives.** `fails` resets to 0 only when a link has stayed attributed for
`stable_ms` (60 s). A link closed sooner backs off by `backoff(fails)` and increments `fails`. So a
flapping peer reaches `redial_max_ms` (300 s), and a non-preferred one is given up after 8.

H8. **Node-wide admission for bring-up.**
- At most `max_raw_links` (1024) links not yet keyed. A new raw link past the cap closes the oldest
  raw link (`mesh_admit_raw_full`).
- At most `max_unattributed` (512) keyed but unattributed links. Past it the oldest closes
  (`mesh_admit_stranger_full`).
- An unattributed link closes `unattributed_ttl_ms` (120 s) after keying unless promoted. A `CREQ`
  waits at most 30 s for its reply (plan 3.1), so 120 s leaves room for one request and its reply.
  `mesh_admit_unattributed_ttl`.

H9. **Bounded decapsulation** (revised to `RequestDoor.tla`'s ruled order; see section M).
- Handshake decapsulations run under a node-wide permit pool of max(1, min(4, cores / 2)).
- **Before the handshake verifies**, only identity-free limits apply: one handshake per link, and a
  node-wide window of 256 responder handshakes per 10 s.
- **After the confirmation verifies**, the proven key is charged: 16 handshakes per 10 s for a key
  with no stored route, 64 for one with a route.
- A claimed but unproven key id selects the route to encapsulate to and nothing else. It is never
  charged and never picks a larger pool. Charging it would let a forger spend an honest key's quota
  (the `code` variant `RequestDoor.tla` rules wrong).
- A handshake refused by the window, or not given a permit within its handshake deadline, closes its
  link (`mesh_admit_handshake_refused`). The dialler's backoff (H6) takes over.

H10. **Replication starts at `Attributed`.** No replication session is started on a link until that
end's watch state is `Attributed`. Nothing is held for a link: a link that is not attributed is not
offered rows.

H11. **Stall guard.** On each link, a send that lands no fragment (a fragment waited 3 s) extends the
link's stall run. One that lands any fragment, or any growth of leviculum's `bytes_delivered` for the
link, ends the run. A local refusal leaves the run unchanged. The link is dead after 3 zero-landing
sends in a run, or 30 s from the start of the run's first send, unless a message arrived on it within
the last 2 s. A dead link that is direct is retired to its relayed path and starts a fresh run (Group 3
D11). Any other dead link closes `link_stalled`. A single stalled send returns `SendStalled` and does
not end the session. Tracked runs are at most the link table.

H12. **Dial patience follows the path.** With a path held, the dial waits 30 s. With an identity known
and no path, request a path and wait at most 3 s for it (at most once per 20 s per destination, 1024
tracked). Then dial with 5 s, because only a one-hop neighbour can answer. With no identity known, the
dial is `Unreachable` at once.

H13. **Reassembly is bounded** (revised to `EnvelopeCost.tla`'s keyed reassembly; see section M).
- Reassembly is keyed by `(msg_id, index)`, never by arrival order.
- Each link holds at most 2 partial messages, each at most `MAX_MESSAGE` (2 MiB). A third `msg_id`
  evicts that link's oldest partial (`link_reassembly_torn`).
- Partial bytes node-wide are at most 32 MiB, and the oldest partial node-wide is evicted.
- The send gate allows one message in flight per link, so 2 leaves room for one torn message and its
  successor, and a genuine message is never dropped (`GenuineNotDropped`). A `const` assert holds `MAX_MESSAGE`
at or above `MAX_STATEMENT_LEN` plus the `Row` frame header.

H14. **No guard across an await.**
- A source gate fails the build on any bound `span.enter()` or `.entered()` in `src/` (moved from
  `SCH:4037-4083`).
- `#![deny(clippy::await_holding_lock)]` at the crate root makes holding a `std::sync::Mutex` guard
  across an await a compile error.

H15. **Suspend closes first.** Suspend refuses new sends (`LinkError::Suspended`), closes every link
through the node, waits up to 100 ms for the closes to flush, then stops the node. Resume rebuilds it,
waits up to 5 s for interfaces, and raises H3's network change.

H16. **Layer limits are set, not inherited.**
- Keepalive is 30 s, clamped to [5, 360] s.
- Control channel capacity comes from config, else the env var, else leviculum's 256, clamped to
  [16, 65,536]. Data channel 1024.
- Leviculum's `max_links` is `max_links + max_raw_links + max_unattributed + 64` (default
  64 + 1024 + 512 + 64 = 1,664). It is a backstop that edge's own caps reach first.

H17. **One destination.** A node answers on, and announces, exactly the destination its route row
carries. `explicit_destination` is deleted.

H18. **A send failure closes.** When `LinkTask` stops because a send failed, it closes the link through
the layer, so the dialler sees `LinkClosed` and both tables let go.

H19. **Duplicates resolve to one link at both ends** (from `Dialer.tla`'s `spec` variant, missed in
the first draft).
- Two attributed links to one peer whose dialler differs: keep the one whose dialler has the lower
  destination hash (as now).
- Two links with the same dialler: keep the one with the lower `LinkId`. That is the id both ends
  derive from `CLNK` (`peer.rs` `link_id`), so both ends make the same choice. The code's "first
  attributed stays" is dropped: the two ends can disagree on it.
- `DialEvent::LinkAttributed` therefore carries the derived `LinkId`.

## (c) The new design

Six touch points, no new layer. The state belongs where the fact is: link facts in `rns.rs`, dial
policy in `Dialer`, bring-up admission in a new pure core beside `peer.rs`.

### c.1 `mesh::rns` (H4, H5, H11, H12, H13, H15, H16, H17)

```rust
pub struct RnsConfig {
    // ... identity, app_name, aspects, listen, bootstrap, idle_timeout, enable_transport as now ...
    // removed: explicit_destination (H17)
    /// Dial wait with a path held (H12). Default 30 s.
    pub dial_timeout_with_path: Duration,
    /// Dial wait with no path, after the seek (H12). Default 5 s.
    pub dial_timeout_no_path: Duration,
    /// Path seek before a no-path dial. Default 3 s; at most once per 20 s per destination.
    pub path_seek_budget: Duration,
    /// Link keepalive, seconds; clamped to [5, 360]. Default 30 (#363).
    pub link_keepalive_secs: u64,
    /// Leviculum control-plane capacity; None = env, else 256. Clamped to [16, 65_536].
    pub control_channel_capacity: Option<usize>,
    /// Leviculum data-plane capacity. Default 1024.
    pub data_channel_capacity: usize,
    /// Leviculum's link-table cap (H16). Default 1_664.
    pub layer_max_links: usize,
    /// Node-wide partial-message budget (H13). Default 32 MiB.
    pub reassembly_budget: usize,
    /// Stall guard (H11).
    pub stall: StallConfig,
}

pub struct StallConfig {
    pub max_zero_sends: u32,   // 3
    pub bound_ms: u64,         // 30_000
    pub peer_alive_ms: u64,    // 2_000
}

struct Rec {
    id: LinkId,
    last: Instant,                // H4: every inbound message, every landed fragment
    idle_seen: Option<Instant>,   // H4: the stamp the previous pass saw idle
    gone_since: Option<Instant>,  // H4: first pass that found !link_is_established
    initiator: Option<bool>,      // F5/F7: set by dial() before `Up`; the data fallback uses it
    peer_destination: Option<[u8; 16]>,
    partial: Option<Partial>,     // H13: at most one; replaces the per-link `Reassembler`
    stall: link_stall::StallRun,  // H11 (pure `stall_step`, moved from transport/link_stall.rs)
    up_sent: bool,
    send_gate: Arc<tokio::sync::Mutex<()>>,
}
```

- **Dial (H12).** If no identity is known: `Unreachable`. If `has_path`: `connect_awaited` with
  `dial_timeout_with_path`. Otherwise `request_path` and poll `has_path` for up to `path_seek_budget`
  (memo of 1024 destinations, 20 s minimum interval), then `connect_awaited` with
  `dial_timeout_no_path`. On success, record `initiator = Some(true)` and the dialled destination in
  `Rec` **before** returning, so a lost `LinkEstablished` still gives the right `Up`.
- **Events (H5).** `emit` stays `send().await` into a 1024-deep channel, because its only consumer
  (`run_links`) never blocks, so it drains at memory speed. `ControlPlaneOverflow` runs `reconcile()`
  and counts `link_control_overflow`. `LinkStale` and `LinkRecovered` are counted, not acted on.
  Leviculum's own stale close arrives as `LinkClosed`.
- **Reaper (H4).** Every `clamp(idle / 4, 250 ms, 30 s)`:
  1. Reconcile: for each record with `!node.link_is_established(id)`, set `gone_since` on first sight.
     Once it is at least 2 s old, remove the record, emit `Closed`, and count `link_vanished`.
  2. Idle: if `last.elapsed() >= idle`, close when `idle_seen == Some(last)` (second observation);
     otherwise set `idle_seen = Some(last)`.
- **Send (H11, H13).** Per fragment, `timeout(3 s, handle.send(frag))`. A landed fragment stamps
  `last` and records "landed". At the end of the message, `stall_step(run, landing, now,
  peer_alive)`.
  - A `Dead` verdict on a direct link (Group 3's `path_of == Direct`) calls `retire_direct` and resets
    the run.
  - A `Dead` verdict on any other link calls `close` and counts `link_stalled`.
  - `SendStalled` is still returned for the one message.
  - `bytes_delivered` comes from leviculum's per-link stats (`LST` docs, "the peer's own
    acknowledgements count too").
- **Reassembly (H13).** `on_data` keeps one `Partial { msg_id, total, got, bytes }` per link. A
  fragment of another `msg_id` replaces it (`link_reassembly_torn`). A node-wide `AtomicUsize` of
  partial bytes is checked before growing a partial; past the budget, the oldest partial node-wide is
  dropped (an index by start time in `Table`).
- **Builder (H16).** `.link_keepalive(clamp(secs, 5, 360))`,
  `.control_channel_capacity(effective)`, `.data_channel_capacity(1024)`,
  `.max_links(Some(layer_max_links))`.
- **Suspend (H15).** `suspend()`: set `suspended` (sends refuse), close every record through the
  node, sleep 100 ms, `stop_shared`. `resume()`: rebuild and start, wait up to 5 s for an interface,
  emit `LinkEvent::Resumed`, which the node driver turns into `DialEvent::NetworkChanged`.
  `LinkError::Suspended` (token `link_suspended`) is added to `link.rs`.

`link.rs` additions: `LinkError::Suspended`, `LinkEvent::Resumed`. Group 3 adds `path_of`,
`retire_direct` and the direct events; H11 calls `retire_direct` through the same type.

### c.2 `mesh::dialer` (H1, H3, H6, H7)

```rust
pub struct DialerConfig {
    // ... as now ...
    /// A link must stay attributed this long before its peer's failures are forgiven (H7).
    pub stable_ms: u64,           // 60_000
}

pub enum DialEvent {
    // ... as now ...
    /// A raw link from a dial closed before it was attributed (H6).
    RawClosed { destination: [u8; 16], now_ms: u64 },
    /// The host's network changed, or the node resumed (H3).
    NetworkChanged { now_ms: u64 },
}
```

- **`DialResult{ok: true}`**: the peer becomes `raw = true`. It stays `in_flight`-like for the pick
  (`p.raw` excludes it from `pump`), and the 1 s grace goes. Cleared by `LinkAttributed` (`raw =
  false`) or by `RawClosed` (treated as a failed `DialResult`: `fails + 1`, backoff, give up at 8).
  This needs the node driver to tell the dialler when a dialled raw link closes unattributed. It knows
  that from `LinkSession`'s `Closed` state before `Ready`.
- **`LinkAttributed`**: record `attributed_ms`; do **not** reset `fails`; set `change_pending = true`
  (H1's link-up announce, coalesced by `announce_min_gap_ms`).
- **`LinkClosed`**: if `now - attributed_ms >= stable_ms`, reset `fails = 0` and redial after
  `backoff(0)`. Otherwise `fails += 1`, redial after `backoff(fails - 1)`, and give up at 8 for a
  non-preferred peer.
- **`NetworkChanged`**: announce at once (inside the gap), and for every peer with no link set `fails =
  0`, `next_try = now`, `dropped = false` if preferred.
- Bounds unchanged: `seen_cap` 4096, `max_links`, `max_dials_in_flight`. `raw` adds no table.

### c.3 `mesh::admit`, a new pure core (H8, H9)

```rust
pub struct AdmitConfig {
    pub max_raw_links: usize,          // 1_024
    pub max_unattributed: usize,       // 512
    pub unattributed_ttl_ms: u64,      // 120_000
    pub window_ms: u64,                // 10_000
    pub stranger_node_per_window: u32, // 256
    pub standing_node_per_window: u32, // 2_048
    pub per_stranger_key: u32,         // 16
    pub per_standing_key: u32,         // 64
    pub decap_permits: usize,          // max(1, min(4, cores / 2)), set by the caller
    pub keys_tracked: usize,           // 4_096 (rate_limit.rs's fair eviction: charge the largest)
}

pub enum AdmitEvent {
    RawUp { link: LinkHandle, now_ms: u64 },
    /// The responder opened the first handshake message and has the claimed key id;
    /// `standing` = the store holds a route for it.
    HandshakeClaim { link: LinkHandle, key: PeerRef, standing: bool, now_ms: u64 },
    Keyed { link: LinkHandle, attributed: bool, now_ms: u64 },
    Promoted { link: LinkHandle },
    Closed { link: LinkHandle },
    Tick { now_ms: u64 },
}

pub enum AdmitAction {
    Allow { link: LinkHandle },        // the handshake may take a decap permit
    Close { link: LinkHandle, token: &'static str },
    WakeAt { now_ms: u64 },
    Count { token: &'static str },
}

pub struct Admission { /* raw: BTreeMap<(u64, LinkHandle)>, unattributed: same, windows, key ledger */ }
impl Admission {
    pub fn new(cfg: AdmitConfig) -> Self;
    pub fn on(&mut self, ev: AdmitEvent) -> Vec<AdmitAction>;
}
```

- **Wiring.** `run_links` owns one `Admission` (single consumer, no lock) and feeds it from each
  `LinkTask` through a bounded control channel (`try_send`, overflow counted). `HandshakeClaim` comes
  from the existing two-call `accept` (`peer.rs` "How the sync lookup meets the async store": the
  first call records the claimed key id). The decap permits are a `tokio::sync::Semaphore` held only
  across the CPU step of `accept` and `promote`.
- **Rate limiting** uses `src/rate_limit.rs` (the survivor) as the per-key ledger. It is the one
  limiter, with fair eviction and the clock passed in. That closes TRANSPORT_INVENTORY finding 8 ("no
  transport limiter uses it").

### c.4 `mesh::peer` (H2, H5, H10, H18)

- `NodeIdentity.hello` becomes `hello: watch::Receiver<Arc<[(RowId, Arc<[u8]>)]>>`. `LinkSession::new`
  takes the current value. The node driver re-reads the own rows from the store (`own_rows()`) on
  start and on every own-row admission it makes (route supersession, roster change), then publishes
  them. That is a store read, never a build: plan rule 2 holds.
- `run_links`: `LinkEvent::Closed` sends `Input::Closed` with `try_send`. If that is full, the task is
  already being closed for backlog, so drop the tx (the task's `rx.recv()` then returns `None`, which
  is `Closed`). `LinkEvent::Announce` goes to the dialler handle (H5).
- `LinkTask::send_frame` and `SendRaw`: on `Err`, `self.layer.close(self.link).await` before
  `done = true` (H18). `SendStalled` from the layer is not an error that ends the session; only the
  layer's stall verdict closes (H11).
- The node driver starts `run_peer` only when `state` reads `Attributed` (H10).

### c.5 Source gates (H14)

- `tests/source_gates.rs` gets `no_span_guard_is_bound_in_src_790`, moved verbatim from
  `SCH:4037-4083`.
- `#![deny(clippy::await_holding_lock)]` goes in `src/lib.rs`.

### c.6 What is dropped, with the reason

- The pools, `link_in_flight`, `LinkClaim`, `dial_gate` and its asserts, `pool_idle_cap`,
  `shrink_identity_pool`, `outbound_ship_active` and the `sent_resource_progress` busy marks. All of
  these existed because of one Resource per link. The new layer sends no Resources.
- The seal's before-keys and attribution holds (`LS:161-213`, except the two link-count bounds, which
  move to c.3). The new layer is ordered end to end (F6).
- The LXMF-serve reaper exemption: LXMF is retired.
- The A/V and punched-under-call exemptions: calls only.
- The `test_unannounced` seam (`RET:12622-12627`): the pure dialler is driven directly.
- `explicit_destination` (F16).
- `link_last_inbound_at` in whole seconds and the end-of-second reading (`RET:14092-14116`): the new
  stamp is an `Instant`.

## (d) Tests (named as sentences)

`Dialer` (pure, `dialer/tests.rs`):
1. A pinned seat announces at start and every period like any node.
2. An attributed link triggers one announce, and ten link-ups within ten seconds trigger one.
3. A destination with a raw link from a successful dial is not dialled again until that link is
   attributed or closes.
4. A raw link that closes before attribution counts as a failed dial and backs off exponentially.
5. A link that attributes and closes within sixty seconds, repeatedly, is redialled at a doubling
   delay up to five minutes, and a non-preferred peer is given up after eight.
6. A link that stayed attributed for sixty seconds and then closed is redialled after the base delay
   with its failures forgiven.
7. A network change announces at once inside the gap and clears every backoff of a peer with no link.

`Admission` (pure, `admit/tests.rs`):
8. The 1,025th raw link closes the oldest raw link, never a keyed one.
9. The 513th keyed unattributed link closes the oldest unattributed link, never an attributed one.
10. An unattributed link closes 120 seconds after keying, and a promoted one does not.
11. A stranger key past 16 handshakes in a window is refused, and a key with standing gets 64.
12. Node-wide, the 257th stranger handshake in a window is refused while handshakes with standing
    still pass.
13. The key ledger never exceeds 4,096 keys, and a flood from one key evicts that key's own entry
    first.

`RnsLink` (loopback over leviculum, `rns/tests.rs`):
14. A quiet link is closed by the responder and by the initiator on the same bound, and each end's
    dialler sees it closed.
15. A link is reaped only on the second idle observation.
16. A message whose fragments outlast the idle bound is not reaped mid-send.
17. A link the node dropped without an event is removed after two seconds and reported closed.
18. A control-plane overflow runs a reconciliation pass at once.
19. A dial whose link-established event is lost still reports the link up as the initiator, with the
    dialled destination.
20. A dial whose establishment retried under a new wire id gives exactly one handle and one up event.
21. A fragment of a new message discards the link's partial message and counts it.
22. Partial messages across many links never hold more than the node-wide budget.
23. A link that lands nothing on three sends is closed and the next dial opens a new one.
24. A slow link that lands some fragments of every send is never closed.
25. A landed send resets the stall run, and a message from the peer within two seconds holds a stall.
26. A dial with a path held waits thirty seconds, and a dial with no path seeks for three seconds and
    then waits five.
27. The node is built with a 30-second keepalive, the configured control capacity, a 1,024-deep data
    plane and a bounded link table.
28. Suspend closes every link at the peer before the node stops, and resume announces.

`peer.rs` and the node driver:
29. A link brought up after the node's roster changed hands the new roster in its hello without a
    restart.
30. A link task that stops on a send error closes the link, and the dialler redials.
31. A slow link task never stops the link layer's event pump, and other links keep delivering.
32. No replication frame leaves a first-contact dialler before its link is attributed, and its first
    advertise is sent after the promotion, not thirty seconds later.

Source and build:
33. No tracing span guard is bound anywhere in src.
34. Holding a std mutex guard across an await fails the build.
35. The largest statement plus its row frame header fits one link message.

Mesh witness (`tests/`, three nodes over `RnsLink`, one a seat):
36. A fresh node that reaches an owned, pinned seat keys with it and receives its route row on the
    first link, whatever the seat's owner state.
37. A dialler that never closes its links does not grow the responder's link table past its caps (the
    old peer behaviour against the new responder, with a gauge per direction).

## (e) Open questions

- **G1.1 What may `dial_hints` hold?** Plan 3.2 lists `dial_hints` "where the node has them". Under
  the 2026-10-13 ruling a signed row must not hold a roaming address. Is a seat's stable public TCP
  endpoint the only permitted content, and is a device's entry always empty? (Owner or CC.)
- **G1.2 Seat link capacity.** `DialerConfig::max_links` defaults to 64. A seat that devices dial in
  to needs far more. 46 bounded peers at 4,096 (`RET:1261`) under leviculum's 1,024 alarm. What should
  the seat profile's `max_links` be? 1,024 matches leviculum's envelope. (Owner, sizing.)

## (f) Build tasks

| # | Task | Module | Depends on |
|---|---|---|---|
| H-T1 | `RnsConfig` knobs and builder calls (H16); delete `explicit_destination` (H17); tests 27 | `mesh::rns` | none |
| H-T2 | Reaper: reconcile, second observation, per-fragment stamp, overflow pass (H4); tests 14-18 | `mesh::rns` | H-T1 |
| H-T3 | Dial path: path-aware timeouts, path seek memo, `initiator` and destination recorded at dial (H12, F5); tests 19, 20, 26 | `mesh::rns` | H-T1 |
| H-T4 | Reassembly: one partial per link, node-wide budget (H13); tests 21, 22, 35 | `mesh::rns`, `transport::frame_fragment` | none |
| H-T5 | Stall guard: move `link_stall.rs` to `mesh::stall`, wire into `send` (H11); tests 23-25 | `mesh::rns`, `mesh::stall` | H-T2; Group 3 T1 for `retire_direct` (until then, close only) |
| H-T6 | `Dialer`: raw tracking, stable-link forgiveness, link-up announce, `NetworkChanged` (H1, H3, H6, H7); tests 1-7 | `mesh::dialer` | none |
| H-T7 | `Admission` pure core (H8, H9) over `rate_limit.rs`; tests 8-13 | `mesh::admit` | none |
| H-T8 | `peer.rs`: live `Hello` watch (H2), non-blocking pump (H5), close on send error (H18), `Admission` and decap-permit wiring; tests 29-31 | `mesh::peer` | H-T7 |
| H-T9 | Node driver: `run_links` to `Dialer` (announces, attributed, raw closed, network change), replication start at `Attributed` (H10); test 32 | node driver | H-T6, H-T8 |
| H-T10 | Suspend and resume (H15); test 28 | `mesh::rns`, node driver | H-T1, H-T9 |
| H-T11 | Source gates (H14); tests 33, 34 | `tests/`, `lib.rs` | none |
| H-T12 | Mesh witnesses 36, 37 | `tests/` | H-T2, H-T6, H-T8, H-T9 |

H-T1, H-T4, H-T6, H-T7 and H-T11 start at once. H-T2 and H-T3 follow H-T1. H-T5 follows H-T2. H-T8
follows H-T7. H-T9 joins the dialer and peer work. H-T12 is last.

---

# Group 2: traffic shaping (the shaped tier) on the new link layer

Read-only design. Sources: `138f5afa` in /home/emoore/CIRISEdge-saf (abbreviations: `LSH` =
`src/transport/link_shaping.rs`, `RET` = `src/transport/reticulum.rs`, `SRF` =
`src/transport/shaping_referral.rs`, `EGC` = `src/replication/egress_class.rs`), survivors on
`work/47.0`, the new mesh on `s47/peer` / `s47/link`, and the normative text in
~/CIRISConstitution `constitution/part_5_transport_substrate.md` lines 981-1055 (CC 5.4.3, cited `CC
5.4.3 ¶<topic>`).

---

## (a) Findings

### a.1 What was shaped, and what never was

- Only identity-plane links were offered shaping: `shaping_applies_to(LinkPlane::Identity)`
  (RET:638-640). A/V links and scoped (derived-address) links never entered the shaper on either end.
  Witness `only_the_row_plane_is_shaped_and_av_legs_never_are` (RET:650).
- A shaped link is one direct hop. A link a forwarder carries is offered nothing
  (`offer_withheld`, RET:1556-1572 → `link_is_forwarded`, RET:574-583: no punched interface and
  `hops_to(dest) > 1`). A link that later moves onto a punched interface is offered then
  (`shape_after_direct`, RET:1578-1607). A shaped link that falls off its direct path closes
  (`close_shaped_off_direct`, RET:1610-1623, token `link_shaping_direct_lost`). CC 5.4.3 ¶"A shaped
  link is one hop".
- Bulk never rides a shaped link: a message over `SHAPED_ROW_MAX_BYTES` = 64 KiB (LSH:509) or bulk by
  kind (`BULK_MESSAGE_TYPES`, LSH:495-500, parsed out of the JSON envelope head, LSH:523-537) left for
  an unshaped link (`needs_bulk_plane`, LSH:3662-3673; `reply_link_for`, RET:11206-11232). A message of
  more cells than one window's real budget was refused `BulkBeyondReach` (LSH:1802-1808). The slow path
  (bulk in shaped fragments) was removed by CC rc17 (`FSD/PRIVACY_MODES.md` §2.3 banner).
- The owner's ruling (memory `project-three-mesh-traffic`, 2026-11-06) and CC 5.4.3 ¶"Who holds shaped
  links": shaped links carry identity and consent rows, the public set, cover, tier packets and proxy
  traffic; **chat and files ≤ 64 KiB ride a shaped link only when one end is shaped-only**; every other
  pair's chat and bulk cross a direct unshaped link even beside a shaped one. That split (`choose_link`)
  was planned for 44.2 and **not found** in 138f5afa (grep `choose_link`, "one end is shaped-only" over
  `src/`: no hits). What the old code did was: rows ≤ 64 KiB prefer the shaped link (RET:11206-11232).

### a.2 The cell, the rate and the budget

- Frame (cell) size: `SHAPED_FRAME_BYTES` = 1,400 B before the seal, header included, or the link's
  channel payload MDU when smaller (LSH:89, `shaped_frame` LSH:1209-1212). One constant, never
  negotiated upward; `agree` takes the smaller of two offers (LSH:1301-1320). CC 5.4.3 ¶"Fixed frame
  size". Wire cost factor 1.154 at 1,400 B (`wire_factor`, LSH:103-109: 26 B seal + 107 B packet header
  + 83 B proof).
- Budget classes and byte rates (LSH:222-240, `default_bytes_per_s`): `phone-cellular` 350 B/s,
  `phone-wifi` 1,400, `home` 2,800, `server` 7,000, `seat` 33,000 (LSH:244-249). ρ = 0.5 everywhere, W
  = 600 s except `phone-cellular` 3,600 s (`ShapingPolicy::for_class`, LSH:975-1001). Same table in CC
  5.4.3 ¶"Fleet defaults".
- λ = bytes/s ÷ cell. At 1,400 B: server 5/s (mean gap 0.2 s), home 2/s (0.5 s), wifi 1/s (1 s),
  cellular 0.25/s (4 s), seat 23.6/s (42 ms). Offer encodes λ as `rate_milli` with floor `MIN_LAMBDA`
  0.001 (LSH:66); `MAX_WINDOW_S` 86,400 (LSH:71, so a peer cannot switch the budget off by naming a huge
  W, since `agree` takes the longer W); `MIN_FRAME_BYTES` 96 (LSH:73).
- Real-cell budget per window: `ceil(ρ·λ·W)` (`Agreement::reach_frames`, LSH:1274-1287): server 1,500,
  home 600, wifi 300, cellular 450, seat 7,071. Lane queue bound `queue_bytes_for` = reach × body,
  never below 64 KiB (LSH:1589-1594): about 2.1 MB / 835 KB / 418 KB / 626 KB / 9.8 MB.
- Emission (`next_emission`, LSH:2023-2120): at each Poisson fire, if under budget take the head body
  (contact lane first), else a cover cell; a newly queued body never moves the timer ("the timer is the
  timer", LSH:2041-2047). Deadlines are on the Poisson process's own arrival times, so a late wake
  catches up, and a stall longer than W restarts from now (`schedule_next`, LSH:1704-1730; this fixed
  CIRISEdge#905, real share 0.35-0.39 at ρ 0.25 on one core).
- Pad is random so cover plaintext never repeats (LSH:1424-1426). Cover/real discriminator is inside
  the seal (`KIND_COVER`/`KIND_REAL`/`KIND_MULTI`, LSH:52-56). CC 5.4.3 ¶"Uniform AEAD framing".
- Cell layout `SHPF ‖ ver ‖ kind ‖ len u16 ‖ body ‖ pad` (LSH:50, `wrap` LSH:1395-1430, `wrap_multi`
  LSH:1434-1463 for coalesced bodies). Larger messages were cut into `CFRG` fragments sized to the cell
  body first (RET:664-673 `send_mdu`).
- The shaper sat **above** the seal: each cell was sealed on `Lane::Channel` and sent
  (`spawn_shaper_task`, RET:19819-19905). Inbound, after the seal opened, cells were unwrapped; any other
  lane on a shaped link tore the link down (`shaped_inbound`, RET:19121-19200).

### a.3 Negotiation (in the old key exchange's wake)

- Offer `SHAP ‖ ver ‖ class ‖ frame_bytes u16 ‖ rate_milli u32 ‖ rho_milli u16 ‖ window_s u32`,
  exactly 18 B (`OFFER_LEN`, LSH:48; codec LSH:1154-1206). Sent by the **dialler** right after keying
  (`offer_shaping`, RET:15625-15720), on the contact lane; the responder only ever answered an offer
  (`handle_shaping_offer` RET:19344-19455, `answer_shaping_offer` RET:19231). Both ends compute
  `agree` (min rate at the agreed frame, min frame, min ρ, max W; LSH:1301-1320). Either side `off` →
  unshaped; never half-shaped (CC 5.4.3 item 2).
- The dialler waited `OFFER_ANSWER_BUDGET` 10 s (LSH:1527) for the answer; none → unshaped (or closed
  under `require_shaped_links`). Because the two ends installed shapers at different instants, a bare
  frame inside 10 s of install was accepted (`in_transition`, LSH:1898-1900; RET:19149-19161).
- Gap found by the owner's own FSD: a peer that dials and sends **no** offer leaves even a shaped-only
  responder unshaped (`FSD/PRIVACY_MODES.md` §3.4 table, row 3).
- CC 5.4.3 item 1 now says "immediately after the E1 handshake, under its keys". The old CTKX is gone,
  so negotiation must be a sealed control frame after keying (section c).

### a.4 Reciprocal per-link shaping, the bound and the share

- Both directions at the agreed rate, always (`agree` symmetric; witness
  `agreement_is_the_conservative_of_the_two_and_symmetric`, LSH:3820).
- **The bound**: at most 8 shaped links (`NODE_CAP_LINKS`, LSH:757), each at the full class rate
  (`ShapedSharePolicy::BoundedWithFloor`, default, LSH:380-397, set in `for_class` LSH:993-996). `seat`
  links sit outside the eight (`rebalance`, LSH:2970-3013). Layer reserve 4 (LSH:754) only while the
  Anonymous Tier runs (47.1). Past the bound: a node that is shaped-only or anonymous refuses with
  `HomeElsewhere` + referrals; any other node answers `off` and the link runs unshaped
  (`offer_for_answer` LSH:3219-3236, `past_bound_answer` LSH:3362-3372, `refuses_past_bound`
  LSH:3342-3345). A dialler past its own bound offers nothing (`offer_withheld`, RET:1568-1569).
  Displacement (CIRISEdge#939): **not built**; a higher-class newcomer at a full node is refused
  (LSH:358-359).
- `DivideNoFloor` (cap ÷ N) is kept only as a non-conformant comparison arm (LSH:380-386); prior art
  says it publishes N (memory `reference-shaping-prior-art`). **Drop.**
- **Shaping is always available on a direct link** (`CLM-shaping-offered-never-refused`): an `off` node
  asked by a shaping peer answers at its own device class (`answer_asked`, LSH:3243-3268) and closes
  that link `DEFAULT_ASKED_IDLE_TTL` 10 min after its last **real** cell either way, spread by up to
  +10 % from the link id (`asked_links_idle` LSH:3303-3325; checked every `ASKED_IDLE_STEP` 15 s,
  RET:19782-19815). Cover renews nothing (witness `a_link_asked_of_an_off_node_closes_ttl_past_its_last_real_frame`, LSH:3965).
- `seat` class only when both ends hold a serve seat proved from the signed roster (`set_seats`
  LSH:2796, `is_seat_link` LSH:2873; seat offer LSH:1088-1104). A seat beside a non-seat runs at the
  non-seat's class by min-of-two. Seat lost from the roster → link closes to renegotiate
  (`refresh_seats`, RET:19734-19750).
- Runtime class change (a phone Wi-Fi ↔ cellular): links whose agreement the new offer no longer
  carries close to renegotiate (`set_policy` LSH:2727; witness
  `a_class_change_at_runtime_keeps_the_opt_in_and_closes_what_no_longer_fits`, LSH:4363).
- Fleet defaults: on for `server`, opt-in elsewhere, per network on a phone (`FLEET_DEFAULTS`
  LSH:434-469, `DeviceState` LSH:812-958). Host policy, not core.
- Per-peer "does it shape" facts bounded at 4,096 (`PEER_SHAPING_FACTS_MAX`, LSH:2381).

### a.5 Priority inside a shaped link

- Two lanes (CIRISEdge#962, LSH:546-560): `Contact` (bootstrap-plane rows, consent grants, owner
  bindings, retractions, key registrations, the link's own control) before `Sync` (everything else). At
  most `CONTACT_RUN_MAX` = 3 contact-only real cells in a row while sync waits (LSH:565), so contact is
  at most 3/4 of real cells (witness `a_contact_flood_does_not_starve_the_sync_lane`, LSH:5347).
  Measured motive: shaped first contact +40 s behind an 11k-row serve (LSH:543-545).
- The lane was read by **parsing the JSON envelope and the row's attestation JSON**
  (`Lane::of` LSH:629-634, `is_contact_attestation` LSH:713-751). Forbidden under rule 2 of the cut.
- `EGC` (egress classes FIRST vs BULK by row-dimension prefix, EGC:1-80) is the egress budget's
  classifier, a second priority scheme with a different classifier (TRANSPORT_INVENTORY.md row "Shaped/bulk
  split"). It also parses rows. Its rule worth keeping: **a class edge cannot place is FIRST, never
  bulk** (EGC:9-13).

### a.6 Load ladder and levers versus the shaper

- `load_ladder.rs` (work/47.0, survivor): tier ≥ 1 `admits_new_shaped_links() == false` (Admit-close:
  no new shaped link for a peer owed nothing, zero slots reported); tier 2 `closes_shaped_links()`
  (lines 137-157 of the survivor). Peers kept: `PeerObligation::{OwnDevice, Seat, SendSet}` and
  `Unresolved` (a failed read sheds nothing) (`keeps_shaped_link`, survivor lines 257-293).
- Old driver: tier-2 shed closes the **newest** shaped link a peer dialled here, one per
  `SHAPED_SHED_STEP` 1 s, never a link this node dialled, never a seat or owner link
  (`next_shed` LSH:2518-2529, `shed_candidates` LSH:2575-2595, `run_shaped_shed` RET:19763-19779).
  A load refusal is the bound's refusal, with referrals (LSH:2508-2513, witness
  `a_load_refusal_is_the_bounds_refusal_and_installs_nothing` LSH:5796).
- **Cover is never shed and no lever touches a shaper's rate** (`FSD/PRIVACY_MODES.md` §6.12; witness
  `no_tier_moves_a_shapers_rate_and_cover_goes_on`, LSH:5908). Thinning cover would publish load.
- `load_levers.rs` (Walk, Page, Bulk; survivor) never touch the shaper (grep `shap` in the survivor: no
  hits). `stretch` ×1/×4/×8 applies to replication rounds, not cells.
- `egress_budget.rs` (survivor): shaper emissions were never charged (TRANSPORT_INVENTORY.md finding
  2: `.send()` at RET:19493 not `send_as(scheduler_class())`). `runtime_budget.rs` is thread count:
  unrelated to shaping.

### a.7 Timing coupled to the gap

- Replication on a shaped link: per-wait timeout ≥ `PACING_WAIT_GAPS` 28.4 gaps (the p99 of a
  12-cell reply), round interval `PACING_INTERVAL_GAPS` 31.41 gaps (`replication/scheduler.rs:1402-1405`).
  (The 44.1 release notes' "7.75 / 4.74" are the 16 KB-frame values, superseded.)
- A queued row waits for its last cell to leave, capped at `row_leave_cap` = max(60 s, p99 of a
  64 KiB row's cells + 5 s) (LSH:1840-1846, `ROW_LEAVE_MAX` 60 s LSH:2387, margin 5 s LSH:2390,
  `p99_gaps(n) = n + 4.74√n` LSH:2395). Then retract the unsent cells and retry (`wait_row_left`
  LSH:154-177). This existed because the old dispatcher counted "Delivered" on enqueue; a reaped link
  lost rows (release notes 44.1).
- The link reaper widened a shaped link's idle bound to max(bound, 4.74 gaps) so it would not reap a
  live shaped link between cells (RET:4755-4762). Default pooled-link idle bound 120 s
  (`DEFAULT_LINK_POOL_IDLE_BOUND`, RET:29361).
- A peer refused at a bound is not offered again for `BULK_DIAL_NEGATIVE_TTL` 2 min (RET:353,
  `row_recently_homed_elsewhere` RET:11170-11178).

### a.8 Referral

- `SHRF` frames, JSON body: action (`Refused`; `Move` reserved for #939) and up to `MAX_REFERRALS` 3
  route answers (each the referred node's signed route row and key record) (SRF:1-110). Bounds:
  `MAX_REFERRAL_BYTES` 96 KiB, `REFERRAL_BUILD_BUDGET` 2 s, `REFERRAL_CANDIDATE_READS` 8. Sent
  **before** the refusal answer (the dialler closes on the answer). Ranked by reported free slots, ties
  random, a seat only as last entry (SRF:24-31). A node reports slots only while its relay offering is
  on; a client-only phone never (LSH:3040-3060; witnesses at `tests/link_shaping_e1.rs:1825-1985`).
- Free slots ride the in-band capability body `SHCP ‖ ver ‖ free_slots` (LSH:1226-1244), which also
  announced multi-body packing to newer peers.
- CC 5.4.3 ¶"A refusal is never bare" and ¶"What a referral names" (slots plus the node's live count of
  unsolicited inbound dials; never an attestation). The inbound-dial count: **not found** in 138f5afa
  (grep `inbound_dials`, `unsolicited` in LSH and SRF). "Every refusal may refer" (44.2): **not found**
  outside the shaping bound.

### a.9 Accidents and workarounds to drop

| Old | Why it existed | Verdict |
|---|---|---|
| `in_transition` 10 s bare-frame window (LSH:1898) | Ends installed shapers at different instants | **Drop**: section c switches each direction at one byte on an ordered link |
| Unanswered offer → run unshaped (RET:15700-15720) | 43.x peers had no shaping | **Drop**: no older peers; a missing answer is a fault |
| Seat travels as `server` byte (LSH:285-291) | 43.x peers | **Drop**: `seat` is its own byte; proof is local |
| `SHCP` capability gate for multi-body (LSH:56-62, LSH:1918) | 43.x peers | **Drop**: packing is always on in the new cell |
| `link_shaping_frame_too_large` drop (RET:19869-19886) | Cell + seal could exceed the Channel limit | **Drop**: cell size is computed from `part_size − SEAL_OVERHEAD` |
| JSON lane and bulk classifiers (LSH:515-751) | Envelope-era | **Drop**: class from the producer and the store |
| `DivideNoFloor` (LSH:380) | Comparison arm | **Drop** |
| `wait_row_left` / `retract` / tickets (LSH:154-177, 1931-1949) | Old dispatcher booked "Delivered" on enqueue | **Drop**: the new replication is want-driven; a lost cell is re-wanted |
| Test seams `test_frame_cap`, `test_old_peer`, seat prefixes (LSH:2336-2343, 3471-3480) | No pure core | **Drop**: drive the pure core directly |
| Slow path `bulk_on_shaped` | Removed by CC rc17 | Stays removed |

---

## (b) The rules

S1. **One plane per link.** Only an identity-plane link is ever shaped. A/V, bulk and (47.1) scoped
links never are, at either end.
S2. **One hop.** A link is offered shaping only when the link layer reports it direct (not carried by a
forwarder). A shaped link that stops being direct closes (`mesh_shape_direct_lost`); the next dial
renegotiates.
S3. **Both directions or neither.** One agreement per link, computed identically at both ends from the
two offers. No half-shaped link exists at any instant.
S4. **Constant cell.** Every frame in either direction of a shaped link, after shaping starts, is one
sealed cell of exactly `cell_bytes + 26` bytes on seal lane Channel. `cell_bytes = min(1400,
part_size − 26)`, at least 96, the smaller of the two ends' values. Any other lane, or any message of
another length, on a shaped link closes it (`mesh_shape_wrong_frame`).
S5. **Poisson schedule.** Cells leave at Exp(λ) gaps, λ = agreed bytes/s ÷ cell_bytes, from an
OS-seeded CSPRNG per link. Each due time is the previous due time plus a fresh sample; a stall longer
than W restarts from now. Enqueueing never changes when the next cell leaves.
S6. **Budget.** At most `ceil(ρ·λ·W)` real cells per window W at each sender, counted locally; past it,
cover. Agreed ρ = min of offers, W = max of offers, W ≤ 86,400 s.
S7. **Classes and defaults** (CC table): cellular 350 B/s ρ 0.5 W 3,600 s; wifi 1,400; home 2,800;
server 7,000; seat 33,000; all others ρ 0.5 W 600 s. Agreed rate = min of the two offers' byte rates.
S8. **Seat.** Agreed class `seat` only when both ends offered seat and each end has proved, from the
store, that the other holds a serve seat. Seat links do not count toward the bound. A seat lost from the
roster closes its link to renegotiate.
S9. **Bound.** At most 8 shaped non-seat links (layer reserve 0 in 47.0, 4 with the 47.1 tier). Past
it: shaped-only node refuses (`Refused` + referral); any other node answers `off` and the link runs
unshaped. A dialler past its own bound offers `off`. Never run a link below its class.
S10. **Offered-never-refused.** A node that does not offer by default answers a peer that *asks*
(shaped-only flag) at its own device class, under the bound and the tier, and closes such a link 10 min
(operator-set) × (1 + 0.1 × u16(link_id[0..2])/65535) after the last real cell in either direction.
S11. **Negotiation is mandatory and bounded.** The dialler of an identity link sends exactly one offer
as its first sealed frame after it reaches `Attributed`; the responder answers exactly once. No answer
within 10 s, or no offer within 10 s of the responder's attribution → close (`mesh_shape_no_answer`,
`mesh_shape_no_offer`). A second offer closes.
S12. **Nothing rides before shaping resolves.** The link is handed to the layer above only after the
answer is sent (responder) or received (dialler). From the byte after its own offer/answer, each
direction carries only cells (if shaped).
S13. **Two lanes.** Contact before sync; at most 3 contact-only real cells in a row while sync waits. A
class the producer cannot place is contact.
S14. **Row size.** No message over 64 KiB (plus the frame header) enters a shaper, and no message of more
cells than the window's real budget; both refused by name, never fragmented onto the link.
S15. **Bounded queues.** Each lane holds at most `max(reach × body_capacity, 64 KiB)` bytes; a full lane
back-pressures the producer (retryable), never drops a queued message.
S16. **Load.** Tier ≥ 1: no new shaped link for a peer owed nothing (its offer is answered as at the
bound), zero slots reported at once. Tier 2: close the newest peer-dialled shaped link of a peer owed
nothing, one per 1 s; never a link this node dialled, a seat link, an own-device link, or a peer whose
obligation read failed. No tier and no lever changes λ, ρ, W or cover.
S17. **Real-idle.** Cover renews nothing. A shaped link's idleness is measured on real cells only, by
the shaper (the link layer cannot tell cover from real).
S18. **Runtime class change.** A link whose agreement the node's new offer no longer covers closes to
renegotiate; others stay.
S19. **Referral.** A refusal is preceded by at most one referral frame naming up to 3 nodes (≤ 96 KiB),
built within 2 s from at most 8 candidates, ranked by reported free slots with random ties and a seat
only last. Only nodes whose relay offering is on report slots; a client-only node reports none.
S20. **Facts bounded.** Per-peer shaping facts ≤ 4,096; peers refused at a bound are not re-offered for
2 min.
S21. **Timers follow the gap.** On a shaped link the replication want timeout is at least 28.4 gaps and
any periodic re-advertise at least 31.41 gaps.

---

## (c) The new design

### c.1 Placement: between the frame codec and the seal

The shaper takes encoded mesh frames (the bytes `Frame::encode` produces) and produces cell
plaintexts; `LinkSeal::seal(Lane::Channel, cell)` seals each; `LinkLayer::send` carries one sealed cell
as one message. Inbound, `LinkSeal::open` then `Shaper::on(Cell)` then `Frame::decode`.

Why not between the seal and the link layer, judged by what an on-path observer sees:

1. **Cover must be inside the AEAD** (CC 5.4.3 ¶"Uniform AEAD framing"). Below the seal the shaper
   would have to make cover that opens: it would need the link keys, so it would be a second seal.
2. **Padding below the seal leaks the size.** Padding a sealed frame after the tag needs a cleartext
   length to strip it, which is the size channel shaping closes.
3. **Seal counters are cleartext** (`0x02 ‖ phase ‖ counter u64 ‖ ct ‖ tag`, seal.rs header). The seal
   keeps one counter per lane. Cells on two lanes would show two interleaved counter runs and so reveal
   the mix. All cells therefore ride one lane, Channel, and the counter an observer reads increases by
   exactly one per cell, cover or real.
4. The seal already refuses oversize frames before work, and the receiver opens before parsing, so a
   forged cell costs one tag check.

What the observer sees on a shaped link: Reticulum packets each carrying one Channel message of exactly
`cell_bytes + 26` bytes, at Poisson times of rate λ in each direction, plus the Channel's proofs
(constant size, one per packet) and keepalives. Retransmissions show loss, not content.

**rns.rs constraint:** a message that fits one Channel message goes whole (rns.rs `send`). So
`cell_bytes + SEAL_OVERHEAD (26) ≤ part_size(link)` must hold, which S4's formula guarantees. A sealed
cell begins `0x02`, never `CFRG`/`CNAK`.

### c.2 Modules

- `src/mesh/cell.rs`: cell and control-frame codecs (pure, allocation-bounded like `frame.rs`).
- `src/mesh/shaper.rs`: `Shaper`, the per-link pure core (schedule, budget, lanes, packing,
  reassembly, real-idle).
- `src/mesh/shaping.rs`: `ShapingBook`, the per-node pure core (offers, agreement, bound, seat, asked
  links and their TTL, tier shed, slots, peer facts, referral ranking).
- Changes in `src/mesh/peer.rs` (link-open plane byte, negotiation step, cell path in `LinkTask`),
  `src/mesh/link.rs` (`is_direct`), `src/mesh/rns.rs` (implement it), `src/mesh/replicate.rs` (shaped
  timings, size cap), `src/store_port.rs` (three verbs, c.8).

### c.3 Wire layouts (all integers big-endian)

**Link-open, version 0x02 (peer.rs `CLNK`)**: `CLNK ‖ 0x02 ‖ nonce[16] ‖ dialler_dest[16] ‖ plane u8`
= 38 B exactly. `plane`: 0 identity, 1 bulk, 2 av. Both ends know the plane before keying, so S1 needs
no guess. Any other plane byte closes (`mesh_peer_link_open_malformed`).

**Offer / answer `CSHO`**, a plain sealed Channel message (not a cell, not a `Frame`), exactly 20 B:

```text
off  len  field
0    4    magic "CSHO"
4    1    version 0x01
5    1    kind: 0 offer (dialler), 1 answer (responder), 2 refused (responder; S9/S16)
6    1    class: 0 off, 1 phone-cellular, 2 phone-wifi, 3 home, 4 server, 5 seat
7    1    flags: bit0 shaped_only (this end requires shaping: it "asks"); others 0
8    2    cell_bytes  (96..=1400 when class != off, else 0)
10   4    bytes_per_s (1..=1_000_000 when class != off, else 0)
14   2    rho_milli   (1..=1000 when class != off, else 0)
16   4    window_s    (1..=86_400 when class != off, else 0)
```

Validation: exact length; version; kind 0 only from the dialler, 1/2 only from the responder; class
≤ 5; field ranges as above; reserved flag bits zero. Any failure closes `mesh_shape_offer_malformed`.

**Cell** (plaintext, exactly `cell_bytes`; `ShapedCell`):

```text
0    1    kind: 0x00 cover, 0x01 data          (the CC's "type" byte, first in the sealed body)
1    1    version 0x01
2    2    used: bytes of segments that follow (0 for cover)
4    used segments, each:
          lane u8 (0 contact, 1 sync)
          flags u8 (bit0 first, bit1 last; a whole message sets both)
          len u16 (bytes of this segment's payload)
          [total u32, only when first && !last: the message's full length, ≤ MAX_SHAPED_MESSAGE]
          payload[len]
4+used    random pad to cell_bytes
```

One partly sent message per lane at a time (each lane is FIFO), so the receiver keeps at most two
reassembly buffers, each bounded by `total ≤ MAX_SHAPED_MESSAGE` = 64 KiB + 64 B of frame header.
Refusals close the link: segment past `used`, `used` past the cell, a `first` while a message on that
lane is open, a continuation with none open, a total over the bound, bytes past `total`
(`mesh_shape_cell_malformed`). This replaces `SHPF`, `KIND_MULTI` and `CFRG`-under-shaping.

**Slot report `CSHC`**, a mesh message carried inside cells on the contact lane, exactly 8 B:
`CSHC ‖ 0x01 ‖ free_slots u8 ‖ inbound_dials u16` (the CC's live count of unsolicited inbound dials in
the last hour, saturating). Sent once when shaping starts and whenever either value changes, no more
than once per 60 s.

**Referral `CSHR`**, a plain sealed Channel message sent just before a `CSHO` kind 2:

```text
"CSHR" ‖ 0x01 ‖ count u8 (0..=3)
per entry: free_slots u8 ‖ inbound_dials u16 ‖ n u8 (1..=8)
           n × ( row_id[32] ‖ len u32 (≤ 16 KiB) ‖ statement[len] )   -- key record, then route row
total ≤ 96 KiB
```

The statements are opaque signed rows the receiver hands to the store (as `Hello` statements are,
peer.rs rule 6) and then feeds each route's destination to the dialer as `WantPeer`. The store verifies;
edge vouches for nothing. This replaces the JSON `SHRF`. If the body passes the link's MAX_MESSAGE or
96 KiB, drop entries from the end, never the frame.

### c.4 `Shaper` (per link, pure)

```rust
pub const SHAPED_CELL_BYTES: u16 = 1_400;
pub const MIN_CELL_BYTES: u16 = 96;
pub const MAX_SHAPED_MESSAGE: usize = 64 * 1024 + 64;
pub const CONTACT_RUN_MAX: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Agreement { pub class: BudgetClass, pub cell_bytes: u16, pub bytes_per_s: u32,
                       pub rho_milli: u16, pub window_ms: u64 }
impl Agreement {
    pub fn lambda(&self) -> f64;                 // bytes_per_s / cell_bytes
    pub fn reach_cells(&self) -> u32;            // ceil(rho * lambda * W), >= 1
    pub fn mean_gap_ms(&self) -> u64;
    pub fn lane_queue_bytes(&self) -> usize;     // max(reach * body_capacity, 64 KiB)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellLane { Contact, Sync }

pub struct ShaperConfig { pub agreement: Agreement, pub seed: [u8; 32] }   // seed from OsRng

pub enum ShaperEvent<'a> {
    Start { now_ms: u64 },
    Enqueue { lane: CellLane, message: Vec<u8> },   // one encoded mesh frame
    Tick { now_ms: u64 },                            // at or after the last WakeAt
    Cell { plaintext: &'a [u8], now_ms: u64 },       // one opened inbound cell
    Stop,
}

pub enum ShaperAction {
    EmitCell { plaintext: Vec<u8>, real: bool },     // caller seals on Channel and sends
    Deliver { message: Vec<u8> },                     // a whole inbound mesh frame
    Refuse { token: &'static str },                   // enqueue refused: too large, beyond reach, lane full
    WakeAt { now_ms: u64 },
    Close { token: &'static str },                    // a malformed inbound cell
    Count { token: &'static str },
}

impl Shaper {
    pub fn new(cfg: ShaperConfig) -> Self;
    pub fn on(&mut self, ev: ShaperEvent<'_>) -> Vec<ShaperAction>;
    pub fn room(&self, lane: CellLane) -> usize;     // bytes free, for back-pressure
    pub fn last_real_ms(&self) -> u64;               // either direction
    pub fn queued(&self) -> (usize, usize);
    pub fn emitted(&self) -> (u64, u64);             // real, cover
}
```

State, all bounded: two lane queues (bytes ≤ `lane_queue_bytes`), two inbound reassembly buffers (≤
`MAX_SHAPED_MESSAGE` each), a ring of real-cell timestamps for the rolling window (≤ `reach_cells`
entries), `next_due_ms`, `contact_run`, ChaCha20 RNG. A `Tick` at or past `next_due_ms` emits exactly one
cell. If the tick is late by more than one gap it emits the cells owed up to `now`, but never more than
W's worth; past W it restarts from now (S5). `Enqueue` checks `message.len() ≤ MAX_SHAPED_MESSAGE`,
then cells ≤ `reach_cells`, then lane room, in that order; each refusal is named
(`mesh_shape_too_large`, `mesh_shape_beyond_reach`, `mesh_shape_lane_full`), and the last is retryable.
Packing fills a cell with as many segments as fit, contact first, with S13's run bound.

### c.5 `ShapingBook` (per node, pure)

```rust
pub enum BudgetClass { Off = 0, PhoneCellular = 1, PhoneWifi = 2, Home = 3, Server = 4, Seat = 5 }

pub struct ShapingPolicy {
    pub class: BudgetClass,          // the device's class
    pub offers_by_default: bool,     // fleet default: true for Server only; else the person's opt-in
    pub shaped_only: bool,           // rung 3; also implied by the 47.1 anonymous tier
    pub rho_milli: u16,              // 500
    pub window_s: u32,               // 600, 3600 for PhoneCellular
    pub max_links: u32,              // 8
    pub layer_reserve: u32,          // 0 in 47.0
    pub asked_idle_ttl_ms: u64,      // 600_000
    pub refused_memory_ms: u64,      // 120_000
    pub relay_offering: bool,        // reports slots only while true
    pub client_only: bool,           // never reports slots
}

pub struct PeerFacts { pub seat: bool, pub obligation: PeerObligation }  // from the store (c.8)

pub enum BookEvent {
    Keyed { link: LinkHandle, peer: PeerRef, initiator: bool, part_size: usize, direct: bool,
            facts: PeerFacts, now_ms: u64 },
    Offer { link: LinkHandle, offer: ShapingOffer, now_ms: u64 },      // at the responder
    Answer { link: LinkHandle, answer: ShapingOffer, now_ms: u64 },    // at the dialler
    RealIdle { link: LinkHandle, last_real_ms: u64, now_ms: u64 },
    DirectLost { link: LinkHandle },
    Tier { tier: ServiceTier, now_ms: u64 },
    Policy { policy: ShapingPolicy, now_ms: u64 },
    SeatsChanged { seats: Vec<PeerRef> },
    PeerSlots { peer: PeerRef, free_slots: u8, inbound_dials: u16 },
    Closed { link: LinkHandle },
    Tick { now_ms: u64 },
}

pub enum BookAction {
    Send { link: LinkHandle, bytes: Vec<u8> },            // a CSHO, or a CSHR before a refusal
    BuildReferral { link: LinkHandle, candidates: Vec<PeerRef> }, // the driver reads their rows from the store
    Shape { link: LinkHandle, agreement: Agreement },     // install a Shaper; release the link upward
    Unshaped { link: LinkHandle },                        // release the link upward, unshaped
    Close { link: LinkHandle, token: &'static str },
    ReportSlots { free_slots: u8, inbound_dials: u16 },   // to every shaped link as CSHC
    WakeAt { now_ms: u64 },
    Count { token: &'static str },
}

pub fn agree(a: &ShapingOffer, b: &ShapingOffer, seat_proved: bool) -> Option<Agreement>;
```

Decision table at the responder for an offer `o` on a link `l` from `p` (also used by the dialler to
choose its own offer):

| Condition | Answer |
|---|---|
| `l` not identity plane or not direct | (no offer arrives: dialler sent `off`) → `off` |
| `o.class == off`, this node shaped-only | close `mesh_shape_peer_unshaped` |
| `o.class == off` | `off`, unshaped |
| at the bound (S9) or tier ≥ 1 and `p` owed nothing (S16), this node shaped-only | `CSHR` then `refused`, close |
| same, any other node | `CSHR` (hint) then `off`, unshaped |
| this node offers by default, or `o` has `shaped_only` set (asked) | its class offer; asked links recorded for S10 |
| otherwise | `off` |

`agree`: none if either is off; class = min (seat only if both seat and `seat_proved`); cell = min;
bytes/s = min; ρ = min; W = max. Both ends run the same function on the same two 20-byte frames.

State bounds: links ≤ `max_links + seats + 64` entries (one per live identity link); peer facts ≤ 4,096
(evict the least recently touched); refused-memory ≤ 4,096; referral candidates are the ≤ 8 best slot
reports; one timer.

### c.6 The bring-up and the data path in `peer.rs`

1. `LinkSession` reaches `Attributed` at the dialler. If the plane is identity, the driver asks the book
   for the dialler's offer (`Keyed` event; `direct` from `LinkLayer::is_direct`). The dialler sends it
   as its next sealed frame (S11) and holds its frames for the replication layer until the answer.
2. The responder reaches `Attributed`, then gets the offer, answers, and from then on its direction is
   cells (if shaped). The dialler switches its direction on the answer. The link layer is ordered, so
   every byte after a `CSHO` in a direction is a cell. This replaces `in_transition`.
3. Only then is `LinkUp` handed up. A first-contact link that is never attributed (a stranger's one
   request) is never negotiated and stays unshaped: link setup is observable by CC 5.4.3 item 5 (see
   open question e.3).
4. Outbound in `LinkTask`: `frames_out` → `Frame::encode` → if shaped, `Shaper::on(Enqueue{lane})` with
   the lane from c.7. The `select!` reads `frames_out` only while `shaper.room(lane) ≥` the head
   frame's length (or one message size), which back-pressures the replication driver through its
   bounded mpsc (driver.rs already holds feed reads past `OUTBOX_HIGH` 256). A new timer arm
   `sleep_until(wake)` feeds `Tick`. Each `EmitCell` is sealed on Channel and sent. The 100 ms ticker
   cannot schedule a 42 ms seat gap, hence the dedicated arm.
5. Inbound: on a shaped link every sealed message is opened on Channel, length-checked (S4), fed as
   `Cell`, and each `Deliver` is decoded as a `Frame`. A `CSHC` inside is fed to the book as `PeerSlots`.
6. Real-idle: the driver feeds `RealIdle` from `shaper.last_real_ms()` on each wake; the book closes
   asked links at S10's TTL, and hands other shaped links' real-idle to the dialler's idle policy.
   (rns.rs's own reaper counts any bytes, so cover keeps it from ever reaping a shaped link. That is
   intended: the shaper owns that decision, and rns's reaper still reaps unshaped and raw links.)
7. Link closed: queued cells are discarded and counted `mesh_shape_stranded`. Replication re-wants
   them; no ack tickets are needed.

Unshaped lanes coexist by being **other links**: the dialler opens a separate link with `plane` = bulk
(rows over 64 KiB, and chat/files when the carriage rule in e.1 sends them unshaped) or av (47.x). That
requires the dialer to key links by `(destination, plane)` rather than by destination alone (dialer.rs
rule 1, "one link per peer", becomes "one link per peer per plane"). A shaped link never carries a
non-Channel lane; Datagram stays on the av plane.

### c.7 How replication's sends pass through, and their class

- `Have` → Sync. `Want`, `Miss`, `Request`, `Response`, `CSHC` → Contact (small, and each answers or
  unblocks someone). `Row` → the store's class of the row (c.8); unknown → Contact (EGC:9-13's rule,
  bounded by S13).
- Serve: a statement longer than 64 KiB on a shaped link is answered `Miss` (the existing
  `TOKEN_SERVE_TOO_LARGE` path in replicate.rs, with the bound lowered) and counted
  `mesh_shape_row_too_large`, unless a bulk-plane link exists, in which case the driver routes it there.
- `ReplicateConfig::for_shaped(&Agreement) -> ReplicateConfig`: `want_timeout_ms = max(20_000, 28.4 ×
  gap)`; `readvertise_ms = max(30_000, 31.41 × gap)`; `max_in_flight = clamp(lane_queue_bytes / 64 KiB,
  4, 256)` (server 32, home 12, wifi 6, cellular 9, seat 150). Mean-gap values at 1,400 B: server 5.7 s
  / 6.3 s, home 14.2 s / 15.7 s, wifi 28.4 s / 31.4 s, cellular 114 s / 126 s; the 20 s / 30 s floors
  win at server and home. (Re-advertise load against the real budget is open question e.5.)

### c.8 New store port verbs

- `async fn send_class(&self, id: &StatementId) -> Result<RowClass, PortError>` with `RowClass {
  Contact, Sync, Chat }`. Edge never reads the row; persist knows the family. `Chat` exists only for e.1.
- `async fn seat_of(&self, peer: &PeerRef) -> Result<bool, PortError>`: holds a serve seat under the
  bundle in force (S8).
- `async fn obligation_of(&self, peer: &PeerRef) -> Result<PeerObligation, PortError>`: owner device /
  seat / send set / ordinary. A failure is `Unresolved` (sheds nothing).

### c.9 Config defaults (one place)

`SHAPED_CELL_BYTES` 1,400; `MIN_CELL_BYTES` 96; class rates 350 / 1,400 / 2,800 / 7,000 / 33,000 B/s;
ρ 500‰; W 600 s (3,600 s cellular); `MAX_WINDOW_S` 86,400; `MAX_BYTES_PER_S` 1,000,000; bound 8;
layer reserve 0; offer/answer deadline 10 s; asked TTL 600 s, +0-10 % spread; refused memory 120 s;
shed step 1 s; slot report at most every 60 s; `CONTACT_RUN_MAX` 3; `MAX_SHAPED_MESSAGE` 64 KiB + 64;
referral ≤ 3 entries, ≤ 96 KiB, 2 s build, 8 candidates; peer facts 4,096.

---

## (d) Tests (named as sentences)

Codec (`cell.rs`):
1. an offer round-trips and every field out of range is refused by name.
2. a cell is exactly cell_bytes whether it is cover, one segment, or many.
3. a segment past used, a continuation with nothing open, or a total over the bound closes the link.
4. a referral of three entries round-trips and a fourth entry is dropped from the end, never the frame.

`Shaper` (virtual clock, seeded):
5. with the same seed, the emitted (time, length) sequence is identical whether the queue was empty,
   saturated, or fed in bursts. (The core statement of the observer property.)
6. inter-cell gaps over 10,000 cells fit Exp(λ) by a KS test at p > 0.01 for each class.
7. a late tick catches up to the arrival times and a stall longer than W restarts from now (CIRISEdge#905).
8. no window carries more than ceil(ρλW) real cells, and cover fills the rest.
9. enqueueing a message never changes when the next cell leaves.
10. a contact message waits at most one cell behind a full sync lane.
11. a contact flood leaves the sync lane at least one real cell in four.
12. a message over 64 KiB, or beyond the window's reach, is refused by name, and a full lane is a retryable refusal.
13. two interleaved lanes reassemble each message whole and in order.
14. cover renews no real-idle time; a real cell either way does.

`ShapingBook`:
15. the agreement is the conservative of the two offers and both ends compute the same one.
16. a shaped-only node closes a link whose dialler offers off, at either end.
17. at the bound a node that is not shaped-only answers off with a referral and the link runs unshaped.
18. at the bound a shaped-only node refuses with a referral and the link closes.
19. a dialler past its own bound offers off and both ends agree it is unshaped.
20. an off node asked by a shaped-only peer answers at its own device class and closes the link ten minutes after its last real cell, spread and never early.
21. seat is agreed only when both ends prove the other's seat, sits outside the eight, and a seat lost from the roster closes its link.
22. tier one refuses only a peer owed nothing, as the bound refuses, and reports zero slots at once.
23. tier two closes the newest peer-dialled link of a peer owed nothing, one a second, and never a link this node dialled, a seat, an own device, or an unresolved peer.
24. no tier changes a shaper's rate and cover goes on.
25. a class change at runtime closes only the links its new offer no longer covers.
26. a link that is not direct is offered off, and a shaped link that loses its direct path closes.
27. a client-only node and a node whose relay offering is off report no slots and are never referred.
28. no offer within ten seconds, no answer within ten seconds, or a second offer closes the link.

Integration over `mem` link layer with a tap, and once over `rns` loopback:
29. an on-path tap sees every message on a shaped link at one length, on one seal lane, with counters rising by one, in both directions, idle and busy alike.
30. the tap's inter-arrival times at idle and under a saturating replication cannot be told apart by a two-sample KS test.
31. no bare frame crosses a shaped link after either end's CSHO, with the link driven through a burst at the switch.
32. replication between two shaped nodes converges at the phone-cellular class without a want timing out.
33. a row over 64 KiB is never carried by a shaped link.
34. an A/V or bulk plane link is never offered shaping at either end.
35. a refused peer applies a referral's rows and its dialer dials a referred node.

---

## (e) Open questions (owner or CC)

1. **Carriage of chat on day one.** EDGE_47_CLEAN_MESH §5.2 item 2 says "identity, consent and chat
   ride the shaped tier, so day-one chat needs it". CC 5.4.3 ¶"Who holds shaped links" (and the owner's
   11-06 ruling) says chat and files ride a shaped link only when one end is shaped-only, and every
   other pair carries them on a direct unshaped link beside it. The first needs one link per peer; the
   second needs the bulk-plane link and `RowClass::Chat` from the store. Which one is 47.0?
2. **Rows over 64 KiB on day one.** `frame.rs` allows 1 MiB statements, and the plan has "a file small
   enough to ride rows". On a shaped link these are refused by CC rule. Either the bulk-plane link
   (c.6) is in 47.0, or a shaped pair cannot exchange rows over 64 KiB with each other directly.
3. **Unattributed links.** A stranger's first contact (keyed, never attributed) is not negotiated in
   this design, so it runs unshaped. CC says negotiation follows the E1 handshake, which comes before
   attribution. Negotiating at Keyed is possible (the responder decides with no peer facts), but the
   first-contact promotion's handshake parts would then have to ride inside cells. Is the stranger's
   bring-up-plus-one-request accepted as "link setup"?
4. **CC 5.4.3 names XChaCha20-Poly1305** for "every envelope, real and cover". The link seal is
   AES-256-GCM (verify's v2 seal frame). The old code also sealed cells under the link seal. Is the
   per-link seal the conformant AEAD for link cells (the CC's XChaCha text being the 5.4.2 symbol
   layer)? This needs a CC reading, not edge.
5. **Control load on slow classes.** A full `Have` (512 ids, about 16 KiB, 12 cells) re-advertised every
   30 s costs about 550 B/s of real budget, above `phone-cellular`'s 175 B/s real share. The 31.41-gap
   floor (126 s) brings that to about 130 B/s. Needs a measurement, or a rule that re-advertise is
   budget-aware.
6. **The inbound-dial count** in the referral (CC ¶"What a referral names") was never built. Define it:
   the window (one hour proposed), and whether it counts raw links or attributed ones.
7. **Displacement (#939)** is normative in CC 5.4.3 and was never built. Is it in 47.0, or does a
   higher-class newcomer at a full node stay refused?

---

## (f) Build tasks

| # | Task | Depends on |
|---|---|---|
| T1 | `cell.rs`: CSHO / cell / CSHC / CSHR codecs + tests 1-4 | none |
| T2 | `shaper.rs`: `Shaper` core + tests 5-14 | T1 |
| T3 | `shaping.rs`: `ShapingBook`, `agree`, policy, bound, seat, asked TTL, tier shed, slots, ranking + tests 15-28 | T1 |
| T4 | Port verbs `send_class`, `seat_of`, `obligation_of` on the trait, in-memory adapter, persist adapter (persist may need doors) | none (persist for the real adapter) |
| T5 | `link.rs` `is_direct(link) -> bool` + `rns.rs` impl (hops/interface; shared with Group 3's direct links) | none |
| T6 | `peer.rs`: CLNK v2 plane byte; negotiation step; hold `LinkUp`; cell path in `LinkTask` with timer arm and back-pressure; inbound cell path; Channel-only rule; real-idle feed; dialer keyed by `(dest, plane)` | T2, T3, T5 |
| T7 | `replicate.rs`/`driver.rs`: `for_shaped`, lane from `send_class`, 64 KiB serve cap + bulk-link routing | T4, T6 |
| T8 | Ladder wiring: `SharedLadder` tier → `BookEvent::Tier`; shed step driver | T3, T6 |
| T9 | Referral: build from the store's route and key rows, apply at the receiver, `WantPeer` hints | T3, T4, T6 |
| T10 | Observer witnesses 29-35 (mem tap, rns loopback) | T6, T7 |
| T11 | Egress budget: shaped cells never held, charged once (only if the budget is wired in 47.0) | T6 |
| T12 | Bulk-plane link and the carriage rule | e.1/e.2 ruling, T6, Group 3 dialer |

T1, T4 and T5 start at once; T2 and T3 run in parallel after T1.

---

# Group 3: NAT traversal and direct links, on the new link layer

Sources read: `138f5afa` (`src/transport/direct_path.rs`, `src/transport/reticulum.rs`, `src/transport/link_stall.rs`, `tests/direct_links_805.rs`, `tests/av_call_nat_805.rs`, `tests/canonical_nat_clients_971.rs`, `CHANGELOG.md`); `s47/link` (`src/mesh/link.rs`, `rns.rs`, `dialer.rs`), `s47/peer` (`peer.rs`, `seal.rs`); `work/47.0` (`link_stall.rs`, `frame_fragment.rs`); leviculum at the pinned rev `v0.34.0+ciris.5` = `1af9a23e` (the same pin in `Cargo.lock` at 138f5afa and on `s47/link`), checkout `~/.cargo/git/checkouts/leviculum-151b2aae733ae767/1af9a23/` (paths below are relative to it: `lc/` = `leviculum-core/src`, `ls/` = `leviculum-std/src`).

## 0. The finding that sets the design

**A direct link is not a second link, and it is not edge's UDP interface. It is the same Reticulum link, moved by leviculum.** Two nodes whose link runs through a transport node each learn their public UDP address from a facilitator and swap the addresses as Channel system messages on that link (MSGTYPE `0xFE00..=0xFE04`). Both sides punch, then the link moves onto a new point-to-point UDP interface that leviculum creates from the probing socket. The link keeps its `LinkId`, its Reticulum link keys and its Channel. On failure nothing changes. When the punched interface dies, the link goes back to the interface it came from (`lc/direct_link/mod.rs:1-27`, `lc/direct_link/session.rs:1-21`, `ls/interfaces/direct_udp.rs:1-25`; edge's reading at `direct_path.rs:1-23`).

What follows for the new tree:

- **The binding to the identity link comes by construction.** Our `LinkHandle`, its `LinkSeal` and its attribution in `peer.rs` all ride the moved link unchanged. Edge needs no new authentication.
- **No second path per peer, and no plain `UDPInterface`.** leviculum builds the punched interface itself (`ls/interfaces/direct_udp.rs`). A plain UDP interface (`ls/driver/builder.rs:511 add_udp_interface`) is a LAN or forward interface, and it belongs to plan item 4 ("interfaces beyond TCP"), not to NAT. The brief assumed a UDP interface plus a second path per peer. Neither is needed.
- **No edge control frame is needed for the punch.** leviculum's own signals carry the whole exchange. What edge owns is policy: whom to propose to, when, the tie-break, retries, whether to accept, when to retire, the upgrade guard, and facilitator resolution. The old `DirectPathTracker` (`direct_path.rs:806-1144`) was exactly that, plus call-only parts.

## (a) Findings at 138f5afa

### What a direct link was for
- **Calls (#805 item 8).** An A/V leg dials a member's derived address, which is announce-suppressed (CC 5.4). So an A/V link is always one hop and cannot cross a transport node. Upgrading the members' identity-plane link makes the two nodes one-hop neighbours, and the leg's broadcast then reaches the peer over the punched interface (`direct_path.rs:4-23`; test `av_call_nat_805.rs:617 a_room_call_behind_t_runs_over_a_punched_interface`, `direct_links_805.rs:1196 a_member_behind_nat_is_reached_over_a_punched_interface`).
- **Rows and chat (#915).** After a send to a room peer or a consented contact ships over a link that crosses a transport node, edge proposes on that link without waiting. Later traffic rides the direct path (`reticulum.rs:7193-7236 propose_direct_to_room_peer`; test `direct_links_805.rs:2532 a_send_to_a_room_peer_brings_the_link_direct_915`).
- **The shaped tier (CC 5.4.3 `CLM-shaped-link-one-hop`).** A shaped link is one direct hop. Nothing is offered through a forwarder. When a link goes direct, the dialler offers shaping at the link's MDU. A shaped link that falls back onto the forwarder closes. Under `require_shaped_links`, a row on a forwarded link is refused by name (`link_shaping_no_direct_path`), and the direct proposal goes out first so the rung cannot deadlock (`reticulum.rs:574-583 link_is_forwarded`, `:11233-11275 row_refused_off_direct`, `:15550-15568 offer_withheld`, `:15578-15605 shape_after_direct`, `:15610-15622 close_shaped_off_direct`; tests `direct_links_805.rs:917 a_forwarded_link_is_never_shaped`, `:944 a_forwarded_offer_is_answered_off`, `:978 a_link_that_goes_direct_shapes_at_the_mdu_and_closes_when_it_falls_back`, `:1146 a_required_shaped_link_proposes_before_it_refuses_and_the_rung_opens`).
- **CC 5.4.6 (rc6, CIRISConstitution#132)**: "Where the endpoints can bring the link direct ... the link MUST be brought direct and the forwarder drops out." That is why proposing defaults on and why there is no "prefer direct" switch (`direct_path.rs:25-41`).

### Proposal and answer
- **Who proposes, and on which link.** Only the link's initiator proposes. The responder yields for `GLARE_WAIT` = 30 s and then proposes on a timer (v44, leviculum#96). leviculum refuses a REQUEST that crosses its own proposal (`REJECT_BUSY`), so if both ends proposed, both would fail together (`direct_path.rs:57-82, 180-185, 574-585 glare_verdict`; `reticulum.rs:7238-7300 start_or_join_proposal`, `:7348 spawn_yield_fallback`; test `direct_links_805.rs:3175 simultaneous_proposals_resolve_to_the_initiator_with_no_rejected_pair`).
- **What is carried.** leviculum's REQUEST, ACCEPT, READY, punch, COMPLETE and REJECT signals: the reflexive address and, with escalation, predicted ports and birthday-socket hints (`lc/direct_link/wire.rs`, `lc/direct_link/session.rs:9-21`). There is an opaque `host_payload` (leviculum#88, "the requester's signed contact grant", `ls/driver/mod.rs:4150-4160`). **Edge never used it.** `git grep propose_direct_link_with 138f5afa -- src` finds nothing, so it is dropped.
- **One door for every proposal.** `dispatch_proposal` checks the address predicate, sets the link's escalation, registers the waiter before dispatch, records the tracker, then calls `propose_direct_link` (`reticulum.rs:15943-16030`).
- **One predicate on both sides.** A known peer that shares a room with this node, or that this node names as a consented contact, and this node is not anonymous. It is read for every proposal, every answer and every link's escalation (`reticulum.rs:16031-16052 direct_standing, may_show_address`; CHANGELOG at 138f5afa lines 116-125).
- **Accepting.** leviculum's policy is `AskHost` (leviculum#82). It holds the request, probes nothing and reveals nothing until the host answers, and refuses on its own after `ASK_HOST_TIMEOUT_MS` = 5 s (`lc/node/direct_link.rs:92`, `lc/node/event.rs:215-230`). Edge holds a request from a known peer that has no standing yet for up to `DIRECT_STANDING_WAIT` = 4 s, polling every 50 ms, because two members never join a call at the same instant (`direct_path.rs:634-659`; `reticulum.rs:21179-21285 direct_link_requested`; test `av_call_nat_805.rs:1283 a_proposal_that_reaches_a_member_before_its_call_is_held_for_it`; CHANGELOG line 1554). An unattributed link is always refused.
- **The facilitator** is a reflector: it tells a node its public address. It learns each prober's public IP:port and when the node probes. It never learns the peer, because the session id is between the two peers. Resolution order: the host's named facilitator, else the genesis bundle's first serve node with a dial hint (only when baked dials are allowed, the #661 gate), else the first bootstrap peer, else none (`direct_path.rs:331-470`; CHANGELOG lines 489-496, 554). A canonical answers on UDP at its TCP dial's own port (`direct_path.rs:352-357`). 45.3 adds a second observer at port + 1 to classify the NAT (`direct_path.rs:296-312, 519-524`; leviculum `facilitator2`, `ls/direct_link.rs:54-68`). **A node answers a proposal only through its own facilitator** (leviculum v0.34.0+ciris.4). So the facilitator is configured even on a node that does not propose (`direct_path.rs:478-486`; CHANGELOG lines 232-242). Logs name the facilitator's source, never its address (CHANGELOG line 300).

### One-sided punch, retry, retire
- **The one-sided punch (field incident 2026-10-31, edge v43.3.0).** One side moved onto the punched interface and the other stayed relayed. Acks went to a released socket, and every frame sent one way stalled 0/N until `ChannelExhausted` (`link_stall.rs:1-14` on work/47.0). Two fixes:
  - leviculum#89, the two-sided commit: a `Committing` phase in which neither side moves before both send COMPLETE over the relay. v0.33 also requires an address both to ack and to be heard (`lc/direct_link/session.rs:84-86, 39-42 COMMIT_TIMEOUT_MS = 12 s`).
  - Edge #926, the stall guard: after `STALL_MAX_ZERO_SENDS` = 3 zero-landing Channel sends, or a run lasting `STALL_BOUND` = 30 s, the link is dead. A punched link is first moved back onto its relayed path (`retire_direct_link`, leviculum#83), and any other link is closed (`link_stall.rs:16-54`; test `direct_links_805.rs:3085 a_punched_link_that_stops_acking_is_retired_by_the_stall_guard`).
- **The upgrade wedge (agent CI run 42157633553, 2026-11-06).** A Resource in flight parked one side in leviculum's `deferred` with no deadline. The other side moved and its MTU dropped from 16,348 to 1,364, so parts sized for the old MTU were refused. Fixes:
  - leviculum#98: per-move part sizes (`lc/node/direct_link.rs:425-450`), a move deferred while anything sized for the old MTU is in flight, including a Channel message over the direct MTU (`:1970-1990 resources_in_flight`), and `DEFERRED_MOVE_TIMEOUT_MS` = 120 s (`:86`).
  - Edge: no Resource starts on a link from the proposal or the accept until the outcome, bounded by `UPGRADE_GUARD_BOUND` = 10+10+10+12+12 = 54 s (`direct_path.rs:84-115, 150-156, 1029-1056`; tests `direct_links_805.rs:3529, 3550`).
- **Retry schedule** (`direct_path.rs:160-190, 537-615`):
  - Base 60 s, which is leviculum's per-link `PROPOSAL_COOLDOWN_MS`, so a retry is never refused `CoolingDown` (`lc/node/direct_link.rs:42`). It doubles per attempt up to 30 min, ±25 % jitter.
  - `PunchFailed`: 1 h flat (symmetric NAT does not change between calls).
  - `Glare`: base, no doubling.
  - `Rejected`: doubles. This is #920: a peer refuses until it shares a room, and pinning the refusal left a pair relayed for good (test `direct_links_805.rs:2989`).
  - `Lost`: base, with attempts reset.
  - Link closed: the peer is forgotten with no backoff, once per 60 s window, because a new link carries no cooldown. A second close inside the window backs off by the base (`direct_path.rs:960-1008`, G8).
  - A proposal with no outcome after 40 s is treated as gone (`:143`).
  - leviculum also has its own background re-proposal (`RETRY_BACKOFF_MS` = 60/120/300/600/900/900 s, `lc/node/direct_link.rs:52`; `ls/driver/mod.rs:4234-4245 set_direct_link_retry`). Edge sees nothing of it until its outcome (`direct_path.rs:76-81, 101-102`).
- **The retry-flag-before-retire ordering bug (v45.3, `reticulum.rs:11007-11093 reconcile_direct_standing`).** On every standing change, and on a 5 s cadence (`reticulum.rs:12279 DIRECT_STANDING_RECHECK`), edge re-reads the predicate for every link. It re-hands escalation when that changes and retires a direct link whose peer no longer passes (`direct_link_retired_no_standing`).
  - **The bug:** the "background re-proposal on" flag was set after the retires, and retiring awaits. A link retired because this node turned anonymous could be seen back on its relay with re-proposal still on, and leviculum would re-propose and disclose the address again.
  - **The fix:** turn the flag to its wanted value before any retire (`:11040-11052`).
  - There is no per-link cancel, so a lost standing turns retry off and back on to drop every pending retry (`direct_link_retries_dropped`, `:11081-11091`).
  - Proposals that failed since the last pass are level-checked against the predicate, because leviculum re-arms its retry when a proposal ends (`:11033-11039`).
  - Witnesses: `direct_links_805.rs:2770 an_anonymous_initiator_gives_up_its_direct_path_453`, `:2799 a_lost_standing_stops_the_background_re_proposal_453`, `:2853 a_proposal_failing_after_the_standing_ended_is_not_retried_453`, `:2903`, `:2948`.
- **MTU only goes down.** A moved link is lowered to `DIRECT_LINK_MTU` = 1400 (Channel about 1321) and never raised (`lc/direct_link/mod.rs:31`, `lc/link/mod.rs:1370-1375`; memory note reference-direct-links-item8, loopback 16297 to 1321). In 45.x, "a frame over the Channel limit is named, not a dead link" (CHANGELOG line 1617).
- **Liveness of the punched interface.** With a two-sided-commit peer: acked probes every 5 s, dead after 15 s of silence. With a plain peer: 15 s keepalive, 120 s timeout (`ls/interfaces/direct_udp.rs:42-57`). The interface accepts datagrams only from the punched peer address and is leaf-only (`:8-25`). leviculum refuses link packets that arrive off the link's attached interface, and direct links are exempt through `direct_link_binds` (`lc/node/direct_link.rs:2198-2205`).
- **The reaper.** leviculum tears the punched interface down with its link. In 46, edge exempted a punched link from the inbound reaper only while its peer had a live A/V link (`reticulum.rs:4814-4840 punched_links_under_a_call`). A punched link with no call aged and was reaped, which ended wedges (tests `direct_links_805.rs:3606`, `:3654`).
- **Anonymity (#1028).** An anonymous node proposes nothing and refuses every request (tests `direct_links_805.rs:3911, 3956`).

### What leviculum `1af9a23e` provides (edge builds none of it)
- **The node API** (`ls/driver/mod.rs:4134-4245`): `propose_direct_link`, `accept_direct_link`, `reject_direct_link`, `retire_direct_link`, `direct_link_interface`, `set_direct_link_escalation`, `set_direct_link_retry`.
- **Settings** via `ReticulumNodeBuilder::direct_link(DirectLinkSettings)` (`ls/driver/builder.rs:948`; struct at `ls/direct_link.rs:44-69`): policy, facilitator, protocol (RNSP or STUN), `facilitator_port` (serve), `facilitator2`, `facilitator_second_port`. Without settings the builder default is off: no facilitator, every request refused.
- **Events** (`lc/node/event.rs:204-275`): `DirectLinkEstablished { link_id, interface_index, proposed, punch }`, `DirectLinkRequested { link_id, peer_identity, host_payload }`, `DirectLinkFailed { link_id, failure, proposed, punch }`, `DirectLinkProbed { NAT classes, no addresses }`, `DirectLinkLost { link_id, interface_index }`.
- **Failures** (`lc/direct_link/session.rs:88-115`): `Rejected(u8)`, `ProbeFailed`, `Timeout`, `PunchFailed`, `Glare`, `InterfaceLost`, `HeldTooLong`, `PeerFellBack`.
- **Phase deadlines** (`session.rs:36-70`): discover 10 s, propose 10 s, ready 10 s, punch 12 s (escalated 18 s), commit 12 s, nomination grace 2 s, MTU probe 600 ms.
- **Escalation**: port prediction, birthday spray, IPv6 and same-NAT host candidates (`session.rs:117-140`, `ls/direct_link.rs:1089-1156`).
- **Interfaces available**: TCP client and server, UDP, UDP multi-forward, RNode, serial, KISS, AX.25, pipe, Auto (`ls/driver/builder.rs:304-745`); also BLE, I2P, local and netdevice in `ls/interfaces/`. Direct UDP is created only by a punch.

## (b) Rules

- **D1. One address predicate.** `may_show_address(peer) = !anonymous && (shares_room(peer) || consented_contact(peer))`. It gates every proposal, every answer and every escalation. In 47.0 nothing is anonymous (onion is 47.1), but the hook stays, so the 47.1 tier changes one input.
- **D2. Propose only on a forwarded, attributed link.** Forwarded means the peer's hop count is above 1 and the link is not on a punched interface. A one-hop neighbour (including a device to the seat it is a TCP client of) is never proposed on.
- **D3. The initiator proposes.** The responder yields 30 s ±25 % and then proposes, unless a REQUEST from the initiator arrived (which clears the yield).
- **D4. One proposal per peer in flight.** No outcome within 60 s (`upgrade_guard_ms` + 6 s; was 40 s) and the proposal is dropped as gone. A link on which this node is accepting is busy: it is not proposed on.
- **D5. Retries.**
  - Base 60 s, ×2 per attempt, cap 30 min, ±25 %.
  - `PunchFailed`: 1 h flat.
  - `Glare`: base, no doubling.
  - `Rejected`, `Timeout`, `ProbeFailed`, `InterfaceLost`, `HeldTooLong`, `PeerFellBack`: doubling.
  - `Lost`: base, attempts reset to 0.
  - Link closed: forget once per 60 s per peer, else base.
  - The core asks the predicate again before every retry. A retry whose peer fails it is dropped, not sent.
- **D6. leviculum's background re-proposal is always off** (`set_direct_link_retry(false)` once at build). Edge's core owns every proposal. **This removes the flag, so the retry-flag-before-retire ordering bug cannot occur.** It also lets the upgrade guard (D10) see every upgrade this node starts. Dropping retry has a cost: leviculum's retry carried the same payload and ran unjittered, and both are replaced by D5.
- **D7. Accepting.** The policy is `AskHost`. A request on an unattributed link is rejected. A request from a peer whose predicate answer is `Yes` is accepted. `Waiting`, or `No` for a peer just attributed, holds the request for up to 4 s, re-asking every 250 ms and on every standing change. Then it rejects. The answer always goes inside leviculum's 5 s.
- **D8. Escalation equals the predicate answer.** It is set before `propose` and before `accept`. It is re-handed only when it changes.
- **D9. Standing lost means retire.** On a standing change for a peer, and on a 5 s cadence, a direct link whose peer now fails D1 is retired (`direct_link_retired_no_standing`), and that peer's scheduled retries are cancelled in the core.
- **D10. The upgrade guard.** From `propose` or `accept` until the outcome, or 54 s, whichever comes first, `RnsLink` cuts every new message on that link at the direct Channel MDU (`DIRECT_LINK_MTU` less header, about 1321). A fragment refused for size mid-message returns `LinkError::PathChanged`, which is retryable. It is never `Closed`, and the link stays open. The caller sends the message again whole. **The Resource half of the old guard is gone:** `rns.rs` sends Channel messages only (`rns.rs` module docs, "Left out"), and leviculum defers a move while a Channel message over the direct MTU is outstanding (`lc/node/direct_link.rs:1970-1990`).
- **D11. A dead direct path goes back to the relay.** The stall guard (Group 1, #926: 3 zero-landing sends or 30 s) calls `retire_direct` on a link that is direct and starts a fresh run, and closes any other link. leviculum also falls back on its own after 15 s of silence with an acking peer.
- **D12. A link closed means the direct path is gone.** leviculum tears the interface down. The core forgets the link with D5's one free release per 60 s.
- **D13. Part size only goes down.** After `DirectUp` the link's `part_size` is re-read. Nothing caches the old MDU.
- **D14. Facilitator.**
  - Resolution order: host-named, then the bundle's first serve node (only when baked dials are allowed, the #661 gate), then the first bootstrap peer, then none.
  - The facilitator is configured even when proposing is off, because answering needs it.
  - The second observer is the facilitator's port + 1 only when the facilitator came from the bundle.
  - The source is logged, never the address.
  - Proposing with no facilitator proposes nothing and counts `direct_link_off_no_facilitator`.
- **D15. A seat serves the facilitator** on UDP at its TCP dial port, and serves the second port when it is a serve node of the bundle in force. This is host config.
- **D16. One link per peer holds.** When the dialler's duplicate rule must pick, a link that is direct beats one that is not. Both ends agree, because the two-sided commit moves both. Otherwise the existing lower-dialler-hash rule decides. `DirectDown` is not a close.
- **D17. Shaping is one hop (from Group 2).** A shaper is offered only on a link that is `Neighbour` or `Direct`. A shaped link whose path becomes `Forwarded` closes. Under `require_shaped_links`, a row waits with a retryable "no direct path", and the proposal goes first.
- **D18. Bounds.**
  - Peers tracked: `max_peers` = 4,096. The least recently touched peer with no link, no proposal and no backoff is evicted first. Otherwise the core refuses to track the peer and counts it.
  - Links tracked: at most the dialler's links, hard cap 1,024.
  - Held requests: at most 64. One more is rejected.
  - Retries scheduled: one per peer.

### Dropped, with the reason
- `DirectPathGuard` and its anchors, `punched_links_under_a_call`, `DIRECT_PATH_BUDGET` (the dial's 20 s wait), `born_on_punched`, A/V `DirectPathEvent` channel limits, `BudgetChanged`, `media_path` facts: **calls only**. They return with calls, on this core's `state(peer)`.
- `direct_leg_stalled`: unused even in 46 (TRANSPORT_INVENTORY.md lines 58, 260).
- The Python-RNS stall caution (`lc/direct_link/mod.rs:19-23`): no older peer exists.
- `DirectAccept::IdentifiedOnly`: kept "for the API" only (`direct_path.rs:220-224`). Compatibility code under rule 6.
- The in-edge contacts set (`DIRECT_CONTACTS_MAX`) and room table: they become the store's answer (D1).
- `host_payload`: never used.
- `local_nat` and `note_local_nat`: never written on the pin (`direct_path.rs:1268-1272, 1324`).
- `refuse_for_test`, `refuse_peers_for_test`, `recheck_off_for_test`, `clear_backoff_for_test`: replaced by the pure core and the in-memory layer.
- `held_failure` and its record TTL: a diagnostic of the deferred-move hold, which leviculum#98 now bounds and names (`HeldTooLong`).
- **Proposing only after a send (#915): replaced** by proposing when a forwarded link is attributed and the predicate passes. The send trigger existed because the old transport had no attribution event that a policy could hang on. Replication sends on every link at once anyway. One trigger is simpler and does the same.

## (c) The new design

### Where the pieces go
```
mesh::link     LinkEvent gains four direct-path events; LinkLayer gains default methods
mesh::rns      settings to leviculum, retry off, events mapped, upgrade guard on fragmenting, PathChanged
mesh::direct   NEW: the DirectLinks pure core (policy only)
mesh::direct_driver (or a section of peer.rs's run loop)  NEW: thin async driver
mesh::dialer   D16 tweak
store_port     NEW verb: may_show_address(peer)
```

### `mesh::link` additions
```rust
/// Where a link's packets travel, as the layer sees it now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    /// One hop over a shared interface (TCP client/server, LAN).
    Neighbour,
    /// Through at least one transport node.
    Forwarded { hops: u8 },
    /// Moved onto a punched point-to-point UDP interface.
    Direct,
    /// The layer cannot tell (no path entry, or the in-memory layer).
    Unknown,
}

/// Why an upgrade ended without a direct path (leviculum's Failure, mapped 1:1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectFailure {
    Rejected(u8), ProbeFailed, Timeout, PunchFailed, Glare, InterfaceLost, HeldTooLong, PeerFellBack,
}
impl DirectFailure { pub const fn token(&self) -> &'static str { /* "direct_failed_rejected", ... */ } }

pub enum LinkEvent {
    // ... Up, Data, Closed, Announce as now ...
    /// The peer asked to take this link direct. Answer with `answer_direct`
    /// within 5 s or leviculum refuses it.
    DirectRequested { link: LinkHandle },
    /// The link moved onto a punched interface. `part_size` is the new
    /// (lower) Channel MDU.
    DirectUp { link: LinkHandle, proposed: bool, part_size: usize },
    /// An upgrade ended without a direct path. The link is untouched.
    DirectFailed { link: LinkHandle, failure: DirectFailure, proposed: bool },
    /// The punched interface went down. The link is back on its relayed path.
    DirectDown { link: LinkHandle },
}

pub enum LinkError {
    // ... as now ...
    /// The layer does not do direct links (the in-memory layer by default).
    Unsupported,
    /// The link's MDU fell while a message was being cut. Nothing was
    /// delivered. Send the message again; the link is open.
    PathChanged,
}
// tokens: "link_unsupported", "link_path_changed"

#[async_trait::async_trait]
pub trait LinkLayer {
    // ... existing methods unchanged ...

    /// The path `link` travels now. `peer` is the destination the link
    /// reaches (the dialled one, or the dialler's from CLNK).
    fn path_of(&self, _link: LinkHandle, _peer: [u8; 16]) -> PathKind { PathKind::Unknown }
    /// Start an upgrade on `link`. The outcome arrives as an event.
    async fn propose_direct(&self, _link: LinkHandle) -> Result<(), LinkError> { Err(LinkError::Unsupported) }
    /// Answer a `DirectRequested`.
    async fn answer_direct(&self, _link: LinkHandle, _accept: bool) -> Result<(), LinkError> { Err(LinkError::Unsupported) }
    /// Move a direct link back onto its relayed path now.
    async fn retire_direct(&self, _link: LinkHandle) -> Result<(), LinkError> { Err(LinkError::Unsupported) }
    /// Whether a punch on `link` may escalate (spray, birthday sockets).
    fn set_escalation(&self, _link: LinkHandle, _allowed: bool) {}
    /// D10: while on, cut new messages on `link` at the direct Channel MDU.
    fn set_upgrade_guard(&self, _link: LinkHandle, _on: bool) {}
}
```
Defaults keep `mem.rs` and every existing test compiling. `mem.rs` gets an opt-in scripted direct mode for driver tests (T6).

### `mesh::rns` additions
```rust
pub struct RnsDirectConfig {
    /// Probe target, "host:port"; resolved per D14 by the host.
    pub facilitator: Option<String>,
    pub facilitator2: Option<String>,
    /// Serve a facilitator on this UDP port (seats).
    pub serve_facilitator: Option<u16>,
    pub serve_second_port: bool,
    /// AskHost when true, Reject when false.
    pub accept: bool,
}
// RnsConfig gains `pub direct: Option<RnsDirectConfig>` (None = leviculum's off default).
pub const DIRECT_CHANNEL_MDU: usize; // channel_payload_mdu(DIRECT_LINK_MTU as usize)
```
- **Build:** `builder.direct_link(settings)` with `policy = AskHost | Reject`, `protocol = Rnsp`, `protocol2 = Rnsp`. After `start()`, call `node.set_direct_link_retry(false)` (D6).
- **Events:** map `DirectLinkRequested`, `DirectLinkEstablished`, `DirectLinkFailed` and `DirectLinkLost` through `Table.by_id` to `LinkEvent::Direct*`. An event for an unknown link is dropped and counted. `DirectLinkProbed` is counted by class only, never with an address. `DirectUp.part_size` = `channel_payload_mdu(link_mdu)` read after the event.
- **`path_of`:** `Direct` if `node.direct_link_interface(&id).is_some()`. Otherwise `node.hops_to(&peer)`: `Some(1)` is `Neighbour`, `Some(h > 1)` is `Forwarded`, `None` is `Unknown`.
- **`Rec` gains `guard_until: Option<Instant>`.** `send` cuts at `min(mdu, DIRECT_CHANNEL_MDU)` while the guard is live (`set_upgrade_guard(on)` sets now + 54 s, off clears it).
- **A fragment refused mid-message** because the Channel no longer takes its size returns `PathChanged`, and the link is not closed. Which error leviculum's `NodeLink::send` returns for an over-MDU message was not found in the time spent: the engineer verifies it in `ls/driver` and classifies by kind, never by text. The safe default is to re-read `link_mdu` before each fragment and return `PathChanged` when it fell below the cut size.
- **The idle reaper is unchanged.** A direct link idles out like any other, and leviculum drops the interface (D12).

### `mesh::direct`: the pure core
```rust
pub struct DirectConfig {
    pub proposing: bool,           // default true (CC 5.4.6)
    pub accepting: bool,           // default true (still gated by D1)
    pub has_facilitator: bool,     // proposing without one proposes nothing
    pub retry_base_ms: u64,        // 60_000 (leviculum PROPOSAL_COOLDOWN_MS)
    pub retry_cap_ms: u64,         // 1_800_000
    pub jitter_pct: u8,            // 25
    pub punch_failed_ms: u64,      // 3_600_000
    pub glare_wait_ms: u64,        // 30_000
    pub upgrade_guard_ms: u64,     // 54_000 (sum of leviculum phase deadlines)
    pub proposal_stale_ms: u64,    // 60_000
    pub standing_wait_ms: u64,     // 4_000 (ASK_HOST_TIMEOUT_MS - 1 s)
    pub standing_poll_ms: u64,     // 250
    pub standing_recheck_ms: u64,  // 5_000
    pub max_peers: usize,          // 4_096
    pub max_links: usize,          // 1_024
    pub max_held_requests: usize,  // 64
    pub seed: u64,
}

pub enum Standing { Yes, No, Waiting }

pub enum DirectEvent {
    Start { now_ms: u64 },
    /// From peer.rs, once a link is attributed. `path` is `path_of` at that moment.
    LinkAttributed { link: LinkHandle, peer: PeerRef, initiator: bool, path: PathKind, now_ms: u64 },
    LinkClosed { link: LinkHandle, now_ms: u64 },
    Requested { link: LinkHandle, now_ms: u64 },
    Up { link: LinkHandle, proposed: bool, now_ms: u64 },
    Failed { link: LinkHandle, failure: DirectFailure, proposed: bool, now_ms: u64 },
    Down { link: LinkHandle, now_ms: u64 },
    /// The answer to `AskStanding`.
    Standing { peer: PeerRef, answer: Standing, now_ms: u64 },
    /// The host or store says a room, contact or tier changed for this peer
    /// (None = all peers).
    StandingChanged { peer: Option<PeerRef>, now_ms: u64 },
    /// The layer refused `propose_direct` (cooldown, busy).
    ProposeRefused { link: LinkHandle, now_ms: u64 },
    /// D11, from the stall guard.
    StalledDirect { link: LinkHandle, now_ms: u64 },
    Tick { now_ms: u64 },
}

pub enum DirectAction {
    AskStanding { peer: PeerRef },
    SetEscalation { link: LinkHandle, allowed: bool },
    Guard { link: LinkHandle, on: bool },
    Propose { link: LinkHandle },
    Answer { link: LinkHandle, accept: bool },
    Retire { link: LinkHandle, token: &'static str },
    /// To the dialler and the shaper: this link's path is now ...
    PathIs { link: LinkHandle, path: PathKind },
    Count { token: &'static str },
    WakeAt { now_ms: u64 },
}

pub struct DirectLinks { /* peers: HashMap<PeerRef, PeerState>, links: HashMap<LinkHandle, LinkState>, held: BTreeMap<LinkHandle, Held>, rng */ }
impl DirectLinks {
    pub fn new(cfg: DirectConfig) -> Self;
    pub fn on(&mut self, ev: DirectEvent) -> Vec<DirectAction>;
    pub fn state(&self, peer: &PeerRef) -> Option<PeerDirect>; // Idle | Proposing | Direct | BackingOff{until_ms} | Yielding{since_ms}
    pub fn direct_count(&self) -> usize;
}
```
- **Per-peer state:** `Idle | Yielding{since} | Asking{link} | Proposing{link, since} | Direct{link} | BackingOff{until, attempts}`, with `attempts: u32` and `last_failure`.
- **Per-link state:** `{peer, initiator, path, guard_until, accepting}`.

How the core sequences one proposal:
- `LinkAttributed` with path `Forwarded`, and `proposing && has_facilitator`:
  - Initiator: `AskStanding`.
  - Responder: `Yielding`, with a timer at `glare_wait ± jitter`.
- `Standing{Yes}` on an admitted peer emits, in order: `SetEscalation{true}`, `Guard{on}`, `Propose`.
- `Standing{No}` emits `Count(direct_skipped_no_standing)` and leaves the peer `Idle`. A later `StandingChanged` re-asks.
- `Up`: `Direct`, `Guard{off}`, `PathIs{Direct}`, attempts reset.
- `Failed`: `Guard{off}`, `BackingOff` per D5.
- `Down`: `PathIs{Forwarded}`, `BackingOff{base}`.
- `Requested` on an attributed link: `AskStanding`, held. `Yes`: `SetEscalation{true}`, `Guard{on}`, `Answer{true}`. Deadline at 4 s: `Answer{false}`.
- `StandingChanged`: re-ask for each `Direct` or `Proposing` peer named, plus each held request. A `No` for a `Direct` peer: `Retire{direct_retired_no_standing}`, `SetEscalation{false}`, and the retry is cancelled.
- `Tick` at the 5 s cadence re-asks `Direct` peers' standing. The store answer is cheap, but the cadence is bounded by `max_links`.

### The driver
- **Events in.** `run_links` in `peer.rs` is the single owner of `take_events()`. It forwards `Direct*` events, plus `Announce` (owed to the dialler too), on a bounded channel (256) to a `DirectTask`. The task owns `DirectLinks`, a `Clock` (as in `driver.rs`), the `Arc<dyn LinkLayer>` and the `StorePort`.
- **Attribution.** `peer.rs` emits `LinkAttributed` when `SessionAction::Ready{peer: Some}` fires. It already knows the peer's destination at both ends: dialled at one end, `CLNK` at the other.
- **Actions** run one at a time. `AskStanding` calls `store.may_show_address(&peer)`. `PortError::Unavailable` answers `Waiting`, never `No` (plan rule 5).
- **Replication sends** do not pass through this core. They go `frames_out → seal → layer.send`. The only coupling is D10's guard and `PathChanged`: `LinkTask::send_frame` treats `PathChanged` as "send the same sealed message again once". It re-seals, because the counter advanced and the old frame was never delivered whole, so the replay window is not involved. If it fails again it counts and drops, and replication re-asks.

### No new hop-local frame
leviculum's signals carry the whole exchange on the link's Channel, under the Reticulum link encryption. Edge adds none. The only edge-to-edge agreement is the glare rule (initiator proposes), and both ends derive it from `LinkEvent::Up.initiator`. If the owner rules that the reflexive address must travel under the transit seal (question E2), that is a leviculum change (a host-supplied signal carrier), not an edge frame.

### `store_port` verb
```rust
/// Whether this node may show its network address to `peer`: the peer shares
/// a room with this node or is a consented contact (CC 5.4.6). Waiting when
/// the store cannot say yet.
async fn may_show_address(&self, peer: &PeerRef) -> Result<Standing, PortError>;
```
The in-memory adapter answers from a set the test controls.

### Dial policy with a relayed and a direct path
There is one link and it has one path at a time, so the dialler keeps its rule 1 ("one link per peer") with D16 as the tie-break. The dialler never dials "the direct path": dialling always goes by destination, and leviculum's path table chooses. After `DirectDown` the link stays up on the relay, and the core decides when to propose again. After `LinkClosed` the dialler's normal backoff redials (relayed), and the new attributed link is proposed on again per D5's free release. The dialler's capacity eviction (rule 4) needs no change.

### Day one versus calls only
- **Day one (NAT'd devices replicating with each other and with a seat).**
  - **Works with no direct link at all.** A device is a TCP client of a seat. Device to seat is one hop (`Neighbour`), both ways, because the seat answers over the link the device opened (`canonical_nat_clients_971.rs:1-23`). Device to device is forwarded by a seat with `enable_transport`.
  - **What day one needs from this group:** T1 to T5, for two reasons. CC 5.4.6 says the link MUST be brought direct when it can be. And D17: if the shaped tier is required for chat (plan 5.2 item 2), a row between two devices waits until their link is direct, so direct links become a hard dependency of shaped chat.
  - Seats need D15 (serve a facilitator on UDP).
- **Calls only, later:** the dial waits on a direct path (20 s budget), the reaper exemption for a punched link under a live call, legs born on a punched interface, the budget change on MTU drop, media-path facts, and the leg-level stall (2 s or 8 congested).

## (d) Tests

Pure core (`mesh/direct/tests.rs`):
1. A forwarded attributed link at the initiator asks standing, and on Yes sets escalation, raises the guard and proposes, in that order.
2. A neighbour link and a direct link are never proposed on.
3. The responder yields and proposes only after the glare wait, within ±25 %; a REQUEST from the initiator cancels its timer.
4. A peer with a proposal in flight is not proposed to again on another link, and a proposal with no outcome after 60 s is dropped.
5. Each failure kind backs off by its rule: punch-failed 1 h flat, glare at base without doubling, the others doubling to 30 min.
6. A lost direct path backs off by the base with attempts reset to zero.
7. A closed link frees its peer for an immediate proposal once per 60 s, and a second close inside the window backs off by the base.
8. A retry whose peer has lost standing is dropped, not proposed.
9. A standing change to No retires the peer's direct link, sets escalation false and cancels its retry.
10. A request on an unattributed link is rejected at once.
11. A request from a peer whose standing is Waiting is held and accepted when Yes arrives within 4 s, and rejected at 4 s otherwise.
12. The guard is on from propose or accept until the outcome, and off by 54 s whatever happens.
13. A store that is unavailable reads as Waiting and never as No.
14. The peer table never exceeds 4,096 entries, the held requests never exceed 64, and the 65th request is rejected.
15. Every call returns exactly one wake for the earliest timer, and none when nothing is pending.

Link layer (`mesh/rns/tests.rs`, loopback with leviculum):
16. A node built with direct settings has leviculum's background re-proposal off.
17. A message cut while the guard is on uses fragments no larger than the direct Channel MDU.
18. A message whose MDU falls between fragments returns PathChanged and leaves the link open.
19. `path_of` reads Forwarded through a transport node, Neighbour over a shared TCP interface, and Direct after the move.

Mesh witnesses (`tests/mesh_direct.rs`): T is a bare leviculum node with transport on and a facilitator on a UDP port. A and B are TCP clients of T only. Wait for route heal before dialling (Group 1).
20. Two devices behind one transport node replicate rows relayed, propose, come up direct on both ends, and keep replicating with T stopped.
21. The link keeps its handle, its seal and its attribution across the move, and no frame is lost or replayed across it.
22. A peer with no standing is refused and probes nothing, so the proposer learns no address.
23. A peer that refused before joining a room comes up direct once it joins (#920).
24. Simultaneous wants resolve to the initiator's proposal with no rejected pair.
25. A peer that leaves the room loses the direct path on both ends, and no re-proposal follows.
26. A direct link that stops acking is retired to the relay by the stall guard and keeps carrying rows (D11).
27. One side's punch frames dropped by a test seam ends in a failure on both sides with the link still relayed and carrying rows (the one-sided punch). Per the memory note, loopback cannot show this without a seam that drops one side's acks or punches.
28. A large row sent while an upgrade is in flight arrives whole (D10).
29. Proposing on with no facilitator proposes nothing and counts it by name.
30. A seat with the facilitator served answers probes on its dial port and on the next port.

## (e) Open questions
- **E1. The predicate's source in persist v62.** Which door answers "shares a room with, or is a consented contact of"? The consent and contact rows are day-one rows, but persist's verb is not in the port's list (plan section 4). This is for persist. Until it is answered, the in-memory adapter carries it and the persist adapter answers `No`, so the node stays relayed and safe.
- **E2. Where the address exchange travels.** The reflexive address rides the Reticulum link encryption (classical), not the X-Wing transit seal. This matches 46, but plan 3.3 makes the seal the link's protection. Is a classically encrypted public-address exchange acceptable under CC 5.3.3.10 and 5.4.6? If not, it is a leviculum change.
- **E3. Does the 2026-11-21 genesis bundle's seat dial hint imply a facilitator** on UDP at the same port (and port + 1), and do the seat hosts open UDP there? This is for ops and the server. Without it, D14's bundle source resolves an address that does not answer.

## (f) Build tasks
| # | Task | Module | Depends on |
|---|---|---|---|
| T1 | Link-layer surface: `PathKind`, `DirectFailure`, four `LinkEvent` variants, `LinkError::{Unsupported, PathChanged}`, default trait methods; scripted direct mode in `mem.rs` | `mesh::link`, `mesh::link::mem` | none |
| T2 | `DirectLinks` pure core and tests 1-15 | `mesh::direct` | T1's types |
| T3 | `rns.rs`: settings, retry off, event mapping, `path_of`, guard on fragment size, `PathChanged`; tests 16-19 | `mesh::rns` | T1 |
| T4 | `store_port::may_show_address` (in-memory now; persist after E1) | `store_port` | none |
| T5 | Driver: fan `Direct*` and `Announce` out of `run_links`, `LinkAttributed` from `peer.rs`, `DirectTask`, `PathChanged` resend in `LinkTask::send_frame` | `mesh::peer`, new `mesh::direct_driver` | T1, T2, T4 |
| T6 | Dialler D16 tie-break (direct beats relayed); `DirectDown` is not a close | `mesh::dialer` | T1 |
| T7 | Host config: facilitator resolution D14, seat serve D15, source-only logging | node bootstrap | T3 |
| T8 | Mesh witnesses 20-30, including the one-way drop seam | `tests/` | T3, T5, T6, T7 |
| T9 | Stall guard to `Retire` (D11) | Group 1's stall-guard port | T5 and Group 1 |
| T10 | Shaper one-hop rule (D17) consuming `PathIs` | Group 2's shaper | T5 and Group 2 |

T1, T4 and T2 start at once. T3 and T6 follow T1. T5 joins them. T7 can run beside T5. T8 is last. T9 and T10 belong to the other groups and only consume `PathIs`, `Retire` and `StalledDirect`.

---

# M. Grounding in the formal models

The specs are in `/home/emoore/CIRISEdge-callmodel/docs/design/call_congestion/rules_453/`. I read the
listing and every spec's header comment and property definitions, plus `rows_453.py` (the run
matrix). I did not run TLC. This section is read-only like the rest.

## M.0 Check status today

- **Checked, `DirectStanding.tla` (rows `SD-*`).** A run's `rules.md` sits in this session's scratchpad
  at `s3/out`:
  - `SD-shipped4531` fails `RetryOffBeforeRetire` and `NoReproposeWithheld`.
  - `SD-spec` passes both.
  - `ReachRetired` is violated in both, as a Reach check should be.
- **Not checked yet: `Dialer`, `LinkBringUp`, `RequestDoor`, `RowCarrier`, `Replication`.** The commit
  that wrote them (`0da5d9e0`, CIRISEdge-callmodel) says "None of these is TLC-checked yet".
  - A Dialer run was in progress at `r47e/out` when I looked. Its first logs show `DL-code` violating
    `NoDialWithRawLink` and `NoMutualDuplicateClose`.
  - That is the expected verdict for the `code` variant, and it independently confirms the raw-link
    double dial in F4.
- **Rule for every gate below:** a spec gates a build task only once its `spec` variant passes and
  its wrong variant fails under TLC. Until then the gate is "spec written", not "spec checked".

## M.1 Where a spec and the design or old code disagree (the spec wins)

Each item has been applied to the rules above, or is stated here as a change to make in the named
group.

1. **Same-dialler duplicates (`Dialer.tla`, `linkid`/`spec` variants, `BothEndsKeepTheSameLink`).**
   The code keeps the first-attributed link, and the two ends can disagree. My first draft missed
   this. It is now **H19**: keep the lower `LinkId`.
2. **A raw link is state, not a time window (`Dialer.tla` `rawguard`, `NoDialWithRawLink`).** This
   agrees with H6 and confirms it. The code's 1 s grace is the wrong variant.
3. **An announce never clears a pending delay (`Dialer.tla` `BackoffNotBypassed`; `bypass` is wrong).**
   H3's `NetworkChanged` clears backoffs, and the spec does not cover that event.
   - Hearing an announce must not clear backoff.
   - `NetworkChanged` is a separate, local event, coalesced to at most one per
     `announce_min_gap_ms`.
   - It needs a model extension (M.2, H3) before H-T6 ships it.
4. **A per-key budget is charged only on a verified key (`RequestDoor.tla` ruled `spec`,
   `HonestNotStarvedByForgery`; the `code` variant charges before the signature).** My first H9
   charged handshakes per claimed key before proof. **H9 is revised**: before verification, only
   per-link and node-wide limits apply.
5. **Reassembly is keyed by (id, part) (`EnvelopeCost.tla` `GenuineNotDropped`; `Shipped4531` keyed by
   part only).** My first H13, "a new message discards the partial", relies on one message in flight.
   **H13 is revised**: keyed by message id, 2 partials per link.
6. **Chat is never queued behind bulk (`BulkPacers.tla` `chatfirst`, `ChatWithin`).** Group 2 c.7 gives
   rows the store's class, with `Chat` "only for e.1". On a shaped link the Sync lane is the bulk
   queue. **Change in Group 2:** `RowClass::Chat` rides the Contact lane, under S13's 3:1 bound.
7. **A row reaches a peer only after the audience is asked, at serve time (`Replication.tla`
   `NoRowSentOutsideItsAudience`; `derive` is wrong).** Group 2's `CSHR` referral carries key records
   and route rows to a refused dialler without asking the store. **Change in Group 2 (S19):** each
   statement in a referral is included only on `may_receive(peer, id) == Yes`. `No` and `Waiting` omit
   it, and the referral entry is dropped if its route row is omitted. Plan rule 4.
8. **Every advertised row arrives or is refused (`Replication.tla`
   `EveryAdvertisedRowEventuallyArrivesOrIsRefused`; a Miss is never given up in `spec`).** Group 2
   answers a statement over 64 KiB on a shaped link with `Miss`, so the peer re-wants it forever.
   **Change in Group 2 (S14):** a statement that a link cannot carry is not advertised on that link. It
   goes in a `Have` only on a link that can carry it (the bulk link, if e.1/e.2 rule one in).
9. **Every path is charged once at its wire size (`Pacer.tla` `StepSpec`, `EnvelopeCost.tla`
   `ChargedIsWire`).** The shipped shaper path was charged 0 (the `Pacer.tla` header, TRANSPORT_INVENTORY
   finding 2).
   - **Group 2 T11 is required whenever the egress budget is wired.** Cells are charged at
     `cell + 26` bytes of seal, plus the packet overhead from the one wire-cost function.
   - Cells are never held. They are the `ctl` class in `PacerBucket.tla` terms, as `FirstNeverHeld`
     requires, because holding them would publish load.
10. **Old code against `DirectStanding.tla`.** v45.3.1 swapped the retry flag after the retire and
    fails. The spec swaps it before. Group 3 D6 removes leviculum's background retry, so the ordering
    has nothing left to act on. The spec's ordering stays the rule if that retry is ever turned back on.
11. **Old code against `PunchTrust.tla`.**
    - `asbuilt` (no reconcile, no per-link escalation, retry forever) is the wrong code. `fixed` is the
      base.
    - The proposed `FailNotify` fix (level-triggered: re-check after a failed session) is what Group 3
      D5's "ask the predicate again before every retry" implements.
    - `TierNotify` matters only in 47.1, when the anonymous tier exists.
    - `DirectNotify` ("a link going direct is a standing event") is not in Group 3. Adopt it: on
      `DirectUp`, re-ask standing for that peer.
12. **Fair eviction against oldest-first (not a spec).** `rate_limit.rs`'s rule D2 is "charge the
    largest source, never the newest arrival and never the oldest entry". H8 closes the oldest raw link
    and the oldest unattributed link. A raw link has no source identity to charge, so oldest-first,
    bounded by the 15 s handshake deadline, is the only identity-free choice. This is a design choice
    with no spec behind it. `LinkAdmission.tla` (M.2) must check it against a flood.

## M.2 Group 1, rule by rule

"Gate: spec first" marks rules that touch attribution, keying, who may receive a row, or a wait
against a refusal. "Periphery" marks rules that may be built first and modelled alongside.

| Rule | Covered by | Gate |
|---|---|---|
| H1 always announce | **NO MODEL.** `Dialer.tla` has only `ReachAnnounce`. New property `AnnounceNotSuppressed` (in Dialer): every started node announces within `announce_every` and after each attributed link, gap-coalesced. Wrong variant `seatgated`: no announce while owned or pinned. | Periphery |
| H2 live Hello | **NO MODEL.** `LinkBringUp.tla` fixes R's Hello routes as a set. Extend it with a route supersession at R: `HelloIsCurrent` (the route D resolves from R's Hello is R's current one), with `EveryHonestFirstContactAttributes` still holding across a rotation. Wrong variant `boothello`: R hands its boot-time set, D keys to a retired transit key, and the honest first contact never attributes. | **Spec first** (attribution) |
| H3 no stamped location, `NetworkChanged` | `Dialer.tla` `BackoffNotBypassed` covers announces (M.1 item 3). **NO MODEL** for the new event: `NetworkChangeRedialsOncePerGap`. Wrong variant `everychange`: each change clears every backoff, which redials in a storm on a flapping interface. | Periphery |
| H4 both ends reap | **NO MODEL.** New `LinkReap.tla`: two ends, keepalives that hold the link, stamps on data, reaper passes at each end, a lost close event. Properties: `BothEndsRelease` (an idle link is closed at both ends within `idle + 2 * cadence`, whoever dialled); `NoReapMidMessage`; `NoGhostRecord` (a record whose node link is gone is removed within the 2 s grace). Wrong variants: `initiatoronly` (#819 before #853) and `oneobservation`. | Periphery |
| H5 the pump never waits | The class is `Receive.tla` `LoopNeverBlocks` (the A/V receive path: `Shipped4531` reads the store inside the loop). **NO MODEL** for the mesh pump: `EventPump.tla`, properties `PumpNeverBlocks` and `NoControlEventLostWhileOneLinkStalls`. Wrong variant `awaitclosed`: `run_links` awaits a per-link send (`peer.rs:1376`). | Periphery |
| H6 a raw link counts | `Dialer.tla` `NoDialWithRawLink` (`rawguard`/`spec`; `code` fails, per the `r47e` partial run). Extension **NO MODEL**: `RawFailureBacksOff` (a raw link closed before attribution increments failures). Wrong variant: the spec as written, which leaves failures alone on a raw close. | **Spec first** (dial versus attribution) |
| H7 only a stable link forgives | **NO MODEL, and it extends the spec.** `Dialer.tla`'s `spec` variant resets failures at `LinkAttributed` (`Dialer.tla` line 54), with no property on it. New property `FlappingPeerBacksOff`: a peer whose links close within `stable_ms` of attribution is redialled at non-decreasing delays up to the maximum. Wrong variant: the current `spec` (reset at attribution). | **Spec first** |
| H8 admission caps | **NO MODEL.** New `LinkAdmission.tla`: raw and unattributed tables with a flood of k links. Properties `HonestFirstContactCompletesUnderFlood` (a stranger whose handshake finishes within its deadline is admitted) and `TablesBounded`. Wrong variants `refusenewest` (lockout by the flood) and `unbounded`. Settles M.1 item 12. | **Spec first** (keying) |
| H9 bounded decapsulation | `RequestDoor.tla`'s ordering rule (M.1 item 4) by analogy, not instance. **NO MODEL** for the handshake: `HandshakeDoor.tla`, the RequestDoor shape over a handshake. Properties `HonestNotStarvedByClaim` and `DecapsBoundedPerWindow`. Wrong variant `claimcharge`: the first draft of H9. | **Spec first** (keying) |
| H10 replication starts at `Attributed` | Safety: `LinkBringUp.tla` `NoFrameDeliveredBeforeAttributed`, `NoRowFrameLostAtFirstContact`. **NO MODEL** for the local half: extend LinkBringUp's "layer above at D" with `NoRowRefusedLocally`. Wrong variant `startatready`: replication starts on the first `Ready`, before the promotion. | **Spec first** (attribution) |
| H11 stall guard | **NO MODEL.** New `LinkStall.tla`, porting `link_stall.rs`'s `stall_step`. Properties `NoStallOnLandingLink` (a link landing at least one fragment per send, or with peer evidence within 2 s, is never declared dead); `DeadLinkDetectedWithin` (30 s plus one send); `DirectRetiredBeforeClose`. Wrong variants `perfragment` (today's `rns.rs` plus `peer.rs`: one 3 s fragment timeout ends the session) and `nopeeralive`. `SendClock.tla` (ages from the send) is the model for the 30 s clock. | Periphery |
| H12 dial patience | **NO MODEL.** `LinkPath.tla`'s no-path timeout is the A/V analogue. Property `NoPathDialFailsFast`. Wrong variant `flat`: 10 s everywhere. Low value; a test is enough. | Periphery |
| H13 bounded reassembly | `EnvelopeCost.tla` `GenuineNotDropped`, `RowCarrier.tla` `BytesUnchanged`. Extension **NO MODEL**: `ReassemblyBounded` (node-wide at most the budget). Wrong variant `perlinkfull`: 32 MiB per link, today's `rns.rs:266`. | Periphery |
| H14 source gates | Not a protocol property: enforced by the source gate and the lint. | Periphery |
| H15 suspend closes first | **NO MODEL.** `NoLinkOutlivesSuspendAtPeer` (in `LinkReap.tla`). Wrong variant `stoponly`. | Periphery |
| H16 layer limits | Configuration; tests only. | Periphery |
| H17 one destination | `LinkBringUp.tla` `NoLinkKeyedToAnotherNodesRoute`, `AttributionMatchesTheKeyHolder` (the route used is the dialled destination's). Extend it: `ReachableAtAnnounced`. Wrong variant `explicit`: own destination is not the announced hash, and `EveryHonestFirstContactAttributes` fails. | **Spec first** (attribution); the deletion itself is safe meanwhile |
| H18 a send failure closes | **NO MODEL.** `NoOrphanLink` (in `LinkReap.tla`). Wrong variant `taskends`: `peer.rs:1440`. | Periphery |
| H19 same-dialler tie-break | `Dialer.tla` `BothEndsKeepTheSameLink`, `NoMutualDuplicateClose` (`linkid`/`spec`). | **Spec first** (attributed links) |

## M.3 Group 2, rule by rule

No shaping spec exists. I checked the listing (no `Shaper`, `Shaping`, `Cell` or `Cover` module) and
the run matrix. `Route.tla` reads "shaped" only as an input flag for onion accept, so 47.1 will need
`is_shaped(link)` from Group 2.

| Rule | Covered by | Gate |
|---|---|---|
| S1 one plane per link | **NO MODEL**; a test only. | Periphery |
| S2 one hop | **NO MODEL.** `ShapedImpliesOneHop`, in Group 3's `DirectLinks.tla` (M.4). Wrong variant `keepondown`: a shaped link survives `DirectDown`. | Periphery |
| S3 both directions or neither; S11, S12 negotiation | **NO MODEL.** Extend `LinkBringUp.tla` with the `CSHO` step after attribution. Properties `BothDirectionsOrNeither`, `NoBareFrameAfterSwitch`, `NoRowBeforeShapingResolves`, and `NoFrameDeliveredBeforeAttributed` kept. Wrong variants `transition` (46's 10 s bare-frame window) and `unansweredunshaped`. | **Spec first** (it changes bring-up and attribution order) |
| S4, S5 constant cell, Poisson schedule | **NO MODEL.** New `Shaper.tla`. Property `ScheduleIndependentOfPayload`: the (time, length) trace is a function of the seed and the clock alone. TLC checks determinism; the distribution stays with the KS tests (Group 2 tests 5, 6, 29, 30). Wrong variant `sendonenqueue`: a queued body moves the timer. | Periphery |
| S6 real-cell budget | **NO MODEL.** `RealWithinBudget`, at most ceil(ρλW) real cells per window (in `Shaper.tla`). Wrong variant `nobudget`. `EgressBudget.tla` `WithinRate` is the analogue. | Periphery |
| S7, S8 classes, seat | **NO MODEL.** The seat proof reads the store; a `Waiting` seat answer runs at the lower class. `SeatOnlyWhenProved`. Wrong variant `seatbyoffer`. | Periphery (no refusal follows a wait) |
| S9 bound | **NO MODEL.** New `ShapingBook.tla`: `BoundHeld` (at most 8 non-seat links). Wrong variant `divide`: cap ÷ N, the dropped `DivideNoFloor`. | Periphery |
| S10 offered, never refused | **NO MODEL.** `AskedNeverRefused` (in `ShapingBook.tla`). Wrong variant `refuseasked`. | Periphery |
| S13 two lanes | `Classes.tla` covers "a family edge cannot place is FIRST" (`OrdersAgree`, `Pairs`). The classifier moves to the store's `send_class`, but the property stands. `BulkPacers.tla` `ChatWithin` puts chat on Contact (M.1 item 6). **NO MODEL** for the 3:1 run bound: `SyncNotStarvedByContact` (in `Shaper.tla`). Wrong variant `strict`: contact by strict priority, as `Pacer.tla`'s strict order would do, starving sync. | Periphery |
| S14 row size | `Replication.tla` `EveryAdvertisedRowEventuallyArrivesOrIsRefused` (M.1 item 8). New variant in Replication: `advertisethenmiss`, which should fail. | **Spec first** (a wait against a refusal) |
| S15 bounded queues | **NO MODEL.** `NoQueuedMessageDropped`: a full lane is back-pressure, a `Waiting` to the producer, never a drop. Wrong variant `droponfull`. `Hold.tla` `NeverTrims` is the same principle for held units. | **Spec first** (a wait against a refusal) |
| S16 load | **NO MODEL.** `ShapingBook.tla`: `NoRateChangeUnderLoad`, `SeatOwnUnresolvedNeverShed` (a failed obligation read sheds nothing). Wrong variants `thincover` and `shedunresolved`. | **Spec first** (a store read that fails must not become a shed) |
| S17 real-idle | **NO MODEL.** `CoverRenewsNothing` (in `Shaper.tla`). Wrong variant `anybytes`. `ShedLiveness.tla` `NoFalseDeathAfterShed` is the call-side analogue, not an instance. | Periphery |
| S18 runtime class change | **NO MODEL**; a test only. | Periphery |
| S19 referral | `Replication.tla` `NoRowSentOutsideItsAudience` (M.1 item 7); `RowCarrier.tla` `BytesUnchanged`, `NoSecondSignature` for the carried statements. | **Spec first** (who may receive a row) |
| S20 facts bounded | Tests only. | Periphery |
| S21 timers follow the gap | **NO MODEL.** `Replication.tla` abstracts time. `NoWantTimeoutOnHealthyShapedLink`. Wrong variant `fixed20s`. | Periphery |
| T11 cells charged once | `Pacer.tla` `StepSpec` and `EnvelopeCost.tla` `ChargedIsWire` (M.1 item 9); `PacerBucket.tla`/`EgressBudget.tla` `FirstNeverHeld`. | Periphery |

## M.4 Group 3, rule by rule

| Rule | Covered by | Gate |
|---|---|---|
| D1 one address predicate | `PunchTrust.tla` (`fixed`): `NoEscalationWhileFalse`, `NoProposalWhileAnonymous`, `GatesEqual`, `GatesEqualAlways`. **NO MODEL** for a third answer: the store's `Waiting`. Extend PunchTrust with `Waiting` and add `WaitNeverShowsAddress`. Wrong variant `waitasyes`. | **Spec first** (a wait against a refusal) |
| D2 propose only on a forwarded, attributed link | Attribution from `LinkBringUp.tla`; the "forwarded" condition is a test. | Periphery |
| D3, D4 glare, one proposal in flight | Leviculum's own `DirectLinkPunch.tla` owns REJECT_BUSY (cited in `PunchTrust.tla`'s header; not in this directory). **NO MODEL** edge-side: `OneProposalPerPair`. Wrong variant `bothpropose`. | Periphery |
| D5 retries | `PunchTrust.tla` `RetryStops`, `RetrySettled` (a retry fires only while the predicate holds), with the `FailNotify` re-check (M.1 item 11). The schedule's numbers are tests. | Periphery, once D1's spec stands |
| D6 leviculum retry off for good | `DirectStanding.tla` `RetryOffBeforeRetire`, `NoReproposeWithheld`; checked, `spec` passes and `shipped4531` fails. **Extend it** with variant `coreowns` (leviculum retry constant off; the edge core's retry timer re-reads the predicate) and check `NoReproposeWithheld`. Wrong variant `coreowns-cached`: the core retries on the predicate cached at the failure. | **Spec first**: the extension must pass before T2 ships the core |
| D7 accepting with a hold | **NO MODEL, and a real wait-against-refusal problem.** A request held for `Waiting` is rejected at 4 s, inside leviculum's 5 s. The proposer then reads `Rejected` and doubles its backoff toward 30 min, which is a wait booked as a refusal, the #920 shape. Rule: reject a `Waiting` request with a distinct `Rejected(code)` meaning "not yet", which the proposer treats like `Glare` (retry at the base, no doubling). Property `WaitNotBackedOffAsRefusal` (in PunchTrust). Wrong variant `waitasno`. | **Spec first** |
| D8 escalation equals the predicate | `PunchTrust.tla` `NoEscalationWhileFalse`, `EscalationSettled`. | Covered |
| D9 retire on lost standing | `PunchTrust.tla` `DirectBound`, `DirectSettled`; `DirectStanding.tla` `ReachRetired`. `Receive.tla` `NoDeliveryPastRevocation` is the same rule on the A/V path. Adopt `DirectNotify` (M.1 item 11). | Covered |
| D10 upgrade guard, `PathChanged` | **NO MODEL.** `UpgradeGuard.tla`: `NoMessageLostAcrossMove`. Wrong variant `noguard`: cut at the old MDU, so the moved link refuses the fragments. The resend re-seals under a new counter, and `RowCarrier.tla` `BytesUnchanged` must still hold for the statement inside. | Periphery |
| D11 a dead direct path returns to the relay | `LinkStall.tla` `DirectRetiredBeforeClose` (M.2, H11). | Periphery |
| D12, D13 link closed; MDU only falls | Tests. | Periphery |
| D14, D15 facilitator | Configuration; no model. | Periphery |
| D16 one link per peer, direct beats relayed | `Dialer.tla` `BothEndsKeepTheSameLink`. **Extend** `KeepNew` with the path. Wrong variant `localpath`: each end ranks by its own path view before the two-sided commit, so the ends can disagree. | **Spec first** (attributed-link choice) |
| D17 shaping is one hop | `ShapedImpliesOneHop` (M.3, S2), in a new `DirectLinks.tla` that composes the core with `PunchTrust`'s predicate. | Periphery |
| D18 bounds | Tests. | Periphery |

## M.5 The build order with the spec work first

Spec tasks (`M-*`) gate the build tasks named. "Checked" means the `spec` variant passes and the wrong
variant fails under TLC, run through `rules_453/run_rules.py` (grace scheduler, 5 min or 20 min caps).

| # | Spec task | Gates |
|---|---|---|
| M-0 | TLC-check what is written and unchecked: `Dialer`, `LinkBringUp`, `RequestDoor`, `RowCarrier`, `Replication` | Everything below that names them |
| M-1 | `Dialer.tla` extensions: `RawFailureBacksOff`, `FlappingPeerBacksOff`, `NetworkChangeRedialsOncePerGap`, `AnnounceNotSuppressed`, D16's path tie-break | H-T6, Group 3 T6 |
| M-2 | `LinkBringUp.tla` extensions: `HelloIsCurrent`, `NoRowRefusedLocally`, `ReachableAtAnnounced`, then the `CSHO` step (`BothDirectionsOrNeither`, `NoBareFrameAfterSwitch`, `NoRowBeforeShapingResolves`) | H-T8 (live Hello), H-T9 (start at `Attributed`), H-T1's deletion of `explicit_destination` (may go ahead; its witness waits), Group 2 T6 |
| M-3 | `HandshakeDoor.tla` (H9) and `LinkAdmission.tla` (H8) | H-T7, and H-T8's admission wiring |
| M-4 | `Replication.tla` variants `advertisethenmiss` (S14), the referral audience (S19), and `NoQueuedMessageDropped` (S15) | Group 2 T7, T9 |
| M-5 | `ShapingBook.tla` `SeatOwnUnresolvedNeverShed` (S16's wait clause) | Group 2 T8 |
| M-6 | `PunchTrust.tla` with `Waiting` (`WaitNeverShowsAddress`, `WaitNotBackedOffAsRefusal`) and `DirectNotify` adopted; `DirectStanding.tla` `coreowns` | Group 3 T2, T4, T5 |

Periphery is built first and modelled alongside. Build tasks may start before their spec exists:
- `LinkReap.tla` beside H-T2 and H-T10;
- `LinkStall.tla` beside H-T5;
- `EventPump.tla` beside H-T8's pump change;
- `Shaper.tla` and the rest of `ShapingBook.tla` beside Group 2 T2 and T3;
- `UpgradeGuard.tla` beside Group 3 T3;
- `DirectLinks.tla` beside Group 3 T2.

Revised critical path:
- **M-0** first.
- **In parallel:** M-1 with H-T6; M-3 with H-T7; M-6 with Group 3 T2.
- **Then** M-2 with H-T8 and H-T9, which is the hub.
- **Then** M-4 and M-5 with Group 2 T6 to T9.
- **Witnesses last.**

H-T1, H-T4, H-T11 and Group 2 T1 and T5 do not wait on any spec.
