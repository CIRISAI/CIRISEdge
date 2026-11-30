# What the Constitution says edge must do, checked against the 47 rebuild

**Text:** CIRISConstitution tag `v1.0-rc23-pre5`, the newest rc23 pre-release after `git fetch --tags`. It was read with `git show`; nothing was checked out.
**Rebuild:** `/home/emoore/CIRISEdge-saf` at these tips, 2026-11-29:
- `work/47.0` 8c705286
- `s47/peer` 734d7184 (`s47/pairing` is the same commit)
- `s47/link` 3e7b223c (`s47/direct` is the same commit)
- `s47/replicate` e445fd74
- `s47/adapter` 847ffb43
- `s47/rooms` 1a8802af
- `s47/mail` 93744b63
- `s47/callwire` ab8a8fe1
- `s47/budget` 7e3f9cda
- `s47/tree` cddf988d

There is no files or blobs branch, and no files design in `CIRISEdge-453/FSD`.

**Designs:** `CIRISEdge-453/FSD/EDGE_47_CLEAN_MESH.md` (PLAN, its rulings in 5.1a), `EDGE_47_RETURN_DESIGN.md` (RD), `EDGE_47_CALLS_DESIGN.md` (CD), `EDGE_47_CALLS_INV.md` and `EDGE_47_CALLS_LINK.md`, `EDGE_47_FEATURE_LEDGER.md`, `EDGE_47_CC_INTENT_LEDGER.md`.

**Method:** the text was read in six slices:
- F1: Part 5, 5.1 to 5.3.2 and 5.3.3.11 to 5.3.6
- F2: Part 5, 5.3.3 to 5.3.3.10 (streaming and the link)
- F3: Part 5, 5.4.1 to 5.4.6 up to the Anonymous Tier
- F4: the Anonymous Tier, 1.13.3, Part 6, Part 7, the digests and mesh_config
- F5: Parts 2 and 3
- F6: Parts 4 and 8 and the registers (`refusal_tokens.tsv`, `constants.tsv`, `claims.tsv`, `WIRE_VOCABULARY.md`, `CIRISEdge.cc_impl.tsv`, divergences, key_roles, family_placement, the formal doors and READMEs)

Row ids (F1-n … F6-n) point into the slice tables in section 1.

**Load-bearing claims I re-checked against the code myself:**
- The device-join check order on both branches.
- The halt being booked as a retryable refusal. I found a nuance; see A1.
- The wrap id on `rooms/keys.rs:48`.
- The relay defaults: `rns.rs` `enable_transport: false` and mailbox `hold`.
- The mailbox hold of 3,600,000 ms, against the register's 7,200 s. The register's row is the onion rendezvous mailbox; see A41.
- Unattributed links carry no replication frames (`s47/peer node.rs:704-707`).
- The `link_seal_*` token spelling (`seal.rs:113-119`) against the register's `seal_*`.
- Hello magic `CMHL` and link-open `CLNK`, where the plan says `CHLO`.
- `MAX_STATEMENT_LEN = 1<<20` (`frame.rs:23`).
- The dialler applying the plain Hello and then resolving by destination hash (`peer.rs:1085-1147`).
- The text of CC 3.2 "Adding a device" (a) to (f).

**Not done:** nothing was built or run. In particular the vector tests were not run, and the size estimates in A43 and A44 are arithmetic, not measurements. Where a status rests on what the store's answer will mean (`may_receive`, `Resolve`), the row says so.

---

## A. MISSING and DIFFERS, most serious first (consolidated, deduplicated across slices)

Order of seriousness:
1. who may receive or carry something, and the halt;
2. keying and attribution;
3. device join;
4. named refusals;
5. calls;
6. shaping, relay and first contact;
7. files;
8. sizes and timers;
9. the register and digests.

"Known" marks an item the brief already listed as found tonight.

### Who receives, carriage, the halt

| # | Status | What | Rows | Evidence |
|---|---|---|---|---|
| A1 | DIFFERS | **A halt that arrives before its bundle must wait and is never refused (CC 4.2.1.1).** Two paths, neither safe. (1) The s47/adapter persist adapter maps every engine wait, `AccordRootNotHeld` included, to `Refused{retryable:true}`. The s47/peer core retries a retryable refusal 5 times, then gives up for the session. (2) s47/replicate has the right core: a `PutOutcome::Waiting` that is owed with no cap. But the adapter emits no `Waiting`, and s47/adapter's port has no such variant. The halt is safe only once the two are integrated. | F6-3 | `s47/adapter src/store_port/persist.rs:157-162` (comment "47: becomes PutOutcome::Waiting at integration"), test row `:445`; `s47/peer src/mesh/replicate.rs:148` (`max_retries: 5`), `:835-842`, `:916-927`; `s47/replicate src/store_port.rs:172-177`, `src/mesh/replicate.rs:1010-1024` |
| A2 | MISSING (known) | **Accord rows (halt, notify, drill, confirmation, resumption, later bundles) and tombstones move before any walk, reach every node, and are carried by strangers once checked as a seated holder's signature** (CC 4.2.1.1, 4.5.3, 5.4.6 "who carries what", CLM-stranger-carries-consent-free). Replication is feed order only. "accord" does not occur in `src/mesh`. | F6-1, F6-2, F6-27, F3-62 | `s47/peer src/mesh/replicate.rs:12-22`; FEATURE_LEDGER line 368 |
| A3 | DIFFERS | **Strangers get nothing but the Hello.** The text carries the consent-free public set to a stranger: key records, revocations, occurrences, unowned routes and accord rows. A responder also serves a stranger the announced federation testimony of a subject whose live federation owner-binding it holds (#752). In the rebuild, Have/Want/Row/Miss on an unattributed link are dropped. | F3-61, F3-63 | `s47/peer src/mesh/node.rs:704-707` ("Replication frames only flow on an attributed link"); `peer.rs` module rule 3; FEATURE_LEDGER line 361 |
| A4 | DIFFERS | **What moves to a peer** (CC 5.2, 6.1.5.3; CLM-moves-requested-required-appropriate). The text: only what is requested, or required, and appropriate; "never a copy of the mesh"; required rows before any walk; a superseded row only on request. The rebuild: the whole feed from a cursor, superseded and held rows included, filtered by `may_receive` alone. This is right only if `may_receive` answers "required or appropriate", which the plan leaves to the kernel's future `route`. | F1-19, F1-21, F1-22 | `s47/peer src/mesh/replicate.rs:12-22`; `store_port.rs` (`since`, Page doc); PLAN section 4 |
| A5 | MISSING | **"Requested": a subject or dimension pull.** No frame and no port verb. FEATURE_LEDGER row 262 says edge keeps "the want-set and pull protocol". | F1-20 | `frame.rs:47-59` (only HELLO, HAVE, WANT, ROW, MISS, REQ, RSP) |
| A6 | DIFFERS / AMBIGUOUS OWNER | **The Rooted floor** (CC 5.3.4, T8: what crosses before Rooted, and what waits for it). Edge has no Rooted state. It rests wholly on the store, and no port verb or document says the store implements it. The allegiance rows that the text lets cross before Rooted wait for attribution in the rebuild. | F1-46, F1-48 | `store_port.rs` (no Rooted); FEATURE_LEDGER row 364 |
| A7 | AMBIGUOUS (possible leak) | **`SealedRecipients` hands every attributed peer the recipient key thumbprints this node answers for.** If a host registers a private room key's X-Wing record (an invitee's key in a private room, CC 5.4.4), a forwarder learns an identifier tied to the room. The text says a forwarder "MUST NOT be handed anything that names the room". | F3-55 | `s47/mail src/mesh/frame.rs:66,249`; `mailbox.rs:590-670` |

### Keying and attribution

| # | Status | What | Rows | Evidence |
|---|---|---|---|---|
| A8 | DIFFERS | **The dialler binds what it receives to no anchor it held before dialling** (CC 5.3.3.10 E1 items 6-7; CC 2.6.8 "What a dialler does"). The text: the received key record must match a code commitment, a key-plane record or a Rooted binding, else fail closed; signer = subject = dialled key is checked before storing; rows of other keys are never stored. The rebuild applies every plain-Hello statement to the store, then accepts the route whose destination hash equals the dialled one. That hash comes from the classical announce. Whether this is safe depends on what the store's `Resolve` will return for a possession-only route. Edge itself has no fail-closed path. | F2-50, F2-51 | `s47/peer src/mesh/peer.rs:1094-1108`, `:1139-1147` |
| A9 | MISSING | **Contact-code dial checks and their refusals.** `code_node_key_mismatch`, `code_route_signer_mismatch` and `code_route_carries_no_transit_key` come before the seal; `code_owner_mismatch` and `code_owner_binding_not_for_node` come after. None of them appears on any branch. A related item, the code's PQC commitment binding the dialled key record (#964), is in the ledger with no design. | F5-15, F6-48 | grep of all branches: 0 hits |
| A10 | DIFFERS | **Device join: "The key that opened the sealed link, the key that signed the device-join request and the key the matching code is derived from MUST be one key"** (CC 3.2 (e)). The v2 first-contact mode proves possession of an ephemeral key only. The door compares nothing against the link, and `IncomingRequest` gives the host no link key, so the host cannot check it either. A `CREQ` is also accepted on a keyed-but-unpromoted link, where the seal has not bound a node key (E1 item 4). Either the handshake carries the initiator's self-signed node key, or the text binds the request to the link another way. | F5-6, F6-42, F2-53 | `s47/peer src/mesh/handshake.rs:27-30,212-214`; `node.rs:95-112,724-757`; `peer.rs` rule 3 |
| A11 | DIFFERS | **Key-grant wrap algorithm.** The text uses `x25519_mlkem768_aes256_gcm_hkdf_sha256` for a wrap to an occurrence's `encryption_pubkeys {x25519, ml_kem_768}`. It allows `xwing_hpke_aes256_gcm_hkdf_sha256` only for a wrap to a ROOM key (CC 3.3.2, 2.6.1.11, 4.4.3.16; `family_payloads_v2.cddl:162`). The rebuild names every grant with the X-Wing string and wraps to one 1,216-byte X-Wing key. A conformant consumer refuses device grants in identity-seated rooms as an unknown string. There are two further gaps: no pinned HPKE info (the text says `CEG-room-wrap/2`; the rebuild uses the caller's info), and the plaintext is a bare 32-byte key rather than the text's map of `dek` plus binding flows. Ruling 5.1a names the row family `key_grant:epoch:v1` but no algorithm. | F1-3, F5-40, F5-41, F6-16, F2-57 | `s47/rooms src/rooms/keys.rs:21-24,47-48,88-112` |
| A12 | DIFFERS | **The StreamKeyBinding the calls design lifts is the old one, not the text's.** The design: `ciris-edge:call-stream:v2` with no length prefixes, a two-part hybrid signature, and no `profile`. The text: `call-stream:v3` with u16 length prefixes, one 3,373-byte composite, and `profile`. Verify v23.8.0 already implements the text (`stream_seal.rs:137`, `stream_binding.rs:180`). The ruling "the binding's bytes do not change" is being read as "the old bytes". The text's known answers cannot pass on the old layout. This also carries the open divergence `edge/delivery_ack…/guard[accountable stream]` (no `profile`). | F2-25, F2-26, F1-33 | CD C.4; CALLS_INV A.3; `manifests/divergences/edge.md` entry 1 |
| A13 | DIFFERS (order needs the authors) / MISSING | **Receiver rates before decapsulation** (CC 5.3.3.10 E1 items 8-9, CLM-receiver-rates-no-cross-charge). The text: per-link, per-sender and node-wide rates "as a set and not a sequence", before decapsulation and before the route row. Code: none; each link decapsulates in its own task with no rate and no permit pool. Design RD H9: one handshake per link and a node-wide window of 256 per 10 s before verification; the per-key rate (16 or 64 per 10 s) is charged only after the confirmation verifies. This is the same forged-claim argument as the device-join door (see section 5). | F2-46, F2-47 | `s47/peer peer.rs:1340-1440`; RD H9 lines 483-500, RD F11 |
| A14 | DIFFERS | **More crosses unsealed than the text allows, and the first frame is wrong** (E1 item 5). The text: the dialler's first frame is a route request; the responder answers with its own route row, plus its key record if asked, at most once per link, behind a node-wide rate checked before parsing. "A link whose first frame is anything else is dropped". The rebuild: the dialler's first frame is a 37-byte plain `CLNK`. The dialled end then pushes its whole Hello unasked: up to 32 statements and 256 KiB, with roster rows, and no rate. PLAN 3.2 records an rc23-pre2 ruling that the route row is pushed as the first frame, but the pre5 text still says request. The ruling has not landed in the text. | F2-45, F2-48, F2-49, F3-67 | `s47/peer peer.rs:105-110,136-140`; `frame.rs:36-38,98-104`; PLAN 3.2 and section 8 ("hello set sent unsealed to any dialler") |
| A15 | DIFFERS | **An unowned node is dialled and announces.** The text says "nobody can dial an unowned node" (CC 3.2 (e)). The rebuild announces unconditionally at start and every 300 s, and hands its Hello to any dialler. The Hello also carries only the route row's statements, not the node's own key record (CC 2.6.8, 3.2 (a)), so a stranger holds the route as `Waiting` and closes with `mesh_peer_no_route_after_hello`. | F5-12, F5-14 | `s47/peer dialer.rs:31-33,95`; `node.rs:370-378,554-557`; `peer.rs:23-27` |
| A16 | DIFFERS | **One outer key per stream.** The text says one outer key is never live for two streams. The design uses one hop key per peer link for all streams, and the derivation is unassigned (CD F.4 sends it to verify). | F2-30, F2-31 | CD C.4, F.4 |
| A17 | DIFFERS | **Promotion timing.** The text: a sender switches to phase 1 after sending or receiving the promotion's confirmation, and a receiver keeps phase 0 per lane until phase 1 opens there. The rebuild: the responder switches at once, and both ends retire phase 0 on every lane at once. This is safe only on the ordered Channel. Once the datagram lane lands, an early phase-1 datagram closes the link (`seal_phase_before_promotion`). | F2-40, F2-41 | `s47/peer peer.rs:863,999`; `seal.rs` `rekey` |
| A18 | DIFFERS | **A pinned seat after a canonical re-bind.** A seat's transit key moves only by `transport:canonical_rebind` (CC 3.3.6.2). `OwnRoute::Pinned` names the row the bundle cites and refuses to start on any difference, so a re-bound seat will not boot. Neither the plan nor the code covers this. | F6-45 | `s47/peer src/mesh/keys.rs:38-39`; PLAN 3.3 |
| A19 | MISSING | **`archive_mode` rotate-forward:** past-epoch content keys are deleted after 30 days (CC 3.2). Edge now owns room keys and evicts by count only. | F5-50 | `s47/rooms keys.rs:49-54,420-433,698-707` |
| A20 | DIFFERS | **Epoch rules against "a mint on every roster change".** The text has removal coalescing (T = 2 s, at most 1,800 epochs an hour), the public-broadcast exemption, and 4.4.3.10's "never because of an admission". `rooms` mints on demand, with the epoch supplied by the host. | F1-9, F1-10, F6-13 | `keys.rs:450-470` |
| A21 | MISSING | **Forced epoch roll before the counter wraps, `MAX_CHUNKS_PER_EPOCH = 2^24`, and the `last_flag` terminator** (CC 5.3.3.1). With a host-supplied epoch, edge cannot roll. | F2-4, F2-5, F2-6, F1-35 | CD C.4 (no terminator rule) |

### Device join

| # | Status | What | Rows | Evidence |
|---|---|---|---|---|
| A22 | DIFFERS (needs the specification's authors) | **Order of checks at the join door** (CC 3.2 (a): "in this order and before any cryptography"). Both orders are in section 5. **The branches disagree:** `s47/link` follows tonight's formal run; `s47/peer` and `work/47.0` follow the text. | F5-3, F6-40 | `s47/link src/mesh/request.rs:230-269`; `s47/peer request.rs:226-267` |
| A23 | MISSING | **"at most a fixed number of pending join requests and one per sender key"** (CC 3.2 (c)). Pending is bounded node-wide only, keyed by request id. | F5-4, F6-41 | `s47/link request.rs:243-249,271-277` |
| A24 | DIFFERS (minor) | **"A known key takes the ordinary path and its record is ignored; an unknown key without a record is dropped".** The door always requires and verifies the record. | F6-46 | `request.rs:96-106,256` |
| A25 | MISSING (known, being restored) | **Matching code derived by the owner's own node from the requester key and challenge** (CC 3.2 (d)). The short authentication string is unaccounted. | F5-7 | FEATURE_LEDGER lines 104 and 378; CC intent ledger G2 open |
| A26 | MISSING | **The fresh device's bootstrap paths:** rooting the genesis bundle's `serve_transport_destinations` and sealing to a seat before dialling the owner node (CC 3.2 (e), 4.4.3.8); the seat binding's `dial_hints` as the cold-start seed, with at least one tcp hint (CC 5.3.4, 2.6.8, in order, skipping unknown types); and the offline or LAN pairing pin, for one link only and never Rooted (CC 3.2 (f), 3.3.6.2, CLM-pairing-payload-transit-pin). `NodeRoute` has no `dial_hints`, TCP comes from host config, and s47/pairing has nothing beyond s47/peer. | F1-41, F1-43, F5-11, F5-16, F6-43, F6-44 | `store_port.rs:220-238`; `rns.rs:17-18`; RD H3 and G1.1 open; FEATURE_LEDGER lines 96, 362, 365 |

### Named refusals and tokens

| # | Status | What | Rows | Evidence |
|---|---|---|---|---|
| A27 | DIFFERS (spelling) | **Seal tokens.** The register has `seal_v1_refused`, `seal_unknown_phase`, `seal_phase_before_promotion`, `seal_open_failed` and `seal_stale_phase`. The rebuild emits them as `link_seal_*` and adds `_truncated`, `_version_unsupported` and `_replayed`, which are not in the register. The vendored known-answer JSON uses the bare names. | F6-52, F2-39 | `s47/peer src/mesh/seal.rs:113-119`; `transit_seal_frame_v2_v1.json:485-787` |
| A28 | MISSING | **The 5.3.3.5 chunk source-authentication tokens** (`av_binding_*` ×7, `av_chunk_trailer_invalid`, `av_chunk_trailer_missing`, `av_chunk_unbound`). None is on a call branch. A few remain as legacy constants only. | F6-51 | `observability.rs:952-961` (not wired) |
| A29 | MISSING / AMBIGUOUS OWNER | **`write_author_has_no_wrap_target`** ("the sealer refuses the write and stores nothing") and **`hard_case:recipient_excluded:{scope_key_id}`** (CC 5.2). `rooms` owns the seal under ruling 5.1a but has neither. | F1-14, F1-15, F6-53 | grep: 0 hits |
| A30 | DIFFERS | **The rebuild's own tokens have no entry in the register:** `mesh_*`, `own_route_*`, `call_*` and `mesh_mail_*`. A mailbox refusal and a join rate refusal are answered (`Refused` or `Busy`). The text's first-contact rule says a refused request gets no answer (CC 5.4.6). | F3-66, F6 tokens | `mailbox.rs:791-853`; `request.rs:239-268` |

### Calls (day one under 5.1a)

| # | Status | What | Rows | Evidence |
|---|---|---|---|---|
| A31 | MISSING | **Signed capacity ads before scoring, and an uplink clamp** (CC 6.1.6 N8, CLM-alm-live-tree-verified). The tree's offer "is NOT the signed capacity ad". `SignedRelayCapacity` and `SubStreamCommitment` have no byte layout anywhere in the text either. `capacity:relay_delivery` (CC 3.1.4 / 3.4.6) has no producer. | F4-60, F4-61, F5-32 | `s47/tree src/call/tree/mod.rs:362-363`; `s47/callwire wire.rs:76` |
| A32 | DIFFERS | **The deterministic, integer-only `compute_alm_topology` that every member computes identically** (CC 6.1.6, PIN-NORMATIVE). The rebuild has only the closed-loop per-node controller, scoring in floating point. The established claim cites a deleted file. | F4-59 | `s47/tree selector.rs:958,971`; FEATURE_LEDGER line 350 |
| A33 | MISSING | **No call seal, binding parser, receive pipeline or datagram lane on any branch.** Every call obligation is therefore at best MET BY DESIGN. Items missing from the design as well: the presence blob `0x05` (176 bytes) and the presence rates (≤5 per 1 s, ≤20 per 10 s, ≥1 per 5 s); the per-stream, per-epoch age floor; layered multipath, sibling-before-parent pull and a missed-chunk fetch; the broadcast pull-only fan-out; and the epoch-roll sequence under one lock. | F2-12, F2-13, F2-17, F2-34, F2-35, F2-36, F2-22, F1-35 | `s47/callwire src/call/types.rs:74-91`; `rns.rs:26-27` ("datagram lanes" left out) |
| A34 | DIFFERS | **Relay and stream rules.** Known, ruling pending: the stream hello is replaced by the signed binding, and the text's relay rules ("only when the link's hello named the stream", "only when the binding's publisher is the peer it heard it from") are loosened. Also: a chunk can overtake its binding (counted, not prevented); there are no per-call member addresses, so a non-member's link is not closed; ReceiverLayerPolicy travels as a new SUBSCRIBE wire; a binding is sent whole, not as CSKB parts; the payload budget is 245 B fixed, where the text gives 244 at MTU 500 and 1,140 direct; at most 16 attendees, where the text says about 50 on direct links; a binding of at most 8,190 B against 8,192; the codec experimental range `0x80`–`0xFE` is refused; the handshake budget is a fixed 15 s rather than scaling with bitrate; and the relay chunk check opens the outer seal before parsing. | F2-27, F2-28, F2-29, F2-32, F2-38, F2-24, F2-19, F2-14, F2-42, F2-11, F2-44, F6-50 | CD C.2, C.3, C.6, C.7, F.6, F.7; `wire.rs:40-62`; `types.rs:89-91`; `peer.rs:142` |
| A35 | MISSING (known) | **`delivery_ack:{stream_id}` rows** (CC 5.3.3.11, 3.4.6). Not emitted on day one. | F5-33 | CC intent ledger G11 |
| A36 | AMBIGUOUS | **"Live reachability … never logged".** The tree's decision log records every peer-state transition with its peer, in memory. I did not find whether it is persisted. A per-peer reachability gauge also survives in the legacy `observability.rs` (CC 8.1.3, 4.4.3.10). | F2-37, F6-35 | `s47/tree tree/decision_log.rs:1-40`; `observability.rs:3627,5237` |

### Shaping, relay, first contact, hidden groups

| # | Status | What | Rows | Evidence |
|---|---|---|---|---|
| A37 | DIFFERS | **"Relay is offered by default on every owned node"** (CC 5.4.6, 4.5.13, CLM-relay-offered-by-default). Rebuild: `enable_transport` defaults to false, mailbox `hold` defaults to false, and RD's `relay_offering` states no default. Missing too: a phone offers relay only while charging on an unmetered network. | F3-58, F6-31, F3-40 | `s47/link src/mesh/rns.rs:112,129` (`enable_transport: false`); `s47/mail mailbox.rs:101-103,132` |
| A38 | MISSING | **Carriage per link.** The text names three standings (end, carrier that said yes, stranger) and a consent-only versus full setting per link. Nothing models them. | F3-60 | staged CLM-link-carriage-axis (#939) |
| A39 | MISSING / DIFFERS | **No shaping code on any branch; design only (RD Group 2).** Where the design departs from the text: cells sit under the AES-256-GCM link seal, not XChaCha20-Poly1305; shaping is negotiated after attribution, not right after the handshake, and a stranger's link is never shaped; the plan says chat rides the shaped tier, the text says only where one end is shaped-only; RD never shapes scoped links; `SHPF` is replaced by a laned cell with `cell_bytes` negotiated over 96 to 1,400, against a fleet constant; and no lever changes ρ or W, against the `shaping.*` relief keys. Missing from the design: displacement at the shaped bound, "every refusal may refer" (a known item: the shaping referral returns with shaping), the referred peer as a proxy, the census return's slot in place of a cover frame, and the scheduled links for one exchange. | F3-14, F3-20, F3-29, F3-30, F3-34, F3-36, F3-38, F3-26, F4-36, F4-39, F4-52 | RD c.1, c.4/c.5, e.1, e.3, e.4, e.7, S11, S19, lines 1002, 1103, 1172, 1201 |
| A40 | MISSING (ruling pending, known) | **Hidden-group destinations.** No per-member, per-epoch destination; no derived-address plane or address table; no scoped-body admission against that table; no phone relay-blinded resolution; and self/family anti-entropy does not run over the derived plane. The text derives destinations from the MLS exporter; the rebuild will use the room key. | F3-46, F3-47, F3-49, F3-52, F4-56 | FEATURE_LEDGER line 225; PLAN section 8 |
| A41 | DIFFERS (one number must win) | **Mailbox hold.** The code holds for 3,600 s and caps a sender's ttl at 3,600 s. `constants.tsv` `rendezvous_mailbox_retention_secs` is 7,200 s with "the text states only 'hour-scale'". That row is the Anonymous Tier's rendezvous mailbox (5.4.6 item 6). The day-one forwarder mailbox of ruling 5.1a has no text and no constant of its own. The mailbox core is also not wired, and it serves attributed links only. | F6-49, F3 text-change item 8 | `s47/mail mailbox.rs:137,155`; `frame.rs:73-75`; `mailbox.rs:17-18` |
| A42 | MISSING | **mesh_config consumers.** No branch reads any key. `antientropy.page_limit` is fixed at 64 against an owner default of 500, and there is no round. The text says a relief with no consumer "is reported as taken while the node keeps working at full rate". Interfaces beyond TCP are also missing: a halt "can ride any channel … radio included". | F4-46, F5-30, F6-20, F6-22 | `s47/peer replicate.rs:140`; `rns.rs` (TCP only) |

### Files, sizes, the register

| # | Status | What | Rows | Evidence |
|---|---|---|---|---|
| A43 | DIFFERS (estimate) | **Size bounds.** (1) CC 2.6.1.6 bounds the PAYLOAD at 1 MiB, and no write-path buffer may be below 1 MiB. The rebuild caps the whole STATEMENT, signatures included, at 1 MiB, so a legal row near the bound is answered `mesh_serve_too_large` and never replicates (the text's token is `envelope_too_large`). (2) The CRSP payload is at most 8 KiB, but the two approval rows come to about 11-19 KB by arithmetic. (3) The sealed envelope is at most 16 KiB, against about 20 KB or more for an invitation answer with rows inside. (2) and (3) are estimates, not measurements. | F1-30, F5-25, F5-60, F5-61 | `frame.rs:23,27`; `s47/mail frame.rs:71` |
| A44 | MISSING (known) | **Files.** Content pull by digest, the 72 h holder liveness, at most 2 holders in parallel, the `ContentMiss` down-weight, full SHA before hand-over, the size check before the digest, the large-file refusal on a shaped-only node, and per-scope storage accounting. No design exists. | F1-24 to F1-29, F3-27, F4-45 | FEATURE_LEDGER row 282 |
| A45 | MISSING | **The register's evidence for edge is gone.** All 19 `impl:CIRISEdge/...` paths in `claims.tsv` and all 51 rows of `CIRISEdge.cc_impl.tsv` (pinned v45.0.2) are absent on every branch. About 30 "established" claims now have no edge artefact. | F6-30 | `git cat-file -e` over the branches |
| A46 | DIFFERS | **Digests overclaim.** The users guide marks large files "in pieces with a receipt" as working today. G28 cites edge MLS epoch keying. G3 cites the deleted acceptance harness. | F4-63 | digest files |
| A47 | AMBIGUOUS OWNER (known items included) | **Owners not settled:** Part 6 aggregation (known); inventory and wholeness witness and the census (staged on CIRISEdge#886, while the CC intent ledger G14 says persist and kernel); StorageBudgetV1; `backpressure.summary_only`; block and ignore. The known items also go here: the probe-pattern observer gate (F5-19, registered, undecided) and the full key directory (now the store's). | F4-62, F5-19, F3 key-directory row | — |

---

## 5. Order of checks (all slices, consolidated)

| Place | Text's order | Rebuild's order | Verdict |
|---|---|---|---|
| **Device-join door** (CC 3.2 (a), p3 line 1163) | per-sender-key rate → per-link rate → node-wide ceiling on pending, all "before any cryptography" → then verify record and signature | **s47/link** `src/mesh/request.rs`: per-link rate (230-241) → expire, then pending ceiling (243-247) → duplicate request id, silent (249-251) → preimage (252-255) → **signature**, silent on failure (256-258) → **per-sender-key rate on the VERIFIED key id** (259-269) → insert pending. Doc at 13-19: "a key record is public, so a rate charged before the signature would let anyone spend a victim's budget with forged requests". **s47/peer and work/47.0**: per-key rate on SHA-256 of the claimed record bytes (226-237) → per-link (239-249) → ceiling (252-256) → duplicate id → signature (265-267) | **DIFFERS, needs the specification's authors.** The text puts the key charge first. The formal run puts it after the signature, because a forged request carrying a victim's public key record would otherwise spend the victim's budget. The other way out keys the pre-signature rate on something the forger cannot name. The branches disagree; whichever merges decides the order. Both orders refuse with `Busy`, and the text's 5.4.6 says a refused request gets no answer |
| **Handshake decapsulation** (CC 5.3.3.10 E1 item 9; CLM-receiver-rates-no-cross-charge) | per-link, per-sender and node-wide rates "as a set and not a sequence", each charging only its own budget, BEFORE decapsulation | Code: none. RD H9: one handshake per link plus a node-wide 256 per 10 s window before verification → per-key (16 or 64 per 10 s) only after the confirmation verifies; a claimed key is never charged | **DIFFERS, same question as the join door, needs the authors** |
| Responder route answer (E1 items 8-9) | node-wide rate before parsing past the tag → the three rates → route row | Hello pushed on link-up with no rate | MISSING |
| Dialler before handshake (E1 item 7; CC 2.6.8 code dial) | hints in order → path request → pre-seal route request → key record against `node_kid` → route signed by that key → transit key present → seal → owner checks; rows of other keys never stored | dial → plain Hello → apply every statement to the store → resolve by destination → check the hash equals the dialled one → handshake | DIFFERS (no anchor; no code checks) |
| Promotion switch (CC 5.3.3.10) | switch after sending or receiving the confirmation; receiver keeps phase 0 per lane until phase 1 opens there | responder switches at once; both ends retire phase 0 on all lanes at once | DIFFERS (a hazard once the datagram lane exists) |
| Responder's first sealed frame (CC 5.3.3.10) | must be CTKC, else close; only the first-contact plane until it verifies | upstream `NotCtkc`; `peer` rule 3 | MET |
| Halt latch against its bundle (CC 4.2.1.1) | a halt before its bundle waits, then latches | retryable refusal ×5, then given up (s47/peer with the adapter); owed with no cap on s47/replicate, but the adapter never says `Waiting` | DIFFERS |
| Binding acceptance (CC 5.3.3.5) | parse → seen → room → stream id re-derives → member → composite verify → install; refusals not cached | CD C.4 has the same order, but with a hybrid verify, not the composite (A12) | MET BY DESIGN (construction differs) |
| Relay chunk check (CC 5.3.3.5) | parse → open outer at hop counter → bound key → trailer present → verify strict → forward, re-sealing the outer only | CD C.6: outer open before parse | DIFFERS (minor) |
| Epoch roll (CC 5.3.3.5) | derive DEK → mint key and binding → roll → swap → remove departed legs → send binding on the remaining legs, under one lock | not stated | MISSING |
| Pacing classes (CC 5.3.3.2) | control, audio, video, bulk | strict class order at the take | MET (`s47/budget pace.rs:17-23`) |
| First-contact receiver (CC 5.4.6 p5 line 1203) | per-sender, per-link, node-wide; no answer on refusal | mailbox: per-link only (20 per 60 s), then recipient and total bounds; answers `Refused` | DIFFERS |
| Shaping negotiation (CC 5.4.3 item 1) | immediately after the E1 handshake, before anything rides | RD S11/S12: after `Attributed` | DIFFERS (RD e.3 open) |
| Ingest of content (CC 5.3.2.11-12) | declared size → full SHA-256 → sniff equals `format` → decode, re-encode, strip, render | no files | MISSING |
| Symbol reassembly (CC 5.4.3) | tag per symbol → whole set or loss → holder pull and full-digest check → else ContentMiss | no symbol layer | MISSING |
| ALM scoring (CC 6.1.6 N8) | verify the capacity ad → clamp uplink → score | scores with no signed ad | MISSING |
| Serve (CC 5.2) | only within the audience at send time | `may_receive` at advertise, and again at serve | MET |
| Device-join approval (CC 3.2 (b)) | binding admitted first, occurrence second; binding applied before linking | both rows carried in one CRSP; edge does not order them | AMBIGUOUS OWNER (host or store) |
| Welcome (CC 5.4.4) | malformed `enc` refused first; signature before unwrap | lifted MLS code does this; grants open store-admitted rows with no signature step in `rooms` | NOT DAY ONE (Welcome); grants correct only if `rooms` opens store-admitted rows alone |

## 6. What tonight's rulings make wrong or unimplementable in the text (the text must change)

These are separate from gaps in the code.

**MLS on day one ("No MLS anywhere on day one", PLAN 5.1a)**
1. **CC 5.1** names MLS throughout: TreeKEM rekey, "per-stream DEK under the group exporter" (`MLS-Exporter("ciris-stream-dek/v1")`), the mechanism by content class (RFC 9420, 0x004D), the leaf vouch with its door and six `leaf_vouch_*` tokens, `leaf_vouch_max_secs`, the exporter-scope table, "an MLS Add is a commit", and the epoch as "monotonic, per stream_id". It must become: a room key named (room, minter, epoch) with a host-supplied room counter (two minters may mint the same number), and stream key = HKDF(room key, `CEG-stream-dek/1`, room group id, minter, epoch, stream id). The known answer is owed. (F1 e1-e3, F6 6.2, 6.5)
2. **CC 5.3.3, 5.3.3.1, 5.3.3.5, 5.3.3.7**: "keys derived per MLS epoch", the binding `epoch` "the room's MLS epoch", "publisher is in the room's MLS group", "dials only the room's MLS members at their derived call addresses", `key_grant:stream:v1`. These become `key_grant:epoch:v1` and the store's roster answer. **5.3.3.1 "Substrate MUST force an epoch roll before wrap"** is unimplementable under a host epoch: restate it as a new stream (a fresh join nonce) before the wrap, or as "the host mints". (F2 6.1, 6.2)
3. **CC 5.4.1 to 5.4.3**: `K_record_id`, `K_symbol` and their rebind on MLS Add/Remove come from the exporter. **CC 5.4.6**: `S_dest = MLS-Exporter("ciris-scope-destination-v1")`, rotation with install-next, activate and seal, and addressing material distributed over MLS. All need a room-key form or a "not day one"; the ruling on derivation is pending. (F3 5.1, 5.4)
4. **CC 5.4.4** "the only Welcome construction … required for every Welcome". There is no Welcome on day one. The text must specify the grant wrap instead: its HPKE `info`, and that the grant row's own signature replaces the inviter's signature over `enc`. **CC 5.4.5**: "a per-community witness chain MUST be signed inside the community's MLS encryption". (F3 5.2, 5.3)
5. **CC 3.1.4 `mls:leaf_vouch`**: "the transport owns the MLS group, its leaves and the door". Also CC 3.1.3.2 "a room key cannot deny its MLS traffic", `CEG-mls-group/2` and `CEG-mls-call-group/2`, and the edge-owned open encoding for a call group's MLS group id. **CC 3.2 `archive_mode`** keys "survive past their MLS epoch". **CC 6.1.9** census draw `H(group_exporter_secret ‖ period)`. (F5 5.2, 5.3; F4 6.1)

**Epoch changes ("a mint on every roster change, admission and removal alike", PLAN 5.1a)**

6. **CC 4.4.3.10** "rotates because of a removal and never because of an admission", and **CC 3.2 DEK cascade** "wrapped to a member admitted mid-epoch". Both contradict the ruling. **CC 5.1** removal coalescing (T = 2 s) and the public-broadcast exemption: the ruling must adopt them, or the text drops them. (F6 6.1; F5 5.4; F1 e4)

**What edge builds and carries (PLAN 5.1a: "edge … builds no row"; the four carried things)**

7. **CC 3.1.3 and 3.1.4** "Edge also emits on the one `system:*` family": `transport:{kind}`, `delivery:{class}`, `peer_reachability:{network}`, `key_boundary:{scope}` and `config:transport`. Also `CLM-capacity-relay-delivery`'s "edge-owned leaf" and **CC 3.4.6** `delivery_ack` "Edge's too". The producer must be renamed (persist or server). (F5 5.1; F6 6.6)
8. **CC 2.6.1.12 open encodings** assigned to edge: "the contents of a sealed invitation", and "the key a first invitation is sealed to". The host seals and picks the recipient; edge carries opaque bytes. The owner column must move. (F5 5.7)
9. **CC 4.2.1** "`FederationAnnouncement` priority `AccordCarrier`". No announcement object exists on the rebuilt wire, so the halt's priority must be restated as a carriage order over rows. **`WIRE_VOCABULARY.md` as a whole** describes the retired envelope: 25 Tier-1 variants, 501 on an unknown kind, an 8 MiB cap. Day one has exactly one opaque kind. (F6 6.3, 6.4)
10. **CC 4.4.3.4** "nothing is ever an opaque blob held by a stranger" contradicts the forwarder mailbox that 5.4.6 and the ruling require. It needs a carve-out for hour-bounded sealed envelopes. **CC 5.4.6 "the hour scale of the rendezvous mailbox below"** points at the 47.1 rendezvous mailbox: the day-one forwarder mailbox needs its own sentence and constant, and `rendezvous_mailbox_retention_secs` 7,200 must not be read as it. (F6 6.9, 6.10; F3 5.8)
11. **CC 5.4.6** "refreshed via the existing `federation_keys` anti-entropy". That mechanism is gone; the key directory is the store's replication. (F3 5.7)

**The link, the route row and the seats**

12. **CC 5.3.3.10 E1 item 5**: the pre-seal route REQUEST, against PLAN 3.2's rc23-pre2 ruling that the dialled node pushes its route row as the first frame. One must move. If the push stays, the text must also cover the plain `CLNK` link-open frame, and pin `link_id`, which the text never defines. (F2 6.7, 6.10)
13. **CC 5.3.3.10 E1 item 9**: the bounded hold. The ordered Channel closes on early frames by design (RD F6). If accepted, the hold sentence goes. (F2 6.8)
14. **CC 3.3.6.2 against PLAN 3.3**: a Pinned seat pins the row the bundle cites, and after `transport:canonical_rebind` that is no longer the binding in force. **CC 5.4.6 item 1 and 1.13.3.3** `seat_without_hop_key`: with onion in 47.1, every 47.0 seat is non-conformant. Because a pinned seat never supersedes its own row, adding the hop key in 47.1 re-bakes the seat binding; that cost has to be decided before genesis. (F6 6.11; F4 6.3)
15. **CC 3.2 (e)** "one key" across link, request and code. As written it needs the initiator's self-signed node key inside the handshake, which verify's possession-only first-contact mode does not carry. **CC 3.2 (a)** order of checks: see section 5. (F5 5.8, 5.9)

**Calls (the design's settled choices, CD F.6 and F.7 ask the CC)**

16. **CC 5.3.3.5** CSKB binding parts (15-byte header, 64 parts, 4 in flight, reserved prefix), the stream hello (known, pending), and "one chunk, one link payload … channel payload MDU" with 244/1,140. **CC 5.3.3.6** "NOT a new wire". **CC 5.3.3.2** direct links between participants. **CC 5.3.3.7** "one outer key is never live for two streams". **CC 5.3.3.5 vs 5.3.3.8**: the head-interval member is not in 5.3.3.5's member list, and "trailing bytes are refused". (F2 6.3-6.6, 6.9, 6.12)
17. **CC 6.1.6**: it pins a deterministic `compute_alm_topology` and also calls parent selection edge-internal. The `SubStreamCommitment` and `SignedRelayCapacity` preimages are PIN-NORMATIVE with no bytes. (F4 6.6, 6.7)
18. **CC 5.3.3.11 accountable `profile`**: against "the binding's bytes do not change". Either `profile` enters the binding (the text's v3 binding, which verify already implements, A12) or the text drops it. (F1 e7)

**Shaping, and the wrap ids (not covered by tonight's rulings, but blocking as written)**

19. **CC 5.4.3** "MUST use uniform XChaCha20-Poly1305" against cells under the v2 link seal (RD e.4). "Negotiated immediately after the E1 handshake" and CLM-link-shaping "in the CTKX handshake": CTKX v2 has no shaping field. **CC 5.4.6 item 3** `SHPF` against the laned cell, and C073's fleet constant against a negotiated `cell_bytes`. **6.1.5.1 `shaping.rho` / `window_secs`** consumers against RD's "no lever changes ρ or W". (F3 5.5, 5.6, 5.9; F4 6.2, 6.8)
20. **Wrap ids:** CC 3.3.2's closed `wrap_algorithm` set says v2 is "MANDATORY for every wrapped DEK", while Part 2 and the CDDL admit the X-Wing string for wraps to room keys. **CC 2.6.1.11 and 4.4.3.16** do not say which string applies to a room key granted to a member DEVICE under the ruling. CC 2.6.1.11 also wraps a map under `CEG-room-wrap/2` where the rebuild wraps a bare key. One side must move before genesis. (F1 e6; F5 5.5, 5.6; F6 6.12)

**Register and claims**

21. Re-pin or downgrade every edge-evidenced "established" claim, among them: `CLM-transport-edge`, `CLM-pre-seal-route-fetch`, `CLM-pre-seal-bounded-hold`, `CLM-receiver-rates-no-cross-charge`, `CLM-link-shaping`, `CLM-announce-suppress`, `CLM-first-contact-live-binding`, `CLM-welcome-wrap`, `CLM-deterministic-alm`, `CLM-wholeness-witness`, `CLM-namespace-realtime`, `CLM-chunklayer` and `CLM-liveness`. Divergence entry (ii) "handshake differs" is stale against CTKX v2. **CLM-onion-hop-key** still describes a base64 pair, where the route row has one 1,216-byte key. **CLM-onion-route** still assigns layers from serve seats. **`seat_opted_out`** is in the text but not in `refusal_tokens.tsv`. The digests overclaim (A46). The inventory and census owner is stated two ways (A47). (F6 6.8; F4 6.4, 6.5, 6.9, 6.10; F3 5.10)
22. **Labels the plan owes the text:** the chat suite is `CEG-chat-body/1` in PLAN 5.1a but `CEG-chat-key/1` in code (`s47/rooms keys.rs:58`). Neither, nor `CEG-stream-dek/1`, appears in the text. The genesis bake owes known answers for the chat body suite and the stream key (PLAN 5.1a). The hello magic is `CMHL` in code (`s47/peer frame.rs:47`) where the plan says `CHLO`; `CHLO` is taken by the old `AV_HELLO` in `wire_bytes.rs:387`.

---

## 1. The obligations table, by slice

Columns: # | Section (claim) | Obligation | Kind | Status | Evidence. Each slice's table is reproduced as its fork wrote it; ids match section A. Some rows carry a split status, explained in the row.

### Slice F1

| # | Section / claim | Obligation (short quote, then paraphrase) | Kind | Status | Evidence |
|---|---|---|---|---|---|
| F1-1 | 5.1 PQC at rest | "MUST be wrapped with wrap_algorithm: v2 … never v1": every DEK wrap is hybrid | keying | MET (hybrid), but see F1-3 | s47/rooms `src/rooms/keys.rs:40-41,501-511` (X-Wing HPKE only, no classical path) |
| F1-2 | 5.1 | "A Consumer MUST reject a streaming epoch grant carrying wrap_algorithm: v1": install refuses a v1 grant | keying | AMBIGUOUS OWNER | `rooms::install_grant` (`keys.rs:517-545`) never reads `wrap_algorithm`. The module says "it carries the string" (`keys.rs:24`). The check is the store's or host's |
| F1-3 | 5.1 One construction, one wire identifier; CC 3.3.2 | "exactly one wire identifier … x25519_mlkem768_aes256_gcm_hkdf_sha256": serialize and accept only that string | keying, limits/tokens | DIFFERS | `keys.rs:48` `WRAP_ALGORITHM = "xwing_hpke_aes256_gcm_hkdf_sha256"`. The construction is X-Wing HPKE RFC 9180 base (`keys.rs:21-24`), not the X25519+ML-KEM-768 hybrid. Not covered by 5.1a |
| F1-4 | 5.1 Identifier form | "Domain-separation constants … MUST be used exactly as written": `cewp-key-grant/v1`, `ciris-stream-nonce/v1`, symbol label, HPKE suite_id | keying, tokens | DIFFERS | `cewp-key-grant/v1` is not in edge; the HPKE `info` is the caller's (`keys.rs:23,501-511`). `ciris-stream-nonce/v1` was not found on any branch (`git grep` across rooms, peer, mail, callwire, tree). The symbol label was not found. See (c) |
| F1-5 | 5.1 Epoch index | "Epoch index is monotonic, per-stream_id": separate axis from rotation_chain | keying | SUPERSEDED BY RULING | 5.1a: the epoch is "a room-level counter the host supplies". `rooms` keys by (room, minter, epoch) (`keys.rs:63-74`), and two minters may hold the same number (`keys.rs:4-10`) |
| F1-6 | 5.1 Epoch triggers | "Member removal: MANDATORY rotation": later content is sealed under a key the removed member lacks | keying | MET BY DESIGN (host-driven) | 5.1a "a mint on every roster change". `rooms::mint` (`keys.rs:455-470`) and `require_fresh_epoch` close old keys for sealing (`keys.rs:703-712`, `RoomsError::EpochClosed`) |
| F1-7 | 5.1 Epoch triggers (addition) | "an MLS Add is a commit": the epoch advances on addition | keying | SUPERSEDED BY RULING | 5.1a: no MLS, a mint on admission too |
| F1-8 | 5.1 Removal coalescing; CC 4.4.3.22 | "each minter rotates before its next sealed write" | keying | MET | `keys.rs:703-712` `require_fresh_epoch`. A seal under a closed key fails `EpochClosed` (`keys.rs:547-560`) |
| F1-9 | 5.1 Removal coalescing | "The substrate MUST coalesce removals … T defaults to 2 s" | keying | DIFFERS | No coalescing in `rooms`. 5.1a mints per roster change, and the ruling is silent on coalescing |
| F1-10 | 5.1 Public-broadcast exemption | "member removal MUST NOT force rotation" for a public community's live stream | keying, calls | DIFFERS / AMBIGUOUS OWNER | Nothing exempts a public room. 5.1a mints on every roster change |
| F1-11 | 5.1 Public-broadcast exemption; 5.3.3.5 | "publisher … MUST be a member seated on the room's roster": refuse `av_binding_publisher_not_member` | calls | MET BY DESIGN | CALLS_DESIGN lines 441, 574, 620, 938 (store-port verb `room_member`). Code: s47/tree `src/call/tree/admission.rs:294-305` has a roster gate; the token is not in code |
| F1-12 | 5.1 Rekey conforms to MLS TreeKEM; one DEK, two distributors; per-stream DEK under exporter | DEK derived from the MLS exporter `ciris-stream-dek/v1` ‖ stream_id_utf8 ‖ epoch_be8 | keying, calls | SUPERSEDED BY RULING | 5.1a "stream key = HKDF(room key, CEG-stream-dek/1, room group id, minter, epoch, stream id)". Code: `keys.rs:19-20,59,286-293,717-731`. The lifted MLS derivation stays at s47/rooms `src/rooms/mls/group.rs:125` (unused). Known answer owed (5.1a). Note: stream_id is 32 bytes (`call/types.rs:19-24`), not the text's 67/69-byte UTF-8 id |
| F1-13 | 5.1 Mechanism by content class; leaf vouch; door of a leaf | MLS suite 0x004D, `mls:leaf_vouch`, the six leaf refusals in order, 30-day term, 1/8/32 entries | keying | SUPERSEDED BY RULING | 5.1a "No MLS anywhere on day one". Lifted code under `src/rooms/mls/` (s47/rooms) is not on the path |
| F1-14 | 5.1 exporter scope table; 5.4.1/5.4.6 | "addressing: the record secret and the destination secret" come from the exporter | hidden groups/addressing | DIFFERS (ruling pending) | Known: the rebuild will derive from the room key, ruling pending. Nothing in code |
| F1-15 | 5.1 Content at rest | "The MLS group never keys a chat body": chat sealed under the content DEK carried by `key_grant:epoch:v1` | keying | MET | 5.1a chat body. `keys.rs:12-17,305-325,547-` (AES-256-GCM, per-author key) |
| F1-16 | 5.1 Forward secrecy / PCS | PCS not by default. A deployment MAY require periodic key updates | keying | NOT DAY ONE | CC_INTENT_LEDGER G7: "a new key is minted only on a roster change … state it" |
| F1-17 | 5.1 Catch-up bound | "Operators MUST ship the depth cap with the cascade". A catch-up against an evicted epoch returns `ContentMiss` | keying, files | NOT DAY ONE (no kept streams) / MISSING (ContentMiss) | No kept-stream cascade in the rebuild. `ContentMiss` retired (FEATURE_LEDGER row 282) |
| F1-18 | 5.2 audience | "A row is served to a node in its audience and to no other" | replication | MET (by the store's answer) | `replicate.rs:12-22`: asks `MayReceive` at advertise time and again at serve time. `store_port.rs` rule 2 |
| F1-19 | 5.2 What moves to a peer | "never moves because it is federation-tier": move only when requested or required, and appropriate | replication | DIFFERS | Whole-feed advertise, see item 2. FEATURE_LEDGER row 263 MOVES-OUT to the kernel `route`. Plan §4 |
| F1-20 | 5.2 What moves (requested); 5.3.2.9 | "the peer itself pulls for a subject or a dimension" | replication | MISSING | No pull frame (`frame.rs:47-59`) and no port verb. FEATURE_LEDGER row 262 keeps the pull protocol for edge |
| F1-21 | 5.2 | "What is required moves before any walk" | replication | DIFFERS | The feed is read in admission order from `None` (`replicate.rs:12`). There is no required-first class |
| F1-22 | 5.2 | "offered unasked is the live state, and a superseded row moves on request" | replication | DIFFERS | The feed includes every statement and held rows (`store_port.rs` `Page`, `since`), unless the store's `may_receive` filters superseded rows |
| F1-23 | 5.2 What an outsider cannot do | a non-member "cannot discover that the bytes exist": no frame reveals a withheld row | replication, privacy | MET | `replicate.rs:14-22` ("a No is skipped silently", "one Miss that never says why"). Plan §5.1 (CMIS carries no reason) |
| F1-24 | 5.2; 5.3.2 | "cannot issue ContentFetch … no holding claim it can observe names a holder" | files | MISSING | Content fetch is retired (FEATURE_LEDGER row 282). It must gate on the store when it returns |
| F1-25 | 5.3.2 | bytes travel "via Edge transport substrate: MessageType::ContentFetch + ContentBody + ContentMiss" | files | MISSING (returns with files) | Not in `frame.rs`. CC_INTENT_LEDGER item 4 "PART, G6". No files design |
| F1-26 | 5.3.2.1 | "live for 72 hours": a holder's `here` report expires and the holder reads unknown | files | MISSING / AMBIGUOUS OWNER (store reads custody:ack) | not found |
| F1-27 | 5.3.2.1 | "at most 2 holders in parallel", per chunk too | files | MISSING | not found (the blob swarm is deleted, FEATURE_LEDGER row 314 UNACCOUNTED) |
| F1-28 | 5.3.2.1 | "MUST NOT withdraw the holder's report": record the miss, downweight the holder | files | MISSING | not found |
| F1-29 | 5.3.2.11 | "MUST verify the full SHA-256 … BEFORE handing the bytes": compare length to declared size first, refuse an overrunning `ContentFetch` | files | MISSING / AMBIGUOUS OWNER (CCC is the consumer: host or edge's fetch) | FEATURE_LEDGER row 323 "CEG content discipline" UNACCOUNTED |
| F1-30 | 5.3.6.1 ENVELOPE_TOO_LARGE; CC 2.6.1.6 | "Raised at every write path": a 1 MiB payload bound, a buffer ceiling no lower than 1 MiB | limits | DIFFERS | `frame.rs:23` caps the statement (not the payload) at 1<<20, so a legal statement can exceed it. Link `MAX_MESSAGE` is 2 MiB (s47/peer `src/mesh/link.rs:14`). Seal `DEFAULT_MAX_FRAME` is 4 MiB (`seal.rs:58`) |
| F1-31 | 5.3.2.7 two tiers | "A local row … MUST NOT be served as federation-authoritative" | replication | AMBIGUOUS OWNER (store's feed and may_receive) | Edge serves only what `since` and `may_receive` give |
| F1-32 | 5.3.2.8 | ingest gate "MUST reject" a row lacking the ML-DSA-65 half; "store-then-quarantine is non-conformant" | replication, attribution | MET (delegated) | Edge hands bytes to `apply` untouched and keeps nothing (`replicate.rs:23-27`, `store_port.rs` rules 1, 3). The store decides |
| F1-33 | 5.3.3.11 | `delivery_ack:{stream_id}`: the subscriber's ack over stream_id, epoch, k, chunk_root; the accountable `profile` | calls, attribution | NOT DAY ONE | Known: not emitted day one. CC_INTENT_LEDGER G11. The binding carries no `profile` (divergences/edge.md entry 1) |
| F1-34 | 5.3.3.12 | "MUST NOT append chunks into a node's audit log" or a TS log | calls | MET | Chunks ride one datagram each and are logged nowhere (s47/callwire `src/call/wire.rs:7-24`). No audit log found in `src/call` |
| F1-35 | 5.3.3.13 | "keeps broadcast fan-out pull-only", call chunks push through the member relay tree | calls | DIFFERS (part) | The relay tree exists (s47/tree `src/call/tree/`). No broadcast `live_stream` pull path. `MAX_CHUNKS_PER_EPOCH` not found |
| F1-36 | 5.3.3.12 | a stream's heads are `stream:head` rows, and the head interval stays above its floor | calls | AMBIGUOUS OWNER (persist produces rows) | No head producer or interval in the rebuild |
| F1-37 | 5.3.1 / 2.6.1.11 | a Receipt "rides in the statement's unprotected header, label 394": the bytes differ, the signature is the same | carriage | MET | `replicate.rs:887-899`: same id with different bytes is `mesh_row_header_variant` and both go to the store. Edge never re-encodes (`store_port.rs` rule 1) |
| F1-38 | 5.3.4 Rooted seed | "a node dials only a peer whose transit pair it holds authenticated" | keying, first contact | MET (route row or pre-seal hello) | s47/peer `src/mesh/peer.rs:21-32`: the route comes from the store (`node_at`), applied from the Hello, and must equal the dialled destination |
| F1-39 | 5.3.4 | source (a): the identity's own hybrid-signed `transport_destination` row "from any source" | first contact | MET (store admission) | `peer.rs:21-28` applies Hello statements to the store, then reads `node_route` |
| F1-40 | 5.3.4 | source (b): "or a Rooted binding" (the bundle seed lands Rooted at first open) | first contact | AMBIGUOUS OWNER (store and host seed) | Edge reads whatever route the store holds. Seeding is not edge's |
| F1-41 | 5.3.4; CC 3.2 (f) | source (c): "or a pairing pin", pinned for that link alone | first contact, device join | MISSING | Not on s47/pairing or s47/peer. Known: being restored |
| F1-42 | 5.3.4 | the fresh node "dials it first under the seal" | first contact | MET | s47/link `src/mesh/dialer.rs:92` `prefer` (bootstrap or seat destinations dialled first, never evicted), rule 2 at `:17-19` |
| F1-43 | 5.3.4 | seat binding "carries dial_hints … at least one tcp hint": a cold-start seed | first contact | MISSING | `NodeRoute` has no `dial_hints` (`store_port.rs:220-238`). TCP comes from config only (`rns.rs:17-18`). RETURN_DESIGN G1.1 open |
| F1-44 | 5.3.4 | "The seat's live signed route row supersedes it once a link is up" | first contact | MET BY DESIGN (code differs) | The code hands a boot snapshot Hello (`peer.rs:253`). RETURN_DESIGN F2(i), H2 "the first frame is live". The host publishes the row (`node.rs:19-24`) |
| F1-45 | 5.3.4 overlap rule | "does not sign a rotation that would retire the pinned pair"; a pinned node never re-signs | keying | MET | `keys.rs:32-41` `OwnRoute::Pinned`. `node.rs:19-24,359-368` reads and never publishes, and refuses to start on a mismatch (`own_route_pinned_missing`). Plan §3.3 |
| F1-46 | 5.3.4 What crosses before Rooted; T8 | "What waits for Rooted … a federation-tier row" served to a third party | who receives, replication | DIFFERS / AMBIGUOUS OWNER | No Rooted state in edge. Relies wholly on the store's `may_receive` (FEATURE_LEDGER row 364). The leftover token is at s47/rooms `src/observability.rs:282-291` |
| F1-47 | 5.3.4 | "the pairing plane" crosses before Rooted | device join | MET | `peer.rs:89-92`: on a keyed, unattributed link, `Request`/`Response` go upward with `peer: None` |
| F1-48 | 5.3.4 | "bootstrap kinds and the allegiance rows", and rows addressed to the peer, cross before Rooted | replication, first contact | DIFFERS (part) | Before attribution only the Hello (own route statements, `node.rs:369-378`) crosses. Allegiance rows wait for attribution and then the store's answer (`peer.rs:91-96` refuses Have/Want/Row/Miss when unattributed). Plan §5.1 says CHLO carries the key record too, but code carries route statements only |
| F1-49 | 5.3.4 transit pair from seed | "The transit pair is derived deterministically from the custody seed" | keying | MET | `keys.rs:44-55` (32-byte X-Wing seed). Plan §3.3. The default custody is a seed file, not the keystore (plan §8 finding) |
| F1-50 | 5.3.4 | "A canonical node is one source of route rows, never a required party": two peers holding each other's rows seal directly | first contact | MET | The dialer dials any destination it holds a route for (`dialer.rs:17-19`). Nothing names a canonical |
| F1-51 | 5.3.4 | "a node MAY relay the bundle of a lineage its owner has not accepted" | carriage | MET (implicitly) | Bundle rows replicate as rows under the store's answer |
| F1-52 | 5.3.4 two-bundle fork | "the consumer runs no agent and serves nothing of that mesh" until re-anchored | accord/halt-adjacent, carriage | AMBIGUOUS OWNER (host and Verify) | No hook in edge to stop serving on a fork |
| F1-53 | 5.3.4 | `serve_transit_pair_rotation_before_rebind`: a node "does not count it" | keying | AMBIGUOUS OWNER (store admission) | Token not in edge |
| F1-54 | 5.2 fail-secure exclusion | recipient lacking a valid ML-KEM key is "excluded" and `hard_case:recipient_excluded` emitted | keying | AMBIGUOUS OWNER (MISSING everywhere in edge) | `grant_for` (`keys.rs:501-511`) needs a 1,216-byte key, so a classical-only recipient cannot be wrapped (fail-secure holds). No emission |
| F1-55 | 5.2 author wrap target | "A sealer MUST NOT seal a write where its author has no wrap target": `write_author_has_no_wrap_target` | keying | AMBIGUOUS OWNER (MISSING) | `rooms::seal` takes no recipient set (`keys.rs:547-553`). Token absent |
| F1-56 | 5.2 retroactive grants | new occurrence or family member "triggers retroactive key_grant emission" | keying | AMBIGUOUS OWNER (persist produces rows; rooms has `grant_for`) | `keys.rs:501-511` |
| F1-57 | 5.2 Carrying a sealed frame | "Carrying a sealed frame for someone else is not being in its audience" | sealed envelope/mailbox | MET BY DESIGN (5.4.6 slice) | 5.1a sealed envelope. s47/mail `src/mesh/mailbox.rs:9` ("A stranger may carry an envelope") |
| F1-58 | 5.2 stranger rows | A node "MAY evict" a stranger's row. Eviction is never a refusal | replication | AMBIGUOUS OWNER (store) | Edge books no refusal for store outcomes (`replicate.rs:23-27`) |
| F1-59 | 5.2 a row about a party | "is always served to that node" | replication | AMBIGUOUS OWNER (store's may_receive) | Edge advertises whatever the store answers Yes |
| F1-60 | 5.3.2.12 render tier, ingest pipeline | "The ingest pipeline … belongs on the node": size, SHA, sniff, decode, re-encode | files | AMBIGUOUS OWNER (server or host) | Not edge, unless files lands the size and SHA steps in edge |
| F1-61 | 5.3.6 / 5.3.6.1 | HTTP common shape, error envelope, rate-limit headers | (HTTP) | NOT DAY ONE for edge (retired) | Plan §3 table: the HTTP transport is retired. Server's surface |


### Slice F2

| # | Section / claim | Obligation (quote <15 words + paraphrase) | Kind | Status | Evidence |
|---|---|---|---|---|---|
| F2-1 | 5.3.3 bifurcation | "live media keyed from the group exporter", kept epochs via `key_grant:stream:v1` | keying / calls | SUPERSEDED BY RULING | CM 5.1a: no MLS. The stream key is HKDF of the room key, granted as `key_grant:epoch:v1`. `rk` 286 `stream_dek_info`, 717 `stream_dek` |
| F2-2 | 5.3.3.1 | SFrame AEAD; "keys derived per MLS epoch"; KID = stream_id, CTR = counter | sealing | SUPERSEDED BY RULING (epoch = room-key epoch); construction MET BY DESIGN | CM 5.1a; CD C.4 inner seal = `av_inner_nonce` (VFY av_chunk.rs:152) |
| F2-3 | 5.3.3.1 | STREAM nonce `prefix[7]‖counter_be[4]‖last_flag[1]`, info `ciris-stream-nonce/v1‖"av-"hex‖epoch_be8` | sealing | MET BY DESIGN (verify implements it, edge calls it) | VFY stream_seal.rs:1-9; av_chunk.rs:128 ("av-" form), 152; CD C.4. No edge code yet |
| F2-4 | 5.3.3.1 | "Substrate MUST force an epoch roll before wrap" | sealing | MISSING (and unimplementable as written: the epoch is host-supplied) | not found in `wire`, `types`, CD. CM 5.1a: the epoch is a room-level counter from the host |
| F2-5 | 5.3.3.1 | recommended `MAX_CHUNKS_PER_EPOCH = 2^24` | limits | MISSING | not found (grep across s47/*) |
| F2-6 | 5.3.3.1 | `last_flag` 0x01 on the epoch's final chunk, set by the epoch terminator | sealing | MISSING (the parameter exists, the rule does not) | CD C.4 passes `last`; no terminator rule found |
| F2-7 | 5.3.3.1 | one sender per (stream_id, epoch); own stream_id per participant | sealing | MET BY DESIGN | CD C.4 StreamId per (room, publisher, join_nonce); C.7 own streams |
| F2-8 | 5.3.3.1 | "Substrate MUST reject a chunk-append whose (stream,epoch,seq) collides" | carriage / replay | AMBIGUOUS OWNER (stored chunks are store-side); live dedup MET BY DESIGN | CD C.6 ReorderWindow "dedup across parents"; no stored chunks day one |
| F2-9 | 5.3.3.3 | `codec_id` and ChunkLayer at offset 48..52, clear, not AEAD input | calls wire | MET | `wire` 9-27 layout; `HEADER_LEN = 52` (`wire` 33) |
| F2-10 | 5.3.3.3 | 0xFF requires {0,0,0}; 0x04 is {0,t,0} | calls wire | MET | `types` 100-104 `allows`; `wire` 204, 246 |
| F2-11 | 5.3.3.3 | 0x02, 0x03 reserved; 0x80–0xFE experimental; "no relay reads it" | calls wire | DIFFERS (refused as unknown) | `types` 85-91; tests 340-341 |
| F2-12 | 5.3.3.3 | 0x05 presence blob: 176 B, palette 48 and pixels 128, else refused | calls wire | MISSING | `types` 74-91 (no 0x05); CD C.3 codec list has no 0x05 |
| F2-13 | 5.3.3.3 | every client decodes 0xFF, 0x01, 0x05; "Edge never picks the codec" | calls | AMBIGUOUS OWNER (host decodes); edge-not-picking MET BY DESIGN | CD 0 item 9 ("the codecs" retired from edge) |
| F2-14 | 5.3.3.2 | small group ≤~50 on direct links; large group on the relay tree | calls / direct | DIFFERS | CD C.7 `MAX_ATTENDEES = 16`; CD 0 items 2, 7, 8 (one link per peer, tree always, seat relay day one) |
| F2-15 | 5.3.3.2 | "A member relays for a member… forwards sealed chunks only" | calls | MET BY DESIGN | CD C.4 relay never holds the DEK; C.6 relay branch |
| F2-16 | 5.3.3.2 | member device relays "whether or not its owner has announced it" | calls / first contact | AMBIGUOUS OWNER (dialer reachability of unannounced nodes) | not stated in CD; not found in `s47/link` dialer |
| F2-17 | 5.3.3.2 | stale judged against a per-stream/epoch age floor; needs a confirming second chunk | calls / pacing | MISSING | `pace` 64-73 fixed deadlines 400/800 ms; CD C.5 |
| F2-18 | 5.3.3.2 | control never held behind media; host not reading media does not block control | load / back-pressure | MET (pacer); MET BY DESIGN (receive) | `pace` 29-37 (Control never queued); CD C.6 `FRAMES_OUT = 512` drop-oldest |
| F2-19 | 5.3.3.5 | "One chunk, one link payload… never fragmented… refuses… `ChunkTooLarge`" | calls wire | DIFFERS (Datagram lane, fixed 245 B, other token) | `wire` 40-51; CD C.3, R4, F.7 |
| F2-20 | 5.3.3.2 | send order control, audio, video, bulk; stale media never forwarded | shaping / pacing | MET | `pace` 17-37 strict class order; `pace_stale` at dequeue |
| F2-21 | 5.3.3.2 | presence and bulk get at least a tenth of the rate; only floor sends charged to it | pacing | MET for bulk; MISSING for presence | `budget` 75 `FLOOR_SHARE = 0.10`; no presence class |
| F2-22 | 5.3.3.4 | data streams on the same transport; at scale their chunks are pulled | calls | MISSING | binding `kind` media/share only (CI A.3); no pull path |
| F2-23 | 5.3.3.5 | header 52; a shorter wire, or one without its tag, refused | calls wire | MET | `wire` 47 `MIN_CHUNK_LEN = 52+32`; `ChunkTooShort` |
| F2-24 | 5.3.3.5 | binding in CSKB parts (15 B header, ≤64 parts, ≤4 in flight) | calls wire | DIFFERS (sent whole in Frame::Call) | CD C.3 kind 0x01 "CSKB parts are retired"; `wire` 70, 62 |
| F2-25 | 5.3.3.5 | binding layout v0x02 with `profile`; signature `u16 len = 3373 ‖ composite` | attribution | DIFFERS (design lifts the old v2 layout: two-half bound hybrid, no profile) | CI A.3 lines 150-175; CD C.4; VFY stream_binding.rs:22, 180 implements the text |
| F2-26 | 5.3.3.5 | `stream_id = SHA-256("…call-stream:v3" ‖ u16 len ‖ room ‖ u16 len ‖ publisher ‖ nonce)` | attribution | DIFFERS (design: `call-stream:v2`, no length prefixes) | CD C.4; CI A.3 line 106; VFY stream_seal.rs:137-145 |
| F2-27 | 5.3.3.5 | binding acceptance: parse, seen, room, derive, member, sig, install (2 epochs, 4 streams) | attribution | MET BY DESIGN (member check = store roster, per the ruling) | CD C.4 acceptance order 1-7 |
| F2-28 | 5.3.3.5 | relay forwards a binding only when its publisher is the peer it heard it from | calls | DIFFERS (design also accepts from the subscribed parent) | CD C.3 hello-retired bullet |
| F2-29 | 5.3.3.5 | binding sent on every new leg before fan-out, at every roll, every 10 s; no chunk before its binding | calls | MET BY DESIGN for the cadence; DIFFERS on "no chunk precedes" | CD C.4 re-announce 10 s, roll, new subscriber; C.2 pending table, chunks `av_chunk_unbound` |
| F2-30 | 5.3.3.7 | outer nonce `SHA-256("CIRIS-AV-OUTER-V1"‖link_id‖link_seq_be8)[0..12]` | sealing | MET BY DESIGN | VFY av_chunk.rs:43, 175; CD C.4 |
| F2-31 | 5.3.3.7 | one counter per (link, outer key); "one outer key is never live for two streams" | keying | DIFFERS (one hop key per link for all streams; the key's derivation is unassigned) | CD C.4 "hop key is the one new input", F.4 |
| F2-32 | 5.3.3.5 | bindings only on member legs; dial members' derived call addresses; close non-member inbound | calls / addressing | DIFFERS | CD 0 item 2 (no per-call address), C.6 `call_chunk_unsolicited` |
| F2-33 | 5.3.3.5 | trailer 72 B `source_ms ‖ Ed25519`, label `av-chunk-sig:v2` over header fields and inner_aead | attribution | MET (layout), MET BY DESIGN (signing) | `wire` 23, 36, 273 `trailer_source_ms`; CD C.4 |
| F2-34 | 5.3.3.9 | presence: ≤5 per 1 s, ≤20 per 10 s, ≥1 per 5 s; relay drops the excess, never ends the stream | calls / limits | MISSING | not found in `tree`, `pace`, CD |
| F2-35 | 5.3.3.9 | layered multipath: each layer from a different parent; sibling before parent | calls | MISSING | CD C.7 one parent per stream |
| F2-36 | 5.3.3.2 / E2 | large group: `ContentFetch` for a missed chunk; broadcast pull-only | carriage / files | NOT DAY ONE (blobs 47.x, files design pending) | CM 3 table "Blobs: Out"; CD D (no keep) |
| F2-37 | 5.3.3.9 / E3 | reachability node-local, never attestation, never replicated, never logged | telemetry / privacy | MET BY DESIGN (local); AMBIGUOUS (decision log) | CD C.7; `tree/decision_log.rs` 1-40 PeerState records |
| F2-38 | 5.3.3.6 | ReceiverLayerPolicy advertised over federation_session/key_grant, "NOT a new wire" | calls | DIFFERS (SUBSCRIBE maxima) | `wire` 71 `KIND_SUBSCRIBE`; CD C.3, F.6 |
| F2-39 | 5.3.3.6 | `admits` per axis; 0xFF admitted unconditionally; subscription first; BLINKING_DOT, UNCAPPED | calls | MET (BLINKING_DOT named `BASE_ONLY`) | `types` 151-167; tests 362-385 |
| F2-40 | 5.3.3.10 seal "Switching" | switch lanes to phase 1 after sending or receiving the promotion's confirmation | sealing | DIFFERS (the responder switches when it sends msg3) | `peer` doc step 6 (36-44); `seal` `rekey` |
| F2-41 | 5.3.3.10 | receiver keeps phase 0 until phase 1 opens on that lane, or the budget expires | sealing | DIFFERS (retired on every lane at promotion) | `peer` 863, 999 `retire_previous()` |
| F2-42 | 5.3.3.5 | whole binding ≤ 8192 bytes, trailing bytes refused | limits | DIFFERS (8190) | `wire` 58-62 |
| F2-43 | 5.3.3.10 wire | CTKX v2: h0..h3, msg1/msg2/msg3, HKDF labels, CTKC, flags, commitment | keying | MET (delegated to verify; vectors 3/1/2/38 match the text) | `hs` 1-60 (wraps `ciris_crypto::transit`); `handshake/transit_ctkx_v2_v1.json` (handshakes 3, promotions 1, framing 2, refusals 38) |
| F2-44 | 5.3.3.10 framing | parts ≤8 KiB per message; "one budget… scales with the interface's bitrate" | keying / limits | MET (parts, upstream); DIFFERS (budget fixed 15 s) | `peer` 142-144 |
| F2-45 | E1 item 5 | dialler's first frame is a route request naming the key and whether it holds the record | first contact | DIFFERS (plain CLNK plus an unsolicited plain Hello; CM 3.2 ruling) | `peer` 17-30, 105-110; `frame` 44-47, 98-104 |
| F2-46 | E1 item 8 | answer route requests once per link; node-wide rate before parsing past the tag | first contact / limits | MET (once); MISSING (rate) | `peer` 732-735 second Hello closes; no rate found |
| F2-47 | E1 item 9; 5.3.3.10 decap | three receiver rates as a set before the route row and decapsulation; one prober cannot spend strangers' share | load / limits | MISSING in code; DIFFERS in design (per-key after verify) | RD H8, H9 (483-500), c.3 `mesh::admit` (not on any branch) |
| F2-48 | E1 item 3 | every byte except the handshake and the route exchange is under the hybrid transit seal | sealing | DIFFERS (CLNK and the whole Hello set plain) | `peer` 105-110, rule 1 (81-87) |
| F2-49 | E1 item 9 | "a link whose first frame is anything else is dropped" | first contact | DIFFERS (first frame CLNK / Hello) | `peer` 17-30 |
| F2-50 | E1 item 6 | bind the record to a code commitment, key-plane record or Rooted binding; else fail closed | attribution | DIFFERS (binds via the dialled destination hash only) | `peer` 26-30, 1139-1146; CM 8 ledger "#964… return in 47.0", no design |
| F2-51 | E1 item 7 | check signer and subject equal the dialled key before storing; other-key rows never stored | attribution | DIFFERS (stores all Hello statements, then resolves) | `peer` 1093-1104 `PlainHelloApplied` then `Resolve` |
| F2-52 | E1 item 9 | bounded hold for a link still keying; refuses by name, never trims | load | DIFFERS (no hold; early frame closes) | RD F6; `peer` 81-87 |
| F2-53 | E1 item 4 | seal runs once per link as the first frame and covers all; pairing plane binds a self-signed node key | sealing / device join | MET (cover); DIFFERS (CREQ on possession-only link) | `peer` rule 1, rule 3 (86-93) |
| F2-54 | 5.3.3.10 | KEM-authenticated, no signature; X-Wing static = `transit_xwing_pubkey`; first contact omits ct3; promotion | keying | MET | `hs` `StaticDecap` / `SoftStatic`; `peer` promotion (836-877, 985-1003); `s47/peer:src/mesh/keys.rs` 1-60 |
| F2-55 | 5.3.3.10 | until CTKC verifies, the responder serves only the first-contact plane; non-CTKC first sealed frame closes | keying | MET | upstream `NotCtkc` / `CtkcMismatch` tokens (`hs` ~120-140); `peer` rule 3 |
| F2-56 | 5.3.3.10 | decapsulation outside any node-wide lock | load | MET (per-link task) | `peer` 1340-1346 |
| F2-57 | 5.3.3.2 / E1 item 3 | content keys wrapped X25519+ML-KEM-768, `wrap_algorithm: v2` | keying | DIFFERS (identifier) | `rk` 48 |
| F2-58 | 5.3.3.10 seal | frame `0x02‖phase‖counter‖AES-GCM‖tag`, key HKDF `CIRIS-E1-LINK-SEAL-V2`, nonce, aad | sealing | MET (delegated; 25 sequences) | `seal` (wraps `seal_frame` / `FrameOpener`); `seal/transit_seal_frame_v2_v1.json` sequences 25 |
| F2-59 | 5.3.3.10 seal | 5 lanes, per-lane counter continues across the phase, promoted at most once | sealing | MET | `seal` `LANES = 5`, `rekey` / `AlreadyPromoted` |
| F2-60 | 5.3.3.10 seal | stale phase dropped, link open; unknown phase, phase 1 before promotion, open failed, v1 all close | sealing | MET | `seal` `closes_link` |
| F2-61 | 5.3.3.10 seal | replay window 128 per lane, shared by phases; AEAD first; failed open never moves the window | sealing | MET | `seal` doc "Replay is the upstream's" |
| F2-62 | E1 item 2 | RNS link classical, not relied on for PQ confidentiality | sealing | MET (E1 seal above it) | `rns` 10-12 "keys nothing, seals nothing" |
| F2-63 | E1 item 11 | no classical fallback, no advisory phase, no public classical/LXMF lane | sealing | MET | `peer` rule 1 (plain after keyed closes); LXMF retired (CM 5.2) |
| F2-64 | E1 item 12 | KEX identifier distinct from at-rest `wrap_algorithm` | sealing | MET | suite `transit_xwing_hkdf_sha256` (upstream) vs `rk` 48 |
| F2-65 | E1 item 13 | non-member relay binds its transit pair from its signed binding; no valid pair means it cannot relay | onion / relay | AMBIGUOUS OWNER (RNS transport forwarding is leviculum's; edge's relays are link endpoints) | not found in `rns`, `s47/link` dialer |
| F2-66 | E1 item 10 | pairing pin as the failover when no public frame can pass | device join | AMBIGUOUS (device-join fork) | not found in `s47/pairing` (= `s47/peer` tip) |
| F2-67 | E1 item 1 | transit wrap never replaces the E2E seal; a relay never sees plaintext | sealing | MET BY DESIGN | CD C.4 (relay never holds the DEK) |
| F2-68 | E2 | broadcast pull-only via holding claims plus ContentFetch | files | NOT DAY ONE | CM 3 table (blobs out) |
| F2-69 | E3 | fan-out = entitled ∩ reachable; the store owns entitlement | calls | MET BY DESIGN | CD C.2 `room_member`, C.7 attendees |
| F2-70 | E4 | durable side (roster, grants) rides the row path; no new transport | carriage | MET BY DESIGN | CM 5.1a (grants as rows); `peer` / replicate carry rows |
| F2-71 | 5.3.3.5 | a relay verifies without the DEK, never reads the store, never runs a hybrid verify per chunk | calls | MET BY DESIGN | CD C.6 stages 1-4 |
| F2-72 | 5.3.3.5 | frame plaintext = channel limit − 156: 244 B at MTU 500, 1140 at 1400 | calls / limits | DIFFERS (245 fixed) | `wire` 40-46; CD R4, F.7 |
| F2-73 | 5.3.3.5 | the closed refusal vocabulary (7 binding, 1 unbound, 2 trailer) and 3 aggregates | tokens | MET for aggregates; MET BY DESIGN for the rest | `s47/callwire:src/observability.rs` 952-961; CD C.4 "kept from av_chunk_auth_wire.md §4" |
| F2-74 | 5.3.3.5 | "A call and its room's epoch": runs at the current epoch; older accepted only for overlap | calls | MET BY DESIGN (room-key epoch, per the ruling) | CD C.2 host names the current key; C.4 install rule |
| F2-75 | 5.3.3.5 | roll order under one lock: DEK, mint, roll, swap, remove departed, send binding | calls | MISSING (order not stated) | CD C.4 only "at each roll before the first chunk" |
| F2-76 | 5.3.3.7 | keeping a call: the publisher keeps its own stream; participants told at joining | calls / durability | NOT DAY ONE | CD D "Day one has no recording or keep"; CD 0 item 9 |
| F2-77 | 5.3.3.9 | reconnect-then-pull catch-up; no push retry, no delivery_failed attestation | calls | MET BY DESIGN (no retry); NOT DAY ONE (pull) | CD C.6 (never resent), D |
| F2-78 | 5.3.3.9 | who learns a subscription: only the serving relay; never a row | privacy | MET BY DESIGN | CD C.3 SUBSCRIBE sent hop-local to the parent |
| F2-79 | 5.3.3.8 | stream id forms: bare 64-hex, `av-`, `file-` (`ciris:file-stream:v1`); others refused | files / calls | AMBIGUOUS OWNER; `file-` NOT DAY ONE | `types` 24 `StreamId([u8;32])`; files design pending |
| F2-80 | 5.3.3.8 | `stream:head` rows by the producer; RFC 6962 log over chunks; cadence 30 s / 1024 chunks | durability | AMBIGUOUS OWNER (persist owns producers, CM 5.1a); not found in edge | VFY stream_binding.rs:43 `HEAD_INTERVAL_FLOOR_SECS = 30` |
| F2-81 | 5.3.3.8 | `stream_accountable_pool_below_quorum`; `stream_head_room_mismatch` by a binding-holder | tokens | AMBIGUOUS OWNER (accountable profile unused day one) | not found |
| F2-82 | 5.3.3.7 | `link_seq` from 0 per pair, advances on authenticating frames; ≤10 opens, slack 8, never below next | sealing | MET BY DESIGN (gap read from leviculum's sequence, not an in-band count) | CD C.4 `open_at_first_counter`, `HOP_COUNTER_MAX_OPENS` (value not stated); F.11 |
| F2-83 | 5.3.3.5 | binding signed by the publisher's federation key, never a node key | attribution | MET BY DESIGN | CD C.4 `sign(&dyn HybridSigner)`, "fed key" |
| F2-84 | 5.3.3.10 | "Nothing here charges a shaped link's budget" (handshake before shaping) | shaping | MET BY DESIGN | RD Group 2 c.1 (shaper between frame codec and seal) |


### Slice F3

| # | Section (claim) | The obligation | Kind | Status | Evidence |
|---|---|---|---|---|---|
| F3-1 | 5.4.1 (CLM-record-id) p5:884 | "MUST be byte-identical across producer, substrate, and every consumer". record_id preimage, key and tag agree everywhere | hidden groups/addressing | SUPERSEDED BY RULING | The derivation's input is the MLS exporter; no MLS day one (PLAN 5.1a). Verify ships `derive_record_id` (claim evidence). Edge 47 has no record-id user: nothing found under src/mesh or src/rooms/keys.rs |
| F3-2 | 5.4.1 p5:886-903 | `S_record` by the exporter `ciris-scope-record-v1`, then bare HKDF-Expand to `K_record_id`/`K_symbol` | keying | SUPERSEDED BY RULING | Lifted `rooms/mls/group.rs:2134-2147` (record secret via verify's RECORD_EXPORTER_LABEL), not day one. Day-one rooms/keys.rs has no such derivation |
| F3-3 | 5.4.1 p5:905-919 | CBOR_dCE map `{v,epc,iid,typ}`, iid a byte string, HMAC-SHA3-256 | hidden groups/addressing | MISSING (edge); AMBIGUOUS OWNER | Verify implements it (claims.tsv CLM-record-id). Edge: nothing found |
| F3-4 | 5.4.1 p5:921-931 | The RecordType integer table (1 Self ... 4 Federation) | hidden groups/addressing | AMBIGUOUS OWNER | Verify/persist; nothing in edge |
| F3-5 | 5.4.1 p5:933-949 | Three conformance vectors under K=0x11×32 | hidden groups/addressing | AMBIGUOUS OWNER | Verify (CLM-record-id test_500); edge carries no vectors |
| F3-6 | 5.4.2 p5:955 | "MUST seal every symbol it emits with the framing below" | sealing | MISSING | No symbol layer on any branch. CLM-symbol-producer was staged (#651) even at 46 |
| F3-7 | 5.4.2 p5:955 | A holder without `K_symbol` cannot open a symbol or tell real from cover | sealing | MISSING | As F3-6 |
| F3-8 | 5.4.2 p5:964-973 | `symbol_key` = HKDF-SHA3-256(salt=record_id, ikm=K_symbol, info=label‖u16_be(index)) | sealing | MISSING | Nothing found (grep `symbol_key` all branches) |
| F3-9 | 5.4.2 p5:974 | XChaCha20-Poly1305, 24-byte nonce, one suite for real and cover | sealing | MISSING | Nothing found |
| F3-10 | 5.4.2 p5:976 | Fixed field order `(record_id, u16_be(index), nonce, ct, tag)` | sealing | MISSING | Nothing found |
| F3-11 | 5.4.2 p5:975, 5.4.3 p5:1060 | The fragment set rebinds on MLS Add/Remove; old-epoch keys deleted per archive policy | keying | SUPERSEDED BY RULING | No MLS day one; the room key is minted "on every roster change" (PLAN 5.1a), but no symbol layer rebinds. Lifted rooms/mls/archive_mode.rs only |
| F3-12 | 5.4.2 p5:955 | Stored content moves as encrypted chunks, replicated per item, never split by a node | files/blobs | AMBIGUOUS OWNER / NOT DAY ONE | Files design not written. Small files ride rows (PLAN 3); blobs return (PLAN 8 table "Blobs and large files") |
| F3-13 | 5.4.3 p5:985 | "every frame is one constant size": 1,400 B before the seal, header included, or the channel MDU if smaller | shaping/cover | MET BY DESIGN | RD S4 and c.1/c.4 (`cell_bytes = min(1400, part_size−26)`, ≥96). No code |
| F3-14 | 5.4.3 p5:1054 | "MUST use uniform XChaCha20-Poly1305 AEAD framing" for every envelope, real and cover | sealing / shaping | DIFFERS | RD c.1 seals cells with the link seal, AES-256-GCM (seal.rs, verify v2 seal frame). RD e.4 asks the CC. Not covered by a ruling |
| F3-15 | 5.4.3 p5:1054 | Cover marked `type=cover` by the first byte of the sealed body, inside the AEAD | shaping/cover | MET BY DESIGN | RD c.3 cell byte 0: 0x00 cover, 0x01 data |
| F3-16 | 5.4.3 p5:1054 | Envelope AEAD, chunk seal and HPKE AEAD "MUST NOT be conflated" | sealing | MET BY DESIGN (partly) | Cells ride the link seal (RD c.1); call chunks AES-GCM (callwire); grant HPKE AES-GCM (rooms/keys.rs:773-776). Hangs on F3-14 |
| F3-17 | 5.4.3 p5:1056 | Stored content never split by a node; a sealed chunk travels whole, fragmented to frame size | files/blobs | MET BY DESIGN (rows) / NOT DAY ONE (blobs) | RD c.3 cells segment a whole mesh frame. Blobs not designed |
| F3-18 | 5.4.4 (CLM-welcome-wrap) p5:1068,1083 | The inviter's ONE composite signature over `enc`; "a single-primitive signature is not admitted" | attribution / keying | DIFFERS (NOT DAY ONE code) | Lifted rooms/mls/welcome_wrap.rs:22,53 checks ML-DSA-65 alone. MLS is not day one (PLAN 5.1a), so this binds only when MLS returns |
| F3-19 | 5.4.4 p5:1066-1081 | Welcome = HPKE mode_base to the invitee's static X-Wing key; kem 0x647a, kdf 0x0001, aead 0x0002, suite_id pinned; enc 1120 B | keying | SUPERSEDED BY RULING | No Welcome day one; key grants carry the room key (PLAN 5.1a). The grant wrap uses the same suite: rooms/keys.rs:21-24,773-776 (`xwing_hpke_aes256_gcm_hkdf_sha256`, enc 1120 ‖ ct 32+16) |
| F3-20 | 5.4.3 item 1 p5:991 (CLM-link-shaping) | "agreed on each link immediately after the E1 handshake, under its keys" | shaping | DIFFERS | RD S11/c.6: a CSHO sealed frame after `Attributed`. An unattributed first-contact link is never negotiated (RD e.3, open). The claim says "in the CTKX handshake" |
| F3-21 | 5.4.3 item 1 p5:991 | Classes server/home/phone-wifi/phone-cellular/off (+seat); lower of the two offers | shaping | MET BY DESIGN | RD c.3 CSHO class byte; c.5 `agree` (min) |
| F3-22 | 5.4.3 item 2 p5:992 | "Both directions or neither"; decline rather than run half-shaped | shaping | MET BY DESIGN | RD S3, S11, S12 |
| F3-23 | 5.4.3 item 3 p5:993 | Constant sealed frames on a per-link Poisson timer λ; real ≤ ceil(ρλW) per window, counted locally | shaping/cover | MET BY DESIGN | RD S5, S6, c.4 |
| F3-24 | 5.4.3 item 4 p5:994 | Maintenance and ordinary rows are shaped; A/V never | shaping | MET BY DESIGN | RD S1 (identity plane only), S4 |
| F3-25 | 5.4.3 item 5 p5:995 | Shaping hides timing and volume inside a link, not link existence (framing) | shaping | MET BY DESIGN | RD c.1 "What the observer sees" |
| F3-26 | 5.4.3 item 5 p5:995 | A one-exchange link SHOULD open on a schedule independent of real traffic | shaping/cover | MISSING | Not in RD; dialer.rs dials on want |
| F3-27 | 5.4.3 p5:1021 (CLM-large-file-not-shaped) | A file over 64 KiB never crosses a shaped link; a shaped-only node refuses "This file is too large..." | shaping / files | MET BY DESIGN (row cap) / MISSING (file rule, string) | RD S14 and c.7 (64 KiB + header refused, `mesh_shape_too_large`). No files design and no served string |
| F3-28 | 5.4.3 p5:1021,1044 | A failed bulk dial never falls back onto shaped frames; A/V and bulk are unshaped only | shaping | MET BY DESIGN | RD c.6 (a separate plane link), c.7 (Miss unless a bulk link exists) |
| F3-29 | 5.4.3 p5:1019 | Chat and files ride a shaped link only when one end is shaped-only | shaping / carriage | DIFFERS | PLAN 5.2 item 2 puts chat on the shaped tier; RD e.1 is open |
| F3-30 | 5.4.3 (CLM-scoped-links-shaped) | A room's derived-address link is shaped and counted among the shaped links | shaping / hidden groups | DIFFERS | RD S1: scoped links are never shaped; no scoped links day one |
| F3-31 | 5.4.3 p5:1017 (CLM-shaped-link-one-hop) | A shaped link is one direct hop, never forwarded | shaping | MET BY DESIGN | RD S2, D17; needs `is_direct` (RD T5), not in link.rs on s47/link |
| F3-32 | 5.4.3 p5:997 | Fleet default: on for `server`, off otherwise; per node | shaping | MET BY DESIGN | RD c.5 `offers_by_default`; a host policy |
| F3-33 | 5.4.3 p5:1028 (CLM-shaped-link-bound-refuse) | "at most eight shaped links", each at the full class rate; never below its class | shaping | MET BY DESIGN | RD S9; c.9 bound 8 |
| F3-34 | 5.4.3 p5:1030 (CLM-shaped-link-displacement) | Displacement: move the lowest-class peer to a shaped peer below with a slot | shaping | MISSING | RD a.4 "not built"; e.7 open |
| F3-35 | 5.4.3 p5:1030,1032 | Past the bound: a shaped-only/anon node refuses with "home elsewhere" plus ≤3 referrals; others run unshaped | shaping / load | MET BY DESIGN | RD S9, S19, c.5 decision table |
| F3-36 | 5.4.3 p5:1034 (CLM-every-refusal-may-refer) | "Every refusal may refer": a throttled pull, a shed serve, a seat under load | load/back-pressure | MISSING | RD S19 covers the shaping bound only; replicate.rs `TOKEN_SERVE_OVERFLOW`/`MISS` carry no referral (s47/peer replicate.rs:92-96) |
| F3-37 | 5.4.3 p5:1036 | A referral carries free slots plus a live count of unsolicited inbound dials; never an attestation | shaping / telemetry | MET BY DESIGN (definition open) | RD c.3 CSHC/CSHR `inbound_dials u16`; RD e.6 (window, raw vs attributed) open |
| F3-38 | 5.4.6 p5:1189 (CLM-referred-peer-is-proxy) | A referred peer serves from what it holds, pulls a missing federation-tier row as its own pull; never proxies non-federation | load / replication | MISSING | Not in RD or code |
| F3-39 | 5.4.3 p5:1023 (CLM-shaping-offered-never-refused) | An off node gives a shaped link to a peer that asks, at its class; drops it 10 min after the last real frame | shaping | MET BY DESIGN | RD S10, c.5 `asked_idle_ttl_ms` 600 000 |
| F3-40 | 5.4.6 p5:1191 | A phone offers relay only while charging on unmetered network; else reports no capacity | shaping / load | MISSING | No device policy in RD or code |
| F3-41 | 5.4.3 p5:1040 | A node offers its hardware class and interface, never a person's choice | shaping | MET BY DESIGN | RD c.5 `class: BudgetClass` "the device's class" |
| F3-42 | 5.4.3 p5:1042 (CLM-seat-class) | `seat` only when both ends hold a serve seat proved from `serve_nodes`; outside the eight | shaping | MET BY DESIGN | RD S8; port verb `seat_of` (RD c.8), not yet on the port (s47/peer store_port.rs verbs) |
| F3-43 | 5.4.3 p5:1044 | One plane per link; an anonymous peer is confined to the row plane | shaping | MET BY DESIGN / NOT DAY ONE (anon) | RD S1, c.6 CLNK v2 plane byte; anonymous is 47.1 (PLAN 1, 5.2 item 6) |
| F3-44 | 5.4.5 p5:1099-1101 (CLM-witness-content) | Federation chain commits only federation record_ids, cover leaves HMAC; community chain inside group encryption; no rate counters | telemetry/privacy | AMBIGUOUS OWNER / DIFFERS | No witness chain in the rebuild; LEDGER "probably dead" group (holonomic, witness chain split) is open for the steward (PLAN 8 table) |
| F3-45 | 5.4.6 p5:1111 (CLM-announce-suppress) | A group-scoped destination "MUST NOT emit a Reticulum announce, directed or broadcast" | hidden groups / announce | MET (vacuously) | The only announce is the node's identity destination: node.rs:554-557 (s47/peer); there are no group destinations. No policy check exists to fail toward suppression |
| F3-46 | 5.4.6 p5:1129-1132 (CLM-discovery-directory-cached) | Group destinations resolve deterministically from the cached directory plus a per-group HKDF | hidden groups | MISSING (ruling pending) | Known item. LEDGER l.225 unaccounted; PLAN 8 "Hidden groups: return in 47.0 with shaping; needs a design" |
| F3-47 | 5.4.6 p5:1136-1148 (CLM-scope-destination) | `S_dest` exporter; `k_destination`; destination = HKDF-SHA3-256(... ‖ u32_be(len) ‖ key_id), 16 B; per (group, epoch) | hidden groups / keying | MISSING; SUPERSEDED BY RULING pending | Lifted rooms/mls/group.rs:2112-2131 `destination_secret`; day-one rooms/keys.rs has none. Brief: derive from the room key, ruling pending |
| F3-48 | 5.4.6 p5:1131 | Every L1 peer holds a COMPLETE local copy of the directory's X-Wing keys | replication | AMBIGUOUS OWNER (known: now the store's) | Replication filtered by `may_receive` (driver.rs:310 s47/peer); no edge directory |
| F3-49 | 5.4.6 p5:1134 | Phone-class peers resolve through their L1 relay parent over a relay-blinded path | hidden groups | MISSING | Nothing found |
| F3-50 | 5.4.6 p5:1133,1154 | No per-resolution query; a stale cache is an honest miss, never an announce or query | hidden groups | MET (vacuously) | No resolution exists |
| F3-51 | 5.4.6 p5:1148 | The destination secret is held by transport only; the record secret by storage | hidden groups / keying | MISSING | No split exists day one |
| F3-52 | 5.4.6 p5:1160,1181 (CLM-scoped-body-identity-link) | A scoped body MAY ride the identity link E2E when no direct path; admitted against the address table; prefer the derived address | hidden groups / carriage | DIFFERS | Room rows are ordinary rows on the single identity link (PLAN 3 table, replicate.rs); no derived plane, no address table |
| F3-53 | 5.4.6 p5:1162 | "the link MUST be brought direct and the forwarder drops out" where possible | direct links/NAT | MET BY DESIGN | RD Group 3 D1, D2, D16; no `direct.rs` on s47/direct (its tip equals s47/link) |
| F3-54 | 5.4.6 p5:1162 | A forwarder carries link ciphertext only and retains only the transport table | carriage | MET | Reticulum transport forwarding in leviculum (`enable_transport`, rns.rs:111); edge adds nothing at a forwarder |
| F3-55 | 5.4.6 p5:1162 | A forwarder "MUST NOT be handed anything that names the room" | carriage / sealed envelope | AMBIGUOUS OWNER | Mailbox `SealedRecipients` hands recipient key thumbprints to every attributed peer (mailbox.rs:590-670; frame.rs:66 `CSER`). It names a room only if the host registers a room key as a recipient |
| F3-56 | 5.4.6 p5:1179 | A chunk forwarder is never a fan-out node, buffers one frame, drops past the window, gets no binding; depth zero only from the binding's publisher | calls | MET BY DESIGN / MISSING in code | CALLS K6 witness `a_member_claiming_depth_zero_is_not_the_publisher`; s47/tree selector.rs:1129,1195 read `depth==0` without a binding check |
| F3-57 | 5.4.6 p5:1179 | "A stream's hello is a first guess the binding overrides" | calls | DIFFERS (known: ruling pending) | Per the brief, the rebuild names a stream on a link by its signed binding |
| F3-58 | 5.4.6 p5:1187 (CLM-relay-offered-by-default) | "Relay is offered by default on every owned node" | carriage / shaping | DIFFERS | rns.rs:111-129 `enable_transport: false` default; mailbox.rs:101-103,132 `hold: false`; RD c.5 `relay_offering` with no default stated |
| F3-59 | 5.4.6 p5:1185,1187 | A node whose owner turned relay off reports no capacity and is never referred | shaping / load | MET BY DESIGN | RD S19 and test 27 |
| F3-60 | 5.4.6 p5:1164-1177 (CLM-link-carriage-axis) | Three standings (end, yes-carrier, stranger); carriage per link, consent-only possible, chosen by the ends or the carrier | carriage | MISSING | Nothing in RD or code |
| F3-61 | 5.4.6 p5:1170-1174 (CLM-stranger-carries-consent-free) | A stranger carries key exchange, route fetch, cover, the public rows and the sealed asks | carriage / first contact | DIFFERS | Key exchange and Hello yes (peer.rs). Public rows no: an unattributed link gets no Have/Want/Row (peer.rs rule 3). Sealed asks only on attributed links (mailbox.rs:17-18) |
| F3-62 | 5.4.6 p5:1175 | Accord rows and tombstones carried by strangers, only when a seated holder's signature verifies | accord/halt | MISSING (known) | Nothing found |
| F3-63 | 5.4.6 p5:1198 (CLM-first-contact-live-binding) | A responder serves a stranger the announced testimony of any subject whose live federation binding it holds | first contact / replication | DIFFERS | No stranger serve path; LEDGER l.361 #752 unaccounted |
| F3-64 | 5.4.6 p5:1185,1193-1198 (CLM-route-handed-by-owner) | An owned node's route is never served by a forwarder; the dialled node may answer the route fetch with its own | first contact | MET | Edge sends only its own route (Hello, node.rs:370-383; peer.rs step 1). Other routes move only by the store's `may_receive` (driver.rs:310). The plain Hello goes to every dialler, including an unannounced node's (LEDGER flagged it); the text permits this ("MAY answer a pre-seal route fetch") |
| F3-65 | 5.4.6 p5:1193,1201 (CLM-forwarder-holds-no-pair-record) | The forwarder holds only "link crossed" or "envelope waited ... hour scale", ciphertext throughout | sealed envelope/mailbox | MET (core, not wired) | mailbox.rs:9-11, 112-114, 137 (`max_hold_ms` 3 600 000); frame.rs:73 `MAX_SEALED_TTL_S` 3600 |
| F3-66 | 5.4.6 p5:1203 | Receiver order per-sender, per-link and node-wide rate; "a refused request gets no answer" | first contact / limits | DIFFERS | Mailbox: per-link only (mailbox.rs:118-121), answers `Refused` (mailbox.rs:791,819,847,853). Request door: answers `Busy` on rate and pending refusals (request.rs:239-268 s47/link) |
| F3-67 | 5.4.6 p5:1205 | A stranger with no route row meets the smaller route-request budget first | first contact / limits | MISSING | The Hello is sent at every link up with no budget (peer.rs step 1); RD H8 caps handshakes, not route answers |
| F3-68 | 5.4.6 p5:1205 | A client retries on a jittered beat, never a fixed one | first contact | MET | s47/link dialer.rs:20-22 (±20 % jitter, exponential); request ask timeout 30 s (request.rs:57) |
| F3-69 | 5.4.6 p5:1207 (CLM-ignore-block-private) | Ignore is private and undoable; block drops further requests without answer | first contact | AMBIGUOUS OWNER (host) | Edge sees sealed bytes only (mailbox.rs:5-7). The mailbox `Delivered` ack tells the asker of delivery, not acceptance |
| F3-70 | 5.4.6 p5:1113-1117 (CLM-device-roster-announced, CLM-unannounced-occurrence-addressed) | The public roster is exactly the federation-scoped owner-bindings; an occurrence is placed at its bindings | replication | AMBIGUOUS OWNER (store) | Edge's one gate is `may_receive` (driver.rs:310) |
| F3-71 | 5.4.6 p5:1117 | An unannounced node's binding and occurrence ride sealed inside the contact request and acceptance | sealed envelope | MET BY DESIGN (carriage) | Envelope core mailbox.rs:1-8 carries the host's ciphertext |
| F3-72 | 5.4.6 p5:1119 | A transport announce places nothing on the roster | announce | MET | The announce carries empty app data (node.rs:557) |
| F3-73 | 5.4.6 p5:1121 (CLM-serve-seat-announced) | A seat with no live federation owner-binding doesn't serve: `serve_seat_owner_unannounced`; "the substrate makes the check" | accord / limits | AMBIGUOUS OWNER | RD F1: the conferral refusal belongs to the conferrer (persist/server). The token is not found in edge |
| F3-74 | 5.4.6 p5:1121 | A seated, owned, unannounced node announces itself if the owner key is present, else alarms | first contact | AMBIGUOUS OWNER | This is the owner-binding row (host/persist); RD F1 (ii) covers only the RNS announce of a pinned seat |
| F3-75 | 5.4.6 p5:1123 | A self-only node is never enumerated outside the owner's `self` | replication | AMBIGUOUS OWNER (store) | `may_receive` only |
| F3-76 | 5.4.6 p5:1125 (CLM-minor-no-federation-binding) | A minor's node carries no federation owner-binding | replication | AMBIGUOUS OWNER (persist) | Persist per claim evidence |
| F3-77 | 5.4.6 p5:1127 (CLM-serve-dependency-closure) | An occurrence is offered only when the attester's key would also be relayed | replication | AMBIGUOUS OWNER (store) | `may_receive` only; edge has no own rule (PLAN 2 rule 4) |
| F3-78 | 5.4.6 p5:1156-1158 | A directed announce inherits the ban; in-group addressing over the group's encryption is allowed | announce | MET (vacuously) | No directed announce exists |
| F3-79 | 5.4.6 p5:1177 | A consent-free row carries no `context` member and is of bounded size, so a carrier checks without opening | carriage / limits | AMBIGUOUS OWNER | The store checks; edge caps rows at MAX_STATEMENT_LEN 1 MiB (frame.rs:23) |
| F3-80 | 5.4.6 p5:1177 | A scoped body (room body, live chunks) crosses only a forwarder that said yes; a stranger is offered none | carriage | DIFFERS | Reticulum forwarding is per-node `enable_transport`, not per body; room rows move by `may_receive` to the peer, not through a chosen carrier |
| F3-81 | 5.4.3 p5:1062 | Reassembly fail-honest: a failed tag discards the symbol; a partial record is a loss; no holder means `ContentMiss` | files / sealing | MISSING (symbols) / NOT DAY ONE (files) | RD c.3 cell reassembly closes the link on a malformed segment (rows). `ContentMiss` is not found |
| F3-82 | 5.4.3 p5:991 | A node set to `off` offers its device class to a peer that asks | shaping | MET BY DESIGN | RD S10 |
| F3-83 | 5.4.3 p5:1028 | A relay's onion layer links count within the eight | onion | NOT DAY ONE | RD S9 layer reserve 0 in 47.0, 4 with 47.1 |
| F3-84 | 5.4.3 p5:997 | A node that activates the Anonymous Tier shapes its layer links regardless | onion | NOT DAY ONE | PLAN: onion is 47.1 |
| F3-85 | 5.4.3 p5:999-1005 | The client states the give and take at the choice (hides, latency mean, cover cost) | shaping | AMBIGUOUS OWNER (client) | Edge could expose `Agreement::mean_gap_ms` (RD c.4) |
| F3-86 | 5.4.6 p5:1191 | An anonymous node proxies and relays nothing under its dedicated identity | onion | NOT DAY ONE | 47.1 |
| F3-87 | 5.4.6 p5:1183 | First contact: a stranger reaches an announced peer by its federation identity; the first message crosses a forwarder | first contact | MET BY DESIGN (partly) | Request door works on keyed unattributed links (peer.rs rule 3, node.rs rule 4); envelopes need attribution (F3-61) |

Status counts (87 rows, each by its first-listed status): MET BY DESIGN 26; MISSING 19; AMBIGUOUS OWNER 15; DIFFERS 12; MET 8 (4 of them vacuously, 1 a core that is not wired); SUPERSEDED BY RULING 4; NOT DAY ONE 3. Mixed rows: F3-27 and F3-56 are partly MISSING, F3-47 partly SUPERSEDED, F3-44 DIFFERS/AMBIGUOUS, F3-18 DIFFERS but not day one.


### Slice F4

| # | Section / claim | Obligation (short quote + paraphrase) | Kind | Status | Evidence |
|---|---|---|---|---|---|
| F4-1 | 5.4.6 item 1; 1.13.3.3 operator guidance; CLM-onion-relay-mandatory | "relays onion traffic for others by default": every announced node that is owner-bound under an accepted lineage relays | onion/anonymous tier | NOT DAY ONE | CLEAN_MESH header ("onion is 47.1"), §5.2 item 6, §3 table "The onion tier (47.1)". 47 code holds only the custody slot `NodeLinkKeys.onion_hop` (s47/peer `src/mesh/keys.rs:26-27`). |
| F4-2 | 5.4.6 item 1 | "A serve node MUST NOT opt out": a seat with the marker is `seat_opted_out`, and one without a valid hop key is `seat_without_hop_key` | onion/anonymous tier | NOT DAY ONE (every 47.0 seat reports non-conformant, see §6) | s47/peer `src/mesh/node.rs:319,326` sets `onion_hop_xwing: None` on both pinned views, so a 47.0 seat carries no hop key. Plan §3.2 marks `onion_hop_xwing_pubkey` "47.1". |
| F4-3 | 5.4.6 item 1 | opt-out: "publishing the opt-out marker ... and withdrawing its hop key on the same superseding row" | onion/anonymous tier | NOT DAY ONE | Plan §3.2: `onion_relay` `{"opt_out": true}` is 47.1. `store_port::NodeRoute` has no hop-key or opt-out member (s47/peer `src/store_port.rs:223-240`). |
| F4-4 | 5.4.6 item 1 "Device policy"; constants C143 `phone_relay_default` | a phone relays by default "only on Wi-Fi while charging"; the user may override | onion/anonymous tier | NOT DAY ONE | Parked `work/46.0-onion` `src/onion/tokens.rs:19` `onion_relay_device_policy`. Nothing on 47. |
| F4-5 | 5.4.6 item 1 | anonymous mode is "a separate, dedicated identity": announces nothing, holds only shaped layer and rendezvous links, row plane only | onion/anonymous tier | NOT DAY ONE | Parked `tokens.rs:87,92` (`onion_anonymous_no_media`, `onion_anonymous_no_direct`). RETURN_DESIGN:1289 `shaped_only` "also implied by the 47.1 anonymous tier". |
| F4-6 | 5.4.6 item 1 | "anonymous from its first run or never": an announced node never enters anonymous mode | onion/anonymous tier | NOT DAY ONE | Nothing on 47. |
| F4-7 | 5.4.6 item 1 | "An anonymous node is not a relay" | onion/anonymous tier | NOT DAY ONE | Parked `tokens.rs:56` `onion_anonymous_not_relay`. |
| F4-8 | 5.4.6 item 1 | mode "offered only when rooms can be carried through the tier"; the client lists it and does not enable it otherwise | onion/anonymous tier | AMBIGUOUS OWNER (client) / NOT DAY ONE | — |
| F4-9 | 5.4.6 item 1 | anonymous node "sends end-to-end cover packets by default" at a steady rate, "about a third of a home's shaped share" (item 8) | shaping/cover | NOT DAY ONE | Nothing on 47. RETURN_DESIGN:1002: cover on shaped links is never shed (link cover, not onion cover). |
| F4-10 | 5.4.6 item 2 | the tier carries federation-scope publication and rooms; a room over the tier is private by invitation, never public | onion/anonymous tier | NOT DAY ONE | — |
| F4-11 | 5.4.6 item 3 | "Every layer is post-quantum": a classical-only per-hop key agreement is not conformant; one KEM ciphertext per hop | onion/anonymous tier | NOT DAY ONE | Parked `src/onion/packet.rs` (X-Wing slots, `:75-95`). |
| F4-12 | 5.4.6 item 3 | construction id `onion_xwing06_hkdf_sha3_256_aes256gcm_lioness_shake256`, format `outfox-xwing-v1` | onion/anonymous tier | NOT DAY ONE | Parked `packet.rs:59,61` match. |
| F4-13 | 5.4.6 item 3 | packet "15,296 bytes at every hop": 6 slots of 1184, body 8192; slot = ct[1120] ‖ GCM(block)[64] | onion/anonymous tier | NOT DAY ONE | Parked `packet.rs:75-95` (`const _: assert!(SLOT == 1184)`, `PACKET == 15_296`). |
| F4-14 | 5.4.6 item 3 | flags FINAL/MAILBOX/FETCH; "any other bit, or a non-zero reserved byte, is refused" | onion/anonymous tier | NOT DAY ONE | Parked `tokens.rs:51,53`: `onion_mailbox_unsupported`, `onion_fetch_unsupported` (the parked code refuses MAILBOX and FETCH). |
| F4-15 | 5.4.6 item 3 | "`delay_ms` ... which a relay clamps to 60 s" | onion/anonymous tier | NOT DAY ONE | Parked `relay.rs:140` `MAX_HOLD_DELAY = from_mins(1)`; `:384` clamps. |
| F4-16 | 5.4.6 item 3 | `period` = low 32 bits of `floor(unix/3600)` | onion/anonymous tier | NOT DAY ONE | Parked `tokens.rs:31` `onion_period_mismatch`. |
| F4-17 | 5.4.6 item 3 | "A hop refuses to forward a packet whose next slot does not match its commitment" | onion/anonymous tier | NOT DAY ONE | Parked `packet.rs:588-590,664` (slot commit). |
| F4-18 | 5.4.6 item 3 "The keys" | per hop, HKDF-SHA3-256 over ss with info = id ‖ "/hdr" (32), "/stream" (32), "/lioness" (128); header stream SHAKE256[0..7104]; slot commit SHA3[0..16]; replay tag | onion/anonymous tier | NOT DAY ONE | Parked `packet.rs:98-112`. Replay refusal at parked `tokens.rs:33,37`. |
| F4-19 | 5.4.6 item 3 "The body" | one LIONESS block per hop; "The exit refuses a body whose first 16 bytes are not zero" | onion/anonymous tier | NOT DAY ONE | Parked `packet.rs:106-108`; `tokens.rs:48` `onion_exit_malformed`. |
| F4-20 | 5.4.6 item 3 | "A `CONP` frame on an unshaped link, at a node not relaying, or ... no valid hop key is refused" | onion/anonymous tier | NOT DAY ONE | Parked `relay.rs:50` `CONP`; `tokens.rs:16,24,29`. |
| F4-21 | 5.4.6 item 3 | KATs `kat_outfox_xwing_v1`, `kat_split_and_seed_forms_agree` "to be carried by the verification library" | onion/anonymous tier | NOT DAY ONE (owner: Verify) | Parked `packet.rs:1170` KAT seed. Not in Verify per the plan. |
| F4-22 | 5.4.6 item 3 | the hop KEM is X-Wing per the normative reference; another combiner is another construction | keying | NOT DAY ONE | 47 transit keys are X-Wing via CIRISVerify (CLEAN_MESH §3.3). |
| F4-23 | 5.4.6 item 3 | "The body is tagging-resistant": altering any body byte leaves the packet unreadable at every later hop | onion/anonymous tier | NOT DAY ONE | Parked LIONESS. |
| F4-24 | 5.4.6 item 4 | "A route has exactly three hops, one from each of three layers" | onion/anonymous tier | NOT DAY ONE | Parked `src/transport/onion_layers.rs`. |
| F4-25 | 5.4.6 item 4 | a relay for a period has a live announced `transport_destination`, a valid hop key, no opt-out, and an owner under an accepted lineage; an unowned device is never a relay | onion/anonymous tier | NOT DAY ONE | — |
| F4-26 | 5.4.6 item 4 | "a relay's layer links MUST be shaped"; activation turns shaping on for layer links, offering the node's budget class | shaping/cover | NOT DAY ONE (hook MET BY DESIGN) | RETURN_DESIGN:1081 S9 "layer reserve 0 in 47.0, 4 with the 47.1 tier". |
| F4-27 | 5.4.6 item 4 | relay links are standing shaped links "assigned by hash from the fold"; nothing is dialled per route | onion/anonymous tier | NOT DAY ONE | — |
| F4-28 | 5.4.6 item 4 | "Hop one is a sticky guard" from the sender's consented relay contacts (two), a seat as last resort, "never rotated on a schedule" | onion/anonymous tier | NOT DAY ONE | — |
| F4-29 | 5.4.6 item 4 | "A long-lived mailbox pins its second hop" | onion/anonymous tier | NOT DAY ONE | — |
| F4-30 | 5.4.6 item 4 | other hops are filtered by local delivery probes ("never become a shared row"), owner age from the receipted head, and at most one relay per owner | onion/anonymous tier | NOT DAY ONE | — |
| F4-31 | 5.4.6 item 4 "The floor"; C144 | "fewer than three relays dealt to any layer makes the tier unavailable"; also at least 3 answering per layer; tokens `onion_tier_unavailable_floor` / `_liveness` | onion/anonymous tier | NOT DAY ONE | Parked `tokens.rs:8,10` match. |
| F4-32 | 5.4.6 item 4 | liveness counts a shaped handshake, an answered route request, a forward the next hop acked, or a self-probe within the period; the per-node fold stays local | onion/anonymous tier | NOT DAY ONE | — |
| F4-33 | 5.4.6 item 4 | "Every rule here is a pure function of the fold, never of arrival order" | onion/anonymous tier | NOT DAY ONE | — |
| F4-34 | 5.4.6 item 5 | a packet longer than the shaped frame is fragmented and reassembled at the next hop; "Each hop is an ordinary sealed, attributed link" | onion/anonymous tier | NOT DAY ONE | 47 shaping bound `MAX_SHAPED_MESSAGE` = 64 KiB + 64 (RETURN_DESIGN:1195-1197) holds a 15,296-byte packet. |
| F4-35 | 5.4.6 item 6 | receiver publishes `rendezvous:route:v1` "signed by a fresh rendezvous key each hour", one route per hour | onion/anonymous tier | NOT DAY ONE (row producer persist/host) | — |
| F4-36 | 5.4.6 item 3 "The carriage" | `CONP` rides `SHPF` frames | onion/anonymous tier | DIFFERS | See §1. |
| F4-37a | 5.4.6 item 6 | federation-scope targeted delivery: "the rendezvous node ... MUST be a serve seat"; one seat per mailbox, "hour-scale ciphertext only" (C150: 7,200 s) | sealed envelope/mailbox | NOT DAY ONE | Parked code refuses MAILBOX (`tokens.rs:51`). The 47 sealed-envelope mailbox (s47/mail `src/mesh/mailbox.rs:9-11,137`, 1 h) is a different mailbox (first contact and invitations). |
| F4-37b | 5.4.6 item 6 | a room's mailbox is "two member-owned always-on nodes chosen by the room"; "A phone is never a mailbox and never a hop a reused route runs through" | sealed envelope/mailbox | NOT DAY ONE | — |
| F4-38 | 5.4.6 item 7 | "Hop keys, layer assignments and rendezvous indexes rotate on global clocks, never on group events" | onion/anonymous tier | NOT DAY ONE | (Also "Position", last paragraph, for any multi-hop amendment.) |
| F4-40 | 5.4.6 item 9 | the publication key is a fresh hybrid pair whose `key:record:v1` travels inline, `identity_type` `pseudonym`, no occurrence | onion/anonymous tier | NOT DAY ONE (owner: persist refuses it as an identity) | Parked `src/onion/pseudonym.rs`. |
| F4-41 | 5.4.6 item 10 | "The direct-link exchange ... never runs over a circuit, and a forwarder offers no reflexive address on one"; announced-to-anonymous contact never goes direct | direct links/NAT | NOT DAY ONE (hook MET BY DESIGN) | RETURN_DESIGN:1583 D1 `may_show_address(peer) = !anonymous && ...` ("the hook stays, so the 47.1 tier changes one input"). |
| F4-42 | 6.1.9; 5.4.6 item 8 context | "No return carries anything about the Anonymous Tier"; onion users are never counted | telemetry/privacy of logs | AMBIGUOUS OWNER (census producer) / NOT DAY ONE | No census on 47. `link_census.rs` (work/47.0 `:513-519`) is a local, salted link census, not the 6.1.9 return. |
| F4-43 | 1.13.3 | "Implementers and operators MUST NOT represent CEG as providing the stronger properties" (metadata privacy, unobservability) | telemetry/privacy of logs | AMBIGUOUS OWNER (docs, client copy) | No edge docs on 47 branches checked. |
| F4-44 | 1.13.3.3 operator guidance | a deployment that needs GPA-unobservability "MUST layer the Anonymous Tier" | onion/anonymous tier | NOT DAY ONE | 47.0 cannot serve that deployment. The client and operator copy must say so. |
| F4-39 | 1.13.3.3; 6.1.9 | the census return, fixed-size at a token offset, replaces a cover frame on a shaped link | shaping/cover | MISSING | See §1. |
| F4-65 | 1.13.3.4 | "It never means an unattributed sender, since every link is attributed to a key" | attribution | MET | s47/peer `src/mesh/peer.rs:55-93`: nothing goes upward before keying. An unattributed keyed link passes only the sealed Hello and Request/Response. The device-join request carries its own key record and a node-key proof (CLEAN_MESH §3.1). (Detail belongs to the 5.3.3.10 fork.) |
| F4-66 | 1.13.3.3 (placeholder row); operator digest "Presence is local ... never a row, never replicated, never logged" | reachability is ephemeral and node-local, never an attestation, never logged | telemetry/privacy of logs | MET | `src/mesh` on s47/peer has two log lines in all: `peer.rs:1603` (close token) and `rns.rs:217` (file archive). Neither names a peer. `reachability.rs` is not wired (work/47.0 `src/lib.rs`). `link_census.rs:513-519` hashes key ids under a per-census salt. |
| F4-67 | 1.13.3.3 (withholding proxy row) | "any node may hold a federation-tier row and serve it, a key revocation among them" | replication | MET | s47/peer `replicate.rs:12-30`: any peer advertises and serves what the store says the asker may have. |
| F4-68 | operator digest; guarantees G3 | "a holding claim never leaves a bounded cohort, so your node never advertises a private group's existence" | replication | MET (gate is the store's) | `replicate.rs:12-16`: a `No` is skipped silently and "no frame ever reveals a withheld id". `Miss` carries no reason (CLEAN_MESH §5.1). |
| F4-69 | users guide; 5.4.6 (cross-ref) | "A stranger's first message crosses a relay sealed ... the relay keeps nothing about the two of you" | sealed envelope/mailbox | MET BY DESIGN in part (5.4.6 fork owns it) | s47/mail `mailbox.rs:1-33`: ciphertext only, hold at most `max_hold_ms` (1 h, `:137`). Holding a recipient-keyed envelope for an hour is "keeping" something. The "keeps nothing" rule is a rule with no code, per the guide itself. |
| F4-70 | users guide; 5.4.6 "Ignore and block" | block: "further requests from their key are dropped without answer, the relay learns nothing" | first contact | AMBIGUOUS OWNER (host/client) | Neither `request.rs` nor `mailbox.rs` (s47/mail) has a block list. The host's handler can drop. The guide marks it "a rule, no code yet". |
| F4-71 | guarantees G27 | "a node under pressure protects itself by a published ladder (reclaim, throttle, shed, drain)" | load/back-pressure | MET BY DESIGN (code carried, unwired) | `src/load_ladder.rs` is carried and not used by `src/mesh` (grep). CLEAN_MESH §5.2 item 2: "the load ladder and levers wired to it". |
| F4-72 | guarantees G28 | "Every link and record is encrypted end to end with hybrid post-quantum keys" | sealing | MET (link: 5.3.3.10 fork); evidence cell SUPERSEDED BY RULING | G28's evidence "edge MLS epoch keying" against CLEAN_MESH §5.1a "No MLS anywhere on day one". s47/rooms `src/rooms/keys.rs` is the day-one room key. |
| F4-73 | 6.1 intro; 6.1.5 | "The realtime path ... carries sealed chunks whole, never fragmented into symbols"; "nodes and relays never encode or decode stored content" | calls; carriage | MET BY DESIGN | CLEAN_MESH §2 rule 2 (rows opaque). FEATURE_LEDGER:347: RaptorQ on the call path RETIRED. |
| F4-62 | 6.1; 6.1.1 | node inventory and wholeness witness | telemetry | AMBIGUOUS OWNER | See §1. |
| F4-74 | 6.1 inventory | "a node MUST NOT read an absent or lapsed claim as *none*" | files/blobs | AMBIGUOUS OWNER (store fold) | Nothing on 47. |
| F4-75 | 6.1.1 WW-2 | a witness MUST NOT include anonymous-tier or `self` local-tier rows | telemetry/privacy of logs | AMBIGUOUS OWNER | — |
| F4-76 | 6.1.1 N3, N4 | the witness signature is verified at ingest before persistence; equivocation is retained and surfaced as `hard_case:*` | limits and tokens | AMBIGUOUS OWNER (store door) | — |
| F4-77 | 6.1.2.1-6.1.2.5 | `AggregationMetaV1` (`AGG-META-v1\0\0\0\0\0`), dominance and multiplicity gates, descent, `EjectionVerdict` | (aggregation) | AMBIGUOUS OWNER (owner unsettled per brief) | FEATURE_LEDGER:381 "Holonomic aggregation pyramid, multiplicity (R9) ... UNACCOUNTED". CC_INTENT G14. |
| F4-37 | 6.1.5; CLM-durable-item | the blob swarm replicates sealed chunks to the target "rarest chunk first"; repair; recovery is "pull the chunks from any holder" | files/blobs | NOT DAY ONE | CLEAN_MESH §3 table "Blobs: The blob swarm (47.x); large files". CC_INTENT G6 "Day one? no". (CLEAN_MESH §8 proposes "Return in 47.0 after rows replicate". The plan contradicts itself on the tag.) The files design is in progress, not read. |
| F4-78 | 6.1.5 "Holder directory" | a holding claim "MUST NOT create a second who-holds-what directory"; it follows the 5.2 audience | files/blobs | NOT DAY ONE | FEATURE_LEDGER:321 swarm UNACCOUNTED. CC_INTENT item 4 `FountainHoldingClaim` PART (`custody:ack` in v62). |
| F4-79 | 6.1.5 N5 | withdrawn or revoked content descends regardless of rarity; unknown consent is not retained as rare | files/blobs | AMBIGUOUS OWNER (store/blob plane) / NOT DAY ONE | — |
| F4-80 | 6.1.5 N6 | holding claims counted toward rarity "MUST be possession-challengeable (a holder answers a chunk request ...)"; weights 2/1/0 | files/blobs | NOT DAY ONE | The challenger is a transport exchange. Nothing on 47. |
| F4-81 | 6.1.5 N7 | holder and recovering node "MUST verify each chunk against the item's signed per-chunk SHA-256" | files/blobs | NOT DAY ONE | — |
| F4-82 | 6.1.5 SR-2/SR-3 | anonymous content is exempt from swarm retention; it "MUST be able to let truly disappear" | files/blobs | NOT DAY ONE | — |
| F4-83 | 6.1.5 PIN line | holding-claim and compress-request preimages PIN-NORMATIVE (chunk ids sorted); `retention_priority` "edge-internal (never on the wire)" | files/blobs | NOT DAY ONE | — |
| F4-84 | 6.1.5.1 | a node "MUST be able to hold items at **any** target"; minimum viable `>= 1`; gap read from the inventory only | files/blobs | AMBIGUOUS OWNER / NOT DAY ONE | — |
| F4-46 | 6.1.5.1 | mesh-config relief consumed, relieve-never-expand | load/back-pressure | MISSING | See §1. |
| F4-47 | mesh_config `antientropy.round_secs` (default 60, consumer yes) | the round cadence is relievable | replication | DIFFERS | There is no round. Advertising is event-driven from a cursor, with `readvertise_ms` 30,000 fixed (s47/peer `replicate.rs:154`). No mesh_config input. |
| F4-48 | mesh_config `antientropy.page_limit` (default 500, consumer yes) | the page limit is relievable | replication | DIFFERS | `feed_page_limit: 64` is hard-coded (`replicate.rs:104,140`). It is under the default, so it never expands, but no row can relieve it. |
| F4-49 | mesh_config `feature.trace_replication` (consumer yes) | the trace-replication pause | replication | MISSING (and needs a store answer) | Edge cannot tell a trace row without parsing it (CLEAN_MESH §2 rule 2). FEATURE_LEDGER:274 (egress class by family) says the same: "needs a store answer". |
| F4-50 | mesh_config `feature.av_streams` (consumer yes) | the A/V pause | calls | MISSING | No pause switch in s47/callwire or s47/tree (grep "pause"/"enabled" in `src/call`). |
| F4-51 | mesh_config `load.ceiling` (default 64, consumer yes) | the ceiling on a node's concurrent background tasks | load/back-pressure | MISSING | `runtime_budget.rs` caps tokio blocking threads (env knob) and is not wired to the mesh. No task ceiling in `src/mesh`. |
| F4-53 | mesh_config `backpressure.summary_only` (consumer yes) | "the summary-only switch of its read surface" | load/back-pressure | AMBIGUOUS OWNER (host read API) | — |
| F4-52 | mesh_config `shaping.rho`, `shaping.window_secs` | relief consumed | shaping/cover | DIFFERS | See §1. |
| F4-54 | mesh_config `onion.cap_factor` (consumer no), `onion.mix_mean_delay_ms` (default 2000, consumer yes) | onion relief keys | onion/anonymous tier | NOT DAY ONE | — |
| F4-55 | mesh_config `redundancy.target_holders` / `min_viable_holders` (consumer no) | refused at admission until a processor consumes them | files/blobs | AMBIGUOUS OWNER (store admission) | — |
| F4-85 | 6.1.5.2 B4; `CorpusWantV1`; CLM-storage-want | "Large corpus is wanted-then-pulled, never unsolicited-pushed"; a producer MUST NOT push past `size_cap_bytes` or any id outside an active want | files/blobs | NOT DAY ONE (rows MET in spirit) | Rows are pulled: an unwanted `Row` is dropped and counted (`replicate.rs` step 4, `TOKEN_ROW_UNSOLICITED`). No `CorpusWantV1` or size-cap advertisement exists. A small file inside a row is sent with no size-cap check against the receiver. |
| F4-86 | 6.1.5.2 B3; `StorageBudgetV1` | owner budget per scope; self/family never in a signed budget; verifier rejects a lower revision and unsorted lists, and keeps equivocation | files/blobs | AMBIGUOUS OWNER (store door) / MISSING | — |
| F4-45 | 6.1.5.2 B5 | consumption accounting edge-internal | files/blobs | MISSING | See §1. |
| F4-87 | 6.1.5.2 B1 | identity, consent and config records "always pinned", exempt from the byte budget | files/blobs | AMBIGUOUS OWNER (store) | — |
| F4-56 | 6.1.5.3 | self/family rounds on the derived plane or a direct link, identity-link fallback | replication | DIFFERS | See §1. |
| F4-57 | 6.1.5.3 | "Every row and every blob ... reaches it by **pull anti-entropy** ... never by push, and never waiting on a user's action" | replication | MET for rows; blobs NOT DAY ONE | `replicate.rs:12-30` (Have, then Want, then Row). Advertising ids is push; bytes are pulled. |
| F4-58 | 6.1.5.3 | the allow list "is enforced at both ends, by the sender's audience check and by the receiver's hold decision" | replication | MET (both gates are the store's) | Sender: `may_receive` at advertise and again at serve (`replicate.rs:12-21`). Receiver: the store's `put` (CLEAN_MESH §4). |
| F4-88 | 6.1.5.3 | origin rows and subject rows reach a node "regardless of its allow list" | replication | AMBIGUOUS OWNER (store's `may_receive`) | — |
| F4-89 | 6.1.5.3 "No holders outside the cohort" | sealed self/family chunks are not held on nodes outside the cohort | files/blobs | MET for rows via the store answer; blobs NOT DAY ONE | — |
| F4-59 | 6.1.6 | deterministic `compute_alm_topology` | calls | DIFFERS | See §1. |
| F4-60 | 6.1.6 N8 | `SignedRelayCapacity` verified before scoring, uplink clamped | calls | MISSING | See §1. |
| F4-90 | 6.1.6 | "`reachability_observations` ... MUST NOT become attested, replicated, or witness-leafed state" | calls | MET | The tree is a pure core with no rows (s47/tree `src/call/tree/mod.rs:13-18`: "It does no I/O"). |
| F4-91 | 6.1.6 / CLM-alm-live-tree-verified | "an offer at depth zero is admitted only from the publisher the StreamKeyBinding names, and never before the binding is held" | calls | MET BY DESIGN | EDGE_47_CALLS_DESIGN.md:543 ("the binding's publisher is the link's attributed peer"). The tree's depth-0 checks (`selector.rs:1129,1195`) do not consult the binding themselves. |
| F4-92 | 6.1.3 | CC 6.1 preimages are binary, length-prefixed, big-endian, domain-separated; one composite signature of 3373 bytes under a 1984-byte key (ML-DSA-65 then Ed25519); no COSE | calls; files/blobs | MISSING (no CC 6.1 signed object is built in 47) | Bears on F4-60, F4-83 and F4-86. CLEAN_MESH §2 rule 2 forbids a second signature on a row; these objects are not rows, and the plan does not mention them. |
| F4-93 | 6.1.8 RB-1 | anonymous content is serveable "with no trust-graph position" | onion/anonymous tier | NOT DAY ONE | — |
| F4-94 | 6.1.9 "The rows" | an addressed share is "held by the author's node and the recipient's node and by no other"; the serve gate sends it to the recipient only; others refuse `federation_addressed_not_recipient` | replication | MET (gate and door are the store's) | `replicate.rs` asks `may_receive` per peer at advertise and at serve. The refusal token is the store door's. |
| F4-95 | 6.1.9 | the period is "the global cadence of the constant tick (CC 5.4.5)"; "Every eligible member emits its cell every period, at the fixed size" | shaping/cover | AMBIGUOUS OWNER / MISSING | No constant tick on 47 (5.4.5 belongs to another fork). |
| F4-64 | 6.1.9 | member cell draw `H(group_exporter_secret ‖ period)` | hidden groups | SUPERSEDED BY RULING | See §1. |
| F4-96 | Part 7 (7.1-7.5, grepped for transport, link, relay, edge, announce, seat, halt, mesh) | no transport obligation found; 7.1.5 l.85 "The scale gate ... counts nodes across the mesh" reads the census | — | (none) | Nothing found. |
| F4-97 | users guide; promise_status | "a poll is invisible to an outsider even in its timing (CC 6.1.9) *[staged: CIRISEdge#886]*" | shaping/cover | MISSING | Same as F4-39 and F4-95. |
| F4-98 | users guide | "You may **ignore** a request: ... to them it looks exactly like a request still waiting" | first contact | AMBIGUOUS OWNER (host) | The request door times out at 30 s (s47/peer `request.rs:55`, `DEFAULT_ASK_TIMEOUT_MS`). An ignored request then looks like a timeout, the same as a request still waiting. Consistent. |

---


### Slice F5

| # | Section (claim) | The obligation (short quote, then paraphrase) | Kind | Status | Evidence |
|---|---|---|---|---|---|
| F5-1 | CC 3.2 Adding a device (a) | "an unowned node may originate exactly one kind of message". The only opaque kind is the device-join request, `0x0000_0002`. | device join | MET BY DESIGN | CLEAN_MESH 3.1 (edge carries the number and keeps no registry of kinds). `Frame::Request`, s47/peer:src/mesh/frame.rs:148-160. Unattributed links pass only Hello/Request/Response (peer.rs:1157-1160). No constant for kind 2 in code: the host installs the handler. |
| F5-2 | CC 3.2 (a) | "carries exactly two fields, `key_record` ... and `challenge` (32 fresh random bytes)". The request has the record plus 32 random bytes and is signed by the node key. | device join | AMBIGUOUS OWNER | CREQ carries a request id, kind, key record (≤ 16 KiB) and an opaque payload (≤ 8 KiB) (frame.rs:25-27,444-456). Edge does not check that the payload is 32 bytes. The host builds it. |
| F5-3 | CC 3.2 (a) order | "in this order and before any cryptography: a per-sender-key rate, a per-link rate, then a node-wide ceiling". Then the record and signature. | device join; limits | DIFFERS (on s47/link); MET (on s47/peer, work/47.0) | See section 4. Needs the authors. |
| F5-4 | CC 3.2 (c) | "holds at most a fixed number of pending join requests and one per sender key". | device join; load | MISSING (the per-key one); MET (fixed ceiling) | Ceiling `DEFAULT_MAX_PENDING = 32` (request.rs:49,243). The pending map is keyed by request id (request.rs:146-147,271-277), so one sender key may hold several pending. The key rate is 3 per 60 s window (request.rs:43,47), which is not "one pending". |
| F5-5 | CC 3.2 (a) | "A known key takes the ordinary path ... an unknown key without a record is dropped". | device join | AMBIGUOUS OWNER | The frame requires a non-empty `key_record` (`blob32(..., true, ...)`, frame.rs:542). The door verifies the record every time (request.rs:256). A known key's ordinary path is the host's. |
| F5-6 | CC 3.2 (e) | "The key that opened the sealed link, the key that signed the device-join request and the key the matching code is derived from MUST be one key." | device join; attribution | DIFFERS | First-contact links are `PossessionOnly` (handshake.rs:27-30,212-214). No comparison in `on_request` (request.rs:212-284). `IncomingRequest` has no link key (node.rs:95-112). |
| F5-7 | CC 3.2 (d) | "matching code ... MUST be derived by the owner's own node from the request". | device join | MISSING (being restored, known) | Not in edge. CC intent ledger G2; FEATURE_LEDGER.md:104,378 (SAS UNACCOUNTED). |
| F5-8 | CC 3.2 (a) | "it serves and asserts nothing else until bound". A link opened by an unowned initiator carries the pairing plane only. | device join; carriage | MET | Unattributed: only Hello/Request/Response sealed or delivered; Have/Want/Row/Miss refused `mesh_peer_unattributed_frame` (peer.rs:90-97,545-562,1157-1160). Replication frames flow only with `peer.is_some()` (node.rs:706). |
| F5-9 | CC 3.2 (a) | "holds it only while its owner has opened 'add a device' for a bounded window". | device join | AMBIGUOUS OWNER (host) | CLEAN_MESH 3.1: "the host refuses when no 'add a device' window is open". The door's pending TTL is 30 s (request.rs:51). |
| F5-10 | CC 3.2 (b) | "binding is admitted first and the occurrence second". The new node applies the binding through its own setup door before it links. | device join | AMBIGUOUS OWNER (host/store) | The CRSP payload carries both rows (CLEAN_MESH 3.1). Edge does not order them. See F5-60 on size. |
| F5-11 | CC 3.2 (f); CC 3.3.6.2 | "pins it for that one pairing link only, never stores it as Rooted". | device join; keying | MISSING | Sealing uses the store's route only (peer.rs:17-33). |
| F5-12 | CC 3.2 (e) | "nobody can dial an unowned node"; "first device still tells a stranger nothing". | first contact | DIFFERS | dialer.rs:31-33,95; node.rs:554-557: announce at start and periodically, no ownership condition. A plain Hello goes to any dialler (peer.rs:19-21). The ledger names "hello set sent unsealed ... by a node that is unannounced" as a defect (CLEAN_MESH 8, last paragraph). |
| F5-13 | CC 3.2 (e) | "A fresh device roots the canonical nodes' transit pairs from the genesis bundle". It seals to one and replicates the owner node's announced binding before dialling the owner node. | first contact; keying | MISSING | Genesis bootstrap UNACCOUNTED (FEATURE_LEDGER.md:96,365). No bundle reader in edge. |
| F5-14 | CC 2.6.8 "What a dialler does"; CC 3.2 (a) | "Nothing but the node's own key record and route row crosses before the seal." | first contact; carriage | DIFFERS | The hello is the route row's statements only (node.rs:370-378). The key record is not added. |
| F5-15 | CC 2.6.8 | Pre-seal checks against the code's `node_kid` and five named refusals; "nothing is stored" on failure. | first contact; limits and tokens | MISSING | No code input on a dial. Hello statements are applied to the store in order (peer.rs:23-27,105-106). Tokens absent. |
| F5-16 | CC 2.6.8 hints; CC 2.6.1.4 `dial_hints` (p2:1114,1185) | "dials the derived destination over each hint in order". Unknown types are skipped and a failed hint is a failed dial. The genesis seats' tcp hints are the cold-start seed. | first contact; direct links | MISSING | No hint dialling in dialer.rs or rns.rs (grep). TCP addresses come from host config (FEATURE_LEDGER.md:96). RETURN_DESIGN covers `dial_hints` stability (RETURN_DESIGN.md:127,459,833) but not dialling them. |
| F5-17 | CC 2.6.8 | "A host never registers a peer's key from a code alone". | first contact | AMBIGUOUS OWNER (host) | Edge has no code path. |
| F5-18 | CC 2.6.8 rule 1; p2:1742-1744 | "A transport identity is never a federation key" (`fedcode_transport_is_federation_key`). | keying | AMBIGUOUS OWNER (host decode) | The RNS identity is a separate 64-byte file (s47/peer:src/mesh/rns.rs:205-228). The code checks are not edge's. |
| F5-19 | CC 3.4.7.2 | "the transport's probe-pattern observer gate". `consent_role` semantics are fixed, including `Peer` blanket suppression. | telemetry; load | MISSING (known: registered, undecided) | Nothing found. Intent ledger G15. |
| F5-20 | CC 3.3.6.2 Conformance (1)-(3) | "a Consumer resolving a member's address MUST verify". It checks the signature, recomputes `destination_hash` per 3.3.6.3, and checks the row is non-superseded and within `valid_until`. | keying; addressing | AMBIGUOUS OWNER (store; rebuild delegates) | Edge reads `NodeRoute` from `node_route` (store_port.rs on s47/adapter, `NodeRoute` + `node_route`). No recompute in edge (grep: no name_hash). The persist adapter's `node_route` is not built at this pin: `Unavailable` (s47/adapter:src/store_port/persist.rs:19,360-361). CLEAN_MESH 3.2: the hash is recomputed and the row refused if it differs (the store). |
| F5-21 | CC 3.3.6.3 | Pinned two-stage destination hash: NAME_HASH_LEN 10, DEST_HASH_LEN 16. "a mismatch MUST be treated as ... advisory-only". | addressing | AMBIGUOUS OWNER | Edge's pinned-boot check compares the stored route with the layer's own destination (node.rs:39-41,357-368; keys.rs:253-255). The hash is computed by leviculum, not edge. |
| F5-22 | CC 3.3.6.2 "What a dialler may seal to" | "opens a sealed link ... only to a transit pair authenticated to the identity". Sources: a signed binding, a Rooted binding, or the pairing pin. | keying | MET (binding via store) / MISSING (pin, F5-11) | peer.rs:28-33: "The route used MUST be the one whose destination hash equals the destination this node dialled". The route comes from the store. |
| F5-23 | CC 3.3.6.2 | "A bare or unsigned announce never supplies a pair". Otherwise the dialler runs the pre-seal route request. | keying; first contact | MET | Announces only add a destination to dial (dialer.rs:112-115). The dialler waits for the plain Hello, applies it and asks the store again (peer.rs:22-27). That is the pre-seal route fetch, served by the dialled node's Hello (intent ledger G3). |
| F5-24 | CC 3.3.6.2 | "Rooted standing is not required to seal". Not-yet-Rooted links carry bootstrap kinds, allegiance rows, the pairing plane and rows addressed to the peer. | keying; replication | MET (seal) / AMBIGUOUS OWNER (what is served: store's `may_receive`) | Sealing never reads Rooted (peer.rs). Serving is `may_receive` per statement (store_port.rs rule 2; replicate.rs:694-696). |
| F5-25 | CC 2.6.1.6 | "Every write path MUST also enforce a finite ceiling ... MUST NOT be below 1 MiB". The refusal is `envelope_too_large`. | limits and tokens | DIFFERS (minor; ambiguous whether edge is a write path) | `MAX_STATEMENT_LEN = 1<<20` on the whole statement (frame.rs:23,695). Link message ≤ 2 MiB (s47/peer:src/mesh/link.rs:14). The token differs. |
| F5-26 | CC 2.1.1 (p2:107,112) | "relay MUST preserve member presence/absence exactly as the producer signed". Preserve it on re-emission. | carriage | MET | store_port.rs rule 1 "Bytes in equal bytes out". `Frame::Row` carries the statement bytes unchanged (frame.rs:434,527-530). CLEAN_MESH rule 2. |
| F5-27 | CC 2.6.1.3; store_port | A sender states the row id it offers; the receiver computes its own and refuses a mismatch. | replication | MET | `apply(from, statement, offered_row_id)`; "The store refuses a mismatch" (store_port.rs on s47/adapter). |
| F5-28 | CC 2.2 CCS (p2:126) | "idempotent replication, full-SHA blob verification before consumption". | replication; files | MET (idempotent, `AlreadyHeld`) / NOT DAY ONE (blob SHA, with files) | `PutOutcome::AlreadyHeld` (store_port.rs). Blobs: CLEAN_MESH 3 table, "Blobs —". |
| F5-29 | CC 2.6.1.12 | "A node of this form reads and writes this form only ... no downgrade is possible". | keying; carriage | MET (transport side) | No older peer and compatibility deleted (CLEAN_MESH 1, rule 6). The handshake is CTKX v2 only (handshake vectors `suite transit_xwing_hkdf_sha256`). `FRAME_VERSION = 0x01` (frame.rs:41). Refusing earlier-form rows is the store's. |
| F5-30 | CC 3.1.9 `mesh_config:{key}` (p3:755) | "a key naming no consumer processor is refused at admission". Keys are relieve-never-expand; edge is the consumer of the transport keys. | load/back-pressure; shaping | MISSING | No consumer in edge (grep). |
| F5-31 | CC 3.1.4; CC 3.1.3 (p3:185); CC 3.4.7 table | "Edge also emits on the one `system:*` family". It also emits the substrate self-reports `transport:{kind}`, `delivery:{class}`, `peer_reachability:{network}`, `key_boundary:{scope}`, and the `config:transport` self-report "MUST be emitted at `self`" (CC 3.4.5.1 (1)). | telemetry | SUPERSEDED BY RULING | 5.1a: "persist owns every row producer ... Edge builds no row". node.rs:20 "It reads, it does not publish". The text must move these producers. Gauges remain in `observability.rs` (s47/tree:src/observability.rs:70,5237). |
| F5-32 | CC 3.1.4 `capacity:relay_delivery` | "Edge names the leaf and owns its semantics". It needs the relay's countersignature or a chunk commitment. The emitter withholds by name without an `analyze` grant. | calls; telemetry | MISSING | Nothing found in s47/tree, s47/callwire, s47/budget. |
| F5-33 | CC 3.1.4; CC 3.4.6 | "`delivery_ack:{stream_id}` is Edge's too". Subscriber-emitted and membership-gated. | calls | MISSING (known: not emitted day one) | Intent ledger G11. Divergence `edge/delivery_ack.../guard[accountable stream]`. |
| F5-34 | CC 2.6.1.12 open encodings (p2:1520) | Edge owns "the contents of a sealed invitation ... the key a first invitation is sealed to; how a sealed envelope travels". | sealed envelope/mailbox | DIFFERS (travel built; contents and key left to the host; no submission) | s47/mail:src/mesh/frame.rs:62-77; mailbox.rs:1-33. |
| F5-35 | CC 2.6.1.12 open encodings (p2:1516) | Edge owns "The member of a stream key binding that states the head interval". | calls | MISSING | Not in EDGE_47_CALLS_DESIGN or code (grep "head interval"). |
| F5-36 | CC 2.6.1.12 open encodings (p2:1517) | Edge owns "The member that carries a call's id, which a call group's MLS group id is derived from". | calls; hidden groups | SUPERSEDED BY RULING | 5.1a: no MLS on day one, and the stream key is taken from the room key. The text's MLS call-group derivation `CEG-mls-call-group/2` (p2:1494) must change. |
| F5-37 | CC 3.1.3.2 (p3:295) | "An invitation and its answer each travel as a sealed envelope of ordinary rows ... so a carrier checks what it carries without opening it." | sealed envelope/mailbox | MET (carriage) / AMBIGUOUS (what the carrier checks is CC 5.4.6's, other fork) | Edge sees only `(recipient, bytes)` and checks the bounds ttl, hops, size and rate (mailbox.rs:1-7,95-129; frame.rs:69-77). |
| F5-38 | CC 3.1.3.2 (p3:385,387) | Private room: the binding flows ride "a sealed envelope addressed to one room key", to each cosigner, founder and duty holder. "Every flow is restartable from public state." | sealed envelope/mailbox | MET (opaque 32-byte recipient fits a room-key thumbprint) | `recipient: [u8; RECIPIENT_LEN=32]` (s47/mail frame.rs:69,232). The host chooses the id. |
| F5-39 | CC 3.1.3.2 (p3:393,395) | "A room key cannot deny its MLS traffic"; "none rides an MLS Welcome"; the leaf vouch `mls:leaf_vouch` "the transport owns the MLS group, its leaves and the door that reads the vouch" (p3:469-473). | hidden groups; keying | SUPERSEDED BY RULING | 5.1a "No MLS anywhere on day one". MLS is lifted under rooms/mls and not imported (s47/rooms:src/rooms/mod.rs). The text must change. |
| F5-40 | CC 3.3.2 `key_grant`; CDDL 162; p2:936 | v2 string `x25519_mlkem768_aes256_gcm_hkdf_sha256` "MANDATORY for every wrapped DEK" to an occurrence's content-KEM keys. The X-Wing string only to a room key. Consumers "MUST reject an unknown `wrap_algorithm`". | keying | DIFFERS | keys.rs:47-48 (X-Wing string for every grant); `RecipientKey` is 1216-byte X-Wing (keys.rs:88-112). The 5.1a ruling is silent on the algorithm. Also CC 3.3.2's closed table lists only two strings and omits the X-Wing one that p2:1492 and the CDDL admit (a text inconsistency). |
| F5-41 | CC 2.6.1.11 (p2:1474,1492) | "HPKE base mode ... with `info` the text `CEG-room-wrap/2` and empty `aad`; `wrapped_dek` = enc (1120) ‖ ct". The plaintext is the deterministic encoding of a map carrying `dek` (and the binding flows). | keying | DIFFERS (info not pinned; plaintext a raw 32-byte key, not a map) | keys.rs:21-24 "`wrapped_dek = encapsulation (1120) || AEAD ciphertext (32-byte key + 16 tag)`; HPKE `info` is the caller's, HPKE `aad` is empty". |
| F5-42 | CC 3.3.2 | Epoch-axis identity `(community_key_id, minter_key_id, epoch)`; the sealer is the minter, an active member occurrence. "A wrap once admitted is never removed". Never withdrawn. | keying | MET (name shape) / AMBIGUOUS (membership check: store) | `KeyName { room, minter, epoch }` (keys.rs:64-74). Several keys under one name are allowed (keys.rs:1-11). |
| F5-43 | CC 3.2 community DEK (p3:942) | "wrapped to a member admitted mid-epoch ... A fresh epoch DEK follows a removal". | keying | SUPERSEDED BY RULING | 5.1a: "a mint on every roster change, admission and removal alike". |
| F5-44 | CC 3.2 `archive_mode` (p3:946) | Keys "for its realtime streams, `K_record_id` / `K_symbol` from the MLS exporter per CC 5.4.1". | keying; hidden groups | SUPERSEDED BY RULING (pending ruling on derivation from the room key, known) | 5.1a; intent ledger item D. |
| F5-45 | CC 3.3.6.1 key separation | "the transport key never wraps content DEKs". The federation seed never enters the transport layer. There are three purposes and three keypairs. | keying | MET | The transit key is its own X-Wing seed (CLEAN_MESH 3.3). The RNS identity is a separate 64-byte file (rns.rs:205-228). Room grants use host-supplied recipient keys (keys.rs). |
| F5-46 | CC 3.3.6.2 | "A seat's transit key ... moves only by `transport:canonical_rebind`". A seat's own binding carrying another key is not honoured. | keying | AMBIGUOUS OWNER (store's `node_route`) | Edge does not read the bundle. |
| F5-47 | CC 3.1.3 `transport:canonical_rebind` (p3:208) | "A seated node MUST NOT emit a unilateral rotation" before a re-bind (`serve_transit_pair_rotation_before_rebind`). | keying | MET (by construction) | A pinned node never publishes. Boot refuses on any mismatch with a named token (node.rs:357-368; keys.rs:237-247 `own_route_pinned_mismatch_*`; CLEAN_MESH 3.3). |
| F5-48 | CC 3.3.6.2 cross-row case | A consumer finding a relay's transit pair equal to any key on the current occurrence treats it as having "no valid transit pair". | keying | AMBIGUOUS OWNER (store) | Not in edge. |
| F5-49 | CC 3.3.6.2 onion members | `onion_hop_xwing_pubkey`, `onion_relay {"opt_out": true}`, `seat_opted_out`, reuse tokens. | onion | NOT DAY ONE | CLEAN_MESH 3.2 row "47.1". The pinned check compares the hop key when present (keys.rs:247). |
| F5-50 | CC 3.2 `archive_mode` (p3:959) | "honest holders MUST delete past-epoch content keys ... after the window" (30 days, default `rotate-forward`). | keying | MISSING | keys.rs: count-based eviction only. No `archive_mode` read (grep). |
| F5-51 | CC 3.3.7 Revocation | "the granting node MUST cease replicating the named prefixes to P". | replication | AMBIGUOUS OWNER (store; met by delegation if the store honours it) | Edge asks `may_receive` for every statement, and "a `No` is final" (store_port.rs rules 2-3; replicate.rs:694). |
| F5-52 | CC 3.1.9 `quarantine:{state}` (p3:754) | "the marker plane never withholds itself". | replication | AMBIGUOUS OWNER (store audience) | Edge has no plane selectors (CLEAN_MESH rule 4). |
| F5-53 | CC 2.1 `delivery_mode` (p2:43) | On `push`, "fan_out = entitled ∩ reachable, on links between members, directly or through the member relay tree". One-to-many to a large audience stays pull-only. | replication; calls | AMBIGUOUS OWNER | Edge advertises every held statement that `may_receive` passes, peer by peer (replicate.rs:634-696), whatever `delivery_mode` says. The store reads the member (intent ledger item 14). |
| F5-54 | CC 2.6.7 | Future `asserted_at` > 5 min → `CLOCK_SKEW_VIOLATION`; the halt is acted on at receipt. "Peers MUST NOT apply an arrival-clock check to a replicated record". | limits and tokens; accord/halt | MET (edge applies no clock check) / AMBIGUOUS (the skew check is the store's) | Edge never reads a row (store_port.rs header). |
| F5-55 | CC 3.3.6.2 | "An unauthenticated announce ... is advisory-only: usable as a routing hint, never as an authorization". | first contact | MET | dialer.rs:112-115; peer.rs:28-33. |
| F5-56 | CC 3.3.6.2 | "An owned node's route ... its owner hands it, or a referral does, and no forwarder serves it". | first contact; carriage | MET (the node hands its own; serving others' is the store's audience) / DIFFERS for unowned/unannounced (F5-12) | Hello is the node's own route (node.rs:370-378). |
| F5-57 | CC 2.6.1.11 (p2:1472) | "One hybrid KEM, X-Wing, serves every key wrap and every onion hop". "The transit handshake ... is a KEM-authenticated handshake with X-Wing inside it". | keying | MET | `transit_xwing_hkdf_sha256` (s47/peer:src/mesh/handshake/transit_ctkx_v2_v1.json "suite"). |
| F5-58 | CC 2.6.1.12 vectors (p2:1508) | "The link handshake file holds three handshakes, one promotion, two framing cases and 38 refusals". "The link seal file holds 25 scripted receiver sequences". | keying; sealing | MET (counts equal) | transit_ctkx_v2_v1.json: handshakes 3, promotions 1, framing 2, refusals 38. transit_seal_frame_v2_v1.json: sequences 25. They are generated independently. I did not run the tests. |
| F5-59 | CC 3.2 T1-T8 (p3:1270) | "Conditioning any data door, conferral walk or transit decision on the latch's state breaks the rule". | accord/halt | MET (edge never reads the latch) | No halt read in mesh code. Carrying the halt first is a separate, known gap (G1), not this row. |
| F5-60 | CC 3.2 (b), carried as CRSP | The two approval rows must reach the joiner. | device join; limits | DIFFERS (numbers) | See section 0 item 15. |
| F5-61 | CC 3.1.3.2 (p3:295) | Rows inside invitations and answers. | sealed envelope; limits | DIFFERS (numbers) | See section 0 item 16. |
| F5-62 | CC 3.1.3.2 (p3:371) | "A node signs into the room under a room key it holds for that room, and never under its node key". | keying; attribution | AMBIGUOUS OWNER (producers: persist/server) | Edge signs nothing in rooms (5.1a). |
| F5-63 | CC 3.1.3.2 (p3:393) | "A network observer learns which nodes receive a room's rows, unless delivery goes by the Anonymous Tier". | onion | NOT DAY ONE (stated residual) | Onion is 47.1 (CLEAN_MESH 3). |
| F5-64 | CC 3.1.4 `rendezvous:route` | Receiver's route through the Anonymous Tier: `outfox-xwing-v1`, period = floor(unix_s/3600), three hops, `rendezvous_node_key_id` MUST be a seat. | onion | NOT DAY ONE | 47.1. |
| F5-65 | CC 3.1.9.1 (p3:745) | `agent_files` bytes "resolved via the CC 5.3.2 transport substrate's content-fetch request". "node-mode peers serve bytes; client/relay modes don't". | files/blobs | NOT DAY ONE (known: content pull returns with files) | CLEAN_MESH 3 "Blobs —". |
| F5-66 | CC 3.1.3.3 custody | `custody:ack:v1` `here` rows ARE the holder directory; 72 h freshness. | files/blobs | AMBIGUOUS OWNER (rows: store; the pull is edge's, with files) | Intent ledger G6. |
| F5-67 | CC 3.2 infrastructure (p3:1072) | "resolve → path-request two of the three founders → verify the quorum attestation; reachability is never an attestation". | first contact | AMBIGUOUS OWNER | No path-request policy toward founders in edge. Verifying is the store's. |
| F5-68 | CC 3.3.4 roster (family) "Who is served" | A held change is served only to members active at the named head. | replication | AMBIGUOUS OWNER (store) | `may_receive`. |
| F5-69 | CC 3.2 (e) | "Proof of possession verifies the key's `key_id` fingerprint against its public key". | device join; attribution | MET BY DESIGN | `ProofVerifier::verify` "Checks that the key record is self-consistent" and returns the key id (request.rs:96-106). The real verifier is the host's, through CIRISVerify. |
| F5-70 | CC 3.3.6 `encryption_pubkeys` fail-secure | "a recipient whose current occurrence carries no valid ML-KEM-768 key is fail-secure excluded". | keying | AMBIGUOUS OWNER (who picks the recipients of `grant_for`: the host) | keys.rs:497-511 grants to whatever key the caller passes. |


### Slice F6

| # | Section (claim) | The obligation | Kind | Status | Evidence |
|---|---|---|---|---|---|
| F6-1 | 4.2.1.1; `CLM-stranger-carries-consent-free` (5.4.6, staged) | "in the set any node carries for any peer": the halt row is carried by every node, strangers included | accord/halt | MISSING (known) | No accord/halt/priority code in `src/mesh` on any branch (grep). FEATURE_LEDGER line 368: "Carry-first ordering is not in `replicate.rs` (feed order only)". The claim itself says "At CIRISEdge v45.0.0 no accord row is in the required read". |
| F6-2 | 4.2.1.1 | "it moves before any walk": the halt moves ahead of any other replication, and so do the notify, drill, confirmation, resumption and later bundles ("travel the same way") | accord/halt | MISSING (known) | Same as F6-1. Replication advertises from a cursor in feed order (CLEAN_MESH 5.1; s47/peer `replicate.rs:634`). |
| F6-3 | 4.2.1.1 | "A halt whose bundle the node does not hold waits for it and is never refused" | accord/halt; carriage | DIFFERS | s47/adapter `persist.rs:159-162` ("47: becomes PutOutcome::Waiting at integration") and the `:445` test `(Why::AccordRootNotHeld, true)` → `Refused{retryable:true}`. s47/peer `replicate.rs:837-838` gives up after `max_retries` (5, line 148). A newer branch commit (s47/replicate e445fd74, "a store answer of Waiting is owed") covers `Waiting` but not this mapping. The ruling covers the gap; the fix is owed. |
| F6-4 | 4.2.1.1 | "fires on receipt"; "the latch is idempotent", so a replayed row changes nothing | accord/halt | AMBIGUOUS OWNER (store) | Store latch. The carrier's only duty is to hand the row over, which F6-1 and F6-3 cover. |
| F6-5 | 4.2.1.1 | "none of them reads the latch": replication, serving, messaging and streams continue under a halt | accord/halt | MET | No latch or halt read in any `src/mesh`, `src/rooms` or `src/call` branch (grep `halt|latch`). |
| F6-6 | 4.2.1.1 | `accord_invocation_replayed`: a second row "is kept and changes nothing… never refused" | accord/halt; limits and tokens | MET (by port) | Edge decides nothing about rows (CLEAN_MESH 2 rule 4); the store's answer is final. |
| F6-7 | 4.2.1 | Holder keys sign only the `FederationAnnouncement` priority `AccordCarrier`; "other priority … rejected at admission" | accord/halt | SUPERSEDED BY RULING | The envelope and typed announcements are retired (CLEAN_MESH 2 rules 1-3, 5.1). FEATURE_LEDGER line 369: AccordCarrier multisig "MOVES-OUT". The text still names a wire object that no longer exists. |
| F6-8 | 4.2.1.3 | A resumption "MAY be presented by any out-of-band means"; "does not require replication reach" | accord/halt | AMBIGUOUS OWNER (store/host) | No edge duty beyond carrying the row (F6-2). |
| F6-9 | 4.2.6 | "a few-kilobyte signed proof of life … to a relaying node with no standing infrastructure"; any number of untrusted RF hops | accord/halt; carriage | NOT DAY ONE | The text calls this a deployment assumption. The interfaces it needs are F6-22. |
| F6-10 | 4.2.6 | "A server is part of what a halt may need to stop, and no accord act depends on one" | accord/halt | MET | Bundle and halt carriage need no server in the rebuild: rows are peer to peer. Carriage itself is MISSING (F6-1). |
| F6-11 | 4.4.3.4 | Community content is sealed under one per-community epoch DEK, wrapped to every current member; "wrap_algorithm: v2 (hybrid PQC) MANDATORY" | sealing; keying | MET (wrap is hybrid); see F6-16 | s47/rooms `src/rooms/keys.rs:21-24,48` (X-Wing HPKE, hybrid). |
| F6-12 | 4.4.3.5, 4.4.3.22 | After a removal "each minter rotates its epoch DEK before its next sealed write" | sealing; keying | MET | s47/rooms `keys.rs:174` (`require_fresh_epoch` closes a key) and `450-466` (mint with a host-chosen epoch). Triggering it is the host's job. |
| F6-13 | 4.4.3.10 | Content epoch "rotates because of a removal and never because of an admission" | keying | SUPERSEDED BY RULING | CLEAN_MESH 5.1a: "a mint on every roster change, admission and removal alike". The text must change. |
| F6-14 | 4.4.3.10 | "The stream epoch of an MLS group … advances on every commit"; the N>1 per-(stream, epoch) cascade under the MLS stream epoch | keying; calls | SUPERSEDED BY RULING | 5.1a: "No MLS anywhere on day one"; stream key = HKDF(room key, `CEG-stream-dek/1`, …) (s47/rooms `keys.rs:19-20,284-291`). |
| F6-15 | 4.4.3.16 | Wraps to the seated room keys; one not to a seat "is refused, `key_grant_recipient_not_seat`" | sealing; limits and tokens | AMBIGUOUS OWNER (store door vs rooms) | `rooms::grant_for` wraps to whatever recipient key it is given (`keys.rs:501-510`). The token is absent on every branch. |
| F6-16 | 4.4.3.16; P2 2.6.1.11 | v2 string on a wrap to an occurrence's content-KEM keys; X-Wing string on a wrap to a room key | sealing; limits and tokens | DIFFERS | `rooms` uses `xwing_hpke_aes256_gcm_hkdf_sha256` for every grant (`keys.rs:48`), and the ruling sends grants to member devices. Which string applies needs a text answer. |
| F6-17 | 4.4.3.4 | Holder-inspectability: "nothing is ever an opaque blob held by a stranger" | sealed envelope/mailbox | AMBIGUOUS OWNER (text tension) | The mailbox holds sealed ciphertext for others (s47/mail `mailbox.rs:1-11`), and 5.4.6 allows it (`CLM-forwarder-holds-no-pair-record`). The two sentences need reconciling; see section 6. |
| F6-18 | 4.4.3.8(b) | `transport_destination.destination_hash` is recomputed by the pinned two-stage hash; a mismatched row is skipped fail-secure | hidden groups/addressing | AMBIGUOUS OWNER | Plan 3.2 has the hash recomputed and the row refused, which reads as the store door. Edge compares the hash only in the pinned check (s47/peer `keys.rs:275`). Peer routes are a store read (CLEAN_MESH 3.2 last paragraph). |
| F6-19 | 4.4.3.8 | "Reachability is never trust: a path that answers is not an authorization" | first contact | MET | CLEAN_MESH 3.3: "Sending the answer attributes nothing; only a verified confirmation does". s47/peer `peer.rs:50-59` (`KeyedUnattributed`). |
| F6-20 | 4.2.1 rule (2), 4.2.1.4; `mesh_config_keys.tsv` | Closed key registry: a key with no consumer processor is refused at admission. The transport consumes anti-entropy, A/V, load, summary-only, shaping and onion keys | load/back-pressure; shaping | MISSING | No reader of any `mesh_config` key on any branch (grep `mesh_config|antientropy|round_secs|summary_only|av_streams|shaping.rho|window_secs|mix_mean`). Constants: `replicate.rs:140` (page 64), `:154` (re-advertise 30 s). |
| F6-21 | 4.2.1.4 | "A node MAY always do less of its own optional work"; a node's `config:load` self-report on `infra:attest` | load/back-pressure | MET BY DESIGN (shedding) / AMBIGUOUS OWNER (the self-report row) | RETURN_DESIGN Group 2 a.6 (load ladder and levers). Edge builds no row (5.1a "Ownership"), so the `config:load` producer is persist's or the server's. |
| F6-22 | 4.2.1.1 | Publication "can ride any channel that reaches one subscribed node, radio included" | carriage; accord/halt | MISSING (planned) | CLEAN_MESH 5.2 item 4. FEATURE_LEDGER lines 158-159 (PLANNED-47.0; `rns.rs` builds TCP only). No design section in RETURN_DESIGN. |
| F6-23 | 4.4.3.19 | "the federation signing seed MUST NOT enter the transport layer" | keying | MET | s47/peer `src/mesh/node.rs:85-90` (`RequestSigner` trait, no seed in edge). The route row's signer is not yet in the tree (FEATURE_LEDGER line 358; CLEAN_MESH 7). |
| F6-24 | 4.4.3.19 | The transport destination is "a separate dual-key transport identity" that the user key authorizes by signing the binding | keying; attribution | MET BY DESIGN | CLEAN_MESH 3.2 (route row binds the RNS Ed25519 and X25519 keys under the node's and identity's statements). s47/peer `src/mesh/rns.rs:409` is the RNS key, kept apart. |
| F6-25 | 4.4.3.19 | `infra:transport` "relay for others"; `infra:relay` "the conferred relay role"; `infra:network_presence` "announce/resolve" | carriage | AMBIGUOUS OWNER | Nothing in edge checks that a node holds the scope before it relays or holds mail. Mailbox `hold` is a local flag (`mailbox.rs:101-103`). |
| F6-26 | 4.5.3 | "While a tombstone stands, a node … never serves them, reason `purge_tombstoned`" | carriage; files/blobs | AMBIGUOUS OWNER (store answers) | The row plane serves only what the store's `get` and `may_receive` give (CLEAN_MESH 4). The bytes plane does not exist yet (blobs 47.x). The token is absent. |
| F6-27 | 4.5.3; `CLM-stranger-carries-consent-free` | The tombstone row "replicates, so that every peer holding a replica learns to descend", and it is in the consent-free set a stranger carries | carriage | MISSING (with F6-1) | No priority or consent-free class in `replicate.rs`. |
| F6-28 | 4.5.3 | Immediate-removal basis: "a reachable holder MUST destroy the bytes on receipt" | files/blobs | AMBIGUOUS OWNER (store) | No bytes plane in the rebuild. |
| F6-29 | 4.5.13 | "the transport carries signed rows and cosignatures and reports that a decision row landed" | carriage; telemetry | AMBIGUOUS OWNER | Rows carried: s47/peer `replicate.rs`. Edge has no host-facing "row landed" event; `AdmittedWake` is internal (`src/mesh/driver.rs:109`). The store could notify instead. |
| F6-30 | claims.tsv; CIRISEdge.cc_impl.tsv | Evidence pins: an established claim names a resolving artefact | conformance | MISSING | All 19 `impl:CIRISEdge/` paths are absent on all ten branches: `replication/bridge.rs` (12 uses), `transport/reticulum.rs` (7), `transport/link_seal.rs` (6), `transport/link_shaping.rs` (5), `transport/realtime_av.rs` (3), `holonomic/*` (4), `verify.rs`, `transit_kex_peer.rs`, `shaping_referral.rs`, `link_keying.rs`, `av_transit_handshake.rs`, `mls/welcome_wrap.rs`, `key_boundary.rs`, `first_contact.rs`, `delivery_mode.rs`, `blob_swarm/scope.rs`, `announce_suppression.rs`. |
| F6-31 | 4.5.13 defaults; `CLM-relay-offered-by-default` (normative) | "Relay offering … on by default for servers and home nodes … may be turned off" | carriage; sealed envelope/mailbox | DIFFERS | s47/mail `mailbox.rs:101-103,132` (`hold: false` by default). Relay of shaped links is not built (RETURN_DESIGN Group 2). |
| F6-32 | 4.5.13 | "Announcing starts on" | first contact | AMBIGUOUS OWNER (host default) | Plan 3.2: announced at federation, unannounced at `self`. The default is the host's. |
| F6-33 | WIRE_VOCABULARY.md 1-3 | One `EdgeEnvelope`; a closed Tier-1 set of 25 `MessageType`s; three opaque variants; "a peer that receives a `kind` it does not implement returns `OpaqueResponse { status: 501 }`" | carriage; limits and tokens | SUPERSEDED BY RULING | CLEAN_MESH 2 rules 1-3, 3.1 (exactly one opaque kind), 5.1 (seven binary frames). An unknown kind is answered `Refused("no_handler")`, never dropped silently (s47/peer `node.rs:79,761`): the spirit is kept, the form is not. |
| F6-34 | WIRE_VOCABULARY.md 3.2, 4 | `MAX_BODY_BYTES` 8 MiB, `MAX_DATA_DEPTH` 32; every ratifying repo pins `WIRE_VOCABULARY_HASH` | limits and tokens | SUPERSEDED BY RULING | No `WIRE_VOCABULARY_HASH` on any branch (grep). Frame bounds replace the caps (s47/peer `frame.rs:21-38`: hello 256 KiB, key record 16 KiB, proof 8 KiB, 512 ids). |
| F6-35 | 8.1.3; 4.4.3.10 | Edge `system:*` leaves collapse per-peer detail into aggregates; reachability is "never replicated, never logged" | telemetry/privacy of logs | DIFFERS (minor) | s47/peer `src/observability.rs:70,3627,5237` (per-peer gauge). Edge emits no `transport:{kind}` row (5.1a ownership). |
| F6-36 | key_roles.json; 3.1.4 | `transport:{kind}` rows: attested by a node on `infra:attest`; supersede/withdraw by author | telemetry | AMBIGUOUS OWNER | Ruling 5.1a: "persist owns every row producer", edge builds no row. No producer on any branch. |
| F6-37 | 8.4.1 | "speak CEG inside": no second interior canonicalization | carriage | MET | CLEAN_MESH 2 rule 1 and 6 (zero JSON/JCS); `cde::encode` from Verify for HKDF info (s47/rooms `keys.rs:12-20`). |
| F6-38 | 8.11.20, 8.11.28, 8.11.30 | Earlier forms (JSON transit pair, hop key, LE delivery receipt) are earlier forms only | keying; limits and tokens | MET BY DESIGN | CLEAN_MESH 3.3 ("The 64-byte root seed of 46 and earlier … is never read again"; one X-Wing seed). Rule 6 deletes compatibility code. |
| F6-39 | divergences/edge (2 stated) | (i) the accountable-stream guard reads the binding's signed `profile`; (ii) "the text's handshake and the shipped exchange differ in bytes and in who is authenticated" | calls; keying | (i) AMBIGUOUS OWNER (calls fork); (ii) MET BY DESIGN, so the divergence entry is stale | (ii) work/47.0 `src/mesh/handshake.rs` + `transit_ctkx_v2_v1.json` (CTKX v2 mutual X-Wing, CLEAN_MESH 3.3). The register entry should be re-run or closed. |
| F6-40 | 3.2(a) | "in this order and before any cryptography: per-sender-key rate, per-link rate, then node-wide ceiling" | device join; limits and tokens | DIFFERS (needs CC) | s47/link `request.rs:13-19` and `212-286`; see section 5. |
| F6-41 | 3.2(c) | "at most a fixed number of pending join requests and one per sender key" | device join | MISSING (the per-key half) | `request.rs:243-286`: ceiling 32 (`:49`); per-key is a rate of 3 per window (`:43`), not one pending. |
| F6-42 | 3.2(e); `CLM-first-contact-seal-key-bound` | The link's opening key, the join request's signer and the matching code's key "MUST be one key" | device join; attribution | MISSING | `node.rs:724-757`: no link key reaches the door or the handler. `request.rs:96-106`: the verifier checks the proof against the carried record only. |
| F6-43 | 3.2(e); 4.4.3.8 cold start | A fresh device roots the seats' transit pairs from the bundle, seals to one, replicates the owner's binding, then dials the owner node | first contact; device join | MISSING | FEATURE_LEDGER line 362 ("Baked canonical-genesis bootstrap … UNACCOUNTED; `rns.rs` takes bootstrap TCP addresses from config only"). |
| F6-44 | 3.2(f) | Pairing payload pins the owner node's transit pair for one link, never Rooted | device join | MISSING | Nothing on `s47/pairing` (same tip as s47/peer). The claim's evidence path is absent (F6-30). |
| F6-45 | 3.3.6.2, 3.1.3 registry | A seat's transit key moves only by `transport:canonical_rebind`; a seat's own binding carrying another key "is not honoured" | keying; first contact | DIFFERS (own seat); AMBIGUOUS OWNER (peer seats: store `route_of`) | s47/peer `keys.rs:38-39` (`Pinned{ row id the bundle cites }`); plan 3.3 is silent on re-bind. |
| F6-46 | 3.2(a) | "A known key takes the ordinary path and its record is ignored; an unknown key without a record is dropped" | device join | DIFFERS (minor) | `request.rs:256` (the record is always verified; no known-key branch). |
| F6-47 | 3.2(a) | Exactly two fields, `key_record` and `challenge` (32 fresh bytes); kind `0x0000_0002` | device join; wire layout | MET (edge carries; host checks the 32) | CLEAN_MESH 3.1; s47/peer `frame.rs:57-62,274-290` (payload ≤ 8 KiB, proof over label, id, kind, recipient, payload hash). |
| F6-48 | P2 2.6.8 | Dialler code checks, each refused by name, nothing stored | first contact; limits and tokens | MISSING | No `code_*` token on any branch (token grep, section 4). |
| F6-49 | constants.tsv; 5.4.6 item 6 | `rendezvous_mailbox_retention_secs` 7,200 s | sealed envelope/mailbox | DIFFERS | s47/mail `mailbox.rs:114,137` (1 h); `frame.rs:73` (`MAX_SEALED_TTL_S` 3600). |
| F6-50 | constants.tsv; 5.3.3.5 | `av_binding_max_bytes` 8,192; 64 parts, 4 in flight per link | calls | DIFFERS | s47/callwire `call/wire.rs:58-62` (8,190; whole and reliable, no parts). |
| F6-51 | refusal_tokens 5.3.3.5; `CLM-av-auth-tokens` (staged) | "one closed vocabulary identical at a relay and a receiver": ten refusal tokens plus three reports | calls; limits and tokens | MISSING | Section 4. |
| F6-52 | refusal_tokens 5.3.3.10 | Five seal refusal names | sealing; limits and tokens | DIFFERS (spelling) | s47/peer `seal.rs:113-127`. |
| F6-53 | refusal_tokens 5.2 | `write_author_has_no_wrap_target` | sealing | AMBIGUOUS OWNER → MISSING if `rooms` is the sealer | Absent; ruling 5.1a "edge owns room cryptography (… seal …)". |
| F6-54 | `CLM-forwarder-holds-no-pair-record` (normative) | A forwarder holds only that a link crossed it or that an envelope waited, "bounded in retention, ciphertext throughout" | sealed envelope/mailbox; telemetry | MET | s47/mail `mailbox.rs:1-11,100-127` (bounds per recipient and total, never opened). Note: `SealedRecipients` tells a forwarder which recipient ids a link answers for (`frame.rs:65-77`). That is a link↔recipient fact the claim does not list. |
| F6-55 | `CLM-cohort-delivery-before-rooted` (staged) | On a sealed link to an un-Rooted peer the bootstrap kinds, allegiance rows, pairing plane and addressed rows cross | first contact; replication | DIFFERS (partial) | Unattributed links carry only Hello, Request and Response (s47/peer `peer.rs:1157-1162`), and replication only flows when attributed (`node.rs:705`). Whether an attributed un-Rooted peer gets them is the store's `may_receive` answer. |
| F6-56 | `CLM-receiver-rates-no-cross-charge` (5.3.3.10, established) | Receiver rates run "as a set and not a sequence, each charging only the budget it names" | device join; load | DIFFERS (order) / MET (no cross-charge) | The ceiling is a count and spends nothing. The link rate charges the link only, and the key rate is charged only after the signature (`request.rs:229-270`). |
| F6-57 | `CLM-capacity-relay-delivery` (3.1.4, staged) | `capacity:relay_delivery` "is an edge-owned leaf" | telemetry | SUPERSEDED BY RULING | 5.1a "edge … builds no row". |
| F6-58 | `CLM-node-inventory`, `CLM-mesh-census` (6.1, 6.1.9; staged:CIRISEdge#886) | Every node keeps an inventory; the census return per rooted node per period | aggregation | AMBIGUOUS OWNER (known: Part 6 owner unsettled) | Nothing on any branch. |
| F6-59 | `CLM-wholeness-witness`, `CLM-member-commitment-unique` (6.1.1, established) | WholenessWitness Merkle construction | aggregation | MISSING (ledger "probably dead", steward to retire) | CLEAN_MESH 8 group "Probably dead". `holonomic/` is absent. |
| F6-60 | `CLM-registry-replication` (6.1.5.1) | Fountain policy defaults | files/blobs | NOT DAY ONE | CLEAN_MESH 3 table (blob swarm 47.x). |
| F6-61 | `CLM-welcome-wrap` (5.4.4, staged); `CLM-stream-dek-per-stream` (5.1) | MLS Welcome wrap; stream DEK from the MLS exporter | keying | SUPERSEDED BY RULING | 5.1a no MLS. The lifted code sits under s47/rooms `src/rooms/mls/welcome_wrap.rs`, `group.rs:3889` (`ciris-realtime-av-epoch-dek-seed-v1`). |
| F6-62 | binding_carriage README rows 8-9 ("not yet in the Parts") | The binding flows ride sealed envelopes addressed to one room key; a relay derives no room, nonce or person from them | sealed envelope/mailbox; hidden groups | MET (carriage) | s47/mail `mailbox.rs:1-8`: "sees only `(recipient, bytes)` and never looks inside". `RECIPIENT_LEN` 32 = key thumbprint (`frame.rs:68-69`). |
| F6-63 | 4.4.3.10 | Push fan-out to `entitled ∧ reachable`; missed members fall back to pull | calls; replication | not assessed here | Part 5 5.3.3.9 belongs to the calls/Part 5 forks. |
| F6-64 | doors.tsv; cewp requirements.yaml | No transport obligation found | — | — | doors.tsv rows are rule-engine doors (`default_content`, poll, deferral…). requirements.yaml names `/v1/accord/halt-status` probes (lines 161-168), which are the server's. |
| F6-65 | family_placement.tsv | `accord:*` placement `self_collective\|targeted_family\|targeted_room\|commons`; `identity:occurrence` adds `addressed`; `key_grant:{axis}` excludes commons | replication | AMBIGUOUS OWNER (store's audience answer) | CLEAN_MESH 2 rule 4. |


---

## 3. Numbers check, by slice

Columns: text value | section | rebuild value | location | match.

### Slice F1

| Text value | Section | Rebuild value | Location | Match? |
|---|---|---|---|---|
| epoch DEK 32 bytes | 5.1 | 32 random bytes | `rooms/keys.rs:463` `rng::<32>()` | yes |
| one wire id for the wrap, X25519 32 + ML-KEM-768 1184 recipient keys | 5.1, 3.3.6.1 | one X-Wing key of 1,216 bytes; encapsulation 1,120 + 48 | `keys.rs:21-23,88-107` | no (construction differs; the byte sum 32+1184=1216 equals the X-Wing public key) |
| removal coalescing window T = 2 s, ≤ 1,800 epochs/hr | 5.1 | none | not found | no (absent) |
| stream_id_utf8 67 or 69 bytes; epoch_be8 | 5.1 | stream_id 32 bytes; epoch as a CDE uint inside a CBOR array | `call/types.rs:19-24`, `keys.rs:286-293` | no (superseded derivation; id form owed to F2/5.3.3.1) |
| leaf_vouch_max_secs 30 days; leaves 1/8/32 | 5.1 | n/a | no MLS | superseded |
| MLS suite 0x004D | 5.1 | lifted `CIPHERSUITE` | s47/rooms `src/rooms/mls/mod.rs:27` (not on path) | superseded |
| holder `here` live 72 h | 5.3.2.1 | none | not found | absent |
| at most 2 holders in parallel (object and chunk) | 5.3.2.1 | none | not found | absent |
| consent revocation promotion window 24 h | 5.3.2.2 | n/a | store | not transport |
| clock skew ±5 min | 5.3.2.3, 5.3.6.1 | n/a | store | not transport |
| payload ≤ 1 MiB; buffer ceiling ≥ 1 MiB | CC 2.6.1.6 / 5.3.6.1 | statement ≤ 1<<20 (1,048,576); link message 2 MiB; seal frame 4 MiB; Hello ≤ 256 KiB | `frame.rs:23,38`; `link.rs:14`; `seal.rs:58` | no (statement bound counts headers and signatures against the payload bound) |
| catch-up depth cap: operator setting | 5.1 | none | not found | absent (no kept streams) |
| `MAX_CHUNKS_PER_EPOCH` operator-tunable | 5.3.3.13 | none | not found | absent |
| `attach_window_secs` 604800, `receipt_cadence_secs` 86400, three services, quorum 2, `halt_fuse_secs` 86400 | 5.3.4 | n/a | Verify, host, Part 4 | not transport (halt fuse in the Part 4 slice) |
| `dial_hints` ≥ 1 `tcp` hint | 5.3.4 | none | `store_port.rs:220-238` | absent |
| GCM nonce (chat) 12 random bytes | 5.1a (ruling) | 12 random | `keys.rs:15-17` | yes (ruling) |
| max keys per name 8, names per room 256 | (rebuild only) | 8 / 256 | `keys.rs:50-52` | no text value |


### Slice F2

| Text value | Section | Rebuild value | Location | Match? |
|---|---|---|---|---|
| nonce 12 = 7+4+1 | 5.3.3.1 | verify STREAM nonce | VFY stream_seal.rs:5 | yes (delegated) |
| stream_id_utf8 67/69 B (`av-`/`file-` + 64 hex) | 5.3.3.1 | "av-" + hex | VFY av_chunk.rs:128 | yes for av- |
| counter ceiling 2^32−1 per epoch | 5.3.3.1 | "< 2^32 per av_inner_nonce" | CD C.3 | yes by design; roll not designed |
| MAX_CHUNKS_PER_EPOCH 2^24 | 5.3.3.1 | none | — | no (absent) |
| codec block 4 B at 48..52; header 52 | 5.3.3.3/.5 | `HEADER_LEN = 52` | `wire` 33 | yes |
| CHUNK_HEADER_LEN 48, CHUNK_CODEC_LAYER_LEN 4 | 5.3.3.5 | only `HEADER_LEN = 52` | `wire` 33 | yes (sum) |
| presence frame 176 B = 48 + 128 | 5.3.3.3 | none | — | no (absent) |
| presence ≤5/1 s, ≤20/10 s, ≥1/5 s | 5.3.3.9 | none | — | no (absent) |
| binding version 0x02 | 5.3.3.5 | 0x02 (old v2) | CI A.3 | yes (layout differs) |
| room / publisher 1..1024 B | 5.3.3.5 | old layout u16 len (bound not restated) | CI A.3 | not verified |
| codec_map count 0..8, token 1..32 | 5.3.3.5 | n ≤ 8, 1..32 | CI A.3 | yes |
| signature `u16 len = 3373` (one composite) | 5.3.3.5 | `u16 64 ‖ sig_ed ‖ u16 n ‖ 3309` | CI A.3 line 173 | no |
| binding ≤ 8192 B | 5.3.3.5 | `MAX_BINDING_LEN = 8190` | `wire` 62 | no (−2) |
| binding parts: header 15, ≤64 parts, ≤4 in flight | 5.3.3.5 | retired | CD C.3 | n/a (differs) |
| 2 newest epochs per stream, 4 newest streams per publisher | 5.3.3.5 | 2 / `MAX_STREAMS_PER_PUBLISHER = 4` | CD C.4 | yes |
| binding re-send every 10 s | 5.3.3.5 | 10 s | CD C.4 | yes |
| trailer 72 = 8 + 64 | 5.3.3.5 | `TRAILER_LEN = 72` | `wire` 36 | yes |
| inner tag 16 | 5.3.3.5/.7 | `TAG_LEN = 16` | `wire` 38 | yes |
| overhead 156 = 84 + 72 | 5.3.3.5 | `CHUNK_OVERHEAD = 52+16+16+72 = 156` | `wire` 40 | yes |
| frame budget 244 B at MTU 500 | 5.3.3.5 | `BASE_FRAME_BUDGET = 401 − 156 = 245` | `wire` 44-46 | no (+1; CD F.7: v2 seal is 26 B on a datagram) |
| frame budget 1140 B at MTU 1400 | 5.3.3.5 | always 245 (R4) | CD R4; CALLS_LINK gives 1141 | no |
| residual: one 250 ms watch tick | 5.3.3.5 | not found | — | n/a |
| outer nonce 12 from SHA-256 | 5.3.3.7 | `outer_nonce` | VFY av_chunk.rs:175 | yes |
| link_seq u64 BE | 5.3.3.7 | `outer_nonce(link_id, u64)` | VFY av_chunk.rs:175 | yes |
| slack 8 counters, ≤10 opens per frame | 5.3.3.7 | `HOP_COUNTER_MAX_OPENS`, value not stated | CD C.4 | not verified |
| head interval ≥ 30 s; head every 1024 chunks | 5.3.3.8 | verify floor 30 s; edge none | VFY stream_binding.rs:43 | edge: absent (ambiguous owner) |
| receipt_quorum ⌊n/2⌋+1, ≥2 services | 5.3.3.8 | none | — | ambiguous owner |
| ≤ ~50 small group on direct links | 5.3.3.2 | `MAX_ATTENDEES = 16` | CD C.7 | no |
| bulk/presence floor 1/10 of rate | 5.3.3.2 | `FLOOR_SHARE = 0.10` | `budget` 75 | yes (bulk) |
| X-Wing pk 1216, ct 1120, ss 32 | 5.3.3.10 | `STATIC_PUBLIC_LEN = XWING_PUBLIC_KEY_LEN`; decap 1120 | `hs` 64, `StaticDecap` | yes |
| msg2 1154 B / 2274 B | 5.3.3.10 | upstream vectors | `transit_ctkx_v2_v1.json` | yes (delegated) |
| ≤ 8 KiB per handshake message | 5.3.3.10 | upstream framing | `hs` (Reassembler) | yes (delegated) |
| one flight of 13 frames at base size | 5.3.3.10 | upstream | — | not verified separately |
| handshake budget scales with bitrate | 5.3.3.10 | fixed 15 000 ms; promotion 15 000 ms | `peer` 142-144 | no |
| known answers: 3 handshakes, 1 promotion, 2 framing, 38 refusals | 5.3.3.10 | 3 / 1 / 2 / 38 | `handshake/transit_ctkx_v2_v1.json` | yes |
| seal known answers: 25 sequences | 5.3.3.10 | 25 | `seal/transit_seal_frame_v2_v1.json` | yes |
| replay window 128 per lane | 5.3.3.10 | 128 (upstream) | `seal` doc | yes |
| lanes 5 (Channel 1 … Datagram 5) | 5.3.3.10 | `LANES = 5`, upstream `Lane` | `seal` | yes |
| seal frame header 1+1+8, tag 16 (26 B overhead) | 5.3.3.10 | `SEAL_OVERHEAD = 26` | `pace` 86 | yes |
| phase ∈ {0,1}; promoted at most once | 5.3.3.10 | `PHASE_PROMOTED = 1`, `AlreadyPromoted` | `seal` | yes |
| link_id 16 B | 5.3.3.10 | `LinkId([u8;16])`, derived from CLNK | `hs` 70; `peer` `link_id` | length yes; source differs (text leaves it undefined) |
| (edge's own) max seal frame | — | `DEFAULT_MAX_FRAME = 4 MiB` | `seal` | text sets none |
| (edge's own) Hello ≤32 statements, ≤256 KiB | — | `frame` 36-38 | — | text allows only the route row and key record |


### Slice F3

| Text (section) | Text value | Rebuild value | Match |
|---|---|---|---|
| Shaped frame (5.4.3 p5:985) | 1,400 B before the seal, header included, or the channel MDU if smaller (~400 B at base MTU) | RD c.9 `SHAPED_CELL_BYTES` 1,400; `cell_bytes = min(1400, part_size−26)`; floor `MIN_CELL_BYTES` 96 (design only) | yes (design); the 96 floor is edge's own |
| TCP MDU (5.4.3 p5:987) | ~16 KB | not a constant in the rebuild | n/a |
| Class rates (5.4.3 table p5:1009-1015) | server 7,000; home 2,800; phone-wifi 1,400; phone-cellular 350; seat 33,000 B/s | RD S7, c.9 the same | yes (design) |
| ρ (table) | 0.5 for every class | RD `rho_milli` 500 | yes (design) |
| W (table) | 600 s; cellular 3,600 s | RD 600 / 3,600 s; `MAX_WINDOW_S` 86,400 | yes (design); max is edge's own; mesh_config_keys.tsv `shaping.window_secs` max 86400, default 600 |
| Real-frame budget (item 3) | ceil(ρ·λ·W) | RD S6 `reach_cells` | yes (design) |
| Mean gap (p5:1005) | 0.2 / 0.5 / 1.0 / 4 s | RD a.2: 0.2 / 0.5 / 1 / 4 s; seat 42 ms | yes (design) |
| Cellular cover (p5:997) | ~8 GB a month each way at 8 links | RD: not stated (350 B/s × 8 × 30 d × 1.154 wire ≈ 8.4 GB) | consistent; not a code value |
| Shaped-link bound (p5:1028) | 8 | RD c.9 bound 8; seat outside | yes (design) |
| Referrals (p5:1032, 1185) | up to 3; "three at a time" | RD S19 ≤ 3 entries (≤ 96 KiB, 2 s build, 8 candidates: edge's own) | yes (design) |
| Asked-link idle TTL (p5:1023) | 10 min after the last real frame, operator-set | RD S10 600 s × (1 + 0.1·u) spread up to +10 %, never early | yes; the spread is edge's own |
| Large file (p5:1021) | > 64 KiB by the whole file | RD `MAX_SHAPED_MESSAGE` 64 KiB + 64 (per message, not per file); frame.rs:23 `MAX_STATEMENT_LEN` 1 MiB | partial: per-message cap, not per file; there is no shaping, so rows up to 1 MiB cross every link today |
| Mailbox retention (p5:1201) | "the hour scale" | mailbox.rs:137 `max_hold_ms` 3 600 000; frame.rs:73 `MAX_SEALED_TTL_S` 3600 | yes |
| Mailbox hops | not stated | frame.rs:75 `MAX_SEALED_HOPS` 2 | edge's own |
| Sealed envelope size | "of bounded size" (p5:1177, consent set) | frame.rs:71 `MAX_SEALED_LEN` 16 KiB | the text gives no number |
| Mailbox rates | per-sender, per-link, node-wide (p5:1203) | per-link 20 / 60 s (mailbox.rs:118-121, 134-135); totals 16 MiB, 32 per recipient, 256 KiB per recipient, 8192 recipients | no per-sender, no node-wide rate |
| record_id (5.4.1) | 32 B tag; HMAC-SHA3-256; HKDF L=32 | absent in edge | n/a (verify) |
| symbol_index (5.4.2) | u16 big-endian; nonce 24 B | absent | absent |
| destination (5.4.6 p5:1145) | 16 B; length prefix u32_be | absent day one; lifted MLS secret only | absent |
| X-Wing enc (5.4.4 p5:1081) | 1120 B | rooms/keys.rs:22 (`encapsulation (1120)`), uses `XWING_CIPHERTEXT_LEN` | yes (grants) |
| Archive window (5.4.3 p5:1060) | default `rotate-forward`, 30 days | lifted rooms/mls/archive_mode.rs (not day one) | not checked further |
| Slot report rate | not stated | RD c.3 at most every 60 s | edge's own |
| Inbound-dial count window | not stated ("live") | RD e.6 proposes one hour | open |


### Slice F4

| Constant | Text value (section) | Rebuild value | Match |
|---|---|---|---|
| onion packet length | 15,296 B at every hop (5.4.6 i3) | 47: absent. Parked `packet.rs:95` 15_296 | n/a 47; parked yes |
| header slots × slot size | 6 × 1184 (5.4.6 i3) | parked `SLOTS = 6`, `SLOT == 1184` (`:75-94`) | parked yes |
| slot KEM ciphertext / sealed block / block | 1120 / 64 / 48 B | parked `SLOT = KEM_CT + BLOCK` | parked yes (by the assert) |
| body | 8192 B; L 32, R 8160; len u16 after 16 zero bytes | parked | parked yes |
| route hops / targeted | 3 / 6 | parked `SLOTS` 6 upper bound | parked yes |
| relay delay clamp | 60 s (5.4.6 i3) | parked `MAX_HOLD_DELAY` 1 min (`relay.rs:140`) | parked yes |
| period | floor(unix/3600), low 32 bits | parked `onion_period_mismatch` | not checked further |
| HKDF L | /hdr 32, /stream 32, /lioness 128 | parked labels present | lengths not checked |
| header stream | SHAKE256[0..7104] | parked | not checked |
| slot commit | SHA3-256[0..16] | parked | yes (by layout) |
| layer floor | 3 dealt per layer, 3 answering (5.4.6 i4; C144) | parked tokens present | n/a 47 |
| "set is small" | below 10 per layer the client says so (i4) | — | client |
| guards | two from contacts (i4) | — | n/a |
| rendezvous key rotation | each hour (i6) | — | n/a |
| rendezvous mailbox retention | "hour-scale"; C150 7,200 s; room seat fallback "within two hours" | 47 sealed-envelope mailbox `max_hold_ms` 3,600,000 (s47/mail `mailbox.rs:137`) | different mailbox; if one mailbox serves both, 3,600 ≠ 7,200 |
| end-to-end cover | ~1/3 of a home's shaped share (i8) | — | n/a |
| `onion.mix_mean_delay_ms` | 0..60000, default 2000 | — | n/a |
| `onion.cap_factor` | ≥1, default 2 | — | n/a |
| `shaping.rho` | 1..100 hundredths, default 50 | RETURN_DESIGN:1290 `rho_milli` 500; wire 1..=1000 milli (:1175) | value yes; not plane-read |
| `shaping.window_secs` | 1..86400, default 600 | RETURN_DESIGN:1291 `window_s` 600, **3600 for PhoneCellular**; wire 1..=86_400 | default yes; PhoneCellular 3600 is above the owner_default and must be checked against 5.4.3 |
| `antientropy.round_secs` | 1..86400, default 60 | no round; `readvertise_ms` 30,000 (`replicate.rs:154`) | no |
| `antientropy.page_limit` | 1..10000, default 500 | `feed_page_limit` 64 (`replicate.rs:140`) | no (lower, so never expands) |
| `load.ceiling` | 1..4096, default 64 | none | no |
| `redundancy.*` | default 64 holders, no consumer | none | n/a |
| shaped link bound | 8 (C076, 5.4.3) | RETURN_DESIGN:1081 S9 8; layer reserve 0 in 47.0, 4 in 47.1 | yes |
| shaped frame | 1,400 B "one constant for the fleet" (C073) | negotiated `cell_bytes` 96..=1400 (RETURN_DESIGN:1172) | differs (5.4.3 fork) |
| shaped file max | 64 KiB (C078) | `MAX_SHAPED_MESSAGE` 64 KiB + 64 B header (RETURN_DESIGN:1195) | yes (message bound) |
| STH cadence (1.13.3.1) | T = 2 s default | not checked (5.3.3.8 fork) | — |
| census k floor | 10 (C154) | none | n/a |
| census counts | at most 8 nodes per owner (6.1.9) | none | n/a |
| composite signature / key | 3373 B / 1984 B (6.1.3) | no CC 6.1 object built | n/a |
| WW Merkle | SHA-256, odd-node duplication, empty sentinel `WW-v1-empty` | none | n/a |
| trust chain | ≤ 5 hops, aggregate-weight cap 0.5 × root (6.1.8 N2) | none in edge | n/a |
| noise floor ε | 0.05 default (6.1.2) | none | n/a |
| replication reliability | 1−(1−q)^h (informative) | — | — |


### Slice F5

| Text value (section) | Rebuild value | Match |
|---|---|---|
| Device-join pending: "a fixed number" (CC 3.2 (c)) | `DEFAULT_MAX_PENDING = 32` (request.rs:49) | yes (text gives no number) |
| One pending per sender key (CC 3.2 (c)) | none. Key rate 3 per 60 s window (request.rs:43,47) | NO |
| Per-sender-key rate, per-link rate (CC 3.2 (a), no numbers) | 3 and 6 per 60 s (request.rs:43-47) | text gives none |
| Challenge exactly 32 random bytes (CC 3.2 (a)) | payload ≤ 8 KiB, not checked (frame.rs:27) | not enforced by edge |
| Sender timeout (text: none) | 30 s ask timeout; 30 s pending TTL (request.rs:51,55) | n/a (plan 3.1 says 30 s) |
| Payload cap 1 MiB of payload encoding; untrusted buffer ceiling ≥ 1 MiB (CC 2.6.1.6) | statement ≤ 1 MiB (frame.rs:23); link message ≤ 2 MiB (link.rs:14) | NO (edge bounds the statement, not the payload) |
| Clock skew ±5 min (CC 2.6.7) | not applied in edge | n/a (store) |
| W = 72 h, `asserted_at_stale` (CC 2.6.7) | not in edge | n/a (store) |
| X-Wing public key 1216 = 1184 + 32 (CC 3.3.6.2; p2:1183) | `[u8; 1216]` (store_port.rs `NodeRoute.transit_xwing_pubkey`; keys.rs:101-108) | yes |
| X-Wing encapsulation 1120 (p2:1492) | `XWING_CIPHERTEXT_LEN`, "encapsulation (1120)" (keys.rs:22,41) | yes |
| `transport_destination` exactly five members (CC 3.3.6.2) | `NodeRoute` has x25519 32, ed25519 32, dest 16, app_name, aspects (store_port.rs) | yes |
| NAME_HASH_LEN 10, DEST_HASH_LEN 16 (CC 3.3.6.3) | dest hash `[u8;16]`. No name-hash code in edge | yes (16) / n/a (10) |
| `dial_hints` ≤ 8, each body ≤ 255 (p2:1114) | not consumed | n/a (missing) |
| Code payload ≤ 1024; ≤ 4 nodes (V4) (CC 2.6.8) | not in edge | n/a |
| `archive_mode` rotate-forward window 30 days (p3:959) | no time window. Count bounds 8/name, 256 names, 8 protected (keys.rs:49-54) | NO |
| Session-claim lease ≤ 86 400 s (CC 3.1.3.1) | not edge's | n/a |
| Custody report live 72 h (CC 3.1.3.3) | not edge's | n/a |
| Membership proposal `expires_at` ≤ 30 days (p3:337) | not edge's | n/a |
| Sealed invitation and answer carry whole rows (p3:295) | sealed envelope ≤ 16 KiB, ttl ≤ 3600 s, hops ≤ 2, 64 recipients per list (s47/mail frame.rs:69-77) | RISK: an answer is about 20 KB or more by estimate |
| CRSP carries two approval rows (plan 3.1) | ≤ 8 KiB (frame.rs:27) | RISK: about 15 KB or more by estimate |
| Hello (text: key record and route row) | ≤ 32 statements, ≤ 256 KiB (frame.rs:35-38) | size fine; contents differ (F5-14) |
| Handshake vectors 3/1/2/38; seal sequences 25 (p2:1508) | 3/1/2/38; 25 (json headers) | yes |
| `mesh_config` antientropy.page_limit default 500, round 60 s (`mesh_config_keys.tsv`) | `feed_page_limit: 64` fixed (replicate.rs:140); no mesh_config read | below the default, so it lets no more flow; but the key is not consumed |
| `act:ack` ≤ 256 acts (p3:209) | not edge's | n/a |


### Slice F6

| Constant (home) | Text value | Rebuild value (where) | Match |
|---|---|---|---|
| `shaped_frame_bytes` (5.4.3) | 1,400 B before the seal, or the channel MDU where smaller | `SHAPED_CELL_BYTES` 1,400 (RETURN_DESIGN Group 2 c.9); no code | match (design) |
| `shaped_link_bound` (5.4.3) | 8 per node, seat links outside | "bound 8" (RETURN c.9); no code | match (design) |
| `asked_shaped_link_idle_secs` (5.4.3) | 600 s | "asked TTL 600 s, +0-10 % spread" (RETURN c.9) | match (design; check the spread is allowed) |
| `shaped_file_max_bytes` (5.4.3) | 65,536 B | `MAX_SHAPED_MESSAGE` 64 KiB + 64 (RETURN c.9) | close; the +64 is framing, confirm |
| `shaping.rho` owner default (mesh_config) | 50 hundredths | ρ 500‰ (RETURN c.9) | match (design), but no consumer reads the key (F6-20) |
| `shaping.window_secs` owner default | 600 s | W 600 s (3,600 s cellular) (RETURN c.9) | DIFFERS for cellular: 3,600 > 600 lets more through ("higher" = more flow). The registry says a value stands only where it lets no more flow than the owner default |
| `phone_relay_default` (5.4.6) | relays while charging on unmetered, else no capacity | mailbox `hold: false` for every class (s47/mail `mailbox.rs:132`) | no |
| `onion_layer_floor` (5.4.6) | 3 relays per layer | none (47.1) | NOT DAY ONE |
| `rendezvous_mailbox_retention_secs` (5.4.6) | 7,200 s | 3,600 s (`mailbox.rs:137`; `frame.rs:73`) | no |
| `av_binding_max_bytes` (5.3.3.5) | 8,192 B whole | 8,190 (`call/wire.rs:62`) | no (2 bytes short; layout differs) |
| `av_binding_parts_max` / `_in_flight` | 64 / 4 | none, binding sent whole (`wire.rs:58-62`) | no |
| `sth_cadence_chunks`/`_secs` (5.3.3.8) | K=64 or T=2 s | not on callwire/tree (grep) | not found (stream log owner: store/server) |
| `envelope_cap_bytes` (8.11.5) | 1,048,576 B | edge frames: hello 256 KiB, key record 16 KiB (`frame.rs:25,38`), sealed 16 KiB, call message 8 KiB | store's cap; N/A to edge |
| `clock_skew_tolerance_secs` (2.6.7) | 300 s | none in `src/mesh` | store/verify; N/A |
| `antientropy.round_secs` owner default | 60 s | `readvertise_ms` 30,000 (`replicate.rs:154`), not a config read | no (and no consumer) |
| `antientropy.page_limit` owner default | 500 | `feed_page_limit` 64 (`replicate.rs:140`) | no (lower, so less flow; allowed as a local choice, but no consumer) |
| `load.ceiling` owner default | 64 | none | not found |
| `onion.mix_mean_delay_ms` | 2,000 ms | none (47.1) | NOT DAY ONE |
| `halt_fuse_secs` (4.2.1.1) | 86,400 s, from receipt, monotonic | none in edge | store/agent; N/A |
| severance window (4.2.1) | 72 h | none | governance; N/A |
| purge dwell W (4.5.3) | 72 h after the tombstone | none | store; N/A |
| WIRE_VOCABULARY caps | `MAX_BODY_BYTES` 8 MiB, depth 32 | frame bounds above | superseded |
| Device-join (3.2) | "a fixed number" pending, one per key | 32 pending (`request.rs:49`), 3 per key and 6 per link per 60 s (`:43-47`), 30 s ask timeout (`:55`) | ceiling: text gives no number. One-per-key: no (F6-41) |
| 8.3.3 streaming | `MAX_CHUNKS_PER_EPOCH` 2^24 | not found on callwire | not found |


---

## 4. Tokens and labels check, by slice

### Slice F1

| Token or label | Section | Rebuild |
|---|---|---|
| `x25519_mlkem768_aes256_gcm_hkdf_sha256` | 5.1, 3.3.2 | ABSENT. The rebuild spells `xwing_hpke_aes256_gcm_hkdf_sha256` (`rooms/keys.rs:48`), a different construction |
| `x25519-mlkem768-aes256-gcm-hkdf-sha256` (alias, must be rejected) | 5.1 | absent (the rejection is the store's) |
| `hpke_rfc9180_base_x25519_aes_gcm` (v1) | 5.1 | absent (correctly unused) |
| `KEY_GRANT_V1_INFO` = `cewp-key-grant/v1` | 5.1 | ABSENT in edge. The HPKE `info` is supplied by the caller (`keys.rs:23,501`) |
| `ciris-stream-nonce/v1` | 5.1, 5.3.3.1 | not found on any branch (F2 to confirm in the call seal) |
| `ciris-edge/scope-privacy/symbol/v1` | 5.1, 5.4.2 | not found |
| `ciris-stream-dek/v1` (exporter label and info) | 5.1 | lifted MLS only: s47/rooms `src/rooms/mls/group.rs:125`. Ruled replacement `CEG-stream-dek/1` at `keys.rs:59` (SUPERSEDED BY RULING; known answer owed) |
| `CEG-chat-body/1` (ruling suite) / `CEG-chat-key/1` (info label) | 5.1a | `keys.rs:58` `CEG-chat-key/1` as the HKDF info. `CEG-chat-body/1` appears only in the KAT (`keys.rs:1257`). Known answer owed |
| `av_binding_publisher_not_member` | 5.1, 5.3.3.5 | design only (CALLS_DESIGN 441, 574, 620). Not in code |
| `leaf_vouch_presentation_invalid`, `leaf_vouch_absent`, `_ended`, `_other_room`, `_other_leaf`, `_not_by_member` | 5.1 | absent: SUPERSEDED (no MLS) |
| `hard_case:recipient_excluded:{scope_key_id}` | 5.2 | absent |
| `write_author_has_no_wrap_target` | 5.2 | absent |
| `subject_outside_audience` | 5.2 | absent (store) |
| `MessageType::ContentFetch` / `ContentBody` / `ContentMiss` | 5.3.2 | absent (retired, FEATURE_LEDGER row 282) |
| `hard_case:consent_revocation_promotion_overdue` | 5.3.2.2 | absent (store) |
| `CLOCK_SKEW_VIOLATION`, `ENVELOPE_TOO_LARGE` / `envelope_too_large` | 5.3.6.1 | absent. Edge answers an oversized held statement with `Miss` and counts `mesh_serve_too_large` (`replicate.rs`). It carries no store refusal name |
| `delivery_ack:{stream_id}` prefix, accountable `profile` | 5.3.3.11 | absent (NOT DAY ONE) |
| `stream:head` | 5.3.3.12 | absent |
| `trust_root_head_unreceipted`, `trust_root_head_stale`, `RECEIPT_QUORUM_NOT_MET` | 5.3.4, 5.3.6.1 | absent (Verify, host) |
| `serve_transit_pair_rotation_before_rebind` | 5.3.4 | absent (store) |
| `hard_case:lineage_fork_attempt`, `hard_case:lineage_equivocation` | 5.3.1 | absent (store) |
| unprotected-header label 394 (Receipt), 396 (consistency proof) | 5.3.1, 5.3.1.1 | edge never parses. Header variants are carried (`replicate.rs:887-899`) |
| `own_route_pinned_missing`, `mesh_node_own_route_missing` (rebuild names) | (rebuild) | `node.rs:19-24,359-368`. No text token, by design |


### Slice F2

| Text token / label | Section | Rebuild |
|---|---|---|
| `ciris-stream-nonce/v1` | 5.3.3.1 | present in VFY stream_seal.rs:7; edge calls it (CD C.4); no edge code |
| `cewp-key-grant/v1` (KEY_GRANT_V1_INFO pattern) | 5.3.3.1 | absent; grants use HPKE with the caller's info (`rk` 21-23) |
| `CIRIS-AV-OUTER-V1` | 5.3.3.7 | VFY av_chunk.rs:43; design only |
| `ciris-edge:call-stream:v3` | 5.3.3.5 | **spelled differently in the design: `ciris-edge:call-stream:v2`** (CD C.4, CI A.3); VFY has v3 (stream_seal.rs:137) |
| `ciris-edge:av-stream-key:v2` | 5.3.3.5 | design (CD C.4); VFY stream_binding.rs:39 |
| `ciris-edge:av-chunk-sig:v2` | 5.3.3.5 | design (CD C.4); no code |
| `CSKB` ‖ 0x01 parts | 5.3.3.5 | retired (CD C.3); still classified in `s47/callwire:src/wire_bytes.rs` 388, 596 (leftover) |
| stream hello (CHLO) | 5.3.3.5 | retired (CD C.3); `CHLO` still in `wire_bytes.rs` 157. The mesh Hello is renamed `CMHL` (`frame` 44-47) |
| codec ids 0x01, 0x04, 0xFF | 5.3.3.3 | present (`types` 74-91) |
| codec 0x05 presence | 5.3.3.3 | absent |
| codec 0x02 / 0x03 reserved; 0x80–0xFE experimental | 5.3.3.3 | refused as unknown |
| `BLINKING_DOT` / `UNCAPPED` | 5.3.3.6 | `BASE_ONLY` (renamed) / `UNCAPPED` (`types` 151) |
| `ChunkTooLarge` | 5.3.3.5 | spelled differently: `call_chunk_too_long` (`wire` token), design `FrameTooLarge` |
| `av_binding_part_malformed` | 5.3.3.5 | moot (parts retired); absent |
| `av_binding_malformed`, `_other_room`, `_publisher_not_member`, `_stream_not_derived`, `_signature_unverified`, `_stale_epoch` | 5.3.3.5 | absent in code; kept by design (CD C.4, "`av_binding_publisher_not_member` stays") |
| `av_call_binding_refused`, `av_call_frame_unbound`, `av_call_frame_forged` | 5.3.3.5 | present: `s47/callwire:src/observability.rs` 952-961 |
| `av_chunk_unbound`, `av_chunk_trailer_missing`, `av_chunk_trailer_invalid` | 5.3.3.5 | absent in code; design (CD C.6) |
| `stream_head_*` (8 tokens), `stream_accountable_pool_below_quorum` | 5.3.3.8 | absent (ambiguous owner); VFY has `stream_head_interval_below_floor` |
| `ciris:file-stream:v1` | 5.3.3.8 | absent (files) |
| suite `transit_xwing_hkdf_sha256` | 5.3.3.10 | upstream, used (vectors) |
| `ciris-transit/v2`, `/identity`, `/initiator-to-responder`, `/responder-to-initiator`, `/confirm`, `"responder"`, `"initiator"`, `"promote"` | 5.3.3.10 | upstream `ciris_crypto::transit` (`hs` delegates); vectors pass |
| `CTKX` 0x02 start/continuation; `CTKC` | 5.3.3.10 | upstream (`FRAMING_MAGIC`, `peer` 124); tests assert `CTKC` |
| `CIRIS-E1-LINK-SEAL-V2` | 5.3.3.10 | upstream; in `seal/transit_seal_frame_v2_v1.json` 20 |
| `seal_stale_phase`, `seal_unknown_phase`, `seal_phase_before_promotion`, `seal_open_failed`, `seal_v1_refused` | 5.3.3.10 | spelled `link_seal_stale_phase`, `link_seal_unknown_phase`, `link_seal_phase_before_promotion`, `link_seal_open_failed`, `link_seal_v1_refused` (`seal` `token`) |
| `wrap_algorithm: v2` | 5.3.3.2/.4 | `xwing_hpke_aes256_gcm_hkdf_sha256` (`rk` 48) |
| (edge-only, unsealed) | — | `CLNK` v0x01 link-open (`peer` 136-140) and `ciris-edge/mesh-link/v1` link-id label (`peer` 148): no text basis |
| (edge-only) | — | `ciris-edge/mesh-request/v1` (`frame` 61), CREQ proof label: device-join fork |
| leftovers | — | `s47/rooms:src/rooms/mls/group.rs` 125 `ciris-stream-dek/v1` and 3889 `ciris-realtime-av-epoch-dek-seed-v1` (lifted MLS, not used day one). The ruled label is `CEG-stream-dek/1` (`rk` 59): it matches CM 5.1a |


### Slice F3

| Text item | Where | Rebuild | State |
|---|---|---|---|
| `ciris-scope-record-v1` (exporter) | 5.4.1 p5:889 | only through `ciris_crypto::scope_privacy::RECORD_EXPORTER_LABEL` in lifted rooms/mls/group.rs:2136-2147 | not day one |
| `ciris-edge/scope-privacy/record-id/v1` | 5.4.1 p5:893 | absent in edge (verify) | absent |
| `ciris-edge/scope-privacy/symbol/v1` | 5.4.1 p5:898, 5.4.2 p5:965 | absent | absent |
| `ciris-scope-destination-v1` | 5.4.6 p5:1139 | via `DESTINATION_EXPORTER_LABEL`, lifted rooms/mls/group.rs:2116-2131 | not day one |
| `ciris-edge/scope-privacy/destination/v1` | 5.4.6 p5:1141-1143 | absent | absent |
| HPKE suite_id `HPKE\x64\x7a\x00\x01\x00\x02`; kem 0x647a / kdf 0x0001 / aead 0x0002 | 5.4.4 p5:1073-1078 | `ciris_crypto::hpke` (rooms/mls/welcome_wrap.rs:19-20 names 0x647a); grants `hpke::seal_base` (rooms/keys.rs:776) | present (through verify) |
| Grant wrap name | not in this slice; PLAN 5.1a | rooms/keys.rs:47 `xwing_hpke_aes256_gcm_hkdf_sha256` | the text's name is not checked here |
| HPKE `info` of a grant | not stated by the text | rooms/keys.rs:23 "HPKE `info` is the caller's" | unpinned: text gap (section 5) |
| Welcome signature: one composite, no `algorithm` field | 5.4.4 p5:1083 | welcome_wrap.rs: ML-DSA-65 only | DIFFERS (not day one) |
| `type=cover` first sealed byte | 5.4.3 p5:1054 | RD c.3 kind 0x00 cover / 0x01 data | design only |
| `serve_seat_owner_unannounced` (refusal, refusal_tokens.tsv 5.4.6) | p5:1121 | absent from every branch | AMBIGUOUS OWNER (persist/server per RD F1) |
| `act_names_no_head` | p5:1121 | absent | owner is the rule engine |
| Served string "This file is too large to access over shaped links" | p5:1021 | absent | MISSING |
| "home elsewhere" refusal | p5:1030 | old `LINK_SHAPING_HOME_ELSEWHERE` = `link_shaping_home_elsewhere` survives in observability.rs:1540 (work/47.0) and is unused; RD uses CSHO kind 2 `refused` | design only |
| `ContentMiss` | p5:1062 | absent | MISSING / files |
| Shaping wire magics | not in the text | RD: `CSHO`, `CSHC`, `CSHR`; CLNK v2 plane byte | design only; `CLNK` v1 is in code (peer.rs:138, `LINK_OPEN_VERSION` 0x01) |
| Envelope magics | not in the text | frame.rs:62-66 (s47/mail) `CSEV`, `CSEA`, `CSER` | edge's own |
| Mailbox tokens | not in the text | mailbox.rs:46-80 `mesh_mail_*` (rate_limited, recipient_full, full, expired, refused, hops_exhausted, ...) | edge's own |
| Chat key label | PLAN 5.1a says `CEG-chat-body/1` is the suite | rooms/keys.rs:58 `CEG-chat-key/1` (HKDF info) | spelled differently from the plan; outside this slice, flagged for the 5.1a fork |
| Stream key label | PLAN 5.1a `CEG-stream-dek/1` | rooms/keys.rs:59 `CEG-stream-dek/1` | present |


### Slice F4

| Token / label (section) | Kind | Rebuild |
|---|---|---|
| `onion_xwing06_hkdf_sha3_256_aes256gcm_lioness_shake256` (5.4.6) | construction id | parked `packet.rs:59` present; 47 absent |
| `outfox-xwing-v1` (5.4.6) | format name | parked `packet.rs:61`; 47 absent |
| `"/hdr"`, `"/stream"`, `"/lioness"` (5.4.6) | HKDF info suffixes | parked `packet.rs:98-102`; 47 absent |
| `ciris-onion/v1/header-stream`, `/slot-commit`, `/replay`, `/lioness-stream`, `/lioness-hash` | domain labels | parked `packet.rs:104-112`; 47 absent |
| `CONP` (5.4.6) | magic | parked `relay.rs:50`; 47 absent (`wire_bytes.rs:169` comment only) |
| `SHPF` (5.4.6 i3, 5.4.3) | magic | 47 design **drops it** (RETURN_DESIGN:1201); `wire_bytes.rs:174` comment only |
| `kat_outfox_xwing_v1`, `kat_split_and_seed_forms_agree` | KAT names | not in 47; parked KAT seed `packet.rs:1170` under another name |
| `onion_tier_unavailable_floor`, `onion_tier_unavailable_liveness` (refusal_tokens.tsv, report) | refusal | parked `tokens.rs:8,10` exact; 47 absent |
| `seat_without_hop_key` (refusal_tokens.tsv, report) | conformance report | absent everywhere (a register or check-side token) |
| `seat_opted_out` (5.4.6 i1, CLM-onion-relay-mandatory) | conformance report | absent everywhere; **also absent from manifests/refusal_tokens.tsv** (text gap) |
| `serve_seat_owner_unannounced` (refusal_tokens.tsv, 5.4.6) | refusal | not checked (5.4.6 earlier, another fork) |
| `onion_hop_x25519_reuse`, `onion_hop_ml_kem_768_reuse` (CLM-onion-hop-key) | refusal | absent. The claim's `onion_hop_pubkeys {ml_kem_768_base64, x25519_base64}` differs from plan §3.2's single 1,216-byte `onion_hop_xwing_pubkey` (Part 3 fork) |
| `federation_addressed_not_recipient` (6.1.9) | refusal | store door's; not in edge |
| `census_return_recipient_not_seat`, `census_composite_below_k`, `census_composite_mass_total_mismatch` (6.1.9) | refusal | store's; absent |
| `aggregate_source_duplicate`, `federation_malformed_row`, `fold_source_count_exceeded` (6.1.1, 6.1.2.3) | refusal/detail | store's; absent |
| `CIRISALM-CAPv2\0\0` (6.1.6 N8) | domain separator | **absent** on s47/tree and s47/callwire |
| `AGG-META-v1\0\0\0\0\0` (6.1.2.1) | domain separator | absent (owner unsettled) |
| `CIRIS-STG-BUDGET`, `CIRIS-WANT-HAVE\0` (6.1.5.2) | domain separators | absent |
| `WW-v1-empty` (6.1.1) | sentinel | absent |
| `SubStreamCommitment` (6.1.6) | preimage | absent, and no layout in the text |
| `wholeness_witness:` (6.1.1 WW-naming) | namespace | absent |
| 47-only labels next to these: `CIRIS-edge-link-census/v1` (`link_census.rs:519`, local only); `ciris-edge/mesh-link/v1` (s47/peer `peer.rs:148`) | — | not in the text; local or link-internal |


### Slice F5

| Text token/label (section) | Assigned to | Rebuild |
|---|---|---|
| `code_node_key_mismatch`, `code_route_signer_mismatch`, `code_route_carries_no_transit_key`, `code_owner_mismatch`, `code_owner_binding_not_for_node` (CC 2.6.8) | the dialler (edge before the seal, plus host) | absent (0 hits) |
| `envelope_too_large` (CC 2.6.1.6) | every write path | absent. Edge uses `mesh_frame_*` over-limit and `mesh_serve_too_large` |
| `CLOCK_SKEW_VIOLATION`, `asserted_at_stale` (CC 2.6.7) | consumer/store | absent from edge (store's) |
| `serve_transit_pair_rotation_before_rebind`, `transport_rebind_without_holder_quorum` (p3:208) | node/store | absent from edge. Edge's pinned boot refuses with `own_route_pinned_mismatch_*` / `own_route_pinned_missing` (keys.rs:237-247; node.rs:359) |
| `x25519_mlkem768_aes256_gcm_hkdf_sha256` (CC 3.3.2) | every wrap to occurrence KEM keys | absent |
| `xwing_hpke_aes256_gcm_hkdf_sha256` (p2:1492; CDDL 162) | wrap to a room key | present, spelled the same (keys.rs:48), but used for every grant (F5-40) |
| HPKE info `CEG-room-wrap/2` (p2:1474,1492) | wrap to a room key | absent (info is the caller's, keys.rs:23) |
| HPKE info `CEG-invitation/2` (p2:1474) | invitation seal | absent from edge (host seals; F5-34) |
| `CEG-binding/2`, `CEG-binding-key/2`, `CEG-seat/2` (p2:1474-1488) | binding flows (addressee and host) | absent from edge (not edge's in the rebuild) |
| `CEG-mls-group/2`, `CEG-mls-call-group/2` (p2:1494) | MLS group ids | superseded (no MLS). The lifted MLS keeps old labels `ciris-stream-dek/v1`, `ciris-edge/scope-privacy/welcome-wrap/v1` (s47/rooms:src/rooms/mls/group.rs:125; mls/welcome_wrap.rs:36), unused on day one |
| Chat content key / stream key labels | not in Parts 2-3; ruled tonight | `CEG-chat-key/1`, `CEG-stream-dek/1` (keys.rs:58-59). `CEG-chat-body/1` appears as the first element of the AD in the KAT (keys.rs:1257). Plan 5.1a calls `CEG-chat-body/1` "the suite". Two known answers are owed to the Constitution |
| Device-join kind `0x0000_0002` (CC 3.2 (a)) | the wire | no constant. The handler is installed by kind from the host (node.rs MeshHandle::on_request). Consistent with plan 3.1 |
| Request proof label (text: none) | — | `ciris-edge/mesh-request/v1` (frame.rs:62), edge-local |
| Link id label (text: none) | — | `ciris-edge/mesh-link/v1` (peer.rs:148), edge-local |
| Frame magics (text: none in Parts 2-3) | — | CMHL (the plan's `CHLO` was taken, frame.rs:45-48), CHAV, CWNT, CROW, CMIS, CREQ, CRSP, CSEV/CSEA (mail), CCAL (callwire), CLNK (peer.rs:100-104) |
| `room_binding_*_reuse`, `onion_hop_*_reuse`, `dial_hint_malformed`, `seat_dial_hints_missing`, `seat_opted_out` (CC 3.3.6.1-.2; p2:1442) | store admission / verify | absent from edge (store's) |
| `reserved_family_unseated` "One token serves the persist and edge components" (CC 3.4.7) | both | absent from edge (edge builds no row) |
| `widening_binding_not_held` (p3:385) | cosigner node (host) | absent from edge |


### Slice F6

Method: every token in `refusal_tokens.tsv` (360 rows) was grepped as a fixed string across the src trees of all
ten branches. 19 hits, all listed below. Everything else is absent.

**Tokens the text assigns to the transport (or that a transport door would raise)**

| Token (section) | Rebuild |
|---|---|
| `seal_v1_refused`, `seal_unknown_phase`, `seal_phase_before_promotion`, `seal_open_failed`, `seal_stale_phase` (5.3.3.10) | spelled differently: `link_seal_*` (s47/peer `src/mesh/seal.rs:115-123`). The bare names appear only in the vendored KAT `seal/transit_seal_frame_v2_v1.json`. Rebuild-only extras: `link_seal_truncated`, `_version_unsupported`, `_already_promoted`, `_bad_phase`, `_replayed`, `_counter_exhausted`, `_frame_too_large`, `_plaintext_too_large` (not in the register) |
| `av_binding_part_malformed`, `av_binding_malformed`, `av_binding_other_room`, `av_binding_publisher_not_member`, `av_binding_signature_unverified`, `av_binding_stale_epoch`, `av_binding_stream_not_derived`, `av_chunk_trailer_invalid`, `av_chunk_trailer_missing`, `av_chunk_unbound` (5.3.3.5) | absent. Callwire names `call_*` codec errors and `RefuseReason` {Capacity, Loop, DepthLimit, UpstreamUnhealthy, NotMember, ClassRefused, AdmitClosed} (`call/types.rs:201-216`; `call/wire.rs:139-148`), none in the register |
| `av_call_binding_refused`, `av_call_frame_forged`, `av_call_frame_unbound` (5.3.3.5 reports) | present only as legacy constants, `src/observability.rs:952-961`, not used by `src/call` |
| `onion_tier_unavailable_floor`, `onion_tier_unavailable_liveness`, `seat_without_hop_key`, `seat_opted_out` (5.4.6) | absent (47.1) |
| `serve_seat_owner_unannounced` (5.4.6) | absent |
| `serve_transit_pair_rotation_before_rebind` (5.3.4, 3.3.6.2) | absent (the pinned seat never rotates by design, plan 3.3; counting is the store's) |
| `code_node_key_mismatch`, `code_route_signer_mismatch`, `code_route_carries_no_transit_key`, `code_owner_mismatch`, `code_owner_binding_not_for_node` (2.6.8, dialler) | absent |
| `fedcode_duplicate_node`, `fedcode_transport_is_federation_key` (2.6.8, code reader) | absent; owner ambiguous (host/client reader) |
| `write_author_has_no_wrap_target` (5.2, sealer) | absent |
| `key_grant_recipient_not_seat` (4.4.3.16) | absent |
| `leaf_vouch_*` ×6 (5.1) | absent; MLS leaf vouches are superseded by the no-MLS ruling |
| `onion_hop_ml_kem_768_reuse`, `onion_hop_x25519_reuse` (3.3.6.2) | absent (47.1) |
| `purge_tombstoned` (4.5.3) | absent (store) |
| `federation_addressed_not_recipient` (6.1.9, "receive door") | absent; owner ambiguous (receive door = store put) |
| `accord_invocation_replayed`, `iss_not_holder` (4.2.1.1) | absent (store/verify) |
| `envelope_too_large` / `ENVELOPE_TOO_LARGE` (2.6.1.6, 5.3.6.1) | absent (store write path) |
| `RATE_LIMITED` (5.3.6.1, HTTP) | superseded (HTTP retired). The substring hits are `LINK_SEAL_REFUSED_ROUTE_RATE_LIMITED` in legacy `observability.rs:1457` and a mailbox constant name |
| `NOT_FOUND` (5.3.6.1, HTTP) | superseded (hit is a legacy `observability.rs` constant) |
| `stream_head_*` ×8, `stream_accountable_pool_below_quorum` (5.3.3.8) | absent (stream log service) |
| `dial_hint_malformed`, `binding_*`, `seat_*` details (2.6.1.11) | absent (store/verify row validity) |

**Rebuild tokens with no register entry** (each is a name the text would have to adopt or the rebuild rename):
`mesh_request_rate_key`, `mesh_request_rate_link`, `mesh_request_pending_full`, `mesh_request_duplicate_id`,
`mesh_request_bad_proof`, `mesh_request_not_a_request` (s47/link `request.rs:29-39`); `no_handler`,
`mesh_node_answer_too_large` (`answer_too_large` on the wire), `mesh_node_link_dropped` (s47/peer `node.rs:71-79,769`);
`mesh_mail_*` ×9 (s47/mail `mailbox.rs:48-80`); `own_route_pinned_mismatch_*` ×6, `own_route_pinned_missing`,
`mesh_node_own_route_missing` (s47/peer `keys.rs:242-247`, `node.rs:20-24`); `mesh_dial_*`, `mesh_row_*`,
`mesh_serve_*`, `mesh_peer_unattributed_frame`, `pace_overflow`, `pace_stale`, `call_*`.

**Labels, magics, algorithm identifiers**

| Item | Text | Rebuild | Verdict |
|---|---|---|---|
| Room-grant wrap algorithm | `xwing_hpke_aes256_gcm_hkdf_sha256` (to a room key) / `x25519_mlkem768_aes256_gcm_hkdf_sha256` (to an occurrence's content-KEM keys) (P2 2.6.1.11, P4 4.4.3.16) | `xwing_hpke_aes256_gcm_hkdf_sha256` for every grant (s47/rooms `keys.rs:48`) | present; which string applies to a device grant is open (F6-16) |
| Chat content key HKDF info label | not in the text (grep `CEG-chat-key/1`, `CEG-chat-body/1`: 0 hits in constitution/ and manifests/) | `CEG-chat-key/1` (`keys.rs:58`) | absent from text. The plan 5.1a names `CEG-chat-body/1` as "the suite", while the code labels the HKDF `CEG-chat-key/1` and calls its derivations "final, from the specification's authors" (`keys.rs:12`). Plan and code disagree, and the known answer is owed (5.1a last bullet) |
| Stream key HKDF info label | `CLM-stream-dek-per-stream`: `HKDF-SHA256(MLS-Exporter("ciris-stream-dek/v1", …), info = label ‖ stream_id_utf8 ‖ epoch_be8)` | `CEG-stream-dek/1` over the room key, `cde` array [label, room, minter, epoch, stream_id] (`keys.rs:19-20,59,284-291`) | superseded by ruling; text must change; known answer owed |
| Lifted MLS A/V label | (earlier) | `ciris-realtime-av-epoch-dek-seed-v1` (s47/rooms `rooms/mls/group.rs:3889`) | lifted code, not day one |
| Device-join kind | `0x0000_0002` (3.2(a)) | carried as u32, host-installed handler (CLEAN_MESH 3.1; `node.rs:786`) | match |
| Device-join proof domain label | not stated ("signed by its node key") | `ciris-edge/mesh-request/v1` (s47/peer `frame.rs:62`) | absent from text; owed |
| Link id label | not stated | `ciris-edge/mesh-link/v1` (`peer.rs:148`) | absent from text (hop-local) |
| Hello magic | plan 5.1 `CHLO` | `CMHL`, because `CHLO` "is already the A/V stream hello" (s47/peer `frame.rs:45-47`) | plan and code differ; the text names no magic |
| Other frame magics | not in text | `CHAV CWNT CROW CMIS CREQ CRSP` (`frame.rs:49-59`), `CSEV CSEA CSER` (s47/mail `frame.rs:61-66`), `CCAL` (s47/callwire `frame.rs:61`), `RKY1` (rooms at rest), `CKM1` (lifted MLS) | hop-local, not in text |
| Room-key grant HPKE info/aad | P2 2.6.1.11 pins them for a wrap to a room key (8.3.4 row on the Welcome contrasts this) | HPKE `info` is the caller's, `aad` empty (`keys.rs:21-24`) | not verified against the pinned info string in this slice; Part 2 fork |
| `WIRE_VOCABULARY_HASH` | each ratifying repo pins it | absent | superseded |


---

Per-slice source files (each has its own order-of-checks and text-must-change sections, merged into sections 5 and 6 above): cc_obl_F1.md … cc_obl_F6.md in this directory.
