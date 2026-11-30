# Edge 47: files, blobs and the rest of the ledger (design)

Read-only design, 2026-11-29. Nothing was edited, built or committed.

Short names:
- `OLD` = `git show 138f5afa:<path>` in /home/emoore/CIRISEdge-saf.
- `NEW` = `git show s47/peer:<path>`. Other branches are named where used: `s47/budget` (pacer), `s47/rooms` (room keys, 1a8802af), `s47/adapter` (persist adapter).
- `P` = `git -C /home/emoore/CIRISPersist show 76ec0c57:<path>`.
- `CM` = /home/emoore/CIRISEdge-453/FSD/EDGE_47_CLEAN_MESH.md, `RD` = EDGE_47_RETURN_DESIGN.md, `CD` = EDGE_47_CALLS_DESIGN.md, `LG` = EDGE_47_FEATURE_LEDGER.md.
- `TLA` = /home/emoore/CIRISEdge-callmodel/docs/design/call_congestion/rules_453/.

Part 1 is mine, with the fountain swarm, receipts, group content and persist surface read by a fork and re-checked here (manifest encoding at `P src/federation/chunk_dag_cascade.rs:1597-1659`, chunk size at `OLD src/group_content/store.rs:726`, the fountain's missing callers). Part 2 was read by two forks; I re-checked their load-bearing claims (CIRISServer `compose.rs:6122` arms scope-native addressing; `federation_peers.rs:927` calls `peer_sas_words`; `invite_gate.rs:5` says it has no caller; `reticulum.rs:2327` defaults `steer_roster_relays: true`; `bridge.rs:8103-8106` says the directory cache is not wired; `edge.rs:615` defaults the probe detector off; `driver.rs:105-112` `AdmittedWake` fires only on a session's own admission).

## 0. The design in fourteen lines

1. **A `blob` plane beside the row plane, on the same attributed links**, as new reliable frames in `mesh::frame`: `CBWT` (want chunks by hash, in the context of a row), `CBPC` (one piece of one chunk), `CBMS` (miss, no reason), `CBCN` (cancel). No datagrams: bytes must arrive whole, and the datagram lane is the call's.
2. **No holdings advert.** Who holds what is the store's answer (`holders_of(row)`), fed by custody rows that replicate as ordinary rows. A second holdings channel is what the retired `FountainHoldingClaim` was.
3. **A piece is one Channel message.** Pieces are cut to the link's part size, so a piece never holds the per-link send gate (`NEW rns.rs:619-620`) longer than one packet. That is what makes "bulk never starves chat" hold on one link per peer, and it is PacerBucket's `spec` shape (bulk handed over in units of about 4 kbit) by construction.
4. **Pieces ride a new lowest pacer class, `Blob`**, after `Bulk` rows (BulkPacers `chatfirst`). Chat rows are never queued behind file bytes. Calls media sits above both.
5. **The library carries ciphertext.** At persist 76ec0c57 the store seals every chunk and the manifest, and never opens them in transfer (`I36`, `I45`). The chunk key scheme is the store's (one DEK per stream epoch since v53, #969). Whether `rooms` should seal chunks instead is a ruling owed (B.9).
6. **A puller checks every chunk itself**: SHA-256 of the received bytes equals the hash the store's typed plan lists. The store checks again on write.
7. **The server asks the store at serve time, every request**: `may_serve_blob(peer, row, blob)`. The store answers Yes only if that row cites that blob (directly or through its manifest) and the peer may receive the row. A miss never says why.
8. **Only the puller's own store ends a pull.** No frame from any peer can end one. The old code ended a pull everywhere on one holder's unauthenticated `Withdrawn` (`OLD src/blob_swarm/mod.rs:1405`, `pull.rs:1077-1088`); that word does not exist on the new wire.
9. **Storage pressure defers, never refuses** (`Defer`, both at serve and accept). A wait is a park, never a failure. There is no `FetchFailed` end.
10. **Pure cores**: `blob::pull::PullBook` (node-wide, every pull, tags, holders) and `blob::serve::ServeBook` (node-wide, every serve). Thin drivers. The receive path never awaits the store or the host.
11. **Host handle**: `Blobs::publish(ctx, declared_len, reader) -> descriptor bytes`, `Blobs::pull(row) -> Pull` (events, progress, done), `Blobs::reader(row, viewer) -> AsyncRead + AsyncSeek` with range priority, `Blobs::received_by(row)`.
12. **Rename, name protection, receipts, revocation and durability are the store's** (and the host's signature). The library's part is a completion event, the reader and the serve-time ask.
13. **The fountain swarm retires** (no production caller, wire kind already retired). Erasure coding for durability, if ever wanted, is a store retention class.
14. **Day one = plain multi-holder chunk pull** with the old scheduler's rules (path rank, EWMA, endgame, strikes by mismatch, silence in wall-clock windows). Durability and self/family holding claims return with persist's next version **with no library change**, because both reach the library only as store answers.

---

# Part 1: files and the blob plane

## A. Inventory of the old implementation

### A.1 Table

| Item | Lines | What it did (two lines) | Witnesses | Verdict |
|---|---|---|---|---|
| `src/files.rs` | 3072 | One door for files at every cohort: `publish`, `publish_stream` (from an `AsyncRead`), `rename`, `withdraw`, listing `in_room`, and `FileRow::{open, open_range, layout, chunks, custody, received_by, describe}` (:1-60, :402-1760, :2087). Composes a JSON row (`serde_json::json!`, :1149-1176) over persist's group-content store. | unit tests :2311-3072 (11 sentences); `file_publish_stream_744.rs`, `file_range_read_737.rs`, rename legs of `blob_federation_e2e.rs:5441-5960` | **MOVES TO THE STORE + HOST.** Row composition is persist's producer (persist owns every row producer) and the host's signature; listing and opening are store reads. The library keeps only the publish loop and the reader over the port (B.6). Ties cut: the JSON envelope, `Attestation`, `GroupContentStore`, `ScopeRoom`, `Signers`. |
| `src/blob_swarm/mod.rs` | 2552 | The multi-holder chunk scheduler: `SwarmConfig` (in-flight 4 per holder, EWMA α 0.3, endgame at 2, dishonest strike 1, error strike 3, 30 s per request, :83-145), `PeerState` with `record_rtt/dishonest/error/timeout/answer` (:158-282), `pick_peer` (:1762), the fetch loop (:1183-1600), `serve_result_to_chunk` (:643). | `blob_swarm_scheduler.rs` (8), `endgame_superseded_tests.rs` (2), in-file tests (:1797-2552) | **LIFT WITH CUTS.** Lift `PeerState`, its record functions and `pick_peer` (already pure) into `blob::pull`; make the tie-break deterministic (the old one iterates a `HashMap`, :1762-1790). Cut the async loop (rewritten as the pure core), the `MissReason` string matching (:1405-1430), `Edge` ties, the store gate call, `ChunkManifestLite::from_persist`. |
| `src/blob_swarm/pull.rs` | 5345 | Pull on attestation (#601): a bounded `PullSink` the bridge offers admitted rows to; `BlobPuller` runs inline pulls and pipelined sealed-DAG pulls (K = 8 lanes, 8 MiB byte budget, adopt batches of 16, :225-345), parks on keys, durability sweeps, the holder source rule (:2424-2510). | `chunk_grants_779_tests.rs` (6), `dag_gone_terminal_tests.rs` (1), `park_unfetched_tests.rs` (2), `bigfile_739.rs`, `self_dag_field_path_717.rs`, `blob_federation_e2e.rs` DAG legs | **REBUILD** as `blob::pull`. Lift the pure rules `pipeline_admits` (:1141), `adopt_batch_ready` (:1162), `adopt_batch_take` (:1180) with persist's constants replaced by port bounds. Cut `Attestation`, `BlobMeaning`, `holders_for` (the store's), `DagFetchError::Gone` (the weakness), the retry ladder (a wait parks). |
| `src/blob_swarm/chunk_waits.rs` | 392 | #887: a timed-out wait leaves a mark for one more window so a late answer is kept; the holder's half starts no second transfer of a chunk already being sent to that requester (:1-27). | `blob_swarm_scheduler.rs` `a_late_chunk_answer_is_kept_for_the_retry_887` | **REBUILD, smaller.** Pieces carry offsets and a re-want reuses its tag from the bytes already held, so a late answer is never discarded and a repeat want restarts the serve cursor instead of a second transfer (B.3 rules F4, S4). |
| `src/blob_swarm/key_wake.rs` | 414 | #779/#797: a DAG parked on a missing key (manifest wrap, chunk grant, stream epoch) is woken when the grant lands, coalesced, bounded at 256 parked pulls (:1-40). | `chunk_grants_779_tests.rs` wake legs, `park_unfetched_tests.rs` | **BY CONSTRUCTION** over the store-change watch (Part 2 RE-T1 `changes()`): a pull parked on `Waiting(kind)` re-asks on every mark change. |
| `src/blob_swarm/store_gate.rs` | 891 | #581: what may ENTER this node's store, three axes (provenance, audience, operator consent), a trichotomy of store-and-announce / store-silently / refuse, run before a byte moves (:1-45). | `blob_federation_e2e.rs` gate legs | **MOVES TO THE STORE.** It is the store's `blob_plan(row)` answer (`No` / `Defer` / `Ready`), asked before the first want. |
| `src/blob_swarm/persist_store_policy.rs` | 782 | The persist-backed facts for the gate: rosters, principal walks, the commons allowlist, fail-closed on every directory error (:1-45). | as above | **MOVES TO THE STORE** (persist's `would_hold`, `P src/federation/replication/hold.rs:544`). |
| `src/blob_swarm/persist_source.rs` | 528 | #587: the serve side over persist's gated `serve_blob_to_peer` (pressure shedding, quarantine) (:1-45). | `blob_serve_gated.rs` (2) | **MOVES TO THE STORE ADAPTER** as `may_serve_blob` + `get_blob`. Note: persist's serve door ignores the peer (`P src/engine.rs:10037`, `_requesting_peer_key_id`), so the audience half must be added (ask P1). |
| `src/blob_swarm/revocation.rs` | 875 | CC 2.3 at the bytes plane: the serve side refuses a blob whose references are all withdrawn; an admitted withdraws evicts only after re-deriving its authority against the local target, never trusting the stored column (:1-50). | `blob_federation_e2e.rs` `a_withdraws_revokes_the_bytes_on_a_holder_and_an_unauthorized_one_is_inert`, `an_authorized_withdraws_that_arrived_first_evicts_when_its_target_lands`, `a_seven_hop_withdraws_...` | **MOVES TO THE STORE** (serve refusal and eviction). The fetch-side abort on a holder's word **RETIRES** (B.8). |
| `src/blob_swarm/meaning.rs` | 1372 | #581/#586: a blob's scope is a projection of the signed row that cites it, never a caller's parameter; `BlobMeaning::project` is the only way to get a scope the gate accepts (:1-45). | `blob_federation_e2e.rs` `a_row_about_other_content_cannot_lend_these_bytes_its_scope`, `holds_bytes_says_possession_and_never_meaning` | **MOVES TO THE STORE**, as the rule inside `may_serve_blob(peer, row, blob)`: the row must cite the blob. The library never sees a scope at all. |
| `src/blob_swarm/durability.rs` | 560 | #763: self/family durability: audience, deficit, target from persist; edge's motion was rarest-first repair and re-filing `here` (:1-40). | `durability_763_tests.rs` | **MOVES TO THE STORE, held shut** (persist's next version). Returns through `owed_blobs` and `holders_of` with no library change (C.3). |
| `src/blob_swarm/scope.rs` | 1802 | #499/#718: the blob plane's scoped addressing (send on the holder's derived address; serve admitted by arrival address; the in-link discriminator) (:1-45). | `family_files_wire_736.rs`, `blob_federation_e2e.rs` `a_community_pull_stops_at_the_scope_router_on_a_legacy_node` | **Addressing: REBUILD in Part 2 HG-T6** (`ScopeRoute::carrier`). The arrival-scope serve gate **RETIRES** (the store answers). |
| `src/blob_swarm/*_tests.rs` | 3449 | In-module witnesses (#779, gone-terminal, endgame, park, durability). | — | Replaced by the sentences in D, each naming its old witness. |
| `src/messages/mod.rs` `ContentFetch/Body/Miss`, `BlobChunkFetch/Body/Miss`, `MissReason` | :1700-2000 | JSON typed messages in the signed envelope. A chunk body's `bytes: Vec<u8>` has no `serde_bytes` attribute (:1963), so a chunk crossed the wire as a JSON array of integers. `MissReason {NotHeld, Withdrawn, Revoked, PolicyDenied, DiskPressure}` (:1811) told the asker why. | covered by the suites above | **RETIRE** with the envelope. Superseded by `CBWT/CBPC/CBMS/CBCN` (B.2). The reasons are deliberately not carried. |
| `src/transport/reticulum.rs:1670-1830` holder TTL and miss downweight (CEG §10.1.2) | ~160 | A per-holder ring of misses over a 1 h window, threshold 3; claim freshness 24 h. | `tests/ceg_content_discipline.rs` only | **RECOMMEND RETIRE.** `filter_holders_with_policy` and `record_miss` have no caller outside their own file and tests (`git grep -n 'filter_holders_with_policy(\|record_miss(' 138f5afa -- src` finds only the definitions). Claim freshness is the store's (`holders_of` lists live holders); per-pull strikes are B.4. |
| fountain swarm `src/swarm/*`, `holonomic/swarm_rarity.rs`, `fountain_defaults.rs` | 5637 + 1614 | RaptorQ holdings publication and rarest-first retention; never fetched anything. | `swarm_*_e2e.rs` | **RETIRE** (A.2 item 11). |
| `src/group_content/*` | 2832 | Caller AAD, the JSON `BlobPointer`, and the persist-backed seal/open/range/describe/redescribe store. | `group_content_end_to_end.rs` (5) | **MOVES TO THE STORE** (every method is a persist door); the pointer becomes the store's opaque descriptor bytes. |
| `src/receipts.rs` | 1367 | CC 5.3.3.6 delivery receipts: producer STH on the file row, receiver signs after a full pull, ledger stops re-offers. | `delivery_receipts_738.rs` (4) | **LIFT WITH CUTS** to a completion event (B.6); producer to the store, signature to the host; re-offer suppression is by construction (a peer that holds the row answers a `Have` with nothing). |

Old witness suites and their fate (all at `OLD tests/`): `bigfile_739.rs` (2169; 256 MiB and 2 GiB pulls, resume after kill, stall watch) → D tests 14-16; `blob_federation_e2e.rs` (7900; ~40 legs) → store-adapter tests for every gate, meaning, revocation, rename and custody leg, plus D tests 1-3, 9-10; `blob_serve_gated.rs` (73) → D test 7; `blob_swarm_scheduler.rs` (819, 8) → D tests 4-6, 8, 11; `family_files_wire_736.rs` (1827) → D test 17 and Part 2 HG-T7 test 2; `file_publish_stream_744.rs` (858, 3) → D tests 18-20; `file_range_read_737.rs` (1025, 1) → D test 21; `self_dag_field_path_717.rs` (1979, 1) → D test 22; `group_content_end_to_end.rs`, `delivery_receipts_738.rs` → store-adapter tests (the producer is persist's) plus D test 23; `swarm_converger_e2e.rs`, `swarm_runtime_e2e.rs`, `multimedia_tier.rs` → retired.

### A.2 The facts the design needs

1. **Chunk size.** The producer's choice, not a CC constant: edge used `CHUNK_BYTES = 256 KiB` "for range granularity" (`OLD src/group_content/store.rs:720-726`). Persist's inline cap is 1 MiB (`P src/federation/blobs.rs:82`; `OLD files.rs:391` re-exports it as the largest chunk); above it a file is a chunk DAG (`OLD files.rs:1251-1255`, decided on the sealed length). The whole-read cap is 64 MiB (`P chunk_dag_cascade.rs:33`), the chunk count per epoch 2^24 (`P blobs.rs:229`), an adopt batch at most 64 chunks (`P blobs.rs:1107`).
2. **Manifest shape and who signs.** `ChunkManifest { v, total_size, chunks: [{seq, sha, size}], chunk_tier, stream_id }` (`P blobs.rs:150-195`; v1 clear, v2 sealed per-chunk DEK, v3 nested, v4 stream-keyed, :199-217). For sealed tiers `sha` is the SHA-256 of the chunk's ciphertext envelope and `size` the plaintext length; the manifest is itself sealed under the same DEK; the DAG's address is the SHA-256 of the sealed manifest bytes. **Nobody signs the manifest.** The signed file row cites its address (`P src/federation/replication/hold.rs:85-121`). **The manifest bytes are JCS** (`manifest.to_jcs_bytes()`, `P chunk_dag_cascade.rs:1597`, sealed at :1659): opaque to the library, but two nodes hash and open the same JCS bytes, which CM rule 1 forbids (ask P6).
3. **How a puller verified a chunk.** `sha256(bytes) == chunk_sha256` from the manifest, checked by persist on write (`OLD messages/mod.rs:1934-1945`, "verify-on-write"; `HashMismatch`, `P blobs.rs:1745-1752`); a mismatch is a dishonest strike (`OLD blob_swarm/mod.rs:1366-1380`). Reading the chunk list of a sealed manifest needs the key (`open_sealed_manifest_as`, `P engine.rs:6690`).
4. **The holder source.** `InvisibleEncrypted` (self/family) bytes are never claimed anywhere, so the holders are the author's nodes; every other tier asks persist's `list_holders` (custody claims) (`OLD pull.rs:2424-2510`). Both are store answers.
5. **Ranking and choice.** `pick_peer`: only holders at the best path rank any undemoted holder has (direct 0, roster relay 1, other 2, seat only 3: `OLD mod.rs:191-202`, `edge.rs:4309`), then untimed holders first, then lowest EWMA RTT, among holders under the in-flight cap (`OLD mod.rs:1762-1790`). Whole-blob cap 4 per holder; the DAG path used K = 8 lanes per holder because a self file often has one holder (`OLD pull.rs:922-940`).
6. **Endgame.** When pending plus in flight is at most 2, duplicate requests go to any holder with capacity; first answer wins; later ones are dropped (`OLD mod.rs:1308-1330`); #118 fixed the in-flight accounting of duplicates; #616 never sends a duplicate to a holder already asked for that chunk (:1260-1270); 45.1.1 made a wait taken by another fetch not a strike (`endgame_superseded_tests.rs`).
7. **Strikes.** Hash mismatch: 1 strike demotes (`dishonest_strike_limit = 1`). Transport error: 3 (#616). Timeout is silence, not a strike: a holder is retired after `3 × 30 s` of wall-clock silence since its oldest unanswered request, however many lanes timed out in it (#887, `OLD mod.rs:236-264`). `PolicyDenied` and `DiskPressure` demoted for the session; `Withdrawn`/`Revoked` ended the whole pull (`OLD mod.rs:1400-1430`, `pull.rs:1077-1088`).
8. **Range read.** `FileRow::open_range(offset, len)` over persist's `read_blob_range_as`, refused by name above the 64 MiB whole-read cap; `FileRow::chunks` walks a sealed DAG one manifest chunk at a time so a file of any size streams in bounded memory (`OLD files.rs:1573-1690`). Both read the local store; the pull is separate.
9. **Publish from a stream.** `publish_stream` takes a declared length; at or below the inline cap it reads exactly that many bytes and probes one more (`read_declared`, `OLD files.rs:1259-1305`); above it persist's `seal_chunked_stream` reads 256 KiB at a time. A reader that yields another count is `DeclaredLengthMismatch` and nothing is published; partly written chunks are evicted (`OLD group_content/persist_store.rs:943-985`). A file nobody can open is refused before the row is authored (`OLD files.rs:858-866`).
10. **The name.** `{name?, format, codec?}` is sealed under the bytes' own DEK with the blob's address as AAD (`seal_descriptor_for_blob`, `P engine.rs:8531`); it opens only after the citing row's AAD authenticates the blob (`open_descriptor_for_blob`, `P engine.rs:8565`, #923). A rename is a `redescribe` plus a `supersedes` row over the same bytes (`OLD files.rs:517-660`); custody does not move (`blob_federation_e2e.rs:5921`). At the plaintext tier the name rides in clear (`:5658`).
11. **The erasure swarm.** RaptorQ under feature `codec-fountain`, N = 20, K = 6, H = 30 (`OLD holonomic/fountain_defaults.rs:116-159`); every minute a JCS-signed `FountainHoldingClaim` listing symbol ids; observers evicted common symbols above `H × (1 + grace)` (`OLD swarm/runtime.rs:11-30`). It was retention policy, not transfer: "a future cut wires the blob_swarm fetch path off this" never landed (`OLD swarm/mod.rs:21-23`). **No production caller:** `FountainSwarmRuntime::start` and `Edge::install_swarm_runtime` (`OLD edge.rs:2761`) are called only from tests; the wire kind is `skip_deserializing` and listed in `RETIRED_WIRE_KINDS` (`OLD messages/mod.rs:236-262`); nothing in `blob_swarm/` or `files.rs` encodes symbols.
12. **The per-chunk key.** Edge never touched chunk keys: persist minted them and handed edge key-grant emissions to send as rows (`P chunk_dag_cascade.rs:105-200`). Since v53 (#969) self/family streams use one DEK per `(stream_id, epoch)` with the STREAM nonce; per-chunk keys remain only on legacy streams and one DAG never mixes them (`P chunk_dag_cascade.rs:340-400`). The puller only waited for the grants (`key_wake.rs`).
13. **Receipts.** CC 5.3.3.6 `delivery_receipt:{stream_id}`, signed by the receiving node once per (stream, epoch, receiver) after a full pull, over `domain ‖ subscriber ‖ stream ‖ epoch ‖ chunk_root ‖ K` (`P src/federation/stream_receipt.rs:147-169`), checked by the author's store against a published tree-head root (`P stream_receipt.rs:1-10`). Production-wired: `OLD pull.rs:2672, 3036`; `bridge.rs:2982, 16202`.
14. **Where the old bytes went.** A ~1 MB chunk body as one JSON envelope, a reverse-path Resource cut at `REVERSE_PATH_MAX_TRANSFER` = 45 s (`OLD reticulum.rs:985`), classed bulk and kept off shaped links (`OLD transport/link_shaping.rs:495-500, 4484-4491`). The whole-blob path assembled the whole blob in a `HashMap` before storing (`OLD mod.rs:1288-1290`); only the DAG path was pipelined.

---

## B. The new shape

### B.1 Placement and the decision: reliable frames, cut to the link's part

```
src/blob/
  mod.rs      Blobs (host handle), BlobEvent, errors               (driver-facing API)
  pull.rs     PullBook: every pull on the node, tags, holders       (pure core)
  serve.rs    ServeBook: every serve on the node                    (pure core)
  driver.rs   one task: runs both books against the port, the hub and the pacer
  reader.rs   BlobReader (AsyncRead + AsyncSeek over read_plain)    (driver)
src/mesh/frame.rs   + CBWT, CBPC, CBMS, CBCN                         (codec)
src/mesh/pace.rs    + Class::Blob, + a sent ticket                   (s47/budget)
src/store_port.rs   + the blob verbs (B.5)
```

`blob` is a client of `mesh`, like `call`. `mesh::frame` gains four frame kinds but never parses a chunk.

**Reliable Channel, not datagrams.** A chunk must arrive whole and verified; the datagram lane is unreliable, unordered, owned by calls (`CD` B.3 R1-R5) and limited to one MTU per unit. A reliable stream on datagrams would rebuild Channel's window and acknowledgements inside edge. No.

**Why pieces, and why one Channel message each.** The link layer sends one message at a time per link, holding a `send_gate` across every fragment (`NEW rns.rs:619-620`; `RD` F4 keeps it). A 256 KiB chunk sent as one message would hold the gate for ~8 s at 256 kbit/s and ~4 min at the 8 kbit/s floor, with every chat row and `Frame::Call` control frame on that link behind it. So the unit of transmission is a **piece** that fits one Channel message: the gate is held for one packet. The unit of request and verification stays the store's chunk.

Arithmetic at MTU 500: link MDU 431 (`CD` B.1), Channel payload 431 − 6 = 425 (`CHANNEL_ENVELOPE_HEADER_SIZE = 6`, leviculum `constants.rs:474`), sealed frame ≤ 425, frame ≤ 425 − 26 = 399, piece header 19, so **380 B of chunk per piece** (3.0 kbit, inside PacerBucket's 4 kbit bulk unit). At MTU 1400 (a direct link): link MDU 1327, piece 1276 B. A 256 KiB chunk is ~690 pieces on a relayed link. The old CFRG path cut the same bytes into the same number of link packets, so pieces add a 19-byte header per packet and remove the old JSON integer-array encoding (about 3.6 bytes per byte, A.1 `messages` row).

`piece_max(link) = max(256, part_size(link) − SEAL_OVERHEAD − PIECE_HEADER_LEN)`, read when a serve starts. Pieces are addressed by offset, so a change of part size mid-chunk (a path move) needs nothing: later pieces use the new size, and a piece already cut larger is fragmented by `rns.rs` as any message is.

### B.2 Frames (`mesh::frame` additions, all integers big-endian, after `magic[4] || version[1]`)

```rust
/// Magic of a blob `Want` frame.
pub const BLOB_WANT_MAGIC: [u8; 4] = *b"CBWT";
/// Magic of a blob piece frame.
pub const BLOB_PIECE_MAGIC: [u8; 4] = *b"CBPC";
/// Magic of a blob `Miss` frame.
pub const BLOB_MISS_MAGIC: [u8; 4] = *b"CBMS";
/// Magic of a blob `Cancel` frame.
pub const BLOB_CANCEL_MAGIC: [u8; 4] = *b"CBCN";
/// Most entries in one blob `Want`, `Miss` or `Cancel`.
pub const MAX_BLOB_ENTRIES: usize = 32;
/// Longest stored blob (one chunk, a manifest, or an inline blob): the store's
/// 1 MiB inline cap plus its envelope overhead, rounded up.
pub const MAX_BLOB_LEN: u32 = (1 << 20) + 4096;
/// Longest piece of a blob in one frame.
pub const MAX_PIECE_LEN: usize = 16 * 1024;
/// Bytes of a piece frame before its bytes: magic 4, version 1, tag 4, offset 4, total 4, len 2.
pub const PIECE_HEADER_LEN: usize = 19;
```

| Frame | Layout after the header | Rules |
|---|---|---|
| `CBWT` want | `row_id[32] ‖ n u16 (1..=32) ‖ n × (tag u32 ‖ blob_id[32] ‖ offset u32)` | "Send me these blobs, which this row names, from `offset`." `blob_id` is the SHA-256 of the stored bytes (a chunk, the manifest, an inline blob). `tag` is the asker's, unique among its live wants on this link. No id or tag repeats in one frame. `offset < MAX_BLOB_LEN`. |
| `CBPC` piece | `tag u32 ‖ offset u32 ‖ total u32 ‖ len u16 ‖ bytes[len]` | One piece of the blob the live want `tag` asked for. `1 ≤ len ≤ MAX_PIECE_LEN`, `offset + len ≤ total ≤ MAX_BLOB_LEN`. Pieces of one tag arrive in offset order (one link, Channel is ordered). |
| `CBMS` miss | `retry_after_ms u32 ‖ n u16 (1..=32) ‖ n × tag u32` | "Not available from me now." **No reason**, as `CMIS` (`NEW frame.rs:139-147`): not held, not yours, withdrawn, quarantined, under pressure and busy all look the same. The hint is the server's one configured value, never varied by cause, so the hint does not leak holding either. |
| `CBCN` cancel | `n u16 (1..=32) ‖ n × tag u32` | "Stop sending these." Endgame losers, a cancelled pull, a pull that ended. |

Decoder rules as the file's: allocation-bounded, no trailing bytes, `RepeatedId` for a repeated tag or blob id, `EmptyField` for `n = 0` or `len = 0`, `OverLimit` on any bound. `Frame` gains `BlobWant { row_id, wants: Vec<BlobWantEntry> }`, `BlobPiece { tag, offset, total, bytes: Arc<[u8]> }`, `BlobMiss { tags, retry_after_ms }`, `BlobCancel { tags }`; `ALL_MAGICS` grows to 11 (12 with `CCAL`, 15 with the mailbox frames on `s47/mail`; none collide: checked against `CMHL CHAV CWNT CROW CMIS CREQ CRSP CCAL CSEV CSEA CSER CLNK CFRG CNAK`).

**No holdings advert frame.** Holders are the store's `holders_of(row)`, fed by custody rows that replicate through the row plane under the store's audience answer. A frame saying "I hold X" would be a second, unaudited holdings channel (the retired `FountainHoldingClaim`), and it would tell an outsider what a node holds.

**Where frames may ride.** Blob frames are accepted only on an attributed link (as `Have`/`Want`/`Row`, `NEW peer.rs` rule 3): on an unattributed link they are counted `mesh_peer_unattributed_frame` and dropped. They never ride a shaped link (`RD` S1): the hub refuses them there (`mesh_blob_on_shaped_link`) and the puller treats a holder whose only link is shaped as unreachable for bytes until a bulk-plane link exists (`RD` Group 2 T12, open e.1/e.2). They may ride a scoped link (Part 2 HG H-R7: a scoped link carries the blob plane only).

### B.3 The pacer: a `Blob` class and a sent ticket (`mesh::pace`, `s47/budget`)

- `Class` gains `Blob`, the lowest: strict order Control, Audio, Video, Bulk, **Blob**. Rows (Bulk) are never queued behind pieces, which is BulkPacers `chatfirst` (`TLA BulkPacers.tla:22-24`) applied to the new split.
- Blob draws on the same floor as Bulk after Bulk is empty. To keep rows from starving pieces under a constant row load, the take runs at most 3 Bulk units in a row while Blob waits, then one Blob unit (the S13 3:1 run bound, `RD` M row S13).
- `Queued` gains `ticket: Option<u64>`; `PacerTask` reports `Sent { ticket }` on a bounded channel to whoever offered it. The serve core keeps at most `pieces_queued_per_link = 8` and `pieces_queued_node = 32` pieces in the pacer (half of `BULK_QUEUE = 64`), refilling on `Sent`. So the pacer's drop-oldest overflow (`s47/budget src/mesh/pace.rs:36-38`) never fires on pieces in steady state; if it does (or a piece goes stale), the asker sees a gap and re-wants from the offset (F4).
- `CBWT`, `CBMS`, `CBCN` ride `Class::Control` (small; each unblocks someone; bounded by the want window).

### B.4 The pull core: `blob::pull::PullBook`

One per node. Pure: `now_ms` passed in, no I/O, every table bounded, randomness from a seeded `StdRng`.

```rust
pub struct PullConfig {
    pub max_pulls: usize,              // 4: pulls fetching at once, node-wide
    pub max_parked: usize,             // 4096: pulls parked on a wait (row ids only)
    pub chunks_in_flight: usize,       // 8: K, wants out per pull (OLD pull.rs:327)
    pub bytes_in_flight: u64,          // 8 MiB per pull, wanted + assembling + adopting (OLD pull.rs:332)
    pub per_holder: u32,               // 8: wants out per holder per pull (one holder is common)
    pub per_link_wants: usize,         // 32: live tags per link, all pulls together
    pub endgame_threshold: usize,      // 2
    pub dishonest_strike_limit: u32,   // 1
    pub miss_limit: u32,               // 3 distinct blobs missed -> holder demoted for this pull
    pub piece_silence_ms: u64,         // 10_000: no piece on a live tag this long -> re-want once
    pub silence_windows: u32,          // 3: holder retired after 3 windows of silence (#887 shape)
    pub ewma_alpha: f64,               // 0.3
    pub adopt_batch: usize,            // 16 (OLD pull.rs:299), clamped to the store's bound
    pub max_holders: usize,            // 64 per pull
    pub plan_page: u32,                // 1024 chunk entries per page; at most 2 pages held per pull
    pub park_backoff_max_ms: u64,      // 300_000: the longest a parked pull waits without a mark change
}

pub enum PullIn<'a> {
    Start { row: RowId, room: Option<RoomRef>, origin: Origin /* Host | Owed */ },
    Plan { row: RowId, step: PlanStep },
    Chunks { row: RowId, from_seq: u32, entries: Vec<ChunkEntry> },
    Holders { row: RowId, answer: Holders },
    Has { row: RowId, held: Vec<(BlobId, bool)> },             // after a restart: skip what is held
    Link { peer: PeerRef, up: Option<LinkFacts> },            // None = down; facts = path kind, piece_max, shaped
    Piece { from: PeerRef, tag: u32, offset: u32, total: u32, bytes: &'a [u8] },
    Miss { from: PeerRef, tags: &'a [u32], retry_after_ms: u32 },
    Adopted { batch: u32, outcomes: Vec<AdoptOutcome> },
    Prioritize { row: RowId, seqs: core::ops::Range<u32> },   // the reader wants these first
    StoreChanged,                                            // the port's change mark moved
    Tick,
    Cancel { row: RowId },
}

pub enum PullOut {
    AskPlan(RowId), AskChunks { row: RowId, from_seq: u32, limit: u32 }, AskHolders(RowId),
    AskHas { row: RowId, ids: Vec<BlobId> },
    WantLink { peer: PeerRef, room: Option<RoomRef> },         // the hub chooses identity or scoped carrier
    Send { to: PeerRef, frame: Frame },                        // CBWT / CBCN, Class::Control
    Adopt { batch: u32, row: RowId, items: Vec<AdoptItem> },   // AdoptItem { id, bytes: Arc<[u8]>, from: PeerRef }
    Event { row: RowId, ev: PullEvent },
    WakeAt(u64),
    Count(&'static str),
}

impl PullBook {
    pub fn new(cfg: PullConfig, seed: u64) -> Self;
    pub fn handle(&mut self, now_ms: u64, input: PullIn<'_>, out: &mut Vec<PullOut>);
    pub fn poll_timeout(&self) -> Option<u64>;
}
```

The life of one pull:

1. **Plan.** `AskPlan(row)`. `Ready(head)` → `AskChunks` page by page. `Fetch(ids)` → fetch those blobs first (the manifest, or nested manifest nodes of a v3 DAG), adopt them, ask again. `Waiting(kind)` → park on the mark (a key or grant not yet held: the old `DagAwaitingKey`). `Defer` → park with the store's hint (pressure on accept). `No(name)` → the pull ends `Refused(name)`: **the only refusal**.
2. **Holders.** `AskHolders(row)`. `Peers` → a per-pull holder table, each with the lifted `PeerState` (EWMA, in flight, strikes, `silent_since`, path rank from `LinkFacts`). An empty list or `Waiting` parks (`NoHolder`), woken by the mark (a new custody row) or the park backoff. A holder with no link gets `WantLink` and is not counted silent until its link is up.
3. **Want.** Admission is `pipeline_admits(in_flight, K, bytes, stored, budget)` (lifted). Pick: best path rank among undemoted holders with capacity, then untimed, then lowest EWMA, ties broken by the seeded RNG (lifted `pick_peer`, deterministic). Chunks are taken in seq order except that `Prioritize` moves a range to the front. Each want gets a fresh tag from the link's tag space; one `CBWT` carries up to 32.
4. **Pieces.** For the tag's chunk: `total` must equal the plan's `stored_len`, else a dishonest strike. `offset == got` appends; `offset > got` is a gap (a piece shed here or in the pacer) → re-want the same tag from `got`; `offset < got` is a duplicate → dropped and counted. The piece receive path is a memory append; it never asks the store.
5. **Verify.** At `got == total`: SHA-256 of the bytes against the entry's id. Equal → into the adopt queue. Different → dishonest strike (demoted at 1), the chunk goes back to pending for another holder.
6. **Adopt.** `adopt_batch_ready` / `adopt_batch_take` (lifted): one `Adopt` batch out at a time per pull. While adopting, the bytes still count against `bytes_in_flight`, so a slow store slows wanting (back-pressure) instead of blocking receive. Outcomes: `Admitted`/`AlreadyHeld` free the bytes; `Mismatch` (the store's own hash check) strikes the sender; `Held{waiting_on}` keeps the chunk counted as done and parks the pull's completion on the mark (a grant not yet held: #779 `a_dag_is_not_stored_until_every_chunk_opens_here`, now the store's); `Defer` requeues after the hint; `Refused{retryable: true}` requeues with backoff; `Refused{retryable: false}` ends the pull `Refused(name)`, because that is the store's own answer.
7. **Silence and misses.** A live tag with no piece for `piece_silence_ms` is re-wanted once from `got` (same tag); a holder with no answer to any live tag for `silence_windows × piece_silence_ms` since its oldest unanswered want is retired for this pull (`record_timeout`, lifted). A `CBMS` frees the tags; the chunk is not asked of that holder again this pull; after `miss_limit` distinct blobs missed the holder is demoted for the pull. **A miss never ends a pull.**
8. **Endgame.** When pending plus in flight ≤ 2 and an undemoted holder that has not been asked for that chunk has capacity, a duplicate want goes to it (#616's rule kept). The first chunk to verify wins; the other tag gets `CBCN`. The accounting is per tag, so #118's bug class has nothing to miscount.
9. **Complete.** Every chunk adopted, nothing held → `Event(Complete { root })`. The host then asks the store's receipt producer and signs (B.6).
10. **Store changes.** On `StoreChanged` every parked pull re-asks its parking question once (plan, holders, or the held adopt), debounced to one ask per pull per mark. Between marks a parked pull asks nothing (Part 2 RE-T1's idle property). The park backoff is a ceiling for a store whose mark is a polling fallback.

Bounds: pulls 4 + parked 4096; per pull: chunk entries held ≤ 2 pages (2048), holders ≤ 64, wants ≤ K = 8, bytes ≤ 8 MiB; per link: live tags ≤ 32; tags are u32 per link and wrap (a wrapped tag is never live: 32 live, 2^32 space).

### B.5 Store-port verbs (`src/store_port.rs`)

Every verb follows the port's five rules (`NEW store_port.rs:1-30`). `PortError::Unavailable` is waited out by the driver with the existing bounded backoff and re-asked; it is never read as an answer, and no verb has a default yes.

```rust
/// The address of stored bytes: SHA-256 of exactly the bytes the store keeps and
/// serves (a sealed chunk's envelope, a sealed manifest, an inline blob).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BlobId(pub [u8; 32]);

/// One chunk of a file, as the store read it from the manifest it opened.
pub struct ChunkEntry { pub seq: u32, pub id: BlobId, pub stored_len: u32, pub plain_len: u32 }

/// What a row's bytes are, once the store can say.
pub struct PlanHead { pub root: BlobId, pub chunks: u32, pub plain_len: u64, pub stored_len: u64 }

/// The store's answer to "should this node fetch this row's bytes, and what are they".
pub enum PlanStep {
    /// The plan is known. An inline blob is one chunk whose id is `root`.
    Ready(PlanHead),
    /// Fetch these blobs first (the manifest, or nested manifest nodes), then ask again.
    Fetch(Vec<BlobId>),          // at most 64
    /// A key, a grant or a row is not held yet. Not a refusal.
    Waiting(WaitKind),
    /// Not now (storage pressure on accept). Not a refusal.
    Defer { retry_after_ms: u32 },
    /// The store will not take these bytes: not a file, withdrawn, revoked, not party to it,
    /// operator consent refused, over a cap. Final. The ONLY answer that ends a pull.
    No(RefusalName),
}

pub enum Holders { Peers(Vec<PeerRef>) /* live holders, at most 64, this node excluded */, Waiting(WaitKind) }

/// The store's answer to "may `peer` have blob `id`, in the context of `row`".
pub enum MayServe {
    /// Yes: `row` cites `id` (directly or through its manifest), `peer` may receive `row`,
    /// and the bytes are held and servable now.
    Yes { stored_len: u32 },
    /// No, final for this ask.
    No(RefusalName),
    /// Cannot say yet.
    Waiting(WaitKind),
    /// Not now: storage pressure, quarantine under review. Never a No.
    Defer { retry_after_ms: u32 },
}

pub struct AdoptItem { pub id: BlobId, pub bytes: Arc<[u8]>, pub from: PeerRef }
pub enum AdoptOutcome {
    Admitted, AlreadyHeld,
    /// Kept; waits for something not held (a grant). Not a refusal.
    Held { waiting_on: WaitKind },
    Defer { retry_after_ms: u32 },
    /// The bytes do not hash to `id`. The sender is struck.
    Mismatch,
    Refused { name: RefusalName, retryable: bool },
}

pub enum ReadAnswer { Bytes(Vec<u8>), Absent { seqs: core::ops::Range<u32> }, Waiting(WaitKind), No(RefusalName) }
pub struct BlobWriter(pub u64);
pub enum WriteOutcome { Ok, Defer { retry_after_ms: u32 }, Refused(RefusalName) }
pub struct Published { pub descriptor: Arc<[u8]>, pub root: BlobId, pub plain_len: u64 }

#[async_trait]
pub trait StorePort {
    // ... existing verbs ...
    async fn blob_plan(&self, row: &RowId) -> Result<PlanStep, PortError>;
    async fn plan_chunks(&self, row: &RowId, from_seq: u32, limit: u32) -> Result<Vec<ChunkEntry>, PortError>;
    async fn holders_of(&self, row: &RowId) -> Result<Holders, PortError>;
    async fn has_blobs(&self, ids: &[BlobId]) -> Result<Vec<bool>, PortError>;            // at most 1024
    async fn may_serve_blob(&self, peer: &PeerRef, row: &RowId, id: &BlobId) -> Result<MayServe, PortError>;
    async fn get_blob(&self, id: &BlobId) -> Result<Option<Arc<[u8]>>, PortError>;       // bytes as stored, byte for byte
    async fn adopt_blobs(&self, row: &RowId, items: &[AdoptItem]) -> Result<Vec<AdoptOutcome>, PortError>; // ≤ 16, answers in order
    /// Rows whose bytes this node should hold and does not, after `after` in row-id order.
    async fn owed_blobs(&self, after: Option<RowId>, limit: usize) -> Result<Vec<RowId>, PortError>;
    async fn read_plain(&self, row: &RowId, viewer: &PeerRef, offset: u64, len: u32) -> Result<ReadAnswer, PortError>;
    async fn begin_blob(&self, ctx: &[u8], declared_len: u64) -> Result<Result<BlobWriter, RefusalName>, PortError>;
    async fn write_part(&self, w: BlobWriter, seq: u32, plaintext: &[u8]) -> Result<WriteOutcome, PortError>;
    async fn finish_blob(&self, w: BlobWriter) -> Result<Result<Published, RefusalName>, PortError>;
    async fn abort_blob(&self, w: BlobWriter) -> Result<(), PortError>;                 // evicts what was written
    async fn received_by(&self, row: &RowId) -> Result<Vec<PeerRef>, PortError>;       // receipts the store holds
}
```

Notes:
- `ctx` in `begin_blob` is the host's bytes for the store (scope, author, name, format), never read by the library and never sent between nodes. The descriptor that comes back is the store's encoding of what the row needs (manifest address, sizes, stream id, the sealed name); the host hands it to the store's file-row producer and signs.
- The mem adapter implements every verb over a `BTreeMap<BlobId, Arc<[u8]>>`, a row → (plan, cited ids, audience) table, and test hooks to answer `Waiting`, `Defer` and `No` on demand.
- **Persist adapter mapping** (76ec0c57; the v62 adapter changes behind the same signatures): `blob_plan` = `would_hold` (`P hold.rs:544`; `NotPartyTo` in a fold is `Waiting`, `DiskPressureProxyRefused{accept}` is `Defer`) + `open_sealed_manifest_as` (`P engine.rs:6690`); `holders_of` = persist's source rule (author's nodes for `InvisibleEncrypted`, `list_holders` otherwise); `may_serve_blob` = (row cites id) ∧ `may_receive(peer, row)` (`P replication_audience.rs:1033`) ∧ `check_serve_disposition` (`P engine.rs:10157`), with `DiskPressureProxyRefused{serve}` and `QuarantineWithheld` mapped to `Defer` (persist documents the first as "PERMANENT", but the pressure tier is transient by its own words at `P hold.rs:530-537`); `get_blob` = `get_blob`; `adopt_blobs` = `adopt_sealed_chunks` / `adopt_sealed_blob` (`P engine.rs:7241, 6439`) with the `BlobProvenance` resolved by the store from `row`; `read_plain` = `read_blob_range_as` (`P engine.rs:8613`); `begin/write/finish` = `put_blob_chunk_scoped` + `seal_stream_scoped` or `put_blob_scoped` (`P engine.rs:8664, 8845, 7398`).
- **Persist asks** (filed by task B-T0): **P1** a peer-aware serve door `may_serve_blob(peer, row, sha)` (the serve doors ignore the peer today, and there is no public "rows citing this blob" read); **P2** pressure answers as deferrals, not "permanent"; **P3** the owed-bytes set (`owed_blobs`); **P4** `holders_of(row)` with the source rule; **P5** the manifest as typed values (`plan_chunks`), never parsed by the library; **P6** a deterministic-CBOR manifest in v62 (the JCS manifest breaks CM rule 1 the moment two nodes hash and open it); **P7** a file-row producer (`file:` is reserved with no gate, `P admission.rs:26773`, CIRISPersist#962); **P8** the change watch (Part 2 RE-T1).

### B.6 The host handle (`blob::Blobs`)

```rust
impl Blobs {
    /// Read `declared_len` bytes from `reader`, one store chunk at a time, into the store.
    /// Holds at most one chunk (256 KiB, the store's segment) in memory. A reader that yields
    /// another count is DeclaredLengthMismatch and everything written is aborted. A `Defer`
    /// from the store waits and retries (bounded by `publish_defer_ms`, default 120 s), then
    /// fails `Busy`; it is never reported as refused.
    pub async fn publish<R: AsyncRead + Unpin + Send>(&self, ctx: Vec<u8>, declared_len: u64, reader: R)
        -> Result<Published, PublishError>;
    /// Start (or join) the pull of this row's bytes. Idempotent per row.
    pub fn pull(&self, row: RowId, room: Option<RoomRef>) -> Result<Pull, PullError>;      // Busy when max_parked is full
    /// Read the row's plaintext with seek. Reads go to the store (`read_plain`); an `Absent`
    /// range starts or joins the pull and moves those chunks to the front, then waits on progress.
    pub fn reader(&self, row: RowId, viewer: PeerRef) -> BlobReader;                      // AsyncRead + AsyncSeek
    /// Which nodes have receipted this file: the store's read.
    pub async fn received_by(&self, row: &RowId) -> Result<Vec<PeerRef>, PortError>;
}
impl Pull {
    pub fn events(&mut self) -> mpsc::Receiver<PullEvent>;      // taken once, bounded 64, oldest Progress dropped first
    pub fn progress(&self) -> watch::Receiver<Progress>;        // Progress { chunks_held, chunks, bytes_held, plain_len }
    pub async fn done(self) -> PullEnd;                         // Complete { root } | Refused(RefusalName) | Cancelled
    pub fn cancel(self);
}
pub enum PullEvent { Planned { chunks: u32, plain_len: u64 }, Parked(ParkCause), Resumed, Complete { root: BlobId }, Ended(RefusalName) }
pub enum ParkCause { Waiting(WaitKind), NoHolder, Deferred { retry_after_ms: u32 } }
pub enum PublishError { DeclaredLengthMismatch { declared: u64, read: u64 }, Reader(std::io::Error), Refused(RefusalName), Busy, Store(PortError) }
```

- **Automatic pulls** come from the store, not from the library deciding: the driver scans `owed_blobs` on each mark change (and once at start) and starts a pull for each row it is not already pulling, up to `max_pulls`, the rest parked. A member pulls what the store says it should hold; a seat whose store holds for the cohort (`hold_breadth`, `P engine.rs` ~6388) pulls everything; a host that wants on-demand only answers nothing owed. This replaces the bridge's `PullSink::offer` on admission (`OLD pull.rs:90-160`).
- **Receipts.** On `Complete` the host calls the store's receipt producer and signs (the receiving node signs, A.2 item 13). The library builds no receipt and keeps no ledger: a peer that already holds a row answers its `Have` with nothing, so there is nothing to suppress.
- **Rename.** The store's `redescribe` and a `supersedes` row the host signs. The bytes plane is untouched: the same root, the same chunks, no pull.
- **Small files** (CM 5.1a) stay sealed content rows under `rooms::seal`; nothing here is involved.

### B.7 The server core: `blob::serve::ServeBook`

```rust
pub struct ServeConfig {
    pub per_link_serving: usize,      // 4 chunks served at once per link
    pub node_serving_bytes: u64,      // 32 MiB of chunk bytes held for serving, node-wide
    pub asks_in_flight: usize,        // 16 may_serve_blob asks out, node-wide
    pub queued_wants: usize,          // 256 wants waiting for an ask slot, node-wide
    pub pieces_queued_per_link: usize,// 8 pieces in the pacer per link
    pub pieces_queued_node: usize,    // 32 pieces in the pacer node-wide
    pub miss_retry_ms: u32,           // 2_000, the one hint every CBMS carries
}
pub enum ServeIn<'a> {
    Want { from: PeerRef, link: LinkHandle, row: RowId, wants: &'a [BlobWantEntry] },
    Cancel { link: LinkHandle, tags: &'a [u32] },
    Answer { ask: u32, may: MayServe },
    Read { read: u32, bytes: Option<Arc<[u8]>> },
    Sent { ticket: u64 },
    Link { link: LinkHandle, up: Option<LinkFacts> },
    Tick,
}
pub enum ServeOut {
    AskMayServe { ask: u32, peer: PeerRef, row: RowId, id: BlobId },
    Read { read: u32, id: BlobId },
    Offer { link: LinkHandle, ticket: u64, frame: Frame /* CBPC */ },   // Class::Blob
    Send { link: LinkHandle, frame: Frame /* CBMS */ },                 // Class::Control
    Count(&'static str),
}
```

Rules:
- **S1. Ask every time.** Every `(link, tag)` want is asked `may_serve_blob(peer, row, id)` before a byte is read (`Replication.tla` `NoRowSentOutsideItsAudience`, the blob form). An answer covers that one want; a withdrawal that lands mid-chunk takes effect at the next want. Nothing is cached in the library.
- **S2. Everything but `Yes` is one `CBMS`** with the configured hint: `No`, `Waiting`, `Defer`, not found by `get_blob`, `stored_len` over `MAX_BLOB_LEN`, `offset ≥ stored_len`, queue full (`blob_serve_overflow`). No reason on the wire, no varied hint.
- **S3. Bounded, never awaited on the receive path.** A `Want` that finds no queue slot is missed at once. Asks and reads run in the driver's bounded task set; pieces are cut lazily from the held bytes as tickets come back.
- **S4. One transfer per tag.** A repeat `CBWT` for a live `(link, tag)` replaces its offset (the asker's resume after a gap or silence); it never starts a second transfer (#887's holder half). A `CBWT` for the same blob under a new tag on the same link is served as asked: the pull core never does that, so it only costs a misbehaving asker its own bandwidth inside its link's cap.
- **S5. Cancel and link down** drop the serving slot and release its bytes; pieces already handed to the pacer go out (at most 8).

### B.8 Revocation at the bytes plane: the rule

- **Serving stops by the store's answer.** A withdrawn, purged or revoked row makes `may_serve_blob` answer `No`, so its bytes are missed to everyone at the next want (S1). Eviction, with authority re-derived against the local target at the moment of acting, is the store's (the old `revocation.rs` constraint moves whole: a stored `withdraws` is never trusted as permission).
- **A pull ends only on its own store's `No`** (`blob_plan` or a final `adopt` refusal). The puller's store admits the `withdraws` row through the row plane like any row, re-derives its authority, and only then answers `No`; the next mark change delivers that to the parked or running pull.
- **No frame from any peer can end a pull.** A `CBMS` carries no reason, so there is no word to forge. A holder that misses everything is demoted for that pull and the pull parks on `NoHolder` if every holder is gone: a wait, never a refusal.
- This removes the old weakness: one holder's unauthenticated `Withdrawn` (`OLD mod.rs:1405-1407`, `pull.rs:1077-1088`, made terminal on purpose by `dag_gone_terminal_tests.rs:1-16`) ended the pull everywhere, so any holder (or anything that could inject a miss) could stop a member from ever receiving a file it was entitled to.

### B.9 Where the `rooms` seal sits

- **On the store's current surface the library carries ciphertext only.** `put_blob_chunk_scoped` and `seal_stream_scoped` take plaintext and seal (`P engine.rs:8664, 8845`); the transfer path never decrypts (I36, `P chunk_dag_cascade.rs:17`); adopt stores the envelope verbatim (I45). The chunk key is the store's: one DEK per `(stream, epoch)` since v53, per chunk on legacy streams (A.2 item 12), granted by rows the store produces. `rooms::seal` (`s47/rooms src/rooms/keys.rs:547`) has no chunk position binding and is not used for files above the row size.
- **The tension, stated for a ruling.** The ruling gives room cryptography to the library and blob storage to the store; persist still seals blobs under its own DEKs and grants. Two answers: (a) the store seals (today; the library is unchanged, and members need persist's stream grants beside the room key); (b) `rooms` derives a file key `HKDF(room epoch key, cde["CEG-file-chunk/1", room, author, kid, file id])` with the STREAM nonce over (file id, seq, last), the store keeps opaque ciphertext, and the manifest becomes a library-sealed blob the library itself decodes (it is not a row, so CM rule 2 allows it). (b) needs a known answer from the Constitution and changes persist's chunk doors. **Recommendation: (a) for 47.0**, because it is what exists and the blob plane does not change between them (it carries bytes and asks the store either way); the ruling is owed before persist v62 freezes its chunk doors.

---

## C. Day one versus later

### C.1 The smallest file transfer that is still the one the owner means
A member publishes a multi-gigabyte file from a reader holding one chunk at a time; every other member that the store says should hold it pulls it from every holder the store lists at once, verified chunk by chunk, resuming after a link drop or a restart, readable by range before it finishes; a withdrawn file stops being served at the next want; nobody else can stop a pull; chat on the same links is never queued behind the bytes.

### C.2 Recommended cut and order (47.0)
1. **B-T0** the persist asks P1-P8 and the (a)/(b) ruling (B.9), filed first: the adapter half waits on them, nothing else does.
2. **B-T1** frames, **B-T2** port verbs and the mem store, **B-T3** pacer `Blob` class and ticket, **M-B** the spec: at once.
3. **B-T4** the serve core and **B-T5** the pull core, in parallel, on the mem store.
4. **B-T6** the driver and the hub arm, after `RD` H-T9 (the hub) and B-T3.
5. **B-T7** the host handle (publish, pull, reader).
6. **B-T8** the persist adapter verbs, as persist answers.
7. **B-T9** witnesses: mem-net first, then one rns loopback, then the 2 GiB bench leg in the mesh harness (Part 2 TL-T2).

Plain multi-holder chunk pull is day one; there is no single-holder first step, because the scheduler is lifted, not invented, and a self file with one holder is the same code at `holders = 1`.

### C.3 After the tag, and what returns when persist reopens durability
- **Durability for self and family files and their holding claims** (held shut in persist's next version, no clock lapse). When persist reopens them: the store lists lost or lapsing copies in `owed_blobs` (rarest first is the store's order), lists audience devices with a live `here` in `holders_of`, and files `here` on adopt. **The library changes nothing**: it pulls what is owed from whom it is told. Witnesses that return then: `durability_763_tests.rs` sentences and the repair leg of `self_dag_field_path_717.rs`, as mem-store tests with the store hooks answering as persist will.
- **Scoped carriers** for bytes (Part 2 HG-T6): the blob plane already asks the hub for a link with the room; the carrier choice slots in behind `WantLink`.
- **A bulk-plane link** if shaping is ruled on device links (`RD` e.1/e.2, Group 2 T12): until then a holder reachable only over a shaped link is not used for bytes.
- **(b) rooms-sealed chunks** if ruled (B.9).
- **A pull resumes across a restart from adopted chunks** on day one (`has_blobs` skips them); keeping a half-received chunk across a restart is not built (at most `bytes_in_flight` re-fetched).
- **The fountain swarm does not return.** Retired (A.2 item 11): no production caller; holding is a custody row; retention is the store's.

---

## D. Build split (Part 1)

Each task names its inputs (old files and lines), outputs, tests as sentences (with the old witness each replaces), the model, and dependencies. Builds go through the scheduler, one heavy job at a time, filtered tests only.

**B-T0. Asks.** File P1-P8 with persist and the B.9 ruling with the owner and the Constitution. Output: issue links in the plan. Depends on nothing.

**B-T1. Frames** (`src/mesh/frame.rs`).
- Inputs: `NEW frame.rs` (style, `put_ids`, `put_blob16`, decoder), B.2.
- Output: four `Frame` variants, magics, bounds, encode and decode, known-answer bytes for each.
- Tests: "each blob frame decodes to what was encoded, for every bound at its limit and one past it"; "a piece whose offset plus length passes its total is refused on decode"; "a want that repeats a tag or a blob id is refused"; "a miss carries no reason byte and its layout is exactly retry, count, tags" (replaces the `MissReason` round trips in `OLD mod.rs:2260-2440`); "a sealed piece cut at `piece_max` fits one Channel message at MTU 500 and at 1400" (new, the arithmetic of B.1); proptest round trip over all eleven frames.
- Model: none (codec).
- Depends on: nothing; merge before B-T4/B-T5 lock their frame use.

**B-T2. Port verbs and the mem store** (`src/store_port.rs`, `src/store_port/mem.rs`).
- Inputs: `NEW store_port.rs`, B.5.
- Output: the types and verbs of B.5; mem implementation; hooks to answer `Waiting`, `Defer`, `No`, `Mismatch` per call; a citation table so `may_serve_blob` is `Yes` only when the row cites the id.
- Tests: "the mem store says No to a blob a row does not cite, even when the peer may have that row" (replaces `a_row_about_other_content_cannot_lend_these_bytes_its_scope`); "`get_blob` returns the adopted bytes byte for byte" (RowCarrier `BytesUnchanged`); "an adopt of bytes that do not hash to their id is `Mismatch` and nothing is kept"; "an unavailable store is an error, never an answer".
- Model: `RowCarrier.tla` BytesUnchanged (blob form).
- Depends on: `s47/adapter` merge order for the trait file.

**B-T3. Pacer class and ticket** (`src/mesh/pace.rs`, `src/mesh/budget.rs` on `s47/budget`).
- Inputs: `s47/budget pace.rs:1-57, 110-300`; `TLA BulkPacers.tla` (`chatfirst`), `PacerBucket.tla` (`spec`).
- Output: `Class::Blob`, the 3:1 run rule, `Queued.ticket`, `PacerTask` `Sent` channel.
- Tests: "a chat row offered behind 64 queued pieces leaves before any of them"; "under a constant row load pieces still leave at one in four bulk units"; "every ticketed unit reports Sent exactly once, or is dropped and reported dropped"; the existing `AudioNotStarvedByLower` and `VideoNotStarvedByBulk` tests still pass with pieces queued.
- Model: BulkPacers `chatfirst` (`ChatWithin`); PacerBucket `spec`. **NO MODEL** for the 3:1 rule: property `BlobNotStarvedByRows`; wrong variant `strict` (pieces only when Bulk is empty).
- Depends on: the egress-budget task in flight (`CD` E); coordinate, do not fork the file.

**B-T4. Serve core** (`src/blob/serve.rs`).
- Inputs: `OLD edge.rs:7306-7600` (the old responder, for its cases), `OLD blob_swarm/chunk_waits.rs` (holder half), B.7.
- Output: `ServeBook`, `ServeConfig`, `ServeIn`, `ServeOut`.
- Tests: "a want is asked of the store before a byte is read, and again for the next want of the same blob" (replaces `the_scope_gate_stays_fail_closed_by_default`); "No, Waiting, Defer, absent and over-size each produce the same miss bytes" (replaces `an_absent_blob_is_a_miss_not_a_refusal`); "a repeat want of a live tag restarts at its offset and never sends the chunk twice" (replaces the holder half of `a_late_chunk_answer_is_kept_for_the_retry_887`); "a full ask queue misses at once and the link stays up"; "cancel and link down release every byte held for that link"; "pieces in the pacer never exceed 8 per link or 32 per node".
- Model: **NO MODEL** (M-B): `NoChunkServedOutsideItsRowAudience`; wrong variant `askonce` (asked once per blob and cached).
- Depends on: B-T1, B-T2.

**B-T5. Pull core** (`src/blob/pull.rs`).
- Inputs: `OLD blob_swarm/mod.rs:83-282` (config, `PeerState`, lift), `:1762-1790` (`pick_peer`, lift), `:1183-1600` (the loop, for its cases), `OLD pull.rs:1141-1200` (pipeline and batch rules, lift), `:873-1140` (`SwarmFetch`, for its cases), B.4.
- Output: `PullBook` and its types.
- Tests (each replaces the named old witness): "three holders and five chunks complete with every chunk asked once outside endgame" (`happy_path_three_holders_five_chunks`); "no holders parks the pull and a new holder wakes it" (`no_holders_returns_typed_error`, now a park); "a holder whose chunk does not hash is demoted and the chunk lands from another" (`dishonest_peer_demoted_chunk_retried`); "a holder that misses every chunk never ends the pull; the pull parks when it is the only holder" (replaces `withdrawn_chunk_miss_aborts_fetch` and `a_gone_manifest_or_chunk_ends_the_dag_pull_with_no_retry`, inverted on purpose); "the pull ends only when its own store answers No" (new); "a plan the store refuses moves no byte" (`invalid_manifest_rejected_early`, `a_dag_manifest_over_the_caps_or_off_its_pointer_is_refused_before_a_chunk_moves`); "a single holder silent for under three windows on every tag is kept and the pull completes" (`a_single_holder_that_stalls_past_the_timeout_on_every_lane_is_kept_887`); "a piece gap is re-wanted from the bytes held and nothing is fetched twice" (`a_late_chunk_answer_is_kept_for_the_retry_887`, asker half); "in endgame the second holder is asked for the last chunk, the first to verify wins and the other is cancelled" (`a_chunk_with_two_holders_is_asked_once_and_lands`); "a store that holds the adopt waiting on a grant parks the completion and the grant's mark change completes it" (`a_dag_parked_past_its_ladder_is_woken_by_its_grants_779`, `a_dag_parked_on_its_manifest_past_its_ladder_is_woken_779`); "bytes wanted, assembling and adopting never exceed the budget, and a slow adopt slows wanting"; "Prioritize moves a range to the front"; "two runs with the same seed and inputs emit the same actions"; "a parked pull asks the store nothing between mark changes".
- Model: **NO MODEL** (M-B): `OnlyOwnStoreEndsPull` (wrong variant `holdergone`: the old abort on a holder's word); `PullProgressesWhileAnyHonestHolderAnswers` (wrong variant `timerstrike`: every timeout a strike, the pre-#887 code); `WaitNeverRefusal` (Replication.tla `NoRefusalBookedForAWait`, blob form; wrong variant `ladder`: a bounded retry ladder that gives up).
- Depends on: B-T1, B-T2.

**B-T6. Driver and hub arm** (`src/blob/driver.rs`, the node hub).
- Inputs: `NEW driver.rs:1-60` (driver discipline), `RD` H-T9 (hub), `CD` C.8 `CallLinks` (the port shape to reuse), Part 2 HG-T6 (`ScopeRoute::carrier`).
- Output: one blob task per node running both books: executes store actions in a bounded task set (16), feeds answers back, takes blob frames from the hub's per-peer demux by `try_send` into one node-wide inbound channel (capacity 1024; full = drop and count `mesh_blob_in_shed`, never close the link: the asker heals the gap), sends `CBWT/CBMS/CBCN` as Control and pieces through the pacer as Blob, turns `Sent` tickets into `ServeIn::Sent`, subscribes to the change mark.
- Tests: "a flood of pieces never closes the link and never delays a row frame's delivery to replication"; "a store that answers slowly never blocks piece receive" (Receive.tla `LoopNeverBlocks` shape); "blob frames on an unattributed link are dropped and counted"; "blob frames are refused on a shaped link".
- Model: Receive.tla `LoopNeverBlocks` (blob form); wrong variant `awaitstore` (receive awaits adopt).
- Depends on: B-T3, B-T4, B-T5, `RD` H-T9, Part 2 RE-T1 (the mark).

**B-T7. Host handle** (`src/blob/mod.rs`, `src/blob/reader.rs`).
- Inputs: `OLD files.rs:842-1080, 1259-1305` (publish from a stream, declared length), `:1573-2040` (range, chunks), B.6.
- Output: `Blobs`, `Pull`, `BlobReader`, the error and event types; the `owed_blobs` scan.
- Tests: "a 2 GiB file publishes from a reader while the library holds at most one chunk" (`a_2_gib_self_file_publishes_from_a_reader_holding_a_few_chunks`, memory measured at the port); "a reader that yields fewer or more bytes than declared publishes nothing by name and leaves nothing stored" (`a_reader_that_does_not_yield_its_declared_length_publishes_nothing_by_name`); "a file under the inline cap and one over it both come back as one descriptor" (`publish_and_publish_stream_produce_the_same_row_and_read_the_same`, the library half); "a range read of a file not yet pulled moves its chunks to the front and returns exactly the bytes asked" (`a_100_mib_self_file_streams_on_the_owners_other_device_by_chunk_and_by_range`); "a row the store lists as owed is pulled with no host call"; "a pull of a row already pulling joins it".
- Model: none.
- Depends on: B-T2, B-T6.

**B-T8. Persist adapter verbs** (`src/store_port/persist.rs` on `s47/adapter`).
- Inputs: B.5 mapping; `OLD blob_swarm/persist_source.rs`, `persist_store_policy.rs`, `group_content/persist_store.rs:396-1000` (the doors and their error arms).
- Output: every blob verb over persist; pressure and quarantine to `Defer`; `NotPartyTo` in a fold to `Waiting`.
- Tests (real store, `CARGO_INCREMENTAL=0`, filtered): "a disk-pressure refusal reaches the library as Defer at serve and at accept"; "a withdrawn row's blob is No at the next serve ask, and an unauthorized withdraws leaves it Yes" (`a_withdraws_revokes_the_bytes_on_a_holder_and_an_unauthorized_one_is_inert`); "a renamed file's blob serves the same bytes under both rows" (`a_files_custody_is_its_blobs_and_a_rename_does_not_move_it`); "a self file's holders are the author's nodes and never the claim index" (`a_self_rows_pull_asks_the_authors_nodes_and_never_the_claim_index`).
- Depends on: B-T2, persist P1-P7 (polling or composed fallbacks marked owed where a door is missing).

**B-T9. Witnesses** (`tests/blob_plane.rs`).
- Tests: "three nodes on the mem net: a 64 MiB file published at one is pulled by two others from both holders at once, chunk hashes checked, while a chat row between the same pair arrives within one piece time" (new; BulkPacers `ChatWithin` end to end); "a link dropped mid-chunk resumes from the bytes held on the next link"; "a puller killed and restarted resumes from its adopted chunks" (`a_256_mib_self_file_resumes_after_a_kill_quick_739`); "a family file reaches the other person's device and never a non-member, through a non-member forwarder that learns nothing" (`family_files_cross_to_the_other_persons_device_and_never_to_a_non_member_736`, `..._through_a_non_member_forwarder_..._736`); "a self file's chunks arrive on the owner's other device through the real pull over rns loopback" (`a_self_files_chunks_arrive_on_the_owners_other_device_through_the_real_pull_717`); "completion is reported once and the host's receipt reaches the author's store" (`delivery_receipts_738.rs`, library half); the 256 MiB and 2 GiB curves in the mesh harness (`bigfile_739.rs` legs, Part 2 TL-T2).
- Depends on: B-T6, B-T7; the rns leg on `RD` H-T2/H-T4.

**M-B. Spec** (`TLA BlobPlane.tla`, written and TLC-checked before B-T4/B-T5 merge, per `RD` M's rule that specs gate their tasks).
- Properties: `NoChunkServedOutsideItsRowAudience`, `OnlyOwnStoreEndsPull`, `WaitNeverRefusal`, `PullProgressesWhileAnyHonestHolderAnswers`, `EveryVerifiedChunkAdoptedOnce`.
- Wrong variants it must catch: `askonce`, `holdergone`, `timerstrike`, `ladder`, `awaitstore`.

---

# Part 2: every other UNACCOUNTED group

Part 2 is in two halves, written by two forks against the same sources and re-checked as stated at the top. Section 2A covers hidden groups (with the real design for room addresses outsiders cannot see) and first contact and trust. Section 2B covers the replication economy (with the idle-zero-reads design), host surface, telemetry, the transport rows the finished designs leave, tools, the probably-dead list, and the rooms and MLS rows. Two groups need no new design and are dispositioned here:

- **Field fixes not yet listed** (LG §1 "Field-hardening fixes" and three "Link security" and "Transport" rows): every one is in `RD` Group 1. The #508 live-link wedge is F7; the pooled link that closes under a send and the link pool with its dial semaphore are F4 (pools dropped by construction: one link per peer, `max_dials_in_flight = 4`, `NEW dialer.rs` rule 2); the responder link-up timeout is by construction (`NEW peer.rs` rule 5, `mesh_peer_handshake_timeout`); "no receive loop waits" is H5 (task H-T8); the refused dial jittered and the no-dial-candidate backoff are H6/H7 (task H-T6) on top of the dialer's existing ±20 % seeded jitter (`NEW dialer.rs:19-21, 363-380`); announce offload ordering is F15; decapsulation off the event loop with stranger caps is H8/H9 (`mesh::admit`, H-T7, H-T8); route-fetch backoff is by construction (no route fetch) plus H12 (dial patience, path-seek memo, H-T3).
- **Calls** (the deterministic ALM topology row): superseded by `CD` C.7, the lifted capacity-first controller (2B §6).

One cross-design conflict to settle (from 2A): `RD` S1 marks scoped links "47.1"; the owner's every-feature rule makes them 47.0, so that line of `RD` needs amending. And one question both 2A and Part 1 raise: does a direct identity link satisfy CC 5.4.6's "the derived address MUST be used where a direct path exists" for blob bytes and call media (2A open question e.1)? Part 1 is built so the answer changes only the hub's carrier choice.


## 2A. Hidden groups and first contact (fork report, re-checked)


Read-only design, 2026-11-29. `OLD` = `git show 138f5afa:` in /home/emoore/CIRISEdge-saf. `NEW` = `git show s47/peer:`.
`ROOMS` = `git show s47/rooms:` (1a8802af, "day-one room keys, grants and content seal"). `LEV` =
`~/.cargo/git/checkouts/leviculum-151b2aae733ae767/1af9a23` (the pin `v0.34.0+ciris.5`). `VER` =
`~/.cargo/git/checkouts/cirisverify-c10a7667d5dd97a4/d0e20f2` (v23.8.0, the pin in `NEW Cargo.lock`).
`SRV` = /home/emoore/CIRISServer (working tree, the production downstream). `RD` = EDGE_47_RETURN_DESIGN.md,
`CD` = EDGE_47_CALLS_DESIGN.md. Task ids: `HG-T*` hidden groups, `FC-T*` first contact.

---

### 1. Hidden groups: findings at 138f5afa

#### 1.1 What the old feature was (and was not)

| File | Lines | What it did |
|---|---|---|
| `src/scope_addressing.rs` | 2378 (header 1-125) | `ScopeAddressTable`: `(scope, group, epoch, member) -> [u8;16]`, one address **per member, never per group** (unicast ambiguity; leviculum warns on a re-registered hash, :29-46). Derivation is verify's `k_destination(exporter)` then `derive_destination(k, member_key_id)` (`ScopePrivacyDeriver`, :1310-1317). Three-phase rotation `install_next` / `activate_next` / `seal_rotation` (:819-946) with `EpochRole {Next, Current, Previous}` (:219-230): send on Current only, accept all three. Bounded retired-address memory `RETIRED_PLANE_MEMORY = 4096` (:552) for links that establish after retraction. Sync, one `RwLock`, a `watch` generation for the blob puller (:584-640). |
| `src/scope_lifecycle.rs` | 1413 (header 1-115) | The driver of the table and the transport together: joined / epoch advanced / members refreshed / seal due / leave (:385-796). Seal is **time-driven**, `DEFAULT_CONVERGENCE_WINDOW = 5 min` (:116). Rotation trigger is group-event-driven, "right while nothing is emitted" (:51-71). Registers only its OWN address (:22-30). |
| `src/cohort_addressing.rs` | 500 | Adapter from `mls::CohortGroup` (the exporter) into the lifecycle. MLS-only. |
| `src/scope_privacy.rs` | 166 | Re-exports of verify's `scope_privacy` (`k_record_id`, `derive_record_id`, `k_destination`, `derive_destination`, labels) plus KATs (:44-50). |
| `src/scope_room.rs` | 333 | One naming type for a room's `(CohortScope, group_id)` so the router and installer never disagree (#616/#619). |
| `src/self_room.rs` | 606 | The self room (one identity's devices) as an MLS cohort with a deterministic creator rule, because two creators derive two secrets and go dark (#646, :1-30). |
| `src/family_room.rs` | 376 | The same with persist's `active_family_members` roster (:1-25). |
| `OLD src/transport/reticulum.rs` | 5593-5800 | `register_scoped_destination`: `Destination::with_explicit_hash(Some(self.local_identity), …, hash)`, scope registered with announce suppression first, `Public` refused (:5688-5725). `retire_scoped_destination`: `unregister_destination` (leviculum#54: idempotent, established links survive) (:5763-5800). `send_to_scoped_destination` / `lease_scoped_link`: dial the derived hash with the peer's transport Ed25519, pooled, tagged `LinkPlane::Scoped` (:5874-5960). |
| same, #718 | 1917-1943, 8147-8175 | `scoped_path_shape`: from leviculum's path table for the peer's ANNOUNCED destinations, `hops <= 1` is Direct, `hops > 1` with `next_hop` is Forwarded, else Unknown. |
| `OLD src/blob_swarm/scope.rs` | 585-665 | `choose_scoped_carrier`: Direct -> derived address; Forwarded -> the identity-plane link with the holder's derived address as an in-link `scope_discriminator` (`OLD src/messages/mod.rs:1904-1919`, a JSON envelope field); Unknown -> derived (one-hop broadcast). Serve gate admitted by **arrival scope** (`admit_blob_serve`, header :35-45). |
| #728 (v34.3.0, `852f43d5` release notes) | | Every link classified `LinkPlane::{Identity, Scoped}` at establishment from the destination `LinkEstablished` names; identity sends pick identity links only; an identity frame on a scoped link is refused by name `identity_frame_on_scoped_link`. Field cause: a scoped link (unattributed, "an arrival discriminator, not a peer identity") was picked as the peer's link, 0/25 rows. Shaping applied to Identity links only (`OLD reticulum.rs:638-640`). |

**Production caller: yes.** `SRV src/compose.rs:6122` calls `builder.scope_native_addressing(DEFAULT_CONVERGENCE_WINDOW)`;
`OLD src/edge.rs:8805-8830` (`arm_scope_native`) installs the table on the Reticulum transport. Test `SRV
tests/scope_native_addressing_armed.rs:58`. A host would lose unlinkable per-room addressing on direct links.

What the feature was **not**: rows never rode derived addresses. Room rows replicated on the identity plane; only
content BYTES (blob chunks) and A/V legs used the derived plane (`OLD self_room.rs:31-36`: "Only the BYTES need the
room"). Multi-hop scoped reach does not exist and is not a gap: a derived address is explicit-hash, never announced,
and leviculum answers path requests for it with silence, so it is one hop by construction (`OLD reticulum.rs:5814-
5866`, CC 5.4.6 as ruled at rc4, CIRISConstitution#91; verify's own doc at `VER src/ciris-crypto/src/scope_privacy.rs:400-
440`). CC 5.4.6 at rc6 (CIRISConstitution#132): the derived address MUST be used where a direct path exists; where the
only path runs through a non-member forwarder, a scoped body MAY ride the members' identity-plane link, discriminated
inside link encryption.

#### 1.2 Three findings that change the design

- **H-F1. The old derived address was linkable by a passive observer.** It was registered with the node's own
  transport identity (`OLD reticulum.rs:5697-5705`, `Some(self.local_identity.clone())`). A Reticulum link proof is a
  cleartext PROOF packet carrying `Ed25519(dest identity, link_id ‖ responder eph X25519 ‖ dest_ed25519_pub ‖
  signalling)` (`LEV leviculum-core/src/link/mod.rs:149-170, 828-875`). Everything signed is on the wire except
  `dest_ed25519_pub`, so an observer who records announces tries each announced transport key and finds the one the
  signature verifies under: the derived address is linked to the node at its first link. **Fix:** the scoped
  destination's identity is itself derived from the room key (H-R3), so its proof verifies only under a key no
  outsider can compute. This also removes the dialler's need to look up the peer's transport key
  (`resolve_dial_candidates`, `OLD reticulum.rs:5925-5938`).
- **H-F2. In the new layering, arrival is not admission, so #718 is true by construction.** The old serve gate admitted
  by arrival scope (H-F above); the in-link discriminator existed only so the identity-link carrier could satisfy
  that gate. On the new tree the store answers every "may this peer have it" (CLEAN_MESH rule 4), every frame is
  sealed (`NEW peer.rs` rule 1), rows are opaque, and a chunk request names a hash, not a room. So a scoped body on the
  identity link carries nothing that names the room, and the forwarder sees link ciphertext. No discriminator is
  needed and none is built.
- **H-F3. On day-one topology the derived plane has almost no path to run on.** A derived dial is a broadcast link
  request; it reaches only interface neighbours. Devices on TCP to one seat are one hop from the seat only, and the
  seat is a holder, not a room member (it holds no room key, so it can neither derive nor listen). The derived plane
  becomes live with (a) LAN or other non-TCP interfaces (plan §5.2 item 4) and (b) Group 3's punched interface, over
  which a broadcast does reach the peer (`RD` 1532, `direct_path.rs:4-23`, test `direct_links_805.rs:1196`). The
  identity-link carrier is the common case on day one. This fixes the build order (section 3), not the design.

#### 1.3 What the new tree has

- `ROOMS src/rooms/keys.rs`: keys named `(room, minter, epoch)`, several keys per name all valid, each with a local
  `KeyHandle` (:1-35, :66-80); `keys_of(room)` (:677), `keys_under(name)` (:662), `require_fresh_epoch` (:700), HKDF
  info built by `cde::encode` arrays in one place (`chat_key_info`, `stream_dek_info`, :275-295). Bounds
  `MAX_KEYS_PER_NAME = 8`, `MAX_NAMES_PER_ROOM = 256` (:50-52). No address derivation.
- `NEW src/mesh/rns.rs`: registers the named destination and an optional explicit one from config (:343-368);
  `dial_with_key(destination, signing_key)` for an unannounced destination (:428-438); `LinkEstablished` names the
  dialled destination on both ends but `Up` keeps it only at the initiator (:489-510); one announce of the named
  destination.
- `NEW src/mesh/peer.rs`: dialled end sends a plain Hello at once (rule 1 of the bring-up); dialler resolves the route
  by `node_at(dialled destination)` and requires equality (bring-up 2-3, :20-33). A derived destination fails that
  equality, so peer.rs needs a scoped variant (HG-T4).
- `NEW src/mesh/dialer.rs` rule 1: one link per peer by destination tie-break (:9-14).
- verify at the pin still ships `k_destination` and `derive_destination` with the published labels (`VER
  scope_privacy.rs:135-160, 254-256, 441-458`).

---

### 2. Hidden groups: the new design

#### 2.1 Rules

- **H-R1. A room has no address; each member node has one per held room key.** Address = verify's
  `derive_destination(k_destination(S), node_ref)` with `S = HKDF-SHA256(ikm = room epoch key, salt = empty,
  info = cde::encode(["CEG-scope-dest/1", room group id, minter, epoch]))`, 32 bytes. `node_ref` is the node's
  `PeerRef` text (the attributed key id), so devices of one person have distinct addresses. The S step replaces the
  MLS exporter; verify's two functions and their KATs are reused unchanged. The label is owed (ask V2).
- **H-R2. Nothing derived is ever emitted.** Never announced (leviculum refuses explicit-hash announces), never
  path-answered, never in a frame, a row, a log line above debug, or the host API. The rotation trigger may stay
  key-mint-driven only while this holds (the old contingency, `OLD scope_lifecycle.rs:51-71`; `VER scope_privacy.rs:
  420-440`).
- **H-R3. The scoped destination's link identity is derived, not the node's.** `(x25519 seed, ed25519 seed) = HKDF(S,
  "CEG-scope-dest-identity/1" ‖ node_ref)`; the dialler derives the Ed25519 public half and dials with it
  (`dial_with_key`). The CTKX handshake on top still authenticates the node by its transit key, so nothing about
  attribution changes. The derivation is a cross-implementation wire fact and goes to verify (ask V1). If verify
  declines, register with the node's transport identity as before and narrow the privacy claim in the docs to
  "unlinkable until the first link proof" (H-F1).
- **H-R4. Listen on a superset of what anyone sends to.** A node registers its own address under every room key it
  holds that is live: the key the host names current, every key with a higher epoch (a peer that minted first), and
  every key superseded less than `convergence_ms` ago (default 300,000). It dials a peer's address under the key the
  host names current; on a dial timeout it tries the other live keys of the newest epoch once each (concurrent
  mints), then gives the round up. Seal = retire after the window; idempotent; established links keep running
  (leviculum#54 contract).
- **H-R5. Register only our own address, never a peer's** (unicast ambiguity, `OLD scope_addressing.rs:29-46`).
- **H-R6. A link's plane is fixed at `Up` from the local destination.** At the responder, `Up.local_destination` is
  the named destination -> `Identity`, anything else of ours -> `Scoped`. At the dialler, the plane is what was dialled.
  No retired-address memory is needed: every non-named destination of ours is scoped.
- **H-R7. A scoped link carries the blob plane only.** Rows (`Have`/`Want`/`Row`/`Miss`), `Request`/`Response`, and
  (until ruled, e.1) `Frame::Call` and datagrams ride the identity link. A row frame on a scoped link is counted
  `mesh_row_frame_on_scoped_link` and dropped, not fatal (the #728 lesson, applied as a frame rule; attribution
  itself is now by construction because a scoped link runs the same CTKX handshake).
- **H-R8. The carrier is chosen once per send, before any dial, from the path to the peer's identity destination**
  (old `choose_scoped_carrier`, lifted): `Neighbour | Direct` -> derived; `Forwarded` -> identity link; `Unknown` ->
  derived (one-hop broadcast; a forwarder is never chosen on a guess). A failed derived dial is not rerouted onto the
  forwarder in the same round. Path kinds are Group 3's (`RD` §0 item 1).
- **H-R9. Whether a peer may have the bytes is the store's answer, every time.** The plane never admits anything.
- **H-R10. On a scoped link the dialled end sends no plain Hello.** The dialler derived the address from a member it
  already knows, so it holds that member's route; an ex-member probing an old address within the window learns
  nothing new. The dialler resolves the route by `node_route(expected_peer)`, not `node_at(destination)`.

#### 2.2 Modules and signatures

`src/rooms/address.rs` (crypto, owned by `rooms` per §5.1a):

```rust
/// A peer's scoped address under one held key: what a dialler needs.
pub struct ScopeAddress { pub hash: [u8; 16], pub signing_pub: [u8; 32] }
/// This node's own scoped destination under one held key: what the link layer registers.
pub struct ScopeListen { pub hash: [u8; 16], pub identity: Zeroizing<[u8; 64]> /* x25519 ‖ ed25519 seeds */ }
pub fn scope_dest_info(room: &RoomId, minter: &str, epoch: u64) -> Vec<u8>;   // the one place the label lives
impl Rooms {
    /// H-R1/H-R3 for `member` under `handle`. Sync, local, cold (once per dial or per key change).
    pub fn scope_address(&self, handle: &KeyHandle, member: &PeerRef) -> Result<ScopeAddress, RoomsError>;
    pub fn scope_listen(&self, handle: &KeyHandle, me: &PeerRef) -> Result<ScopeListen, RoomsError>;
}
```

`src/mesh/scope.rs` (pure core, `now_ms` passed in):

```rust
pub enum Plane { Identity, Scoped }
pub trait ScopeKeys {                    // implemented by Rooms; sync
    fn live_keys(&self, room: &RoomId) -> Vec<(KeyName, KeyHandle)>;
    fn listen(&self, h: &KeyHandle, me: &PeerRef) -> Option<ScopeListen>;
    fn address(&self, h: &KeyHandle, peer: &PeerRef) -> Option<ScopeAddress>;
}
pub enum ScopeIn { KeyHeld { room: RoomId, handle: KeyHandle }, Current { room: RoomId, handle: KeyHandle },
                   KeyDropped { handle: KeyHandle }, RoomLeft { room: RoomId }, Tick }
pub enum ScopeOut { Register(ScopeListen), Retire([u8; 16]), WakeAt(u64), Count(&'static str) }
pub struct ScopeConfig { pub convergence_ms: u64, pub max_rooms: usize, pub live_keys_per_room: usize,
                         pub max_own_addresses: usize }
pub struct ScopeBook { /* room -> [own listen hash; ≤ live_keys_per_room] with superseded_at; reverse hash -> room */ }
impl ScopeBook {
    pub fn new(cfg: ScopeConfig, me: PeerRef) -> Self;
    pub fn handle(&mut self, now_ms: u64, ev: ScopeIn, keys: &dyn ScopeKeys, out: &mut Vec<ScopeOut>);
    pub fn plane_of(&self, local: &[u8; 16]) -> Plane;                   // H-R6
    pub fn send_addresses(&self, room: &RoomId, peer: &PeerRef, keys: &dyn ScopeKeys) -> SmallVec<[ScopeAddress; 2]>;
    pub fn poll_timeout(&self) -> Option<u64>;
}
pub enum Carrier { Derived(ScopeAddress), Identity }
pub const fn choose_carrier(path: PathKind, derived: Option<ScopeAddress>) -> Carrier;   // H-R8
```

`mesh::link` additions (defaults keep `mem` compiling):

```rust
fn register_scoped(&self, l: &ScopeListen) -> Result<(), LinkError> { Err(LinkError::Layer("unsupported".into())) }
fn retire_scoped(&self, hash: &[u8; 16]) {}                       // idempotent
async fn dial_scoped(&self, a: &ScopeAddress) -> Result<LinkHandle, LinkError>;   // = rns dial_with_key, promoted
fn path_to(&self, destination: &[u8; 16]) -> PathKind { PathKind::Unknown }      // Group 3 T1 adds path_of(link); this is its pre-dial twin
// LinkEvent::Up gains `local_destination: Option<[u8; 16]>` (responder: the destination LinkEstablished names).
```

`rns.rs`: `register_scoped` builds `Destination::with_explicit_hash(Some(Identity::from_private(seed)), In, Single,
app, aspects, hash)`, `set_accepts_links(true)`, `register_destination`; refuses when the hash is the named
destination; `announce()` stays named-only. `retire_scoped` = `unregister_destination`.

`peer.rs`: the session is created with `plane` and, at the dialler of a scoped link, `expected: PeerRef`. Scoped
dialler: no `AwaitingHello`; route by `node_route(expected)`; the destination-equality rule is replaced by "the
address is the one this node derived for `expected`" (the CTKX static key still proves the node). Scoped responder:
no plain Hello (H-R10). `LinkTask` applies H-R7.

`dialer.rs`: rule 1 per `(peer, plane)`; scoped links are wanted only by the blob plane, never preferred, idle-closed
after `scoped_idle_ms = 60_000`, capped by `max_scoped_links = 16` apart from `max_links`.

The hub (`RD` Group 1 H-T9) owns a `ScopeBook`, feeds it from the host's `Rooms` installs and current-key namings,
applies `Register`/`Retire` to the layer, and exposes `ScopeRoute::carrier(room, holder) -> Carrier` to the blob
plane (Part 1). The host passes the room with a pull (it knows which room a file row was posted in).

#### 2.3 Bounds

`max_rooms = 256` (rooms with addresses), `live_keys_per_room = 4`, `max_own_addresses = 1024` (an install past it is
refused by name `mesh_scope_full`, nothing evicted silently), peer-address cache LRU 1024 `(handle, peer)`,
`convergence_ms = 300_000`, `max_scoped_links = 16`, dial trials per round per peer 2.

#### 2.4 Composition

- **Shaping (`RD` Group 2).** S1 already says scoped links are never shaped. H-R7 keeps rows, consent and chat on the
  identity link, so the shaped tier keeps everything it must shape, and unshaped scoped links carry bulk only (one
  hop by construction, so S2 has nothing to check). `RD` S1 marks scoped links "47.1"; the owner's every-feature rule
  makes them 47.0: amend that line.
- **Direct links (`RD` Group 3).** A punched interface makes the pair interface neighbours, so the derived broadcast
  reaches over it; H-R8 then picks the derived address. No Group 3 change.
- **Calls (`CD` §0 item 2).** Media rides the identity link, no per-call address. A call is a scoped body. Whether a
  direct identity link satisfies 5.4.6's "the derived address MUST be used where a direct path exists" is open (e.1);
  if not, `Frame::Call` and the datagram lane are allowed on a scoped link (H-R7 widened) and the call driver asks
  `ScopeRoute::carrier` per attendee. Nothing in this design forces the calls design to change now.
- **Pacer.** Blob frames on a scoped link charge `mesh::pace` class Bulk like any other.
- **Self and family rooms.** A room is a `RoomId` and a key; self and family rooms are host-minted like any other.
  The #646 creator race (two creators, two secrets, dark) cannot happen: several keys under one name are all valid,
  a node listens under each it holds (H-R4) and a dialler tries the live ones (H-R4). The rosters are the store's;
  the mint policy is the host's.

#### 2.5 Tests (sentences; the old witness each replaces)

1. Two members whose identity destinations are one hop apart fetch a room chunk over the holder's derived address and
   never open a link to its identity destination for it (old `link_plane_728.rs`, `blob_swarm/scope.rs` direct case).
2. The same pair through a non-member forwarder fetch over the identity link, and the forwarder's captured bytes
   contain neither the derived address, the room id, nor a chunk hash in clear (old #718 witness `CLM-scoped-body-identity-link`).
3. An announce, a path request answer, a `Hello` and every frame a node emits never contain one of its derived hashes.
4. A path request for a derived hash gets no answer from a real leviculum node (rns-level; old memory/leviculum v0.19 behaviour).
5. A link proof on a derived address does not verify under the node's announced transport key (H-F1; new).
6. A member that minted first is heard by one that has not, and the straggler is heard by it, until the window
   closes; after the seal a dial to the old address fails and an established link on it keeps carrying frames
   (old `scope_addressing.rs:2076-2100` phases, leviculum `destination_lifecycle.rs`).
7. A member removed from the room cannot derive the address minted on its removal and never reaches the new
   address (new).
8. Two keys minted concurrently under one epoch: each member listens under both and a dial under either lands.
9. A row frame on a scoped link is dropped and counted, the link stays up, and rows to that peer arrive on its
   identity link (old `link_plane_728.rs`).
10. A scoped dialler with no route held for the expected peer closes `mesh_peer_no_route_for_scoped` before any
    handshake and the dialled end sent no plain Hello.
11. The 1,025th own address is refused by name and nothing registered before it is retired.
12. Verify's published `derive_destination` vector reproduces through `rooms::address` (old `verify_259_golden_vectors`,
    `scope_addressing.rs:2295-2330`).

#### 2.6 Model

NO MODEL. A spec must check: **AcceptSuperset** (for every pair of members holding a common live key, the address the
sender dials is in the receiver's registered set, over every interleaving of mint, install, current-naming, seal and
clock, with window ≥ the modelled install skew); **NoDerivedEmission** (no action emits a derived hash);
**RowsNeverOnScoped**. Wrong variants it must catch: seal at activation (no window), deafening the straggler; the
plane keyed by peer instead of local destination (the #728 field failure); registering a peer's address.

#### 2.7 Owed asks

- V1 (verify): `derive_scope_identity(S, node_ref) -> ([u8;32],[u8;32])`, KATs (H-R3).
- V2 (specification authors): the label `CEG-scope-dest/1` and its info array (H-R1), beside the two labels already
  owed for the genesis bake (CLEAN_MESH §5.1a).
- e.1 (CC 5.4.6): does a direct (one-hop) identity link satisfy "the derived address MUST be used where a direct path
  exists" for call media and blob bytes?

---

### 3. Hidden groups: build tasks

| Id | Task | Inputs | Outputs | Depends on |
|---|---|---|---|---|
| HG-T0 | Asks V1, V2, e.1 filed | this doc §2.7 | three filed questions | none |
| HG-T1 | `rooms::address`: S, `scope_address`, `scope_listen`, KAT test 12 | `ROOMS keys.rs:240-300, 650-750`; `VER scope_privacy.rs:254, 441` | `src/rooms/address.rs` | V2 (label; build behind a const), V1 for the identity half |
| HG-T2 | `mesh::scope` `ScopeBook` + `choose_carrier`, tests 6, 8, 11 at core level | `OLD scope_addressing.rs:540-1180`, `scope_lifecycle.rs:116-800`, `blob_swarm/scope.rs:585-665` | `src/mesh/scope.rs` | none (trait over keys) |
| HG-T3 | `link.rs` + `rns.rs`: `register_scoped`, `retire_scoped`, `dial_scoped`, `path_to`, `Up.local_destination`; mem layer: neighbour-only broadcast for unannounced hashes; tests 3, 4, 5 | `NEW rns.rs:343-368, 428-438, 489-510`; `OLD reticulum.rs:5688-5800` | edits to both files | Group 3 T1 (path kinds); never at once with other `rns.rs` tasks |
| HG-T4 | `peer.rs`: plane, scoped dialler by expected peer, no plain Hello, frame rule H-R7; tests 9, 10 | `NEW peer.rs:1-135, 240-330` | edits | HG-T3, `RD` H-T2/H-T5 order on peer.rs |
| HG-T5 | `dialer.rs`: `(peer, plane)` tie-break, scoped idle and cap | `NEW dialer.rs:1-60` | edits | HG-T4 |
| HG-T6 | Hub arm: Rooms -> ScopeBook -> layer; `ScopeRoute::carrier` for the blob plane | `RD` H-T9 | hub edits | H-T9, Part 1 blob pull core, HG-T2..T5 |
| HG-T7 | Witnesses 1, 2, 7 on the mem net; one rns loopback with a LAN-like interface for test 1 | old `link_plane_728.rs`, #718 witness | `tests/hidden_groups.rs` | HG-T6; plan §5.2 item 4 or Group 3 T5 for the rns leg |

Order: HG-T0, T1, T2 at once; T3 after Group 3 T1; T4, T5, T6; T7 last. The feature is live on real networks only
with plan item 4 or Group 3 T5 (H-F3).

---

### 4. First contact and trust

| Row | Old (cite) | New layering | Disposition |
|---|---|---|---|
| PQC commitment binds the dialled key record (#964) | `OLD src/pqc_anchor.rs:1-60`: process-wide registry of `sha256(ML-DSA-65 pub)` from a `CIRIS-V3-` code, cap 1024, TTL 1 h, latest wins, checked through `fedcode::verify_pulled_ml_dsa_65_pubkey`; callers `OLD contact.rs:729-758, 1290` (`resolve_contact_with_commitment`, `discover_with_commitment`). Additive only; the fail-closed half "is normative only with the v62 handshake" (:20-25). | Not by construction: `NEW peer.rs` applies the plain Hello's key record to the store and dials; nothing binds the ML-DSA half to what the person was told. The server checks commitments for its own add-device and contacts paths (`SRV src/add_device.rs:1252-1304`, `contacts_chat.rs:3160-3171`) but not for edge's dial. | **REBUILD, FC-T1.** |
| Baked genesis seats as bootstrap peers (#281) | `OLD src/edge.rs:1806-1960`: `baked_canonical_genesis_ids` (recognition), `baked_canonical_ip_dials` (TCP hints from the baked bundle's signed records), `baked_canonical_dials_allowed` (#661: no production dials under a test trust root). | `NEW rns.rs` takes bootstrap TCP addresses from config only. Recognition of a seat is `RD` c.8 `seat_of(peer)`. Seats are pinned rows the host imports (CLEAN_MESH §3.3). | **Recognition by construction (`seat_of`); dials REBUILD, FC-T2.** |
| Build-attestation bundle gate + `CBND` (#436/#437) | `OLD src/bundle_gate.rs:1-70, 121-136`; `OLD src/transport/peer_bundle_frame.rs:1-40` (a JSON `SignedCegObject` on the link). Gate default `Off` (:124-129); set only through PyO3 (`OLD src/ffi/pyo3.rs:7742-7744`) and `OLD edge.rs:5583-5593`; `git grep` in `SRV` for the gate or `register_peer_build_bundle` finds nothing. It gated a "durable Rooted transport-binding save" that no longer exists (routes are store rows). | — | **RECOMMEND RETIRE.** No production caller (default off, server never sets it, its only setter is the retired PyO3 binding); JSON on the wire; the thing it gated is gone. If wanted later, a build attestation is a row and its standing is the store's answer. A host loses nothing it used. |
| Owned devices of one owner exchange and recover directly (#722/#682/#727) | `852f43d5` notes: two unannounced devices of one owner deadlocked between the #682 announce gate and the send-set gate; carve-out admitted an owner-binding attested by our own owner on any link and pushed our own binding on dialled links (`MAX_OWNER_BINDING_PUSH = 4`). | The deadlock was two edge-side gates; the new tree has none (rule 4). The `Hello` carries the node's key record, roster rows and route row (`NEW peer.rs:240-253`), and the store decides. | **By construction**, provided the host's hello set includes the node's owner binding (its roster row). **FC-T3** witness. |
| Relay serves a third party's announced owner binding at first contact (#752) | `OLD src/replication/bridge.rs:11462-11731`, `serve_policy.rs:67`; release `8e1896a7`: a first-contact peer is served `ownership:responsible_party:node:v1` at federation scope for nodes the relay publishes. | An audience answer. `NEW peer.rs` rule 3 holds row frames until attribution; after it, `may_receive(stranger, id)` decides. | **MOVES TO THE STORE** (persist answers `Yes` for an announced binding to any attributed peer). **FC-T3** witness covers edge's half (a `Yes` for a peer with no standing is served). |
| Contact ladder (#552/#554) | `OLD src/contact.rs:1-110`; `resolve` :170, `resolve_contact` :685, `discover` :1266, `log_rung` :1176, all over a persist `DirectoryLens`. Production caller: `SRV src/add_device.rs:516-519`, `compose.rs:2446`, `contacts_chat.rs:196-675` (PersistLens 11 uses, ContactResolution 7, resolve 3, resolve_contact 2, discover 1). Consent and chat were already the server's (:24-34). | Person -> nodes is a persist directory question; node -> destination is `StorePort::node_route`. Edge carries no persist type (CLEAN_MESH §6). | **MOVES TO HOST** (the server keeps the ladder and its vocabulary over persist directly; edge keeps `node_route` and the dial). Server task owed: port ~25 call sites off `ciris_edge::contact`. The PQC half returns as FC-T1. |
| Invite gate (#554) | `OLD src/invite_gate.rs:1-50, 113-148`: receiver budget on contact-request presentation; its own header says "a repo-wide search finds no caller … deliberately". `git grep` for `InviteGate`/`invite_gate` in `SRV src` finds nothing; in edge only doc references (`first_contact.rs:192`, `rate_limit.rs:144, 297`). | Contact requests are rows; presentation is the host's. The one non-row door (`CREQ`) has its own per-key, per-link and node-wide caps (CLEAN_MESH §3.1). | **RECOMMEND RETIRE.** No caller in edge or the server. A host that wants a presentation budget writes 40 lines. |
| Short authentication string | `OLD src/sas.rs:66-241` (v1 sorts bytes and is a known multiset weakness, v2 sorts 32-byte units; BIP-39 words), `sas_wordlist.rs`. Production caller: `SRV src/federation_peers.rs:927` (`peer_sas_words`, "derivation is EXACTLY the agent's"). | Pure function, no wire. | **LIFT WITH CUTS, FC-T4**: drop v1 and the version switch (no older peer; rule 6). Open: SAS commits only the Ed25519 halves of hybrid keys; a v3 over both halves is a CC/verify question, and the agent must move with the server. |
| Persisted standing | `OLD src/transport/persisted_standing.rs:1-30`: a restart's table of whom it answers for, re-judged from persist cursors because the live map started empty. | A link is attributed by the CTKX handshake against the store's route row on every bring-up (`NEW peer.rs:20-62`); there is no live trust map to warm. | **By construction.** Retire the file. |
| Peer obligation | `OLD src/peer_obligation.rs:1-30`: owner devices, seats, send set, read at decision time for shed levers. | `RD` c.8 `obligation_of(peer)`. | **By the finished design (`RD` Group 2 T4).** |
| Identity binding / identity model (#636) | `OLD src/identity.rs:1-30` (signer wrapper plus `EdgeEnvelope` signing), `OLD src/transport/identity_model.rs:1-30` (two keypairs, bound only by a signed row). | `NodeIdentity` (`NEW peer.rs:240-253`), the route row carrying both transport keys under the node's and identity's signatures (CLEAN_MESH §3.2), and the destination-equality rule (`NEW peer.rs:28-33`). The keyring signer stays the primitive. | **By construction**; envelope signing retired with the envelope. |
| Key boundary scope wire form | `OLD src/key_boundary.rs:1-25` ("wire types only, no enforcement", v0.16.0); users: `OLD src/messages/mod.rs:17` (the envelope), `lib.rs:415` re-export, `family_gates.rs:499` (inside `#[cfg(test)]` from :241), `field_conformance.rs`. | — | **RECOMMEND RETIRE.** JSON wire form of the deleted envelope; never enforced. |
| Cohort scope wire form | `OLD src/cohort_scope.rs:1-25`: producer refusal at `Edge::send_*` and consumer check at `dispatch_inbound`; used across the envelope, gates, blob swarm and PyO3 (20+ files). | Who may have a row is the store's answer (rule 4); rooms are `RoomId`s. | **RECOMMEND RETIRE** as edge type and wire form; superseded by `may_receive`. |
| CC namespace grammar for replay (#706) | `OLD src/cc_namespace.rs:1-25`: "Test-only … nothing in production reads them"; users `family_gates.rs:483, 533` (test module), `field_conformance.rs`. | The matcher is persist's. | **RECOMMEND RETIRE** from edge, and drop the orphan vendored vectors; persist's own conformance replays them. |
| Scope privacy substrate (record id, symbol keys) | `OLD src/scope_privacy.rs:44-50` re-exports; only callers outside it are PyO3 (`OLD src/ffi/pyo3.rs:11012-11185`) and a doc comment in `emission/envelope.rs:127`. | — | **RECOMMEND RETIRE** the record and symbol re-exports (retired binding was the only caller); the destination half lives on in `rooms::address` (HG-T1) with its KAT. |

#### 4.1 FC-T1: the PQC commitment on the dial

`src/mesh/anchor.rs`, pure: `AnchorTable { cap: 1024, ttl_ms: 3_600_000 }`, `expect(now_ms, peer: PeerRef,
ml_dsa_sha256: [u8;32])` (latest wins), `take(now_ms, &PeerRef) -> Option<[u8;32]>`, cleared when a matching record
is admitted. The host decodes the code (verify's `fedcode`) and calls `Node::expect_key`. New store verb, a typed read
over unadmitted bytes like `id_of`:

```rust
/// The key record's subject and the SHA-256 of its ML-DSA-65 half. None: not a key record, or no ML-DSA half.
async fn key_commitment(&self, key_record: &[u8]) -> Result<Option<(PeerRef, [u8; 32])>, PortError>;
```

At the dialler, before any Hello statement is applied: for each key record in the Hello, if an anchor is held for its
subject and the commitment differs (or the record has no ML-DSA half), close `mesh_peer_pqc_commitment_mismatch` and
apply nothing. `Unavailable` waits (the link stays `AwaitingHello` until the handshake deadline), never a refusal.
Whether a first contact with no anchor at all is refused is CC 5.3.3.5 item 6's fail-closed half; read the edition in
force and set it as a node rule with no switch (open question f.1). Tests: "a dial to a contact whose code commits to
another ML-DSA key closes before the handshake and no statement of that Hello reaches the store"; "the right
commitment keys and the anchor is cleared on admission"; "a garbage code followed by the right one keys (latest
wins)". NO MODEL: property "no route learned on a link whose key record mismatches a held anchor is ever used";
wrong variant: check after apply.

#### 4.2 FC-T2: seats as bootstrap dials

Store verb `async fn seat_dials(&self) -> Result<Vec<SeatDial>, PortError>`, `SeatDial { peer: PeerRef, destination:
[u8;16], tcp: Vec<SocketAddr> }`, from the bundle in force and the seats' route rows (`dial_hints`, CLEAN_MESH §3.2),
typed by the store. The node composes `RnsConfig.bootstrap = config ∪ seat_dials` at boot and marks those
destinations preferred in the dialer. The #661 rule (no production dials under a test trust root) is the host's flag,
since the trust root is the store's and the host's. Test: "a node with an empty bootstrap list and a store holding
one seat dials that seat and attributes it". Depends on persist exposing the bundle's seats.

#### 4.3 FC-T3: witnesses for owned devices and the public roster

On the in-memory store: "two unannounced devices of one owner, each with only its own binding, converge in two
rounds" (old `owned_devices_route_682.rs`, the #727 release figure); "a stranger peered only with the seat is served
a third node's announced owner binding when the store says Yes, and never one the store says No to" (old
`relay_roster_752.rs`, four negatives). Depends on R (replication) and the mem store's audience fixture.

#### 4.4 FC-T4: SAS lift

`src/sas.rs` + `sas_wordlist.rs` from `OLD`, v2 only: drop `SasVersion::V1`, `CIRIS_SAS_PROTOCOL_CONSTANT`, the
versioned variants. KATs kept for v2. Coordinate with the server and agent (they must compute v2).

#### 4.5 Open questions

- f.1 CC 5.3.3.5 item 6: the no-anchor first contact, refused or keyed?
- f.2 SAS over hybrid keys (v3)?

---

### 5. Rows -> disposition (for the final table)

| Ledger row (section 1) | Disposition |
|---|---|
| Scope-native addressing (scope_addressing, scope_lifecycle, cohort_addressing) | REBUILD: HG-T1..T7 (derived from the room key; per-member; make-before-break; derived link identity) |
| Scope privacy substrate (scope_privacy.rs) | Destination half -> HG-T1; record/symbol re-exports RECOMMEND RETIRE (PyO3-only callers, `OLD pyo3.rs:11012-11185`) |
| A scoped body rides the identity link one hop (#718) | BY CONSTRUCTION (H-F2: store decides, frames sealed, nothing names the room); carrier choice in HG-T2; witness HG-T7 test 2 |
| Link plane separation (#728) | REBUILD as H-R6/H-R7: HG-T3/T4/T5; attribution half by construction (CTKX on every link) |
| Family room and self room (family_room, self_room, scope_room) | MOVES TO HOST (mint policy) and STORE (rosters); creator race and naming BY CONSTRUCTION (several keys per name; `RoomId`) |
| Scope-native blob addressing (blob_swarm/scope.rs) | Addressing -> HG-T6 `ScopeRoute::carrier`; arrival-scope serve gate RETIRED (store's `may_receive`) |
| PQC anchor (#964) | REBUILD: FC-T1 |
| Baked canonical-genesis bootstrap (#281) | Recognition BY FINISHED DESIGN (`RD` c.8 `seat_of`); dials FC-T2 |
| Build-attestation bundle gate + CBND (#436/#437) | RECOMMEND RETIRE (default Off; set only via retired PyO3; no server caller; JSON; gated a save that no longer exists) |
| Owned devices exchange and recover directly (#722/#682) | BY CONSTRUCTION (no edge gates; owner binding in the hello set); witness FC-T3 |
| Relay serves an announced owner binding (#752) | MOVES TO STORE (`may_receive`); witness FC-T3 |
| Persisted standing | BY CONSTRUCTION (handshake attribution against store routes every bring-up) |
| Peer obligation | BY FINISHED DESIGN (`RD` Group 2 c.8 `obligation_of`, T4) |
| Identity binding / identity model (#636) | BY CONSTRUCTION (route row + `NodeIdentity` + destination equality) |
| Key boundary scope, cohort scope, testimonial wire forms | RECOMMEND RETIRE (JSON envelope wire forms; key boundary never enforced; cohort scope superseded by `may_receive`) |
| CC namespace grammar vendored (#706) | RECOMMEND RETIRE (test-only by its own header; matcher is persist's; drop orphan vectors) |
| Short Authentication String | LIFT WITH CUTS: FC-T4 (v2 only; server caller `SRV federation_peers.rs:927`) |
| Contact ladder (#552/#554) | MOVES TO HOST (server is the caller; edge keeps `node_route` + dial); PQC half FC-T1 |
| Invite gate | RECOMMEND RETIRE (no caller in edge or server; its header says so) |

## 2B. Replication economy, host surface, telemetry, tools, the probably-dead list, rooms rows (fork report, re-checked)


Read-only, 2026-11-29. OLD = `git show 138f5afa:<path>` in /home/emoore/CIRISEdge-saf. NEW = `git show s47/peer:<path>` (rooms: `s47/rooms`, adapter: `s47/adapter`). PERSIST = /home/emoore/CIRISPersist at 76ec0c57.
Caller evidence is `git grep -n '<module>::' 138f5afa -- src`, leaving out the module's own file, `*_tests.rs` and `tests/`. "pyo3 only" or "uniffi only" means the only production caller is a binding that 47 retires (CLEAN_MESH §5.2: the Python and UniFFI bindings are retired), so the feature has no caller in 47.

### 0. Findings that matter

1. **The new tree already reaches an idle round with almost no store reads. One hole remains, and it is the #858 hole again.** `replicate.rs` reads the feed only on `StoreChanged`, on link-up and on a re-advertise rewind (NEW replicate.rs:475-487, 519-528, 569-577, 628-643). The wake behind `StoreChanged` is `AdmittedWake`. It fires only when a peer session's own `apply` returns `Admitted` (NEW driver.rs:105-135, 343-346), or when the host remembers to call `MeshHandle::store_changed()` (NEW node.rs:944). A host write, a promotion, or an audience change made through any other door, such as a roster row or a grant admitted by the host, wakes nobody. That is the exact class the old key-plane memo fixed by draining the store's own cursor (OLD key_plane_memo.rs:19-35). The second idle cost is the `Waiting` retry set, which is re-asked on a timer (`ask_due_retries` from `tick`, NEW replicate.rs:567, 597-616). Section 1.1 fixes both with one store-port verb.
2. **The memos, the single-flight table and the four-plane drain are retired, not rebuilt.** They existed because edge computed advertise sets itself, through per-subject key-plane listings and consent send-set memos (OLD key_plane_memo.rs:1-18, single_flight.rs:1-10). Rule 4 deletes that computation. What is left is one feed and one `may_receive` per (peer, id). The "one drain, many consumers" idea survives as a node-wide feed tap (RE-T2).
3. **The "Poisson emission discipline" is not dead.** `src/emission/*` is the production schedule of link shaping (`use crate::emission::{BudgetMeter, BudgetState, PoissonScheduler, ScopeKey}` at OLD transport/link_shaping.rs:41). Its successor is RETURN_DESIGN Group 2 S5 (Poisson cells, `Shaper.tla`). It is covered by that design and owes no retirement ruling.
4. **Three production features are named nowhere.**
   - The relay tier: roster relays before the canonical, and a relay's forward admission (OLD transport/relay_tier.rs, wired at OLD reticulum.rs:2288, 2296, 3315-3319, 4320, on by default `steer_roster_relays: true` :2327).
   - The seeder bridge: an announced peer recorded as an untrusted directory bookmark for the server's peer list (OLD reticulum.rs:23873 → verify.rs:1360).
   - `mesh_config` relief: accord-authored levers read by the old scheduler, swarm and ALM (OLD replication/mesh_config.rs:14-36; callers bridge.rs:3095, scheduler.rs:430, transit_gate.rs:156).
   Each gets a disposition below.
5. **s47/rooms already holds the day-one room crypto** (`rooms::keys`: epoch keys, grants, chat seal and stream key; commit 1a8802af). It also has the lifted MLS under `rooms/mls/`, which `keys` does not import (s47/rooms:src/rooms/mod.rs:1-3). So the MLS rows are "carried, unwired", not lost.

---

### 1. Replication economy

#### 1.1 Design: an idle round costs zero store reads (#971 on the new tree)

**What the old property was.** At v45, an idle canonical's recheck read nothing once every serve node was held (OLD replication/runtime.rs:3334, test `the_recheck_reads_nothing_once_every_serve_node_is_held_971`). It stood on one shared drain of persist's admission cursor (OLD store_feed.rs:1-40) and on memos invalidated by that drain (OLD key_plane_memo.rs:19-35).

**What the new tree does now** (NEW replicate.rs, driver.rs):

| Store call | When it happens | Idle? |
|---|---|---|
| `since` (ReadFeed) | link-up; `StoreChanged`; one rewind `readvertise_ms` (30 s) after a fresh page | Zero at idle, but `StoreChanged` misses non-replication writes |
| `may_receive` on the retry set | on `StoreChanged`, AND on the tick when `due_ms` passes (`waiting_retry_ms` backoff) | **Not zero**: one read per Waiting item per backoff, forever, while any item waits |
| `has`/`get`/`apply` | only in answer to a peer's `Have`/`Want`/`Row` | Zero at idle |
| `node_at`/`node_route` | link bring-up only (NEW peer.rs:1264-1310) | Zero at idle |

**The design.**

1. **One store-port verb, sync, never a read:**
   ```rust
   /// A mark the store moves on EVERY change that can alter a feed page, a
   /// may_receive answer or a held row's wait: any admission by any door
   /// (put, apply, host writes, promotion), any audience change (roster,
   /// grant, withdraw, supersede), any held row released. Taken once per
   /// subscriber; cheap to clone. The value is opaque and only compared.
   fn changes(&self) -> tokio::sync::watch::Receiver<ChangeMark>;
   #[derive(Clone, Copy, Debug, PartialEq, Eq)]
   pub struct ChangeMark { pub admitted: u64, pub audience: u64 }
   ```
   - The in-memory adapter bumps it in `put`/`apply` and wherever its audience table changes.
   - The persist adapter needs a door. PERSIST at 76ec0c57 has a `watch` only for disk pressure (`federation/replication/disk_pressure.rs:463`) and a lifecycle state (`host/lifecycle.rs:108`). It has none for admissions. **Ask persist for an admission/audience watch.** Until it exists, the adapter polls `edition2_statements_since` from its head once per `ADAPTER_POLL_MS = 1000` and bumps the mark on a non-empty page. That is one indexed read per second node-wide, not per peer, and it is still a regression against zero. It is marked owed.
   - This replaces `AdmittedWake` and `MeshHandle::store_changed()`. The host no longer has to remember (the #858 lesson: a mechanism keyed on edge's own apply choke misses every local write).
2. **The retry set waits on the mark, not on a timer.** A `Waiting(kind)` answer resolves only when the store gains a row or key, or an audience changes. Under port contract rule 6 ("every event that can resolve a wait moves the mark"), re-asking on the mark alone keeps `Replication.tla` EveryWaitingIsRetried.
   - `waiting_retry_ms` becomes a debounce: at most one re-ask of an item per mark change, and no sooner than `waiting_retry_ms` after its last ask.
   - `PortError::Unavailable` stays the driver's bounded backoff (NEW driver.rs:8-12), and it is not idle.
3. **One drain, many sessions: `mesh::feed_tap`**, a pure core plus a node task.
   - On a mark change, the tap reads `since(head, page)` once and appends to a ring of the last `FEED_TAP_RING = 4096` `FeedItem`s.
   - A session whose cursor is at or past the ring's start takes its next page from the ring with no store call.
   - A session behind the ring (a new peer, or a rewind) reads the store itself, as today.
   - So one admission costs one `since` plus one `may_receive` per peer. The old N-way re-read of the same delta (OLD store_feed.rs:3-6) does not come back.
4. **A batch ask** (optional, same task):
   ```rust
   async fn may_receive_many(&self, peer: &PeerRef, ids: &[StatementId]) -> Result<Vec<MayReceive>, PortError>
   ```
   It takes at most `MAX_IDS_PER_FRAME = 512` ids, and its default body loops `may_receive`. It cuts one page's 64 round trips to 1. The answer order matches the input order (the session's ordering contract, NEW replicate.rs:34-36).

**Bounds.** Ring 4096 items (about 400 KiB). One tap per node. Mark subscribers are unbounded but cost one `watch::Receiver` each.

**Property.** IdleCostsNothing: with the mark unchanged, no frame in, no want outstanding and no unrefreshed page, no number of `Tick`s makes a session emit a store action. **NO MODEL**: add to `Replication.tla` an `IdleReads` counter and the property `[](Quiet => reads' = reads)`. The wrong variant is `timerretry`, in which Waiting items are re-asked on a timer. With the mark rule in place, EveryWaitingIsRetried must still hold.

**Tests (as sentences)** replacing OLD `the_recheck_reads_nothing_once_every_serve_node_is_held_971`, `key_plane_memo_930_tests.rs` and `holdings_doors_971_tests.rs`:
- An idle session ticked for an hour of virtual time asks the store nothing.
- A row the host writes through `put` (not through replication) reaches every peer with no call to `store_changed`.
- An audience change alone (a grant admitted) re-asks a Waiting row and sends it.
- Five peer sessions caught up on one node cost one `since` per admission, not five.
- A Waiting row whose dependency never arrives is asked once per mark change and never on a tick.

**Tasks.**
- **RE-T1** — inputs: NEW store_port.rs, driver.rs:105-135, 343-346, node.rs:248-249, 402-403, 939-946, replicate.rs:519-616. Work: add the `changes()` verb to the trait and the mem adapter, replace `AdmittedWake` with it, and make the retry set wait on the mark. Depends on the s47/adapter persist adapter (its poll fallback), and asks persist for the watch.
- **RE-T2** — `mesh::feed_tap` plus `may_receive_many`. Depends on RE-T1.
- **TL-T6** below (a `CountingPort`) gives every test above its instrument.

#### 1.2 Per module

| Old | What it did | Production callers at 138f5afa | Disposition |
|---|---|---|---|
| `replication/key_plane_memo.rs` (984) | Peer-invariant memo of four key-plane listings per subject, invalidated by draining persist's admission cursor (:1-35) | yes, bridge/coordinator (21 refs) | **RETIRE.** Superseded: there are no edge-side key-plane listings (rule 4); advertise is feed + `may_receive`. Its one lesson (invalidation by the store's cursor, not edge's apply) becomes RE-T1's `changes()` |
| `replication/store_feed.rs` (341) | One drain of the serve cursor shared by four memos and the holdings index (:1-40) | yes (16) | **REBUILD as RE-T2** (`feed_tap`), reduced to one consumer kind |
| `replication/single_flight.rs` (217) | Single-flight refresh for the TTL send-set and owner-of memos (:1-31) | yes, bridge.rs:98 | **RETIRE.** The memos it guarded are gone. Any caching of `may_receive` is the store's |
| `replication/memo_attribution.rs` (227) | Why a memo lookup went to the store (hit/joined/miss/ttl/invalidated) (:1-15) | yes (22) | **RETIRE** with the memos |
| `replication/no_route_backoff.rs` (588) | Per-peer shared backoff when a send had no route or no dial candidate, so offline devices did not cost a round per plane per tick (:1-14) | yes, scheduler.rs:93, registry.rs:212 | **BY CONSTRUCTION, covered by a finished design.** There are no per-plane rounds: one session per attributed link, and nothing is sent to a peer with no link. The dial side is RETURN_DESIGN Group 1 H6 (dialer backoff, `fails`, give up at 8; F13 "a dial with no path fails fast"; `Dialer.tla` BackoffNotBypassed, RETURN :1934) |
| `replication/egress_class.rs` (564) | FIRST/BULK class by row family, read by parsing the message (coordinator.rs:1319, 1548, 1807) | yes | **COVERED: RETURN_DESIGN Group 2 c.8** `send_class(id) -> RowClass`, a store answer (RETURN :1399, task T4/T7; `Classes.tla`) |
| `replication/mesh_config.rs` (746) | Reads persist's accord-authored `mesh_config` fold as relief: round cadence, page limit, trace pause, av_streams, four fountain redundancy keys (:14-60) | yes, bridge.rs:3095, scheduler.rs:430, swarm/runtime.rs:117, transit_gate.rs:156 | **MOVES TO HOST, with an edge lever.** Five of the eight keys have no consumer in 47: round cadence (no rounds), trace pause (the store's `may_receive`), and the fountain keys (the swarm is the parent's Part 1). The rest are levers. **HS-T5**: `MeshHandle::set_relief(Relief { feed_page_limit: Option<usize>, calls_admit: Option<bool> })`. The host (server) reads PERSIST `record_mesh_config_row`/fold (engine.rs:12638) and pulls the lever (memory: edge gauges, server levers). Test: "relief with no fields leaves every configured value as it was". Test: "relief never raises a value above the host's configuration" (relieve-never-expand, OLD :9-13) |
| `replication/serve_tier.rs` (391) | The serving-tier axis (owner/conferred `infra:serve`), cached, kept apart from AgentMode (:1-14) | yes (25) | **MOVES TO STORE.** It is a directory fact. Covered by RETURN Group 2's `seat_of(peer)` verb (RETURN :37, :1501) |
| `replication/retention.rs` (277) | How much of a plane a node keeps: hash-first holding for federation identities (#552/#553, :1-14) | yes (30) | **MOVES TO STORE.** What a node keeps is the storage engine's choice. Edge carries what the feed lists |
| `replication/known_hashes.rs` (483) | Hashes heard from a peer's Summary but never held, kept apart from holdings so `want = remote ∖ holdings` cannot flip (:1-14) | yes, bridge.rs:3234 | **BY CONSTRUCTION.** The new `Want` asks `has` of the store for each advertised id (NEW replicate.rs:16-18). Hearsay is never held state, because the session's backlog is not holdings |
| `replication/resolved_state.rs` (468) | A capability newtype: a send must be built from persist's resolved consent projection (#396, :1-14) | yes, bridge.rs:97 | **BY CONSTRUCTION.** The only send gate is `may_receive` at advertise and again at serve (NEW replicate.rs:12-21; `Replication.tla` NoRowSentOutsideItsAudience) |
| `replication/registry.rs` (1533) | `(remote_key, kind, role) → coordinator` dispatch, two tables (#634, :1-14) | yes | **RETIRE, superseded** by one `PeerSession` per attributed link (NEW node.rs:9-10) |
| `replication/storage_contention.rs` (137) | Re-exports verify's §Q storage-budget shapes plus B5 consumption accounting (:1-14) | **none** (only `pub mod`, mod.rs:200) | **RECOMMEND RETIRE.** No caller. The signed shapes are verify's. Storage pressure belongs to the parent's Part 1 (the store defers) |
| `replication/counting_directory_930.rs` (2332) | Test-only `FederationDirectory` wrapper counting every call (:1-14) | test only (runtime.rs:3334/3368 under `#[cfg(test)]` at :3093; pyo3.rs:12945) | **REBUILD SMALL as TL-T6**: `store_port::mem::CountingPort<S: StorePort>` counting per verb. NEW driver.rs test helpers already wrap a port (driver.rs:786-821); lift that into the mem module |
| `delivery_mode.rs` (212) | Reads the typed `delivery_mode` envelope field (persist v21.9 `EnvelopeCore`) to pick a delivery path (#411 §1, :1-14) | **none** except field_conformance.rs:1554, itself pyo3 only | **RECOMMEND RETIRE.** It reads a JSON envelope field, and the envelope is retired (CLEAN_MESH §5.2) |
| `touch_claim.rs` (963) | Builds and signs a `SignedTouchClaim` (`fresh_as_of` liveness floor) and submits via `put_touch_claim` (#411 §2, :1-14) | pyo3 only (pyo3.rs:2478, 2510) | **MOVES TO STORE/HOST.** Persist owns every row producer (§5.1a). A liveness claim is a row the host signs. Edge's gauge for it is `peers()`/peer reach (HS-T1) |
| `read_caller.rs` (222) | Credits each persist read to an edge call site via persist's caller scope (#971, :1-21) | yes (86) | **REBUILD in the adapter as TL-T5.** Labels per port verb and caller (`edge.replicate.feed`, `edge.replicate.may_receive`, `edge.peer.node_at`, `edge.tap.since`). The driver sets a task-local site, and `store_port/persist.rs` wraps each engine call in PERSIST `observe::caller_scope` (engine.rs:1156). Bound: at most 32 labels (persist's `MAX_CALLER_LABELS`). Test: "every engine read made by a replication session is credited to an edge label" |

---

### 2. Host surface

The new top level already gives the host `peers()` (link list with state and age), `metrics_snapshot()` (every counter), `own_destination()`, `on_request`/`request` and `shutdown` (NEW node.rs:786-1000).

| Old | What it did | Callers | Disposition |
|---|---|---|---|
| `transport/peer_reach.rs` (279) + `Edge::peer_reach` | Pure decision: Live / Dialable / Unreachable from facts gathered in order: live attributed link, a path to a dial candidate, then the transit-pair read (:1-11) | edge.rs:2552, reticulum.rs:11118, pyo3/uniffi | **REBUILD as HS-T1**, below |
| `transport_stats` / `link_list` (OLD reticulum.rs:8299, 9186) | Per-interface stats snapshot (registration-time, not live, :8290-8297); link list behind `ffi-uniffi` | edge.rs:5572; `link_list` uniffi only | **`link_list` is BY CONSTRUCTION** = `MeshHandle::peers()` (NEW node.rs:950). **`transport_stats` is REBUILT in HS-T2** |
| Device facts for shaping | DeviceState, class, battery and foreground (LSH:812-958) | via UniFFI | **COVERED: RETURN Group 2** a.5/c.5 (`BudgetClass`, "host policy, not core", RETURN :974, :1287) |
| Suspend / resume | Close every link first, then announce on resume (leviculum#90) | | **COVERED: RETURN Group 1 F17/H15, task H-T10** |
| `store_open.rs` (117) | Opens a file-backed persist store with the reader pool off on iOS until proven (persist#1261, :1-18) | edge.rs:8887 | **MOVES TO HOST.** In 47 the library receives an open engine (`PersistStore::new(Arc<Engine>)`, s47/adapter persist.rs:69-70) and never opens one. The iOS default goes into the host's open path, or into persist. One line in the adapter's docs says so |
| Seeder bridge (`tests/seeder_bridge.rs`; `record_announced_peer`) | An announced peer recorded as a non-canonical, untrusted bookmark so the server lists it (`GET /v1/federation/peers`) | **yes, production**: reticulum.rs:23873 → verify.rs:1360-1368 | **MOVES TO HOST through HS-T3** (announce events). The host records the bookmark through persist itself. Edge decides and stores nothing |

**HS-T1: `MeshHandle::peer_reach(&PeerRef) -> PeerReach`.**
- The shape is `enum PeerReach { Live { path: PathKind }, Dialable, Unreachable }`, with `PathKind` from RETURN Group 3 (`Neighbour | Forwarded{hops} | Direct | Unknown`). It is the same type the calls design's `Call::reach` uses (CALLS C.8).
- Facts, in the old order (OLD peer_reach.rs:7-11):
  - an attributed link in `links`;
  - else the dialer knows a destination for the peer and the layer has a path;
  - else exactly one `node_route` read.
- A pure `fn decide(facts: ReachFacts) -> PeerReach` is lifted from OLD peer_reach.rs.
- Tests:
  - "a peer with an attributed link is Live and costs no store read";
  - "a peer whose route is held but with no path is Dialable";
  - "a peer with no route is Unreachable".
- Depends on Group 3 T1 (`path_of`) and the hub H-T9.

**HS-T2: transport stats.**
- `LinkLayer::stats(&self) -> Option<LayerStats>` defaults to `None`. `RnsLink` fills it from leviculum's `transport_stats()` (forwarded and shed counters are already read at OLD reticulum.rs:8243, 12384), plus per-interface bytes where leviculum exposes them.
- `MeshHandle::transport_stats()` returns it beside `metrics_snapshot()`.
- Test: "the in-memory layer reports None and the mesh still starts".

**HS-T3: the event stream replaces `events.rs`** (section 3).

**HS-T5: relief levers** (section 1.2, mesh_config).

**What a phone links in 47** (ledger finding 4): the Rust `MeshHandle`. There is no UniFFI. That is the owner's to confirm. This fork only notes that every host surface above is plain Rust.

---

### 3. Telemetry

| Old | Disposition |
|---|---|
| `events.rs` (787), the network event bus (#34): one broadcast per category (path, resource, trust); emitted at edge.rs:3290, 7077, 7146, 7823, 7907; consumed by Python async iterators (:1-18) | **REBUILD as HS-T3, small.** `MeshHandle::events() -> broadcast::Receiver<MeshEvent>`, `MESH_EVENT_CAPACITY = 1024`, lagging receivers drop (never back-pressure the runtime). `enum MeshEvent { LinkUp{peer, destination, initiator}, Attributed{peer}, LinkDown{peer, cause: &'static str}, Announced{destination, app_data_len}, PathChanged{peer, path} }`. Emitted from the node hub (RETURN H-T9), which already fans these out. Resource events are gone (there are no Resources). Tests: "a subscriber that never reads does not slow a link coming up"; "an announce reaches the host as one Announced event" (this also carries the seeder bookmark) |
| memo_reads / structure_sizes gauges (45.1.9; observability.rs:2123-2253, pyo3.rs:3354-3385) | **memo_reads: RETIRE** with the memos. **structure_sizes: REBUILD inside TL-T7**: every bounded table in the new cores reports `(label, len, cap)` through `metrics_snapshot` (dialer peers, retry sets, feed-tap ring, pending requests, fragment reassembly, admit tables). Test: "every table with a bound reports its length and its bound" |
| `read_caller.rs` | TL-T5 (section 1.2) |
| Counting directory (#930) | TL-T6 (section 1.2) |

---

### 4. Transport rows not covered by RETURN_DESIGN

| Old | Check against RETURN | Disposition |
|---|---|---|
| Frame carried as a Resource on a reverse-path link (#722; RET:456/820) | **Covered.** RETURN F4 (:193-209) and c.6 (:756-757): "The new layer sends no Resources". It is #537-moot (:444), with fragmentation through CFRG (NEW rns.rs:30-34, 595-637) | **BY CONSTRUCTION** (finished design). The parent's Part 1 must still size chunk frames against the one-message-at-a-time per-link gate (NEW rns.rs:619-620) |
| `announce_suppression.rs` (345): should this destination be announced mesh-wide; installs leviculum `AnnounceControl` (:1-18) | **Partly covered.** RETURN F1/H1 covers "a seated canonical always announces" and "unannounced at self" placement; group-scoped destinations are not covered. Production at reticulum.rs:2799, 4256 | **Node destination: covered** (RETURN F1; `own_route`/host config). **Scope destinations: the other fork's hidden-groups design** (never announced, by construction there) |
| `transport/relay_tier.rs` (439): (1) roster relays first: a relay the destination was heard through that shares a room or is a consented contact, fewest hops, then a seeded draw, one establish attempt each, canonical last (:3-24); (2) `ForwardAdmission`, a relay's C2 rule for links it forwards, with per-link token buckets, a commit fraction of capacity, never-shed exemptions, and a 1 s refresh feeding `edge:transit_pps` (:25-45) | **Not covered** (grep of RETURN for relay tier, roster relay, connect_via: no hits). Production, default on (reticulum.rs:2327) | **REBUILD as RE-T4** (one paragraph below) |
| Network event bus | — | HS-T3 |

**RE-T4: `mesh::relay`, a pure core.**
- `fn order(routes: &[RelayRoute], eligible: &dyn Fn(&[u8;16]) -> Option<PeerRef>, seed: u64) -> Vec<RelayCandidate>` is lifted from OLD relay_tier.rs:55-104.
- **Eligibility is a store answer, not edge's.** It needs a new port verb, `async fn may_carry(&self, relay: &PeerRef, for_peer: &PeerRef) -> Result<MayReceive, PortError>`: the relay shares a room with this node or is a consented contact. The old `direct_standing` was an edge-side computation, and rule 4 deletes it. The verb answers `Waiting` on `Unavailable`, and `Waiting` means "not eligible now, canonical path", never refused.
- `ForwardAdmission` is lifted whole. It is already pure, answers from its own ledger, and installs on leviculum's `forward_meter`. Its refresh reads leviculum, not the store.
- Bounds: `TOP_N = 10` (:184), one establish attempt per relay, ledger bounded by leviculum's link table.
- Dependencies:
  - leviculum `relay_routes`/`connect_via`/`forward_meter` at the pin (RETURN cites leviculum `1af9a23e`; confirm the three survive);
  - RETURN H-T9 (hub);
  - Group 3 D16 (one link per peer: a relayed dial is still the one link).
- Tests:
  - "with a roster relay heard, the dial goes through it before the canonical";
  - "an ineligible relay is never tried";
  - "two diallers with the same view spread over two equal relays";
  - "a forwarded link past the commit fraction is refused, but an exempt destination is still admitted";
  - "the canonical tier never closes forwarding" (OLD :36-44).
- **NO MODEL**: the property is HerdResistance (equal-hop relays are chosen uniformly under seeds). The wrong variant always picks the first.

---

### 5. Tools

State on `work/47.0` and `s47/peer`:
- `.github/workflows/bench.yml` and `bench-mesh.yml` remain.
- `benches/`, `bench-mesh/`, `src/bin/edge_node.rs`, `src/bin/emit_edge_extras.rs`, `src/manifest.rs`, `src/debug/` and `tests/log_citations.rs` are gone.
- `tools/log_citations.py` remains.
- The `debug-tools` Cargo feature remains (work/47.0 Cargo.toml:543-552, 1014).

| Old | Disposition |
|---|---|
| Benches + icount gate (benches/*, 20 files; icount.rs:1-30 gates `canonicalize_envelope_for_signing`, JSON) | **REBUILD, TL-T1.** Same workflow, new subjects: `frame` encode/decode of a full `Have` and a 1 MiB `Row`; `seal`/`open` Channel and Datagram; one `PeerSession` step over a 64-item page; the call chunk path (`call::wire::parse_chunk` + trailer verify); the shaper's cell. The calibration anchor stays (benches/calibration.rs). Wall-clock: an in-memory 3-node convergence of 10k rows. The old subjects (envelope, HTTP, fountain, inline text) retire with their code. Test: "the icount job fails when a subject's instructions grow past its threshold" |
| Multi-container mesh harness (`bench-mesh/` + `src/bin/edge_node.rs`, 6854 lines) | **REBUILD, TL-T2, first of the tools (per the plan).** A new `src/bin/edge_node.rs`, small: config file → persist engine (or the mem store) → `RnsLink` → `Mesh::start`, with a scripted scenario (publish N rows, join a room, place a call) and JSONL results on stdout. Lift `bench-mesh/compose.yaml`, `run.sh` and `census.py` (the census reads this run's results only; memory: evidence dir = this run only). The old binary's `content_occurrence` provisioning (edge_node.rs:2467-2516) moves to the scenario's host code. Pass criteria name the row (memory: leg pass criterion names the row) |
| Build manifest extras (`manifest.rs` 58 + `emit_edge_extras.rs` 139) | **REBUILD, TL-T3.** JSON stays allowed: it is a local CI file, not the mesh (CLEAN_MESH §2 rule 1). Drop `supported_schema_versions` (an allowlist; rule 6). Carry `enabled_features`, the persist pin, the verify pin, the leviculum pin, and the frame magics and versions (`FRAME_VERSION`, the `CMHL..CRSP` list, `CLNK` v1, `CCAL`) |
| Log citations test (#875) | **REBUILD, TL-T4: restore `tests/log_citations.rs` as is** (23 lines, OLD). The script survives. Gate it in the source-scan lane (memory: gate source-scan suites) |
| Debug panic logger (`debug/mod.rs`, 221) | **RECOMMEND RETIRE plus delete the dangling feature.** It served the Python cohabitation harness and `tools/race_repro.py` (:1-14), and both go with the Python binding. A Rust host installs its own panic hook. Delete `debug-tools`, `backtrace` and `libc` (work/47.0 Cargo.toml:543-552, 1014, 1272-1284), and `tools/race_repro.py`/`debug_attach.sh` if they are dead. Loss: none for a Rust host |
| — | TL-T5 caller labels, TL-T6 CountingPort, TL-T7 structure sizes (sections 1 and 3) |

---

### 6. The probably-dead list

| Item | Production callers at 138f5afa | What a host loses | Disposition |
|---|---|---|---|
| `multimedia.rs` (384), the v0.20 tier: contribution `subject_kind` (takedown, key grant), `legal_basis` vocabulary, `BlobBody::External` (`ExternalRefWithAcl`), L1-as-CDN prefetch (:1-14) | edge.rs:8458-8543, 9896: the JSON envelope's contribution dispatch. CDN prefetch is a stub and off by default (`l1_cdn_edge_enabled: false`, edge.rs:657) | The takedown fast-path priority and the external-ref row kind. Both are row kinds, so the store and host own them | **RECOMMEND RETIRE.** Its only caller is the envelope dispatcher, which is retired. A takedown is a row; its priority is `send_class` (RETURN Group 2) |
| `emission/*` (Poisson cells, budget, fragment, scheduler) | **yes**: transport/link_shaping.rs:41 | — | **NOT DEAD. COVERED by RETURN Group 2 S4/S5** (`Shaper`, `Shaper.tla`) |
| `directory_cache.rs` + `directory_cache_driver.rs` (§3.3 v6) | **none**: only lib.rs:92-96, 378-382 exports. bridge.rs:8105 says it "is not wired in production" | Nothing | **RECOMMEND RETIRE.** The store holds the directory |
| `holonomic/aggregation.rs`, `multiplicity.rs` | pyo3 only (pyo3.rs:10020, 10067-10072); `multiplicity::resample_nearest` in the realtime_av fountain codec (retired, CALLS §0.9) | The Python pyramid helpers | **RECOMMEND RETIRE** |
| `holonomic/consent_decay.rs` | Scheduler run by the host (pyo3); edge.rs:2827-2841 only holds a shutdown sender; feature `holonomic-consent-decay` | Nothing in edge | **RECOMMEND RETIRE** (consent decay is the store's rule over rows, if anyone's) |
| `holonomic/converged_view.rs` | edge.rs:1432, 2803 (`swarm_convergence`), tied to the fountain swarm | The swarm's convergence reading | **Follows the parent's swarm verdict (Part 1).** Retire if the swarm retires |
| `holonomic/deterministic_topology.rs` (2134) | field_conformance.rs:1406-1468 (pyo3 only), swarm/diversity.rs:68 (swarm), realtime_av_alm/sim.rs (`#[cfg(test)]`, realtime_av_alm/mod.rs:89-90) | Nothing live | **RECOMMEND RETIRE.** Superseded by CALLS C.7 (the capacity-first ALM controller, lifted) |
| `holonomic/wholeness_witness.rs`, `witness_chain_split.rs`, `recursive_trust_bootstrap.rs`; `conformance_vectors/19*` | Doc references only (cohort_scope.rs:73); witness_chain_split and recursive_trust_bootstrap have 0 callers | Nothing | **RECOMMEND RETIRE**, and delete the orphaned JCS vectors (rule 1) |
| `holonomic/fountain_defaults.rs` | blob_swarm/durability.rs, swarm/runtime.rs, mesh_config.rs | — | **Follows the parent's swarm verdict** |
| `detector/*`, the probe-pattern observer (Counter-RII): rolling counters over inbound envelope shapes, emits `edge_detection_event` rows (:1-25) | Wired in edge.rs:9331-9340 but **off by default** (`probe_pattern_observer_enabled: false`, edge.rs:615). Turned on only by pyo3 (pyo3.rs:9383, 7894) | Lens's joint-correlation edge signal | **RECOMMEND RETIRE for 47.0.** Its input (envelope message shapes) and output (JSON rows that edge produced) both break rules 1 and §5.1a. If lens still wants it: the host reads `metrics_snapshot` per peer and produces the row itself |
| `role_matrix_gauntlet.rs` (602) | **0** (a private `mod` at lib.rs:78, tests only) | Nothing | **RECOMMEND RETIRE.** Its axes (AgentMode, serve tier) are gone |
| `field_conformance.rs` (2181), the #411 §5 manifest-driven harness | pyo3 only (pyo3.rs:11034, 11044) | The Python conformance entry | **RECOMMEND RETIRE.** Its subject is persist's JSON `field_processor_matrix` over envelope fields; 47 has no envelope fields. CIRISConformance stays the cross-artifact suite |
| `contextual_integrity.rs` (919), the delivered-and-why record | transport/lxmf_serve.rs:122 (LXMF retired); swarm/scope.rs:1694 is inside `#[cfg(test)]` (:1050) | Nothing | **RECOMMEND RETIRE** |
| Seeder bridge | **yes**: reticulum.rs:23873 | The server's untrusted peer list | **NOT DEAD. MOVES TO HOST via HS-T3** (section 2) |
| `key_boundary.rs` (325), JSON wire form | messages/mod.rs:17 (the JSON message set), family_gates.rs:499, field_conformance.rs:1724; "wire types only, no enforcement" (:1-8) | Nothing | **RECOMMEND RETIRE** with the envelope (the other fork covers the trust side) |
| `cohort_scope.rs` (513), JSON wire form | **yes**, 199 refs across envelope, blob, MLS, A/V and replication paths | — | **The JSON wire form: RETIRE** with the envelope. Every use becomes the store's audience answer (`may_receive`/`audience`) or the room key's name. Nothing to port |
| `cc_namespace.rs` vectors | other fork | | |

---

### 7. Rooms, chat and MLS rows

These are ruled: edge owns room cryptography (`rooms`), persist owns every row producer, the server signs and wires, and there is no MLS on day one (CLEAN_MESH §5.1a).

| Row | Old | Disposition |
|---|---|---|
| Chat producers and the seal (`chat.rs`, 2992) | Vocabulary, row producers and the seal under the room key | **SPLIT.** The seal is **BUILT** on s47/rooms (`rooms::keys`: chat key HKDF `CEG-chat-key/1`, random nonce, keys.rs:13-18). The producers **MOVE TO STORE** (persist emitters, server signs) |
| Room roster producers (`community_roster.rs`, 1157) | Cosigned roster change; called only by membership.rs:781-807 | **MOVES TO STORE** (producer). The roster answer edge needs is `room_member` (CALLS C.2) and `may_receive` |
| Membership by consent (`membership.rs`, 989) | Proposal, acceptance, widening, NeedsCosign | **MOVES TO STORE** (producers and doors, CLEAN_MESH §3 door order) |
| Membership reaches a stranger invitee (#756) | Stranger reach of a proposal | **BY CONSTRUCTION + ruled.** Private-room invitations ride the sealed envelope with the forwarder mailbox (§5.1a "edge carries four things"), and they are never rows. The stranger's door is first contact (the other fork) |
| Edge-side MLS (`mls/*`), state at rest, rejoin, boot (#676) | Persistent per-cohort group, welcome wrap, archive mode, scope state | **CARRIED, unwired** on s47/rooms (`src/rooms/mls/{group,state,welcome_wrap,archive_mode,crypto_panic}.rs`, not imported by `keys`, mod.rs:1-3). **Not day one** (ruled). Its return is an owner ruling, not a task |
| openmls panic isolation + KeyPackage gate (RUSTSEC-2026-0330/0331) | `mls/crypto_panic.rs` | **CARRIED** with MLS (`rooms/mls/crypto_panic.rs`). It must come back the moment MLS is wired; there is no other caller |
| Content-encryption occurrence (`content_occurrence.rs`, 922) | Provisions an engine occurrence with encryption pubkeys from a seed; callers only bin/edge_node.rs:2467-2516 | **MOVES TO STORE/HOST.** It is a row producer (persist) signed by the host. Grants use `RecipientKey` X-Wing (rooms keys.rs:88-115). The harness scenario (TL-T2) provisions it host-side |
| Chat harness DX compile-pin (docs/CHAT_HARNESS_INTEGRATION.md) | A doc pinning the Python chat harness | **RECOMMEND RETIRE** with the Python binding. The server's integration doc replaces it |
| Group content on blobs, large files, rename, receipts, family/self rooms | — | Parent's Part 1 / the other fork (hidden groups) |

---

### 8. Build tasks (this part)

| Id | Output | Depends on |
|---|---|---|
| RE-T1 | `StorePort::changes()`, `ChangeMark`, mem adapter; `AdmittedWake` and `store_changed()` replaced; Waiting retries on the mark | s47/adapter; persist ask (admission/audience watch) |
| RE-T2 | `mesh::feed_tap` (ring 4096) + `may_receive_many` | RE-T1 |
| RE-T4 | `mesh::relay` (roster relays first, `ForwardAdmission` lifted) + `may_carry` port verb | RETURN H-T9, Group 3 D16, leviculum relay_routes/forward_meter at the pin |
| HS-T1 | `MeshHandle::peer_reach` + pure `decide` | Group 3 T1 (`path_of`), H-T9 |
| HS-T2 | `LinkLayer::stats` + `MeshHandle::transport_stats` | none |
| HS-T3 | `MeshHandle::events()` broadcast (`MeshEvent`) | H-T9 |
| HS-T5 | `MeshHandle::set_relief(Relief)` | none |
| TL-T1 | benches + icount on new subjects | the cores they measure |
| TL-T2 | `src/bin/edge_node.rs` + bench-mesh lifted | Mesh::start, the persist adapter |
| TL-T3 | manifest extras + emitter | none |
| TL-T4 | `tests/log_citations.rs` restored | none |
| TL-T5 | caller labels in the persist adapter | s47/adapter |
| TL-T6 | `store_port::mem::CountingPort` | none |
| TL-T7 | structure-size gauges in `metrics_snapshot` | none |

### 9. Rows → disposition (for the final table)

- Idle round costs zero store reads (#971) → **RE-T1** (+ RE-T2)
- Key-plane memo, send-set memo, one serve-cursor drain → memos **retire** (superseded by feed + may_receive); the drain → **RE-T2**
- No-route backoff per peer (#794) → **by construction + RETURN H6/F13**
- Egress class by family → **RETURN Group 2 c.8 `send_class` (T4/T7)**
- Mesh-config relief → **moves to host + HS-T5 lever**; serve tier → **store (`seat_of`, RETURN G2)**; retention → **store**; known hashes → **by construction**; resolved-state funnel → **by construction (`may_receive`)**; registry → **retire (one session per link)**
- Storage contention → **recommend retire** (0 callers)
- Counting directory (#930) → **TL-T6**
- Delivery mode field processor → **recommend retire** (0 callers outside pyo3-only conformance; envelope field)
- Touch-claim producer → **moves to store/host**
- Every store read names its caller → **TL-T5**
- memo_reads gauge → **retire**; structure_sizes → **TL-T7**
- Peer reach → **HS-T1**
- transport_stats → **HS-T2**; link_list → **by construction (`peers()`)**
- Device facts → **RETURN Group 2**; suspend/resume → **RETURN H-T10**
- iOS reader-pool default (store_open) → **moves to host**
- Seeder bridge → **moves to host via HS-T3**
- Network event bus → **HS-T3**
- Frame as Resource (#722) → **by construction (RETURN F4/c.6: no Resources)**
- Forward admission / relay tier → **RE-T4**
- Announce suppression → node: **RETURN F1**; scope destinations: **other fork (hidden groups)**
- Benches + icount → **TL-T1**; mesh harness + edge_node → **TL-T2**; manifest emitter → **TL-T3**; log citations → **TL-T4**; debug panic logger → **recommend retire** (+ delete the `debug-tools` feature)
- Multimedia tier v0.20 → **recommend retire** (only caller: envelope dispatch, edge.rs:8458)
- Poisson emission → **NOT dead: RETURN Group 2 S4/S5**
- Directory cache + driver → **recommend retire** (0 callers; bridge.rs:8105)
- Holonomic pyramid/multiplicity/wholeness/witness split/consent decay/trust bootstrap → **recommend retire** (pyo3 only or 0); converged_view, fountain_defaults → **follow the swarm verdict**
- Deterministic ALM topology → **recommend retire** (superseded by CALLS C.7; callers pyo3-only, swarm or `cfg(test)`)
- Probe-pattern detector → **recommend retire** (off by default edge.rs:615, pyo3-enabled, envelope input)
- Role-matrix gauntlet → **recommend retire** (0 callers)
- Field conformance harness → **recommend retire** (pyo3 only)
- Contextual integrity record → **recommend retire** (LXMF-only caller)
- Key boundary JSON wire form → **recommend retire**; cohort scope JSON wire form → **retire** (uses become the store's audience)
- Chat producers/seal → seal **built (s47/rooms keys.rs)**, producers **moved to store**
- Roster producers, membership by consent → **moved to store**
- Membership reaches a stranger (#756) → **by construction** (sealed envelope + mailbox, §5.1a) + first contact (other fork)
- Edge-side MLS, state at rest, openmls panic isolation → **carried unwired on s47/rooms; not day one by ruling** (returns with MLS)
- Content-encryption occurrence → **moved to store/host**
- Chat harness pin → **recommend retire**

Not found: a persist admission/audience watch at 76ec0c57 (searched `watch::Receiver`, `subscribe`, `changes` in `src/`: only disk pressure, lifecycle and detection events), so RE-T1's persist side is an ask.

---

# The table: every UNACCOUNTED ledger row and its disposition

Rows in LG §1 order. "By RD/CD x" means a finished design covers it. Task ids: `B-T*` Part 1; `HG-T*`, `FC-T*` 2A; `RE-T*`, `HS-T*`, `TL-T*` 2B; `H-T*`, Group 2 `T*`, Group 3 `T*` are RD's.

| # | Ledger row (LG §1) | Disposition | Evidence or task |
|---|---|---|---|
| 1 | Announce-suppression policy, AnnounceControl | Node destination: by RD F1/H1. Scope destinations: by construction (never announced, 2A H-R2) | RD F1; 2A §2.1 |
| 2 | Federation directory cache + anti-entropy driver | Recommend retire | 0 callers: `OLD bridge.rs:8103-8106` "not wired in production"; lib.rs exports only |
| 3 | Frame carried as a Resource on a reverse-path link (#722) | By construction | No Resources in the new layer (RD F4, c.6); chunks are pieces (Part 1 B.1) |
| 4 | Forward admission / forward meters (relay tier) | Rebuild: RE-T4 (+ `may_carry` verb) | Production, default on (`OLD reticulum.rs:2327`) |
| 5 | Link pool, idle reuse, dial semaphore (#531/#532) | By RD F4 (pools dropped; one link per peer; dial cap) | `NEW dialer.rs` rules 1-2 |
| 6 | Link plane separation (#728) | Rebuild: HG-T3/T4/T5 | 2A H-R6/H-R7 |
| 7 | Network event bus | Rebuild: HS-T3 (`MeshHandle::events()`) | 2B §3 |
| 8 | Multimedia tier transport (#52) | Recommend retire | Only caller the envelope dispatch (`OLD edge.rs:8458-8543`); CDN prefetch a stub, off (`edge.rs:657`) |
| 9 | Route-fetch backoff per destination (#993) | By construction (no route fetch) + RD H12 (H-T3) | RD §(b) H12 |
| 10 | Decapsulation off the event loop, admission caps (#947) | By RD H8/H9 (H-T7, H-T8) | RD c.3 `mesh::admit` |
| 11 | PQC anchor: commitment binds the dialled key record (#964) | Rebuild: FC-T1 (+ `key_commitment` verb) | 2A §4.1 |
| 12 | Community Poisson emission discipline | Not dead: by RD Group 2 S4/S5 | Production schedule of link shaping (`OLD transport/link_shaping.rs:41`) |
| 13 | Scope privacy substrate | Destination half: HG-T1. Record/symbol re-exports: recommend retire | Only other caller PyO3 (`OLD ffi/pyo3.rs:11012-11185`) |
| 14 | Scope-native addressing (hidden groups, #499) | Rebuild: HG-T0..T7, derived from the room key | Production caller `CIRISServer src/compose.rs:6122` |
| 15 | A scoped body rides the identity link one hop (#718) | By construction; carrier choice HG-T2; witness HG-T7 | 2A H-F2 |
| 16 | Idle round costs zero store reads (#971) | Rebuild: RE-T1 (`changes()` watch) + RE-T2 | `NEW driver.rs:105-135` wake misses host writes; `replicate.rs:597-616` timer retries |
| 17 | Key-plane memo, send-set memo, one serve-cursor drain | Memos: retire (rule 4 removes their computation). Drain: RE-T2 `feed_tap` | 2B §1.2 |
| 18 | No-route backoff per peer (#794) | By construction (no per-plane rounds) + RD H6/F13 | 2B §1.2 |
| 19 | Egress class FIRST/BULK by row family | By RD Group 2 c.8 `send_class` (T4/T7) | Store answer, no parse |
| 20 | Mesh-config relief, serve tier, retention, known hashes, resolved state, registry | Relief: moves to host + HS-T5 lever. Serve tier: store (`seat_of`). Retention: store. Known hashes, resolved state: by construction. Registry: retire | 2B §1.2 |
| 21 | Storage contention consumption | Recommend retire | 0 callers (only `pub mod`, `OLD replication/mod.rs:200`) |
| 22 | Counting directory (#930) | Rebuild small: TL-T6 `CountingPort` | 2B §1.2 |
| 23 | Delivery mode field processor | Recommend retire | No caller but PyO3-only field conformance; reads an envelope field |
| 24 | Touch-claim producer | Moves to store (producer) and host (signs) | PyO3-only callers (`OLD pyo3.rs:2478, 2510`) |
| 25 | Chat producers and the seal | Seal: built (`s47/rooms keys.rs`). Producers: moved to store | CM 5.1a ruling |
| 26 | Room roster producers | Moved to store | CM 5.1a |
| 27 | Membership by consent | Moved to store | CM 5.1a, §3 door order |
| 28 | Membership proposal reaches a stranger (#756) | By construction (sealed envelope + forwarder mailbox, CM 5.1a) | `s47/mail` CSEV frames |
| 29 | Edge-side MLS | Carried unwired on `s47/rooms`; not day one by ruling; returns only by an owner ruling | `s47/rooms src/rooms/mls/*`, not imported (mod.rs:1-3) |
| 30 | MLS state at rest, rejoin, boot (#676) | As row 29 | as above |
| 31 | openmls panic isolation + KeyPackage gate | Carried with MLS; must come back the moment MLS is wired | `s47/rooms src/rooms/mls/crypto_panic.rs` |
| 32 | Content-encryption occurrence (#599) | Moves to store (producer) and host | Only caller `OLD bin/edge_node.rs:2467-2516` |
| 33 | Group content on blobs (#586) | Moves to store; pointer becomes the store's descriptor bytes | Part 1 A.1; B.5 `finish_blob` |
| 34 | Large files: chunk DAG pull, range read, publish from a stream, multi-GiB | Rebuild: B-T1..B-T9 | Part 1 B, C, D |
| 35 | File rename; name opens only with its bytes | Moves to store (`redescribe`, sealed descriptor) + host (signs `supersedes`); bytes plane unchanged by construction | Part 1 A.2 item 10, B.6; adapter test in B-T8 |
| 36 | Delivery receipts for files (CC 5.3.3.6) | Lift with cuts: completion event (B-T7); producer to store; host signs; re-offer suppression by construction | Part 1 A.2 item 13 |
| 37 | Family room and self room | Moves to host (mint policy) + store (rosters); creator race by construction | 2A §2.4 |
| 38 | Contextual integrity record | Recommend retire | Only caller LXMF (`OLD transport/lxmf_serve.rs:122`), retired |
| 39 | Chat harness DX compile-pin | Recommend retire | Python harness retired with the binding |
| 40 | Adaptive multi-peer chunk scheduler | Lift with cuts into B-T5 | `OLD blob_swarm/mod.rs:83-282, 1762-1790` |
| 41 | Pull on attestation; parked pull woken by scope install / by key (#601, #779) | Pull: rebuild as the `owed_blobs` scan (B-T7) + B-T5. Wake: by construction over RE-T1's mark | Part 1 A.1 |
| 42 | Store gate, persist-backed store policy, gated serve door (#581, #587) | Moves to store: `blob_plan` (accept) and `may_serve_blob` (serve); asks P1-P4 | Part 1 B.5 |
| 43 | Revocation at the bytes plane (CC 2.3) | Serve and eviction: moves to store. Fetch-side abort on a holder's word: retired (the weakness). Rule B.8 | B-T5 test "the pull ends only when its own store answers No" |
| 44 | Blob-meaning invariant | Moves to store, inside `may_serve_blob` (the row must cite the blob) | B-T2 test; adapter B-T8 |
| 45 | Durability at every tier for self/family files (#763) | Moves to store; held shut; returns with no library change via `owed_blobs` / `holders_of` | Part 1 C.3 |
| 46 | Scope-native blob addressing | Addressing: HG-T6 (`ScopeRoute::carrier` behind `WantLink`). Arrival-scope serve gate: retired | 2A; Part 1 B.2 |
| 47 | Fountain swarm runtime, rarest-shard retention, holdings publication, diversity eviction | Recommend retire | No production caller (`OLD edge.rs:2761` test-only callers); wire kind retired (`messages/mod.rs:236-262`) |
| 48 | Holder downweight after misses | Recommend retire | `filter_holders_with_policy` / `record_miss` have no caller outside `reticulum.rs` and tests; per-pull strikes in B-T5 |
| 49 | CEG content discipline (consumer full-SHA verify, holder TTL) | Verify: by construction (B.4 step 5 + the store's write check). Holder TTL: store (`holders_of` lists live holders) | Part 1 B.4 |
| 50 | Deterministic ALM topology | Recommend retire; superseded by CD C.7 | Callers PyO3-only, swarm, or `cfg(test)` (2B §6) |
| 51 | Relay serves an announced owner binding at first contact (#752) | Moves to store (`may_receive`); witness FC-T3 | 2A §4 |
| 52 | Baked canonical-genesis bootstrap | Recognition by RD c.8 `seat_of`; dials FC-T2 (+ `seat_dials` verb) | 2A §4.2 |
| 53 | Build-attestation bundle gate, CBND (#436/#437) | Recommend retire | Default Off, set only via retired PyO3; no server caller; JSON on the link; gated a save that no longer exists |
| 54 | Owned devices exchange and recover directly (#722/#682) | By construction; witness FC-T3 | 2A §4 |
| 55 | Persisted standing | By construction | Attribution by CTKX against the store's route row on every bring-up |
| 56 | Peer obligation | By RD Group 2 c.8 `obligation_of` (T4) | RD c.8 |
| 57 | Identity binding / identity model (#636) | By construction | Route row + `NodeIdentity` + destination equality (`NEW peer.rs:28-33`) |
| 58 | Key boundary, cohort scope, testimonial wire forms | Recommend retire (JSON wire forms of the envelope; uses become `may_receive`) | 2A §4, 2B §6 |
| 59 | CC namespace grammar vendored (#706) | Recommend retire; drop the orphan vectors | Test-only by its own header |
| 60 | Short Authentication String | Lift with cuts: FC-T4 (v2 only) | Server caller `CIRISServer src/federation_peers.rs:927` |
| 61 | Contact ladder | Moves to host (server); PQC half FC-T1 | ~25 server call sites |
| 62 | Invite gate | Recommend retire | `OLD invite_gate.rs:5`: no caller; none in the server |
| 63 | Holonomic pyramid, multiplicity, wholeness witness, witness split, converged view, consent decay | Recommend retire (converged view follows the swarm: retire) | PyO3-only or 0 callers (2B §6) |
| 64 | Every store read names its caller (#971) | Rebuild: TL-T5 (adapter labels) | 2B §1.2 |
| 65 | memo_reads / structure_sizes gauges | memo_reads: retire. structure_sizes: TL-T7 | 2B §3 |
| 66 | Peer reach | Rebuild: HS-T1 | 2B §2 |
| 67 | transport_stats / link_list | link_list: by construction (`peers()`). transport_stats: HS-T2 | 2B §2 |
| 68 | Log citations test (#875) | Rebuild: TL-T4 (restore the 23-line test) | Script survives in `tools/` |
| 69 | Probe-pattern observer (Counter-RII) | Recommend retire for 47.0 | Off by default (`OLD edge.rs:615`), enabled only by PyO3; envelope input |
| 70 | Field conformance harness | Recommend retire | PyO3-only callers |
| 71 | Role-matrix gauntlet | Recommend retire | 0 callers (private mod, tests only) |
| 72 | Build-manifest extras + emitter | Rebuild: TL-T3 (local JSON allowed; drop the schema allowlist) | 2B §5 |
| 73 | Debug panic logger | Recommend retire, and delete the dangling `debug-tools` feature | Served the Python harness only |
| 74 | Benches (icount gate, loopback, fan-out, rekey) | Rebuild: TL-T1 on new subjects | Workflow remains |
| 75 | Multi-container mesh harness (`edge_node`, bench-mesh) | Rebuild: TL-T2, first of the tools | Workflow remains |
| 76 | Seeder bridge | Not dead: moves to host via HS-T3 | Production `OLD reticulum.rs:23873` |
| 77 | Live-link FIFO eviction + registry mutex wedge (#508) | By RD F7 | RD Group 1 |
| 78 | A pooled link that closes under a send (#947) | By RD F4 (no pools) | RD Group 1 |
| 79 | Responder link-up timeout named (#1019) | By construction | `NEW peer.rs` rule 5, `mesh_peer_handshake_timeout` |
| 80 | No receive loop waits on the host or the store | By RD H5 (H-T8); the blob plane keeps it (B-T6) | RD; Part 1 B-T6 |
| 81 | Refused dial jittered; no-dial-candidate backoff | By RD H6/H7 (H-T6) and the dialer's seeded jitter | `NEW dialer.rs:19-21` |
| 82 | Announce offload ordering safety (#482) | By RD F15 | RD Group 1 |
| 83 | iOS/macOS store opens with no reader pool | Moves to host (the library receives an open engine) | `s47/adapter persist.rs:69-70` |

Count: 83 rows, the ledger's 83. Every row has a task, a finished design, a by-construction argument, a move to the store or host, or a recommend-retire with caller evidence; several split two ways and say both. Nothing is left unaccounted. The recommend-retire rows still need the steward to retire them by name (CM §8).

## Owed, collected

- **Rulings:** B.9 (who seals large-file chunks: store or `rooms`); CC 5.4.6 e.1 (does a direct identity link satisfy "derived address where direct" for bytes and media); `RD` e.1/e.2 (bulk-plane link on shaped device links); 2A f.1 (a first contact with no PQC anchor); the retire list above, by name, by the steward.
- **Persist:** P1-P8 (Part 1 B.5), the admission/audience watch (RE-T1), `may_carry` (RE-T4), `key_commitment` (FC-T1), `seat_dials` (FC-T2).
- **Verify and the specification authors:** V1 derived scope identity, V2 the `CEG-scope-dest/1` label (2A §2.7).
- **Specs before their tasks:** M-B `BlobPlane.tla` (Part 1); the hidden-groups spec (2A §2.6); `Replication.tla` `IdleReads` (2B §1.1); `BlobNotStarvedByRows` (B-T3).
- **Not found:** a peer-aware blob serve door, a "rows citing this blob" read, an admission watch and a file-row producer in persist 76ec0c57 (searched `engine.rs` serve doors, `replication_audience.rs`, `watch::Receiver`/`subscribe` in `src/`, `"file:` in `src/`); a receiver-driven model for the blob plane under `rules_453/` (no spec names blobs, holders or chunk pulls; only the pacer specs `BulkPacers`, `PacerBucket`, `Classes` touch bulk).
