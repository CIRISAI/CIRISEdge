# B. The link layer gap: unreliable media datagrams beside the reliable path

Paths: `lc/` = `~/.cargo/git/checkouts/leviculum-151b2aae733ae767/1af9a23/leviculum-core/src`,
`ls/` = same checkout `leviculum-std/src`. This checkout's root `Cargo.toml` is the only one
carrying `0.34.0+ciris.5`, the tag `s47/peer:Cargo.toml:930-931` pins. `cv/` =
`~/.cargo/git/checkouts/cirisverify-c10a7667d5dd97a4/d0e20f2/src/ciris-crypto/src` (v23.8.0, pinned at
`s47/peer:Cargo.toml:500`). Old tree is `138f5afa`; new is `s47/peer`.

## B.1 What leviculum already provides (nothing new is needed in leviculum)

leviculum#102 ships unordered link datagrams. Edge builds no transport of its own.

- **Send.** `NodeCore::send_unordered(&mut self, link_id, data) -> Result<(u32 /*sequence*/, TickOutput), SendError>`
  (`lc/node/datagram.rs:55-96`). It is a link DATA packet with `PacketContext::Datagram` (0xF0). The
  link-encrypted plaintext is `[sequence u32_be][payload]` (`lc/link/datagram.rs:11-17, 42-49`). It is
  sent once, with no proof, receipt or retransmit. It refuses `TooLarge` over `mdu - 4`, and it refuses
  `PacingDelay` when the interface gate is shut (`:65-83`).
- **The std facade.** `LinkHandle::try_send_unordered(&self, &[u8]) -> Result<u32, Error>` never waits
  (`ls/driver/stream/datagram.rs:44-61`; on a full action queue it returns `SendError::Busy`).
  `send_unordered` (`:31-41`) awaits room in the action queue. `try_send_unordered_as(data, MediaKind)`
  (`:114-133`) tags the datagram Audio or Video for leviculum's egress scheduler.
- **MTU query.** `ReticulumNode::link_datagram_mdu(&LinkId) -> Option<usize>` = link MDU − 4
  (`ls/driver/stream/datagram.rs:69-71`, `lc/node/datagram.rs:110-113`).
- **Receive.** `NodeEvent::LinkDatagramReceived { link_id, sequence: u32, data: Vec<u8> }`
  (`lc/node/event.rs:722-739`), emitted by `handle_datagram_packet` (`lc/node/datagram.rs:116-210`). The
  order of work there:
  1. link-decrypt (Token HMAC: only a holder of the RNS link key gets past this);
  2. leviculum's own **64-wide** replay window, `lc/link/datagram.rs:37-38 REPLAY_WINDOW = 64`, a u64
     bitmap with RFC 1982 serial arithmetic (`:83-145`);
  3. liveness and direct-link evidence;
  4. a shed when the host's event sink is down to its Channel reserve, `DATAGRAM_SINK_RESERVE = 32`
     (`:22, 186-196`).
  A datagram the window refuses counts in `DatagramStats.replayed` or `.late`. A datagram is a
  data-plane event, dropped rather than held when the consumer is behind (`event.rs:728-729`).
- **Not the same as plain link data.** `send_packet_on_link` (`lc/node/link_management.rs:1288-1330`,
  `PacketContext::None`) registers a raw receipt per packet and draws a PROVE_ALL proof. That is wrong
  for media. Use `send_unordered` only.
- **Shed on a full interface.** When an interface buffer is full, a datagram is shed (`DropReason::DatagramShed`),
  never retried, and never fed to the per-peer circuit breaker (`lc/transport.rs:821-851`).
- **Forwarding.** A forwarding seat routes a datagram like any link packet, by link id, and classes it
  Media (`lc/egress.rs:97`).
- **The punched path (Group 3 §0).** A direct link is the same link moved by leviculum onto a
  point-to-point UDP interface. Datagrams ride it with no change. The link's MTU is lowered to
  `DIRECT_LINK_MTU = 1400` (`lc/direct_link/mod.rs:32`, `lc/node/direct_link.rs:446-453`) and then
  probed down through `MTU_PROBE_STEPS = [1400, 1280, 1232]` (`lc/direct_link/wire.rs:1025`). It is
  never raised (`lc/link/mod.rs:1366-1375`). `link_datagram_mdu` follows it. An early-datagram buffer
  around the move is `EARLY_DATAGRAM_MAX = 2048` (`ls/direct_link.rs:419`).

## B.2 The numbers, verified

Link MDU is `floor((mtu − IFAC 1 − header 19 − token 48) / 16) * 16 − 1` (`lc/link/mod.rs:127-135`).
The header and token constants are at `lc/constants.rs:69, 79, 131`.

| link MTU | link MDU | Channel MDU (−6) | datagram MDU (−4) | datagram plaintext under the v2 seal (−26) | chunk frame budget (−156) |
|---|---|---|---|---|---|
| 500 (base) | 431 | 425 | 427 | **401** | **245** |
| 1400 (direct) | 1327 | 1321 | 1323 | 1297 | 1141 |
| 1280 (probe) | 1199 | 1193 | 1195 | 1169 | 1013 |
| 1232 (probe) | 1151 | 1145 | 1147 | 1121 | 965 |

**The "402 B datagram, 246 B frame budget" claim is right for the OLD seal and off by one for the new one.**
- The old v1 seal was 25 B: `1 + 8` header plus a 16 B tag (`138f5afa:src/transport/link_seal.rs:145`).
  The old limit was `link_datagram_mdu − SEAL_OVERHEAD` (`138f5afa:src/transport/reticulum.rs:691-694`),
  so 427 − 25 = **402**.
- The 156 B are the 52 B header (`CHUNK_HEADER_LEN` 48 + `CHUNK_CODEC_LAYER_LEN` 4), plus two AEAD tags
  of 16 B each, plus the 72 B trailer of an 8 B timestamp and a 64 B signature
  (`138f5afa:src/transport/realtime_av.rs:330,337,848-849`, `av_chunk_auth.rs:113-121`). So the old frame
  budget was 402 − 156 = **246**.
- The new seal is version 0x02 with a phase byte: `SEAL_HEADER_LEN = 1+1+8`, so `SEAL_OVERHEAD = 26`
  (`cv/transit.rs:1455-1459`). The new figures are **401 / 245** on a datagram.
- On the Channel path the figure is 425 − 26 − 156 = **243**. CALLS_SOTA §4.4 and the CC's "244 B at an
  MTU of 500" are v1-seal numbers; the CC number needs restating (see the open question).
- P3, folding the old outer hop AEAD into E1, removes one 16 B tag: 401 − 140 = 261.
- `mem.rs`'s `MEM_PART_SIZE = 402` (`s47/peer:src/mesh/link/mem.rs:18`) is the old number.

**Bytes on the wire for one full base datagram.** 401 plaintext + 26 seal = 427, + 4 sequence = 431,
then PKCS7 padding to 432, + IV 16 + HMAC 32 = 480, + RNS header 19 = 499 (500 with IFAC), + 28 for
UDP/IPv4 = **527 B**. The old bench measured 532 B with v1 framing
(`138f5afa:src/transport/av_call.rs:4469-4480`).

**Overhead per datagram beyond the call's plaintext:**

| Layer | Bytes |
|---|---|
| Seal | 26 |
| Sequence | 4 |
| Padding | 1 to 16 |
| Token | 48 |
| RNS header | 19 |
| IFAC | 0 or 1 |
| UDP/IPv4 | 28 |
| **Total** | about 126 to 142 |

Over a relayed path the TCP/IP and HDLC framing replace the UDP/IP 28 B.

## B.3 How the old code did it (138f5afa)

- **Send.** `realtime_av_runtime.rs:1826-1900` `send_datagram`:
  - check `datagram_limit()` (`:1721`, i.e. `reticulum.rs:691 link_datagram_message_limit`);
  - seal on `link_seal::Lane::Datagram` (`:1846`; lane `Datagram = 5`, `link_seal.rs:241`);
  - `node.link_handle(id).try_send_unordered_as(&sealed, kind)` (`:1871`). `kind` is Audio when the byte
    after the 48 B header is `CODEC_OPAQUE`, otherwise Video.
  - `Busy` or `PacingDelay` maps to `Congested`, with the frame not numbered. `TooLarge` maps to
    `ChunkTooLarge`.
  - There was no fragmenting: one chunk is one datagram. Fragmenting (`frame_fragment`, CFRG) applies to
    Channel messages only (`reticulum.rs:455-483`).
- **Receive.** `reticulum.rs:20652-20658` dispatches `LinkDatagramReceived` to `route_datagram`
  (`:18385-18440+`). It:
  1. runs a test loss seam;
  2. calls `seal_inbound(.., Lane::Datagram, ..)`;
  3. refuses a link that is not an A/V leg (`AV_INBOUND_DATAGRAM_OFF_AV`);
  4. calls `av_sink.order_datagram(link, sequence)` (`av_sink.rs:506-540`). This is a STRICT order
     filter: any datagram at or behind the newest is `Behind` and dropped, because the old outer hop
     AEAD's hop counter was already spent; a gap is reported to the hop counter;
  5. holds nothing for attribution: an unattributed responder drops the datagram.
- **Ties to delete.**
  - `CAP_LINK_DATAGRAMS = 1<<3` in the C3 CAPS (`realtime_av_alm/controller/wire.rs:90`);
  - the Channel fallback (`av_sent_datagram_fallback`);
  - the host lever `set_av_datagrams_enabled`;
  - the strict `Behind` rule and the hop-counter resync (`HOP_COUNTER_RESYNC_SLACK`), which existed for
    the double hop seal that P3 removes;
  - the separate A/V leg to a derived, announce-suppressed address. One link per peer now (Group 3 §0,
    and §0 item 2 of the return design).
  All of these described a peer's age or the old envelope.

## B.4 What the new tree lacks

- **`s47/peer:src/mesh/link.rs:103-138`.** `LinkLayer` has only reliable `send` (whole messages) and
  `part_size`. It has no datagram, no MTU for one, and no event for one.
- **`s47/peer:src/mesh/rns.rs`:**
  - `handle` maps `MessageReceived | LinkDataReceived` only (`:513-516`). `LinkDatagramReceived` falls into
    `_ => {}` and is silently dropped today.
  - All events go through one bounded `tx` with `.send().await` (`:454-456`), so a slow consumer
    backpressures leviculum's pump. Media must not share it.
  - `Rec.last` (`:236-243`) drives the idle reaper (`:563-580`) and is refreshed only by `send` and data.
- **`s47/peer:src/mesh/peer.rs`:**
  - The `LinkSeal` lives inside the pure `LinkSession`, which seals only `Lane::Channel` (`:539-559`,
    `:964`, `:1002`).
  - The per-link `LinkTask` awaits store answers inline in `pump` (`:1500-1503`), so anything routed
    through that task can wait on the store.
  - A full inbound queue closes the link (`:1365-1372`, `:1524-1528`). That is right for rows and wrong
    for media.
- **`s47/peer:src/mesh/seal.rs:215-262`.** `seal` and `open` take any `Lane`, so the Datagram lane needs
  no new code. Per frame:
  - `seal_frame` derives the per-direction key with HKDF on every call (`cv/transit.rs:1564-1585`), which
    is microseconds at media rates;
  - the nonce is `lane ‖ 0x000000 ‖ counter u64_be` (`cv/transit.rs:1537-1543`);
  - the AAD is `0x02 ‖ lane ‖ phase ‖ link_id` (`:1545-1553`);
  - the window is `REPLAY_WINDOW = 128`, a u128 bitmap per lane, moved only by frames that opened, and
    shared across phases (`cv/transit.rs:1461, 1645-1683`).
  edge cannot change the 128: it is upstream's and fixed by the known answers (`seal.rs:23-27`).

## B.5 Additions

### `mesh::link`

```rust
/// One datagram that arrived. `seq` is the layer's per-link sequence (leviculum's).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram { pub link: LinkHandle, pub seq: u32, pub bytes: Vec<u8> }

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DatagramError {
    /// The interface or action queue has no room now. Nothing was numbered. Drop the frame.
    #[error("datagram: congested")] Congested,
    /// Over `datagram_mtu`. `max` is the current limit.
    #[error("datagram: too large")] TooLarge { max: usize },
    #[error("datagram: link closed")] Closed,
    #[error("datagram: unsupported")] Unsupported,
}
// tokens: link_datagram_congested / _too_large / _closed / _unsupported

#[async_trait::async_trait]
pub trait LinkLayer {
    // ... existing methods, plus Group 3's path_of / propose_direct / ... ...

    /// The largest payload `try_send_datagram` takes on `link` now. It only falls over a link's
    /// life (a move onto a punched path). `None` once the link is closed.
    fn datagram_mtu(&self, _link: LinkHandle) -> Option<usize> { None }

    /// Send one unordered, unreliable datagram. NEVER waits, and is sync so the media hot path
    /// holds no await. Returns the layer's sequence number.
    fn try_send_datagram(&self, _link: LinkHandle, _bytes: &[u8]) -> Result<u32, DatagramError> {
        Err(DatagramError::Unsupported)
    }

    /// The datagram stream, separate from `take_events` so media never waits behind reliable
    /// messages or backpressures them. Taken once; `None` after that.
    fn take_datagrams(&self) -> Option<mpsc::Receiver<Datagram>> { None }
}
```

Defaults keep existing layers compiling.

### `mesh::rns`

- **The datagram channel.** `Inner` gains `dgram_tx: mpsc::Sender<Datagram>` (capacity
  `RNS_DATAGRAM_QUEUE = 1024`, node-wide).
- **The receive arm.** `handle` gains:
  `NodeEvent::LinkDatagramReceived { link_id, sequence, data }`
  1. look up `table.by_id`, never `ensure`; an unknown link drops and counts `link_datagram_unknown_link`;
  2. refresh `rec.last`, so a link carrying only media is not idle-reaped (this is Group 3's "reaper
     exemption under a call", for free);
  3. `dgram_tx.try_send(..)`; when the channel is full, drop and count `link_datagram_shed`. Never await.
- **`try_send_datagram`:**
  1. take the id from the table and refresh `rec.last`;
  2. call `self.inner.node.link_handle(&id).try_send_unordered(bytes)`, untagged and not the `_as`
     variant (rule R1 below);
  3. map the errors. `Error::Send(Busy | PacingDelay{..})` is `Congested`. `Error::Send(TooLarge)` is
     `TooLarge { max: link_datagram_mdu }`. `NotRunning`, `NoLink` and `LinkFailed` are `Closed`.
  `ReticulumNode::link_handle` is a plain constructor (`ls/driver/mod.rs:3402`); cache the
  `NodeLink` in `Rec` if profiling asks.
- **`datagram_mtu`** is `node.link_datagram_mdu(&id)`.
- **Fragmenting.** Datagrams are never fragmented, and the `FRAGMENT_MAGIC`/`NAK_MAGIC` prefix check does
  not apply: datagrams never enter the reassembler.

### `mesh::peer`

Datagrams bypass the ordered frame channel and the link task.

- **Share the seal.** `type SharedSeal = Arc<std::sync::Mutex<LinkSeal>>`. `LinkSession` holds it.
  Every `seal`, `open` and `rekey` call is sync and short, and never held across an await. `FrameOpener`
  is one upstream object for all lanes and phases, so the seal cannot be split per lane. It is shared
  instead.
- **New `LinkUp` fields:**

```rust
pub struct LinkUp { /* ...existing... */
    /// Media out on this link (sealed on Lane::Datagram).
    pub media: MediaPort,
    /// Media in, opened. Bounded; a full queue drops, never closes the link.
    pub media_in: mpsc::Receiver<MediaIn>,
}

#[derive(Clone)]
pub struct MediaPort { link: LinkHandle, layer: Arc<dyn LinkLayer>, seal: SharedSeal,
                       gate: Arc<AtomicU8> /* Closed | NotReady | Open */, stats: Arc<PeerStats> }

impl MediaPort {
    /// Plaintext room in one datagram now: `layer.datagram_mtu(link) - SEAL_OVERHEAD`
    /// (401 at MTU 500).
    pub fn max_plaintext(&self) -> Option<usize>;
    /// Seal on Lane::Datagram and hand to the layer, both under the seal lock, so the seal
    /// counter order equals the layer's sequence order. Never waits.
    pub fn try_send(&self, plaintext: &[u8]) -> Result<u32, MediaSendError>;
}

#[derive(Debug)]
pub struct MediaIn { pub link_seq: u32, pub bytes: Vec<u8> }

pub enum MediaSendError { NotReady, Congested, TooLarge { max: usize }, Closed, Seal(SealError) }
```

- **The receive path.** `run_links_with` selects over `events` and `layer.take_datagrams()`.
  - On a `Datagram`, it looks up `media: HashMap<LinkHandle, MediaEntry { seal, tx, gate }>`. The
    `LinkTask` registers the entry at `ready()` through a small control channel, and removes it at close.
  - It opens under the lock on `Lane::Datagram`. The outcomes:
    - `Ok` goes to `tx.try_send`. When `media_in` is full it is dropped and counted
      (`mesh_media_in_shed`);
    - `Replayed` and `StalePhase` are counted only;
    - an error where `closes_link()` holds closes the link, per the upstream rule
      (`cv/transit.rs:1588-1590`).
  - This runs on the event loop that never awaits the store. AES-GCM over 427 B is about a microsecond.
- **Bounds:**

| Bound | Value | Meaning |
|---|---|---|
| `MEDIA_IN_CAPACITY` | 256 per link | 200 ms at 1,276 pkt/s; older than that is past playout |
| `RNS_DATAGRAM_QUEUE` | 1024 per node | the layer's datagram channel |
| media table | the link table's own size | one entry per link |

### Rules (each one a witness)

- **R1. Numbering order is wire order.**
  - Seal plus `try_send_datagram` run under one lock.
  - No reordering after numbering: class priority (audio before video) is edge's pacer's job, done
    BEFORE `MediaPort::try_send`.
  - leviculum's egress scheduler gets datagrams untagged, so they are all one class and stay FIFO
    (`ls/egress.rs:1-16`; strict class priority with `DEFAULT_MEDIA_AGE_BOUND = 800 ms`, `:246`).
  - If the old `_as(kind)` tagging returned, a single audio packet jumping a video queue of depth d would
    make that queue d sequences "behind". At 153 video pkt/s × 0.8 s, that is 122 behind, past
    leviculum's 64: the whole queue would be late-dropped at the receiver.
- **R2. Overload never closes a link on the media lane.** Every overflow is a counted drop.
- **R3. The media gate opens only on `Attributed` with no promotion in flight.** That is
  `mode != FirstContact || rekeyed` (`peer.rs:825-860, 969-989`).
  - The reason: datagrams are not ordered against the Channel. A responder that rekeys right after
    sealing its promotion (`seal.rs:43-48`) would send phase-1 datagrams that can overtake that
    promotion. The initiator would then open them before `promote`, get `FrameError::PhaseBeforePromotion`,
    and close the link.
  - Datagrams that arrive while the gate is shut are dropped and counted (`mesh_media_not_ready`).
- **R4. The packetiser cuts every call chunk at the fixed base budget** (401 B plaintext, 245 B frame
  under the 52 B header), never at the current link's MTU.
  - A relay forwards a chunk unchanged onto links of any MTU: one chunk is one link payload, with no
    fragmenting.
  - A move onto a punched path lowers the MTU mid-call (TCP relay about 16 KB, then 1400, then
    1280/1232), and a chunk cut for the old MTU would be `TooLarge`.
  - `max_plaintext()` < 401 means the link cannot carry the call: it is refused by name, never cut
    smaller.
- **R5. No fallback.** No Channel fallback, no capability bit, no lever (B.3).
- **R6. Datagrams keep `Rec.last` fresh in both directions.**

## B.6 Is a 128 window enough?

There are two windows in series, and **the effective one is leviculum's 64**:
- leviculum's per-link sequence window, 64 (`lc/link/datagram.rs:38`);
- the seal's Datagram-lane window, 128 (`cv/transit.rs:1461`).

Under R1 the two counters advance together.

**Packet rates at the base budget (245 B of media per chunk):**

| Stream | Packets per second |
|---|---|
| Audio, 40 ms framing | 25 per stream |
| Video at 300 kbit/s | 300000 / 8 / 245 = **153** |
| Video at 1 Mbit/s | **510** |
| Video at 2.5 Mbit/s | **1,276** (5.4 Mbit/s on the wire at 527 B) |

If chunks could grow to 1141 B on an all-direct leg, 2.5 Mbit/s would be 274 pkt/s. R4 forbids that on
day one.

**Reorder a window W tolerates at rate r: T = W / r.**

| Window | 153 pkt/s | 510 pkt/s | 1,276 pkt/s |
|---|---|---|---|
| W = 64 | 418 ms | 125 ms | 50 ms |
| W = 128 | 836 ms | 251 ms | 100 ms |

A relay link carries the SUM of every stream it forwards to one child: 6 × 153 = 918 pkt/s gives
T(64) = 70 ms.

**Where reorder comes from:**
- **Jitter on one path does not reorder.** A 30 to 50 ms jitter on a FIFO bottleneck never lets packet
  n+1 pass packet n.
  - Relayed through a seat over TCP: TCP never reorders, so the reorder is 0. Loss there is the seat's
    shed only.
  - Punched UDP over the internet: reorder is rare and a few packets deep.
- **Sender class priority after numbering** is excluded by R1.
- **A path move, relayed to direct or back,** is the real case. Packets in flight on the old path arrive
  Δ after newer ones on the new path, a depth of r × Δ.
  - At Δ = 100 ms: 15 at 153/s, 51 at 510/s, 128 at 1,276/s.
  - It happens once per move. The excess is late-dropped, which reads as a short loss burst. The
    controller sees it as loss.
- **Concurrent senders on one link,** such as the own publisher and a relay forward, are excluded by
  sealing and sending under one lock.

**Under loss, a window is harmless.** It moves only on frames that opened. A burst gap of W or more just
clears the bitmap. Loss never causes a false refusal.

**Verdict: 128 is enough, and 1024 is not needed.** Once R1 holds, no source produces reorder deeper than
r × Δ for a move. Anything later than about 100 to 150 ms is past the playout deadline anyway, so a wider
window would only admit frames that are already useless.
- The seal's 128 stays as it is. It is upstream's and fixed by the KATs.
- One small fork change is recommended: raise leviculum's `REPLAY_WINDOW` from 64 to 128, a u128 bitmap
  like the seal's (`lc/link/datagram.rs:37-38, 88-93, 117-144`). The two windows then agree, and a
  1,276 pkt/s link tolerates 100 ms, not 50 ms. This is not a day-one blocker at ≤ 510 pkt/s per link.
- The call layer keeps its own reorder and de-jitter buffer keyed by `chunk_seq`, bounded by the playout
  deadline. It does not use the link's sequence for that.
- The old strict `Behind` drop is retired. It turned every reorder into a loss.

## B.7 The in-memory network for datagrams (`mesh::link::mem`)

Today's `MemNet` delays with real `tokio::time::sleep` per endpoint queue, drawing from one shared RNG
under a mutex (`mem.rs:140-176`). Outcomes depend on task scheduling, and every item shares one FIFO.
Datagrams need their own model:

```rust
#[derive(Clone, Debug)]
pub struct DatagramModel {
    pub mtu: usize,                    // default 427 (base): the peer layer sees 401
    pub delay_ms: RangeInclusive<u64>, // independent per datagram, so reorder emerges
    pub loss_ppm: u32,                 // Gilbert-Elliott good-state loss
    pub burst_enter_ppm: u32,          // good -> bad
    pub burst_mean: u32,               // mean bad-state length in packets (all lost)
    pub dup_ppm: u32,                  // duplicates, to drive the replay window
    pub rate_bps: Option<u64>,         // a capped uplink: token bucket + head-drop at `max_age_ms`
    pub max_age_ms: u64,
}
impl MemNet {
    /// One direction a -> b. Default: no loss, no delay, mtu 427.
    pub fn set_datagram_model(&self, from: [u8;16], to: [u8;16], m: DatagramModel);
    /// Scripted loss: drop the next n datagrams a -> b (replaces old `lose_next_datagrams_for_test`).
    pub fn lose_next_datagrams(&self, from: [u8;16], to: [u8;16], n: u64);
    /// Move the pair onto a "direct" path: new delay range, lower mtu, the old path's in-flight
    /// datagrams still delivered at their old times (the move reorder of B.6).
    pub fn move_path(&self, a: [u8;16], b: [u8;16], to: DatagramModel);
}
```

**Determinism.**
- Every decision (loss state, delay, duplicate, token-bucket admit) is drawn at SEND time from an RNG per
  directed link, `StdRng::seed_from_u64(hash(net_seed, link_key, direction))`. No draw depends on task
  order.
- Each endpoint has a datagram heap ordered by `(deliver_at, send_index)`, drained by one task with
  `tokio::time::sleep_until`. Tests run on `start_paused = true`, so time is virtual and the run is
  identical for a seed.
- Datagrams never enter the `Item` FIFO. They can overtake `Data` and each other, and `Data` order is
  unchanged.

**Semantics copied from leviculum, so the mem tests see what the field shows:**
- a per-link `u32` sequence assigned at send;
- `try_send_datagram` over `mtu − 4` is `TooLarge`, and the token bucket being empty is `Congested`;
- the receiver applies the same 64-wide window, reusing the `ReplayWindow` logic;
- a full node datagram queue sheds and counts.

## B.8 Tests (named as sentences)

**Replacing or lifting old witnesses:**

| Test | Replaces or lifts |
|---|---|
| a lost datagram is never resent and the next one opens | `av_call_nat_805.rs:954`, with no hop-counter resync |
| a datagram reordered inside the window is delivered once and its repeat is dropped as replayed | `av_sink.rs:589`, which asserted the opposite: Behind was dropped |

**Retired:** `av_call_nat_805.rs:913`, the lever and Channel fallback.

**New:**
- a datagram never waits behind a reliable message, and a full media queue drops without closing the link
- a datagram on a link not yet attributed, or with a promotion in flight, is dropped by name and the link survives
- a responder's phase-one datagram never reaches an initiator before its promotion
- the seal counter and the layer sequence advance together under two concurrent senders
- a link carrying only media is not reaped as idle
- a move onto a lower-MTU path keeps every base-budget chunk sendable, and a link under 401 bytes is refused by name
- the in-memory network gives the same deliveries for the same seed
- the old path's in-flight datagrams after a move are late-dropped only past the window
- `rns`: a `LinkDatagramReceived` reaches `take_datagrams` with its sequence (loopback, two RnsLinks)

## B.9 Open questions

1. **CC restatement (CC authors).** The plaintext budget "244 B at an MTU of 500" assumes the 25 B v1
   seal. Under v2 (26 B) it is 243 B on the Channel and 245 B on a datagram. Recommend the CC state the
   budget as "the link payload limit less the seal less 156" and edge use 245 on datagrams. CALLS_SOTA
   §4.4's 230 B voice shape still fits.
2. **Raising leviculum's window from 64 to 128 (leviculum fork).** Recommended, but not day one.
3. **Upstream says every `FrameError` closes the link (verify).** R3 makes the promotion race impossible.
   If verify prefers it, a Datagram-lane `PhaseBeforePromotion` could become a drop instead. Recommend
   keeping the upstream rule and the gate.
