# What Edge needs from leviculum

Written while Edge's mesh and calls moved onto leviculum `0.36.0+ciris.3`, and held against
`0.36.0+ciris.5` and, since 2027-01-01, `0.36.0+ciris.6`, which Edge is pinned to now. Each entry says what was missing, why Edge needs it,
what leviculum has for it since, and what Edge does with that. Nothing here is built around in Edge:
where a gap had no clean answer, Edge does less.

## Where it stands on `0.36.0+ciris.6`

leviculum has answered the first seven entries, and Edge uses all seven answers. **Entry 8 is new and
open:** on Windows, pictures come too late while a rate is set.

| entry | leviculum has | Edge |
|---|---|---|
| 1. A host key for bulk packets | `set_bulk_key`, `bulk_needs_key` | used. One key for each link, made of both direction keys of the hybrid exchange, told at both ends when the keys are installed and again at a promotion; no stream without it. The contents keep Edge's own seal |
| 2. A stream's number at both ends | `id()`, `open_bulk_numbered` | used. A stream's key is bound to leviculum's number. The window of numbers and the reopening of a stream that waited are gone |
| 3. A rate that can be taken away | `set_egress_rate(None)` holds | used. The 10 Gbit/s that stood for "no rate" is gone |
| 4. Who dialled, in a link request | `LinkRequest::dialled` | used. A connection this node dialled counts for itself |
| 5. The limit for one source, in the builder | `max_connections_per_source` | used, for TCP and WebSocket servers alike. TCP servers are built by leviculum's helpers again |
| 6. The priority while a write waits | `priority_handle()` | used. A picture's rank moves while its write waits |
| 7. A file on the pictures' link, under a rate | one short queue for all sessions of a node | nothing to do. Measured again below |
| 8. A rate on a system whose timer wakes late | **open** | nothing is built around it. No rate is set unless the host says one or a call's budget is in force |

**`set_host_key`, new in `ciris.6`, is not used yet, and Edge should use it.** It puts a key of the hosts' under all that
a link carries: what leviculum sends by itself as well, such as the addresses for a direct path, the numbers and lengths
of messages and the proofs that a packet came. `set_bulk_key`, which Edge calls (entry 1), covers the packets of streams
alone. leviculum's page for Edge says how ("Quantum-safe links" in `edge-handles.md`). Edge's own seal stays. It changes the
draft of the link-stream seal and the text of CC 5.3.3.10, so it is the first step named in
[`REFACTOR_48.md`](REFACTOR_48.md), "How to go on from here".

What leviculum has besides, and what Edge does with it:

- **Limits for what a neighbour sends, and the block of an address that floods** are on without a
  word from Edge. Edge counts `NodeEvent::PeerBlocked` (`LayerCounters::address_blocked`) and reads no
  address from it. A WebSocket or TCP server behind a proxy on another machine needs
  `max_per_source: Some(0)`, as before; with it nothing is blocked for what comes through it.
- **`block_address`, `block_identity`, `vouch_for_link`, `vouch_for_address`** are not called. Whom
  a node blocks or vouches for is its host's word, and Edge has no call for the host to say it yet.
  Edge keeps no list of its own in their place.
- **`find_egress_rate`** is not turned on. It is off by default in leviculum, because it costs a
  call more than it gains where somebody else uses the same line. Edge sets the rate from what its
  host was told, or from its pacer's budget.
- **`tcp_congestion_control`** is not set. Which one a server's TCP uses is the host's choice, and
  Edge's config has no member for it yet.
- **`set_forwarded_link`, `set_forward_admission`** are not used: Edge has no rule for what a node
  passes on for others beyond `enable_transport`.

What leviculum names as still missing, and Edge has not built: saying "this one is a contact" of
somebody who asks through a relay that a flood comes through as well; the receiver's say about what
it needs first; finding the uplink's rate on a line that others use.

## 1. A host key, or a host seal, for bulk packets

**Missing.** A stream's packets are sealed with Reticulum's link key alone (`BulkCipher` from the
link key, X25519). The host cannot give a key of its own or seal and open them itself.

**Why.** CC 5.3.3.10 (E1, rule 3) wants every byte of a link under the hybrid seal. Edge therefore
seals what it writes into a stream itself (the link-stream seal: a key and a count for each stream).
That covers the stream's meta and its bytes. It does not cover leviculum's own stream frames: the
stream's id, offsets and lengths, `RESET` and `STOP` with their codes, and `TRAFFIC`, which says
how much of each priority is under way. A relay cannot read these today. Someone who records the
link and later breaks X25519 learns how much went at which priority, and can have forged a refusal.

**Since `ciris.5`.** `set_bulk_key(&link, &BulkKey::new(key))` puts 32 bytes of the host's under
every packet of a link's streams, at both ends, and `bulk_needs_key()` makes a node that opens no
stream on a link before it has one. The seal stays Reticulum's (AES-256-CBC and HMAC-SHA256); the
key is the link's and the host's together.

**Edge now.** Used (`LinkLayer::set_stream_key`, rule S8 in `src/mesh/streams.rs`). The 32 bytes
are HKDF-SHA256 over both direction keys of the link's hybrid exchange and the link id, under the
label `CIRIS-E1-LINK-CARRIER-V1` (`ciris_crypto::transit::link_stream::link_carrier_key`): one key for
both directions. Each end tells its node in the same step in which its seal gets its keys, at the
handshake and again at a promotion, and before its gate opens, so no stream runs while the two ends
hold different keys. The node is built with `bulk_needs_key()`. The frames above are then under the
hybrid key: a relay sees that there are stream packets and how long they are, and a refusal or a
give-up and its code are the far end's word (rule S6). The contents keep Edge's own seal (20 bytes
for each record, 26 for each stream): CC 5.3.3.10 names AES-256-GCM for a link's bytes, and
leviculum's seal is AES-256-CBC with HMAC-SHA256.

## 2. A stream's own number at both ends

**Missing.** `BulkWriter` and `BulkReader` do not give the stream's id, and nothing tells the
writer that the stream's first bytes have left or were acknowledged.

**Why.** Edge's seal numbers each stream so that none is accepted twice. A stream of the last
priority can wait while many more important ones are opened and arrive, so its number can be far
behind when its first bytes come. Edge cannot see when a waiting stream has begun, so its reader
keeps a window of numbers and refuses one that is too far behind; the writer then opens it again
under a new number. With leviculum's id at both ends Edge would bind the seal to it and keep no
window.

**Since `ciris.5`.** `BulkWriter::id()` and `BulkReader::id()` give the number, the same at both
ends and never twice on a link, and `open_bulk_numbered()` gives it to the writer before the
stream's meta is made.

**Edge now.** Used. A stream's meta is sealed once leviculum has said the number
(`open_bulk_numbered`), under a key bound to that number, and the reader opens it under the number
the stream came with (`BulkReader::id`). A meta that names another number closes the link. Edge
counts no streams and keeps no window, so a stream that waited behind many others is read as any
other. The sender still refuses to seal twice under one number, whatever it is told: that would
repeat a nonce.

## 3. A rate that can be taken away again

**Missing.** On `ciris.3` a node whose rate is set back to `None` can drop what it passes on for
others.

**Why.** Edge sets the rate in one place (`Shared::set_uplink` in `src/mesh/node.rs`). When nothing
limits the node any more (no told uplink, no call budget), the honest value is "no rate".

**Since `ciris.4`.** Mended.

**Edge now.** `Shared::set_uplink` gives the layer no rate when nothing limits the node, and the
adapter passes that on. The 10 Gbit/s is gone.

## 4. In a link request: whether the interface is one this node dialled

**Missing.** `LinkRequest` has the interface's index and the address at its other end. It does not
say whether this node opened that connection or accepted it, and the rule may not ask the node.

**Why.** Edge's rule (`src/mesh/rns/strangers.rs`) gives each source a number of answers in ten
seconds. Everything a relay passes on has the relay's address, so a node that most of its peers
reach through one relay has one source's budget for all of them. The relay is often one the node
dialled itself, from its own configuration, and no stranger.

**Since `ciris.5`.** `LinkRequest::dialled`.

**Edge now.** A request over a connection that this node dialled counts for that connection, with
the budget of an interface (`RequestLimits::per_interface`), and not for the address at its other
end. A relay that connects to this node is a source like any other, as before. The rule still knows
no names and keeps no list.

## 5. The limit for one source on a TCP server, in the builder

**Missing.** `add_tcp_server`, `add_tcp_server_ifac` and `add_tcp_server_no_transit` cannot set
`max_connections_per_source`; only a whole `InterfaceConfig` can.

**Why.** Edge raises the limit from 16 to 256 (an office behind one address has more than 16
devices).

**Since `ciris.5`.** `ReticulumNodeBuilder::max_connections_per_source`, for every TCP and
WebSocket server that names no number of its own.

**Edge now.** The builder is told 256 once (`SERVER_MAX_PER_SOURCE`), and TCP servers are built by
the three helpers again. A whole `InterfaceConfig` is left for the two things the helpers cannot
say: a member-only port that never relays, and a number that is one server's own. A WebSocket
server that names no number has 256 as well now; it was leviculum's 16.

## 6. Change a stream's priority while a write waits

**Missing.** `BulkWriter::write` borrows the writer until there is room; `set_priority` is on the
same writer.

**Why.** When the viewer looks at somebody else, the picture that is waiting should move at once.

**Since `ciris.5`.** `BulkWriter::priority_handle()`.

**Edge now.** `StreamOut::rank` gives a handle (`StreamRank`) that the picture's writer keeps beside
the stream. The rank of a picture that waits in a write moves at once.

## 7. A file on the same link as the pictures, under a rate

**Missing.** A bench for it, and perhaps more. `high_rate_bench` has a file on the same link without
a rate (`frames+stream`) and a file on another link with one (`a_call_over_a_slow_uplink`), not a
file on the same link with a rate. Its cases with and without a rate differ in size, path and
direction, so they do not compare with each other.

**Why.** It is the usual case in Edge: two nodes whose identity link is shaped carry a call's
pictures and a file's pieces on one link, the media link. Edge measured it on `ciris.3`: told 8 Mbit/s,
half of the pictures took 46 ms and the longest 60 ms, where a picture alone takes 11 and 21 ms and
the next picture comes after 40 ms. The pictures are opened with priority 0 and group 1, the file's
streams with priority 3. Edge keeps both out of its own pacer, so the wait is below Edge. If the
priorities held packet by packet, a file would cost a picture about a millisecond. Edge has not
traced where the picture waits. A guess, from leviculum's own notes: it takes at least 16 KiB
ahead from each stream's writer, a file has a stream for each chunk, and 16 KiB is 17 ms at this
rate. If what is taken ahead on a link is not overtaken on that link, that would be the wait.

**Since `ciris.5`.** All sessions of a node share one short queue, and a file on a link holds
nothing up that is written after it. leviculum's bench has the case.

**Edge now.** Nothing to do, and nothing was built around it. Measured again on `ciris.5` (below):
with the file on the same link, half of the pictures arrive within 27 ms and the longest takes
38 ms, as with the file on another link.

## 8. A rate on a system whose timer wakes late

**Missing.** With a rate set, a node on Windows sends far less than the rate. A program there is woken
by a timer every 10 to 15 ms unless some program has asked the system for a finer one: 200 sleeps of
1 ms take 1.8 to 2.4 seconds. leviculum paces its packets by such a timer.

**Why.** Edge gives leviculum a rate whenever the host told it its uplink, or a call's budget is in
force. Pictures then come too late to be shown.

**Measured** in the fork's CI with the test at the end of this page (pictures of 20 kB, 25 a second,
4 Mbit/s, told that the uplink takes 8):

| | pictures whole of 1500 | longest |
|---|---|---|
| Windows, `ciris.3` | 1495 to 1500 | 25 to 111 ms |
| Windows, `ciris.5` | 59 to 162 | 817 ms, the age at which one is given up |
| Windows, `ciris.5`, the timer set to 1 ms for the test | 1500 | |
| Windows, no rate, either version | all | |
| Linux and macOS, `ciris.5` | 1500 | 38 ms on Linux |

**`ciris.6` does not change it** (measured on 2027-01-01, the same test on Windows at CI). By turns on one machine 1,448 of
some 11,990 pictures came whole with `ciris.5` and 1,550 with `ciris.6`, less than two rounds of one build differ by. On
another machine `ciris.6` brought 7 to 14 in 100 whole with the timer as it is, and all of them with the timer at
1 ms (the longest after 24 to 40 ms). A packet goes about every 4.5 ms, 220 a second, and a 1 ms sleep takes 9 to 11.

Sound is whole in every case. On `ciris.5` about 3.2 of the 8 Mbit/s are handed out, which is about two
packets for each wake-up.

**What Edge read in leviculum's source** (read, not shown by a trace): `ciris.3` let 10 ms of the rate
go at once. `ciris.5` lets 1 ms go at once after a silence (`BURST_IDLE`) and keeps at most 2.5 ms of a
stream's bytes in the node's queue (`AT_HOME`). A timer that wakes after 10 to 15 ms finds no more than
that to send.

**What Edge needs.** That a rate holds on average where the timer wakes late: what was missed while
asleep may go at the next wake-up, up to some bound, and enough waits at the node for that. Or a word
from the host, or a look at the clock, that tells leviculum how late its timer wakes.

**Edge now.** Nothing. Edge does not ask the system for a finer timer: that is a setting of the whole
machine and costs battery, so it is the host's to decide.

## What Edge measured

On `0.36.0+ciris.5`; the numbers on `ciris.3` are in the last two columns. The check at the end of
`streams-in-edge.md`: two whole Edge nodes in a call over leviculum on TCP
loopback, one minute for each case. Pictures of 20 kB, 25 a second (4 Mbit/s), each a sealed stream
of its own; sound every 20 ms; the viewer looks at the sender. A picture's time is from its capture
until its stream ended whole at the viewer. The files are 4 MB each, pulled one after another.

- **Another link:** the file's pieces go on the identity link and the pictures on the call's media
  link.
- **Shaped, the same link:** both nodes offer shaping, as shipped nodes do. The identity link then
  carries cells only, and the file's pieces go on the media link with the pictures.
- **8 Mbit/s** is what the sender was told its uplink takes (`WireConfig::uplink_bps`); the link
  layer is given five in a hundred less. A picture of 20 kB takes 21 ms at that rate by itself.

| case | pictures whole of shown | lost | longest | half within | sound heard of said | files whole | longest on `ciris.3` | half on `ciris.3` |
|---|---|---|---|---|---|---|---|---|
| alone, no rate | 1500 of 1500 | 0 | 7 ms | 3 ms | 3002 of 3001 | | 8 ms | 4 ms |
| file on another link, no rate | 1500 of 1500 | 0 | 12 ms | 4 ms | 3001 of 3001 | 204 (816 MB) | 11 ms | 4 ms |
| shaped: alone, no rate | 1500 of 1500 | 0 | 8 ms | 3 ms | 3001 of 3001 | | 14 ms | 4 ms |
| shaped: file on the same link, no rate | 1500 of 1500 | 0 | 14 ms | 5 ms | 3002 of 3001 | 197 (788 MB) | 23 ms | 5 ms |
| alone, 8 Mbit/s | 1501 of 1500 | 0 | 25 ms | 23 ms | 3002 of 3001 | | 18 ms | 11 ms |
| file on another link, 8 Mbit/s | 1501 of 1500 | 0 | 37 ms | 27 ms | 3001 of 3001 | 5 (20 MB) | 43 ms | 28 ms |
| shaped: alone, 8 Mbit/s | 1501 of 1500 | 0 | 31 ms | 23 ms | 3001 of 3001 | | 21 ms | 11 ms |
| shaped: file on the same link, 8 Mbit/s | 1501 of 1500 | 0 | 38 ms | 27 ms | 3002 of 3001 | 5 (20 MB) | 60 ms | 46 ms |

No stream was given up. A count is off by one where a picture or a frame was on its way when the
minute began or ended. With a rate the file had what the call left: 1,526 pieces of 15.4 kB in
the minute are 3.1 Mbit/s. Pictures and sound leave about 3.4 Mbit/s of the 7.6 that the layer is
given (worked out, not measured). Five files were whole by then (six on `ciris.3`).

- **The file on the same link under a rate** costs a picture what a file on another link costs:
  38 ms at the longest, where it was 60. That was entry 7.
- **Alone under a rate, a picture takes its bare time now**, 23 ms in the middle where it was 11.
  This is leviculum's doing and its page says so: a node that had been silent used to send 10 ms of
  its rate at once, so half of a picture was gone before its time and stood in the next queue
  instead. 20 kB at the 7.6 Mbit/s the layer is given take 21 ms.

The comparison without Edge below is from `ciris.3` and was not run again.

Without Edge, on the same machine and on leviculum `ciris.3`, `a_call_over_a_slow_uplink` with
`MBIT=8 VIEWERS=1 LOAD=50 SECS=60` (release build; 30 pictures a second, 4 Mbit/s; the file goes to
another peer):

| file | all of a moment take | mean | middle | 95 in 100 | longest | late | the file has of the rest |
|---|---|---|---|---|---|---|---|
| no | 17 ms | 8.4 ms | 8.4 ms | 8.9 ms | 11.2 ms | 0 | |
| yes | 17 ms | 23.3 ms | 23.0 ms | 25.8 ms | 28.0 ms | 0 | 98 % |

So on `ciris.3`, for a file on another link, Edge saw what leviculum alone showed: beside the file
a picture took about a third more than its bare time at the rate (23 of 17 ms there, 28 of 21 ms
here). leviculum's page for Edge has its own numbers for `ciris.5`, with the file on the same link
too (20 ms in the middle and 24 ms at the longest, of 17 ms).

The measurement is `node_measure_each_picture_until_it_is_whole_alone_and_beside_a_file` in
`src/mesh/node/wire_witness_call_measure.rs` (ignored; run it by name with `--ignored --nocapture`).
Not read in it: `lost_bytes` over `sent_bytes` in `bulk_stats`. Edge's link layer does not pass
`bulk_stats` up yet, and loopback loses nothing.
Edge's numbers are from a debug build on a machine of four cores with both nodes in one process,
so they are upper bounds.

## Questions the documentation answered

- `finish` waits until the peer's node has all of the stream.
- Dropping the reader tells the far end.
- The last priority has no floor: it gets nothing while something more important waits. A file
  beside a call that fills the uplink does not move. Edge's file pulls wait for that long.
