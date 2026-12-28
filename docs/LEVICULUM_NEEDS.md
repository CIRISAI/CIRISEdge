# What Edge needs from leviculum

Written while Edge's mesh and calls moved onto leviculum `0.36.0+ciris.3`. Each entry says what is
missing, why Edge needs it, and what Edge does until it is there. Nothing here is built around in
Edge: where a gap had no clean answer, Edge does less.

Not listed: what leviculum already names as coming (limits for each neighbour, blocking an address
or an identity for a time, vouching for a trusted neighbour, the receiver's say, a node that finds
its uplink rate). Edge left room for those and built none of them. Entry 4 says where Edge waits
for one of them.

## Held against `0.36.0+ciris.4`

Edge is still pinned to `ciris.3`. The fork's `main` was built against `ciris.4` once, with no line
changed, as leviculum's page for Edge says: it compiles, and 1,017 of its link, stream, call and
transport tests pass (the one that fails is a sound test that fails as often on `ciris.3` when the
machine is busy).

- **Entry 3 is mended there** (a node whose rate is taken away passes on for others again). Edge
  keeps its 10 Gbit/s in place of "no rate" until the pin moves, and drops it then.
- **Limits for each neighbour and the block of an address or an identity have arrived.** Edge has
  built none of its own. With the pin, Edge will count `NodeEvent::PeerBlocked`; whom Edge itself
  has blocked is a question for its host first.
- **Entry 7 stands, measured again:** the file on the same link under 8 Mbit/s, half of the
  pictures within 46 ms and the longest 62 ms (46 and 60 on `ciris.3`). The other seven cases are
  within 3 ms of the table below, but for the longest of "alone, no rate" (16 ms, 8 before) and of
  "shaped: file on the same link, no rate" (10 ms, 23 before): one picture each in 1,500.
- Entries 1, 2, 4, 5 and 6 are as they were. Leviculum's page names entry 4 as missing ("this one
  is a contact").

## 1. A host key, or a host seal, for bulk packets

**Missing.** A stream's packets are sealed with Reticulum's link key alone (`BulkCipher` from the
link key, X25519). The host cannot give a key of its own or seal and open them itself.

**Why.** CC 5.3.3.10 (E1, rule 3) wants every byte of a link under the hybrid seal. Edge therefore
seals what it writes into a stream itself (the link-stream seal: a key and a count for each stream).
That covers the stream's meta and its bytes. It does not cover leviculum's own stream frames: the
stream's id, offsets and lengths, `RESET` and `STOP` with their codes, and `TRAFFIC`, which says
how much of each priority is under way. A relay cannot read these today. Someone who records the
link and later breaks X25519 learns how much went at which priority, and can have forged a refusal.

**Until then.** Stream contents are sealed twice (20 bytes for each record, 26 for each stream, and
a second AES-GCM pass). The frames above stay under Reticulum's key. Edge treats a refusal or a
give-up and its code as unauthenticated: a stream that is opened again after one must be safe to
receive twice (rule S6 in `src/mesh/streams.rs`).

## 2. A stream's own number at both ends

**Missing.** `BulkWriter` and `BulkReader` do not give the stream's id, and nothing tells the
writer that the stream's first bytes have left or were acknowledged.

**Why.** Edge's seal numbers each stream so that none is accepted twice. A stream of the last
priority can wait while many more important ones are opened and arrive, so its number can be far
behind when its first bytes come. Edge cannot see when a waiting stream has begun, so its reader
keeps a window of numbers and refuses one that is too far behind; the writer then opens it again
under a new number. With leviculum's id at both ends Edge would bind the seal to it and keep no
window.

**Until then.** The window, and one refusal and reopening for a stream that waited too long.

## 3. A rate that can be taken away again

**Missing.** On `ciris.3` a node whose rate is set back to `None` can drop what it passes on for
others.

**Why.** Edge sets the rate in one place (`Shared::set_uplink` in `src/mesh/node.rs`). When nothing
limits the node any more (no told uplink, no call budget), the honest value is "no rate".

**Until then.** A rate once set is never taken away: Edge sets 10 Gbit/s instead, and the adapter
keeps the last rate if it is asked for none.

## 4. In a link request: whether the interface is one this node dialled

**Missing.** `LinkRequest` has the interface's index and the address at its other end. It does not
say whether this node opened that connection or accepted it, and the rule may not ask the node.

**Why.** Edge's rule (`src/mesh/rns/strangers.rs`) gives each source a number of answers in ten
seconds. Everything a relay passes on has the relay's address, so a node that most of its peers
reach through one relay has one source's budget for all of them. The relay is often one the node
dialled itself, from its own configuration, and no stranger.

**Until then.** Nothing is built: the rule knows no names and keeps no list. A node behind one relay
sets `per_source` higher. This is the case leviculum's "I trust this neighbour" is for; with it this
entry is done.

## 5. The limit for one source on a TCP server, in the builder

**Missing.** `add_tcp_server`, `add_tcp_server_ifac` and `add_tcp_server_no_transit` cannot set
`max_connections_per_source`; only a whole `InterfaceConfig` can.

**Why.** Edge raises the limit from 16 to 256 (an office behind one address has more than 16
devices).

**Until then.** Edge builds every TCP server from an `InterfaceConfig` and repeats what the three
helpers set. If a helper learns a new default, Edge will not have it. Small.

## 6. Change a stream's priority while a write waits

**Missing.** `BulkWriter::write` borrows the writer until there is room; `set_priority` is on the
same writer.

**Why.** When the viewer looks at somebody else, the picture that is waiting should move at once.

**Until then.** Edge cancels the waiting write (it has taken nothing then, as the documentation
says), sets the priority and writes again. It works; a handle for the priority that can be held
apart from the writer would make it one step. Small.

## 7. A file on the same link as the pictures, under a rate

**Missing.** A bench for it, and perhaps more. `high_rate_bench` has a file on the same link without
a rate (`frames+stream`) and a file on another link with one (`a_call_over_a_slow_uplink`), not a
file on the same link with a rate. Its cases with and without a rate differ in size, path and
direction, so they do not compare with each other.

**Why.** It is the usual case in Edge: two nodes whose identity link is shaped carry a call's
pictures and a file's pieces on one link, the media link. Edge measured it (below): told 8 Mbit/s,
half of the pictures took 46 ms and the longest 60 ms, where a picture alone takes 11 and 21 ms and
the next picture comes after 40 ms. The pictures are opened with priority 0 and group 1, the file's
streams with priority 3. Edge keeps both out of its own pacer, so the wait is below Edge. If the
priorities held packet by packet, a file would cost a picture about a millisecond. Edge has not
traced where the picture waits. A guess, from leviculum's own notes: it takes at least 16 KiB
ahead from each stream's writer, a file has a stream for each chunk, and 16 KiB is 17 ms at this
rate. If what is taken ahead on a link is not overtaken on that link, that would be the wait.

Not read in the measurement: `lost_bytes` over `sent_bytes` in `bulk_stats`. Edge's link layer
does not pass `bulk_stats` up yet, and loopback loses nothing.

**Until then.** Nothing is built around it. No picture was lost or given up in the measurement.

## What Edge measured

The check at the end of `streams-in-edge.md`: two whole Edge nodes in a call over leviculum on TCP
loopback, one minute for each case. Pictures of 20 kB, 25 a second (4 Mbit/s), each a sealed stream
of its own; sound every 20 ms; the viewer looks at the sender. A picture's time is from its capture
until its stream ended whole at the viewer. The files are 4 MB each, pulled one after another.

- **Another link:** the file's pieces go on the identity link and the pictures on the call's media
  link.
- **Shaped, the same link:** both nodes offer shaping, as shipped nodes do. The identity link then
  carries cells only, and the file's pieces go on the media link with the pictures.
- **8 Mbit/s** is what the sender was told its uplink takes (`WireConfig::uplink_bps`); the link
  layer is given five in a hundred less. A picture of 20 kB takes 21 ms at that rate by itself.

| case | pictures whole of shown | lost | longest | half within | sound heard of said | files whole |
|---|---|---|---|---|---|---|
| alone, no rate | 1500 of 1500 | 0 | 8 ms | 4 ms | 3001 of 3001 | |
| file on another link, no rate | 1500 of 1500 | 0 | 11 ms | 4 ms | 2999 of 3000 | 168 (672 MB) |
| shaped: alone, no rate | 1500 of 1500 | 0 | 14 ms | 4 ms | 3002 of 3001 | |
| shaped: file on the same link, no rate | 1500 of 1500 | 0 | 23 ms | 5 ms | 3001 of 3001 | 166 (664 MB) |
| alone, 8 Mbit/s | 1500 of 1500 | 0 | 18 ms | 11 ms | 3000 of 3001 | |
| file on another link, 8 Mbit/s | 1500 of 1500 | 0 | 43 ms | 28 ms | 3001 of 3001 | 6 (24 MB) |
| shaped: alone, 8 Mbit/s | 1500 of 1500 | 0 | 21 ms | 11 ms | 3001 of 3001 | |
| shaped: file on the same link, 8 Mbit/s | 1500 of 1500 | 0 | 60 ms | 46 ms | 3000 of 3001 | 6 (24 MB) |

No stream was given up. The sound is off by one where a frame was on its way when the minute
began or ended. With a rate the file had what the call left: 24 MB in a minute is 3.2 Mbit/s.

Without Edge, on the same machine and the same leviculum, `a_call_over_a_slow_uplink` with
`MBIT=8 VIEWERS=1 LOAD=50 SECS=60` (release build; 30 pictures a second, 4 Mbit/s; the file goes to
another peer):

| file | all of a moment take | mean | middle | 95 in 100 | longest | late | the file has of the rest |
|---|---|---|---|---|---|---|---|
| no | 17 ms | 8.4 ms | 8.4 ms | 8.9 ms | 11.2 ms | 0 | |
| yes | 17 ms | 23.3 ms | 23.0 ms | 25.8 ms | 28.0 ms | 0 | 98 % |

So for a file on another link Edge sees what leviculum alone shows: beside the file a picture
takes about a third more than its bare time at the rate (23 of 17 ms there, 28 of 21 ms here).
The file on the same link has nothing of leviculum's to be held against (entry 7).

The measurement is `node_measure_each_picture_until_it_is_whole_alone_and_beside_a_file` in
`src/mesh/node/wire_witness_call_measure.rs` (ignored; run it by name with `--ignored --nocapture`).
Edge's numbers are from a debug build on a machine of four cores with both nodes in one process,
so they are upper bounds.

## Questions the documentation answered

- `finish` waits until the peer's node has all of the stream.
- Dropping the reader tells the far end.
- The last priority has no floor: it gets nothing while something more important waits. A file
  beside a call that fills the uplink does not move. Edge's file pulls wait for that long.
