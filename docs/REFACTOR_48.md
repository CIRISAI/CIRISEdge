# The refactor toward Edge 48

This page says what the refactor is, what is done, where it lives, what has been checked and what is
still open. It is written for whoever takes the work over or reviews it. It is not a release: the
crate still calls itself 47.11.0, and nothing here has gone to `CIRISAI/CIRISEdge`.

State of 2026-12-31, on Edge v47.11.0.

## In short

Edge's mesh and calls now use what leviculum 0.36 offers, in place of what Edge had built around an
older leviculum. The split of work is:

- **Edge** decides whom it trusts, what the user agreed to and what is needed first.
- **leviculum** moves the packets and has a handle for each of those decisions.

Where Edge worked around something, the workaround is gone. Where leviculum lacked something, the need
was written down in [`LEVICULUM_NEEDS.md`](LEVICULUM_NEEDS.md) and not built around; leviculum
`0.36.0+ciris.5` answered all seven needs of the first list, and one has come up since.

The second half of the work is with Persist: the two engines share a hot path (a file's bytes from the
wire into the store) and are to be replaced by one matched pair of releases, Edge 48 and Persist's own
major. Persist's side of it is paused since 2026-12-30; its page is
[`ceg-store/STATE.md`](https://github.com/CIRISAI/CIRISPersist/blob/ceg-store/step1/ceg-store/STATE.md)
on Persist's branch `ceg-store/step1`. See "Where Persist stands" below.

## What changed, part by part

Each part names the commit to read on `main`. The commit messages hold the reasons and the numbers.

| Part | What it does now | Before | Commits |
|---|---|---|---|
| Sealed streams | A stream of a link has its own key and count under the link's hybrid keys. Its number is leviculum's own, and leviculum's stream packets are under a key of the same exchange | No stream was used. A stream had only Reticulum's X25519 encryption, which CC 5.3.3.10 does not accept | f0e2de02, ec5e582a, 68ab67b0 |
| Files | A file's pieces travel on streams of the last rank, off the Channel and past Edge's pacer. A holder that answers on streams is asked for a file's chunks together | Frames on the Channel, one chunk of a file at a time | ec5e582a, 4ed76be0, cc6b416b |
| Long messages | A link's rows, envelopes and objects (what the pacer calls bulk) go on one stream after another, in order; one over 64 KiB goes on a stream of its own | Frames on the Channel, which leviculum sends ahead of everything | 55f2f003 |
| The uplink's rate | Set in one place, `Shared::set_uplink`: from what the host was told, else from the pacer's budget, else no rate | Set nowhere; each link's pacer had a lever of its own | 82444161, 781065b8 |
| Pictures | One stream for each picture, layer and child, ranked by whom the viewer looks at. A picture that is late or that newer ones overtake is given up at both ends | Datagrams, repaired by Edge | 1e14404a |
| Sound | Stays in datagrams, and goes ahead at the link where pictures are streams | Datagrams in the order of sending | 495c714c |
| Strangers | A rule for link requests, asked before any key is made, and 256 connections for one address on a server | Every request was answered; the 17th connection from one address was refused | ba304806, 781065b8 |
| Kept call streams | A member can keep its own stream of a call exactly as it was sent, with signed heads over it, and read it back with the call's own code | Nothing | f7d32d87, 34960047, 8ba305a5, fa7d8607 |
| The store's seam | See "Only on `store-doors`" below | The adapter named Persist's SQLite backend and handed blobs over whole | e3823830, c96528c7, e2beba4d |

### Faults found and mended on the way

- **A row was taken under the statement id its sender wrote**, not the one its bytes have (213971d2,
  c215d18e). A peer could answer with another statement's bytes: the store kept them for what they are,
  and Edge booked the wanted row as arrived. **47.11.0 still has this.**
- **A blob could be served on the store's placement answer alone**, with the Kernel's offer gate never
  asked, where the file's plan could not be read (92bed0a8, d60bce95). **47.11.0 still has this.**
- A chunk that two files name was judged for the first file, not for the one asked about (17d21625).
  47.11.0 has a fix of its own; the fork keeps the stricter form, which asks the gate for the row's own
  stream.
- A store that lists no holder for a file was not believed, and the node searched every two seconds for
  as long as it knew the row (85f71a0a). A 3 MB file in chunks is whole after 17 s in place of 25 s in
  the live test that has such a file beside it.
- A datagram that was only late was asked for again and again, out of the share meant for lost ones
  (d347bd52, 18c726f8).
- One lost report could stop a large picture for a quarter of a second: where a whole window of the
  sender's lay under one report and that report was lost, nothing else moved the window. A report that
  told of a picture is said twice more (c422e396). On a line that loses 1 datagram in 50, runs with a large
  picture more than 250 ms late went from 36 to 15 of 600 on Windows and from 16 to 0 of 400 on Linux.
- **On Windows every serial device was refused as missing**, a plugged-in radio like one that is not there
  (97e0efb7). Edge asked for a file's details, which a port on Windows does not give. Shown on a machine with
  a real port, which the driver opens. **47.11.0 still has this.**
- A request whose answer was lost on the way could run twice, and its asker's next one was refused for 0.4 s. The door
  remembered four answers for owner rows, for all who ask together. In the test where four people add each
  other at once that was so in 25 of 96 runs, and since the mend in none of 216. 47.11.0 has this; it costs a
  moment and nothing else that was found.
- A frame that went out in the moment a node was suspended was reported to the host as a refusal, though nobody
  had refused anything. It is only counted now. 47.11.0 has this.
- A row that came after its link was gone was counted as a full stranger limit (fe275d41). 47.11.0 has
  the same fix, under the same name.
- A wire that was told to stop left its store questions running (34960047).

## What another node sees

A 48 node and a 47 node work together. Nothing that a 47 node reads has changed.

- **`CSTR`**, a request of kind `0x4353_5452` on the identity link, says "I read sealed streams". A node
  opens a stream only to a peer that said so. An older node answers `no_handler` and is sent frames as
  before. This word is needed because 47.10.0 and older accept every stream and read none, without an
  error.
- **`Carries`** of a call has one more byte after its two numbers, which an older node ignores. Its
  first bit says "I read pictures as streams".
- **`LooksAt`**, call control kind `0x0D`, tells the end a stream comes from that this viewer looks at
  it. It goes on the link's sealed channel to that end and to nobody else.
- A stream names what it is in its own sealed first bytes: `CBST` (a file's pieces), `CFRS` (a link's
  bulk frames), `CPIC` (a picture). Anything else is refused unread, and the link stays up.
- No stream on a link whose handshake is not over, on a shaped link, or across a promotion.

What a relay between the two sees: that there are stream packets and how long they are. It does not see
a stream's rank, whose picture it carries, or that one was refused or given up.

## What a host sees

| Where | What | Default |
|---|---|---|
| `WireConfig::uplink_bps` | What the node's uplink takes, where the host knows it. leviculum is given five in a hundred less | `None`: the pacer's budget decides |
| `WireConfig::streams` | Whether the node reads and writes streams | `Streams::Read` |
| `RnsConfig::link_requests` | How many link requests are answered in ten seconds: 64 for an address, 256 for an interface | On. Behind a proxy on another machine set `per_source` to `0` |
| TCP and WebSocket servers | 256 connections for one address where none is named (`SERVER_MAX_PER_SOURCE`); it was 16 | 256 |
| `CallWire::look_at_track` | The host says whom its user looks at | Nobody |
| `CallWire::publish_track_kept`, `keep_track` | Keep an own stream | Off. A release node refuses with `call_keeping_no_store` |
| `CallEvent::RoomKeeping`, `Keeping`, `KeepingStopped` | What the room says of keeping, and what became of a kept stream | |
| `StorePort` | `statement_id_of` and `declared_size` are new; on `store-doors` also `blob_part` and `receive_begin`, `receive_write`, `receive_finish`, `receive_abort` | All have a default, so a store of a host's own still builds |

Counters are in [`TELEMETRY.md`](TELEMETRY.md); every name is in
[`TELEMETRY_TOKENS.md`](TELEMETRY_TOKENS.md).

## Where it lives

Everything is on the fork `emooreatx/CIRISEdge`.

| Branch | What it is |
|---|---|
| `main` | Edge v47.11.0 with everything above but the store's doors. Pins: Persist v63.9.0, CIRISVerify v27.4.0, leviculum v0.36.0+ciris.5, all by tag, and `ciris-crypto` from this fork (next section) |
| `store-doors` | `main` with the store's doors. Pins the head of Persist's pull request CIRISAI/CIRISPersist#1406 by commit |
| `drafts/link-stream-seal` | The stream seal as patches for CIRISVerify v27.4.0, with known answers, and the text for CC 5.3.3.10 |
| `drafts/kept-call-streams` | The text for CC 5.1, 5.3.3.7 and 5.3.3.8 with the five rulings on kept streams |
| `deps/cirisverify-27.4.0-link-stream-seal` | CIRISVerify v27.4.0 with the seal applied, which `main` builds `ciris-crypto` from |
| `pair/*`, `try/*`, `ci/*`, `deps/cirisverify-link-stream-seal` | Used up; nothing builds from them |

**What keeps `main` from being released as it is:** `Cargo.toml` has a `[patch]` that takes
`ciris-crypto` from the fork, because the stream seal is in no CIRISVerify release. The seal's
construction is a draft that was reviewed once and is not ratified.

### Only on `store-doors`

- The Persist adapter names no backend: it goes through the engine's doors.
- A blob that arrives is written to the store as its bytes come (`begin_blob`, `write`, `finish`). Edge
  no longer gathers it in memory and no longer hashes it. A blob can be served in parts.
- The receive gate is asked once for a blob, not twice.
- A blob the store keeps putting off is asked for less and less often.
- A real takedown at the store ends a pull by name, tested on the real store.

It waits for Persist's pull request to be merged and tagged, and then goes into `main`.

### Where Persist stands

From Persist's own page of 2026-12-30, 16:05 UTC. Where it and this page differ, Persist's holds.

- **The doors** (CIRISAI/CIRISPersist#1406) are an open pull request with a green CI. It can be merged alone,
  at any time. This is all that `store-doors` needs.
- **The new store** is built and its last round of checks was stopped before its end. It is in no release
  and not in Persist's `main`.
- **The mover** of a 63.x store takes statements only so far. No real node can be moved yet.
- No version and no order of tags is decided there.

## What was checked

- **`main` on v47.11.0, on Linux:** 2,779 tests of the library suite, the five link tests that run by themselves
  and the twelve slow file tests (real stores, real streams) pass, none fails. 21 are run by name only.
- **`store-doors` on v47.11.0, on Linux:** the same, with 2,808 tests of the library suite.
- **`main` before v47.11.0 (c422e396), on Linux, macOS and Windows:** the whole suite with and without
  rooms, the link tests and the slow file tests. On Windows two tests of the settings for serial and radio
  devices fail, as on every commit up to the mend 97e0efb7. The iOS builds of that commit got no machine.
- **`main` on v47.11.0 (084a807b), on Linux, macOS and Windows:** the same runs, and `ci.yml` with its lints and the
  Android build. On Windows the same two tests fail, and once, in one of two suites, a sound was missing in
  the test of large pictures. macOS passes all, and both iOS builds are green.
- **`store-doors` on v47.11.0 (2c4ede4d), on Linux, macOS and Windows:** the same. On Windows the same two
  fail; on macOS, in one of two suites, a listener had 526 of 540 sounds where a line becomes narrow, and 530
  are asked for. 47.11.0 has nothing to do with it: over 200 runs a build on Linux the builds before and
  after it do not differ. The 14 sounds came and were too old to be played: in the second in which the line
  narrows the latest sound is 350 to 400 ms late in any run, close under what a listener takes.
- **`main` with the serial devices found (53af20f7), on Linux, macOS and Windows:** all passes, on Windows for the
  first time. In `ci.yml` one test failed, of four people who add each other at once; that was the request run
  twice, above, and it is mended since.
- **`store-doors` with the serial devices found (81273d61), on Linux, macOS and Windows:** all passes, with and
  without rooms, with the link tests and the slow file tests. It is the first commit with no failure anywhere.
- **`main` with the answers remembered (c2c9d02b), on Linux, macOS and Windows:** two tests failed, each in one
  suite of eight. On Windows, the refusal that a suspended node booked, above, mended since. On macOS, a voice on
  a line that takes two thirds of it: 288 sounds came where 290 are asked for. That is a thin bound and not the
  refactor: over 200 runs a build v47.11.0 itself and this fork both give 291, and the latest sound comes after
  264 ms in the middle in both.
- **`main` (76097f7f) and `store-doors` (a9b4c53f), on Linux, macOS and Windows:** all passes on both, with and
  without rooms, with the link tests and the slow file tests. On `main` also `ci.yml`, the Android build and both iOS
  builds. **This is the code as it stands.**
- **What an older Windows figure is worth:** the line that the call tests simulate waited on Windows' coarse timer
  and was 10 to 14 ms late by itself. That, and no fault of Edge, made pictures and sounds go missing there
  (14 and 31 of 600 runs; none of 600 with the line alone made precise). Since c21a965b it is precise: 200
  runs on Windows without a failure, and the latest of a run's pictures after 58 ms in the middle, where it was
  128. Every Windows figure from before it carries that lateness; two commits compared on one machine stand.
- **Files on v47.11.0:** where the first answer is lost a file is whole after 12 to 15 s; it was 33 to 37 s before.
- **On Linux, each commit that changed code:** the library suite, clippy with four sets of features, the documentation
  build, formatting and the token list, all with warnings as errors.
- **On Linux, Windows and macOS:** the fork's own workflow on each push to `main` and `store-doors`;
  Android and both iOS targets are built.
- **Pictures**, as leviculum's page for Edge asks, measured before 47.11.0 was merged: two whole nodes on
  loopback, a minute for each case, 1,500 pictures of 20 kB. No picture was lost or given up in any case. The longest took 7 ms alone and
  12 ms beside a file; told that the uplink takes 8 Mbit/s, 25 ms alone and 38 ms beside a file on the
  same link (60 ms on `ciris.3`). The table is in [`LEVICULUM_NEEDS.md`](LEVICULUM_NEEDS.md).
- **Kept streams:** a call kept through three changes of its key reads back frame for frame, and the
  stored bytes are the bytes that were sent. Keeping does not show in the pictures' times.
- **The store's doors** against `main`, 24 devices each, a 3 MB file in chunks: 4.56 s on average
  against 4.45 s, inside the spread of a run.

Not checked: a call or a file over a real network path, a phone, a line that somebody else fills. All
numbers are from one machine with both nodes in one process.

## What is open

### Faults known and not mended

| What | How often | Whose |
|---|---|---|
| On Windows, with an uplink rate set, most pictures come too late (59 to 162 of 1,500 whole). A timer there wakes every 10 to 15 ms, and leviculum `ciris.5` keeps less than that ahead. With the timer at 1 ms all come. No rate is set unless the host says one or a call's budget is in force | Every run on Windows | leviculum (entry 8 of the needs) |
| A file's chunk that was quiet for a while is asked for again although it is on its way, on machines that are far too busy. It costs bytes, not correctness | About 5 times a device, on starved test machines only | Edge; the cause is not found |
| Where a line has no room for every sound, a listener who has left the speaker's own line for a third member never goes back, and hears about 395 of 750 sounds where one on the speaker's own line hears about 715. 47.11.0 ended the worst of it: runs in which somebody hears a speaker under 300 of 750 times went from 119 to 0 of 200 on equal lines and from 102 to 3 of 200 on unequal ones | 120 to 195 of 2,400 pairs move, on lines far too narrow | The tree's rules, which only the owner changes |

### Decisions that are the owner's

1. Whether Edge 48.0.0 waits for Persist's new store, or goes out on today's store once the doors and the
   stream seal are released; and whether kept call streams are part of it.
2. Whether the drafts go to the CIRISVerify and Constitution repositories as branches, or to forks.
3. Whether the mends of the faults that 47.11.0 still has go to `CIRISAI/CIRISEdge` ahead of the major. Three
   matter: a row under another's name, a blob without the Kernel's gate, serial devices on Windows. Two are
   small: a request that runs twice, and a refusal reported where a node was only suspended.
4. Who sets the 1 ms timer on Windows while a call runs: the host's app, Edge behind a setting, or
   nobody.
5. Where the issue for the kept streams' rulings goes in the Constitution's repository.
6. Whether a listener may go back to a speaker's own line when the path through a third member loses
   more. Since 47.11.0 it is no longer about a voice one cannot follow, but about hearing half of the
   sounds or nearly all.
7. What a node does with records it lost: it keeps serving and says so loudly, unless told otherwise.

### Kept call streams: what a release node still lacks

A release node keeps no stream. It needs doors for a kept stream in Persist (what a store must offer is
`KeptStore` and `KeptRead` in `src/call/keeper.rs`), the Kernel's reading of the room's member
`stream_keeping`, and then the call of `keeper::close_unheaded` when a node starts. What withdrawing a
kept stream means is the Constitution's to say.

## The way to a release

A proposal from Edge's side. The owner has not confirmed it, and Persist's page names no order of tags.
Steps 1 and 2 stand by themselves: they give an Edge on today's store, with everything on this page. Steps
3 and 4 wait for Persist's new store.

1. A CIRISVerify release with the stream seal, and the Constitution's text for it.
2. Persist's first tag (the doors). Edge's `main` takes `store-doors`.
3. Persist's second tag (its new store).
4. Release candidates of both, then both majors on one day.

Edge 48 is not released before all of these hold:

- [ ] no patched and no untagged dependency;
- [ ] the whole suite passes on Linux, Windows and macOS, the slow file tests included;
- [ ] a file in chunks arrives no slower than on 47.11;
- [ ] a 47.x node and a 48 node exchange rows, files and a call;
- [ ] a 63.x store that Persist's mover has moved passes Edge's suite;
- [ ] pictures come whole with a rate set on Windows and macOS;
- [ ] the threat model is written anew for this line ([`THREAT_MODEL.md`](THREAT_MODEL.md) describes
  44.x and has only the new surface added);
- [ ] it is in `CIRISAI/CIRISEdge`.

## How to go on from here

For whoever takes this up, in the order in which it unblocks:

1. **When CIRISAI/CIRISPersist#1406 is merged and tagged:** on `store-doors` put the tag in place of the commit
   in both `ciris-persist` lines of `Cargo.toml`, run the checks below, and merge the branch into `main`.
   Persist's branch `ceg-store/statement-id-named` follows it: a takedown is then said before a blob's first
   byte. Edge's test
   `persist_adapter_a_blob_of_a_file_taken_down_here_is_refused_by_name` can then ask for that.
2. **When a CIRISVerify release has the stream seal:** move the three CIRISVerify pins to it and take the `[patch]`
   out of `Cargo.toml`. The patches to bring there are on `drafts/link-stream-seal`.
3. **When leviculum tags again:** run the picture times with a rate on Windows (entry 8 of the needs) before the pin
   moves.
4. **For kept call streams:** the doors in Persist, then a keeper over them in place of the store in memory; the
   whole of what a store must offer is in the README of `drafts/kept-call-streams`.
5. **When upstream Edge tags again:** merge the tag into `main`, then `main` into `store-doors`. `docs/TELEMETRY_TOKENS.md`
   is made by `tools/token_list.py`; take either side and run it again.

## Room for what comes

leviculum has said that two more handles come: the receiver says what it needs first, and a node finds
its uplink's rate by itself on a line that others use. Edge has built neither. `Shared::set_uplink`,
the rank of a picture (`src/call/picture.rs`) and the rule for link requests
(`src/mesh/rns/strangers.rs`) are each in one place, so that a handle can take their place.

Also leviculum's and not used by Edge yet: `block_address`, `block_identity`, `vouch_for_link`. Whom a
node blocks or vouches for is the host's word, and Edge has no call for the host to say it.

## How to run the checks

```bash
F="transport-reticulum mesh-harness test-anchor"
cargo clippy --locked --all-targets --features "$F" -- -D warnings
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --all-targets --no-default-features -- -D warnings
cargo clippy --locked --all-targets --no-default-features --features transport-reticulum -- -D warnings
cargo test --locked --lib --features "$F" -- --skip live_receipt_tests
cargo test --locked --lib --features "$F" -- --test-threads 1 live_receipt_tests
python3 -I tools/token_list.py check
```

The picture times are a test that is run by name:

```bash
cargo test --locked --lib --features "$F" -- --ignored --nocapture \
  node_measure_each_picture_until_it_is_whole_alone_and_beside_a_file
```
