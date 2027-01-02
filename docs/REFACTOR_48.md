# The refactor toward Edge 48

This page says what the refactor is, what is done, where it lives, what has been checked and what is
still open. It is written for whoever takes the work over or reviews it. It is not a release: the
crate calls itself 47.11.2, and the work is on the branch `next/48` of `CIRISAI/CIRISEdge`.

State of 2027-01-01. **If you take this over, read "Since the hand-over" first, then "In short", "The way to a
release" and "How to go on from here"; the rest is for looking up.**

## Since the hand-over (2027-01-01)

The session that built this on the fork has ended. The Edge session that brings the work into `CIRISAI/CIRISEdge`
carries it on. **Where this section and a later one differ, this one holds.** The later sections are the state at the hand-over.

**Decided by the owner on 2027-01-01**

- The next release is Edge 48: this refactor on Persist's store without SQL. No 47.x release comes before it. A 47.11.2
  on Persist v63.11.0 was prepared and is not tagged; its changes are merged in here.
- The five mends do not go out ahead of 48. Decision 3 below is settled so.
- The refactor is in `CIRISAI/CIRISEdge` as the branch `next/48`.
- The stream seal follows the plan on CIRISAI/leviculum#137 (its comment of 2027-01-01): the key that a node gives its
  carrier covers every packet of the link, and no longer the packets of streams alone.
- **Direct paths with nodes of the 47 line stay, for a time.** The Constitution's text allows no address for a direct path
  before the carrier seals under the carrier key, with no clause for an older peer (CIRISConstitution#339). Edge 48 keeps
  them with 47 nodes so that links with agents already released are not broken, back to Edge 47.7.0 (the agent release
  3.1.1, through CIRISServer 0.7.7). It is a listed difference from the text, and the release notes name it. **It ends once
  every platform has a release with the refactor out**; `src/mesh/direct.rs` carries the TODO.
- The findings that were kept out of public text are issues now, and every item of this page has one. What Edge 48 waits
  for is CIRISEdge#1320; the owner's open decisions are CIRISEdge#1311.
- **Two calls are the gate of the release** (CIRISEdge#1325). A class of 50 whose teacher shows all the students at
  once. And one slow phone's stream taken by 100 viewers: the phone sends one copy, to an ordinary member's device, and
  everybody else takes the stream from that device and from those behind it. Up to 47.11.2 a call is built for 16
  people with every pair linked. Where they stand on this line:
  - **The class holds with whole call nodes in one process** (`mesh::wire::call::tests`, run by name because they are
    slow). Every member is a node's whole call, with its keys, its group, its sender and its pacer; every link is keyed
    by the real handshake and sealed; the links are those of the call's cut. The teacher's host is handed every picture
    of all 49 students and every student's host every picture of the teacher. It holds where every device relays, and
    where none does. Where none does, no ask along the links finds a way, and a call that nobody has offered a stream
    for five seconds asks its node for a link to the stream's publisher: 30 links came up so, and the teacher ended
    with a link to every student.

    The teacher speaks in these runs: its stream carries sound beside the picture, and every student's host is
    handed at least nine in ten of it. In a third run a student speaks too and every other student takes that
    student's sound alone: everybody is handed both voices. That run found a defect, which is mended: the hosts of
    students whose devices pass the speaker's picture on to the teacher were handed that picture too, 175 in five
    seconds, for a node handed its host all it took of a stream. A host is now handed the layers it asked for
    (CIRISEdge#1334). The lines of these runs have no limit, so they say that the sound arrives and not what it
    costs a line (CIRISEdge#1333).
  - **The phone's stream holds where the call cores of 101 members run in one process** (`call::core::tests::big`):
    all 100 viewers are handed it and the phone sends to one member. **With whole call nodes it holds too**
    (`mesh::wire::call::tests`). The phone has a line of 300 kbit/s there, which carries one copy of the least
    picture a call names and not two. Its pacer reads the line as a node's does and its encoder does as it is told.
    Every one of the 100 viewers is handed a picture in every second from the first, the last of them its first
    picture 1.75 s after the start. The phone sends to two members in its second and third second and to one from
    the fourth to the 30th; its picture is never told smaller, and its pacer throws nothing away.

    The first run of it found a defect, which is mended. The node's pacer held the phone to its line and threw away
    what the line could not carry, 10,212 chunks of pictures in 30 seconds, and the call was not told. Its tree counted
    all of it as sent and let more members in, up to nine, and after the first seconds no viewer was handed a whole
    picture. In a call of more than 16 a node now commits of its uplink no more than its budget says the line
    carries, gives members up at the tick it has promised more, keeps what the line taught for a minute, and widens
    nothing while the far ends say a queue is on the line. A call of 16 or fewer is as it was.

    What it does not do. The line is known once the budget is in force, some two seconds into a call, and until then
    a publisher sends to two; a host that knows what its carrier claims could say so (CIRISEdge#1331). A second copy
    is tried about once a minute. A standby is sent a picture of one layer whole, and it is let in on room that
    nothing has measured: where two copies of a smaller picture fit the line, the phone was at four for most of a
    second (the same run with `PICTURE=700`; CIRISEdge#1329). What the pacer throws away is still not told to the
    call (CIRISEdge#1330). And on a line of 220 kbit/s the call tells the host after 12 s to send voice alone, as 47
    does where less than 100 kbit/s is left for sound and picture; that rule is unchanged.

    The one member the phone sends to may stop, as a device does that loses its power: its links stay up and nobody
    is told. Every path to the stream runs through it. Before, nobody was handed a picture again for as long as those
    links stayed up: the phone went on sending its one copy to it and refused everybody else, and the viewers read a
    stream of which nothing arrives on any path as one with nothing to say (CIRISEdge#1332). Now the phone's sender
    reads that far end as silent and the call gives the member up after five seconds; a viewer that asks its source
    again and gets no answer leaves it; a standby that stopped offering is not asked to take over; and a member the
    phone lets in because it has none takes the room of a standby. With whole nodes, the relay stopped at the 6th,
    9th, 12th, 15th, 18th, 20th, 24th or 28th second: no viewer is handed a picture for five or six seconds, and every
    viewer that lives is handed one in every second from 9 to 11 seconds after the stop. The run that stops it at the
    twelfth second is a test (`..._comes_back_when_its_relay_stops`). A far end that has never reported, which is a
    node before 47.9.0, is not read as silent.

    These runs carry a picture and no sound, and a live stream has sound. With sound the run does not hold on the
    300 kbit/s line (CIRISEdge#1333). A sound frame is a chunk of its own, and a chunk adds 253 bytes on the line to
    what it carries: 60 bytes of sound every 20 ms, as the hosts send it, go out as 313, which is 125 kbit/s for
    24 kbit/s of sound. With whole nodes and one stream that carries both, as a host publishes a camera with a
    microphone: on 300 kbit/s the phone is told the voice alone for 7 of its 30 seconds, on 350 for 6, and from 400
    it is never told less than the least target with a picture in it. With sound frames of 60 ms it holds on 300.
    A run with sound, frames of 20 ms on a line of 400 kbit/s, is a test beside the release's
    (`..._with_sound_...`). Which the release's call takes, a phone with more line or longer sound frames, is not
    decided.
  - **Being let in.** Whoever came into a new call as the seventh or later held the Welcome within seconds and was
    not let in until they pressed again, a minute later: found by the Server's run of eight whole servers
    (CIRISEdge#1327). A row's leaves were checked at the door up to the first whose vouch the door had not read, the
    door read one vouch between two passes, and a round has four passes; and when the passes ran out nothing said
    that the room was due again. Now every leaf of a row is asked before the row waits, so a Welcome or a Commit
    costs one pass whatever its size, and a room the door still reads for is read again at the next round. At the
    wire, with a door that reads late: a Welcome of 7, 16 and 50 leaves is read in one round with the same number
    of passes; a Commit that lets eight in is read in one round; a device six Commits behind catches up with no new
    row. The run of eight servers on this commit is the measurement that is owed.
  - **Neither has run over the mesh or between devices**, and the two boxes below stay open until they have.

  A call of 16 or fewer is on the wire as it was. What stopped the two calls, each by its place in the code, what the
  model says of the links they need, and what was built are in [`FSD/CALL_CELLS_MODEL.md`](../FSD/CALL_CELLS_MODEL.md),
  section 8.

**Where it lives now**

| Where | What it is |
|---|---|
| `CIRISAI/CIRISEdge`, `next/48` | The line toward 48: the fork's `main` (91b3f6d7) with 47.11.2 merged in (Persist v63.11.0, Kernel 0.18.0). The crate calls itself 47.11.2 |
| `try/48-on-persist-ceg` | `next/48` on Persist's new store, for its tests only. It pins the merge of CIRISPersist#1424 in Persist's `main` (46951e24) with the features `ceg` and `ceg-under-test` |
| `emooreatx/CIRISEdge` (the fork) | `deps/cirisverify-27.5.0-link-stream-seal`, which the `[patch]` builds from (**do not delete it**); the two `drafts/*`; and the workflows `fork-platforms.yml` and `fork-lint.yml`, which run the suite on Windows and macOS when started by hand |

**The stream seal**

- CIRISVerify has it on a branch of its own, `feat/link-stream-seal` (4c53faae: its v27.5.0 with the seal), under the names of
  the plan: `link_carrier_key`, `CIRIS-E1-LINK-CARRIER-V1`. Edge builds `ciris-crypto` from that commit. Cargo takes no patch
  from the repository it patches, so the same commit lies on the fork's `deps/` branch above.
- **CIRISVerify tagged it as v27.6.0** (b3156d23), after the Constitution ruled on the text and on the label
  (CIRISConstitution#339, on its branch `rc26`). Between 4c53faae and the tag only version files, documents and the
  registration script differ: the crypto crate is the same byte for byte.
- Edge's three CIRISVerify pins move to the tag **together with Persist's**, and the `[patch]` goes then. Persist v63.11.0
  and its branch for 64 pin v27.4.1, and two tags in one build make two copies of the key types both share.
- Until then a host that builds Edge repeats the `[patch]` in its own `Cargo.toml`: a patch counts only at the root of a
  build. CIRISServer's release gate refuses that.
- Edge's own part waits for leviculum `0.36.0+ciris.7`, where `set_host_key` returns at once: give the key with it where
  `set_bulk_key` is called today; with a 48 node (one that said `CSTR`) no direct path and no stream before the link says
  `seals()`; a 47 node (one that answered `CSTR` with `no_handler`, under the per-frame seal) as today; a peer that has
  said neither gets no direct path, however long it is silent; no `links_need_host_key()` yet. Two tests are promised to CIRISVerify: streams wait for
  `seals()`, and a session's seal is made once (CIRISEdge#1295).

**Persist**

- Its release is 64.0.0, with Kernel 0.19.0. **The store moves by itself**, inside the first open. A host calls nothing
  before and goes on giving `sqlite:///…/x.db`, which then means the store in the folder `x.db.ceg`. This takes the place of
  "the host calls the mover and opens a `ceg://` address" below, which holds for the trial commit only.
- One process at a time on a store's address. The first open can take long with a big file; `under_way()` tells how far it is.
- The sealed files that `SealedKv::open` keeps (the keys of rooms and call groups) become compartments of the one store,
  taken over when `open_mls_state` is called with the old path. The store has one writer, and a call's new key is saved
  before it is sent: a host runs no `maintain()` during a call (CIRISEdge#1304).

**Needed for 48 and in no list below**

- Agents in calls (CIRISEdge#1301, Kernel 0.18 and 0.19): `mls_signer_seat_impl` is told the room, and the kernel's
  `mls::seated_before` takes the place of `mls_roster_heads_impl`. It waits for a Persist commit with Kernel 0.19.
- The factor `DISK_TENTHS` measured anew on the new store (CIRISEdge#1304).
- Two room keys under one name (CIRISEdge#1305). It concerns Edge's own voice pass, which CIRISServer does not use.

**Checked on `next/48`**, on one Linux machine:

| Commit | What it is | Result |
|---|---|---|
| 41831181 | The fork's `main` with 47.11.2 merged in, and `ciris-crypto` from CIRISVerify's 4c53faae (the carrier key) | Seven lints clean. Suite with the features `transport-reticulum mesh-harness test-anchor`: 2,817 passed, none failed, 21 ignored. The 12 slow file tests, alone: all passed. Among them 80 tests of `mesh::rns` and nine of whole nodes over real leviculum |
| ac33a59a | The same before CIRISVerify's commit | Seven lints clean. The person tests with 16 copies at once on two processors: 16 of 16 |

The suites first reported for ac33a59a and 20f469e4 (2,716 passed) were built without the three features, by a mistake in the
script that built them: no test over real leviculum was in them. The row above is the first whole run.

Windows and macOS have not run on `next/48`.

One test fix came with the merge: what a person test puts is in no feed page before the test says so (`MemStore::shut_feed`).
It is for `node_a_person_fetch_pages_until_the_cursor_is_none`, which was red now and then on Windows. It has not been run on
Windows yet.

## In short

Edge's mesh and calls now use what leviculum 0.36 offers, in place of what Edge had built around an
older leviculum. The split of work is:

- **Edge** decides whom it trusts, what the user agreed to and what is needed first.
- **leviculum** moves the packets and has a handle for each of those decisions.

Where Edge worked around something, the workaround is gone. Where leviculum lacked something, the need
was written down in [`LEVICULUM_NEEDS.md`](LEVICULUM_NEEDS.md) and not built around; leviculum
`0.36.0+ciris.5` answered all seven needs of the first list, and one has come up since.

**The owner decided on 2027-01-01 that Edge 48 waits for Persist's new store.** It does not go out on today's.

The second half of the work is with Persist: the two engines share a hot path (a file's bytes from the
wire into the store) and are to be replaced by one matched pair of releases, Edge 48 and Persist's own
major. Persist's page is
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
| The store's seam | See "The store's doors" below | The adapter named Persist's SQLite backend and handed blobs over whole | e3823830, c96528c7, e2beba4d |

### Faults found and mended on the way

- **A row was taken under the statement id its sender wrote**, not the one its bytes have (213971d2,
  c215d18e). A peer could answer with another statement's bytes: the store kept them for what they are,
  and Edge booked the wanted row as arrived. **47.11.1 still has this.**
- **A blob could be served on the store's placement answer alone**, with the Kernel's offer gate never
  asked, where the file's plan could not be read (92bed0a8, d60bce95). **47.11.1 still has this.**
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
  a real port, which the driver opens. **47.11.1 still has this.**
- A request whose answer was lost on the way could run twice, and its asker's next one was refused for 0.4 s. The door
  remembered four answers for owner rows, for all who ask together. In the test where four people add each
  other at once that was so in 25 of 96 runs, and since the mend in none of 216. 47.11.1 has this; it costs a
  moment and nothing else that was found.
- A frame that went out in the moment a node was suspended was reported to the host as a refusal, though nobody
  had refused anything. It is only counted now. 47.11.1 has this.
- A row that came after its link was gone was counted as a full stranger limit (fe275d41). 47.11.0 has
  the same fix, under the same name.
- A wire that was told to stop left its store questions running (34960047).
- **Two nodes that dialled each other at the same moment could be left without the other's accord set**, the rows a halt
  travels with (a5cda58f). This was the refactor's own fault, and no 47 release has it: the set went on the link's stream, the
  first `Have` passed it on the Channel, and the far end takes the set only until then. 39 of 335 runs under load, and
  none of 349 since.

## What another node sees

A 48 node and a 47 node work together. Nothing that a 47 node reads has changed.

- **`CSTR`**, a request of kind `0x4353_5452` on the identity link, says "I read sealed streams". A node
  opens a stream only to a peer that said so. An older node answers `no_handler` and is sent frames as
  before. This word is needed because 47.10.0 and older accept every stream and read none, without an
  error.
- **`Carries`** of a call has one more byte after its two numbers, which an older node ignores. Its
  first bit says "I read pictures as streams". Its second bit says "the layers I ask for on a
  SUBSCRIBE are the most that I and those I pass the stream on to need". A node sends an end that
  said so only the layers it asked for, and a relay counts the ask of such a listener when it asks
  its own parent. An end that did not say so, which is every node up to 47.11.2, is sent all the
  layers as before and counts as needing all of them: its ask covers only its own viewer, and a
  parent that obeyed it would starve whoever takes the stream from it.
- **"No picture"**, bit 1 of a SUBSCRIBE's flags: the listener takes the sound of the stream and no
  picture, not the base layer either. A person's sound and camera are one stream, so a listener
  cannot leave the stream to be rid of the picture, and the least a cap could say was the base layer,
  which is the whole picture of an app that sends one size. The sender and every relay obey it, and a
  relay asks its own parent for no picture while nobody behind it takes one. The host says it with
  `LayerPolicy::SOUND_ONLY`, which is a new field of that type. The bit goes only to an end that said
  the second bit of `Carries`: a node up to 47.11.2 refuses a SUBSCRIBE with a flag it does not
  know, so such a parent is asked for the base layer.
- **`LooksAt`**, call control kind `0x0D`, tells the end a stream comes from that this viewer looks at
  it. It goes on the link's sealed channel to that end and to nobody else.
- **`Wants`**, call control kind `0x0E`, asks the end that gets it to take a stream, so that the
  sender can take it from there. A viewer sends it when it shows a stream and nobody it has a link to
  offers it; the end that takes the stream then offers it and is asked for it like any parent. It
  carries the stream and how many members the ask has passed, holds for 3.5 s and is said again every
  second while it is needed. It goes only to an end that said the second bit of `Carries`; that bit
  now also says "I know `Wants`, I read an OFFER of four ancestors, and I list bindings by name". A node up to 47.11.2 is
  never sent it. Such a node cannot ask, so a 48 node that relays and has a link to one keeps every
  stream of the call and offers it, as a 47 node does.
- A node that does not show a stream and passes it on to nobody leaves it: it tells its parents, and
  they stop sending it. A 47 node took every stream of the call and dropped what it did not show.
- **Bindings by name**, call control kinds `0x0F` (holds) and `0x10` (needs): a list of 1 to 255
  names, each the first 16 bytes of the SHA-256 of a stream binding as it is sent. A binding is some
  3,500 bytes, and a node used to send every binding it held to every link. In a call of more than
  16 a node now tells a link the names of the bindings it holds, and the link's end asks for those it
  lacks. A publisher sends a new binding whole to three of its links and tells the others its name a
  second later, so its line carries three copies and not one for each link. A binding that does not
  come is asked for from the next member that named it, six times in all. The two kinds go only to
  an end that said the second bit of `Carries`. In a call of 16 or fewer every binding goes whole to
  every link, as before.
- In a call of more than 16 a node offers a link that neither takes a stream from it nor asked for it
  four of the streams its own viewer shows each second, in turn, and no longer all of them.
- In a call of more than 16 a stream may be five deep and an OFFER names up to four ancestors; a node
  is sent a stream only after it asked for it; and a node asks for links to the members of its cell
  and to two of every other part of the call, not to everybody (`call::cut`). In a call of 16 or
  fewer all three are as they were: three deep, three ancestors, the whole stream to a member that
  has not chosen a parent yet, and a link for every pair. A 47 node refuses a list of more than 16
  attendees, so it is in no call where these differ.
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
| `StorePort` | `statement_id_of`, `declared_size`, `blob_part` and `receive_begin`, `receive_write`, `receive_finish`, `receive_abort` are new | All have a default, so a store of a host's own still builds |

Counters are in [`TELEMETRY.md`](TELEMETRY.md); every name is in
[`TELEMETRY_TOKENS.md`](TELEMETRY_TOKENS.md).

## Where it lives

Everything is on the fork `emooreatx/CIRISEdge`.

| Branch | What it is |
|---|---|
| `main` | Edge v47.11.1 with everything above. Pins: Persist v63.10.1, CIRISVerify v27.4.1, leviculum v0.36.0+ciris.6, all by tag, and `ciris-crypto` from this fork (below). `next` is where a change is checked before it goes to `main`; it holds nothing more |
| `try/persist-ceg-3` | `main` on Persist's new store, for its tests only. This is what Edge 48 is to become |
| `fix/five-mends-47.11.1` | **For a 47.x release:** v47.11.1 with the mends of the five faults that it still has, and nothing else of the refactor. Whether it goes to `CIRISAI/CIRISEdge` is the owner's to say (decision 3) |
| `drafts/link-stream-seal` | The stream seal as patches for CIRISVerify v27.4.1, with known answers, and the text for CC 5.3.3.10 on the Constitution's v1.0-rc25 |
| `drafts/kept-call-streams` | The text for CC 5.1, 5.3.3.7 and 5.3.3.8 with the five rulings on kept streams, on v1.0-rc25 |
| `deps/cirisverify-27.4.1-link-stream-seal` | CIRISVerify v27.4.1 with the seal applied, which `main` builds `ciris-crypto` from. **Do not delete it** while the `[patch]` is in `Cargo.toml` |
| `store-doors` | Merged into `main` on 2027-01-01. Used up |
| `streams`, `fix/*`, `pair/*`, `ci/*`, `try/persist-ceg-2`, the other `deps/*` | Used up. Older commits build from the older `deps/*`; nothing on `main` does |

Nothing of the work is kept anywhere else. The two drafts are patches because they belong to CIRISVerify and to the
Constitution, and nothing was pushed there; applied to the commit in each `BASE` they give the trees they were made from.

**What keeps `main` from being released as it is:** `Cargo.toml` has a `[patch]` that takes
`ciris-crypto` from the fork, because the stream seal is in no CIRISVerify release. The seal's
construction is a draft that was reviewed once and is not ratified.

### The store's doors

Persist v63.10.0 has them (CIRISAI/CIRISPersist#1406), so they are on `main` since 2027-01-01.

- The Persist adapter names no backend: it goes through the engine's doors. So it can stand on another store.
- A blob that arrives is written to the store as its bytes come (`begin_blob`, `write`, `finish`). Edge
  no longer gathers it in memory and no longer hashes it. A blob can be served in parts.
- The receive gate is asked once for a blob, not twice.
- A blob the store keeps putting off is asked for less and less often.
- A real takedown at the store ends a pull by name, tested on the real store.

### Where Persist stands

From Persist's own pages of 2026-12-31 and 2027-01-01. Where they and this page differ, Persist's hold.

- **Step 1, the new store**, is built and checked, and in Persist's `main` (CIRISAI/CIRISPersist#1422). Nothing uses it yet.
- **Step 2, the new store behind Persist's traits**, is the branch `ceg-store/s2-on-6310`, on 63.11.0, behind the feature
  `ceg`. Persist's whole suite passes on it, 3,617 tests. Its pull request is the next thing there.
- **Step 4, the mover** of a 63.x store, is `ceg-store/s4-on-6310`. It moves statements, a device's facts and the bytes of
  blobs, and was reviewed twice. It has not moved a real node's store.
- **Not decided there:** the version, the order of tags, and the day on which SQLite stops being what a host gets. Its page
  says that SQLite stays until the owner decides otherwise, so the decision above has to reach it.

**Edge on the new store** (`try/persist-ceg-3`, on step 2 at 30336277), at the fork's CI on 2027-01-01:

- Linux and Windows: the suite with rooms passed but for two tests, and the twelve slow file tests passed, macOS too. Neither of
  the two was the store's: one helper asked for SQLite by name, and one expectation is changed by 63.11.0 itself (below).
  Both are mended in 72ef1267 and pass.
- A file arrives about as fast as on SQLite: the slow file tests took 480 s on Windows (496 s on SQLite) and 498 s on Linux
  (427 to 503 s on SQLite). The two were not run on one machine by turns.
- One whole run of 72ef1267 had been asked for when this was written.

**What moving the pin to Persist v63.11.0 takes**, on either store: nothing in Edge's own code, and nine places in the tests. They are
on the same branch, in `src/store_port/persist/live_*.rs`: `accept_invitation` takes `own_records`, `ResignRefs::PublicRoom` has
`voice` as an option and `cites` in place of `voice_cites`, and a roster's heads name another device's yes too, where that
came in a row of its own.

## What was checked

**The code as it stands is a5cda58f, on Edge v47.11.1.** What came after it on `main` is documents only.

| At the fork's CI | Suite with rooms | Suite without | Link tests | Slow file tests |
|---|---|---|---|---|
| Linux | 2,811 passed | 2,450 passed | 5 of 5 | 12 of 12 |
| Windows | 2,810 passed | 2,449 passed | 5 of 5 | 12 of 12 |
| macOS | 2,811 passed | 2,450 passed | 5 of 5 | 12 of 12 |

Nothing failed. Lint is green: formatting, clippy, the documentation, the token list and `deny`. Android and iOS are built
by `ci.yml` when `main` moves.

Commits before it, for whoever compares:

| Commit | What it was | Result |
|---|---|---|
| a7bf4a74 | v47.11.1 and the store's doors, without the mend of the accord set | All green at CI on the three systems, and lint |
| 76097f7f, a9b4c53f | `main` and `store-doors` on v47.11.0 | All green on Linux, Windows and macOS, with and without rooms, with the link tests and the slow file tests; on `main` also `ci.yml`, Android and both iOS builds |
| 81273d61 | `store-doors` on v47.11.0 | The first commit with no failure on any system |

- **Two bounds of the call tests are thin**, and a red run of one of them alone is not news: 290 of 300 sounds on a line that
  takes two thirds of a voice (v47.11.0 itself and this fork both give 291; 288 came once on macOS), and 530 of 540 where a
  line becomes narrow (526 came once on macOS).
- **The call tests run on real time.** Run them with no more threads than the machine has cores. With twelve threads on four
  cores eleven tests of the suite failed for no other reason.
- **One test of a person's rows is red now and then on Windows:** `node_a_person_fetch_pages_until_the_cursor_is_none`, where some
  rows had already come by the ordinary replication. Five times in some 500 runs; nothing is lost in it.
- **Windows figures from before c21a965b** carry 10 to 14 ms of lateness of the simulated line itself. Two commits
  compared on one machine stand; the figures by themselves do not.
- **Files on v47.11.0:** where the first answer is lost a file is whole after 12 to 15 s; it was 33 to 37 s before.
- **Pictures**, as leviculum's page for Edge asks, measured before 47.11.0 was merged: two whole nodes on
  loopback, a minute for each case, 1,500 pictures of 20 kB. No picture was lost or given up in any case. The longest took 7 ms alone and
  12 ms beside a file; told that the uplink takes 8 Mbit/s, 25 ms alone and 38 ms beside a file on the
  same link (60 ms on `ciris.3`). The table is in [`LEVICULUM_NEEDS.md`](LEVICULUM_NEEDS.md).
- **Kept streams:** a call kept through three changes of its key reads back frame for frame, and the
  stored bytes are the bytes that were sent. Keeping does not show in the pictures' times.
- **The store's doors** against the way before them, 24 devices each, a 3 MB file in chunks: 4.56 s on average
  against 4.45 s, inside the spread of a run.

Not checked: a call or a file over a real network path, a phone, a line that somebody else fills. All
numbers are from one machine with both nodes in one process.

## What is open

### Faults known and not mended

| What | How often | Whose |
|---|---|---|
| On Windows, with an uplink rate set, most pictures come too late (59 to 162 of 1,500 whole on `ciris.5`). A timer there wakes every 10 to 15 ms, and leviculum keeps less than that ahead. With the timer at 1 ms all come. No rate is set unless the host says one or a call's budget is in force. `ciris.6` is no better: 7 to 15 in 100 come whole | Every run on Windows | leviculum (entry 8 of the needs) |
| A file's chunk that was quiet for a while is asked for again although it is on its way, on machines that are far too busy. It costs bytes, not correctness | About 5 times a device, on starved test machines only | Edge; the cause is not found |
| A file's own way into the store takes 3 to 5 % longer than the old one, somewhere between two of its parts. It is inside the spread of a run and was found by pairing runs | Small | Edge or Persist; the cause is not found |
| The store is asked the same question about a file again although nothing changed. Of 465 questions whether a blob may be received 390 had been asked before, with the same answer. It costs time at the store, not correctness | Every file with several receivers | Both: Persist would have to say what an answer waits for |
| Where a line has no room for every sound, a listener who has left the speaker's own line for a third member never goes back, and hears about 395 of 750 sounds where one on the speaker's own line hears about 715. 47.11.0 ended the worst of it: runs in which somebody hears a speaker under 300 of 750 times went from 119 to 0 of 200 on equal lines and from 102 to 3 of 200 on unequal ones | 120 to 195 of 2,400 pairs move, on lines far too narrow | The tree's rules, which only the owner changes |

### Decisions that are the owner's

**Decided:** Edge 48 waits for Persist's new store (2027-01-01).

Open, with what the refactor would advise:

1. **Kept call streams:** part of 48? They need doors in Persist. Advice: yes, if Persist builds the doors with the new store.
2. **The drafts** for CIRISVerify and the Constitution: as branches in their repositories, or as forks? Advice: branches.
3. **The mends of the five faults that 47.11.1 still has:** to `CIRISAI/CIRISEdge` ahead of the major? They are ready as the branch
   `fix/five-mends-47.11.1`. Three matter: a row under
   another's name, a blob without the Kernel's gate, serial devices on Windows. Two are small: a request that runs
   twice, and a refusal reported where a node was only suspended. Advice: yes, all five, the more so since 48 waits.
4. **The 1 ms timer on Windows** while a call runs: the host's app, Edge behind a setting, or nobody? Advice: the host's app.
5. **The rulings on kept streams:** who opens the issue in the Constitution's repository?
6. **Whether a listener may go back to a speaker's own line** when the path through a third member loses more. Since 47.11.0
   it is no longer about a voice one cannot follow, but about hearing half of the sounds or nearly all. Advice:
   allow it; it can come after 48.
7. **What a node does with records it lost.** Advice: it keeps serving and says so loudly, unless told otherwise. With the
   new store this gets a door: Persist's `News` has `statements_lost`.

Persist has a list of its own in its `STATE.md`. Two of them touch Edge: whether a damaged record that would withhold
something counts as in force, and when SQLite stops being the default.

### Kept call streams: what a release node still lacks

A release node keeps no stream. It needs doors for a kept stream in Persist (what a store must offer is
`KeptStore` and `KeptRead` in `src/call/keeper.rs`), the Kernel's reading of the room's member
`stream_keeping`, and then the call of `keeper::close_unheaded` when a node starts. What withdrawing a
kept stream means is the Constitution's to say.

## The way to a release

The first line is the owner's decision. The order of the steps is a proposal from Edge's side; Persist's page names no order
of tags.

1. **Persist:** the pull request of step 2, then the first mend that its page names (the note of a loss, in a second place),
   then the pull request of the mover, then a rehearsal of the move on a copy of a real store. Only the owner can give that copy.
2. **CIRISVerify** releases the stream seal, and the Constitution gets its text. This needs nothing of Persist and can go on
   at the same time.
3. **Persist tags the new store.** Edge takes the tag in place of today's pin, and opens the new store.
4. Release candidates of both, then both majors on one day.

Edge 48 is not released before all of these hold:

- [ ] no patched and no untagged dependency;
- [ ] the whole suite passes on Linux, Windows and macOS, the slow file tests included;
- [ ] the same on Persist's new store (`try/persist-ceg-3` is the trial);
- [ ] a file in chunks arrives no slower than on 47.11;
- [ ] a 47.x node and a 48 node exchange rows, files and a call;
- [ ] a 63.x store that Persist's mover has moved passes Edge's suite;
- [ ] pictures come whole with a rate set on Windows and macOS;
- [ ] a class of 50: the teacher is handed all 49 pictures, and no student is sent one it does not show (CIRISEdge#1325);
- [ ] one phone's stream to 100 viewers: the phone sends one copy, and all 100 are handed the stream (CIRISEdge#1325);
- [ ] the threat model is written anew for this line ([`THREAT_MODEL.md`](THREAT_MODEL.md) describes
  44.x and has only the new surface added);
- [ ] it is in `CIRISAI/CIRISEdge`.

## How to go on from here

For whoever takes this up, in the order in which it unblocks:

1. **Give the stream seal leviculum's new key, before the draft goes to CIRISVerify.** `ciris.6` has `set_host_key`: one key of
   the hosts' for all that a link carries, in place of `set_bulk_key`, which covers the streams' packets alone. Edge calls
   `set_bulk_key` today, and the draft names that key `link_bulk_key`. What to do is in leviculum's
   `docs/src/developer/edge-handles.md`, "Quantum-safe links". Edge's own seal stays. It changes the seal's draft and the text of
   CC 5.3.3.10, so the owner should see the plan first, as with the seal.
2. **When Persist names a new commit of step 2, or tags it:** put it into `try/persist-ceg-3` and run everything. The commits there
   show all that is needed: the pin, the feature `ceg` (and `ceg-under-test` for the tests), two dev profiles, and what
   63.11.0 changed (see "Where Persist stands").
3. **For a node on the new store** Edge itself needs little, since the adapter names no backend. The host does the rest: it
   calls the mover before it opens an engine, and opens a `ceg://` address. What is Edge's:
   - to hand on what the store says of a loss (decision 7);
   - to hand on that **a key of the device itself is lost**. The new store makes none in its place until the host decides. On the
     trial branch Edge takes this as a wait, by the name `sealed_kv_content_key_missing`; nobody is told yet, and a person has to
     be, for only they can bring the old key back or order a new one;
   - a test that a store which was moved passes Edge's suite.
4. **When a CIRISVerify release has the stream seal:** move the three CIRISVerify pins to it and take the `[patch]`
   out of `Cargo.toml`.
5. **When leviculum tags again:** run the picture times with a rate on Windows (entry 8 of the needs) before the pin moves.
6. **For kept call streams:** the doors in Persist, then a keeper over them in place of the store in memory; the
   whole of what a store must offer is in the README of `drafts/kept-call-streams`.
7. **When Persist has `ceg-store/statement-id-named`** (not in 63.11.0): a takedown is then said before a blob's first byte, and
   Edge's test `persist_adapter_a_blob_of_a_file_taken_down_here_is_refused_by_name` can ask for that.
8. **When upstream Edge tags again:** merge the tag into `next`, run the checks, and move `main` to it. `docs/TELEMETRY_TOKENS.md`
   is made by `tools/token_list.py`; take either side and run it again. If CIRISVerify's pin moves with it, put the
   draft's patches on the new tag first and push that as a new `deps/` branch.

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
