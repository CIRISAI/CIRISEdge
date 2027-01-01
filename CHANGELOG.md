# Changelog

Full notes for every release are in [docs/RELEASE_NOTES.md](docs/RELEASE_NOTES.md).

## Unreleased: toward 48.0.0

From the fork `emooreatx/CIRISEdge`, with 47.11.2 below merged in. The crate still calls itself 47.11.2. It waits for Persist's new store. What is done, what was measured
and what is open: [docs/REFACTOR_48.md](docs/REFACTOR_48.md). Between a 47 node and one of these nothing changes: it
is sent frames and datagrams as before.

### Security
- **A row is taken only for the statement its bytes are.** A peer could answer with another statement's bytes under
  the id that was asked for: the store kept them for what they are, and Edge booked the wanted row as arrived and let
  the other one pass the rule of what a device takes. The store names the bytes now before anything goes by the id.
  47.11.1 has this fault. Counters: `mesh_row_not_the_statement`, `mesh_row_name_unchecked`.
- **No blob is served without the Kernel's gate.** Where a file's plan could not be read at that moment, the store's
  answer on placement alone was enough. It is a wait now, and a chunk of a file with no plan is asked about with the
  size its row declares. 47.11.1 has this fault. Counter: `mesh_blob_serve_ungated`.
- **Streams have a seal of their own** (CC 5.3.3.10, E1; the construction is a draft, built from a fork of CIRISVerify
  until a release has it). Each stream has a key and a count under the link's hybrid keys, bound to leviculum's number
  of it; leviculum's own stream packets are under a key of the same exchange.
- **A rule for link requests, before any key is made** (`RnsConfig::link_requests`): 64 answers for one address and 256
  for one interface in ten seconds. Behind a proxy on another machine set `per_source` to `0`. Counters:
  `mesh_link_request_over_source`, `mesh_link_request_over_interface`.

### Added
- **A file's bytes go into the store as they come**, over the doors of persist v63.10.0 (`begin_blob`, `write`, `finish`), and a
  blob can be served in parts (`blob_range`). Edge no longer gathers a blob in memory and no longer hashes it. The Persist
  adapter names no backend any more. `StorePort::blob_part`, `receive_begin`, `receive_write`, `receive_finish` and
  `receive_abort`, all with a default.
- **Files and long messages on leviculum's streams.** A file's pieces and a link's rows, envelopes and objects leave the
  Channel, which leviculum sends ahead of everything, and go last. A node says that it reads streams (`CSTR` on the
  identity link) and opens one only to a peer that said so. `WireConfig::streams` turns it off.
- **A picture is a stream**, one for each picture, layer and child, ranked by whom the viewer looks at
  (`CallWire::look_at_track`). A picture that is late, or that three newer ones have overtaken, is given up at both
  ends. No relay learns a rank or who watches whom. `CallWire::picture_times` has each picture's time until it was whole.
- **`WireConfig::uplink_bps`**: what the node's line takes, where the host knows it.
- **Kept call streams**, for tests and the harness so far: a member keeps its own stream as it was sent, with signed heads
  over it, and reads it back (`publish_track_kept`, `keep_track`). A room can forbid it. A release node refuses with
  `call_keeping_no_store` until Persist has doors for a kept stream.
- `StorePort::statement_id_of` and `StorePort::declared_size`, both with a default.

### Changed
- **The uplink's rate is set in one place**, `Shared::set_uplink`, and nowhere else. The links' pacers no longer have a
  lever of their own.
- **Sound goes ahead at the link** where its pictures are streams.
- **A file's chunks are asked for together** from a holder that answers on streams, eight at a time. Before, one chunk of
  a file was on its way at a time. The live test with a 3 MB file over slow devices now passes where it failed.
- **A store that lists no holder for a file is believed.** Before, the node searched among its peers every two seconds for
  as long as it knew the row. A 3 MB file in chunks is whole after 17 s in place of 25 s where such a file is beside it.
- **A want that is quiet while its stream is open is not asked again** at that holder. What the holder wrote comes, or
  the stream says that it ended. Counter: `blob_pull_quiet_in_stream`.
- **256 connections for one address** on TCP and WebSocket servers that name no number; it was 16.
- A wire that is told to stop waits for the store questions it has asked.

### Fixed
- **On Windows a serial device that is there is found.** RNode, serial, KISS and AX.25 KISS interfaces were all refused
  there with `link_interface_device_missing`: Edge asked for a file's details, which a port does not give. It asks for the
  name that the driver opens now, and a port that somebody else holds open counts as there. 47.11.1 has this fault.
- **A request whose answer was lost on the way is not run a second time.** The node remembers its answers for that, but
  only four for owner rows, for all who ask together. Where some people add each other at once, an answer was forgotten
  before its asker had it; the repeat ran again and the asker's next request was refused for 0.4 s. It remembers 16 at
  least, and of these the one who asks most loses their oldest. 47.11.1 has this fault.
- **A node that is suspended reports no refusal of its own making.** A frame that went out in that moment, a phone's app
  going to the background, was booked as the refusal `link_suspended`. It is counted now, as every other wait is.
  47.11.1 has this fault.
- **A datagram that is only late is not asked for again and again.** On a line that hands datagrams out of order, those
  repeats used up the share meant for what was lost, and a large picture did not come whole. What may be a sound is
  asked for after 5 ms, as before.
- **One lost report no longer stops a large picture for a quarter of a second.** Where everything the sender may have on
  its way lay under one report and that report was lost, nothing else moved it on. A report that told of a picture is
  said twice more, after 10 and 30 ms.

### Known, not mended
- On Windows with an uplink rate set, most pictures come too late with leviculum `ciris.5` and `ciris.6`
  ([docs/LEVICULUM_NEEDS.md](docs/LEVICULUM_NEEDS.md), entry 8). Without a rate all come.
- On machines that are far too busy, a chunk of a file that is on its way can be asked for again. It costs bytes.

## 47.11.2 (not tagged)

A security release: 47.11.1 on persist v63.11.0, and nothing else. There is no migration.

### Security
- **persist v63.11.0, with Kernel 0.18.0** (CIRISConstitution#335). In every release before it, a member with a changed
  app could sign one record about their own key and so undo the votes they had given in a room. Whoever they had let in
  dropped out. Whoever they had put out was back and got the next key. What a key says of itself takes back nothing now
  that was decided before it said so, and a room where that was done reads rightly again from the first start.

### Changed
- Each statement is proved once more when it is first read after the update, as with 47.11.1.
- **For hosts:** persist's changelog has the calls that changed (`accept_invitation`, `ResignRefs`, `new_report_names`,
  `counted_cites`), and what to do before the update. Edge itself calls none of them.

### Known
- **Take an agent's or a node's key off a person's list of devices before you update**, and put none on. An agent on
  such a list may get no place in a room's encrypted call (#1301). CIRISServer and CIRISAgent put none there.

## 47.11.1

A security release. persist v63.10.1 brings no migration: the store stays as 47.11.0 has it.

### Security
- **CIRISVerify v27.4.1** (#1296). A device that was taken off a person's list could sign one record about itself and
  unsettle what stood before it. With the person's first device, what their other devices sign was left unproven
  (47.11.0). With any other, what that device itself had signed for the person was refused, or waited (47.9.0 to
  47.11.0). It takes a device that was that person's once; a stranger cannot do it.

### Fixed
- **A link that had only lost two messages is no longer given up** (leviculum#113). Where a line had been full
  before, the last two messages of a conversation, each lost once, ended their link within two seconds.
- **In a flood over UDP a call goes on, on a slow machine too** (leviculum#48).
- **One row that names something nobody has no longer stops a room or a person's device list** (persist v63.10.1).
  Only that row waits, whoever signed it. For a change of a room's members it was so already.

### Changed
- **persist v63.10.1, with Kernel 0.17.0.** Each statement is proved once more when it is first read after the
  update, and the proof is kept. A statement that is answered with `machine_key_under_person` is held and no longer
  refused: a row that comes later can settle it. **For hosts:** `BlobError::HashMatchedKnownBad` is gone, and a host
  with its own pin of CIRISVerify's crates moves it to v27.4.1 in the same step. persist's changelog has the rest.
- **leviculum v0.36.0+ciris.6** (#1295). Edge does not use its links under a host's key yet.

## 47.11.0

**Back up the store before the first start:** persist v63.9.0 changes it at the first open (V318 to V320), and 47.10.1
and older do not open it after that.

### Security
- persist v63.8.0 and v63.9.0 have fixes for who is given a row's words and files, and for when a room's key is used
  again. Their changelog has them.

### Fixed
- **Where a line does not carry every voice, no speaker is lost for the others** (#1271). What did not fit was
  taken from whoever spoke last in the common beat of 20 ms: a listener had one voice at half for half a minute,
  and the others whole. It is taken from the one of whom the most went lately, and first from the copies that a
  source in reserve sends; a voice that arrives with gaps, over another full line, loses no more. Four voices over
  one line, at thirty widths from 1.3 to 2.5 Mbit/s: the weakest of twelve directions has 93 % of its sounds on
  average, against 84 %. New counter: `call_sound_spare`.
- **A voice that comes over two full lines is heard** (#1271). What came more than 400 ms after the quickest sound
  of late was thrown away as too old, and that measure moved only where every sound was late. With one in time now
  and then it stayed, and only that one was heard: 6 of 150 in three seconds. It moves now where more than one in
  five of a second's sounds was late. Four people over six narrow lines in 300 layouts: 47.10.1 loses somebody a
  speaker in 59 of them, and this in none.
- **Still open on narrow lines** (#1271). Where one of four passes on for the others over 3 Mbit/s, and a camera sends
  on though it was told that there is room for the voice alone, one voice can be at half for a while, as before. And
  over 5 Mbit/s with large pictures more of these are shown than in 47.10.1, and the slowest sounds take some 100 ms
  longer.
- **Two slow devices get into a call together** (CIRISServer#1121). Whoever opened a call lets the first who attends
  in at once, over the mesh. Before, that one had to ask over the call's own link first, which takes long to come up
  on a busy device. With others already in the call it is as it was. And who joins waits a minute to be let in,
  whether a link of the call is up or not. Without one it was 20 s, and the others' Commit came after that.
  `LET_IN_WITHIN` is a minute, and `LET_IN_AT_MOST` is gone. A host that knows that nobody is there ends the join
  itself.
- **What lets a device into a call does not stand behind the messages it missed.** Rows are judged one after the
  other as they come, a device asked for up to 256 of a peer's in advance, and a room's or call's Commits, Welcomes
  and key packages came in the last class, with the chat. A slow device that came back to many messages judged those
  for minutes before it saw the Commit of a call that rang meanwhile. These rows are offered in the class of
  membership now, which is asked for first. And of the last class no more are asked for in advance than take about a
  second to judge, as the last ones went, two at least. A quick device asks for as many as before.
- **Nor does it wait at the device that wrote it.** New rows are offered page by page in the order they landed, on a
  device that is no seat by one session at a time, with a pause twice as long as the page took. On a slow one with
  much to catch up on the Commit of a call was the last of such a page, some 25 s after it was written. What a
  group's keys rest on is told to every session when it is written now, judged alone, and offered at once. And a
  page has no more rows than the device decides in about half a second, eight at least: the session reads nothing of
  what comes in while it decides one. Counter: `mesh_advertise_first`.
- **Nor behind what a peer may not have.** After a change a session asks the store again about every row it withholds
  from its peer, up to 1,024 of them, and did nothing else until it was through: on a slow device for seconds, with
  a call's Commit and Welcome behind it. It asks about as many as it decides in half a second now, in turns with the
  rest, and about memberships and keys first.
- **Who comes over to a call while a device changes its network is reached.** A device that hears that somebody is in
  another call asks for no link to them until they say on one that they have come over. A network change ended the
  link they could have said it on, at one end only; the other end went on holding it for alive, and both waited until
  somebody joined anew. After `network_changed()` a link is asked for again. Where the other end had dialled the old
  one, it takes up to 15 s, the time in which two dials may have crossed.
- **Whoever opened a call is not told that nobody is reached while the other is let in.** `CallEvent::Stranded` came
  five seconds after the other attended, on slow devices long before they could be in, and a new call in its place
  made it worse. While none of the others is in the call's group it comes after a minute, and from then on after five
  seconds without a link as before.
- **A node that reaches nobody does not ask without a pause.** Since 47.8.0 a quick try for a row's missing words
  that found no link was due again at once, over and over: with an app in the background, or no network, one
  processor core was busy with nothing. It waits its 3 and 15 seconds now, and rests while the node is quiet.
- **What a peer holds is not offered to it over and over** (#1060). A session offers each row once, again after 30 s,
  and then in passes. What the peer has offered itself on this link is left out of the repeats, and the store is not
  asked about it. The first offer goes out all the same: it tells the peer that this node holds the row. Counter:
  `mesh_advertise_peer_holds`.
- **A call finds out in seconds that its direct path is gone** (#1276). Where a phone changes its network in the
  middle of a call, the others dialled again over the dead path, and gave it up after fifteen seconds of silence.
  A call's link on a direct path that hears nothing for 1.5 s, or closes, has the peer asked something on the link
  between the two nodes now: what is not confirmed there ends the path, and the call goes on over the relay. In the
  test net 1.5 to 2.5 s without sound, against 11 to 14 s. Counters: `mesh_media_path_asked`,
  `mesh_media_dial_path_gone`. The device that changes its network says so itself: `network_changed()`.
- **A proposal for a direct path that comes too early costs no minute** (#1240). On a slow device it can arrive before
  the link is attributed there. It was refused for good; it is answered "not yet" now, and that device proposes
  itself as soon as it knows whose link it is.
- **Two who add each other have a direct path right after the second one did** (#1274). The first one's proposal
  was refused, and the refusal held the link for a minute at both ends. A request that is not answered yes is
  answered "not yet", for a no as for a wait, and whoever gave that answer proposes at once when its own turns. The
  answer tells nobody whether they are blocked, and strangers who share a room ask no oftener than before.
- **Whoever is slow to take a call's new key still hears the others** (#1278). Own sound stays at the key before
  until everybody has the new one, for two seconds at the most. Where somebody was added it is five now; where
  somebody was removed it stays at two.
- **The next key of a call waits for no other room** (#1278): each room of a node is read to its end before the next
  one, the one with the latest call first. For each Commit of a call the log says how long it was listed, how long
  the round took and how long after the one before it began ("mls: a call's Commit is applied").
- **A bulk link that comes or goes costs no walk** (#1060, #1093). The transport closed each bulk link nothing was
  said on for a quarter of an hour, the node dialled it again at once, and both times every session with every peer
  went back to the start of its feed: work that grew with the square of the peers. Only the session with that one
  peer reads again now, and only where the link is not back within ten seconds. And something is said on a bulk link
  every five minutes, so that it stays. Counters: `mesh_bulk_given_back`, `mesh_bulk_alive`.
- **Two who add each other at once find each other on slow devices too** (#1281). Where both dial, the far end keeps
  one of the two links. A contact code's dial that lost its own before the handshake was through was given up, and
  nobody asked for the person any more: one run in sixteen on two busy cores. It goes on over the link that stands
  now, or over the next that comes up. Counter: `mesh_code_dial_taken_over`.
- **A request that nobody can answer says why** (#1279). The far end tells nothing of a proof it refuses. Now it logs
  its reason and the kind of the request, and counts by kind, such as `mesh_request_bad_proof_person_rows`. A node
  checks its own proof before it sends one, and warns when that does not hold (`mesh_request_own_proof_refused`).
  A request for another node than the one on the link ends at once: `MeshError::OtherRecipient`,
  `mesh_request_other_recipient`.
- **A device taken out of a private room leaves its calls** (CIRISServer#1157). Once the row that ends its room key
  has landed, the device's leaf goes and the others have a new key; Edge needed no change for it, and tests it on
  real stores now. That row has to name what is held good of the device (persist's `trusted_through_of`): where it
  names nothing, a call and a chat of the room have no key any more, until persist has a kernel from 0.16.0 on.
- **A seat no longer says that its limit for strangers' rows is reached when a link has only closed** (#1283). Where
  two nodes dial each other at once, one link closes, and what was queued on it is not taken; it comes again on the
  other. That was counted as a full limit and logged as one. It has a name of its own now
  (`mesh_stranger_rows_link_gone`), and with each row that is put back a counter says which part is full (#1280):
  the node's room, a seat's half for new keys, the link's share, or the room for the peer's hello
  (`mesh_stranger_rows_full_node`, `_new_keys`, `_link`, `_hello`).
- **An app whose camera is off hears again that there is no limit**, where there was none before, after 30 s with
  room. It was told 150 kbit/s for the rest of the call.

### Changed
- **persist v63.9.0, with all of v63.7.0 and v63.8.0, and Kernel 0.16.2.** A device whose branch of a room's keys
  lost is started again once another person of the room followed the other one. What it costs to take in a message
  on a slow device is a good fourth of what it was: who is in a room is read again only after a row that can change
  it. A file that a room's moderator took down is given to nobody any more, small ones that ride in their row
  included. The same large public file can be posted twice (CIRISPersist#1394). A call goes on where somebody's room
  key ended and the row names nothing that is held good of it. **For hosts:** a community that has no moderator takes
  nobody in or out until its members have chosen one, a chat of two that was founded without one included. persist's
  changelog says what a host does about it.
- **leviculum v0.36.0+ciris.5**, caught up with upstream. A call goes on while strangers flood a relay or the node
  that is called, over UDP too, and whoever has no business with a node does not fill its table of links. What one
  neighbour may send has a limit, and an address that floods a server is blocked for 10 minutes at first and an hour
  at the most (`LayerCounters::address_blocked`; which one is told nowhere). Not behind a proxy where a host allows
  any number of connections from one address. Phones, Apple silicon and ARM servers encrypt and hash with their
  processor's own instructions. A relay that searches many paths is as fast as an idle one, a transfer ends only on
  its receiver's word and does not come twice, and pictures on bulk streams come nearly as soon as the path can bring
  them. With `+ciris.5` streams hold up beside a file and somebody else's upload. Edge has bulk streams at the
  door (`LinkLayer::open_stream`), and its calls and files do not go over them yet, nor does it use the other new
  handles.
- **A question about a file's bytes names the row it is about**: `StorePort::has_blobs`, `may_offer_blob` and
  `may_receive_blob` take it, and only that row answers. The same bytes can belong to files of two rows.
- **CIRISVerify 27.4.0**: what an agent's further key signs is the agent's. It no longer brings `zbus` 3 along
  (RUSTSEC-2026-0724).
- **An agent that runs on two devices of its owner's is one agent on both** (CIRISAgent#840). What it keeps are
  its own rows at `self`, sealed to its keys, and they go where its owner's own rows go: to the owner's nodes and
  to nobody else. Edge needed no change for it. A node learns of the agent's second key with the row by which the
  owner adds it, and that the key was taken out again the same way. Tested on three real nodes, one of them a
  stranger's that is linked to both (`node_an_agent_keeps_the_same_in_both_places_it_runs_in`).

## 47.10.1

### Fixed
- **A line that stands still for a moment no longer makes the picture small for half a minute** (#1273). Wi-Fi
  stops for a few tenths of a second now and then, and what was held up comes one after the other then. The
  reports of those, each of them late, were read as a queue that stays: the encoder was told to send less, by as
  much as it had just sent, and "no limit" came back 15 to 39 seconds later. Now the last report from before
  counts as well, what waits while nothing is heard of the far end is no queue, and after a silence with nothing
  behind it the budget is what it was before. A line that is full is handled as in 47.10.0.
- **An announced node no longer tells everybody whose it is** (#1275, since 47.2.3). Where its owner binding is not
  public it answers `OWNER_ROWS` only to who shows that they know the person, to the person's own nodes, and to
  whom the person added or accepted. Everybody else hears what a node without an owner says. A dial by contact
  code shows it by itself: the question carries a digest that names nobody. An app before this release does not,
  and cannot add the owner of such a node by code.
- **Two who add each other at the same moment** (#1275): where both nodes dialled at once and one link was folded
  into the other, the question for the person's rows was lost, one time in eight on the bench, and the person
  could not be added until the next try. It is asked on the link that stays. And two dials to one node, as an app
  makes them when it adds somebody, each began their own exchange. They refused each other's parts, began anew
  until the budget of a minute was spent, and gave up for good: whoever added was told that it is done, and the
  other never saw it. There is one exchange with each node at a time now, a part that is refused for the moment is
  asked for again and not all of it, and it is tried on, ever more seldom, for as long as the link is up.
- **A person who has a contact can be added by others.** A node hands over the newest rows of its person's that are
  for everybody or for the person's own nodes. Before it was the newest of all, and of no use to who asked as soon
  as the person had added somebody: only the first contact of a private person came about by code.
- **A second link that comes up while somebody is being added no longer ends it** (#1277). The parts of a node's own
  rows went over two links then, and were put together by link: never whole, and each was answered with yes. They
  are put together by who sends them.

### Added
- `MeshHandle::set_announced`: a node can be announced, or no more, while it runs.

## 47.10.0

### Fixed
- **Nobody loses a voice because a picture does not fit** (#1256). In a call of three and more, a node without
  room for a speaker's picture refused or threw out a listener with the sound as well, often to the end of the
  call. Such a listener now asks for the sound alone before anything else and has the picture back once there is
  room. The sound beside a picture is not held against the limit and is fed through a stall. Counter:
  `alm_sound_alone`.
- **A standby is sent the sound alone** (#1259), as the design has it, and not the base layer of the picture as
  well: every picture went twice. Of a stream without sound it is sent the base layer as before.
- **Who passes pictures on says how large they may be** (#1265). An encoder heard of its own line only; where one
  in the middle passed on for all, the others' pictures stayed too large for its line, and most could not be
  shown. Every copy has the same share now, and the publisher goes by the narrowest line on the way. An older
  node drops the message unread. Counters: `call_picture_room_said`, `call_picture_room_heard`,
  `call_picture_room_not_taken`.
- **The encoder's target no longer jumps** (#1265). It moved up to twice a second, down to 0 and up again, and a
  camera that goes by it came and went. A lower `CallEvent::TargetBitrate` is told at once, a higher one after
  there was room for it for five seconds, by half as much again and then twice as much. It goes back to what stood
  two seconds after a short fall, looks for the middle below what the line did not bear, and tries for more every
  half minute. No limit (`u64::MAX`) comes the same way, and only where the camera makes less than it may. The
  least with a picture is 100 kbit/s, sound included. Where this node's own line had no room for that for twelve
  seconds it is 50, which means the voice alone; one who passes the pictures on can't bring anybody's target below
  100. Once there is room again it is 100, and 150 five seconds later while the camera is still off: an app may
  want some air before it switches the camera on.
- **A camera stayed off, or tiny, on a line that was free.** After a moment's queue the rate went back to what had
  got through the last time a queue stood, however long ago: often less than the voices alone take. And a budget
  that a camera was held to was lifted because it was little used, after which the camera jumped to its size and
  filled the line, every twelve seconds (#1265).
- **On a line that several share, who has more gives way** (#1265): links that run through a third node share its
  line, and nobody has all of it in view. A node with such a link says to the others what it is held to, and where
  there is no room who has more than the mean goes down to it. An older node drops the message. Counters:
  `call_picture_held_said`, `call_picture_held_heard`, `call_picture_gave_way`.
- What does not go out because this node's own picture is too much is told to the encoder, not to the tree, which
  threw listeners out for it. Counter: `call_drop_own_gives`.

### Added
- **`MeshHandle::expect_call(room, call, nodes)` and `forget_expected(call)`** (#1263): the media link is opened
  while it rings. After a pause of 15 s, or a long ring, answering took 1.5 s longer, because it was opened only
  then. Eight nodes, 90 s, three minutes in all. Counters: `mesh_call_expected`, `mesh_call_expected_over`,
  `mesh_call_expected_refused`.
- `LinkLayer::open_stream`, `take_streams`: streams over a link, on leviculum's bulk streams (#1255). Nothing
  uses them yet.

### Changed
- **persist v63.6.2.** A row about somebody who has left a room, such as a report, reaches the members. No migration.
- **leviculum v0.35.0+ciris.8.** A direct path is kept when one end restarts (leviculum#136); bulk streams.

## 47.9.1

### Fixed
- **A call no longer starts more slowly with every call its chat has had** (#1262, CIRISServer#1143). To let
  somebody in, the Persist adapter asked the engine about every KeyPackage the member ever put in the room, and
  each such question read all the MLS rows held. A last-resort package is never spent and an ordinary one only
  by a Commit that cites it, so both are read from the rows now; the engine is asked only of cited packages, the
  newest eight, and only for a device that has nothing else. A Welcome read before is not loaded again
  (`StorePort::mls_welcomes_unread`, with a default for other stores).

### Changed
- **persist v63.6.1.** A question about a call reads that call's rows and not those of every call there ever was.
  Whether a Welcome is a start is asked of its one Commit (`Engine::mls_is_welcome_start`). No migration.

## 47.9.0

### Changed
- **persist v63.6.0, CIRISVerify v27.0.0, Kernel 0.12.1.** A room of five and more is read in a fraction of the
  time (CIRISServer#1121). A row whose text is still being kept is asked for again and never told as "not
  held". A room whose founding names holders of duties names one of `moderate`, or it seats nobody; every
  released CIRISServer did.

### Added
- **A person's block is honoured beyond the rows** (#1181; CC 3.4, CC 5.4.6). A node that refuses a peer
  gives their requests no answer: not the handler's, not the door's own `Busy`, and no pairing code is
  shown for their join. It looks at who signed the request and at whose link it came on, so a fresh key
  does not help. Sealed mail of theirs is dropped, for this node or to be carried, unless it is addressed
  to a key of a room both are in. The rows of such a room are taken as before; hiding them is the app's.
  Counters: `mesh_request_refused_peer`, `mesh_mail_refused_peer`.
- **`MeshHandle::mls_leave_seat(room)`** (#1202): a device that leaves a room withdraws its vouch there,
  so the others commit its leaf out, and drops its seat, the room's groups (chat and calls), its leaf key
  and its KeyPackages' secrets, also at rest. Safe to repeat, also with no seat installed. A roster head
  that says this member is out does the same by itself, once the store reads it so. Counters:
  `mls_seat_left`, `mls_leave_not_told`.
- `CallEvent::FrameLimit { most_bytes }`: the largest picture the call takes, as soon as it is known and when
  it changes. 8 MiB with everybody on this release, less with an older node in the call.
- `StorePort::refuses(me, peer)`, answered by persist's `ask::claims::refused_at`. The default answers
  `Unavailable`, which refuses nobody.

### Fixed
- **A 4K picture comes through, both ways at once** (#1251, #1247, #976, CIRISServer#1123). Two in a call,
  30 pictures a second of 160 KB and a keyframe of 2 MB each second, over real TCP links on one machine: every
  picture and every sound arrives, the latest sound 10 ms after it was made. Before, one keyframe of 200 KB in
  fifteen did.
  - A chunk carries 8 KB where all in the call take that, not 245 bytes: a thirtieth of the signatures and
    seals. Each hop divides it for its own link (`call::parts`). Each end says what it takes (`Carries`, kind
    0x0A), which a node up to 47.8.0 drops unread; with one of those in the call its pieces are as before.
  - A frame is sealed in slices between other work (`Sender::begin`, `seal_some`), so sound and what comes in
    never wait for it. A frame may be 8 MiB (`MAX_FRAME_BYTES`); with an older node in the call 970,752 bytes.
  - A datagram that did not come is asked for again after 5 ms, up to eight times; whoever sent it keeps the
    last second and repeats a fifth of it at most. Counters: `call_datagrams_asked_for`,
    `call_datagram_sent_again`, `call_datagram_not_sent_again`, `call_datagram_repaired`.
    That includes what was lost before the first one that came: a call's first picture leaves with fifty at
    once, and of those another arrives first than was sent first.
  - A picture that can't be had is said to its publisher (`PictureMissing`, kind 0x0B), whose host hears
    `KeyframeWanted`; nobody told it until now. While that goes on, the space between two requests doubles
    from one second to four.
  - Video with no known limit of the line goes out at 16 KB a millisecond after the first 64 KB, and a unit
    counts for 2 KB at least. A call's sound goes before it. The queue a call's packets arrive in holds an
    eighth of a second at that rate.
  - Over a direct path the socket is asked to hold 4 MB of what comes (leviculum#135): Windows gives 64 KB by itself, four
    milliseconds of a large picture.
- **A call fits itself to its line** (CIRISServer#1130). The rate control read the age of what the link layer
  holds, and that says nothing while no rate is set; a rate was set only once it said something. So on real
  lines it never came into force, no `TargetBitrate` was ever sent, and on an uplink of 10 Mbit/s a picture of 21
  left 9% of the sound, three seconds late.
  - The receiver says now when it got what, four to a hundred times a second by how much comes, and the sender
    reads the queue off the delay, wherever it stands: in the kernel, in a router, on the other side of a server
    (`call::parts::Report`, `EgressPort::line`, `BudgetCore::observe_line`).
  - Only so much is on the way unconfirmed as the line takes (`Sent::room`): 64 KB at first, twice as much with
    each round trip that finds no queue, and where there is one what gets through in a round trip and a tenth of
    a second. Pictures wait for room, where they can still be dropped; sound never does. Without it both ends
    filled the kernel's buffers with seconds of pictures, what either said of the line stood behind them, and
    there was no sound for 30 s.
  - A queue that stays for 0.3 s is a full line; a large picture that fills one for a moment is none. The rate
    goes under what gets through until nothing stands on the line, back to near that, and from there it feels
    its way with small pushes. Loss of over a tenth counts too. A line that falls silent is one cut, and when it
    is back so is the rate it had.
  - The target is what the app may produce, sound and pictures together: what this node passes on for others is
    taken off, and the rest divided by the copies it sends of its own picture. It was the whole line's.
    What seals, signatures and framing cost beside it is taken off too, an eighth of a picture: an encoder that
    did as it was told was over the line for good. It is told when it rises by a tenth or falls by three
    hundredths.
  - What has grown too old drops out of the pacer at once, and with it what nearly has: the pacer paid for each
    such piece out of what the jam had left it, up to half a minute without a picture on a free line, and a
    queue as long as pictures are good for sent a part of each and none whole.
  - At under 0.3 Mbit/s a picture still goes out: a piece may cost more than the pacer's bucket holds.
  - The receiver puts sound and picture in order each by itself, and waits only for what can still come. They
    share their numbers, and each sound waited 320 ms for picture pieces that were never sent.
  - What is asked for again does not fill the line. A datagram that a full line dropped was asked for eight times
    before an answer could be there, and each ask got a copy: a second without room left one sound in five for
    many more. One ask goes out for five datagrams that come, a copy on its way is not sent once more, and none
    of a sound that nobody waits for by then. How much may be sent again at once goes by what was sent in the
    last second.
  - Where not even the sound fits, one here and one there is left out and the rest is in time: a quarter of a
    second of sound may be on the way, and no more. Counter: `call_sound_over`. The tree is not told of it: it
    would throw out whole listeners, who then hear nothing of a speaker to the end of the call.
  - With an older node at the other end, what a full queue here refuses says it instead of a report.
- **A member that passes on for others may have a clock that is off.** It took the speaker's time for its own: with
  its clock 0.4 s ahead it threw away all sound it should have passed on, and all pictures from 0.8 s.
- **A letter that is told to be held is kept until its recipient has it** (CIRISServer#1130). A mail node that
  passed an envelope on told the sender it was held and kept no copy: what the recipient then refused, for its
  rate, was gone. And held mail went out again only on a new link, so a device that came back to 32 letters and
  took 20 got the rest the next time it connected. Each is kept until it is acknowledged now, and goes out
  again after 5 s and then in doubling gaps up to 80. A recipient's box holds 128 and 1 MiB (it was 32 and
  256 KiB); where it is full of what is under way the sender is told `RateLimited` and keeps his own. Counter:
  `mesh_mail_recipient_busy`.
- **A packet for a link that has just closed goes out on the next one**: a call that moved to its direct path at
  that moment lost it.
- **A receiver no longer leaves its only source when a camera is switched off.** The pause was read as the
  source's silence if the last chunk before it had come out of turn, as one that was repeated does.
- **A rate limit that is gone is told**: `CallEvent::TargetBitrate { bps: u64::MAX }`. A call that had to go down
  once stayed there.
- **The invitations, answers and keys of a new group fit in a link's mail budget** (CIRISServer#1121). It was 20
  letters a minute, and whoever was refused waited for the minute to end; it is 60 at once now and one more
  each second (`MailboxConfig::per_link_at_once`, `per_link_every_ms`, in place of `per_link_per_window`).
  Strangers and room bodies are counted as before.
- **A joiner signs no Commit before its own join row stands.** Where the store had no answer for that row yet,
  the round went on, and could let somebody else in.
- **What the network layer loses of a call is counted** (#1248, CIRISServer#1122): packets that a full queue
  refused, and media that grew too old in one. It was counted there and read by nobody. Counters:
  `mesh_egress_refused_audio`, `mesh_egress_refused_video`, `mesh_egress_refused_other`,
  `mesh_egress_aged_media`. `LinkLayer::egress_lost`. And on the way in: `mesh_ingress_datagram_shed`,
  `mesh_ingress_datagram_unknown_link`, `mesh_ingress_transport_queue_full`.
- **Somebody who is being let into a call no longer gives up** (#1249, CIRISServer#1121). A join ended after
  twenty seconds whether anybody was there or not, once a second before it was let in. While a member of the
  call is reached it waits on, a minute at most. `LET_IN_AT_MOST`.
- **The first message after a restart at home no longer waits five seconds** (#1243, leviculum
  0.35.0+ciris.7). A device with a line of its own to another, by a contact code's address, announced itself on
  that one alone. The other passed it on, and the server both use then sent whoever asked for the first device by way
  of the second. When the second restarted and asked for the way itself, it got no answer. The same
  announce now goes out on the device's other lines too, and the server keeps the direct way.
- **A slow line keeps its speed on a direct path** (leviculum#133). After two devices had found a direct path
  the size of a packet on it was measured for 0.6 s, which is less than an answer takes on a line of 200
  kbit/s. The link then went on with the smallest packets, at a fraction of the line's speed, and a new
  device showed its chat after 109 s. The measurement waits as long as the path's own answers take now.
- **People who join a call close together all hear each other** (#1245, CIRISServer#1120). The member second
  in turn let the waiting ones in as well after two seconds, for it had not seen the first one's Commit, which
  can take six to arrive. Two Commits split the call's keys, and somebody heard nobody. A member's hello
  says at once how far it is, and that it is making the next one: who hears that begins none, twelve seconds
  at most, and who has begun listens while it works and gives way to a member before it. Counter:
  `mls_call_gave_way`. The bit is the epoch's highest, so a node on an older release goes on reading a hello.
  The same rule holds for a removal, where the three seconds of 47.8.0 were too few when a Commit takes longer.
  Who moves up because somebody is gone waits anew, and an attendee before it without a link yet is waited for.
  Nobody waits longer while the first in turn is there. `CallGroups::reach` takes a `CallReach` now.
- **A call goes on when its line becomes slower** (#1244). A chunk is dropped when it comes more than 400 ms
  (video 800) later than the least delay seen. That least delay never went up, so from the moment a line was
  400 ms slower everything was dropped until the call had a new key: Wi-Fi to a slow mobile line, or a
  direct path to a far relay. It is the least of the last ten to twenty seconds now, and when everything has
  been late for a second it goes up at once. A single late chunk is dropped as before; and one chunk with a
  stamp ahead no longer makes all others late. Counter: `call_age_floor_raised`.
- **A new link does not begin with the trust-root set again** (#1210). Each end sent it first on every
  link, and on a slow line what a person had just written waited up to six seconds behind nine rows the
  peer had. A peer known by its key is now sent only what did not cross to it before, on a link that
  stayed up for a minute; after six hours, and after a restart, the whole set once more. A stranger gets
  it as before. Counter: `mesh_accord_already_shown`.
- **A long catch-up drops no offer** (#1224). The walk goes at most 2,048 rows ahead of what the peer asks
  for, and repeats wait while it is behind: past that the peer dropped offers and heard of those rows
  minutes later.

## 47.8.0

### Changed
- **New rows go ahead of a walk that is behind** (#1213). A message written while a peer still catches
  up on a long history no longer waits for the history.
- **A refused row is asked for again without a limit by number** (#1231): at once after a store
  change, then in gaps that double from one second to half an hour. `MAX_REFUSED_REASKS` is gone;
  `REFUSED_GAP_MS` and `REFUSED_GAP_MAX_MS` say the gaps.
- **leviculum 0.35.0+ciris.6**: a lost connection to a server is tried again after 0.5, 1 and 2 s, spread
  over its clients, and Edge is told when it is back (#1214).
- **When a lost connection is back, the links that ran over it end at once** and are dialled anew
  (#1214). Each end found out only when something it wrote got stuck. A link on a path of its own beside
  the server is left alone. A dial that waits for its answer asks again after 4, 8 and 16 s, and when the
  connection is back or the peer is heard.
- When somebody leaves a call, the devices that do not decide wait 3 s for the decision, not 0.5 s,
  longer after a fork (#1212).

### Fixed
- **A session that answered and never sent** (#1227, in 47.7.0 and 47.7.1). A peer whose requests came
  faster than the store answered them got nothing at all.
- **Messages without their text** (#1230). A row is not passed on before its content is stored; content
  whose sender cannot be judged yet waits and is kept later; content that is missing is asked for
  again after 3 s and 15 s and on every new link, not only after two minutes.
- **A second device that never listed a contact** after joining over a slow line (#1231).
- **A call that fell silent one way ten seconds after somebody left or joined the room** (#1235, in
  every version with calls up to 47.7.1). The call's tree follows the room's members now and forgets
  nobody, and a listener that gets nothing from its only source asks it again after 2 s, then in
  doubling gaps up to 32 s.
- **Rows held back from a peer are asked about on its next link at once**, not after up to ten minutes
  (#1229). They are remembered across links, so a new link no longer begins with the ids of everything
  the peer already has.
- A call's messages no longer wait behind files on the same direct link, and a slow file session no
  longer closes that link (#1228).
- A full node no longer fetches again the strangers' rows it has just put back (#1222).
- A request goes out on a link that is alive when several fold into one (#1225).
- **Of two links to one peer over a direct path, the one that is kept lives** (#1214, leviculum
  0.35.0+ciris.6). The path ended with the link that had been punched, and the other hung on nothing at both
  ends: after a start that followed a kill, a first message took five seconds and more in one of eight. The
  other link keeps the path, and lost standing ends it there as well.
- **A path that was found and lost is asked for again at once** (#1214). One request per peer in twenty
  seconds is the limit for a peer that does not answer; it held also for one that had, and two people
  whose direct link closed soon after a start did not reach each other until the twenty seconds were over.
- **A link closed on its direct path is closed at the other end too** (#1030, leviculum 0.35.0+ciris.6). The
  notice never left; the other end kept the closed link for ten seconds and more, and held a good one back.
- **A row offered into a link that was dead already is offered again on the next one** (#1214), also where
  its routine repeat fell due before the link's end was known. It waited half a minute for the next.

### Known
- Now and then the first message after the reader's restart takes 7 to 10 s: 1 of 24 restarts, 3 of 24
  in 47.7.1 (#1233).

`LateReaderConfig` gains `quick_ms` and `quick_rows`, `LinkEvent` and `LinkNote` gain `CarrierBack`,
`CloseReason` gains `CarrierLost`: a full literal or an exhaustive `match` in a host needs them.

## 47.7.1

### Fixed
- **A direct link on the first try behind a router whose ports step without a pattern**
  (leviculum 0.35.0+ciris.5, leviculum#128): the guess has to rest on steps that agree, and the many
  sockets open in the same try.
- **A try lost to a wrong guess is a miss** and is tried again after about a minute, not after more
  than an hour (#1217).

## 47.7.0

### Added
- **WebSocket (docs/WEBSOCKET.md).** `RnsConfig::listen_ws` and `bootstrap_ws`, and
  `InterfaceConfig::WebSocketServer` / `WebSocketClient` with transit, member code and the
  per-source limit. Off until the host names an address. A port that is taken leaves the listener
  out and the node starts. `RnsLink::websocket_listen_addrs()` says what is bound.
- **A port on the user's router per direct link**, with the consent that already covered the
  listeners. Off by default, as before. `RnsLink::set_port_mapping(on, consent)` switches both on a
  running node. `ConsentReason::ServerInstall` for a node its operator installed as a server.
- **How direct links end**: `RnsLink::direct_links()`, outcomes by this node's NAT class and the
  router's part. Counts only.
- `RnsDirectConfig::facilitators` and `observers`: more than one node to ask what this node's
  address looks like.

### Changed
- **leviculum 0.35.0+ciris.4.** A punch tries the same network first, then IPv6, then the public
  address, and acts on the NAT type seen from other addresses. No wire change: 0.34 and 0.35 nodes
  link both ways, and one storage folder opens in either.
- **The redial delay runs from when a link came up, not from when it died.** A peer that restarts now
  and then is redialled after the base delay; redials of a flapping one stay the backoff apart (#1211).
- **persist 63.4.2, CIRISVerify 26.1.0.** `BlobWait` gains `CustodyNotForAudience`; a build's
  file list has a named holder.
- **A walk of the store gives way (#1205).** The peer's frames go before a page of the walk, and a
  node that is no seat walks for one peer at a time.
- **A failed punch is tried again where another try can go otherwise** (`PunchMissed`), at most
  three times about a minute apart, instead of waiting an hour.

### Fixed
- **On a shaped link a message no longer waits behind a long sync.** The sync spent the window's
  whole budget and everything after it waited until the window rolled: up to five minutes, half an
  hour on `phone-cellular`. Sync now leaves up to 256 cells of each window to contacts and chat. What
  an observer sees is unchanged.
- **A row still waiting on a shaped link is not queued again** when the peer asks again
  (`mesh_shape_row_still_queued`). The copies took more than half of the next window.
- **A call no longer goes silent when somebody leaves its room.** The devices that stay each
  committed the removal, and where a commit took longer than 2 s to arrive each went on deciding the
  other's decision for good. The ones that do not decide now wait 8 s, longer each time the fork comes
  back, and a commit names each other branch by its head now, not by where the branch began.
- A device that slept no longer signs and checks with a clock that stood still (#1205).
- A shutdown ends its tasks instead of running out its deadline.
- A request with no answer is asked again (#1175), and a restarted device's join replaces its old one.
- A peer owed a device list only after its link came up is told.
- Two dials to one address of a contact code at once no longer close each other's connection.

A host's exhaustive `match` on `InterfaceConfig`, `DirectFailure` or `BlobWait` needs the new arms,
and a full `RnsDirectConfig { .. }` literal needs `..Default::default()`.

## 47.6.3

### Fixed
- **A contact is handed a person's device list on the real store (#1178).** `device_list_owed`
  was left unwired on the persist adapter, so it answered "unavailable" and no contact was ever
  owed a list. It now reads persist's `list_owed` (the Kernel's rule from 63.3).

### Added
- **Which class a shaped link agreed.** `mesh_shape_agreed_seat`, `_server`, `_home`, `_phone`,
  one per shaped link, and an INFO line per shaped link with the peer, the class and the rate.
- **Shaped cells, counted.** `mesh_shape_cells_sent_real` / `_cover`, and
  `mesh_shape_cells_sent_{class}` / `mesh_shape_cells_received_{class}`. A class's count over a
  window times 1,400 B is its cell bytes each way.

## 47.6.2

### Changed
- **A parked envelope tells the host it waits (#1114).** An envelope with no link answering for
  its recipient and no forwarder up used to be kept in silence until it expired, up to two hours
  later. The host now hears `SendOutcome::Waiting` once, when it is first parked. It is not final:
  a final outcome follows. Counted as `mesh_mail_out_waiting`. A host's `match` on `SendOutcome`
  needs the new arm.
- **A refused mail claim is named (#1114).** When a peer's claim to answer for a recipient is
  refused, the node logs it once per link and recipient at INFO, with the first six bytes of the
  recipient id.

## 47.6.1

### Fixed
- **Adding a device no longer hangs when its join request crosses the link's promotion (#1175).**
  A first-contact link's promotion rewrites its transcript hash, and the two ends switch at
  different moments. A join request the new device signed just before it read the promotion
  message reached an owner already on the new hash: it was refused as a bad proof with no answer,
  or held while a later copy was refused, so the answer stayed on a link the device had left. The
  owner now checks a request's proof over the link's current transcript and the one it had before
  its promotion; both name the same link.

## 47.6.0

### Changed
- **persist v63.3.0, CIRISVerify v25.2.0, Kernel 0.8.3.** One store migration, V315 (node-local),
  run on open.
- **A counted later trust-root bundle is in force once a node holds it**, with no acceptance (CC 3.2
  T4a). The seats Edge reads (`serve_seats`) and the routes it pins follow it; the shaper's seat
  list now names every seat of that bundle from the store, beside the host's list.
- **A node is seated in no room** (CC 3.1.3.2). People are members; a node stands in a room through
  its owner's binding scoped to that room. Edge's own reads already go through `node_member`, so
  calls, chat and files are unchanged; the live test fixtures now found rooms with people.
- **Rows signed by a peer this node refuses are refused by the store** (CC 3.4). Edge counts the
  refusal locally and never tells the sender why.

## 47.5.4

### Changed
- **A node's eight shaped links include links to other seats.** A seat keeps the other seats in
  force, at most four, for seat links and the rest for every other peer; neither share borrows the
  other's free slots. Seat links sat outside the eight before, with no bound. A peer past its share
  is answered off: its link stays up unshaped and is still served. Model: table T4 in
  `FSD/TRANSPORT_TIERS_MODEL.md`.

### Fixed
- **Two seats agree the `seat` class.** The node never told the shaper which peers are seats, so
  seat links ran at the `server` class. The shaper's seat list is now the host's
  (`WireConfig::serve_seats`, `Node::set_serve_seats`) joined with the store's seats in force,
  read again every 60 s; a change is counted as `mesh_shape_seats_changed`.

## 47.5.3

### Fixed
- **A link no longer hands a peer a successor trust bundle.** A node on persist 62.10 or older
  (server 0.7.1 and earlier) that received the successor on a link's first frames could not start
  again ("several bundles held and no reader supplied"). A link's accord set now carries only the
  root bundle by default; the successor reaches nodes with the host's release.
  `WireConfig::accord_bundles` (`AccordBundles::FirstOnly`, the default; `All`; `None`) sets it.
  A bundle left out is counted as `mesh_accord_bundle_withheld`. Receiving is unchanged.
- **Person lookups to one peer no longer wait a minute when they overlap (#1184).** A peer holds
  one pending person-rows request per asker and answers a second "busy", which the asker read as a
  rate refusal and waited 60 s on. A node's lookups to one peer now take turns.
- **A person lookup the host abandons no longer leaves that person "under way" until restart
  (#1184).** The mark is cleared when the lookup ends without completing, including when its
  future is dropped.

## 47.5.2

### Fixed
- **A seat no longer re-reads its whole feed every 30 s per phone after a restart (#1182).** When more
  rows answered No than a link's withheld set holds (1,024), each re-ask re-walked the whole feed.
  Re-walks now wait the repeating-pass interval, doubling up to its top; the ids still held are
  asked again meanwhile. A row that later turns Yes still comes back.
- **A call joiner whose standing read waits reads the call's key (#1180).** A standing read that
  answers Waiting is asked again 1 s later on the call's clock, instead of only on the next
  change.
- **A host waiting for a call frame is told when the call ends.** `next_frame` returns `None` once
  the call's driver has ended, even if the host was already waiting.

### Added
- An INFO line when a call's key seeds change (`mls call: the call's key seeds changed`), with the
  call, epoch, head and counts.

## 47.5.1

### Changed
- **persist v63.2.1** (CIRISKernel kernel-v0.7.14, unchanged). Two first key records of one owner key
  are read as one founding, so a person whose key was registered twice is no longer left with an
  undecided self roster (no owner reads, room mail waiting). No store migration.
- The persist adapter reads this node's own device list (`own_list_mark`) and the device lists it
  lacks (`lists_missing_here`). Contacts still receive no device list on the real store until
  persist 63.3 connects the delivery rule (#1178).

### Fixed
- Public docs no longer link to private items (`cargo doc -D warnings`).
- docs/FEATURES.md: device lists reach contacts on the in-memory store only (#1178); #1176 named.

## 47.5.0

### Changed
- **Calls run on MLS groups, on by default.** Each call is its own MLS group in the room; two people
  hear each other only inside one call. A ring reaches every device of the person called.
- **persist v63.2.0** (CIRISKernel kernel-v0.7.14), **CIRISVerify v25.0.0**, **leviculum
  v0.34.0+ciris.7**. No store migration from 63.1.
- **Mail:** room bodies (a call's rings, asks and answers) have their own budget per attributed
  link, 240 a minute, apart from the 20 for other mail. A send refused for the receiver's rate
  ends `SendOutcome::RateLimited` (ack status byte 3), not `NoRoute`. Hosts match the new
  variant. A 47.4 peer still answers a rate refusal as before.
- **Device-list notices** carry the hash of the list they are of; the receiver reads both forms.

### Fixed
- A call no longer splits when room setup and a few calls fill a link's mail budget.
- During a fork of a call group no key is given from an undecided branch; once decided, every
  member on the decided line reads its key (CC 5.1, "A reader's start").
- A device back after its vouch lapsed renews its leaf by the Update alone, removing nobody.
- A vouch withdrawn now is read as withdrawn at the door.
- A withdrawn file's bytes are cut on other nodes (the cut runs under the device keys the host
  reported to persist).
- A file pull no longer starts 5 to 10 s late when a link comes up while its holders are asked
  (#1165).
- A file that gets nothing gives its slot to one that waits (#1153); a lost want is asked again.
- A stranger's row goes in with its signer's key record and route, or waits with them.
- A device-list fetch keeps its place when the same list is noticed again on a new link.
- A replaced link says its call subscriptions and hello again (#1161).
- Standing is asked again at the moment an address would go out (#1149).

### Known
- #1169: a call Welcome can be sealed to a key package the joiner no longer holds (seen once in
  eleven loaded runs); the joiner is not let in until both leave.
- #1170: a member who joined on the winning side of a call fork reads the decided key once the
  Kernel carries the Constitution's ruling; edge already follows it.

## 47.4.4

### Fixed
- Router port mapping asks for the direct-link facilitator's second UDP port (#1135). With mapping
  on, the listeners and the facilitator's first port were mapped and the port above it, served
  under `serve_second_port`, was not: a peer outside a home router reached the first and never the
  second, and could not learn whether its NAT maps by destination port. No host setting changes.

## 47.4.3

### Fixed
- A person's second device gets its room key again when the two devices meet through a node that
  is not a listed serve seat. 47.4.2 stopped covering the parties of rows naming this node's own
  identities, on both the serving and the receiving side, and a relay that is not a seat then
  refused key-plane rows a device relayed for its own person's parties. The 47.4.2 rule is
  otherwise unchanged: the peer's identities and this node's own are read as one set again, and
  a seat is recognised by its identity reference in the bundle only, as before 47.4.2's last
  commit. This is the code the server harness and the field phone test ran.

## 47.4.2

v47.4.1 with persist moved to v62.10.0 by tag (CIRISKernel kernel-v0.6.25 through it). CIRISVerify
v23.16.0 and leviculum unchanged. No wire break. The store port gains reads with defaults (below).

### Fixed
- **A seat no longer sends a person's node the whole key directory (CIRISEdge#1131).** The
  replication diff advertised every row the audience read allowed, and the audience answers `Yes`
  to any peer for a key record, occurrence or owner binding placed for everyone: a fresh private
  node with no contacts took tens of thousands of them, each a hybrid verify and a write. CC 5.2:
  a row moves when requested, or required, and appropriate; an automatic diff is not a request.
  Now a key-plane row (`key:*`, `identity:*`, `ownership:*`) placed for everyone is advertised to
  a peer that is not a serve seat of the bundle in force only when the peer requires it:
  - it names (`iss`, `sub`, `author`, addressee) one of the peer's identities (its node, its live
    owner, its person and that person's live devices), one of this node's own, or a serve seat;
  - it names the signer of a row the peer is sent (the store's key-plane rows about that signer
    are offered as its proof);
  - it names a party of a row the peer is sent that names one of the peer's or this node's
    identities (the other side of a consent or a contact). One hop: not passed on through proofs.

  A serve seat is still advertised everything, by any node. Revocations still go to everyone. Rows
  of every other family (the accord, root grants, mesh config, consent, capacity and the rest)
  move as their audience allows, as before: the rule narrows the key plane only, which was the
  whole of the field flood. `mesh_advertise_commons_unnamed` counts the rows of those families
  that name none of a peer's identities. The rule also holds between two nodes that are not
  seats. The set is read when a session starts and again while the store changes: 30 s after a
  row from the peer or a reading that found something new, backing off to 15 minutes. A reading
  the store cannot answer keeps the whole diff and is tried again. The seat must be
  upgraded for this half to take effect.
- **A node that is not a seat does not apply a key-plane row it did not ask for and does not
  require** (defence in depth against a peer that still diffs everything; it needs only the device
  upgraded). The rule is the serving side's. Asked-for rows are always taken: the ids a
  PERSON_ROWS fetch offered and every row naming an identity the node fetched are remembered for
  as long as the node runs, so a link that drops between the offer and the row loses nothing. A
  revocation is never refused: a missing one would fail open. A row is judged from its bytes
  before the door: no verify, no write. Its id is remembered on the link and later `Have`s for it
  are not wanted; when a later row's signer is one it names, it is applied from its kept bytes or
  wanted again. A `Have` carries no row facts, so such a row crosses the link once.
- **`suspend` returns on time (CIRISEdge#1132).** Link closes ran one after another and the
  transport stop was not bounded by the deadline: a 5 s suspend took 5,277 ms on a phone. Closes
  now run all at once, both they and the stop are bounded by the deadline, and past it `suspend`
  answers not quiescent on time; the stop finishes on its own task, which the next `resume` waits
  for before it reopens the transport.

### Known limits
- A device linked to a peer on an older release that still diffs everything receives each
  unrequired key-plane row once per walk of that peer's feed and does not keep it, so it receives
  it again when that peer walks its feed from the start (after the peer restarts). Both ends
  upgraded, nothing unrequired is sent.
- A contact's or a room member's later key-plane rows (a new device) reach a device from a seat
  with the first row that device signs, or by PERSON_ROWS; they are not sent unasked. A node's
  own subject pulls for its contacts are CIRISEdge#1134.

### Added
- `StorePort::row_facts`, `serve_seats` and `node_identities` (defaults: no facts, `Unavailable`,
  `Unavailable`, which keep the whole diff); `FeedItem::facts`; `RowFacts`, `NodeIdentities`. The
  persist adapter reads them from the feed's own bytes (`ask::rows::decode_statement`,
  `edition2::store::placement_of`), the bundle in force's seats and `ask::seats` readings.
- `OfferBook::ask_about`, `asked_about` and `was_offered`: what the node asked for, bounded.
- Counters `mesh_advertise_not_required`, `mesh_advertise_commons_unnamed`,
  `mesh_advertise_proof_*`, `mesh_row_not_required`, `mesh_reach_*`, `mesh_have_not_required`,
  `mesh_node_suspend_closes_cut`, `mesh_node_suspend_stop_late` (docs/TELEMETRY.md).

## 47.4.1

v47.4.0 with persist moved to v62.9.0 by tag (CIRISKernel kernel-v0.6.23 through it). CIRISVerify
v23.16.0 and leviculum unchanged. No wire break, no edge API change.

### Changed
- **Persist v62.9.0.** The seat reading ignores an occurrence's build cite (CC 3.3.6), and the
  file-tree manifest row is admitted. Persist's API change is additive only.

## 47.4.0

Persist v62.8.0 and CIRISVerify v23.16.0 by tag. Host API change (below); no wire break.

### Changed
- **Persist v62.8.0.** A row reads only from statements whose signing key is proven a key of
  their `iss`. A statement whose signer's `key:record` (or, for a device or room key under a
  person's `iss`, its `identity:occurrence`) is not yet held is stored and reads from the first
  read after that proof lands. Rows carried to peers are served as stored, as before.
- **A key grant cites the roster seating its signing key.** `GrantOut::signer_roster` carries
  the heads of the roster that seats the room key this device signs with (persist's
  `key_grant_signed`). `RoomsWire::mint_for_recipients` and `grant_current_to` take
  `signer_roster: &[RowId]`; pass it empty where the signing key is its voice's first key. The
  `RoomsOut::VoiceKeyGrants` contract names `key_grant_signed`.
- **The voice pass signs as the room key that owns its node in the room.**
  `NodeStanding::Through` gains `signing_key`: the key that signed the in-room binding as its
  author's voice (CC 3.1.3.2), read from the binding row. A room where it is not presented
  grants nothing and is read again (`rooms_voice_no_signing_key`); an added key with no seating
  heads held signs nothing (`rooms_voice_signer_roster_not_held`).

### Fixed
- **A dialled node keeps its dialler's key record before taking the dialler's owner rows.**
  The record the request proof verified is put first, so the dialler's voice on its own binding
  reads. A record the store does not keep is counted (`mesh_owner_rows_dialler_record_not_kept`)
  and the rows are still offered.

## 47.3.2

Persist v62.7.0 by tag (ab881e4a); nothing else changed from 47.3.1. No wire break.

### Changed
- **Persist v62.7.0.**
  - The seat and audience lookups read the store's indexes (persist#1330 step 2).
  - Persist adds `owed_by` (additive). `FederationDirectory` gains two methods that have defaults.
  - **Migration V309** fills the new index columns the first time a store opens. The first start after the upgrade takes longer on a large store.

## 47.3.1

Pinned to persist v62.6.1. Memory on a long-running seat, and a direct link that dropped while a room formed; no wire break.

### Fixed
- **Ended replication sessions are kept compact and bounded (CIRISEdge#1117).** A node kept
  the whole `PeerSession` of every peer that ever connected, id sets included, for the life of
  the process: 1.7 to 3.4 MB a peer (canonical-1 reached 1.73 GB of 2 GiB). Now a session that
  ends is kept as a `KeptSession` (`PeerSession::into_kept` / `PeerSession::resume`): its cursors
  and pass positions only, a fixed 1,296 bytes plus the peer's name, with no id set by
  construction. What a dropped set held is found again by paths the session already has: the
  `No` ids mark the kept session overflowed (the next re-ask re-walks the feed), the `Waiting`
  ids mark the feed to be read again from the first advertised page, what this node still
  wanted is advertised again by the peer's repeating passes, and deletion duties stay in the
  node-wide final book.
- **The kept maps are bounded by freshness.** Each lane (identity, bulk) keeps at most
  `WireConfig::kept_sessions.max` entries (default 16,384, about 22 MB a lane at the cap with the map's own overhead),
  dropping the least recently kept first, and drops an entry kept longer than
  `kept_sessions.idle_ms` (default six hours) at the next keep or the node's one-minute sweep.
  A dropped entry loses only the resume position: the peer's next session starts from the feed's
  start, as a new peer's does.

### Added
- `MeshHandle::replication_sessions()`: live and kept sessions per lane, the kept entries'
  bytes, and the evicted and expired totals. Counters `mesh_node_repl_kept_evicted` and
  `mesh_node_repl_kept_expired`.
- `WireConfig::kept_sessions: KeptSessionsConfig { max, idle_ms }` (`mesh::kept`).

### Changed
- **Persist v62.6.1** by tag (e5350dfc). A drop-in, no migration.
  - A node key claimed by another node is answered "no" by persist itself (persist#1326), so
    edge no longer reads `identity_types_of` for it. A claim persist cannot place still reads
    "cannot say".
  - A fresh direct link no longer drops for about a minute while a contact's room forms
    (persist#1327). A room key's half-signed in-room owner binding made "may this link go
    direct" read no until its second signature arrived.
  - The kept scan shares rows between generations, with a budgeted row cache (persist#1330
    step 1).

## 47.3.0

Pinned to persist v62.6.0 and leviculum v0.34.0+ciris.6 (v0.34.0+ciris.5 plus leviculum#101's
router port mapping, unchanged except that it is off by default). No wire break, no migration.
Router port mapping and every other local-network use now need the user's consent, recorded
by the host in one switch.

### Added
- **Router port mapping, off by default (NAT gap 1).** `RnsConfig::port_mapping` (`false`).
  When it is on, leviculum asks the router (PCP, then NAT-PMP, then UPnP-IGD) to forward the
  node's TCP server ports and the facilitator's UDP port, renews them, and deletes them on stop.
  Edge always passes the value to the builder, so a leviculum config file cannot turn it on
  without the host. It opens ports on the user's router, so the host asks on first run: see
  docs/PORT_MAPPING.md.
- **Local-network consent: one switch (CIRISAgent#1429).** `RnsConfig::local_network:
  LocalNetworkConsent` is `NotGiven` by default, or `Given { reason: ConsentReason }`, where the
  reason is `PortMappingOptIn` or `UserStartedDiscovery`. Set it with
  `RnsConfig::with_local_network_consent(reason)`; `with_port_mapping(bool)` sits beside it.
  Without consent the node does not build with any of these:
  - port mapping;
  - an `InterfaceConfig::Auto`;
  - a UDP interface that broadcasts or multicasts;
  - a TCP client or UDP interface aimed at a LAN address (RFC 1918, 169.254/16, fe80::/10,
    fc00::/7).

  The error is `InterfaceError::NoLocalNetworkConsent { feature }`, with feature
  `port_mapping`, `auto`, `udp_broadcast` or `lan_peer`. Its message names the fix. The token is
  `link_interface_no_local_network_consent`. `port_mapping` needs both switches.
  `RnsLink::local_network() -> LocalNetworkGauges` reads it back.
  `InterfaceConfig::local_network_use()` classifies an interface. Loopback, public peers and
  direct links between accepted contacts are never gated. See docs/LOCAL_NETWORK.md.
- `RnsLink::port_mapping() -> PortMappingGauges`: leviculum's reachability report reduced to
  states and counts. It holds no address.


### Changed
- **"Does this node answer for this key" is persist's one reading (#1105).** The store adapter
  composed it from `identity_types_of`, `person_of_key` and `owned_nodes` (the 47.2.1 rule); it
  now asks `Engine::node_answers_for` and maps its answer: `Yes` to yes; `NoHeldAsAnothers` and
  `NoNotAmongKnown` to no (the second until #1098 rules on a person with both announced and
  unannounced nodes); `CannotSay` to "cannot say" (a mail claim reads it as unverifiable, never
  refused); `Waiting` to a wait. The mailbox's claim tokens are unchanged. `person_of_key` and
  `owned_nodes` are no longer read here. One fact stays edge-side: persist answers `CannotSay`
  for a NODE key whose person's nodes it does not know, and a node key is answered for by that
  node alone, so on `CannotSay` edge still reads `identity_types_of` and answers no for a node
  key. Without it another node's claim to that key would be honoured unchecked.
- persist v62.6.0 also indexes its kept scan, so the seat lookups behind this read (and
  `node_member`, the owner readings) no longer walk every row.

## 47.2.3

Pinned to persist v62.5.3. Direct-link timing and the code dial's owner step; no wire break.

### Fixed
- **A responder waits out its peer's proposal cooldown, and a busy refusal is retried at the
  base delay.** A peer that just proposed, or just took a proposal, refuses another inside
  leviculum's 60 s cooldown before its host is asked. The responder proposed into that window,
  got `busy`, and doubled its backoff toward the cap, so an accepted contact took minutes to go
  direct. It now waits past the cooldown (plus a margin), and `busy` is retried at the base
  delay like glare and not-yet. Measured on a NAT'd pair: accept to direct in 58 s for an
  announced pair (it was 123 s) and 1 s for a pair added by ID.
- **Two people who do not announce learn whose node they reached by code (#1104).** Their owner
  binding sits at `self`, so nobody served it, and the code dial's owner step was never wired.
  - The dialled node now answers `OWNER_ROWS` with its person's key record, its owner binding
    (every voice held) and the person's live device occurrence, only on a link the asker dialled
    (`mesh_owner_rows_served`). The read goes through `owner_heads`/`owner_reading`; persist
    v62's `node_owner_binding` is a stub.
  - The dialler of a `user` code asks once the link is attributed (up to five tries), puts the
    answer to the code's owner check, closes the link on a refusal, and wakes the store and
    direct standing on admission (`mesh_owner_rows_admitted` / `_refused` / `_not_got`).
  - A one-sided add: the dialler sends its own owner rows first. The dialled node admits them
    through persist's owner-row door for the link's peer only, so the request can be checked
    and shown (`mesh_owner_rows_taken` / `_taken_refused`). The device occurrence carries
    `room_binding_xwing_pubkey`, so the request can be sealed
    (`mesh_owner_rows_occurrence_not_kept` when the store refuses one).
  - Owner rows with hybrid signatures run to tens of KiB, over the 8 KiB a request payload
    carries, so they travel in 6 KiB parts (at most 16), each way, with a request lane of their
    own (24 a key and 24 a link a minute, 4 pending) so the parts never spend, or are refused
    by, the shared budget (`mesh_request_owner_rows_rate_key` / `_rate_link` /
    `_pending_full` / `_key_pending`; a malformed part: `mesh_owner_rows_bad_part`).

### Changed
- **Persist v62.5.3** (seat gathers keep the rows they load). No API change, no migration.

## 47.2.2

Pinned to persist v62.5.2. A privacy fix to direct links; no wire change.

### Fixed
- **A link goes direct only after the node's person has accepted the contact (#1100).** Since
  47.2.0 the direct-link predicate was the audience of the node's route rows, and an announced
  node's route row is anyone's. So an announced node behind NAT proposed to, and accepted a
  direct link from, any node that reached it through a relay, and the punch showed that node
  its public address: a person who only held another's code learned their address before they
  said yes. The address a punch shows is on no row, so the route rows' audience was never its
  rule. The core now asks `StorePort::may_go_direct(me, peer)`, which the persist adapter
  answers from `ask::reads::may_show_address` (persist 62.5.2):
  - Yes for a node of the same person, for a peer this node's person added or accepted, and for
    a co-member of a room;
  - No for anyone else, an announced node included;
  - each end answers for whom its own person addressed, and a punch needs both ends, so nothing
    opens until the responder's person has accepted.

  **47.2.0 and 47.2.1 must not run on a person's node with direct links on.** A seat is not
  affected: it is publicly addressed and its links are not forwarded.

- **A responder that does not know the path to the proposer no longer answers "busy".** In
  the first seconds of a link its responder often holds no path to the other node, so the
  link's kind is unknown. A proposal arriving then was refused as busy, and the proposer
  booked a refusal and doubled its 60 s backoff for a link that could go direct. The request is
  now answered by the store like any other and counted `direct_request_path_unknown`; a link
  known to be a neighbour's or already direct is still busy.

### Added
- **Why a link is not proposed on is counted.** At attribution the direct-link core counts the
  link's path: `direct_link_seen_forwarded` (the only kind proposed on),
  `direct_link_seen_neighbour`, `direct_link_seen_direct`, `direct_link_seen_unknown`. A
  proposer whose own store cannot say counts `direct_standing_waiting` each time it asks.
  Before, a node that never proposed counted nothing at all.

### Changed
- `StorePort::may_show_route` is gone; `may_go_direct` takes its place with a different
  meaning. A host with its own store port answers the new question or inherits the default
  (`may_show_address`).
- **Persist 62.5.2** (`ask::reads::may_show_address`; `may_show_route` unchanged and no longer
  a gate).

## 47.2.1

Pinned to persist v62.5.1. One fix to the mailbox's claim check; no wire change.

### Fixed
- **A person who does not announce gets the mail a seat holds for them.** A seat checks a
  node's claim to a recipient id against its store (#1089). For a person's key it asked which
  nodes that person owns and answered "no" when the claiming node was not listed. But a person
  who does not announce places the owner binding at `self`, and it never reaches a seat: the
  seat holds the person's key record and no node of theirs, and "not listed" meant "cannot
  say". 47.1.3 honoured such a claim before the key record landed and never looked again;
  47.2.0 checks a claim again when the store changes, so the claim was refused as soon as the
  record arrived and the person's mail was held for good. The persist adapter's
  `node_answers_for` now answers `UnknownKey` (cannot say, so the claim is honoured unchecked
  and asked again when the store changes) when the store knows no node of the key's person.
  It is still "no" when the store knows nodes of that person and this is not one, and when the
  key is another node's. **Do not deploy 47.2.0 on a seat that serves people who do not
  announce.**

### Changed
- **Persist 62.5.1.** Three store reads a seat repeats are cheaper, with no change to what
  they answer:
  - `node_at` (which node stands at a destination, asked by every dial) looks only at the
    nodes that hold an occurrence at that destination, one or two, where it read every node's
    route (about 1,300 on a seat). It stays cheap while the store is changing, which the dial's
    own kept answer (47.2.0) does not cover.
  - A row is hashed once when it is loaded and kept until it changes; it was hashed on every
    read from every path.
  - A re-ask pass re-reads only the rows that changed since the last one.

## 47.2.0

Pinned to persist v62.5.0. Direct links work on the real store, and a seat stops paying for
work nobody asked for. No wire change.

### Fixed
- **Two failed media dials no longer cost a pair ten minutes of a call.** A peer whose media
  link dial failed twice in a row was taken to have no media plane and not asked again for ten
  minutes; the call fell back to the identity link, which the far end refuses unless it fell
  back too (`call_frame_unknown_link`). On a busy host two members of a three-person call
  barred each other this way and never heard each other. The first bar is now 10 s, doubling
  each time in a row up to 10 min, and a media link that stays up starts it over.
- **Direct links work on the real store** (#1092). Before it proposes or accepts a direct link,
  a node asks its store whether its address may be shown to the peer. The persist adapter could
  not answer, a wait is never a yes, and so no pair behind NAT ever went direct: every byte
  relayed through the seat. The direct-link core now asks the new
  `StorePort::may_show_route(me, peer)`, which the adapter answers from persist 62.5.0's
  `ask::reads::may_show_route` (CC 5.4.6): the peer may be shown the address when it may receive
  one of this node's own standing route rows. An announced node is shown to anyone, a route in a
  room to its co-members, a route addressed to a contact to that contact, a route at `self` to
  the person's own nodes. It is one-sided: a node shows its address to those its own rows reach.
  - `DirectWireTask::with_me(me)` names the node; the runtime sets it.
  - The call plane's question (`may_show_address`: is a media link's peer a member) is a
    different one and stays unanswered by persist, so the running call's roster decides as
    before. An announced node's address is anyone's; a media link is not.
  - Needs the host to set a facilitator (`RnsConfig.direct`, `WireConfig.direct`).
- **The load lever on a feed walk waits between pages; it no longer shrinks the page** (#1093).
  A page has a fixed cost (a feed read, an audience context), so a quarter page made the same
  walk cost several times more exactly when the node was loaded, which kept it loaded. At a shed
  tier a session now reads its next page no sooner than 250 ms (tier 1) or 1 s (tier 2) after
  its last, and reads it whole. The identity class's pages never wait.
  `ShedPlan::page_cap` is now `page_pause_ms`, `ShedPlan::of` takes the tier alone,
  `DriverPulse::page_cap` is `page_pause_ms`, and the token `mesh_load_page_lowered` is
  `mesh_load_page_paused`.
- **A dial reads its keys from the store once per store change, not on every try.** Each dial
  asked the store which node stands at the destination (`node_at`), and that read looks at
  every node's route: on a seat holding 1,300 nodes one dial cost seconds of CPU, and an idle
  seat redialling destinations that were gone ran at half a core. The answer for a destination
  is now kept until the store changes (and at most ten minutes, since a route's term can end
  with no row written); a wait or a failed read is never kept. `mesh_node_dial_keys_read`
  counts the store reads and `mesh_node_dial_keys_memo` the dials that needed none.
- **A dial is counted by the class of its destination**: `mesh_node_dial_preferred`,
  `mesh_node_dial_wanted`, `mesh_node_dial_heard_announce`, and `mesh_node_dial_redial` beside
  them when the destination's last dial failed. A node that dials with no peer connected can
  now say whom.
- **A node that has met many peers loses no counts for the next one.** The counter table holds
  4,096 rows and a peer's rows are kept for the node's life. Once it filled (about 300 peers on a
  seat), a count for a new peer was folded into the node's row for that token, and a token only
  ever counted under a peer (`mesh_node_repl_started`, `mesh_advertise_ids_first_sync`,
  `mesh_row_served`) had no node row, so the count was thrown away: a seat's totals read as if
  the new peer had no session at all. The bound is now on link and peer rows; the node's row for
  a token has its own room (`gauge::MAX_NODE_COUNTERS`), so a full table folds a new peer's
  counts into the node's total and loses none. `mesh_telemetry_scope_folded` and
  `mesh_telemetry_counts_lost` now count once per count, not by its amount (a byte count used to
  add its bytes to them).
- **A feed page's audience read does not read each statement back** (#1093). The adapter read
  and decoded every statement of a page again to learn a row id the feed read had just given.
  New `StorePort::may_receive_rows(peer, &[(statement, row)])`; the session uses it.
- **A recipient claim honoured unchecked is checked again** (#1089). A claim to an id the store
  held nothing about was honoured for the life of the link, even after the key's record or the
  room's rows landed. It is now put to the store again once the store has changed (and no
  sooner than 60 s, `CLAIM_UNVERIFIED_RECHECK_MS`), stays honoured while it is asked, and is
  then proven or refused like any other.
- **A claim the store refused is not read again until the store changes.** A refused claim was
  re-read every 30 s for the life of the link, a standing cost on a seat for every link. A
  refusal cannot change on a store that has not; the 30 s is now a floor, not a period.
- **A caller whose store cannot say a peer's standing yet asks again in 5 s.** With an unshaped
  identity link to the peer, that wait also barred media for ten minutes. A wait is never a
  refusal: the standing is read again after 5 s, and the call rides the identity link meanwhile.

## 47.1.3

47.1.3 is pinned to persist **v62.3.2** by tag (CIRISVerify `v23.15.0` and CIRISKernel 0.6.22
unchanged). Nothing on the wire changed: a 47.1.3 node and 47.1.x nodes are peers. Persist
62.3.2 pages a person's owned node's key record and route with the person's rows, so a contact
added through a forwarder can reach the person's node (CIRISServer#949).

**For hosts.** A node no longer dials a destination merely because a relay announced it
(`DialAnnounced::DirectOnly` is the default). Call `MeshHandle::want_peer` for every node you
need a link to behind a relay: room members' nodes, contacts' nodes, the person's other devices.


### Changed
- **A node no longer dials a destination merely because a relay announced it.** A seat that
  runs as a transport node forwards every node's announce to every other node, and the dial
  policy dialled every announced destination up to `max_links` (64). Every node built a relayed
  link, and ran a full replication session, with dozens of strangers, all carried by the seat:
  a canonical ran 100 to 377% CPU for an hour with six fresh nodes. The new
  `DialerConfig::dial_announced` (`DialAnnounced::{All, DirectOnly, Never}`) decides which
  merely announced destinations are dialled. The default is **`DirectOnly`**: one heard
  directly (one hop, which is how a node finds its seat) is dialled; one heard through a
  transport node is not (`mesh_dial_announced_not_dialled`, once per destination) until the
  host wants it (`want_peer`: a contact, a room member, the person's own device, a code dial)
  or it is heard directly. A preferred or wanted destination is dialled however far it is.
  **`MeshHandle::want_peer(&PeerRef)`** is how the host asks for such a link (`unwant_peer`
  takes it back): it resolves the node's route and marks it wanted, `Ok(false)` when no usable
  route is held yet. Before this release nothing but the blob pull marked a peer wanted; room
  members, contacts and a person's other devices got links only because every announced
  destination was dialled. **A host must now call `want_peer` for every node it needs a link
  to behind a relay.**
  `All` is the earlier behaviour. New `LinkLayer::hops_to` (Reticulum: the path table's hop
  count; the in-memory layer: one hop).
- **A recipient claim is checked against the store before any mail is routed on it**
  (CIRISEdge#1089). An attributed link's `SealedRecipients` used to be taken as given: any
  attributed peer could claim another person's recipient id at a seat, receive its sealed
  envelopes and drain the mail held for it. A claim is now only a claim. The mailbox wire asks
  the store about each claimed id (`MailWire::claim_asks`, answered by the runtime through the
  new `StorePort::node_answers_for`, and `room_of_key` + `node_member` for a room key), and
  the core is told only the ids the store has proven. The link's node answers for its own key,
  for a key of the person whose live owner binding binds it, and for a room key when it stands
  in that key's room. An unproven claim gets no mail (the seat holds it); a refused one is
  counted (`mesh_wire_mail_claim_refused`) and asked again after 30 s, in case the owner
  binding lands later; a proven one (`mesh_wire_mail_claim_proven`) drains what is held. An id
  the store holds NOTHING about (no key record, no room: a private room's voice at a seat
  outside the room) cannot be checked and is nobody's the store can name: it is honoured
  unchecked and counted (`mesh_wire_mail_claim_unverified`), so mail to a voice still crosses
  a seat. A known identity key is always checked.
  Still open in #1089: an envelope goes to one of a person's devices, not all of them.

### Added
- **`MeshHandle::set_owned(bool)`**: a node claimed after its start holds mail for recipients
  that are away from then on, with no restart. `MeshConfig::owned` was read only at the start,
  so a seat claimed later refused (`mesh_mail_refused`) until it was restarted.

### Fixed
- **A row that comes after its want timed out is taken, not dropped and asked for again.** On
  a slow path (two NATed nodes syncing through a seat) a late row was taken only while its
  statement was owed. Once the store was being asked about the statement, or it waited in the
  backlog to be wanted again, the row was counted `mesh_row_unsolicited`, dropped and wanted
  once more: hundreds of rows fetched over and over. It is now taken in those states too
  (`mesh_row_late_accepted`). A row only advertised and never wanted is still unsolicited.
- **A want is not late while the peer keeps delivering.** Each want's clock ran from when it
  was sent, so a batch of 256 on a slow path timed out and was asked for twice while its rows
  were still arriving, and the peer served them twice. A want is now late when no wanted row
  has come for `want_timeout_ms`, counted from the want or the last wanted row, whichever is
  later; one out for `want_timeout_max_ms` is late whatever else came.
- **A burst of store changes no longer runs a re-ask pass every second.** During a catch-up a
  syncing node ran a pass about twice a second. From the third pass in a row that finds nothing
  newly allowed the gap doubles, from `reask_min_interval_ms` up to the new
  `ReplicateConfig::reask_max_interval_ms` (30 s). A pass that finds a `Yes`, a new link or a
  quiet time puts it back to the shortest, so a withheld row whose audience opens is offered
  within 30 s at worst and within a second in the ordinary case.

## 47.1.2

47.1.2 is 47.1.0 re-pinned to persist **v62.3.1** by tag. No edge code changed; the wire is unchanged.

### Fixed
- **A seat no longer spends an hour at full CPU after a restart.** Persist 62.3.0's same-self
  audience check (`node_of_same_owner`) walked the owner and person of every key in a row's
  audience for every row and peer, about 490 directory calls per row against 27 at 62.1.1.
  Canonical-1 ran all four cores for about an hour after it rolled to 47.1.0. Persist 62.3.1
  reads each peer's standing once per audience context, below 62.1.1's cost. Edge's adapter
  loads a fresh context per page, so it needs no change.

## 47.1.0

47.1.0 is pinned to persist **v62.3.0** by tag (CIRISVerify `v23.15.0` and CIRISKernel 0.6.22
unchanged) and follows the Constitution at **v1.0-rc23**. It brings files over 1 MiB between any
holders (persist's file reads, CIRISPersist#1283, #1292) and room key grants in the rc23 shape
(CIRISPersist#1323, CIRISConstitution#262).

**A flag day for room key grants.** Under rc23 every `key_grant` row is addressed to a VOICE with
a required `recipient_key` (CC 3.3.2). Persist v62.1.x refuses that shape, and v62.3.0 reads no
grant of the earlier shape. So grants do not cross between a node on 47.0.x (persist 62.1) and a
node on 47.1.0 (persist 62.3): roll every device of a private room together. Keys a device has
already installed stay installed, so existing devices keep reading; a device added after the
roll needs new-shape grants, which each minter writes again (edge's voice pass when
`RoomsWireConfig::voice_grants` is on, or the host's own writer). Edge's wire is unchanged.

Also in persist v62.3.0: a node of the same owner may receive a row placed at `self`, so a
contact binding reaches the owner's later device (CIRISServer#942).

### Files: Added
- **Chunked files on the real store, between any holders** (CIRISEdge#1063). The holder list
  (`holders_of`), the owed list (`owed_blobs`) and "received by" (`received_by`) are the
  store's reads, no longer a named wait. A pull of a chunked file takes chunks from every
  holder the store lists; before the file's manifest is held it asks the linked peers the
  row's audience allows, as before.
- **A file this node dropped is not pulled again.** The owed list leaves out a file whose
  root object carries this node's own `none` with no later `here` (persist's reading), so an
  evicted file is not fetched back by the owed scan. A host that wants it back pulls it.
- **A pull's want moves to another holder at the first silence** (CIRISEdge#1072): a want with
  no piece for the silence time is asked again of its holder and also of another holder with
  room, under its own tag; the first to verify wins and the other is cancelled. Before, the
  pull waited on the quiet holder until it was retired (three silences).
- **The owed scan has a size bound per node** (`BlobWireConfig::owed_max`, passed to the
  store as `max_size`). By default it follows the node's device class: 16 MiB on a phone, no
  bound otherwise. A host still pulls any file by name.

### Files: Changed
- **The owed scan runs at most once per 30 s** (`BlobWireConfig::owed_scan_every_ms`): store
  changes inside the interval are one scan when it is up, and a newly linked peer is one scan
  at once. Each scan reads on from where the last one stopped. Persist's owed read scans
  every file row, so a scan on every store change cost a full scan each time.
- **A chunked file's plan states its plaintext size** (`PlanHead::plain_len`,
  `ChunkEntry::plain_len`) and its stored size apart. They differ for a private room's file;
  the plaintext size was reported as the stored size. A pull's progress counts plaintext
  bytes; the gates and the shaped tier's bound read the file row's (stored) size.
- **A puller signs its own `here` for a chunked file's manifest** as well as for each chunk,
  so the store lists it as a holder and as having received the file.
- **`StorePort::owed_blobs` takes `max_size`** (`None`: no bound). A store port implementation
  outside edge adds the argument.

### Files: Fixed
- **A restarted holder serves the chunks of the files it holds.** Edge kept which file a
  chunk belongs to in memory; after a restart a holder answered a chunk as not held and its
  gate refused it as having no file row. The store's `file_blobs_of` now answers on every
  call, and the file rows of a stream's address (how a manifest is asked for) are the store's
  `file_rows_of_stream`; edge keeps nothing of it in memory.
- **A serve no longer loads a blob to learn its length** (CIRISEdge#1069): the store's
  `blob_len` answers it without the body.
- **A pull ends by name where it parked without end** (CIRISEdge#1068): a plan entry over the
  wire limit ends it `chunk_over_wire_limit`, and a held row that is not a file ends it
  `blob_row_not_a_file` (a row not held yet is still a wait; the store tells the two apart,
  `Holders::NotHeld` and `NotAFile`).
- **A pull no longer livelocks when the receiver sheds pieces.** A holder sends a whole chunk
  per want (about 1,750 pieces at a 300-byte piece), and eight chunks in flight overran the
  1,024-frame inbox: every shed piece restarted the holder's stream from the gap, and a
  6 MiB file never completed. Now the puller keeps its wants within a window of the pieces
  the inbox can queue (`PullConfig::pieces_in_flight`, three quarters of the inbox, counted
  per link's piece size; one want is always allowed), keeps pieces that arrive past a hole,
  and asks for the hole only once the holder's stream has ended (its last piece arrived, or
  the wire noted that it was shed), so no stream is restarted while it flows. New tokens:
  `blob_pull_window_full`, `blob_pull_hole_rewant`, `blob_pull_resent_piece_dropped`,
  `mesh_blob_shed_table_full`. No wire change.
- **A chunk repeated in one file is kept at every position its manifest names**, so the file
  is whole at the receiver.

### Room key grants: Added
- **The voice grant is OFF by default: `RoomsWireConfig::voice_grants` (bool, default
  `false`).** A host that writes its own key grants (wrapping with `Rooms::grant_to_room_key`
  over persist's `key_grants::unreached`, as Server does) leaves it off: the voice pass then
  reads nothing, emits no `RoomsOut::VoiceKeyGrants` and counts nothing, and no grant is held
  pending. `RoomsWire::install_voice_grants` works either way. A host that wants edge to grant
  a voice's new keys turns it on; everything below about the pass applies only then.
- **A person's new device in a private room is granted the room's history** (CIRISEdge#1085,
  CC 4.4.3.16). When a seated voice gains a room key (its add concluded), each device that
  minted epochs in the room grants the new key every epoch it minted that the voice's other
  keys hold, and its current epoch, within the room's archive window. Only the minter grants its
  own epochs. `RoomsWire::voice_pass` runs on the rooms tick. After a store change it reads the
  feed from its own saved cursor as a cheap gate: only when a new item's family is
  `identity:occurrence` or `key:record` are the rooms this device minted in read; otherwise no
  room is read (`rooms_voice_pass_skipped`). A backstop sweep reads every such room every 10
  minutes. Both are bounded per pass (16 rooms, 256 grants, 4 feed pages). Counted
  (`rooms_voice_*`) and idempotent: a re-run grants nothing new.
- **Reach is read from persist, not assumed (CC rc23 3.3.2, 4.4.3.22).** A mint reached key K
  exactly when a concluding grant of it names K in `recipient_key`: the minter's work list per
  live epoch is persist's `key_grants::unreached`. An epoch is named `(minter, epoch)` as the
  store's grant rows name it (a room's writer mints under its voice). A key that holds an
  epoch only by an earlier-shape grant is granted it again in the new shape
  (`rooms_voice_earlier_regranted`); a further key with no roster head held gets no grant yet
  (`rooms_voice_roster_not_held`). Epochs past the window are counted
  (`rooms_voice_epoch_past_window`, `rooms_voice_epoch_expired`), never skipped silently.
- **Install from the store: `RoomsWire::install_voice_grants`.** The grants to the node's VOICE
  that conclude (persist `key_grants::concluded_grants_to`), kept to its key and opened with
  its X-Wing secret (`rooms_voice_installed`, `..._install_already_held`,
  `..._install_not_for_me`). Installed epoch keys live in the sealed room state and survive a
  restart without re-reading grant rows.
- Store-port reads: `room_voices` (persist `ConcludedRoom::wrap_to`: each key with its X-Wing
  key and the roster heads a grant cites), `unreached`, `earlier_grants_about` and
  `concluded_grants_to`.

### Room key grants: Changed (host API)
- **`Recipient` and `GrantOut` carry the voice, the key and the roster head.** `Recipient::RoomKey`
  and `Recipient::Device` gain `voice` and `roster`; `id` is the key (`recipient_key`).
  `GrantOut` gains `voice` and `roster`. `grant_current_to` takes the minter (a room's writer
  mints under its voice) and `now_ms`. Every grant edge produces (a mint's round, an
  admission's, the voice pass's) is written by the host in the new shape:

  ```rust
  let heads: Vec<RowId> = g.roster.map(|r| RowId(r.0)).into_iter().collect();
  let draft = ciris_persist::ask::produce::key_grant(
      &room_key_pen,                 // kid: this device's room key; iss: its voice
      &GrantTo {
          voice: &g.voice,           // the row's `sub`: the recipient's voice
          key: &g.recipient,         // `recipient_key`: the key the wrap is made to
          roster: &heads,            // cited: the voice-roster head(s) that seat the key
                                     // (a one-key voice: the key's own record)
      },
      &GrantAxis::Epoch { community: &room.0, minter: &g.name.minter, epoch: g.name.epoch },
      &GrantAt::PrivateRoom {
          kind: GroupKind::Community, // GroupKind::Family for a family's room
          id: &room.0,
          head: &roster_head,        // a room roster head the RECIPIENT voice is seated at
          voice: &voice_head,        // the head of this device's voice's key roster
      },
      g.grant.algorithm,             // "xwing_hpke_aes256_gcm_hkdf_sha256"
      &g.grant.wrapped_dek,
      now_ms,
  )?;
  // sign `draft` under the room key, then put the statement
  ```

  The host installs with `install_voice_grants` (the grants to its VOICE that conclude, kept to
  its key). A grant whose row is
  not held after `voice_pending_ms` (60 s) is counted `rooms_voice_grant_unwritten` and made
  again. An event the host's queue cannot take is counted per grant,
  `mesh_rooms_voice_grants_dropped`.

## 47.0.3

47.0.3 is 47.0.2 re-pinned to persist **v62.1.1**, with fixes found in the 0.6 rollout. Persist
v62.1.1: a node no longer reads itself unowned after a half-voiced addressed row lands
(CIRISPersist#1315), and a private room's file reaches its members' nodes over the blob plane
(CIRISPersist#1312). CIRISVerify `v23.15.0` and CIRISKernel 0.6.22 (through persist) are
unchanged. Nothing on the wire changed: a 47.0.3 node and 47.0.1 / 47.0.2 nodes are peers.

### Fixed
- **An audience read that waits on a row is a wait, not a fault (#1079).** Persist v62.1.0
  raises a wait from inside the owner reading of a room row (`AudienceError::Waiting`) as an
  error. The adapter read it as corrupt, so the row waited as `audience_read_fault`
  (`mesh_driver_audience_fault`) and the rows it lacked were lost. Such a read now answers
  `Waiting` naming the first row it lacks, at the single read, in a page and on the blob gate,
  and is counted as an audience wait (`store_port_audience_waits`). A page asks its rows one
  by one over one audience context, so one row's wait answers that row and the rest of the page
  is answered. Every audience wait on rows now names its first lacked row. Genuine faults keep
  47.0.2's path.
- **A peer back from a power cut is linked on its first dial** (#1076). The end that stayed up
  kept the dead link as the fold's survivor until the transport's stale close, and refused or
  held every new dial of the restarted peer meanwhile. A link is now known left by the far end
  when its replication session ran there and later the far end dialled again with both links
  its own dials, or its session started on a link keyed here after that. Only frame order is
  read; nothing new goes on the wire, so 47.0.1 and 47.0.2 peers are served too. That link is
  closed (`mesh_dial_stale_link`) and the new one kept.
- **A fold holds at most two links to a peer** (#1076): of a held link and a newer one, the one
  rule 1 ranks lower is closed (`mesh_dial_held_replaced`).
- **A graceful stop closes its links on the wire before it returns** (#1076). The link tasks
  were dropped first, which could abort a close that had forgotten its link but not yet sent
  it, so the far end held a dead link until its stale close.
- **An invitee is seated when a room's rows reached it before it could read them** (the late
  reader of #1076). A row held bare whose disclosure set this node may now read was asked for
  three times per 24 hours; a try counted when it reached any session, holder of the row or
  not, so tries spent on peers without the row left it unasked until the 24 hours ended or the
  node restarted. The row is now asked again until it arrives or the store stops listing it:
  the second try two minutes after the first, each gap after that doubled, at most 15 minutes
  (`LateReaderConfig::max_gap_ms`, which replaces the fields `tries` and `window_ms`). A row that never arrives costs at most one try per 15
  minutes (one re-want to the sessions, one fetch of at most three peers, one read of its
  statements), in the same 4,096-row memory. Each try after the first is counted
  (`mesh_disclosure_rewant_retry`), and a row whose gap reaches 15 minutes once
  (`mesh_disclosure_rewant_slow`); `mesh_disclosure_rewant_capped` is gone. A try is still
  spent when it reached a peer that does not hold the row: asking only the peers that may
  hold it needs the audience read per peer (#1076, #1073). No wire change: a 47.0.3 node and
  a 47.0.1 or 47.0.2 node are peers.
- **A call joiner whose roster lags no longer bars the peer that dials it for ten minutes**
  (CIRISEdge#1078). A media open from a peer the running call's roster did not name yet was
  refused at once; the dialler counted the early close as a failed dial, two of them marked the
  peer as unable to do media for ten minutes, and the call fell back to the identity link,
  which the peer's call wire refuses (`call_frame_unknown_link`). The responder now holds such
  an open, as it holds a standing wait (`mesh_media_open_held_roster`), and reads it again the
  moment the host hands a new roster or attendees. A peer still off the roster when the
  8 s hold runs out is refused by name (`mesh_media_refused_not_on_roster`); the hold admits no
  one. The hold outlasts the dialler's 5 s early-close bound, so a refusal after it is never
  counted as a failed dial, by a 47.0.2 dialler as well. No wire change.
- **A link that closed before the call took it is counted as `call_link_closed`,** not as
  `call_link_too_small` (CIRISEdge#1078).
- **A private room's file moves only between receipt holders (persist v62.1.1, #1312).** The
  new live witness `persist_adapter_a_private_room_blob_moves_only_between_receipt_holders`
  runs the receipt path (`OwnReceipt::ToHost`, signed by the host with the room key) through
  the adapter; it refuses at v62.1.0 with `not_audience` and passes at v62.1.1.

### Changed
- **`Mesh::start` refuses an own route whose key is not a node key (#1082).** Only node keys
  are transit identities (CC 3.3.6.2, CC 3.4.7.3). A node started on an `agent` key's
  transport-bearing route (a split home) used to start and then churn its links
  (`mesh_peer_no_route_after_hello`, `mesh_peer_promotion_timeout`). It now refuses to start
  with `mesh_node_own_route_not_node` (`own_key_not_a_node`, or `own_route_of_another_key`
  when the route is not the key's own). Only those two certain answers refuse: a key the store
  cannot type yet (its own records give no one type) is never "not a node"; the node starts,
  counts `mesh_node_own_key_type_waiting` once and logs one warning. New store verb
  `StorePort::transit_key` (persist: the key's own records' `identity_type`, and the route
  row's occurrence key; the default answers `Unavailable`). `MemStore` reads a key a route is
  installed for as a node unless `set_key_types` says otherwise.

### Known limits (unchanged from 47.0.2, plus)
- **A person's new device does not yet get a private room's earlier epochs** (#1085). Built,
  and held for the grant shape the Constitution ruled at rc23 (CC 3.3.2: a grant is addressed
  to the voice with a `recipient_key`), which needs a persist release.
- **Files over 1 MiB** wait on persist 62.2's file reads (edge 47.1.0).
- **A dialler never on the far end's call roster** is no longer barred after two refusals: it
  re-dials about every 8 s, one link at a time, while its call wants that peer.

## 47.0.2

47.0.2 is 47.0.1 with one replication fix. Pins are unchanged (persist `v62.1.0`, CIRISVerify
`v23.15.0`, CIRISKernel 0.6.22 through persist). A 47.0.2 node and a 47.0.1 node are peers.

### Fixed
- **A replication session no longer ends on one row's audience read.** When the store answered
  an audience read (may this peer be sent this row?) as corrupt, the session to that peer
  ended for good while its link stayed up: rows stopped in both directions while sealed mail
  and calls went on. On code-linked pairs this stalled chat in about one run in five. Such an
  answer is now about the rows asked: those rows wait and are asked again when the store
  changes (`mesh_driver_audience_fault`, wait `audience_read_fault`), a faulted page is asked
  again row by row, and the session goes on. Every corrupt answer that still ends a session is
  logged with the store's own words.

### Known limits (unchanged from 47.0.1, plus)
- **A private room's file bytes do not cross nodes over the blob plane** at persist v62.1.0:
  the blob gate never places a node in a private room's audience (CIRISPersist#1312). Files of
  at most 16 KiB ride in their row and cross.

## 47.0.1

47.0.1 is the release Server 0.6.0 is built on. It is pinned to persist
`v62.1.0` and CIRISVerify `v23.15.0` by tag, with CIRISKernel 0.6.22 through persist, and
follows the Constitution's text at v1.0-rc23-pre17. **A 47.0.1 node is not a peer for a 47.0.0
node:** persist 62.1.0 and 62.0.4 refuse each other's trace rows, and the MLS rows changed
shape. Run 47.0.1 on every node that takes part.

### Added
- **MLS for a room's chat group.** A room's members hold one MLS group; a member's device joins
  from a Welcome, places its join row, and follows the group's Commits. Which Welcome gives a
  device its start, whether a KeyPackage is spent, which branch a later Commit decides, and
  when a leaf's vouch has ended are read from persist (the Kernel's rules), with the
  joiner stating the tree of the Commit its Welcome cites. A vouch's end is read in the
  Commit's own past, and a Commit whose past names a row the node does not hold waits. The
  host drives the runtime; the suite is the first suite (classical signatures, X-Wing KEM).
  `FSD/CLASSICAL_SIGNATURES.md` states what this suite does and does not protect and how a
  room moves to the composite suite.
- **A row's disclosures travel with it.** A blinded row crosses bare; a peer that may read it
  is served the row with its sealed disclosure set, as the store says that peer may read it
  (`get_for_peer`). A set over 16 KiB is fetched in pieces on the bulk link. A node that holds
  a row bare and later may read it asks for the set again.
- **Replication and files on the bulk link.** Between two offering nodes that agree to it,
  rows, chunked files and a call share the one unshaped media link; the shaped link carries
  rows only. A file moves only against a signed receipt: a pull whose sender's receipt is not
  held stays pending and keeps no bytes.
- **Person rows on request.** `MeshHandle::fetch_person` asks a peer for the rows about a
  person; the answer is what the store says the asking key may receive.
- **Suspend and resume.** `suspend`, `resume` and `set_load_pressure` on the node: a suspended
  node owns no wake-ups, time asleep counts toward no deadline, and a running call ends on
  suspend.
- **A running call reports itself.** Leg and stream statistics, timed events and a call
  summary; the call hears the egress budget and round-trip time; own media is withheld while
  the tree is draining or would send stale.
- **A dial that cannot key is named and held.** A bring-up deadline names its cause at each
  end (`mesh_peer_handshake_timeout_no_route`, `mesh_peer_handshake_timeout_dialler_silent`).
  A destination whose dial ended with no anchor is not redialled on a timer, only by an
  announce heard after a delay that starts at 60 s and doubles to 1 h, or at once when the
  host asks, a route or key record for it lands, or a link to it is attributed. Debug lines
  carry no destination, address or key.
- **The shaper is handed each row's family and size**; a row a shaped link cannot carry is
  refused by name and bounded.

### Fixed
- **A refused row is asked for again after the store changes.** A refusal can depend only on
  arrival order (a statement whose sibling row has not concluded yet at this store). A link
  that stayed up never asked again, leaving the row half held for good. Now a refused
  statement is wanted again after a later store change, at most three times a session
  (`mesh_row_refused_reasked`); a deletion duty stays final.
- **Two nodes link by a contact code alone.** A code's address hints were read and never
  connected, so two nodes with no interface in common (no shared bootstrap) had no path and
  the dial timed out. The dial now attaches an interface to each TCP or UDP address the code
  carries (at most four, the store's order) and then dials with the code's keys. Outcomes are
  counted as `mesh_code_hint_*`; a hint interface that carries no link for two minutes is
  detached. No address is logged.
- **A device join is refused unless its signer is the key the link claims**
  (`mesh_pairing_signer_not_claimed`).
- **A link fold never leaves a pair unlinked**, and state a link carried for its peer survives
  the fold.
- **An engine error for one row on a Want is a counted Miss**
  (`store_port_get_for_peer_unservable`); only a store that cannot answer now makes the session
  wait. Before, any error held the asking peer's whole session.
- **A re-want that reaches a session while the store is checking the same id is sent when the
  check answers**, where it was dropped and counted as delivered.
- **The replication driver sleeps to its session's wake time**, not to the next periodic tick.
- **A refusal for a purged row is final** and never retried.
- **Blob pulls:** a wake is taken before any deadline is read; a held-back want is not read as
  silence; a pull toward a peer that can never get a bulk link ends by name.

### Known limits
- **Room size.** A room on the first suite fits 190 members: the `mls:welcome` row for a 191st
  is over persist's 1 MiB statement limit. On the composite suite the computed figure is about
  95 members until the tree travels apart in chunks (#1063, #1071).
- **MLS reads can wait on a row they do not depend on (persist 62.1.0).** A room that holds a
  Commit, or a node that holds a leaf vouch, naming a row the node never receives stops that
  room's (or, for a vouch, every room's) head, standing, delta, spent and start reads until
  the row arrives. No node decides differently and nothing is lost; the reads answer again,
  with no repair step, on the persist cut that carries its fix (CIRISPersist#1298; not yet
  scheduled into a numbered cut). **The move to the composite suite starts only after the
  node runs that cut**, because it runs through these reads in every room (#1074).
- **A group keeps the tree of each of its newest 1,024 Commits.** The store's standing reading
  needs every tree back to the group's first Commit or the reader's start, so past 1,024
  Commits in one generation a reader's own head reads as not standing (#1075).
- **A member applies a Commit by edge's own door**, which reads a lapsed or withdrawn vouch but
  not every reason the Kernel gives (a revoked device, a seat that ended). The store's standing
  reading is used for forks, spent KeyPackages and a joiner's start. Making it the one
  authority for applying a Commit is #1075.
- **Two door checks of the Constitution's v1.0-rc23 are not in 47.0.1** (#1077): that the
  `mls:commit` row's signer speaks for the Commit's sender, and that each Add carries a cited
  KeyPackage byte for byte. A joiner's Welcome is checked against its Commit's committer and
  its own package. Until they land, no room is described as protected against a member who
  can forge an Ed25519 signature; a leaf admitted that way is removed by its vouch's
  withdrawal, by any member, or by the move to the composite suite.
- **A committer does not yet remove ended leaves on every Commit or cite the withdrawals it
  follows**; the join row is placed but does not yet gate the device's other duties (#1075).
- **KNOWN ISSUE: an invitee is sometimes not seated.** When a room's rows reach a node before
  that node may read them (an invitee whose in-room binding concludes just after the
  founder's rows arrive), the node holds the rows bare and asks again for their disclosure
  set: three tries per row per 24 hours, the first at once and the others at least two
  minutes apart. In a two-node measurement before this release's fix 5 of 16 pair rooms never
  seated the invitee; with the fix in this release the same path passed 18 of 20 runs on one
  core. It heals when a peer that holds the rows is in session at a try. It does not heal
  while the only holder is away, and the tries can be spent on peers that do not hold the
  rows, after which the row is not asked for again until the 24 hours end or the node
  restarts. Asking only peers that hold the row, and not spending a try on nobody, is the
  first change after this release (#1076, with #1073). *Fixed in 47.0.3: the row is asked
  again until it arrives, at a gap that doubles from two minutes to at most 15 minutes.*
- **After a peer restarts**, the surviving link of a fold can be the dead one until the
  transport's stale close (about 65 s), and the restarted peer spends dial tries in that
  window (#1076).
- **The MLS runtime drives a room's chat group only**; call groups are not on it yet (#1072).
  Calls in a public room are refused by rule until CIRISConstitution#245 closes.
- A trace body over 1 MiB stays on the node that ingested it (#1070).
- See `docs/FEATURES.md` "Known limits" for the longer list, read at an earlier tree, and
  #1072 for what was left out of the roll by name.

## 47.0.0

**47 is a clean mesh: no JSON and no JCS between nodes, and a signed row is opaque bytes the
store hands over and takes back unchanged.** It is built on persist v62.0, CIRISVerify 23.9.0 and CIRISKernel 0.6. No older peer is
supported: a 47 node does not talk to a 45 node. 46.0.0 was never tagged or released; its one
change, the removal of the store-and-forward queue, is part of 47.0.0 and is listed below.

### Removed (API break)
- The signed JSON envelope (`EdgeEnvelope`), its verify pipeline, the typed messages and the
  typed handler dispatch. Rows are carried as `ceg-row/2` bytes; edge parses no row.
- The HTTP/HTTPS transport and the `transport-http` feature.
- The LXMF propagation client and host serve path (`lxmf`).
- The store-and-forward queue (`transport::store_and_forward`, `StoreAndForward`,
  `MemoryStoreAndForward`, `StoreAndForwardConfig`, `ReticulumTransport::with_store_and_forward`,
  `transport::PendingDelivery`, `TransportSendOutcome::Queued`). This was 46.0.0's only change.
- The persist-backed outbound queue and its dispatcher (`send_durable`). A node's own rows are
  written by the host through the store and reach their audience by replication.
- The older replication wire (JSON Summary/Diff/Deliver, CRPL round correlation, the per-kind
  planes) and edge's own serve gates and selectors. Who may receive a row is the store's answer.
- The responder-only transit key exchange (CTKX version 1), the 64-byte root seed, the
  pre-seal route fetch (`CTKR`/`CTKA`) and the announce attestation.
- `Edge`, `EdgeBuilder` and the old `Transport` trait as the host surface; `Mesh::start` and
  `MeshHandle` replace them.
- **Bindings and mobile artifacts.** 47.0.0 ships as a Rust crate only (`rlib`, consumed by
  git tag). The PyO3 binding, the UniFFI layer (Kotlin, Swift) and the release jobs that built
  Python wheels, Android libraries and the iOS framework are removed. Edge ships no mobile or
  Python assets. The server builds and publishes the mobile assets and embeds edge as a Rust
  dependency. Edge is compiled for Android and iOS only as test lanes in CI.
- Cargo features `transport-http`, `lxmf`, `pyo3`, `ffi-uniffi`, `transport-packet-radio`, the
  per-interface `transport-reticulum-*` sub-features, `codec-*`, `debug-tools` and
  `holonomic-consent-decay`. The features that remain are `transport-reticulum`, `rooms-mls`,
  `mesh-harness` and `test-anchor`.
- Retired by the steward (they do not return in edge): the v0.20 multimedia tier, the directory
  cache and its anti-entropy driver, the fountain swarm and holder downweight, the older call
  leaves (spine, heal, join, delivered), the call capability negotiation, the contextual-integrity
  record, the JSON wire forms for key boundary and cohort scope, the role-matrix gauntlet, the
  field-conformance harness, the counting directory, the holonomic set in edge, and the
  probe-pattern observer in edge (detection is the server's; edge exposes typed telemetry).

### Changed
- **Links.** Every link is keyed by CIRISVerify's mutual X-Wing handshake (`CTKX` version 2)
  and every frame after it is sealed (seal frame version `0x02`). A link is attributed only
  when a confirmation verifies against the route row the store holds for the destination that
  was dialled. A frame before keying closes the link; there is no before-keys hold.
- **The node's link key** is an X-Wing key: a 32-byte seed in edge's custody, a seed the host
  hands over, or a decapsulation the host keeps.
- **The route row** is an `identity:occurrence` row with `transport_destination` and one
  1,216-byte `transit_xwing_pubkey`, produced by persist and signed by the host. Edge reads it.
- **Frames** are fixed big-endian binary layouts with an allocation-bounded decoder. A carried
  statement may be 1 MiB plus 16 KiB.
- **Replication** advertises from the store's feed, asks the store whether each peer may
  receive each row at advertise and again at serve, serves class 0 (identity and trust) first,
  and never books a wait as a refusal. A `Miss` never says why.
- **The device-join request door** checks the per-link rate, the node-wide ceiling, a repeated
  id, the signature, then the per-key rate on the verified key; holds at most one pending
  request per verified key; binds the request to the link's handshake transcript; and answers a
  stranger's refused request with silence.
- **Room keys.** No MLS on the day-one path. A room key is 32 random bytes named (room, minter,
  epoch), granted to each member device as a row; the MLS code is kept behind the off-by-default
  `rooms-mls` feature.
- **Interfaces.** Every Reticulum interface (TCP server and client, UDP, Auto, Local, Pipe, I2P,
  RNode, serial, KISS, AX.25 KISS) builds under the one `transport-reticulum` feature.

### Added
- **Two links to one peer in a call.** A member stays in the call until the link the call is
  using closes, then the other link takes over; member indexes follow the live roster.
- **The want timeout follows a shaped link's rate**, and a row that answers a want already
  given up is taken, not counted unsolicited.
- **A refused row is asked again on any store change**, so a late second voice that widens an
  audience without a new row still releases the rows held back.
- **The store parks file bytes and cuts a withdrawn file** (persist 62.0); edge's own park is
  gone. A statement held on a key wait names its reason (`waits_on_key_covering_record`,
  `waits_on_key_proof`).
- **Room membership is read from the store** (`node_member`, persist's `ask::seats`): a node
  stands in a room by its own seat or through an in-room owner binding to a member, and a
  wait is held, never refused. The call's member checks, its join gate and a call's media
  link between two members of a room use it, so two nodes that agreed shaping can call on
  the real store. The mailbox answers its membership asks the same way, mapping a presented
  room key to its room with `room_of_key`.
- **`end_call` alone delivers the signed end** to the other members before the call's links
  are released, and a link held before its peer joined the roster is taken into the call
  when the roster changes.
- **A call start in a room with no epoch key is refused** (`call_room_has_no_key`): a public
  room's live stream waits on CIRISConstitution#245.
- **A member who joins late receives the room's earlier rows.** A row the store refuses for
  a peer is kept in a bounded set and asked again when an identity or membership row lands,
  so the link need not be re-made (`mesh_advertise_reask_pass`, `mesh_advertise_reask_yes`).
- **Inline files on the real store** (at most 1 MiB), and a pull that finds a holder among
  linked peers in the row's audience when the store lists none.
- **A call rides its own unshaped media link beside the identity link** (`CLNK` v2 plane
  byte 1; one link per peer and plane). A media link from a key with no standing is refused
  at open, a failed media dial never falls back onto shaped frames, and a shaped-only node
  holds no call. Chat and file rows still ride the identity link (Known limits).
- **The anonymous tier, running as a relay** (`src/onion/`, `MeshConfig::onion`): the
  `outfox-xwing-v1` packet with both known answers, the hop key in edge's custody beside the
  transit key (its 1,216-byte public key is for the route row of every seat and relay), the
  layer deal with its floor of three, liveness, the `CONP` carriage and the relay step.
  Anonymous mode is listed and refused below the floor with the string "The mesh is not large
  enough for anonymous mode yet" and the per-layer counts. No node sends through the tier in
  47.0; the deal's cap and the guard rule change before sending is first enabled (see
  `docs/FEATURES.md`, Known limits).
- `Mesh::start` / `MeshHandle`: the runtime over a `LinkLayer` and a `StorePort`, with the dial
  policy, link bring-up, node-wide admission for bring-up, replication, the request door, the
  accord set sent first on every link (attributed or not), a typed telemetry surface for the
  host's detector and the gate verdicts the host pushes back, a frame-consumer registry
  (`register_consumer`) and a stream of attributed links with their media endpoint (`links`).
- The store port (`store_port`), its adapter over persist (`store_port::persist::PersistStore`)
  and the sealed state store over the engine (`store_port::persist::SealedKv`).
- The Reticulum link layer (`mesh::rns`) with both-end idle reaping, the stall guard, path-aware
  dial patience, set layer limits, link datagrams and `path_of`.
- Wired into the runtime through the hookups in `src/mesh/wire/`, several on only when the host
  configures them: calls (wire, source authentication with the version 3 stream binding, send
  and receive pipelines, the call core and handle, the relay tree), the egress budget and the
  per-link pacer, the blob plane for large files, the mailbox for sealed envelopes, link shaping
  (the shaper and the shaping book; off by default), direct links, hidden groups (off by
  default), the contact-code dial check, the pairing code, room keys with their grants and chat
  seal, the node-wide accord intake budget, and per-link replication counters.
  `docs/FEATURES.md` gives each feature's state; `docs/TELEMETRY.md` lists the counters.

### For hosts
- **A Rust crate only.** 47.0.0 is consumed by git tag. It has no Android, iOS, xcframework,
  Kotlin or Swift assets; its release has no assets. Mobile assets come from the server, which
  embeds edge as a Rust dependency.
- **Before `Mesh::start`, the store must hold the node's own key record and its own route
  row**, both written through persist's producers (the live tests use
  `Engine::register_self_federation_key` and `publish_bind`). The route row's transit key must
  be the public half of the seed passed as `NodeLinkKeys::transit`, and its destination must be
  the one the link layer answers on.
- **Wrap the open engine** with `PersistStore::new(Arc<Engine>)`. Edge never opens an engine.
  For a first genesis bundle, set the host's trust anchor with `PersistStore::with_anchor`; an
  anchor is never taken from a peer.
- **Sealed state** that edge keeps opens with `SealedKv::open(&store, path)`, under the
  engine's content root; `SealedKv::custody` reports the custody class for the host's log.
  `SealedKv` is the `RoomStateStore` a host passes as `WireConfig::room_state`.
- **`MeshConfig`** fields: `store`, `layer`, `me`, `own_kid` (the node key's 32-byte
  thumbprint, the recipient every join request to it must name), `own_key_record`,
  `link_keys` (`NodeLinkKeys { transit, onion_hop, own_route }`, with
  `StaticKeySource::{EdgeCustody, Seed, Custody}` and `OwnRoute::{Publish, Pinned { row_id }}`),
  `prefer`, `dialer`, `driver`, `session`, `request_door`, `admit`, `wire`, `signer`,
  `verifier`, `clock`, `layer_idle_timeout` (the link layer's idle bound, when it has one),
  `announced`, `owned` (the host holds an owner binding: an owned node holds mail for others),
  `mail_opt_out` (an owned node's opt-out from holding mail) and `shaping` (`None`, the default,
  is off).
- **`WireConfig`** (the `wire` field; its default turns the optional parts off):
  `accord_budget`, `direct` (`None`: no direct links), `pairing`, `code_dial_owner_wait_ms`,
  `code_dials_max`, `hidden` (`None`: off), `pacer`, `room_state` (`None`: no rooms wire),
  `rooms`, `blob` (`None`: no blob plane), `call` (`None`: no call) and `mail_host` (the host's
  side of the mailbox).
- **The clock** is `SystemClock::with_wall_base(wall_ms)`: the host reads the system clock once
  and passes the POSIX milliseconds. Nothing below the host reads the system clock.
  `SystemClock::new()` starts the wall instant at zero and is for tests.
- **`MeshHandle`** methods: `on_request`, `request`, `register_consumer`, `links`,
  `set_gate` / `clear_gate`, `admitted`, `store_changed`, `peers`, `knows_peer`,
  `metrics_snapshot` / `metrics_totals` / `refusal_totals`, `events`, `own_destination`,
  `shutdown`; rooms: `rooms`, `rooms_events`; hidden groups: `hidden_sync_room`,
  `hidden_leave_room`, `hidden_resolve`; contact codes: `dial_contact_code` (a `DialError::Waiting`
  is a named wait, call again), `code_dial_notices`; pairing: `pairing_code`, `confirm_pairing`,
  `deny_pairing`, `pairing_events`; shaping: `shaped_links`; mail: `send_sealed`,
  `set_identity_recipients`, `set_room_recipients`, `frame_sender`; blobs: `blobs` (a `Blobs`
  handle with `publish`, `pull`, `reader`, `own_reader`, `received_by`); calls: `call` (a
  `CallWire` with `join`, `end_call`, `publish_track`, `push_media`, `subscribe_track` and the
  rest); and `pacer_stats`, `direct_links`, `accord_budget_bytes`.
- **A sealed envelope for the members of a room** is one envelope per recipient member's room
  key, each addressed to that key's 32-byte kid, sent with `SealedScope::RoomBody`. A room key
  is one long-lived key pair per device per room; an epoch key is the symmetric key a writing
  device mints per epoch and has no kid. The host supplies its own room-key kids, from the
  store's key records, to `MeshHandle::set_room_recipients`, and edge announces them only on
  member links.
- **Shaping is a fleet decision.** Both ends must set `MeshConfig::shaping`; a peer with it off
  proceeds unshaped.
- **`Mesh::start` refuses** with `MeshError::OwnRouteMissing` (no own route under `Publish`),
  `MeshError::OwnRouteWaiting` (the route waits on rows the store lacks; its token and count
  say which), `MeshError::OwnRouteContested` (several rows contest the route),
  `MeshError::OwnHelloSetOverBound` (the statements a stranger needs exceed the hello bounds; it
  is never truncated), `MeshError::PinnedMismatch` (a pinned route differs, named by its token),
  `MeshError::IdleTimeoutTooShort` (`layer_idle_timeout` does not cover replication's longest
  quiet interval, so a quiet healthy link would be reaped every cycle), `MeshError::RoomsOpen`
  (the rooms' sealed key state could not be opened), `MeshError::Key` (the link key cannot be
  resolved), `MeshError::Store` (the store failed) and `MeshError::EventsTaken`.
- **Test and harness types.** `MemStore` (`store_port::mem`), `MemNet` and `MemLink`
  (`mesh::link::mem`), `ManualClock` (`mesh::driver`), `FixedKeys` (`call::keys`) and
  `MemoryRoomStateStore` (`rooms::store`) are compiled only in tests and under the
  `mesh-harness` feature. A production host uses none of them.
- **The pins.** persist `v62.0.2` (tag; it carries CIRISKernel `kernel-v0.6.2`, which edge reaches
  only through persist), CIRISVerify `v23.9.0`. Edge and the server must link the same persist.
- **Known limits at the tag.** A node that is unannounced and a stranger to its dialler times
  out without keying and is redialled on the ordinary backoff (by design it never keys; the
  named cause and the hold land in 47.0.1). The plane a row rides is the kernel's rule, but the
  shaper is not yet handed each row's family and size, so rows ride as before. While a room's
  widening is pending, the invitee's proposal and room key record answer Undecided at the
  store and wait (persist 62.0.3 and a kernel rule); a joiner is not given the key records of
  the voices on its own widening (a rule gap with the Constitution's authors).
- Remove every use of the removed items above; nothing replaces the store-and-forward queue,
  the HTTP transport or the bindings.

## 45.3.1

**A member no longer reads a capped peer's queue as its own.** Found by the server's av_mesh matrix
(Docker, netem cap on one publisher).

### Fixed
- With two legs or more the uplink backlog reading needs two with evidence (a leg counts as
  clear if it sent within 4 s, was 1 s). On 45.3.0 a relay whose other legs carried only the
  once-a-second offers read the capped publisher's slow proofs as its own backlog, cut its budget
  (1.1 Mbit/s to 177 kbit/s), went congested and shed its children: listeners parentless for tens
  of seconds while capped, and half their video lost after the lift. A call with one leg still
  reads it.
- The egress budget's rate control follows model R35 (`budget_sim.py`): it cuts when the backlog
  reads over 200 ms (was 400) to 0.95 of the uplink's delivery rate, estimated from the backlog's
  slope over the last second (used / (1 + queue-delay growth)), not to 0.7 of the rate; with no
  history yet, by 0.7. Clear for 250 ms it probes up 10 % a reading. No forced lift: one that
  fired inside a held cap made the sawtooth the server matrix measured (capped 0.035 at N=4/300 on
  a candidate). It still lifts when clear and under-used. Model: capped heard within 800 ms
  0.79 / 0.77 / 0.63 / 0.62 at N=4/6 x 300/250 kbit (0.71 / 0.69 / 0.56 / 0.51 before), back to
  demand within 0-1.5 s of a lift.

### Known
- A direct child's report of what it received of its parent's stream (accepted by CC as
  advisory, for the parent's own rate only) would let the budget reach the model's best set
  (0.80 / 0.78 / 0.66 / 0.63, back within 0.75 s); it is the next cut.

## 45.3.0

**Calls through a capped uplink stay live and come back.** One additive C3 frame (`STAMP`,
capability-gated); leviculum v0.34.0+ciris.5.

### Added
- The uplink backlog reading: per leg, the oldest unproved Channel message aged from its send
  past the leg's RTT floor, least over every leg with something outstanding (two at least).
  `alm_uplink_backlog_ms`, `alm_drain_entered`.
- The node's egress budget: one rate for everything edge sends, set by delay-based AIMD from the
  reading, serving control (never held), audio, video, then bulk. Own media is admitted per whole
  frame. `alm_media_budget_bps`, `av_frame_held_budget`, `av_video_keyframe_wanted`,
  `av_bulk_deferred_budget`.
- FIRST class: identity-plane sends are never held unless known to be bulk. Replication rows are
  classed by family (key, revocation, accord, membership/roster, epoch, session, consent and
  moderation rows FIRST; chat, file, scores and directory rows bulk); what edge cannot place is
  FIRST. Bulk has a guaranteed floor of the budget (10 %, at least 8 kbit/s) and never bursts.
- Row STALE: media that would arrive past the 800 ms live-media staleness budget is not sent,
  audio included (`av_chunk_dropped_stale_at_sender`).
- Row AGE: media more than 800 ms above its per-(stream, epoch) floor is dropped by receivers and
  relays, per chunk on arrival and per frame at hand-out; never delivered, never relayed on.
- Offer-as-life, on the publisher's signed word only (CC Part 5; models R29, R31, R32): a parent
  is not failed over for silence while the publisher's own word says its media is late, and a
  relay's own claim excuses nothing (a relay that claims a late upstream and sends nothing is
  failed over within the silence bound). Two signed sources:
  - the **backlog stamp**, a new C3 frame (`STAMP` 0x08, 124 B, `CAP_BACKLOG_STAMP`): stream,
    epoch, the publisher's send time, its declared backlog and the highest chunk it sealed,
    signed by the stream's bound chunk key. The publisher stamps from a 300 ms queue word, and
    whenever it withholds media, to every member each second; a relay forwards the latest it
    verified byte for byte and never mints one. The excuse needs a stamp declaring more than
    800 ms, fresh net of that backlog; a first chunk's grace is the stamp's backlog.
  - a **verified stale chunk**: a relay that drops one forwards one a stream per second to its
    children; it excuses its carrier for 2.5 s, is usable once by seq and only under 6 s late,
    is never delivered and is not an arrival. Stale chunks alone excuse at most 5 s until the
    parent delivers (`STALE_ONLY_EXCUSE_MS`), so a relay that holds fresh chunks to make them
    stale is still failed over.
  `av_backlog_stamp_refused`, `av_stale_witness_forwarded`.
- leviculum v0.34.0+ciris.5: the transport's egress scheduler follows the budget (paced at 2x R,
  bulk floor and media age bound edge's), media datagrams carry their kind (audio first), Channel
  sends carry the edge class (FIRST as Control), and the scheduler's own queue joins the backlog
  reading. A FIRST envelope that goes as a Resource (the scheduler takes a Resource as bulk) is
  counted, `egress_first_on_resource`; at 2x the scheduler rarely holds one.
- Logs for field diagnosis, debug level, key ids only: `ciris_edge::alm_decision` (every ALM
  decision: who chose what about whom and why) and `ciris_edge::stamp` (stamps made, heard,
  refused).

- `CallEvent::KeyframeWanted { stream }` (Python `keyframe_wanted`): once per resume of this
  node's own video after edge held or dropped frames of it; the host's encoder sends a keyframe
  next. On the W4 bench the picture's freeze after a resume fell from p50 3.8 s to 72 ms.
- The second NAT observer: when the facilitator is the genesis bundle's serve node, a node also
  probes the same host at its dial port + 1 (UDP, probes only), so it classifies its NAT, port
  prediction runs, and the birthday spray no longer waits on the node's own evidence. A
  host-named facilitator has none unless the host names one (`DirectLinksConfig::facilitator2`).
  A serve node of the bundle that serves a facilitator answers on that second port.

- `Edge::peer_reach(node_key_id)` (PyO3 `peer_reach`, UniFFI `peer_reach`): `Live` / `Dialable` /
  `Unreachable` / `Unknown`, the live link's last inbound age, path and hops, the transit pair, and
  whether the link is direct. `Unreachable` is the CIRISEdge#971 undialable check, now one
  function (`transport::peer_reach`) for both callers; `Dialable` is "not live and not
  undialable". Its store reads are booked as `edge.transport.peer_reach`.

### Changed
- One address predicate on both sides of a direct link: a known peer that shares a room with this
  node or that it names as a contact, and this node not anonymous. Every proposal, every answer
  and each link's escalation read it. It is re-read on every standing change (a room joined or
  left, a contact added or withdrawn, the tier turning on or off, a link up, attributed, closed,
  gone direct or failed) and on a 5 s cadence. A link whose peer no longer passes moves back to
  its relayed path (`direct_link_retired_no_standing`), and pending background re-proposals are
  dropped (`direct_link_retries_dropped`); `direct_link_skipped_no_standing` counts a proposal
  not made.
- **Behaviour change:** `direct_link_accept = identified_only` now follows the room/contact rule,
  as `room_peers` does. The setting is kept for the API.
- `undialable_now` (CIRISEdge#971) counts a live link this node dialled as a live identity link,
  so a peer with one is no longer "undialable".

### Fixed
- A two-person call (one leg) reads its uplink backlog: the drain, row STALE and the egress
  budget engage there too. A drain ends once every leg's send clock says this uplink is clear,
  so a kept child with a slow uplink of its own cannot hold it on (45.3 model R25).
- The bulk floor is debited only by the sends it serves, so its debt is bounded and bulk waits
  at most one floor refill behind media (R28).
- The G8 stall verdict reads each leg's send clock, from the message's send (R24).
- `withdraws`, `duty:` and `ownership:` rows ride FIRST. FIRST bytes are counted by family
  prefix (`first_bytes:*`, prefix only).
- A backlogged uplink counts as stalled (the verdict lapsed under a standing queue), and a
  stalled node sends no relay offers.

### Operations (outside edge)
- The bridge must publish the canonical's dial port + 1 over UDP, and canonical-1 needs the
  firewall allow for it; until then the second observer does not answer and nodes fall back as
  in 45.2.

### Fixed (models)
- An over-commit shed keeps the relay its other children moved to: the lowest-ranked direct child
  offering the stream on, as the movers' RM4 reading counts it. It had ranked its whole ledger
  and could keep a child the movers could not see, stranding them on a shed relay (R34).
- A frame is judged for staleness at hand-out with a 20 ms allowance for the hand-off itself, so
  the host is never handed one past 800 ms.
- AGE floor: every floor, an epoch's first included, needs a confirming second chunk and is the
  lower of the pair, so one chunk from a stepped publisher clock poisons nothing (R27).
- A relay advertises the most late stale drop of the last 2.5 s, not the last one (R29b).
- `CallEvent::KeyframeWanted` fires at most once a second per stream; a resume inside the
  interval is owed, not lost (`KEYFRAME_WANTED_MIN_INTERVAL_MS`).

### Known
- A publisher clock that steps BACK by more than the budget and stays reads late at every
  receiver until the room's epoch rolls (no receiver can tell it from a standing queue); the
  publisher-side restatement is the next cut.
- The stale-only excuse covers a backlog that grows up to about 5x the uplink; steeper first
  bursts can fail an honest relay over (model R32).
- A small bulk row behind large bulk transfers waits its turn at the bulk floor (bytes ahead /
  10 % of the budget); ordering small interactive rows first is the next cut (model R33).
- A relay without `CAP_BACKLOG_STAMP` (pre-45.3) gets and sends no stamps: offer-as-life does
  not reach it, as before 45.3.
- A relay drops and admits per CHUNK, not per frame: the fragment marker that says where a frame
  ends is inside the end-to-end AEAD, so a relay cannot see a frame's extent, and one chunk held
  or dropped can cost a receiver the whole frame.
- Audio within 800 ms on the faithful 300 kbit/s bench was 0.31-0.35 before the scheduler
  (bar 0.95); it is not yet re-measured with the scheduler on.

## 45.2.1 — 2026-11-25

**PATCH. A call follows its room's group; every build lane compiles.** Pins unchanged.

### Fixed
- A call runs at the room group's current stored epoch: `CohortGroup::refresh_from_store` reloads
  a handle whose store has moved on (another handle on the same store applied a commit), the
  call's watch refreshes every tick and rolls, and a roll redials every member. A call that joined
  one epoch behind could never connect. `av_call_roll_failed`, `av_call_room_followed_store`.
- A publisher with no primary child admits one past RELAY commitments (row S3): the guard was
  `external_committed == 0`, which a relay standby for another member's stream turned off; the
  kept-child recovery witness failed about 1 run in 4 on v45.2.0. Own shares keep their room.
- Dropping a `Call` leaves its addresses and closes its legs and in-links; an A/V link for no
  live call is closed, not left up. A killed node was never read as lost (regression in 45.2.0:
  `a_signed_leave_says_why_and_a_killed_node_is_lost_after_the_bound` failed in the tag's CI).
- Tests: the framed-video loss witness anchors its gap in the settled receive view, and the
  loaded-receiver keyframe witness starts on both bindings (both raced call start-up).
- `CohortGroups::open_existing` / `::open` hand out the cached handle when its refresh fails
  (logged, counted), not an error.
- `mod leviculum_link` is gated on the reticulum feature again (v45.2.0 did not compile with
  `transport-http` alone, with `transport-packet-radio` alone, or for the uniffi bindgen build).
- `NoRouteToPeer` from a derived-address dial reports the path table's own `has_path`.

### Known
- Through a capped uplink media is delivered late, not dropped: at four members and 250 kbit/s,
  p50 6.0 s and p95 11.1 s (server matrix, 9a810d2). `MEDIA_STALE_BUDGET` (800 ms) measures a
  frame's wait in the receiver's own queue only; nothing drops on the signed source timestamp, and
  a datagram leg has no expiry. 45.3.

## 45.2.0 — 2026-11-25

**MINOR. Group calls on member relays.** Pins: persist v61.4.4 by tag, CIRISVerify v22.2.4,
leviculum **v0.34.0+ciris.4** by tag (was v0.34.0+ciris.3). No migration. The host-facing call and
relay tokens are frozen for 45.x in `docs/calls_relay_tokens.md`.

### Added
- The call tree controller in every call: member relays, slow start (two direct children, widening
  as the uplink shows room), stall shedding to one direct child, receiver moves on late media
  (rows RM1–RM7), the own-downlink guard, and the kept-child recovery (row S3, after a LOST
  primary only).
- A publisher re-opens after congestion by probing (rows RO, ProbeAfterDrain, FR): one more direct
  child per 10 s once its uplink has drained for 2 s; a failed probe doubles the wait, to 32 s.
- The way back to the publisher (row RD): a relayed member moves its standby to the publisher as
  soon as it offers a whole stream of room.
- `av_frame_dropped_host_not_reading`, `av_call_event_dropped_host_not_reading`,
  `av_inbound_control_dropped`; every ALM decision-log line names its stream.
- Direct links: `DirectLinkSettings` is non-exhaustive; the peer-evidence hold; the queue gauge
  reads leviculum's learned round trip.
- `README.md`: why each piece exists, in plain words; links to the Constitution, CEWP, the kernel
  and the conformance suite.

### Fixed
- No receive loop waits on the host: a member whose app stops reading frames kept no control
  plane and stranded its children.
- A control frame the transport delivered is never shed with media at the receiver.
- The link stall guard keeps a link whose peer is alive and reaching this node (verified media
  within 2 s): its acknowledgements are late behind a queue, not lost. The 30 s bound still ends
  a link whose peer stopped acknowledging. `link_stall_held_peer_alive`.
- A node that does not propose still answers a direct-link proposal: its facilitator is handed to
  leviculum whenever one is named (leviculum v0.34.0+ciris.4 answers only through its own).
- A forwarder sheds an existing child only on a congestion verdict (row NV), never because another
  stream it relays admitted someone.
- A Capacity refusal is demand only when the publisher is not latched, did not just shed the
  asker, and has drained; demand lapses after a dwell. Re-open steps no longer compound.
- A child its publisher shed does not ask it straight back.

### Changed
- With leviculum v0.34.0+ciris.4 a node with no facilitator named, or with proposing off (which
  resolves none), no longer accepts direct links.

### Known
- **Calls are supported up to four members in 45.2.0.** At six, a capped uplink still tears links
  down (about 81 % heard at 300 kbit/s; the first ten seconds 12-14 %), and a six-member call
  whose members all joined in the same instant did not form in one run. Hosts should limit a call
  to four members.
- When an uplink is capped, the first ten seconds lose about half of that publisher's media while
  the shed and the relays settle.
- Call events to a host that is not reading are dropped past 64 (counted, logged once per call);
  pair-preserving delivery is planned for 45.2.1.
- Two members that lose the same relay can promote each other for one round; admission refuses
  the second.

## 45.1.10 — 2026-11-22

**PATCH. Where the bytes go, who the links are, and Python leaves the release.** Pins: persist
**v61.4.4** by tag (`ciris-persist==61.4.4`; was v61.4.3), CIRISVerify **v22.2.4** (was v22.2.0),
leviculum v0.34.0+ciris.3, `url` 2.5.9. No migration. No wire change for any node on the mesh
today: the new replication members are read and never sent.

### Added

- **Bytes on the wire, by transport and plane** (CIRISEdge#1025):
  `transport_wire_bytes_in_total` / `transport_wire_bytes_out_total`, keyed `transport:plane`.
  Each transport's planes sum to what its interfaces carried; `other` is what leviculum moved
  that edge did not attribute (announces and path traffic, until leviculum#111). The old
  `transport_bytes_in_total` / `transport_bytes_out_total` keep their type and meaning
  (application envelopes).
- **Links and peers** (CIRISEdge#1025): `links_active` by transport and direction;
  `distinct_peers_1h` / `distinct_peers_24h` from a bounded estimator; `top_peers_by_bytes`, a
  bounded list keyed by a hash salted per process, never a metric label;
  `link_duration_seconds`, a histogram by close cause. No address or peer identifier is
  exported.
- **Replication frame bytes**: Summary, Diff and Deliver frame bytes in both directions, and
  `summary_refs_built` / `summary_bytes_built`, counted when a Summary is built and not only
  when it is sent.
- **Range fingerprints, step A** (`docs/design/RANGE_FINGERPRINTS.md`,
  `FSD/REPLICATION_WIRE_FORMAT_V1.md` §3.4.2): the `rf` members and the compact ref and body
  members are decoded; `Transport::confidential_to` (false unless a transport says so); the
  passive receiver, **off by default** (`CIRIS_EDGE_RANGE_FINGERPRINTS_ANSWER=1` turns it on).
  Nothing sends a fingerprint in this release. With the lever off a node sends and answers as
  45.1.9 did.

### Changed

- **persist v61.4.4** (tag, commit 5ef264f3) and **CIRISVerify v22.2.4** (b5404bb3), moved
  together so the tree holds one Verify. Verify since 22.2.0: `hickory-resolver` dropped (it is
  gone from edge's graph too), the `rustix` and `quinn-udp` advisories cleared, `valid_until`
  signed as `.sssZ`, self-verification finds its module by address, `url` 2.5.9
  (RUSTSEC-2026-0592). No API change.

### Fixed

- **A pooled link that closes under a send** (CIRISEdge#947): the pool could hand out a link
  the peer had just refused, and the send failed with no retry. A Resource send on a reused
  link that turns out to be gone now closes that link and ships once on a fresh one
  (`link_seal_pooled_link_gone_retried`). Channel-lane sends are CIRISEdge#1026.
- **The facilitator is logged by its source, never its address** (host, bundle or bootstrap).

### Removed

- **Edge no longer ships Python.** The release stops building and attaching the
  four desktop cp310-abi3 wheels, the Chaquopy `android-wheels.tar.gz`, and the
  BeeWare `ios.tar.gz` (PyO3 `.abi3.so`). v45.1.9 is the last release with
  them. Edge ships as a Rust crate (git tag) plus UniFFI bindings (Kotlin,
  Swift, `CIRISEdge.xcframework`, Android `.so`). The agent gets edge through
  CIRISServer's wheel. The `pyo3` feature and `src/ffi/pyo3.rs` stay until the
  v62 line, and CI still compiles them on all four desktop platforms and runs
  their unit tests. CI jobs removed: `ios-pyo3`, `ios-pyo3-package`, the
  android `pyo3` variant cells, `cohabitation-conformance`,
  `extract-substrate-pins`. `pyo3-wheel` became `desktop-release-build`, which
  runs without maturin and keeps the CIRISCache save and `emit_edge_extras`.
  The release has **10 assets** (was 15): `android.tar.gz`, `xcframework.tar.gz`,
  `kotlin-bindings.tar.gz`, `swift-bindings.tar.gz`, five signed manifests, one per shipped
  binary (`android-arm64-v8a`, `android-x86_64`, `android-armeabi-v7a`, `ios-aarch64`,
  `ios-aarch64-sim`), and `SHA256SUMS`.

### Not in this release

- CIRISEdge#1022 (the send set re-read on its TTL): the event-driven memo is held back after
  review, because an admitted row could discard the read in flight.
- The NAT punch for two NAT'd peers and the call's media-path event: the next cut, on a new
  leviculum tag.

## 45.1.9 — 2026-11-21

**PATCH. Attribution: every memoised read says why it read, the walked sets are gauged, and
persist v61.4.3.** Pins: persist **v61.4.3** by tag (`ciris-persist==61.4.3`; was v61.4.2),
CIRISVerify v22.2.0, leviculum v0.34.0+ciris.3. No migration, no wire change. Telemetry only:
no memo answers differently.

### Changed

- **persist v61.4.3** (tag, commit 157ee52c): `MAX_CALLER_LABELS` 32 → 128, plus
  `caller_label_refusals`; no API removed. Edge's 26 caller labels and the server's 27 fit
  without overflowing into `other`.

### Added

- **`memo_reads`: why each memoised read fell through to the store** (Eric's attribution ask:
  attribute, and shed, workload in an emergency). Per memo, `{hit, joined, miss, ttl, invalidated}`:
  the owner memo (with its single-flight), the announce memo, the own-set memo, the key-plane
  memos per plane, and the accord relay cache. The consent send set extends its `advertise`
  family: `advertise_send_set_lookup_{hit,joined}` and `advertise_send_set_read_{miss,invalidated}`,
  with `advertise_send_set_expired` as its `ttl`. A door that drops a memo marks the keys it
  drops, so the next read counts `invalidated` rather than `miss`. For each memo, miss + ttl +
  invalidated equals its store reads.
- **`structure_sizes`: gauges for the sets a hot path walks**, set where each changes and never
  at scrape:
  - the send set (named, owner-routed, collective-routed);
  - the owner, announce and own-set memo sizes;
  - accord relay verdicts;
  - sweep cursors tracked;
  - parked signers;
  - the store-feed inbox per key plane.
- All labels come from closed lists, with no peer, key or address id. Every token has a
  catalogue row and a docs row.

### Known limits (telemetry accuracy only)

Marks that reach the 16,384-per-memo cap can turn later `invalidated` reads into `miss`. A hit
takes the metrics map's write lock, as edge's other counters do. A rare fill/mark race can count
one `invalidated` read as `miss`.

## 45.1.8 — 2026-11-21

**PATCH. A late reply's rows are asked for again, a lost reply's listing is put back, and a link-up
that times out is named.** Pins unchanged: persist **v61.4.2** by tag, CIRISVerify v22.2.0,
leviculum v0.34.0+ciris.3. No migration, no wire change.

### Fixed

- **The agent-lane contact stall of 2026-11-20 (#1020).** A loaded canonical answered a peer's
  anti-entropy rounds after those rounds had ended (a 10 s step), so the peer dropped each reply
  as `round_mismatch`. Meanwhile the canonical had already moved its listing past the rows those
  replies named, and they waited for the paced re-sweep. A first-contact peer's owner binding
  missed the 180 s contact window.
  - **Initiator:** a reply to one of the coordinator's last 8 ended rounds is still dropped
    visibly, since the round id binds a reply to its session. But a late `Summary`'s refs are
    kept and folded into the next round's want. A round abandoned with bodies still expected
    asks for them again. Each hash is salvaged ONCE, so a body the responder cannot serve
    costs at most one timed-out round (#876). Only refs are kept: bodies still come through the
    gated Fetch → Deliver and the apply door (#552).
  - **Responder: listing is not delivery, on this side too.** The responder marks where its
    head listing starts before stepping a round-opening `Summary`, and the reply carries the
    mark. If that reply fails to send, times out, expires in the lane or is shed after its
    step, the watermark rewinds to at most that mark: only ever back, never to the beginning,
    at most three in a row, and the run ends at a delivered listing. A non-listing reply's loss
    rewinds nothing. The initiator's own restore now also only ever moves the watermark back,
    so it can't undo a responder rewind on the shared `(peer, plane)` key.
- **The `anti-entropy round ended` line names its `round`** (0 when none opened). A
  `round_mismatch` drop names the same id, so a late reply can be matched to its round.

### Added

- **A link-up that times out is named (#1019).** Each #853 `responder_link_up` `timeout` is
  logged at INFO with the link id, the peer it was attributed to (or `-`), the plane of ours it
  reached, whether it is still up, and its age. Throttled to 20 a minute node-wide. Before, it
  was only a counter.

### Review

An independent review of the first cut found two defects, both fixed before tag:
- a lock-order inversion in the new link-up log that could deadlock the reaper against a send;
- a shared rollback queue that could still skip rows. It was replaced by the per-reply marks
  above.
Witnesses (each red with its fix mutated out): `a_late_summary_names_what_the_next_round_wants_1020`,
`a_reply_to_a_round_never_opened_is_not_salvaged_1020`,
`an_abandoned_round_asks_again_once_for_the_body_it_wanted_1020`,
`a_lost_reply_rewinds_to_its_own_listing_and_never_forward_1020`,
`an_initiator_restore_never_moves_past_a_responder_rewind_1020`,
`a_delivered_listing_ends_the_run_of_rewinds_1020`.

## 45.1.7 — 2026-11-19

**PATCH. Per-leg call telemetry, chat reactions and flat threads, a facilitator for agent nodes,
and persist v61.4.2.** Pins: persist **v61.4.2** by tag (`ciris-persist==61.4.2`; was v61.4.1),
CIRISVerify v22.2.0, leviculum v0.34.0+ciris.3. No migration. Two new clear chat members and one
new chat dimension (below); a peer before 45.1.7 stores and replicates them as ordinary `chat:`
rows and shows a reply as a plain message.

### Changed

- **persist v61.4.2** (tag v61.4.2, commit 213a1c86): wire-compatible with 61.4.1,
  `DIRECTORY_ABI_VERSION` stays 13. The capsule proxy now routes 34 `FederationDirectory` methods
  that read `Unsupported` through it before, `list_live_consent_grants_by` among them, so an agent node's capability gate
  no longer reads "no grants" through the capsule. `DirectoryOp` / `DirectoryOpResult` variants
  are appended; edge matches neither exhaustively.

### Added

- **`call_legs`: one row per live call leg, as `ciris.edge.call.*` series**, for the call
  screen's "?" panel. A row is a member, one stream and one media kind (`audio`, `video`,
  `share`), sent (this node's own stream on its leg to the member) or received (the member's
  stream as it reaches this node). Every series carries `ciris.room.id`, `ciris.call.id`,
  `ciris.call.member`, `ciris.call.stream_id` and `ciris.media.kind`:
  - `ciris.edge.call.path` (gauge, 1): `path` `direct` or `relayed`; `relay.key_id`, the member
    relay that is the stream's ALM primary parent (empty when none; a transport forwarder is
    `relayed` with an empty key); `transport`, the carrier (`datagram` or `channel`); `punched`;
    `nat.local_type` and `nat.peer_type`, always `unknown` on 45.1.x (leviculum 0.34 has no NAT
    classification); `direction`.
  - `ciris.edge.call.rtt` (ms, the leg link's srtt) and `ciris.edge.call.bitrate` (bit/s,
    `direction` send or recv, re-measured at most once a second).
  - Receive rows only: `ciris.edge.call.frames_lost` (gaps in `frame_seq`),
    `ciris.edge.call.frames_skipped` (chunks the reorder window gave up on),
    `ciris.edge.call.jitter` (ms, RFC 3550 against the signed source timestamp) and
    `ciris.edge.call.reorder_window` (the most chunks the window held in the last second).
  - `ciris.edge.call.codec` (gauge, 1): `codec`, the binding's registered token for the class,
    else the class's name; never a peer-chosen string.
  - Each instrument is its own `TELEMETRY_CATALOGUE` row (field `call_legs`, label
    `ciris.call.member` as `LabelValues::CallLeg`, operator-only; `Unit::BitsPerSecond` is new),
    so a host renders OTLP from the catalogue. The host reads them from
    `Edge::metrics().snapshot()`: `EdgeMetricsBundle::call_legs` (`Vec<CallLegSeries>`: name,
    kind, UCUM unit, attributes, value) and `call_legs_overflow`. Python:
    `metrics_snapshot()["call_legs"]`. The flat form (UniFFI) carries the series count.
  - **Bounded:** rows are read from each live call's state when the bundle is read (a `Weak`
    registry), so a leg's series are gone in the first snapshot after the leg or its call ends; at
    most 64 rows (`CALL_LEG_ROWS_MAX`), `call_legs_overflow` counting the rest. No address, IP or
    port is ever an attribute.
  - **Off the hot path:** send bytes ride each leg's congestion entry under the lock
    `note_leg_outcomes` already holds; the receive side lives in the reorder loop's own maps and
    is published once a second (the loop wakes to publish).
- **Flat reply threads** (`FSD/CHAT_REACTIONS_AND_THREADS.md` §2 in CIRISServer, settled by CC).
  `chat::chat_message_reply_in` writes an ordinary `chat:message:v1` with one more clear member,
  `replies_to_attestation_id`, the thread's ROOT; nothing is written to the root. It refuses
  `chat.thread_in_thread` (naming the root as `root_attestation_id`) and
  `chat.reply_target_not_in_room` as `ChatComposeError::Refused(ChatRefusal)`. A revision keeps
  the root. `ChatMessage::replies_to` carries it, and `messages_in_room` files a stray nested
  reply under its target's root: a reader never opens a thread in a thread. A reply carries a
  file as a message does (`file: Option<&Attestation>`, refused `chat.file_not_in_room` when the
  file is not in the room), and is revised, withdrawn, recanted and reported as a message.
- **Emoji reactions.** `chat::chat_reaction_in` writes `chat:reaction:v1`: clear
  `community_key_id` and `target_attestation_id`, the emoji sealed under the room's DEK exactly as
  a body is. One emoji sequence of at most 32 bytes (`chat::is_one_emoji`, over the Unicode emoji
  property tables: flags, keycaps, modifiers, tag runs, ZWJ sequences), else `chat.not_an_emoji`.
  Taken back by the author's `chat_message_withdraw_in`, which now also takes the author's own
  reaction (a reaction is never revised or recanted). `chat::reactions_for(room, targets)` reads
  them opened, keeping the earliest per (person, target, emoji, byte for byte) and at most 20
  emoji per person per target; `chat::open_reaction` opens one row. Reactions are not messages:
  `messages_in_room` never returns one.
- **Conformance features:** `chat::FEATURE_REACTIONS` (`chat:reactions`),
  `chat::FEATURE_THREADS` (`chat:threads`) and `chat::CHAT_FEATURES` name them for the host's
  features list; edge advertises none itself.

### Fixed

- **An agent node with no named facilitator proposes direct links through its first bootstrap
  peer.** Field: the server's fold harness, where calls never formed legs on agent-style (PyO3)
  nodes. The PyO3 init took the facilitator from the host or the genesis bundle only, and the
  bundle's is gated off under a test trust root (#661), so nothing proposed and members two hops
  apart through the seat never got a leg (a derived A/V address answers a one-hop neighbour only).
  `DirectLinksConfig::resolve_facilitator`: the host-named one, else the bundle's where allowed,
  else the operator's first bootstrap peer (taken before any canonical is seeded, so the #661 gate
  holds), logged once at INFO with its source (`FacilitatorSource`). The server's compose already
  defaulted to the first bootstrap peer. `edge_node` is unchanged.
- **A call leg born on a punched interface reads punched.** `ReticulumTransport::av_link_path`
  (behind `Call::leg_info` and the `call_legs` path series) asked leviculum's
  `direct_link_interface`, which names only a link MOVED onto a punched interface. A call leg
  dialled once the identity link moved is sent on the punched interface from its first packet
  and was never moved, so E4's legs read `Interface` / `punched=false`. A link now reads
  `DirectUdp` when it was moved onto a punched interface or its interface index is one a direct
  path rides (`DirectPathTracker::punched_interfaces`); the link list is read only while a direct
  path is up. Found by the E4 telemetry witness, red before the fix.
- **A link forwarded through a punched peer reads relayed** (Codex on #1016). A punched interface
  is one socket to one peer (leviculum `interfaces/direct_udp.rs`), but when that peer is a
  transport node a link to a third destination through it leaves on the same interface; the
  born-on check now also requires the link not be forwarded (`born_on_punched`).
- **A release or skip at a reorder deadline is published** (Codex on #1016). Only arrivals marked
  the receive side for its once-a-second publish, so a deadline's release or skip after the last
  arrival left bitrate, skipped, depth and lost stale until the next packet. `RxPublish` marks a
  publish on any release, skip or framing-gate move; an idle call publishes nothing.
- **`ciris.edge.call.bitrate` counts one layer both ways** (Codex on #1016): each chunk's
  plaintext payload. The send side counted the wire form (overhead and trailer included).
- **A publisher's source stamp cannot overflow the jitter transit** (Codex on #1016). The
  transit took `source_ts_ms as i64`, a member-chosen `u64`: at or above 2^63 the subtraction
  overflowed (a panic that ended the reorder task under overflow checks). It is taken in `i128`,
  and a step past 60 s re-anchors instead of counting as jitter.
- **Forgetting a stream drops its per-stream loss** (Codex on #1016): `Reassemblers::forget`
  left a churned stream's `lost_by_stream` entry for the call's life.
- **A share's send rows name its registered codec** (Codex on #1016); they read the class token.
- **A revised thread root keeps its thread** (Codex on #1016). The room fold reports what it
  folded each id under, and `messages_in_room` files a reply naming any older form of its root
  (before a revision, or its `self` row) under the root as it stands.
- **A reaction counts only on a message of this room** (Codex on #1016). `reactions_for` with no
  targets returned a signed reaction naming a foreign-room or unknown id; one on an older form
  of a message now counts on, and reports, the message's head.

### Privacy

- `call_legs` is the third field that names peers (`ciris.call.member`, and `relay.key_id`),
  after `peer_reachability_ratio` and `recent_withholds`: a named exception by Eric's decision
  (2026-11-19), operator-only and served to the owner session only, live calls only, 64 rows at
  most. The catalogue test pins `LabelValues::CallLeg` to the `call_legs` field alone;
  `docs/TELEMETRY_CATALOGUE.md` says why.
- A reaction's emoji is sealed: which emoji someone chose is as private as what they wrote.

### Witnessed

- The roster-relay call (`alm_mesh_stage2`): C's receive row for B's stream is `relayed` with A
  as `relay.key_id`, every instrument present with the common attributes; A's row for B is
  `direct`, unpunched; B's send row to A has a rate; every series is gone after the calls drop.
  E4 (`av_call_nat_805`): A's send and receive rows to B read `direct`, `punched`, `datagram`;
  both nodes' series are gone after leave. No attribute value of any witnessed series parses as an
  IP or socket address. Unit: the 64-row cap and its overflow count, one catalogue row per
  instrument.
- Chat (`chat_message_federates`): a reply round trip; a reply carrying a file, whose edit keeps
  its root and its file and whose recant leaves the root; a reply to a reply refused naming the root;
  a stray nested reply filed under the root; a reaction opened, deduplicated to the earliest and
  taken back by withdraw; text that is not one emoji refused; and a reaction made on bob's node
  crossing to alice's, who opens the emoji (a non-member opens nothing). Unit: emoji sequence
  shapes.
- The facilitator: an unnamed facilitator under a test trust root resolves to the first bootstrap
  peer without reading the bundle; host and bundle still come first; `off` resolves nothing.
- Each witness was run red, with its fix undone, before green.

## 45.1.6 — 2026-11-18

**PATCH. A call starts on every agent install, and a wrap a member refused before their roster
landed reaches them once it has.** Pins unchanged: persist **v61.4.1** by tag
(`ciris-persist==61.4.1`), CIRISVerify v22.2.0, leviculum v0.34.0+ciris.3. No migration. One
additive wire member (`Diff.withheld`, below); a peer before 45.1.6 ignores it.

### Fixed

- **A split home's call is signed by the node.** Field: ciris-agent 2.22.1 + server 0.5.249 (edge
  45.1.4). `POST /v1/chat/<room>/call` returned 503 `call.plumbing`: "the signer that binds this
  stream's chunk keys is ciris-agent-bootstrap-…, not the publisher ciris-node-bootstrap-…". Every
  agent install is a split home: the Edge signs as the agent (the actor), while its transport, its
  stream's publisher and its room leaf are the node. `join_call_as` handed the call the Edge's
  engine signer as the stream's chunk-key binder and as the node's co-scrub on the call row, and
  `Call::join` refused it. Standalone harness nodes have one key, so every witness passed.
  - **`Edge::node_signer()`** is the signer of THIS NODE, the one whose key is the transport's
    occurrence. It is the host's (`EdgeBuilder::node_signer`, `Edge::set_node_signer`; refused
    when its key is not the occurrence, set once), else the transport's own signer when that is
    the node (`ReticulumTransport::node_signer`), else the Edge's signer. A single-key node is
    unchanged, and an agent install needs no host change: its transport already holds the node's
    signer. The pyo3 init also hands the node identity it resolves under `use_node_identity` to
    the builder.
  - `join_call_as` binds the stream (and so its Ready/Caps, rebinds and leave) and co-scrubs the
    call row with the node signer. The attendee, when the host names none, stays the Edge's
    signer: the actor (#541).
  - Same class: `send_mandatory`'s and the federation fan-out's self-loopback filters compared
    peers with the actor only. A split home is also the node it advertises.
- **The wrap courier books what the recipient did, and carries a refused wrap again
  (CIRISEdge#1014).** Field (server harness, four-person star room, 45.1.5): dave never got bob's
  key_grant, `not_granted: 1` for 6 min, while bob booked `wrap_courier_sent 2 / admitted 2`.
  dave's responder recorded the round `admitted: 0, refused: 1` (persist: not yet an active member)
  and dave's roster landed 1.7 s later. The courier read a round's end as admission (the report it
  read was its own apply of dave's empty Deliver) and dropped dave. dave's #1148 release re-asks
  only its own peers, which in a star room do not include the minter.
  - A row is now settled by the recipient's next answer: asked for again, or named in its Diff's
    new `withheld` (rows it refused and backs off from), the delivery was refused, and the row is
    retried on the existing backoff (10 s doubling to 5 min, given up after 6). Neither asked for
    nor withheld, the recipient holds it. A delivered row is confirmed by a round 2 s later.
  - **`Diff.withheld`** is sent only for an offer of at most 64 refs, capped at 64 hashes, and
    omitted when empty, so an ordinary round's Diff is byte-identical. A recipient before 45.1.6
    names nothing withheld; a row it refused and still backs off from reads as held there.
  - **Booked truthfully:** `wrap_courier_sent` counts rows the recipient asked for and was
    delivered; each delivery is later booked once, `admitted` or `refused` (or `gave_up`).

### Tested

- `a_split_home_joins_its_rooms_call_as_the_node` (`scoped_body_identity_link_718`): A's Edge
  signs as an agent while its transport is the node, as the pyo3 path and the server compose it.
  Red at 45.1.5 with the field's error. Green here: A joins, and B accepts A's frames (under a
  binding verified against A's node key), publisher A's node.
- Guards (`edge`): a source scan holds that `join_call_as` binds and co-scrubs with the node
  signer and uses the Edge's signer only as the attendee fallback; the node signer is set once
  and falls back to the Edge's signer.
- `a_wrap_refused_before_the_roster_lands_is_carried_again_1014` (`late_device_768_tests`): B's
  wrap reaches A before A's roster, A refuses, the roster lands 1.7 s later. Red at 45.1.5 (sent 2
  / admitted 2, never granted). Green here: A admits within 60 s, B books the refusal before the
  admission, and sent == refused + admitted with nothing given up. Units: a row settled by the
  answer, the round recording the answer, a responder naming what it withholds (and nothing for
  a large offer).

### Audit: what edge signs as "this node"

| Site | Role | 45.1.6 |
| --- | --- | --- |
| `join_call_as` stream binder (`CallDeps::signer`: binding, Ready/Caps, rebind, leave, chunk seal) | node | node signer |
| `join_call_as` call-row co-scrub (`PersistCallRecord::node`) | node | node signer |
| `join_call_as` attendee fallback | actor (#541) | unchanged |
| `send_mandatory` / federation self-loopback filters | node identity | actor or advertised id |
| Envelope signing, enqueue sender, delivery and refusal attestations | actor (#541, v18.15) | unchanged |
| Transport routes, announces, transit pair | node | already the transport's own signer |
| Direct-link proposals | node | channel signals on the node's identity link; no edge signature |
| File holds, custody claims and co-scrubs (`attestation_bind::Signers`) | node | host-supplied `Signers { node, actor }`, no edge-side default |
| Key-grant emitter | minter | persist's engine signer |
| Wrap courier | minter | carries rows, signs nothing; scans by the runtime's `local_key_id` |
| Touch claims (pyo3 `produce_*_touch`) | attester's own | unchanged |

### Known, not fixed in this line

- **CIRISEdge#1000:** a responder step still has no deadline of its own.
- **CIRISEdge#996:** `direct_links_805`'s relay-leg test loses A/V chunks under CPU contention.
- **CIRISEdge#1002:** an initiator round's opening step runs outside the round timeout.
- **CIRISEdge#1009:** `av_call_nat_805`'s punched-interface room call failed once, with the link
  seal held during keying.
- **CIRISEdge#1010:** a fresh A/V leg drops its first frames, and the rotation leg blames the
  rotation for them.
- **CIRISEdge#1012:** mesh6: a member's message body bytes are never fetched (`not_fetched`).
- **Owner keys reach a six-node room in about 600 s:** to be re-measured.

## 45.1.5 — 2026-11-16

**PATCH. A member's messages in a star room open for everyone: a minter carries its key-grant
wraps to members that are not its peers; and `not_in_audience` follows persist's retry rule.**
Pins unchanged: persist **v61.4.1** by tag (`ciris-persist==61.4.1`), CIRISVerify v22.2.0,
leviculum v0.34.0+ciris.3. No wire change, no call-shape change, no migration. Found in the
server's star6 harness on 45.1.4 (0/3): a newcomer read the founder's messages but never a
second writer's.

### Fixed

- **A minter carries its wraps to a room member that is not its peer.** A member who writes
  mints its own epoch and wraps it to each member device. persist serves a wrap to its recipient
  only, so no member can relay it, and a host's replication peers are its consent peers. In a star
  room the members are contacts of the founder but not of each other. A non-founder's wraps
  therefore never left its node, and the newcomer read its messages `not_granted` for good. This
  was not the #1006 ordering class: the founder's wrap and person row were refused, released and
  admitted within about 100 ms in every run.
  - **The wrap courier** (`replication::wrap_courier`) runs one task per sealing runtime. It is
    woken by the host's kicks (the room seat kicks after granting) and runs once at start. It
    reads this node's own key-grant rows newest first until a page holds nothing new. Each wrap
    whose recipient has no Attestation initiator here is carried in one ordinary
    Summary/Diff/Deliver round on a coordinator of its own. That coordinator is registered only
    while the recipient's initiator slot is empty, and the round goes over whatever route
    reaches the recipient. No new wire message.
  - **Scope.** Only rows this node signed, addressed to that recipient, each passing persist's
    own `may_receive`. The round offers exactly those refs and wants nothing back. A recipient
    that is, or becomes, a peer is left to its ordinary round.
  - **Bounded.** One round per recipient at a time. Retries double from 10 s to 5 min, and the
    courier gives up after 6 attempts. It holds at most 256 recipients and carries at most 64
    rows per round. Nothing is read between wakes.
  - **Booked** in `replication_io`: `attestation:wrap_courier_{sent,admitted,refused,gave_up}`,
    counted in rows. `admitted` means the round ended in sync. Never addresses.
- **`not_in_audience` follows persist's retry rule.** persist marks it retryable; edge overrode
  it to terminal on both the general and the key-grant door. It is now transient and indexed on
  its audience gate as an ordinary row, the #1006 shape. The #1148 releases still forget it at
  once, and the #858 cap still moves a never-released one to the terminal schedule.

### Tested

- `a_minters_wrap_reaches_a_member_that_is_not_its_peer_star6` (`late_device_768_tests`): two
  real substrates and runtimes joined only by a pair transport. Node B mints an epoch wrapped
  to member A, and the two are not peers. Red at 45.1.4: B sent no frames in 20 s. Green here:
  - A admits B's wrap after B's host kicks;
  - every row B delivered is one of A's own wraps;
  - B books sent == admitted, with nothing refused or given up.
- `a_not_in_audience_refusal_is_transient_and_indexed_on_its_gate_star6` (`replication::bridge`):
  red at 45.1.4 (terminal), green here. The #1148 witnesses now assert the transient window and
  the cap fall in place of the terminal park. Courier units cover the backoff bound and a round
  that offers only what it carries.

### Known, not fixed in this line

- **CIRISEdge#1000:** a responder step still has no deadline of its own.
- **CIRISEdge#996:** `direct_links_805`'s relay-leg test loses A/V chunks under CPU contention.
- **CIRISEdge#1002:** an initiator round's opening step runs outside the round timeout.
- **CIRISEdge#1009:** `av_call_nat_805`'s punched-interface room call failed once, with the link
  seal held during keying.
- **mesh6 `not_fetched`:** a message body's bytes not fetched in one six-person mesh run, a
  different class from star6's (blob fetch). To be filed.
- **Owner keys reach a six-node room in about 600 s:** to be re-measured after #1005.

## 45.1.4 — 2026-11-15

**PATCH. A new node is no longer locked out of a seat, its own Key is no longer starved by
recovery rounds, and a member's row that beats their acceptance lands (CIRISEdge#1004, #1005,
#1006).** Pins unchanged: persist **v61.4.1** by tag (`ciris-persist==61.4.1`), CIRISVerify
v22.2.0, leviculum v0.34.0+ciris.3. No wire change, no call-shape change, no migration. All three
were found in the server's harness and QA runs against 45.1.3.

### Fixed

- **A new node that returns on a second transport identity is not locked out (CIRISEdge#1004,
  seat side).** A brand-new node announced on transport identity A and was bound Advisory, with no
  Key row at the seat yet. When the same key came back on identity B at the same epoch (a wiped
  `data/edge`, or a stray process that shared the key), the seat read B as a stale re-announce:
  at equal epoch only an owner may move a route, and with no Key row the seat's directory could
  not confirm ownership. Every link from B missed attribution and was torn down inside the E1
  hold before the #402 carve-out could land B's Key row, so the lockout never cleared.
  - **The fix.** On `UnknownKeyId` the seat now accepts the announce's own ownership proof: the
    key id's fingerprint is the claimed pubkey's and the attestation self-verifies under it. This
    is the #636 proof Stage 1 already binds every first-seen peer on. B then reroutes as the owner
    (the #336 owner reroute), its links are attributed, and its Key row lands.
  - **Why this is the smallest change.** Supersession rules are unchanged. Only the input that was
    missing on `UnknownKeyId` is supplied, and it is used only over a resident entry that is not
    Rooted, so a Rooted route still moves only on the directory's verdict (CRITICAL-1, #337).
  - **Spoofing.** The proof needs the federation private key. An attacker who knows only the key
    id cannot produce it, so it cannot evict anything it could not evict before. It also loses the
    lockout it had: a spoofer that announced first under a new node's key id is now superseded
    by the real node.
  - **A stale announce from another identity no longer keeps the resident alive.** The
    IgnoreStale arm refreshed the resident's LRU stamp whatever identity announced. It now does so
    only for the resident's own transport key (#530's liveness ordering is otherwise unchanged).
- **A recovery round no longer costs a peer its ordinary round (CIRISEdge#1005, node side).** A
  signer-recovery round replaced the tick's ordinary round, and only the ordinary round's Summary
  offers the node's own rows. A host that re-queues a contact's missing key every pass, toward a
  seat that cannot answer it yet, turned every tick into a recovery round. The node's own Key never
  went, so the seat never met the node it would have needed to answer the Pull (62 recovery rounds
  in 297 s, no ordinary Key round).
  - **The fix.** The ordinary round now follows the recovery round in the same tick. The recovery
    round is closed before the ordinary one opens its own round, so one exchange is still
    outstanding at a time, and a late Pull reply is dropped at the registry (#634).
  - **The cost.** At most one `round_timeout` (10 s) more on a tick where a name is queued,
    against the 30 s cadence, and a tick that overruns is skipped, never bursted. The alternative,
    a guaranteed ordinary round every N ticks, would still delay a fresh node's own Key by N
    cadences.
  - **Booked apart.** A recovery round no longer books `note_round_complete`, which logged "first
    sync complete: moved nothing" for a node whose own rows had never been offered. It is counted
    as `replication_io` `<kind>:recovery_rounds` / `recovery_rounds_completed`.
    `FSD_SIGNER_RECOVERY` D2/D3 updated.
- **A member's row that arrives before their membership lands once the membership does
  (CIRISEdge#1006).** In a star room (members not all contacts of each other), a newcomer that
  already held the roster received a member's chat row before that member's acceptance. persist
  refused it `NoCommunityMembership`. Edge classified that TERMINAL (30 min doubling to 6 h), and
  nothing cleared the refusal when the membership landed seconds later, so the row was never
  asked for again and its body never fetched.
  - **Transient again.** `not_a_community_member` and `not_a_family_member` are transient. Persist
    cannot tell "removed" from "not caught up yet", and in a growing room it is the latter. Their
    log line no longer says TERMINAL. A member who really was removed is still bounded: after
    `TRANSIENT_CAP_HITS_BEFORE_TERMINAL` (3) windows at the cap the row falls to the terminal
    schedule (#858, the #544 storm bound).
  - **Released by the roster event.** These two classes and `retry_after_roster` are now indexed on
    their group's audience gate (`audience:group:<group>`, from the row's signed cohort target). Any
    event that lands the roster releases them at once and kicks the offering peer, reusing the
    #1148 release paths:
    - a first roster, a roster supersede or a widening admitted through the replication choke;
    - the widener's local widening (`release_audience`);
    - a `RosterLanded` row reported through `note_local_writes_since`.
  - **Not parked.** They stay ordinary transient rows, so a roster that arrives by some other path
    still converges on the transient window. They do not wait out a terminal park.
  - Both community and family planes. No persist-facing contract changes.

### Tested

- `a_new_node_back_on_a_second_identity_reaches_the_seat_1004` (`canonical_nat_clients_971`,
  real Reticulum on loopback): a seat with no Key row for the client; identity A is bound, then
  suspended; identity B, same key and epoch, runs its bootstrap rounds. Red at 45.1.3: after
  2 min the seat's route still named A, B had no attributed link and no Key row. Green here.
- `a_requeued_recovery_name_does_not_starve_the_own_key_round` (`replication::scheduler`): a
  recovery name re-queued every pass toward a seat that answers it empty. Red at 45.1.3 (499
  recovery asks in 5 s, 0 of 2 own rows at the seat). Green here.
- `a_members_row_ahead_of_their_acceptance_lands_once_it_does_1006` and
  `a_locally_landed_roster_clears_a_members_refused_row_1006` (`replication::bridge`): a star
  room of three, the member's row before the member's widening, through the choke and through
  `note_local_writes_since`. Both red at 45.1.3 and green here. Unit witnesses cover the
  widening, a roster supersede, the family plane, the first roster (`retry_after_roster`), and
  that an indexed row still falls to the terminal schedule at the cap.

### Known, not fixed in this line

- **CIRISEdge#1000:** a responder step still has no deadline of its own.
- **CIRISEdge#996:** `direct_links_805`'s relay-leg test loses A/V chunks under CPU contention.
  A/V relay is off on the server for this LTS.
- **CIRISEdge#1002:** an initiator round's opening step runs outside the round timeout.
- **Owner keys reach a six-node room in about 600 s, against about 75 s for three.** #1005 may
  have been its cause (a node's own Key starved by recovery rounds until its queue drained); to
  be re-measured on 45.1.4 before it is attributed to the key-plane memo's revalidation.

## 45.1.3 — 2026-11-14

**PATCH. A node's replication responder no longer wedges (CIRISEdge#998).** Pins unchanged:
persist **v61.4.1** by tag (`ciris-persist==61.4.1`), CIRISVerify v22.2.0, leviculum
v0.34.0+ciris.3. No wire change, no call-shape change, no migration. Found in the server's
six-person `big_room` runs: one node's responders all sat in one step for minutes (354 s on Dave
at 45.1.2, 372 s and 483 s on 45.1.0's nroom6b and nroom6c) while its initiator kept running, so
nothing toward that node crossed, including owner bindings and invitations.

### Fixed

- **A task holding a sweep permit no longer asks for a second one (CIRISEdge#998).** The node-wide
  sweep gate (two permits by default) is not re-entrant. A stranger's announced-testimony Pull
  (#907, `subject_pull_answer` arm 4) held its permit across the whole holdings walk, and each row
  of that walk resolves its recipient through the consent memo, which takes a second permit when
  the memo is empty or expired. Two concurrent stranger Pulls then held both permits and waited
  for each other forever.
  - **Why it froze every plane, not one.** Every other permit taker parked behind them. The store
    feed's catch-up waits for a page permit while holding the node-wide feed mutex, and the
    key-plane listing holds its memo lock across that catch-up, so every responder on every plane
    ended up waiting. Responder steps have no deadline; initiators time out at 10 s, which is why
    the node still looked alive from outside.
  - **The fix.** The announced-testimony permit is now taken inside the holdings walk, around the
    paged store read only, and released before the per-row recipient resolution.
  - **The class, audited.** A call graph from every permit site in the bridge (all 19, plus the
    paged-read closures and the offer path by hand) found this one holder able to reach another
    acquire. No permit holder reaches the feed mutex or a memo lock, so no lock-then-permit order
    can invert.
- **A peer added after start counts into the host's metrics.** Every replication coordinator
  built after `ReplicationRuntime::start` was built with no metrics bag. That covers peers added
  by `set_peers` / `register_peer`, homed peers, the bundle seats' Pull and their revocation
  rounds. Only `start`'s initial peers and the responder factory carried one. This predates 45.1.
  A server-composed node starts with no peers, so before 45.1.3 every initiator on it was
  unmetered. Its initiator-side counters read zero:
  - `replication_envelopes_served_total` from pushes;
  - `replication_io` push, summary, diff and pull rows;
  - `first_sync_complete`;
  - `peer_activity.wire`.

  So 45.1.0's seat-load counters were partly dark on the seat. It showed most after 45.1's
  seat-load changes moved a node's rows from its responders' answers (metered) onto its own push
  (unmetered). `replication_envelopes_served_total` keeps its meaning: rows sent on the
  replication plane, pushed or delivered, each row once, when the transport took the frame. It was
  never meant to count the 45.0.x double delivery of a pushed row. `replication_io` remains the
  per-direction detail.
- **A debug guard against re-entry.** In debug builds the sweep gate records which task holds a
  permit and where it was taken. A task that holds one and asks for another panics under test and
  logs an error naming both sites in other debug builds. Release builds carry none of it.

### Tested

- `a_strangers_announced_testimony_pull_never_waits_on_a_second_permit_998`
  (`replication::bridge`): two permits, two concurrent stranger Pulls and the subject's own
  Key-plane Pull, with an expired consent memo. Red at 45.1.2 on the first of 50 attempts (one
  permit and one Pull hangs outright); green here.
- `a_task_holding_a_sweep_permit_cannot_ask_for_another_998` (`sweep_width_tests`): the guard
  fires on a nested acquire. Both witnesses are red under their own mutation.
- `a_peer_added_after_start_counts_into_the_hosts_bag` (`replication::runtime`): a runtime
  started with no peers, a peer added by `set_peers`, its push and a later Deliver read through
  the host's own `EdgeMetrics`: served = push rows = rows sent, each once. Red (0, 0) with the
  bag dropped from `build_peer_coordinator`. `every_production_coordinator_is_built_with_metrics`
  guards the class by source scan.
- The full integration gate runs in debug, so the guard was live across all of it.
- **Field confirmation:** with the gate off (`CIRIS_EDGE_ADVERTISE_SWEEP_PERMITS=0` on every
  node), four six-person `big_room` runs on 45.1.2 + persist 61.4.1 passed 4 of 4 with no
  `stepping` drops on any node, against 2 wedged runs of 3 at the default permits.
- **Production:** the seat itself showed only stalls of up to 4.5 s (the Attestation plane, agent
  CI peers, 2026-11-13); the minutes-long wedge was seen in the six-node harness.

### Known, not fixed in this line

- **CIRISEdge#1000:** a responder step still has no deadline of its own. With the deadlock gone
  nothing known holds one for long, but a bound is filed for after this line.
- **CIRISEdge#996:** `direct_links_805`'s relay-leg test loses A/V chunks under CPU contention
  (present at v45.1.0). A/V relay is off on the server for this LTS.
- **Owner keys reach a six-node room in about 600 s, against about 75 s for three:** a staircase
  whose span is the key-plane memo's 10-minute revalidation on the seat; after the persist v62
  refactor.
- **CIRISEdge#1002:** an initiator round's opening step (building its Summary and push) runs
  outside the round timeout, so a stuck opening step never ends its round. Filed for after this
  line.

## 45.1.2 — 2026-11-14

**PATCH. Rooms of three or more read their history.** Pins: persist **v61.4.1** by tag (`tag =
"v61.4.1"`, commit 32e19ede; Python too: `ciris-persist==61.4.1`), CIRISVerify v22.2.0, leviculum
v0.34.0+ciris.3. Found by the server's `big_room` harness on 0.5.247: a newcomer in a three-person
room read one history message `not_fetched` and another `seal_mismatch` until teardown, and a
second run of identical code passed. Three causes, two in edge and one in persist; all three fixed.

### Consumer notes

- **The persist requirement is `ciris-persist==61.4.1`.** Capsules are named for the persist
  build, so a 61.4.0 wheel is refused at `init_edge_runtime` with `capsule_version_skew`. No
  migration and no call-shape change.
- **New counters.** `blob_pull_refusals[park_register_full]` counts a parked pull dropped from the
  full park register (it is then no longer woken); `link_seal[link_seal_route_fetch_backed_off]`
  counts a dial refused inside a route-fetch backoff.

### Fixed

- **A body sealed before the newcomer held its author's key now opens (persist v61.4.1,
  CIRISPersist#1271).** Edge adopts a pulled body with no named minter, and persist chose the
  epoch's minter as the lone one granting this node, without asking whether it acts for the
  body's author. On Carol's node Bob's epoch-0 grant arrived first, Alice's body was bound to Bob,
  and the repair for stranded bindings never moved it (Bob holds a grant): every read was
  `seal_mismatch`. 61.4.1 filters the lone candidate by acts-for-author, rebinds a stranded
  binding only onto a minter that acts for the author, and heals a body that does not open on read.
- **A one-chunk blob with two routable holders is no longer struck out by its own fetch.** The
  edge holds one waiter per `(blob, chunk)`; the swarm's endgame (always on for a one-chunk blob)
  sent a duplicate to the second holder, which replaced the first holder's wait, and each closed
  wait ("channel closed before response") was an error strike. Both holders were retired within
  milliseconds (20 dispatches in 45 ms on Carol). The endgame now skips a chunk already waiting
  under any holder, and a replaced wait is neither an answer nor a strike (bounded: past
  `error_strike_limit` supersessions of one chunk it is a strike again).
- **A pull with nobody to fetch from parks instead of being dropped.** A pull that ended with its
  room's group not yet installed in the scope address table, with no holder, with every holder
  unreachable, or with its retry ladder spent (5 attempts, about 75 s) was dropped, and nothing
  re-offered the row. It now parks and is woken by the scope address table installing its group,
  or by an admitted holder claim (`custody:ack` `here`) for its blob.
  - The scope wake reads a generation counter the table bumps on every write that can make an
    address appear (install, refresh, install-next, activate-next), rather than hooking the scope
    lifecycle's verbs: `ScopeLifecycle` is built by the host, so this needs no host change, and it
    also covers hosts that drive the table directly. A woken pull records the generation, so one
    that fails again against an unchanged table is not re-pulled every tick.
  - The park register is shared with the key-wake parks: at most `retry_capacity` entries (256 by
    default), the oldest dropped with a WARN and counted (`park_register_full`).
- **Consecutive failed route fetches back their destination off (CIRISEdge#993).** A dial with no
  transit pair fetches the peer's route row first; when that failed, every caller dialled again
  on its own schedule, and the outbound drain retries each queued row separately, so N rows toward
  such a peer were N redials (about 1,700 link up/down a minute per node in the loopback control
  scenario; the behaviour predates v45.0.2). The first failure toward a destination is free: one
  immediate retry is kept, the CC 5.3.3.5 E1 / CIRISEdge#964 contract that the dialler cannot see
  a responder's request cap reopen or its own replaced PQC commitment. From the second
  consecutive failure a pairless dial is refused before any link opens, for 5 s doubling to
  5 min; bounded at 4096 destinations. A successful fetch clears it, a verified announce from the
  peer clears it (the peer may have minted its row), and a dial that holds a pair (a replicated
  route row) never consults it.

### Tested

- `a_newcomer_opens_a_body_whose_authors_grant_arrived_after_it_1271` (tests/blob_federation_e2e.rs):
  three members; Bob's grant first; Alice's body through edge's own pull, offered by both holders;
  Alice's grant after the body; the body opens. Red on v45.1.1 (Rust identical to v45.1.0) with
  persist 61.4.0 (`SealMismatch`), green here. The two-holder fetch itself is witnessed at the swarm
  (`a_chunk_with_two_holders_is_asked_once_and_lands`, red with the old endgame filter); the whole
  path end to end is the server's `big_room`.
- Every fix has a witness red under its own mutation: the superseded wait, the scope wake (no
  generation bump), the holder wake, the drop counter, the backoff and its announce reset.

### Known, not fixed in this line

- **CIRISEdge#996:** `direct_links_805`'s relay-leg test loses A/V chunks under CPU contention
  (5 in 10 interleaved runs, the same at v45.1.0 and here). A/V relay is off on the server for this
  LTS.
- **Owner keys reach a six-node room in about 600 s, against about 75 s for three:** the keys land
  as a staircase whose span is exactly the key-plane memo's 10-minute revalidation on the seat.
  The memo work waits for after the persist v62 refactor.
- **CIRISEdge#998:** in six-node runs one node's replication responder can wedge for minutes,
  every driver stuck in one step while its initiator keeps running (present at v45.1.0). Rows
  toward that node, including owner bindings and invitations, do not cross until it clears. Under
  investigation; it is the next fix on this line.

## 45.1.1 — 2026-11-14

**PATCH. The pin form only.** Persist is pinned by its tag, `tag = "v61.4.0"`, instead of by
`rev = "0568ebf3…"`. It is the same commit and the same tree, so nothing a host runs changes. A
consumer that pins persist by tag beside edge now resolves one persist source, and a release gate
that reads `?tag=` from `Cargo.lock` passes. Code, pins and behaviour are otherwise identical to
45.1.0, and every 45.1.0 note applies.

## 45.1.0 — 2026-11-13

**MINOR. The long-term support line** for a mesh of at most 100 nodes, until the persist v62
refactor lands. Pins: persist **v61.4.0** (tag 0568ebf3, exact, Python too: `ciris-persist==61.4.0`),
CIRISVerify v22.2.0, leviculum v0.34.0+ciris.3. After this tag the line takes bug fixes only.

### Consumer notes

- **The persist requirement is `ciris-persist==61.4.0`.** Capsules are named for the persist
  build; a 61.2.x or 61.3.0 wheel is refused at `init_edge_runtime` with `capsule_version_skew`.
  Persist 61.3.0 and 61.4.0 add migrations V214 (`federation_cosign_pending`,
  `federation_cosign_signatures`, `federation_cosign_aliases`) and V215 (the alias table indexed
  by the held row); they run at the first open.
- **Init refuses a persist that lacks the ops capsules.** Every store view edge holds (verify,
  rooting, blackhole, edge-detection, the outbound queue) is built from persist's
  `directory_ops_capsule` / `outbound_queue_ops_capsule`; the raw `outbound_queue_capsule` is no
  longer read and `runtime_handle_capsule` is checked for presence only, never unwrapped.
- **The responder's completion line reads `refused: N, duplicate: D, rejected: R`.** `refused`
  keeps its old meaning (refusals and duplicates) for this release, because hosts parse it;
  `rejected` is the real refusals. `RoundReport` and the applied outcomes gain `duplicate`.
- **New counters (seat load).** All in `metrics_snapshot()` and docs/TELEMETRY_CATALOGUE.md:
  `advertise.rows.<class>.<outcome>`, `responder_rounds_total.<kind>:opened_<message>`,
  `replication_io.<kind>:<label>` (rows and bytes per plane, in and out) with
  `first_sync_complete`, `peer_activity.initiator.<class>.<outcome>`,
  `peer_activity.link_up.<class>` / `link_down.<class>.<cause>`, `peer_activity.wire.{v3,legacy}`,
  `persist_reads.<door>:<caller>.<reads|rows|bytes>`, `holdings_index.<plane>.duplicate_from_index`,
  `holdings_index.held_equivalent.forgotten`, and `decision_row_unheard_total` gains
  `cosign_pending` and `cosign_signature`.
- **`persist_reads` is complete only in a single binary.** In a host that links edge and persist
  into one binary (ciris-server) every store read is counted under edge's site label. Across two
  Python wheels, edge's snapshot reads the counters of edge's own copy of persist: it shows only
  the reads counted on edge's side of the capsule (the typed attestation query, under its label,
  e.g. `attestation_query:edge.first_contact`); reads counted inside persist's wheel stay in the
  wheel's counters, unlabelled, until CIRISPersist#1270.
- **No seat CPU saving is claimed.** Production windows on 2026-11-13 could not separate any
  planned fix's CPU effect from zero; seat CPU follows link count. This release ships the counters
  that measure it; measurement follows.

### Fixed

- **Two-wheel hang (CIRISEdge#988).** With persist and edge installed as two Python wheels, each
  `.so` links its own `parking_lot`, which keeps parked threads in a per-binary table. Edge ran its
  own compiled copy of persist's store code on the wheel's backend (a concrete `SqliteBackend`
  lifted from `outbound_queue_capsule`), so a waiter one binary parked on the SQLite writer was
  never woken by the other's unlock: the first `dispatch_inbound_bytes` hung for good, in either
  direction. Every store call now runs inside persist's library through the ops proxy
  (CIRISPersist#1227, #1244). `tests/no_concrete_persist_in_binding.rs` holds the binding to zero
  concrete persist references; tools/two_wheel_lock_witness.sh and
  tools/scenarios/cohab_store_lock_contention.py drive the two wheels side by side.
  Measured (store-lock witness; 8-wide reproduction):

  | build | witness | reproduction |
  |---|---|---|
  | v45.0.2 + persist 61.2.3 (before) | 12 of 12 runs failed | 9 of 320 runs hung |
  | this branch, local wheels (edge 1eaa021, persist 61.4.0 from 4ca2a28b) | 80 of 80 passed | 0 of 320 hung |
  | edge bcfdaff + persist 61.4.0 tag-CI wheel (sha256 4e507375…5f9c) | 20 of 20 passed | 0 of 80 hung |

  A two-node Reticulum scenario over the two wheels (tools/scenarios/cohab_reticulum_two_node.py)
  passed 20 of 20, with the rooting writes and the blackhole read on send traced through the proxy.
- **Persist trust reads no longer fail open through the proxy (CIRISPersist#1268).** At 61.4.0 the
  halt, withdrawal, audience, hardware-policy, key-grant, purge, roster and cosign-alias reads are
  ops; none answers a trait default through the capsule.
- **A read persist answers with its timeout fallback is never kept.** `node_key_id`,
  `hardware_attestation_policy` and `withdraws_delegation_depth` block one host round trip through
  the proxy (30 s bound, fail-closed). Edge latches the first real answer and never latches the
  fallback (`NODE_KEY_ID_UNAVAILABLE`, the refuse-all policy, depth 0); a node key registered after
  init is read when it lands (CIRISPersist#1269 is the v62 fix on persist's side).
- **An unheard `cosign_pending` decision row was counted as `membership_proposal`.** The kind list
  now carries both cosign kinds; a test checks every kind lands in its own slot.

### Changed: persist #1252 (quorum rooms widen and remove inside the mesh)

- **Cosign rows are decision rows.** `cosign:pending:` and `cosign:signature:` reach the room's
  members as `DecisionRowKind::CosignPending` / `CosignSignature`, scoped by the held row, keyed
  by the quorum key.
- **One act, one ref.** An attestation's content hash is persist's wire hash; holdings are written
  under the act's ref and remembered under the plain ref too, so an act offered under another
  ref (a 61.2 peer's old hash) is wanted once and then answered as held (`HeldEquivalent`).
- **A `withdraws` that arrives before its target parks on the row** (`row:<attestation_id>`) and
  is released when the target lands, by replication, as a duplicate, or by a local write.

### Changed: replication on the seat

- **A Duplicate of a ref the holdings set lacks is remembered as held** (Attestation plane), so it
  is not wanted again every round; an audit that finds a held hash gone forgets the remembered refs.
- **Bytes a Ready holdings index holds are a Duplicate without a persist call**: long-lived peers
  that re-push rows the seat withholds from them cost a hash lookup.
- **An initiator does not deliver twice in one round**: the Diff that rode beside our own push no
  longer asks for what we pushed, so a fresh node's first round applies each row once.

### Paths the two-wheel fix covers, and two it does not exercise at wheel level

Every store view runs through the ops proxy. Two paths are routed but not driven by a wheel-level
test: the edge-detection writer (`put_edge_detection_event`) is unreachable from the Python binding,
because the probe observer is off with no switch there (the route stays for single-binary hosts,
which can enable it); and the sealed link, so nothing past the handshake (frames, replication):
two fresh loopback nodes hold no signed route row of their own with a transit pair, so every
pre-seal route fetch is answered `route_unavailable` and no link seals. The 20 two-wheel Reticulum
runs above gave both nodes one all-zero transport identity, so neither rooted the other; with a
transport identity each (the mixed runs below), each node roots the other.

### Mixed versions

- **In the release suite** (lib tests, on the merged head), the named mixed-version leg ran 9
  tests: `an_act_offered_under_another_ref_is_wanted_once_1252` (three idle diffs against a 61.2
  peer's old refs read no store page), `cosign_rows_are_decision_rows_on_their_room_1252`,
  `a_cosigned_row_is_held_under_its_act_ref_1252`,
  `a_withdraws_waits_for_its_target_and_lands_after_it_1252`,
  `a_stale_route_is_fetched_once_not_every_round_971`,
  `a_route_leaving_the_index_ends_every_stale_mark_971`,
  `the_mark_past_the_cap_evicts_the_oldest_once_971`,
  `a_duplicate_of_an_unheld_ref_is_not_wanted_again_seat_load` and
  `a_re_pushed_held_row_costs_no_persist_call_seat_load`. The transport tests that answer as an
  old peer (`answer_off_like_an_old_peer_for_test`, `set_old_peer_for_test`) ran in the lib groups,
  not in that leg.
- **Against the released v45.0.2** (tools/scenarios/cohab_reticulum_two_node.py, two processes on
  loopback, 5 runs): node A the v45.0.2 release wheel (sha256 cc1b9e89…61ef7, checked against the
  release's SHA256SUMS) on persist 61.2.3, node B this release on the persist 61.4.0 tag-CI wheel;
  the control ran both nodes on this release (5 runs). Both nodes started in every run. B rooted A
  and opened outbound links in 5 of 5; A reported in 3 runs and rooted B and opened outbound links
  in 2 of them (in the third it rooted nothing and opened no link). No link sealed in either set
  (above), so no frame crossed and no replication round ran: the scenario cannot drive replication
  between fresh nodes, and no rows were applied, duplicated or refused. The v45.0.2 node failed in
  every mixed run: its persist reader stalled (exit 3) in 2, and in the other 3 its edge answered
  nothing during the quiet minute while B's route requests to it timed out
  (`link_seal_refused_route_timeout`, 6–8 in each of those 3 runs, the one refusal class B showed
  that the control did not). With both nodes on v45.0.2 (5 runs) a node stalled or hung in 5 of 5.
  No node of this release failed in any run. That is v45.0.2's own two-wheel hang (CIRISEdge#988),
  not an interaction between the versions; single-binary hosts (ciris-server) are not exposed to
  it.

### Deliberately out (designs kept for after the v62 refactor)

The held-inert store (rows refused for a missing key or binding), the shared first-contact history
page, the key-plane memo rebuild fix, the push filter (F3), and the narrowed first-contact read
(needs CIRISPersist#1270 `by_types`).

### Not run locally

- `libcrux_cross_version_822` (0 run, 4 ignored): a cross-build witness for CIRISEdge#822 whose
  four stages need fixtures from a build against the OTHER lock. It runs only when the file is built
  twice (pre-#822 lock and fork) and the stages run `--ignored` in order over one `CIRIS_822_DIR`.
  Nothing here touches openmls or libcrux.
- The Android PyO3 variant (needs CI's libpython stub link) and iOS (no Apple toolchain); CI
  builds both at the tag.

### Also

- deny ignores three more hickory DNSSEC-validation advisories (RUSTSEC-2026-0530/0531/0532), on
  the same grounds as v45.0.2's.
- A guard (`tools/gen_kept_directory.py --check`, `--check-doubles`, run by
  `tests/kept_directory_current.rs`) fails a persist bump that adds a trait method the kept
  directory or a test double does not delegate.

## 45.0.2 — 2026-11-12

**PATCH.** Pins: persist **v61.2.3** (9873c0f4), CIRISVerify v22.2.0, leviculum v0.34.0+ciris.3.
v45.0.0 and v45.0.1 are tagged and have no release assets; this is the first v45 that does.

### Consumer notes

- **BREAKING for Python hosts: the persist requirement is `ciris-persist==61.2.3`.** Capsules are
  named for the persist build (`ciris_persist::<capsule>@61.2.3`); a 61.2.2 wheel is refused at
  `init_edge_runtime` with `capsule_version_skew`.
- **macOS opens a file-backed store with the reader pool on again (CIRISPersist#1261).** Persist
  found the cause: Apple's system SQLite will not let a read-only connection create the
  `-wal`/`-shm` files, and since CIRISPersist#1246 a reader's first access happens inside the
  pool's open. 61.2.3 fixes it. v45.0.1's zero-reader default is removed on macOS. It stays on
  iOS, where nobody has opened a file-backed 61.2.3 store; `CIRIS_PERSIST_SQLITE_READERS` still
  overrides it.

### Why v45.0.1 has no assets

Its macOS test lane hit the step's 30 minute limit three times. The step built and tested inside
one budget; at v45 the tests alone take about 43 minutes on that runner. The build now has its own
step and the test step has 75 minutes. No test deadline changed.

## 45.0.1 — 2026-11-11

**PATCH.** Pins unchanged (persist v61.2.2, CIRISVerify v22.2.0, leviculum v0.34.0+ciris.3). v45.0.0
is tagged (a54c6a2) but has no release: its macOS lane failed, and the release job needs it. A host
that consumes edge by tag may stay on v45.0.0 if it applies the same default itself (CIRISServer
does); this version is the first v45 with release assets.

### Consumer notes

- **On macOS and iOS a file-backed store opens with no reader pool unless the operator set
  `CIRIS_PERSIST_SQLITE_READERS` (CIRISPersist#1261).** At persist 61.2.2 a file-backed
  `SqliteBackend::open` fails on macOS with `sqlite open readers: unable to open database file`.
  On a macos-15 runner `CIRIS_PERSIST_SQLITE_READERS=0` clears it; the memory-map knob, the temp
  directory and the open-file limit do not; persist 61.0.5 opened the same stores. The cause is
  not established. `EdgeBuilder::from_keyring_seed_dir` (the one place edge opens its own store)
  now goes through `store_open::open_federation_sqlite`: on an Apple target with the env var
  unset it opens with zero readers, so reads use the writer connection, the model persist ran
  before the pool. The cost is concurrency only. One WARN at open names the env var. An
  operator's value wins; every other platform, and every in-memory store, is unchanged. A host
  that opens the store itself and hands edge a capsule must apply the same default itself. iOS
  is presumed affected and has not been tested. To be removed when the persist pin carries the
  fix.

## 45.0.0 — 2026-11-10

**MAJOR.** Pins: persist v61.2.2 (712575df; CIRISPersist#1246 SQLite mmap and cache_size), CIRISVerify
v22.2.0 (rusqlite 0.41.1 / libsqlite3-sys 0.39.1, RUSTSEC-2026-0459 cleared), leviculum
v0.34.0+ciris.3 (#102 A/V media on unordered datagrams, #104 probed MTU, a Channel send's sequence
and its delivery proof). MSRV 1.92; toolchain 1.97.0.

### Consumer notes

- **Room calls carry video (the call series; AV_ALM_DESIGN).**
  - Frames larger than one chunk (keyframes, P-frames) are split before sealing and reassembled
    whole by receivers: at most 4096 fragments and 1 MiB per frame, reassembled per (stream,
    layer); a partial frame is never handed out. `Call::publish` no longer refuses ordinary video
    frames; a frame over 1 MiB, or over the budget on an unframed stream, still raises
    `frame_too_large`.
  - A host declares its codecs at join (`codecs=["h264","opus"]`); the registered tokens are `av1`,
    `h264` and `opus`.
  - Screen sharing is a second stream: `add_stream(codecs)` returns its `stream_id`,
    `publish_on(stream_id, ...)` sends on it and `end_stream(stream_id)` ends it (signing end = 3,
    never a leave). A sharing phone can background its camera with
    `end_stream(stream_id(), "backgrounded")`. At most 3 own streams at once.
  - **BREAKING for hosts that map call events by kind:** new `stream_added` (`stream_kind` 0 media,
    1 share), `stream_ended` (cause `ended` / `left` / `backgrounded`) and `stream_replaced`;
    `attendee_left` now fires only on a member's last stream with a leave, or on lost / removed.
  - New on `Call`: `leave(cause=)`, `replace_stream(codecs=)`, `leg_info()` (path, MDU and frame
    budget per leg); `request_layers(stream, (s, t, q))` exists behind a lever that is off by
    default.
  - The ALM relay controller measures its uplink from delivered bytes (AV_ALM_DESIGN §5.1) and
    raises a learned ceiling by one stream per clean window, so relay-on rooms no longer
    over-commit at media start.
  - Wire: every stream signs a v2 key binding (codec map, kind, framing, replaces, end 0-3,
    final_seq); v1 is still sent for older peers. A v44 publisher's video reached only through a
    relay is held, then dropped, at v45 receivers (counted `av_frame_framing_unknown`); its audio
    plays.
- **A keyframe burst no longer overruns a busy receiver.** leviculum's data-plane event channel
  defaulted to 128 events and sheds an arriving link datagram while 96 are queued unread; a 30 KB
  keyframe is 127 datagrams sent back to back, so a receiver whose event loop was busy for a few
  milliseconds lost the burst's tail (`av_datagram_shed_sink`) and, with no repair in v45, the
  whole keyframe. Edge now runs the channel at 1024 (`DATA_CHANNEL_CAPACITY`), 768 slots before a
  datagram is shed. Env `CIRIS_EDGE_RETICULUM_DATA_CHANNEL_CAPACITY` overrides it, clamped like the
  control channel's; the value is logged at start. Witness
  `a_keyframe_reaches_a_loaded_receiver_whole` (the receiver's loop slowed to 2 ms per datagram):
  at 128 it sheds 32 and loses the keyframe, at 1024 nothing is shed. A receiver slower than that
  for longer still sheds; publisher pacing and resend are 45.1.
- **leviculum v0.34.0+ciris.3:** `LinkHandle::try_send_seq` (and `NodeCore::send_on_link_seq`)
  returns the Channel sequence a message went out under, and the new `LinkSeqStats` (via
  `ReticulumNode::link_seq_stats`: `last_sent_sequence`, `oldest_unacked_sequence`,
  `delivered_through(seq)`) proves that message and everything before it were delivered; edge uses
  it for the leave / replace / end_stream bindings. `LinkStats` is unchanged, there is no wire
  change, and the `send_on_link` error mapping is unchanged.
- **BREAKING: the Python persist requirement is exact, `ciris-persist==61.2.2`.** Every raw-layout
  capsule is named for the persist build that laid it out (`ciris_persist::<capsule>@61.2.2`,
  CIRISPersist#1242), and edge asks for the name its own build compiled
  (`capsule_names::checked_pointer`), so any other wheel is refused at `init_edge_runtime` with a
  `TypeError` led by `capsule_version_skew`. A server pins the same version.
- **BREAKING: hybrid-required is the only verifier policy (CIRISEdge#957, CIRISPersist#1233, CC
  5.3.2.4.3.1).** `init_edge_runtime(hybrid_policy=...)` accepts `"strict"` only; anything else
  raises `ValueError("verify_policy_violation: ...")`. `EdgeBuilder::build` and
  `ReticulumTransport::new` refuse a non-`Strict` policy. New `VerifyError::PolicyViolation`, metric
  class `verify_policy_violation`.
- **BREAKING: `membership::WidenOutcome` gains `NeedsCosign`.** A widening one voice short of the
  room's protocol (persist's `roster_consensus_insufficient`) is
  `Ok(WidenOutcome::NeedsCosign { scope, group_key_id, member_key_id, role, proposal_id })`, no
  longer an `Err`. An exhaustive match adds the arm. The have/need counts wait on persist
  (CIRISPersist#1250).
- **`Edge::arm_room_groups` (CIRISEdge#970).** An Edge built with no room groups (every
  `init_edge_runtime` host) takes them once on the running Edge; a second arm, or an arm on an Edge
  the builder gave groups, is refused with `EdgeError::Config`. Calls on agent-hosted nodes were
  refused `Plumbing("join_call needs the room groups ...")` before.
- **A late joiner is offered its groups' history (CIRISEdge#968).** Gauges
  `group_backfill_rows_read_total`, `group_backfill_rows_kept_total`,
  `group_backfill_completed_total`; one page a round per peer under the `page` lever.
- **The outbound queue rides `outbound_queue_ops_capsule` (CIRISEdge#960),** and every handle copied
  out of a capsule holds that capsule for as long as it is used.
- **`set_av_datagrams_enabled(bool)` (leviculum#102):** node-wide, default on; gauge
  `av_datagrams_enabled`.
- **A host that writes to the store behind edge must follow the write with a kick
  (`round_now`/`round_now_all`) or `note_local_write(s)`, or its rows reach peers up to 5 s later;
  use `note_local_write(s)` where decision-row events matter (CIRISEdge#971).** Such a write is
  listed on the key planes only once the serve-cursor feed's last probe is `FEED_PROBE_SPACING`
  (5 s) old; before v45 it was on the next listing. For a withdrawal or a revocation that is up to
  5 s more before a peer is offered it. 5 s is the worst case, a TTL revalidation included. A kick
  or `note_local_write(s)` marks the feed dirty (`invalidate_send_set_memos`), so the next listing
  carries the row as before.

- **The receive diff no longer drains persist's content-hash index per Summary (CIRISEdge#971).**
  The Attestation index (six session planes: Attestation, KeyGrant, Key, Revocation,
  IdentityOccurrence, IdentityOccurrenceRevocation) and the TransportDestination index are kept as
  in-memory sets equal to `signed_wire_index`: seeded by one boot drain, fed by a write-through on
  every admitted apply and by persist's serve cursors (`list_attestations_since`, shared with the
  CIRISEdge#930 key-plane memos, and `list_signed_transport_destinations_since`), and reconciled to
  a full drain every 60 s. Before the boot drain completes, while a cursor probe fails, or after an
  audit finds more drift than max(16, size/1000), a plane answers from the drain as before.
  `ReplicationDirectory::holdings_want` and `StateProvider::local_want` are new defaulted trait
  methods; an implementor that does not override them gets the old diff over `list_holdings`.
  - **Lever:** `BridgeConfig::holdings_index` (default `true`), env `CIRIS_EDGE_HOLDINGS_INDEX=0`
    (or `off`, `false`) to turn it off. Audit cadence `BridgeConfig::holdings_audit_every`, env
    `CIRIS_EDGE_HOLDINGS_AUDIT_SECS`.
  - **Gauges:** `holdings_index.<plane>.{answers_set, answers_drain, fallback_unbooted,
    fallback_suspect, boots, audits, drain_failures, drain_ms, drift_missing, drift_extra,
    suspect_audits, write_through, feed_inserts, duplicate_unheld, feed_probes, feed_coalesced,
    feed_failures}` and `holdings_index_gauge.<plane>.{size, status, source, last_drain_ms}` plus
    `holdings_index_gauge.enabled`, with `<plane>` one of `attestation`, `transport_destination`.
  - **Key-plane ledger:** `key_plane_sweep.key_plane_probe_reads` now counts the shared cursor
    probe, which a holdings ask also runs, and the memos no longer each keep a cursor.
  - **An idle round reads nothing.** Sequential asks of a cursor are spaced: a clean feed probed
    less than 5 s ago (`BridgeConfig::feed_probe_spacing`, `Duration::ZERO` restores a probe per
    ask) is not probed again unless a door edge sees marked it dirty: an admitted apply, a host
    kick, `note_local_write(s)` or a released signer. A host write that reaches none of those is
    seen within the spacing (a `Duplicate`, or a key-plane offer one round late). Counted under
    `key_plane_sweep.{key_plane_probes_spaced, key_plane_feed_dirty_marks}`. This changes the
    CIRISEdge#930 guarantee: a store write that bypasses every edge door is in the next listing
    only once the spacing has passed.
  - **The index warms in the background.** `ReplicationRuntime::start` spawns the warm-up: it
    places both serve cursors, walks each plane's served log from its head on its own cursor
    (on the canonical about 86 Attestation pages and 37 route pages of 500 rows), then runs the
    boot drain. Until a plane is Ready its asks take the pre-v45 drain; no round waits on the
    walk. New: `holdings_index.<plane>.{warm_rows, warm_failures}`,
    `holdings_index_gauge.<plane>.ready_after_ms`, `sweep_permits.holdings_warm`.
- **Where the seat's sweep permits and send-set reads go (CIRISEdge#971).** New family
  `sweep_permits.<site>` (`holdings_index`, `holdings_rows`, `plane_page`, `accord_evidence`,
  `subject_pull`, `announced_testimony`, `key_plane_subject`, `feed_attestation`, `feed_route`,
  `send_set`, `advertise_page`, `advertise_required`, `other`) splits
  `sweep_permit_wait_seconds.count` by the call site that took the permit. `advertise` gains
  `advertise_send_set_dropped_live` (a door dropped a consent memo still inside its 10 s TTL) and
  `advertise_send_set_expired` (a round found it past the TTL). `key_plane_sweep` gains the memo
  rebuild causes `key_plane_rebuilds_first`, `key_plane_rebuilds_ttl`, `key_plane_forgotten`,
  plus `key_plane_inbox_overflows` and `key_plane_plane_dirt`.
- **A route older than the one held is fetched once per terminal window, not every round
  (CIRISEdge#971).** The stale arm of the route apply still reports `Duplicate`, and now also marks
  the bytes in a memory of their own (4,096 marks, front-drop, terminal schedule 30 min doubling to
  6 h), which `remember_outcome` does not clear. The round's `want` drops a marked hash; a newer
  route is a new hash and is wanted as before. On the canonical, 10,710 of 24,949 routes served in
  one process lifetime were these.
  Counted on their own, not in `retry_suppressions`: `holdings_index.stale_route.{marked,
  suppressed, evicted, cleared}` and the gauge `holdings_index_gauge.stale_route.size`. Every mark
  is dropped when an audit finds a route hash gone from the index (`cleared`); no persist door
  removes a route's index entry today, so this is a backstop.
- **Behaviour change: a row refused by several gates is booked under the first one
  (CIRISEdge#971).** The Attestation advertise now asks the audience gate's reach half (from
  memory) before the gates that read the store: author quarantine, the accord relay, the serve
  capability and the producer's recipient capability. The offered set is unchanged (a row the
  reach refuses was refused at the audience gate anyway). What moves: a row both a reach and an
  earlier gate refuse is booked `recipient_not_in_send_set` where it used to be booked
  `quarantined_author`, `serve_capability_missing`, `serve_capability_not_rooted` or a relay
  reason, and the quarantine WARN is no longer emitted for rows the reach refuses. All of these sit
  in one Policy class for CIRISServer's operator surface. For a first-contact peer the advertise
  now reads no consent grant and no quarantine marker for refused rows, and the peer's owner
  (`owner_of`) is read once per round instead of once per consent-grant row.
- **A first-contact peer's own rows are read only in the shapes its reach can carry
  (CIRISEdge#971).** The required read used to take a page of every row the peer authored; for a
  first-contact peer it now takes only its consent grants, group-plane rows and membership ceremony
  rows, the only peer-authored shapes that reach admits. The offer is unchanged; the refused rows
  are no longer read.
- **Every edge store read names its caller (CIRISEdge#971, CIRISPersist#1235).** 26 call sites run
  under a persist caller scope (`edge.advertise.{required, groups, history, unasked, gate}`,
  `edge.gate.{quarantine, capability, owner_of_peer}`, `edge.fetch.gate`, `edge.pull.serveable`,
  `edge.subject_pull`, `edge.key_plane`, `edge.feed`, `edge.identity_plane`, `edge.holdings`,
  `edge.send_set`, `edge.owner_binding`, `edge.apply`, `edge.transport.attribution`,
  `edge.first_contact`, `edge.membership`, `edge.chat`, `edge.av_call`, `edge.blob.durability`,
  and for the bundle-seat reads #971 adds, `edge.bundle.seats` (the serve nodes' key-record check)
  and `edge.transport.carriable` (the round-start transit-pair read)), so persist's
  `observe::snapshot().callers` splits the read rate by site. The innermost scope wins. A label
  counts only where persist books the door: today persist counts the attestation-row doors and
  not `lookup_public_key`, so `edge.bundle.seats` does not appear in `snapshot().callers` yet
  (asked on CIRISPersist#1249), and whether the transit-pair read behind
  `edge.transport.carriable` passes a counted door is untraced. A read outside every scope books
  as persist's `unattributed`. These are 26 of persist's 32 caller labels; a host that adds more
  than 6 of its own sees the rest under `other`.
- **Naming a shaping class is no longer the shaping opt-in (CIRISEdge#969, CC 5.4.3).**
  `init_edge_runtime(shaping_class="home" | "phone-wifi" | "phone-cellular")` used to shape every
  identity link while seeding the device with no opt-in, so the policy and the device disagreed.
  The class now names the device and the policy is its fleet default: layer links only, unless the
  new kwargs `shaping_opt_in` (`home`, `phone-wifi`) or `shaping_opt_in_cellular`
  (`phone-cellular`) are `True`. `"server"` is unchanged (every identity link). No current PyO3
  host passes these classes; one that relied on the class alone must add `shaping_opt_in=True`.
- **`shaping_set_device_state` keeps an opt-in the call leaves out (CIRISEdge#969).** Its
  `shaping_opt_in` / `shaping_opt_in_cellular` now default to `None` (keep the current choice);
  pass `True` or `False` to change one. A call that moved only the class or the network used to
  clear the person's opt-in. The UniFFI record states both opt-ins explicitly and is unchanged.

- **Behaviour change: the bundle's serve nodes are bootstrap peers by
  default** (CIRISEdge#971, #881; Eric's ruling). From v43.2.0 to v44.1.2
  `ReplicationRuntimeConfig::enable_bundle_bootstrap_peers` was opt-in and no
  host set it, so an unclaimed device that consent named to no seat rounded
  with nobody, and the seat held it Advisory and pairless for good. It is
  replaced by `disable_bundle_bootstrap_peers` (opt-out). Every v45 node that
  takes the default asks each baked serve node its directory holds for the
  required set by subject Pull (bundle-seat mode, below). Once that seat holds
  the node's key and route, the node also keeps an ordinary Revocation round
  with it. A serve node joins only if this node's own
  directory holds its key record. Only persist's Engine boot seed writes those
  records, and it skips them under a test trust root, so tests, harnesses and
  scratch directories add none. A record that lands after start joins at the
  next `set_peers` (latched: zero reads once held). The pyo3
  `start_replication(bundle_bootstrap_peers=…)` kwarg keeps its name and now
  defaults to `True`. A host opts out with `disable_bundle_bootstrap_peers:
  true`. A node that opens no replication round to anyone says so at start,
  naming each skipped serve node and why (WARN, `tracked: CIRISEdge#971`).
- **Bundle-seat mode: the required set by subject Pull, never a whole-plane
  diff** (CIRISEdge#971, CC 5.2). Toward a bundle seat the host does not name
  as a consent peer, a device runs no Summary round on Key,
  IdentityOccurrence, TransportDestination or IdentityOccurrenceRevocation.
  Instead it asks by subject Pull, at most every 30 s:
  - At first contact, at once, then every 15 to 45 s (30 s, jittered per
    device), up to six times, until the seat holds its key and route: about
    itself (offering only the rows of its own the seat's answer lacks) and
    about the seat. If six tries pass without that, the timer below takes
    over, counted as `first_contact_gave_up`, with one WARN per process.
  - On a timer drawn per device from 5 to 15 min (`BUNDLE_PULL_INTERVAL`
    10 min, jittered): the same, plus about its owner once claimed, on Key,
    IdentityOccurrence and IdentityOccurrenceRevocation. The owner Pull is
    the only lookup the seat charges.
  - On a host kick (`round_now`, `round_now_all`): about itself and the
    seat.
  - On a local write of its own on one of those four planes: about itself,
    on that plane only.

  The seat never builds its whole offer for the device (about 2,690
  announced keys on canonical-1; about 0.7 GB/day per phone on Key alone as
  a 30 s diff). The IdentityOccurrenceRevocation legs and the Revocation
  round wait until the seat holds the device's key and route: before that,
  the seat drops frames of those kinds from a sender it cannot attribute.
  Key-level Revocation then keeps an ordinary round, a small
  `Projection::Global` offer. A v44 seat serves all of it: the self and seat
  subjects are uncharged, and the device's own rows ride an unsolicited
  Deliver (a v44 seat admits one on IdentityOccurrenceRevocation with a
  WARN). An owned node's route is not asked of a seat (CC
  CLM-route-handed-by-owner, CIRISEdge#972). The Pull coordinators are never
  scheduled, so `set_peers` does not remove them.
- **Behaviour change for a host that opted in on v43.2.0 to v44.1.2**
  (`enable_bundle_bootstrap_peers: true`). Such a host got five-plane
  Summary rounds every 30 s toward each bundle seat. It now gets the subject
  Pulls above and one Revocation round, which starts only after the seat holds
  its key and route. A host that counted those rounds' outcomes per plane
  now sees one plane per seat.
  `round_now` toward a bundle seat it does not name also runs that seat's
  self and seat Pulls.
- **No automated path names a third party to a seat the node has no consent
  relationship with** (CIRISEdge#971, CC 5.4.6). Signer recovery toward a
  bundle seat the host does not name asks only for a signer of a row that
  seat delivered, or for the seat's own key. A key a person is waiting on
  (#904) and an unrouted repair name stay queued for a consent peer. The
  rule is read at the moment of asking, so it follows the host's peer set
  (`names_only_required_subjects`).
- **Behaviour change: a node with no owner-binding here that is another
  identity's occurrence is no longer listed to strangers** (CIRISEdge#971,
  CC 5.4.6 "never listed"). Until now the #682 reach gate read "no owner
  held" as "its own trust subject" and served the node's
  `IdentityOccurrence` and `TransportDestination` rows to every peer. That
  also covered a person's device whose owner-binding was released, had
  lapsed, or had never reached the holder. Now:
  - No other identity holds the key as its occurrence (a canonical, a bare
    server): every peer, as before.
  - The key is not node-type (a split-home agent key, a user key): every
    peer, as before.
  - A node held as the occurrence of an identity `X`: only the node itself,
    `X`, `nodes_owned_by(X)` and `X`'s active occurrences. Anyone else is
    booked the new withhold token `identity_row_occurrence_unowned`. A read
    error fails closed to the node itself (`identity_row_announce_unresolved`).

  The rule holds on the advertise, the direct-fetch twin and the subject
  Pull. `Key` rows are not gated. At canonical-1 (2026-11-10) 384 node keys
  match, all `ciris-node-bootstrap-*` under test-alias owners; no real home
  is among them. Cost: one occurrence read per unowned subject per 30 s
  memo, and one key-record read when the subject is another identity's
  occurrence.

  Two departures from the letter of CC 5.4.6, recorded in the code
  (`bridge.rs::unowned_reach`): the active-occurrence clause (the text names
  a live owner-binding; an occurrence the identity signed is served so a
  device whose binding has not arrived still reaches its own person), and
  agent-type keys stay open (CIRISEdge#897: closing them cuts the content
  keys a roster wraps per occurrence).
- **The public `InboundRouter` re-asks a peer whose reply it dropped
  unattributed** (CIRISEdge#971, #968). `InboundRouter::try_route` now makes
  the same `note_unattributed_drop` / `note_attributed` pair as the Edge's
  own router, so a host that routes frames itself gets the round again as
  soon as the peer attributes. The first round still runs to its 15 s
  timeout (CIRISEdge#977).
- **Replication sends to a peer no rule can reach are refused before any path
  seek** (CIRISEdge#971). With no live link, no path and no authenticated
  transit pair, CC 5.3.3.5 E1 forbids the dial, so the 3 s seek and its path
  request broadcast could only end "never dialled". The send is refused at
  once, and the round toward that peer is not started, before its advertise
  sweep. Both are booked `no_route` as before; only the duration drops. One
  count differs, on a peer's FIRST rounds only: the first refusal is now
  instant, so it puts the peer into its shared no-route backoff (#794) before
  every plane's first tick has run. A plane whose first tick lands after it
  is skipped and books no outcome, as every later tick toward an unroutable
  peer already was. Steady-state counts are unchanged.
- **New gauges.** `replication_reach{carried_on_inbound_link, dialled,
  skipped_undialable, round_skipped_undialable, path_seek_found,
  path_seek_not_found, path_request_sent}`,
  `initiator_peers{host, bundle, homed}`, and
  `bundle_pull{cycle_first_contact, cycle_timer, cycle_kick, cycle_write,
  first_contact_gave_up,
  pull_self, pull_seat, pull_owner, held_back, answer_self, answer_seat,
  answer_owner, answer_other, answer_throttled}`. The answer counters cover
  no-consent seats only. A non-zero `answer_other` means the host itself is
  looking people up at a seat (`pull_subject_testimony`); bundle-seat mode
  never does.

## 44.1.2 — 2026-11-09

**`FountainHoldingClaim` is no longer a wire kind** (CIRISEdge#959, CC wire vocabulary v1.0.3, rc17
a08db38). Holding on the chunk plane is a sealed-chunk custody fact carried as rows and
acknowledgements (CC 5.3.3.2.4, CC 6.1.5.1). Nothing in production emitted the kind: no edge host
installs the swarm runtime, and server's shipped wheel never did.
- **Hash:** `WIRE_VOCABULARY_HASH` = `e0ffb58b0f15938c186f6a4eaa0fbf7393a8a10b9d18378e56b658c25f85a2b6`.
- **Rejected at decode:** `MessageType::FountainHoldingClaim` is `#[serde(skip_deserializing)]`, so
  an envelope naming it fails the typed decode (verify step 2) as an unknown kind, before replay,
  signature or dispatch. That is the vocabulary's "a decoder MUST reject it".
- **Dropped by name:** the refusal is `VerifyError::SchemaInvalid` led by the token
  `retired_wire_kind` (`verify::RETIRED_WIRE_KIND_REASON`), a throttled warn
  `edge.verify.retired_wire_kind_dropped`, and the counter `verify::retired_wire_kind_drops()`. It
  still counts under `verify_failures_total{schema_invalid}`. `messages::RETIRED_WIRE_KINDS` and
  `messages::retired_wire_kind` name it.
- **No fold:** the dispatch arm that fed verified claims into the converged view and an installed
  swarm runtime (CIRISEdge#184/#545/#763) is gone. `Edge::swarm_convergence` and
  `converged_claim_view` stay; an armed view now reads converged-to-nothing.
- **Rust types stay on 44.x:** the variant still serializes, and `FountainHoldingClaim`,
  `HOLDING_CLAIM_DOMAIN`, `FountainSwarmRuntime` and the `codec-fountain` feature are unchanged, so
  server's in-process benchmark builds as before. They are removed on the next line that may break,
  once server 0.5.246 is off them.
- **Tests:** `tests/retired_wire_kind_959.rs` drives a hybrid-signed claim from a directoried peer
  through the receive path (`a_received_fountain_holding_claim_is_dropped_by_name_959`, and its twin
  with a runtime installed). Restoring the fold fails both. `swarm_converger_e2e`'s discriminator
  test now witnesses the rejection; its envelope round trip and
  `https_round_trip_fountain_holding_claim` are retired, since they witnessed only the retired kind.
- **Evidence:** a supporting `CLM-policy-versioning` (CC 2.6.4) row, `src/verify.rs#VerifyPipeline::verify`.

**The Python persist requirement is `ciris-persist>=61.0.5,<61.1`** (was `<62`). Edge 44.1.x is built
against persist 61.0.5, and some capsules (`BackendDispatch`, `TrustScoring`, the local signer) read
persist's Rust layout directly with no ABI check. Persist 61.1.0 adds trait methods, so a pip pairing
with it could misdispatch. The Rust pin is unchanged.

## 44.1.1 — 2026-11-09

**The shaped frame is 1,400 bytes** (CIRISEdge#963, CC 5.4.3 rc17 a3dd97a). Every shaped link's
frame is 1,400 B before the E1 seal, header included, or the channel payload MDU where that is
smaller (`SHAPED_FRAME_BYTES`, `shaped_frame`). It is one constant: not per class, not negotiated.
A 44.x peer offering 16,272 agrees at 1,400 because `agree` takes the smaller. The byte rate is
unchanged, so λ rises about 11×. The mean frame gap is 0.2 s at `server`, 0.5 s at `home`, 1.0 s
at `phone-wifi` and 4 s at `phone-cellular`, against 2.3 / 5.8 / 11.6 / 47 s before.
- **Contact time:** first contact relayed through a canonical (seven exchanges, server class)
  moves from p50 65.6 s to 5.5 s.
- **ρ:** the real share holds better. At equal load it falls from 0.20 to 0.11, and the worst
  budget window goes from 0.54–0.67 to 0.50–0.53.
- **Stated costs:** these now include the transport's per-packet header and proof. That is about
  15% at this frame, so `server` is 20.9 GB a month per link each way.
- **Row wait:** sized in bytes. A 64 KiB row may take up to the p99 of its 48 frames, so it now
  converges on `phone-cellular`.
- **Queue cap:** one window's real budget in bytes.
- **Round waits:** cover a reply's frames, and are never shorter than 44.1.0's.
- **Onion packets:** a packet crosses as 12 fragments and arrives intact
  (`an_onion_packet_crosses_a_1400_byte_shaped_link_in_fragments_and_arrives_intact`).

**Contact rows leave first** (CIRISEdge#962). A shaped link's queue has two lanes, and the next
real frame takes contact first.
- **Contact:** key and identity rows, routes, revocations, consent grants, owner bindings, and
  every withdrawal or recant.
- **Sync:** everything else.
- **No starvation:** while both lanes hold rows, at least one real frame in four carries sync
  (`CONTACT_RUN_MAX`).
- **Wire:** unchanged.

**A code's PQC commitment binds the key record a dial fetches** (CIRISEdge#964, CC 5.3.3.5
item 6). `contact::resolve_contact_with_commitment` and `contact::discover_with_commitment`
take an optional commitment: 64 lowercase hex, sha256 of the raw ML-DSA-65 key (CC 2.6.8). A v3
code's own commitment is held as well, and the latest well-formed commitment for a key wins.
- **Mismatch:** a route-fetched or held key record whose ML-DSA-65 key misses the commitment is
  refused by name (`link_seal_refused_route_answer_pqc_commitment`,
  `self_signed_row_pqc_commitment_mismatch`). The check is CIRISVerify's
  `fedcode::verify_pulled_ml_dsa_65_pubkey`.
- **No commitment:** behaviour is unchanged. The fail-closed half is the v62 handshake's.

**A direct-link proposal that arrives before its room is held for it.** On every OS, a peer that
proposed a direct link a moment before the other side's call installed its group was refused by
policy. It then waited out leviculum's 60 s proposal cooldown with no direct leg. The request from
a known room peer is now held for up to 4 s while the call comes up (`direct_link_request_held`).

RUSTSEC-2026-0459 (CVE-2026-119375; bundled SQLite before 3.54.0, a crafted `-wal` beside a database
file can return uninitialized page-cache memory) is ignored in `deny.toml` with its justification.
It is local only, and edge opens only the node's own store. The fix, `rusqlite` 0.41, is pinned
through persist, verify and refinery (tracked: CIRISEdge#966).

Test instruments on macOS:
- the establish-budget witness uses a spent budget, not a 1 ms race;
- the suspend suite reads the kernel's TCP table there and fails loudly when it cannot (it had
  read `/proc`, which macOS lacks);
- a fresh A/V leg's first frames wait out backpressure.

## 44.1.0 — 2026-11-08

The onion relay's replay set is a bounded hold (CIRISEdge#955, CC 5.3.3.5 E1 rule 9). It holds at
most `REPLAY_BOUND` = 62,134 tags a period: the `seat` rate on the node cap's eight shaped links,
264,000 B/s, over the 3,600 s period, divided by the 15,296-byte packet. With the last period's tags
that is under 8.3 MiB. Past the bound a new packet is refused as `onion_replay_set_full`, counted
like the other onion refusals; no held tag is evicted, and a replay of a held tag is still
`onion_replay`. The bound is fixed, not a lever. A source witness pins that an onion frame reaches
`accept_inbound` only on a link that keyed behind `ReceiverOrder::admit`, and `accept_inbound`'s
`link_shaped` is documented as the transport's own shaping state.

A node that turned on the Anonymous Tier no longer offers relay (CC 5.4.6 rc17,
`CLM-referred-peer-is-proxy`): `relay_offering` is false while `OnionPolicy::enabled` holds, so it
reports no free shaped slots and is never referred as a proxy. It still relays onion packets.

The process loads one tokio and one sqlite: on a PyO3 host, edge's calls run inside a runtime edge
owns, so edge's copy of persist code never reaches a runtime persist's .so built (a linux + postgres
SIGSEGV), and a source-built edge on Linux binds persist's bundled sqlite (CIRISEdge#50).

The weekly bench mesh's A/V legs ride direct links, as production's do: the harness configures direct
links with the relay as facilitator, cuts the stream to the leg's budget, paces it, and dials a late
joiner beside the stream. No leg's assertion changed.

The threat model and README are regenerated for the 44.x line (CIRISEdge#956).

A call in a room whose MLS leaves are persons is joined through their nodes. The server mints room
keys as the owner, so no node was a leaf and `join_call` refused every node as `NotARoomMember`. A
call's members are now the room's leaves with each person replaced by the nodes it owns, by
persist's owner binding (`nodes_owned_by`/`owner_of`, `CallDeps::owners`); the join, inbound links,
stream key bindings, ALM and the roll all read that set. A node whose owner is not a leaf, or that
acts for an attendee it is not bound to, is refused; removing a person ends their nodes' part at the
next epoch. Rooms whose leaves are nodes work as before.

A call's addresses no longer equal its room's. They were derived from the room's own destination
secret for the same members at the same epoch, so a node that had installed the room's addresses
refused the call as `address collision … reused exporter_secret?`. A call now derives them from
`call_destination_secret` (HKDF over the room's destination secret with `ciris-edge:call-destination:v1`
and the call's group id). Every member of a call must run this release: a call address changed.


What moves to a peer (CC 5.2): a row moves when it is requested, or required, and appropriate, never
because it is federation-tier. Two serve seats keep the commons walk; every other peer starts with
what is required, and of the walk is offered only what is required or appropriate and live. The rest
waits on the peer's pull. `SERVE_ADVERTISE_POLICY_HASH` is 14aedf25…; `advertise_awaits_request` is
new.

Adopts leviculum 0.34.0+ciris.1. The Resource window is `ByMedium`, radio included. Direct-link
`Glare`, `InterfaceLost`, `HeldTooLong` and `PeerFellBack` have retries and labels, and a frame over
the Channel limit is named, not a dead link. The load tier leaves forwarding alone and the host gets
leased shed levers. Every node can shape on a direct link, a shaped link is one direct hop, eight
shaped links do not stop new connections, and a failed bulk dial refuses by name.

A peer that is neither a seat nor its owner's no longer walks the plane: it reads new rows from the
tip, and history at one full page a minute. This node's own invitations and their answers are required
reads. `chat::pair_proposal_for` reads the room's index; `membership::pending_proposal_in` is new.
A third party's invitation relayed here, of any age, is in the invitee's first offer: the required
read takes the `membership:proposal:v1` rows naming each of the peer's principals by persist's
subject read (`list_attestations_naming_by_dimension`, persist 61.0.5 #1225, pinned by rev
3a9456bf until the tag), newest first from the head each round, at most 256 rows a round, and every
row still crosses the serve gate. Before, it waited on the history page, up to 52 minutes on 52k rows.

**Server must:** mirror the policy hash; take the `no_route` outcome and `RoundEvent::NoRoute`; set
`ReplicationRuntimeConfig::recognised_seats` from `Edge::recognised_seats()` on a Rust host; build its
shaping policy with `ShapingPolicy::for_device`; pull the leased levers (`pull_shed_lever`).

Every step of a late subject Pull gets the late window, so a Deliver behind a late Summary is kept.
The retired-plane line logs at debug at the hot-add door. Test fixes and the 44.0.0 notes date.
`anti-entropy round ended` carries `outcome` and `error`; a failing round says why at INFO, once per
(peer, kind) in five minutes.
`replication_round_outcomes_total` gains `no_route`. A new peer's first Attestation round waits for
the peer to confirm the bootstrap planes, at most five seconds, so a contact no longer loses a round
timeout to attribution.
A round lost after listing puts the watermark back, at most three times running, so its rows are in
the next round and not the re-sweep.
On a PyO3 host a blob serve no longer holds the inbound loop: replication is routed in place, other
frames run on their own task, and two chunk serves run at once.

## 44.0.0 — 2026-11-06

Long-term support line. Pins persist 61.0.4, verify 22.0.0, leviculum 0.33.0+ciris.1. Coordinated
cut: a v43.x peer cannot interoperate.

- **Changed:** a group's record and roster are rows; every call runs the ALM controller; A/V chunks
  name their publisher; direct links propose by default; shaping is on for the `server` class;
  sharing traces is its own consent, per recipient.
- **Added:** suspend and resume; the load ladder; cosigned room roster changes and decision rows; the
  seat class, the eight-link bound and referrals; a typed shaping status and shed levers; the
  telemetry catalogue; the Anonymous Tier, dormant.
- **Fixed:** decapsulation and a responder's first frames left the event path (#947); replies have
  their own lane (#943); ALM meter and depth-0 claims (#945 items 1-3); stall guard (#926); key-plane
  memo (#930); late joiners ask for a path; a refused dial is jittered; standing survives a restart;
  a publisher keeps one stream under any measured ceiling, a ceiling goes stale, and the periodic
  binding re-announce no longer reads as congestion (#945); no Resource starts on a link mid-upgrade
  (`direct_link_upgrade_guarded`, `direct_link_failed_held`); the reaper leaves a punched link under a
  live call; a peer with no dial candidate backs off and replication frames are no longer queued;
  `replication_envelopes_served_total` counts at the send; persisted standing is one bounded,
  change-driven pass (`persisted_standing`).
- **Breaking:** `SERVE_ADVERTISE_POLICY_HASH` is `83099f47…`; `ApplyOutcome::Refused` gains `class`;
  `ReticulumTransportConfig`, `CallDeps` and `EdgeDeviceState` gain required fields; `Transport`
  gains `attach_load_ladder`, with a default; `TransportError` gains `NoDialCandidate`;
  `RootingDirectory::live_reticulum_bindings`, candidate-only, is four methods.
- **Unmet:** #945 item 4, E4, E5, #939, #940, #935, leviculum#97, #98, persist #1198, #1201, #1202;
  a relay with no floor can wait 30-240 s after a real shed; A/V is unproven across real NATs; the
  onion tier is not live.
