# FSD — Calls beyond one room: rooms nested in rooms, a quantitative model

**Revision of 2027-01-02, for edge `next/48`.**

**Status:** a model, not a measurement, and not a design that is ruled. Every table below is the
output of `tools/models/call_cells.py` (`python3 -I tools/models/call_cells.py`; standard library,
no random draws, no network, no cargo), pasted verbatim. Two runs print the same bytes. The script
copies each constant from the code or from the Constitution with its source beside it, marks what
it assumes as ASSUMED, replays the Constitution's own model's numbers, and refuses to print if a
check of its own fails.

**The question.** A call is to hold 100,000 people: each shown as a dot, and any subset a viewer
chooses shown in full. Which structure keeps every cost one device pays independent of the number
of people, when the only thing all devices share is what the kernel gives them identically?

**Sources, in order of authority:** CIRISConstitution `v1.0-rc25`: CC 5.3.3.3 (the presence frame),
CC 5.3.3.5 (the binding), CC 5.3.3.9 (layered multipath, the presence floor, "a receiver subscribes
the senders it chooses"), CC 6.1.6 (the relay tree as a function of signed inputs), and its model
`formal/alm`. CIRISKernel `kernel/KERNEL.md` sections 1, 7 and 8. In this repository
`src/call/wire.rs`, `src/call/parts.rs`, `src/call/core.rs`, `src/call/auth.rs`,
`src/call/recv.rs`, `src/call/tree/`, `src/mesh/wire/mls.rs`, `src/rooms/mls/`. The measured picture
rate is from CIRISEdge#1322.

**Given, derived, assumed.** *Given*: a constant in the code or in the Constitution. *Derived*:
computed by the script from given figures. *ASSUMED*: how long a member stays (30 minutes), the
share of members who are fast, what a fast member can send, the cost of one signature check, how
fast a second batcher takes over, and how often a level renews its picture. No table depends on an
assumed figure without saying so under it.

## 1. What the existing models say, and where they stop

| Model | Largest room it runs | What it counts | What it leaves out |
|---|---|---|---|
| Constitution, `formal/alm` | a worked tree of 8; the headline is one division | 32 bytes a second for a sender's presence; 19,531 senders on 5 Mbit/s | the presence frame as the text now has it (176 bytes), the chunk around it, keys, joins, control |
| CEWP, `cewp-sim/src/alm.rs` | replays the above | the same constants | the same; and it falls back to the lowest layer when the room is over budget, and calls that a fit |
| CEWP, `cewp-sim/src/media.rs` | 24 | bytes on the wire for each chunk, loss in bursts | presence; more than one level of relays |
| Edge, `src/call/tree/closed_loop_sim.rs` | 1,000 listeners of one stream | the real controller: admission, moves, loss, people leaving | more than one stream a viewer; presence; keys; joins |

None was run above 5,000 people and none counts what a viewer takes in from many senders at once.
Counted on the wire, a presence frame is 464 bytes and not 176, so a 5 Mbit/s line takes 6,734
senders at the slowest allowed rate, not 19,531 (T1).

## 2. One room does not reach it

With the limits of the code lifted and nothing else changed, one member of a room of 100,000
(T2, T8):

- is sent 283 Mbit/s of bindings and 147 Mbit/s of offers, for streams it may never take;
- holds a key tree of 765 MB, which is also what one joiner must be sent; stored, the tree passes
  the size that is restored after a restart near 2,400 people;
- processes every join and leave of the room, and every sender's binding again at every new key:
  1.4 Gbit/s when people stay half an hour.

Taking only the senders one chooses (CC 5.3.3.9 as written) cures the media and the bindings. The
keys, the joins and the member list stay as large as the room, and everybody's presence as their
own signed stream is 74 Mbit/s and 20,000 signature checks a second.

## 3. The structure that does: a cell is a call, and a cell of cells is a cell

**A cell** is a call as it is built today: at most 16 members, each in contact with each, one key
group, one relay tree for each stream. Seen from outside, a cell behaves as one member:

- it sends **one batched picture** of its members, made by a fast member of the cell;
- a stream from outside is taken in once and shared inside;
- a member's own stream is asked for at the cell, and the cell's fast members pass it on, so a
  phone sends each stream once.

Cells group in fours (two by two) or nines (three by three), and the groups group again, up to one
picture of the whole room. A batch of 4 or 9 has the shape of one picture, so every level tiles
as whole pictures. Eight or six do not.

**Who tiles.** Composing a batched picture is the Server's or the app's work, and they may cut and
arrange as they like. Edge groups in fours or nines so that they need not: what is batched arrives
as whole tiles. A cell keeps its place in every picture above it, so people who come and go inside
a cell change that cell's tile and nothing else.

**Which cell a member is in is a function of the member list alone.** A member's place is the
leading digits of a hash of its id. A cell is the longest run of leading digits under which at
most 16 members sit. Whatever the order in which people came, every holder of the same list
computes the same cells (the script checks this), and nobody negotiates a place.

**Who batches is a rank, not an election.** The duty for a part goes to the fast member who ranks
first under a hash of the part and the member. A member takes a duty when it sees no picture of
its part, after a wait in the order of its rank, as the call's Commit turn works today. Two
batchers of one part both send and a viewer takes either, so a disagreement costs a duplicate and
never a gap.

**What the kernel provides, and what stays with Edge.** The kernel gives every holder of the same
rows the same member list, in any order of arrival (KERNEL.md sections 1 and 7). Link and load
decisions are not a function of rows and stay outside it (section 8). So the cut and the ranks
rest on the list; which link, which relay, and whether a batcher is alive are decided live, as the
relay tree does today (CC 6.1.6: the function is pinned, the choice of a parent is Edge's).

## 4. What the tables show

For 100,000 people, cut in fours with cells of at most 16:

- **One device's costs stop growing.** It knows its cell and the batchers on its path, holds a key
  tree of 122 KB at most, and re-keys when one of its own cell comes or goes, every 143 s (T8, T10).
- **Everybody as dots is one picture**, or 1,024 batched presence frames. At the top a person has
  about one pixel of a 640 x 360 picture: a dot (T4, T5). Below about 1,000 people each sender's
  own presence stream is cheaper than a batched picture, and cells are not needed for the dots.
- **Six people for a viewer on a narrow line** are 4.3 Mbit/s as six pictures, 622 kbit/s as six
  small layers from their senders, and 438 kbit/s as one batched picture: a tenth, and the only one
  of the three that a 500 kbit/s line takes (T13).
- **The room's whole upload bounds what can be asked**, whatever the tree. With a fifth of the
  members fast and 20 Mbit/s each, a viewer can be sent 3.6 pictures. Six in full and the room are
  7 (T12). Batching the six is what brings the ask under what the room can send.
- **A fifth of the members must be fast.** With a tenth, 1 to 7 people in 100 are batched by nobody
  (T7). With a fifth, every cell with nobody fast is taken in one or two parts up, and a fast
  member holds one duty on average and three at most, if a duty goes first to a fast member who
  holds none. If the batcher of a part also batches the part above, one member holds eight.
- **Cells of 4 or of 9 are too small to have a batcher each**: half the people sit in cells of one
  or two (T3, T6). The batch is four or nine; the cell is sixteen.
- **Fours are deep, nines and sixteens wide**: eight levels with four pictures in at each, five
  with nine, or four with sixteen (T3, T7). It is one tree in each case: a batcher with room takes
  two levels of fours in one step.

## 5. What it costs

- **A batched picture is the batcher's word.** It is signed by the member who made it, not by the
  people in it. A person's own stream, taken in full, is signed by that person as today, so a
  viewer can check any dot by taking the stream behind it.
- **A dot is old.** Each level renews its picture on its own clock: up to 9 s at the top of eight
  levels of fours, 5 s with nines (T9).
- **A stream that everybody watches** needs more than the code's 3 hops beyond 3,615 listeners,
  and loss adds up along the hops: 0.5 % at 0.1 % a hop over five hops, without repair (T11).
- **Places are sparse.** A cut by fours fills a cell of 16 with 6 on average, so under half of the
  places in a picture are used (T3).

## 6. What the model does not cover

- How the key of a batched picture reaches everybody who may see it. The tables count each cell
  as its own key group. A public room's streams are signed and not sealed (CC 5.1, the
  public-broadcast exemption), which needs no key; a private room needs keys handed down the levels.
- How a device learns the cells above its own without holding the whole member list.
- The work of making a batched picture: decoding, composing and encoding are the app's. Edge picks
  no codec (CC 5.3.3.3).
- Loss in bursts, the time a stream takes to start, and the move of a listener between relays:
  `closed_loop_sim.rs` has these for one stream, and a run of it inside one cell stands as it is.
- Whether real groups are spread as a hash spreads them. People who share a room already, a family
  or a community, could form a cell by that, with fewer links across the world. Not modelled.

## 7. What is open, and whose it is

| Whose | What |
|---|---|
| Constitution | What a batched picture is as a stream: what its binding names, what it claims, whether being in the call is consent to be batched. The cut of the member list as a pinned function with vectors, as CC 6.1.6 has for the tree. Keys for a private room larger than one key group. Presence frames made by a batcher. Its model's presence rate, counted on the wire. |
| Kernel and Persist | The member list of one part without the whole list, with the proof that a run of digits holds at most, or more than, the cap. |
| Client | Composing and encoding a batched picture; sending a small and a large picture. |
| Edge | First everything a cell needs inside, which is CIRISEdge#1322: a relay asks for the most it and its listeners need, a listener's ask is obeyed, a stream can be declined, and the eighth person is let in. Then the presence frame (codec `0x05`), which the code refuses today. Then the cut, the duty by rank, streams asked across cells, and more than 3 hops. |

## 8. The two targets of the release: a class of 50, and one phone's stream to 100

Two calls are the gate for the next release:

1. **A class of 50 whose teacher shows all the students at once.**
2. **One slow phone's stream taken by 100 viewers.** The phone sends one copy, to an ordinary
   member's device; everybody else takes the stream from that device and from those behind it.

Both are larger than one cell, and neither needs a batched picture. They need the part of the
structure that comes before batching: who links to whom, and how a stream crosses from a cell to
the next. Tables T14 to T17 are about that.

### 8.1 What stops them today

Read in the code of `next/48` as it was before branch `alm/asks`, each line by the place that does
it. Section 8.4 says what has changed since.

| What | Where | What happens |
|---|---|---|
| A call has 16 attendees | `MAX_ATTENDEES`, `src/call/core.rs` | With 17 a node's own start fails (`call_attendees_full`), and a node in the call drops the list that names the 17th and keeps the old one. The host is told nothing but a counter. |
| The tables are sized for 16 | `MAX_STREAMS` = 16 x 4 (`src/call/auth.rs`), `MAX_ROUTES` 64, `MAX_STREAM_WINDOWS` 128 (`src/call/recv.rs`), 16 bindings waiting for the store | The 65th stream is not bound and its chunks are dropped. |
| Every pair is linked | `sync_media`, `src/mesh/wire/call.rs` | A member asks for a link to each attendee: 49 links each at 50. A call takes 64 links (`MAX_LINKS`), so at 101 the phone is asked by 100 and 36 are refused. |
| A publisher sends to all its links while they choose | `own_exclude_on`, `PROVISIONAL_MS` 10 s, `src/call/tree/room.rs` | A member with a link and no parent yet is sent the whole stream. A slow phone starts by sending as many whole copies as it has links (T15). |
| Nobody is more than 3 deep | `max_depth` 3, `MAX_ANCESTORS` 3 | With one copy from the phone and a few from each viewer, 21 to 61 of 100 are reached (T15). |
| A new key's binding stops at the first hop | `after_binding`, `src/call/core.rs`: passed on only for a stream not known yet | A member with no link to the publisher cannot open the chunks after the next change of the group's key. |
| Every member takes every stream | `subscribed.insert` at each binding, `src/call/core.rs` | Up to 47.11.2 an unsubscribe stopped nothing at the parent and a listener's ask for a small layer was not obeyed. Both are mended on branch `alm/asks` (CIRISEdge#1322). |
| Each stream is offered to every link every second | `OFFER_EVERY_MS`, `src/call/tree/room.rs` | A member that takes and passes on all 50 streams sends 2,450 offers a second (T17). |
| Relaying is the host's to turn on | `JoinSpec.relay` | Nothing in Edge sets it. |

### 8.2 The links, as a function of the cut

A cell is a call as built: inside it every pair is linked. Above one cell, a member also links, at
every level of the cut and for each part beside its own there, to a few members of that part, its
**contacts**: the members whose place in their part is what its own place is in its part. So the
members of a part spread their contacts evenly over the part beside it, and no member is the door
for a whole cell. The member list gives every device the same answer, with nothing said between
them. With 16 people or fewer there is one cell and the links are the ones of today.

The rule is code in `src/call/cut.rs`, and its test pins the links of this model's member lists by
the hashes in T14's last column.

A stream crosses by those links. A viewer that has a link to somebody who has the stream takes it
there. A viewer that has none asks the link that is nearest the publisher, and that member takes
the stream so that it can pass it on.

### 8.3 What the tables say

- **Links (T14).** With 2 contacts a member keeps about 18 links in a class of 50 and 20 in a call
  of 101, where every pair linked needs 49 and 100. Any two members are 2 links apart at 50 and 3 at
  101 and at 256. Up to 10,000 people no member has more links than the 64 the code takes.
- **The phone (T15).** As built the phone sends 64 whole copies while its viewers choose, 46
  Mbit/s; on the cut it would be 20, which a slow phone cannot send either: it has to be the one or
  two that its line carries. With the stream no deeper than 3, as today, 21 to 61 of the 100 viewers
  get it on the cut. With that limit lifted everybody gets it, the deepest 4 or 5 deep. One contact would do;
  the second is there for when a contact leaves.
- **The class (T16).** The teacher's own links bring 18 of the 49 pictures. Each of the other 31
  comes through one student, never two. The student that passes on the most passes on 3 small
  pictures, 311 kbit/s.
- **What a member pays (T17).** As built every member of the class takes in 35.5 Mbit/s and sends
  3.6 Mbit/s of offers. With a viewer taking what it shows, a student takes in 1.0 Mbit/s and the
  teacher 5.1. The offers fall with the links and with what a member takes, to 238 kbit/s for a
  student on the cut. That is still a third of what a slow phone sends, and the teacher's are 1.3
  Mbit/s: an offer has to go where it can be used and no further.
- **Joining.** A new link is sent every binding its other end holds, so a joiner is sent each
  binding once per link: 8.7 MB with every pair linked, 3.2 MB on the cut, for 177 KB of bindings.

### 8.4 What the code needed, and what it has

The list this section gave, with what stands on branch `alm/asks` against each line. "Run" means
the two calls at the call core: 50 and 101 real cores in one process, linked as the cut says
(`call::core::tests::big`). What whole call nodes show is below the table.

| | What was needed | What the code has |
|---|---|---|
| 1 | Attendees, streams and what goes with them bounded by the roster, 256 | Done. A list of more is refused by name before anything moves. |
| 2 | Above one cell a member asks for links to its cell and its contacts | Done (`call::cut`, `planned_links`). |
| 3 | A stream is asked for along the links | Done: `Wants`, control kind `0x0E`. A viewer asks the neighbour nearest the publisher by the cut and, of those equally near, the one it takes the fewest streams from. |
| 4 | A stream may be 5 deep, and an offer names that many ancestors | Done for a call of more than 16. At 100,000 the depth has to follow the size of the call (8.6). |
| 5 | A publisher sends nobody a copy unasked | Done for a call of more than 16. |
| 6 | A binding goes where it is lacked, and a new key's binding is passed on | Done for a call of more than 16: bindings by name, control kinds `0x0F` and `0x10`. |
| 7 | A stream is offered where it can be used | Done for a call of more than 16: to those who take it, those who asked, and four a second in turn to the rest. |
| 8 | The hosts: relaying on, and a viewer asks for what it shows at the size it shows it | The hosts'. Where the devices do not relay, line 9 carries the class. |
| 9 | A viewer that nobody gives a stream is not left without it | Done for a call of more than 16: a stream that the node's viewer shows and nobody has offered for 5 s makes the call ask its node for a link to the publisher, and again every 5 s. Not where the stream is offered by a relay that is full. No new message. |
| 10 | A node commits of its uplink what its line carries | Done for a call of more than 16, below. |

What the run measured, against the tables:

- **The class.** The teacher is handed all 49 pictures. The student that passes on the most passes
  on 3 students' pictures, as T16 says; in the first run, before a viewer spread its asks, one
  student passed on 70 % of what the teacher took in.
- **The phone.** All 100 viewers are handed the stream, the deepest 5 deep (T15: 4 or 5). The phone
  sends the stream to one member.
- **Offers.** The teacher sent 725 a second before line 7 and 85 after it.
- **Bindings.** T17's 3.2 MB for each member as the call starts was measured: 3.3 MB from the
  teacher in 13 s, nearly all of it bindings. By name it is 1.1 MB from the busiest member and some
  180 KB from the average one, and the phone's whole control traffic fell from 154 KB to 25 KB.

**With whole call nodes** (`mesh::wire::call::tests`: each member a node's whole call with its
keys, group, sender and pacer, links keyed by the real handshake and sealed, 50 or 101 of them in
one process):

- **The class holds.** Five pictures a second from everybody; in the five seconds counted the
  teacher's host is handed every picture of all 49 students, every student's host every picture of
  the teacher, whole, and no student's host a picture of another student. 483 links.
- **The class hears.** The teacher's stream carries sound beside its picture, a frame every 20 ms,
  and every student's host is handed at least nine in ten of the 250 frames of the five seconds,
  where the devices relay and where none does. Where a student speaks too and every other student
  takes that student's sound alone, everybody is handed both voices, and no link is asked for
  beyond the plan. That run found that a node handed its own host all it took of a stream: the
  students whose devices pass the speaker's picture on to the teacher were handed it as well, 175
  pictures in five seconds. A host is now handed the layers it asked for (CIRISEdge#1334). The
  lines have no limit in these runs.
- **The class holds where no device relays.** The teacher has 19 links by the cut. No ask finds a
  way, 30 links come up because a call asked for them (line 9), and the count is the same. At the
  call core the last student's first picture reached the teacher 6.0 s after the streams were
  published, against 2.5 s where the devices relay: the five seconds are the wait of line 9.
- **The phone's stream holds.** The phone's line is 300 kbit/s, its pacer reads the line as a
  node's does, and its encoder does as it is told; its camera's best is the least picture a call
  names, 100 kbit/s, of which one copy is 213 kbit/s on the line. Every one of the 100 viewers is
  handed a picture in every second from the first; the last viewer's first picture was sent 1.75 s
  after the start. The phone lets two members in 0.7 s after the start. Its budget comes into force
  at 2.2 s and at that tick it gives one of them up; from the fourth second to the 30th it sends to
  one. The picture is never told smaller and the pacer throws nothing away. 1,045 links.

What the first run of the phone's stream found, and what was built for it (line 10 of the table):

- On a line that carried one copy the phone sent to two members, then to as many as nine, and after
  the first seconds no viewer was handed a whole picture. The node's pacer held the line: it threw
  away 10,212 chunks of pictures in 30 seconds as too old, and a call is not told what its pacer
  throws away. The tree counted every chunk it handed over as sent, so its own meter saw an uplink
  that carried nine copies, and the budget's rate, which knew better, was read by the encoder's
  target and not by the tree.
- In a call of more than one cell the tree now reads it. Nothing is admitted past what the budget
  leaves media while a budget is in force. Where more is promised than that, the members that are
  one too many are given up at that tick (`alm_line_bound` when the line begins to bind, `alm_shed`
  for each). What the line taught stands until it is stale, a minute, where a ceiling the tree's own
  meter taught may be opened again after ten seconds. And nothing widens while the far ends say that a
  queue is on the line or is going onto it (`alm_no_room`).
- A stream's price is counted from its first chunk, in a call of any size. It was counted from the
  second the stream was published in, which priced a stream that began late in its window too low.

What that does not do:

- The line is known once the budget is in force, and that takes the far ends' reports: some two
  seconds. Until then a publisher sends to two, as its start has it. A host that knows what its
  carrier claims could say so and the bound would hold from the start; no host does yet
  (CIRISEdge#1331).
- A second copy is tried about once a minute, when what the line taught is stale.
- A standby is sent the base layer, and of a picture of one layer that is all of it. It is also let
  in on room that nothing has measured. With a camera that makes 78 kbit/s where the call names 100,
  two copies fit the phone's line: it sent to two, let two more in as standbys after two clean
  seconds, the line filled, and it gave three up within the second (the same run with
  `PICTURE=700`; CIRISEdge#1329). Every viewer was handed a picture in every second of that run
  too. Asking a standby for the sound alone was tried and is not merged: it halves what the
  viewers of a large call are sent, and in this run it was worse than today, because a standby
  that carries nothing was still let in at the price of a copy and nothing on the line tested
  that; the measurements are on the issue.
- On a line of 220 kbit/s the call tells the host after 12 s to send voice alone, as 47 does where
  less than 100 kbit/s is left for sound and picture. Of what such a line carries, each datagram's
  framing, seals, signatures and chunk headers leave the picture less than half. That rule is
  unchanged.
- What the pacer throws away is still not told to the call (CIRISEdge#1330).

What a relay that stops did to the phone's stream, and what was built for it (CIRISEdge#1332):

- The phone sends one copy, so every path to its stream runs through one member. Where that member
  stopped as a device does that loses its power, with its links up and nobody told, nobody was
  handed a picture again for as long as the links stayed up (at the tree, for the 60 s that were
  watched). A member left a sender's books when it unsubscribed, when its link closed or when the
  uplink was short, and none of these happened: the phone went on sending its one copy and refused
  everybody else. And a viewer reads a stream of which nothing arrives on any path as one with
  nothing to say, which is right for a muted microphone and was wrong here.
- A sender's leg knows when its far end last reported. One that did report and has said nothing
  for five seconds is told to the call, which gives that member up on every stream (`alm_child_silent`)
  and lets the next one in.
- A viewer that gets nothing asks its source again. A source that lives answers, with the same
  admit or with a no. One that has not answered three seconds later is gone, its link up or not.
- A standby that stopped offering is not asked to take over, and is not kept. Two of 100 viewers
  asked the relay that had stopped to take over, every 3.25 s, to the end of a run.
- A publisher without a primary child lets one in whatever its room says. Where the line taught
  the ceiling, that member now takes the room of a standby that no longer fits. Without it, a
  member that held a standby on the phone and another that joined a tick later were both let in,
  and the phone sent two copies for a second and a half: two seconds after the second in which the
  phone let somebody in again 72 of 100 viewers were handed a picture, where 95 are when one is
  let in. With it 84 are.

With whole call nodes, in eight runs of 45 s that stop the relay at the 6th, 9th, 12th, 15th, 18th,
20th, 24th and 28th second: no viewer is handed a picture for five or six seconds; the phone gives
the relay up about five seconds after it stopped; and every one of the 99 viewers that live is
handed a picture in every second from 9 to 11 s after the stop. After the stop the phone sends to
nobody in one second at most and to two members in one second at most. The run that stops the
relay at the twelfth second is a test beside the release's call.

What that does not do:

- The five or six seconds are the time a sender takes to read silence, and the phone's line carries
  no second copy that could bridge them.
- A far end that has never reported is not read as silent. A node before 47.9.0 never reports, so
  a relay of that age that stops is left by its viewers and still sent to by its publisher until
  its link closes.
- In three of the eight runs one viewer alone is handed the picture for two or three seconds. The
  member the phone let in took the stream as a standby, for it still held a source behind the
  relay that had stopped, and passed it on once it was made the primary, 1.25 to 2 s later.
- The runs stop one member. Two that stop one after the other within the seconds of the hand-over
  were not run.

The phone's stream with sound (CIRISEdge#1333). The runs above carry a picture and no sound. A
sound frame is a chunk of its own. A chunk adds 156 bytes to its media (header 52, two tags of 16,
source time 8, signature 64) and the layers below add 97 to each datagram (link seal 26, link
sequence 4, transport framing 48 and 19): 253 bytes on every chunk.

| sound frame | on the line | 24 kbit/s of sound costs |
|---|---|---|
| 60 bytes every 20 ms, as the hosts send it | 313 bytes, 50 a second | 125 kbit/s |
| 180 bytes every 60 ms | 433 bytes, 16.7 a second | 58 kbit/s |

The least target with a picture in it is 100 kbit/s for sound and picture together. Beside the
sound that leaves 14 pictures a second of 678 bytes, about 161 kbit/s on the line, so the least
stream with a picture is about 286 kbit/s on the line with frames of 20 ms and about 219 with
frames of 60 ms (reckoned). Measured with whole call nodes, one stream that carries both, as a host
publishes a camera with a microphone, and an encoder that leaves the sound out of what it is told
when it sizes a picture:

| sound frame | phone's line | what the phone is told (kbit/s) | picture chunks its pacer throws away as too old |
|---|---|---|---|
| 20 ms | 300 | 100 for 17 s, then the voice alone for 7 s, then 100 | 194, in the first 18 s |
| 20 ms | 350 | 100 for 15 s, then the voice alone for 6 s, then 100 and 200 | 42, in the first 3 s |
| 20 ms | 400 | 100, then 114 and 228 | 17, at the start |
| 20 ms | 450 | 100, then 132 and 265 | none |
| 60 ms | 300 | 100, then 112 and 224 | 16, at the start |
| 60 ms | 350 | 100, then 150 and 300 | none |

The voice alone means the host is to switch its camera off. In the four runs that are never told
it, every viewer is handed a picture in every second from the fourth and at least nine in ten of
each second's sound from the sixth, and the phone sends to one member from the fourth second. The
run with frames of 20 ms on 400 kbit/s is a test beside the release's call.

What that does not do: nothing is changed by it. The ways on are longer sound frames from the
hosts, or several sound frames under one chunk among 48 nodes, and which the release's call takes
is not decided. The class is run with sound on lines without a limit, which says that the sound
arrives and not what it costs. And two streams of one publisher, a camera and a screen, each choose
their own first member, for the wait before a join and the order in which a publisher keeps its
members are drawn for each stream: a slow phone that shares its screen would send to two.

What is left for the two calls: both over the mesh and between devices (being let in takes a real
group, 8.5); the sound of a stream on a slow line; and a standby parent, which sends a viewer of
the small picture a second copy of all it takes, and a publisher's line a copy it may not carry.

### 8.5 What these tables do not cover

- How long it takes to be let in. One change of the group's key lets in everybody who has asked by
  then, and the message that lets a member in carries the whole tree, 382 KB at 50 and 773 KB at
  101. How long the devices take to make and read them is known only from real nodes, and a member
  that is not in after 60 s gives up (`LET_IN_WITHIN`). One cause of that wait is found and cured:
  the vouches of a tree were read one for each pass of a round, and a round has four, so from the
  seventh person on nobody was let in (CIRISEdge#1327). A tree of 50 leaves is now read in the
  round that reads its Welcome, at the wire with a door that reads late; between real nodes it is
  not measured yet.
- The time to the first picture through a relay, and what a contact's leaving costs until the
  second one has taken over.
- A call of 47 and 48 nodes together. A 47 node cannot attend a call of more than 16, so the larger
  calls are of 48 nodes only.
- What sound costs the lines of a class. What a sound frame costs on the line is in 8.4, and the
  phone's stream is run with it on a line with a limit. The class is run with one and with two
  voices on lines without a limit; 49 open microphones are their own table, which is not here.

### 8.6 Past 100 viewers: one stream to 100,000, and a stream that is kept

The owner's target for the stream lies past the gate of the release: 100,000 viewers and more while
it is live, and no limit for a stream that is kept, since whoever holds a kept stream can pass it
on.

The model agrees (T11). A stream that every relay passes to 4 listeners reaches 100,000 people in 9
hops with a quarter of the members relaying; passed to 15 listeners it takes 5 hops and one member
in fifteen. Nothing in the tree's own rules depends on the size of the call: a viewer asks a
neighbour, the neighbour takes the stream and offers it, and so on toward the publisher.

What stops a live stream in the code, in the order it bites:

1. A call holds 256 members: the roster, the list of attendees and every table sized from them. Past
   that no member can know all the others. The cells of section 3 are the answer: a viewer knows its
   cell and its contacts.
2. A stream is 5 deep. At that depth 100,000 viewers need 15 listeners a relay; with fewer the
   stream needs more hops (T11), so the depth has to follow the size of the call.
3. Loss adds up over the hops and nothing repairs it: 0.9 % at 0.1 % a hop over nine hops, 8.6 % at
   1 % a hop.
4. Whoever opens the stream holds its key, and today that means being in the call's group. One
   group of 100,000 is not practical: the message that lets a member in carries the whole tree
   (8.5).
5. Every hop adds its delay, and the tree is tuned for a conversation. A stream that goes one way
   may be seconds late; the tree does not know the difference yet.

A kept stream takes points 2, 3 and 5 away. It is the stream's units as they went out, under the
publisher's signatures, with a signed log over them (`call::kept`), so a copy from anybody can be
checked and no holder has to be trusted. It does not come down a tree as it is made: it is passed on
like a file, from whoever has it to whoever asks, a few seconds behind or a year later, and each
holder is a source for the next.

What the code has of that today: a member keeps its own streams and nobody else's; the store gives a
kept stream's keys to its publisher alone at first; and a release node refuses to keep, for want of
a store (`call_keeping_no_store`). What it needs: a store for the keeper on a release node, the kept
units offered to the room as a file's pieces are, and the stream's keys given to those who may read
it. Points 1 and 4 stand for a kept stream as for a live one.

## 9. Tables


### T0. One picture of 500 kbit/s on the wire

| how it travels                                            | on the wire | times the media | signatures a second |
|-----------------------------------------------------------|-------------|-----------------|---------------------|
| with a node up to 47.8.0 in the call: 245 bytes a chunk   | 1.1 Mbit/s  | 2.16            | 255                 |
| a picture a chunk, divided for a link at MTU 500          | 724 kbit/s  | 1.45            | 15                  |
| a picture a chunk, divided for a direct link at MTU 1,400 | 588 kbit/s  | 1.18            | 15                  |

The tables below count the middle row.

### T1. One sender's presence, and the senders a line takes

| rate counted              | bytes/s a sender | cellular (500 kbit/s) | wifi (5.0 Mbit/s) | home (20.0 Mbit/s) |
|---------------------------|------------------|-----------------------|-------------------|--------------------|
| the Constitution's model  | 32               | 1,953                 | 19,531            | 78,125             |
| the frame alone, 1 in 5 s | 35.2             | 1,775                 | 17,755            | 71,022             |
| on the wire, 1 in 5 s     | 92.8             | 673                   | 6,734             | 26,939             |
| on the wire, 2 a second   | 928.0            | 67                    | 673               | 2,693              |

One frame is 176 bytes of picture in a chunk of 332, 464 bytes on the wire: 2.6 times the picture. Every frame is one signature to check.

### T2. One room: what one member takes in, with every other member sending presence only

| people  | dots, 1 in 5 s | checks/s | bindings, each 10 s | offers, each 1 s | key tree held = Welcome | one Commit |
|---------|----------------|----------|---------------------|------------------|-------------------------|------------|
| 16      | 11 kbit/s      | 3        | 43 kbit/s           | 22 kbit/s        | 122 KB                  | 29 KB      |
| 100     | 73 kbit/s      | 20       | 281 kbit/s          | 146 kbit/s       | 765 KB                  | 36 KB      |
| 1,000   | 742 kbit/s     | 200      | 2.8 Mbit/s          | 1.5 Mbit/s       | 7.7 MB                  | 44 KB      |
| 10,000  | 7.4 Mbit/s     | 2,000    | 28.3 Mbit/s         | 14.7 Mbit/s      | 76.5 MB                 | 53 KB      |
| 100,000 | 74.2 Mbit/s    | 20,000   | 283.4 Mbit/s        | 147.2 Mbit/s     | 765.0 MB                | 60 KB      |

Dots: each sender's own signed presence stream at the slowest allowed rate. Bindings and offers: as the code sends them today, to every linked member, whether or not the stream is taken. The key tree is stored about 3.6 times larger than this, and a stored field over 64 MiB is not restored after a restart: that is passed near 2,436 people.

### T3. The member list cut into cells

| people  | shape                            | cells  | mean size | least | most | people in a cell of 1 or 2 | levels above the cells | parts a level batches at most |
|---------|----------------------------------|--------|-----------|-------|------|----------------------------|------------------------|-------------------------------|
| 16      | fours, cells of 16               | 1      | 16.0      | 16    | 16   | 0.0 %                      | 1                      | 4                             |
| 100     | fours, cells of 16               | 16     | 6.2       | 1     | 12   | 3.0 %                      | 2                      | 4                             |
| 1,000   | fours, cells of 16               | 148    | 6.8       | 1     | 16   | 2.1 %                      | 4                      | 4                             |
| 10,000  | fours, cells of 16               | 1,079  | 9.3       | 1     | 16   | 0.2 %                      | 6                      | 4                             |
| 100,000 | fours, cells of 16               | 15,834 | 6.3       | 1     | 16   | 1.3 %                      | 8                      | 4                             |
| 100,000 | fours, cells of 4                | 48,055 | 2.1       | 1     | 4    | 48.6 %                     | 10                     | 4                             |
| 100,000 | fours, cells of 16, levels of 16 | 15,834 | 6.3       | 1     | 16   | 1.3 %                      | 4                      | 16                            |
| 100,000 | nines, cells of 9                | 46,346 | 2.2       | 1     | 9    | 46.7 %                     | 6                      | 9                             |
| 100,000 | nines, cells of 16               | 23,045 | 4.3       | 1     | 16   | 17.0 %                     | 5                      | 9                             |
| 100,000 | halves, cells of 16, levels of 4 | 8,941  | 11.2      | 2     | 16   | 0.0 %                      | 8                      | 4                             |

Computed by placing every member; no average is assumed. "Halves" cuts a cell in two and is there to compare: it fills cells better, and its cells are half tiles.

### T4. The batched pictures of 100,000 people: fours, cells of 16

| level (digits) | pictures at it | people in one, mean | most    | places in the picture, usual | pixels a place in 640 x 360 | a person is                  | pixels a place, the deepest cell |
|----------------|----------------|---------------------|---------|------------------------------|-----------------------------|------------------------------|----------------------------------|
| 7              | 5              | 18                  | 19      | 64                           | 3,600.0 (60 a side)         | a thumbnail                  | 3,600.0                          |
| 6              | 3,917          | 25                  | 44      | 64                           | 3,600.0 (60 a side)         | a thumbnail                  | 900.0                            |
| 5              | 1,024          | 98                  | 130     | 256                          | 900.0 (30 a side)           | a thumbnail                  | 225.0                            |
| 4              | 256            | 391                 | 445     | 1,024                        | 225.0 (15 a side)           | the size of a presence frame | 56.2                             |
| 3              | 64             | 1,562               | 1,656   | 4,096                        | 56.2 (8 a side)             | a few pixels                 | 14.1                             |
| 2              | 16             | 6,250               | 6,424   | 16,384                       | 14.1 (4 a side)             | a few pixels                 | 3.5                              |
| 1              | 4              | 25,000              | 25,179  | 65,536                       | 3.5 (2 a side)              | a dot                        | 0.9                              |
| 0              | 1              | 100,000             | 100,000 | 262,144                      | 0.9 (1 a side)              | a dot                        | 0.2                              |

Each level's picture is made from the parts below it, each part in its own place, so a cell's place in every picture is fixed by the leading digits of its members' hashes, and people who come and go inside a cell move nothing outside it. A cell counts as its cap in places, used or not; how they are arranged is the composer's. One picture at any level costs its taker one picture's rate, whatever the number of people in it.

### T4. The batched pictures of 100,000 people: nines, cells of 9

| level (digits) | pictures at it | people in one, mean | most    | places in the picture, usual | pixels a place in 640 x 360 | a person is                  | pixels a place, the deepest cell |
|----------------|----------------|---------------------|---------|------------------------------|-----------------------------|------------------------------|----------------------------------|
| 5              | 1              | 10                  | 10      | 81                           | 2,844.4 (53 a side)         | a thumbnail                  | 2,844.4                          |
| 4              | 6,149          | 16                  | 32      | 81                           | 2,844.4 (53 a side)         | a thumbnail                  | 316.0                            |
| 3              | 729            | 137                 | 176     | 729                          | 316.0 (18 a side)           | the size of a presence frame | 35.1                             |
| 2              | 81             | 1,235               | 1,327   | 6,561                        | 35.1 (6 a side)             | a few pixels                 | 3.9                              |
| 1              | 9              | 11,111              | 11,273  | 59,049                       | 3.9 (2 a side)              | a dot                        | 0.4                              |
| 0              | 1              | 100,000             | 100,000 | 531,441                      | 0.4 (1 a side)              | a dot                        | 0.0                              |

Each level's picture is made from the parts below it, each part in its own place, so a cell's place in every picture is fixed by the leading digits of its members' hashes, and people who come and go inside a cell move nothing outside it. A cell counts as its cap in places, used or not; how they are arranged is the composer's. One picture at any level costs its taker one picture's rate, whatever the number of people in it.

### T5. What one viewer takes in: 6 people in full and everyone else as dots

| people  | ONE          | CHOSEN      | checks/s | CELLS, the room as one picture | checks/s | CELLS, the room as batched frames | frames | checks/s |
|---------|--------------|-------------|----------|--------------------------------|----------|-----------------------------------|--------|----------|
| 16      | 10.9 Mbit/s  | 4.3 Mbit/s  | 92       | 5.1 Mbit/s                     | 105      | 4.3 Mbit/s                        | 1      | 90       |
| 100     | 71.7 Mbit/s  | 4.4 Mbit/s  | 109      | 5.1 Mbit/s                     | 105      | 4.3 Mbit/s                        | 1      | 90       |
| 1,000   | 723.1 Mbit/s | 5.1 Mbit/s  | 289      | 5.1 Mbit/s                     | 105      | 4.3 Mbit/s                        | 4      | 91       |
| 10,000  | 7.2 Gbit/s   | 11.8 Mbit/s | 2,089    | 5.1 Mbit/s                     | 105      | 4.4 Mbit/s                        | 64     | 103      |
| 100,000 | 72.4 Gbit/s  | 78.6 Mbit/s | 20,089   | 5.1 Mbit/s                     | 105      | 5.1 Mbit/s                        | 1,024  | 295      |

A picture is 724 kbit/s on the wire (T0). CHOSEN: every other sender's own presence stream at 1 frame in 5 s. The room as one picture: the batched picture of the top level, at a full picture's rate. The room as batched frames: presence frames made by batchers, each holding at most 256 people, at the same slowest rate. Own presence streams cost less than one batched picture up to 983 people; batched frames cost less than own streams from the first level on. While a viewer zooms in it takes one picture more. The sound of the 6 is 144 kbit/s more in every column.

### T6. Cells with nobody fast enough to batch, 100,000 people

| shape                            | fast members | cells with none | people in them | cells with fewer than two |
|----------------------------------|--------------|-----------------|----------------|---------------------------|
| fours, cells of 4                | 10 %         | 80.8 %          | 76.9 %         | 98.6 %                    |
| fours, cells of 4                | 20 %         | 64.3 %          | 57.9 %         | 94.6 %                    |
| fours, cells of 4                | 33 %         | 46.3 %          | 38.3 %         | 86.5 %                    |
| fours, cells of 4                | 50 %         | 29.1 %          | 21.5 %         | 73.7 %                    |
| fours, cells of 16               | 10 %         | 53.5 %          | 48.4 %         | 86.9 %                    |
| fours, cells of 16               | 20 %         | 28.2 %          | 22.8 %         | 64.3 %                    |
| fours, cells of 16               | 33 %         | 12.1 %          | 8.2 %          | 38.3 %                    |
| fours, cells of 16               | 50 %         | 4.1 %           | 2.2 %          | 17.7 %                    |
| fours, cells of 16, levels of 16 | 10 %         | 53.5 %          | 48.4 %         | 86.9 %                    |
| fours, cells of 16, levels of 16 | 20 %         | 28.2 %          | 22.8 %         | 64.3 %                    |
| fours, cells of 16, levels of 16 | 33 %         | 12.1 %          | 8.2 %          | 38.3 %                    |
| fours, cells of 16, levels of 16 | 50 %         | 4.1 %           | 2.2 %          | 17.7 %                    |
| nines, cells of 9                | 10 %         | 80.5 %          | 74.9 %         | 98.2 %                    |
| nines, cells of 9                | 20 %         | 64.0 %          | 55.4 %         | 93.8 %                    |
| nines, cells of 9                | 33 %         | 46.3 %          | 36.3 %         | 85.4 %                    |
| nines, cells of 9                | 50 %         | 29.3 %          | 20.3 %         | 73.2 %                    |
| nines, cells of 16               | 10 %         | 69.2 %          | 47.1 %         | 91.4 %                    |
| nines, cells of 16               | 20 %         | 50.6 %          | 27.0 %         | 80.2 %                    |
| nines, cells of 16               | 33 %         | 34.4 %          | 15.3 %         | 67.7 %                    |
| nines, cells of 16               | 50 %         | 20.7 %          | 7.8 %          | 54.9 %                    |
| halves, cells of 16, levels of 4 | 10 %         | 32.6 %          | 30.3 %         | 69.5 %                    |
| halves, cells of 16, levels of 4 | 20 %         | 10.0 %          | 8.5 %          | 34.2 %                    |
| halves, cells of 16, levels of 4 | 33 %         | 2.0 %           | 1.4 %          | 10.3 %                    |
| halves, cells of 16, levels of 4 | 50 %         | 0.2 %           | 0.1 %          | 1.9 %                     |

Whether a member is fast is drawn apart from its place, so a cell's luck is what the list gives. A cell with none is taken in by the part above it (T7).

### T7. The work of the fast members, 100,000 people

| shape                            | fast members | duties per 100 people | duties per fast member | most on one, leaders lead on | most on one, one each first | people of cells with nobody fast: taken in at their part / one above / higher / nowhere | people one member batches, mean / most | most batched pictures a level's batcher takes |
|----------------------------------|--------------|-----------------------|------------------------|------------------------------|-----------------------------|-----------------------------------------------------------------------------------------|----------------------------------------|-----------------------------------------------|
| fours, cells of 4                | 10 %         | 21.7                  | 2.18                   | 9                            | 9                           | 32.8 / 27.3 / 10.27 / 6.50 %                                                            | 9.4 / 16                               | 5                                             |
| fours, cells of 4                | 20 %         | 35.2                  | 1.76                   | 9                            | 9                           | 39.2 / 16.6 / 2.20 / 0.00 %                                                             | 5.1 / 16                               | 6                                             |
| fours, cells of 4                | 33 %         | 48.1                  | 1.44                   | 9                            | 7                           | 32.5 / 5.6 / 0.20 / 0.00 %                                                              | 3.3 / 16                               | 6                                             |
| fours, cells of 16               | 10 %         | 14.4                  | 1.44                   | 7                            | 7                           | 30.8 / 8.9 / 3.02 / 5.62 %                                                              | 9.7 / 16                               | 8                                             |
| fours, cells of 16               | 20 %         | 19.6                  | 0.98                   | 8                            | 3                           | 21.0 / 1.8 / 0.07 / 0.00 %                                                              | 7.0 / 16                               | 7                                             |
| fours, cells of 16               | 33 %         | 21.0                  | 0.63                   | 7                            | 2                           | 8.2 / 0.0 / 0.00 / 0.00 %                                                               | 6.4 / 16                               | 6                                             |
| fours, cells of 16, levels of 16 | 10 %         | 13.4                  | 1.34                   | 4                            | 4                           | 30.9 / 14.2 / 0.73 / 2.55 %                                                             | 9.9 / 16                               | 21                                            |
| fours, cells of 16, levels of 16 | 20 %         | 18.6                  | 0.93                   | 4                            | 2                           | 21.0 / 1.8 / 0.00 / 0.00 %                                                              | 6.9 / 16                               | 23                                            |
| fours, cells of 16, levels of 16 | 33 %         | 19.9                  | 0.60                   | 5                            | 2                           | 8.2 / 0.0 / 0.00 / 0.00 %                                                               | 6.4 / 16                               | 18                                            |
| nines, cells of 9                | 10 %         | 15.6                  | 1.57                   | 6                            | 6                           | 53.4 / 16.9 / 1.65 / 2.97 %                                                             | 9.7 / 16                               | 11                                            |
| nines, cells of 9                | 20 %         | 26.5                  | 1.32                   | 6                            | 4                           | 51.6 / 3.8 / 0.00 / 0.00 %                                                              | 5.1 / 16                               | 12                                            |
| nines, cells of 9                | 33 %         | 38.5                  | 1.15                   | 6                            | 3                           | 36.0 / 0.3 / 0.00 / 0.00 %                                                              | 3.2 / 16                               | 13                                            |
| nines, cells of 16               | 10 %         | 12.4                  | 1.24                   | 5                            | 4                           | 34.1 / 11.8 / 1.24 / 0.00 %                                                             | 10.4 / 16                              | 29                                            |
| nines, cells of 16               | 20 %         | 16.9                  | 0.84                   | 5                            | 3                           | 25.6 / 1.3 / 0.00 / 0.00 %                                                              | 7.3 / 16                               | 22                                            |
| nines, cells of 16               | 33 %         | 21.8                  | 0.65                   | 5                            | 2                           | 15.2 / 0.0 / 0.00 / 0.00 %                                                              | 5.4 / 16                               | 11                                            |
| halves, cells of 16, levels of 4 | 10 %         | 12.9                  | 1.29                   | 8                            | 7                           | 10.6 / 12.4 / 5.98 / 1.35 %                                                             | 11.5 / 16                              | 11                                            |
| halves, cells of 16, levels of 4 | 20 %         | 14.2                  | 0.71                   | 8                            | 3                           | 6.3 / 2.2 / 0.01 / 0.00 %                                                               | 11.2 / 16                              | 7                                             |
| halves, cells of 16, levels of 4 | 33 %         | 14.2                  | 0.43                   | 8                            | 2                           | 1.4 / 0.1 / 0.00 / 0.00 %                                                               | 11.2 / 16                              | 5                                             |

A duty is one batched picture to make: of a cell, or of a level's part. "Leaders lead on": a level's duty goes to one of the batchers below it, so the one at the top holds a duty at every level. "One each first": it goes to a fast member below who holds none, while there is one. A cell with nobody fast is taken in by a fast member of the part above who holds no duty, or by a batcher there up to 16 people in all, or one part further up. Ranks are a hash of the part and the member, so every holder of the same list computes the same. A member who batches 16 people takes 10.9 Mbit/s in, as pictures are sent today.

### T8. People come and go: who has work to do

| people  | joins + leaves a second | ONE: members who process each | one Commit | Welcomes a Commit | bindings re-sent, each member takes in | CELLS: members who process each | a cell changes every | a Welcome at most | people whose cell changes per join |
|---------|-------------------------|-------------------------------|------------|-------------------|----------------------------------------|---------------------------------|----------------------|-------------------|------------------------------------|
| 16      | 0.02                    | 16                            | 29 KB      | 61 KB             | 8 kbit/s                               | 16.0                            | 56 s                 | 122 KB            | 17.00                              |
| 100     | 0.11                    | 100                           | 36 KB      | 382 KB            | 312 kbit/s                             | 6.2                             | 144 s                | 122 KB            | 0.00                               |
| 1,000   | 1.11                    | 1,000                         | 53 KB      | 8.5 MB            | 14.2 Mbit/s                            | 6.8                             | 133 s                | 122 KB            | 1.59                               |
| 10,000  | 11.11                   | 10,000                        | 215 KB     | 850.0 MB          | 141.7 Mbit/s                           | 9.3                             | 97 s                 | 122 KB            | 0.38                               |
| 100,000 | 111.11                  | 100,000                       | 1.8 MB     | 85.0 GB           | 1.4 Gbit/s                             | 6.3                             | 143 s                | 122 KB            | 0.32                               |

ASSUMED: a member stays 30 minutes. In one room the joins of 2 s go into one Commit, every member moves to the new key, and every sender sends its binding again under it. In cells only the cell of the one who came or went does that (fours, cells of 16).

### T9. A batcher leaves; the age of a dot; a stream carried down the same levels

| people  | batchers between a person and the whole-room picture | dots not renewed, one batcher a part | with two  | oldest a dot can be | lost end to end at 0.1 % a hop | at 1 % | at 5 % |
|---------|------------------------------------------------------|--------------------------------------|-----------|---------------------|--------------------------------|--------|--------|
| 1,000   | 5                                                    | 0.56 %                               | 0.00062 % | 5 s                 | 0.5 %                          | 4.9 %  | 22.6 % |
| 10,000  | 7                                                    | 0.78 %                               | 0.00086 % | 7 s                 | 0.7 %                          | 6.8 %  | 30.2 % |
| 100,000 | 9                                                    | 1.00 %                               | 0.00111 % | 9 s                 | 0.9 %                          | 8.6 %  | 37.0 % |

ASSUMED: a batcher stays as long as anybody (30 minutes), a second one takes over after 2 s of silence, each level renews its picture every 1 s. A dot not renewed keeps its last picture; nothing goes dark. Two batchers of one part both send: a viewer takes either. The loss columns are for a stream passed down level by level with no repair.

### T10. 100,000 people: what grows with the room

| what one device pays                       | ONE            | CHOSEN         | CELLS                                  |
|--------------------------------------------|----------------|----------------|----------------------------------------|
| members a device must know                 | 100,000        | 100,000        | 16 and at most 32 batchers on its path |
| key tree it holds                          | 765.0 MB       | 765.0 MB       | 122 KB                                 |
| dots of everyone                           | 74.2 Mbit/s    | 74.2 Mbit/s    | one picture                            |
| signatures to check for the dots, a second | 20,000         | 20,000         | 15                                     |
| bindings it is sent                        | 283.4 Mbit/s   | those it takes | those it takes                         |
| members who re-key when one leaves         | 100,000        | 100,000        | 16                                     |
| who vouches for a dot                      | its own sender | its own sender | the batchers on its path               |

The last row is the price: a batched picture is the word of the members who made it, not of the people in it. A person's own stream, taken in full, is signed by that person as today.

### T11. One stream that everybody watches

| listeners a relay | people  | hops | within the code's 3 hops | members who relay | each relay sends | lost at 0.1 % a hop | at 1 % |
|-------------------|---------|------|--------------------------|-------------------|------------------|---------------------|--------|
| 4                 | 1,000   | 5    | no (84 at most)          | 24.9 %            | 2.9 Mbit/s       | 0.5 %               | 4.9 %  |
| 4                 | 10,000  | 7    | no (84 at most)          | 25.0 %            | 2.9 Mbit/s       | 0.7 %               | 6.8 %  |
| 4                 | 100,000 | 9    | no (84 at most)          | 25.0 %            | 2.9 Mbit/s       | 0.9 %               | 8.6 %  |
| 8                 | 1,000   | 4    | no (584 at most)         | 12.4 %            | 5.8 Mbit/s       | 0.4 %               | 3.9 %  |
| 8                 | 10,000  | 5    | no (584 at most)         | 12.5 %            | 5.8 Mbit/s       | 0.5 %               | 4.9 %  |
| 8                 | 100,000 | 6    | no (584 at most)         | 12.5 %            | 5.8 Mbit/s       | 0.6 %               | 5.9 %  |
| 15                | 1,000   | 3    | yes                      | 6.6 %             | 10.9 Mbit/s      | 0.3 %               | 3.0 %  |
| 15                | 10,000  | 4    | no (3,615 at most)       | 6.7 %             | 10.9 Mbit/s      | 0.4 %               | 3.9 %  |
| 15                | 100,000 | 5    | no (3,615 at most)       | 6.7 %             | 10.9 Mbit/s      | 0.5 %               | 4.9 %  |

The code allows 15 listeners a relay and 3 hops. Loss is without repair.

### T12. The room's whole upload: pictures each viewer can be sent

| fast members | each can send | pictures a viewer, MTU 500 | on direct links | asked, 6 in full and the room: 7 pictures | asked, the 6 batched into one: 2 pictures |
|--------------|---------------|----------------------------|-----------------|-------------------------------------------|-------------------------------------------|
| 10 %         | 10 Mbit/s     | 0.9                        | 1.1             | 7.8                                       | 2.2                                       |
| 10 %         | 20 Mbit/s     | 1.8                        | 2.2             | 3.9                                       | 1.1                                       |
| 10 %         | 50 Mbit/s     | 4.5                        | 5.5             | 1.6                                       | 0.4                                       |
| 20 %         | 10 Mbit/s     | 1.8                        | 2.2             | 3.9                                       | 1.1                                       |
| 20 %         | 20 Mbit/s     | 3.6                        | 4.4             | 1.9                                       | 0.6                                       |
| 20 %         | 50 Mbit/s     | 9.0                        | 11.1            | 0.8                                       | 0.2                                       |
| 33 %         | 10 Mbit/s     | 3.0                        | 3.7             | 2.3                                       | 0.7                                       |
| 33 %         | 20 Mbit/s     | 6.0                        | 7.4             | 1.2                                       | 0.3                                       |
| 33 %         | 50 Mbit/s     | 15.0                       | 18.4            | 0.5                                       | 0.1                                       |

Every picture a viewer takes, some member sends. Only fast members relay, and a relay promises 65 % of its line. The last two columns are what is asked as a multiple of what the room can send: above 1 it cannot be done, whatever the tree.

### T13. Six people for one viewer

| what is sent                                  | streams | media      | on the wire | checks/s | bindings to hold | who signs a person's picture | fits cellular | fits wifi |
|-----------------------------------------------|---------|------------|-------------|----------|------------------|------------------------------|---------------|-----------|
| six pictures as sent today                    | 6       | 3.0 Mbit/s | 4.3 Mbit/s  | 90       | 21 KB            | its own sender               | no            | yes       |
| six small layers, each from its own sender    | 6       | 300 kbit/s | 622 kbit/s  | 90       | 21 KB            | its own sender               | no            | yes       |
| one batched picture at six small layers' rate | 1       | 300 kbit/s | 438 kbit/s  | 15       | 4 KB             | the batcher                  | yes           | yes       |
| one batched picture at a full picture's rate  | 1       | 500 kbit/s | 724 kbit/s  | 15       | 4 KB             | the batcher                  | no            | yes       |

A small layer needs the sender to make one; a batched picture needs a fast member who takes the six in full. The lines are the Constitution's model's (T1), and the sound is not counted.

### T14. Who links to whom when the call is cut into cells

| people | links each, every pair linked | contacts | cells | links, least | middle | most | within 64 | links between the farthest two | measured from | the links, hashed |
|--------|-------------------------------|----------|-------|--------------|--------|------|-----------|--------------------------------|---------------|-------------------|
| 16     | 15                            | 1        | 1     | 15           | 15     | 15   | yes       | 1                              | every member  | a8883ccd48783472  |
| 16     | 15                            | 2        | 1     | 15           | 15     | 15   | yes       | 1                              | every member  | a8883ccd48783472  |
| 16     | 15                            | 3        | 1     | 15           | 15     | 15   | yes       | 1                              | every member  | a8883ccd48783472  |
| 50     | 49                            | 1        | 4     | 15           | 18     | 21   | yes       | 2                              | every member  | 099f87d82aa7948c  |
| 50     | 49                            | 2        | 4     | 16           | 18     | 21   | yes       | 2                              | every member  | ae0997870cd1f573  |
| 50     | 49                            | 3        | 4     | 22           | 24     | 27   | yes       | 2                              | every member  | 779c4b872563df29  |
| 101    | 100                           | 1        | 16    | 13           | 18     | 28   | yes       | 3                              | every member  | ee1ee426b7cb4648  |
| 101    | 100                           | 2        | 16    | 17           | 20     | 34   | yes       | 3                              | every member  | 899b0278e8e0cbda  |
| 101    | 100                           | 3        | 16    | 26           | 30     | 39   | yes       | 3                              | every member  | 771e4899e0ee6d79  |
| 256    | 255                           | 1        | 40    | 14           | 21     | 27   | yes       | 3                              | every member  | 8e944d792848febd  |
| 256    | 255                           | 2        | 40    | 22           | 26     | 31   | yes       | 3                              | every member  | 93e96ffec27da4d2  |
| 256    | 255                           | 3        | 40    | 35           | 40     | 45   | yes       | 3                              | every member  | db78c46695764289  |
| 1,000  | 999                           | 1        | 148   | 19           | 28     | 35   | yes       | 4                              | 32 members    |                   |
| 1,000  | 999                           | 2        | 148   | 27           | 32     | 39   | yes       | 4                              | 32 members    |                   |
| 1,000  | 999                           | 3        | 148   | 47           | 51     | 59   | yes       | 4                              | 32 members    |                   |
| 10,000 | 9,999                         | 2        | 1,079 | 37           | 42     | 63   | yes       | 5                              | 32 members    |                   |

A member links to all of its own cell and, at every level above, to `contacts` members of each part beside its own: those whose place in their part is what its own place is in its part. The list of members gives every device the same answer. With 16 people there is one cell, and the links are the ones of today. The code takes 64 links in a call (MAX_LINKS). The last column is what `src/call/cut.rs` pins in its test: the same members give the code the same links.

### T15. One slow phone's stream to 100 viewers, the phone sending one copy

| how the call is linked      | the phone's links | copies while viewers choose, as built | that is     | fan 4: reached 3 deep | fan 4: deepest viewer | fan 6: reached 3 deep | fan 6: deepest viewer | fan 10: reached 3 deep | fan 10: deepest viewer |
|-----------------------------|-------------------|---------------------------------------|-------------|-----------------------|-----------------------|-----------------------|-----------------------|------------------------|------------------------|
| one room, every pair linked | 100..100          | 64                                    | 46.3 Mbit/s | 21                    | 5                     | 43                    | 4                     | 100                    | 3                      |
| the cut, 1 contact          | 13..28            | 18                                    | 13.0 Mbit/s | 21                    | 5                     | 38                    | 5                     | 58                     | 4                      |
| the cut, 2 contacts         | 17..34            | 20                                    | 14.5 Mbit/s | 21                    | 5                     | 38                    | 4                     | 60                     | 4                      |
| the cut, 3 contacts         | 26..39            | 30                                    | 21.7 Mbit/s | 21                    | 5                     | 38                    | 4                     | 61                     | 4                      |

Every member in turn is the phone; the figures are the worst of them, and the copies are the middle one's. As built, a publisher sends every linked member the whole stream until that member has chosen a parent, for up to 10 s (PROVISIONAL_MS); a call takes 64 links, so with every pair linked 36 of the phone's are refused. Fan: the copies one viewer sends on, ASSUMED. Reached 3 deep: the viewers who have the stream when nobody may be deeper than the code allows today (max_depth 3); the deepest viewer is with that limit lifted, everybody reached.

### T16. A class of 50: the teacher shows all 49

| how the call is linked      | the teacher's links | pictures that come over one link | through one member | through two | pictures the busiest member passes on | which it sends at most |
|-----------------------------|---------------------|----------------------------------|--------------------|-------------|---------------------------------------|------------------------|
| one room, every pair linked | 49                  | 49                               | 0                  | 0           | 0                                     | 0 kbit/s               |
| the cut, 1 contact          | 15..21              | 18                               | 31                 | 0           | 3 (at most 4)                         | 415 kbit/s             |
| the cut, 2 contacts         | 16..21              | 18                               | 31                 | 0           | 3 (at most 3)                         | 311 kbit/s             |
| the cut, 3 contacts         | 22..27              | 24                               | 25                 | 0           | 2 (at most 2)                         | 207 kbit/s             |

Every member in turn is the teacher; the figures are the middle one's and, where said, the worst. A picture comes to the teacher by the fewest links, and where several of the teacher's links are that near, through the one that passes on the fewest. A student's picture is asked for small: 50 kbit/s of media, 104 kbit/s on the wire.

### T17. A class of 50: what one member takes in, and what the call's own traffic costs it

| the call                                                      | who         | links | pictures it takes in | streams it takes | offers it sends a second | that is    | bindings it is sent when it joins |
|---------------------------------------------------------------|-------------|-------|----------------------|------------------|--------------------------|------------|-----------------------------------|
| as built: every pair linked, every stream taken and passed on | anybody     | 49    | 35.5 Mbit/s          | 49               | 2,450                    | 3.6 Mbit/s | 8.7 MB                            |
| every pair linked, a viewer takes what it shows               | the teacher | 49    | 5.1 Mbit/s           | 49               | 2,450                    | 3.6 Mbit/s | 8.7 MB                            |
| every pair linked, a viewer takes what it shows               | a student   | 49    | 1.0 Mbit/s           | 4                | 245                      | 361 kbit/s | 8.7 MB                            |
| the cut, 2 contacts, a viewer takes what it shows             | the teacher | 18    | 5.1 Mbit/s           | 49               | 900                      | 1.3 Mbit/s | 3.2 MB                            |
| the cut, 2 contacts, a viewer takes what it shows             | a student   | 18    | 1.0 Mbit/s           | 4                | 162                      | 238 kbit/s | 3.2 MB                            |

A student shows the teacher in full and 3 others small (ASSUMED); on the cut it also passes on up to 4 small pictures for the teacher (T16). A member offers its own stream and every stream it passes on to each of its links once a second (OFFER_EVERY_MS), 184 bytes each, and a member that relays passes on every stream it takes. A new link is sent every binding its other end holds (3,543 bytes each), so a joiner is sent each of the 50 once per link. The sound is not counted.
