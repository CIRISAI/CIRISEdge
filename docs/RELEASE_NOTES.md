# CIRISEdge Release Notes

# Toward v48.0.0 (not released): files and pictures that do not stand in each other's way

This is work from a fork, with 47.11.2 below merged in. It comes together with Persist's new store. There is nothing to install yet. [`REFACTOR_48.md`](REFACTOR_48.md) says where it
stands and what is missing before a release.

**A file beside a call no longer holds the call up.** Files, long messages, pictures and sound each go their own way
between two devices now, and what is needed first goes first: sound, then the picture you look at, then the other
pictures, then files. Told that a line takes 8 Mbit/s, a picture beside a large file is there after 38 ms at the
longest, in the test net.

**The person you look at goes first.** An app can tell Edge whom its user looks at. That person's picture is sent
ahead of the others. Nobody but the device that sends the picture learns it: no relay, and nobody else in the call.

**A picture that is too late is left out** and the next one comes, in place of a queue that grows.

**Files arrive sooner.** A large file's parts are asked for together, where one part was asked for after the other. They go
to the disk as they come and are not gathered in memory first.

**Strangers cannot keep a node busy with greetings.** A node answers so many link requests from one address and leaves the
rest, before it spends any work on them. An office or a home with many devices behind one address still comes in: a
server takes 256 connections from one address, where it was 16. **Who runs a relay behind a proxy on another machine**
has to turn the limit for one address off and set one in the proxy ([`WEBSOCKET.md`](WEBSOCKET.md)).

**Radios on Windows.** A LoRa radio or another device on a serial port was refused on Windows as if it were not plugged
in. It is found now. 47.11.1 has this fault. Edge has not been run with a radio on Windows yet, only with a port.

**Two more faults closed**, one in how a row is taken and one in how a file is given out. 47.11.1 has both.

**Smaller things.** Where several people add each other at once, one of the steps was now and then refused for half a
second. And an app that went to the background could be told of a refusal that never was. 47.11.1 has both.

**Keeping your own part of a call** is built and tested, and waits for the store. A person will be able to keep what
they said and showed themselves, never what others did, and a room can forbid it.

**Old and new together.** A 47 device and one of these work together, with files and pictures sent as before.

# v47.11.2 (not tagged): a security update for rooms

**Take this one soon.** In every version before this one, a member of a room with a changed app could undo the votes
they had given there. Somebody they had let in dropped out of the room, and somebody they had put out was back and
could read what was written from then on. That is closed now (persist v63.11.0). A room where it was done is right
again from the first start, and nobody has to do anything for it.

Everything else is as in 47.11.1. The store is not changed. After the update each entry is checked once more when it is
first read, so the first start can take a little longer on a device that holds a lot.

# v47.11.1: a security update

**Take this one soon.** A device that somebody had removed from their account could still sign one record about
itself and unsettle what had been signed before. If it was the person's first device, what their other devices sign
counted as unproven (47.11.0). If it was a later one, what it had signed for the person was refused (47.9.0 to
47.11.0). It takes a device that belonged to the person once; a stranger cannot do it (CIRISVerify v27.4.1).

**Connections hold better.** Where a line had been full, a connection could be given up after two lost messages,
though the other end was still there. And a call goes on while strangers flood a slow machine (leviculum
v0.36.0+ciris.6).

**One entry that is not complete no longer stops a whole room** or somebody's list of devices. Only that entry waits
until what it names is here (persist v63.10.1).

The store stays as it is with 47.11.0. After the update each entry is checked once more when it is first read, so the
first start can take a little longer on a device that holds a lot.

# v47.11.0: one agent on several devices

**Back up the store before the first start.** The store is changed when this version opens it for the first time
(persist v63.9.0, migrations V318 to V320), and 47.10.1 and older do not open it after that. On a node that holds
a constitutional halt, also one that is long over, the agents can pause once after the update, for up to 24 hours;
persist's changelog says when, and how the holders can keep that from happening.

**One agent on two devices.** An assistant that its owner runs on two devices of theirs can be one and the same
on both: what it learns on one it knows on the other, and what it is told to forget is gone from both. Its notes
travel between the owner's devices as the owner's own things do, sealed, and nobody else is sent them. The rest of
it is in persist and CIRISServer (CIRISAgent#840). persist v63.8.0 and v63.9.0 also bring security fixes; their
changelog has them.

**Calls that hold on.** Four things that showed on real devices and in tests:

- Somebody leaves the Wi-Fi in the middle of a call. The others went on over a path that was gone, for up to 24
  seconds. They notice within seconds now (#1276).
- Two people add each other and call at once. Their first call went over the relay, though a direct path would have
  been there; now it is there right after the second one accepted (#1274).
- Somebody comes into a call, and a phone that was busy heard nothing for some seconds. The others wait for it up to
  five seconds before they change to the new key, and it gets to that key sooner (#1278).
- A line has no room for every voice. All get a little thinner, and in most cases nobody is lost, also where a voice
  comes over two such lines (#1271). Still open: four people of whom one passes on for the others over 3 Mbit/s or
  less. One voice can be at half there for a while, as in 47.10.1.

**Calls between slow or busy phones.** Whoever answered was given up on too early, at both ends: the one who answered
stopped after 20 seconds, and the one who called was told after five that nobody is there. Now the one who answers has
a minute to get in, and the one who called hears nothing of the kind meanwhile. And the first who answers is let in
right away, not only when the call's own connection stands. And a device that has just come back and has many messages
to catch up on takes what the call needs first. In a test with two slow devices and 300 missed messages both heard each
other 1 to 10 seconds after the answer, also with a second device that is switched off; it was 8 to 142 seconds. That is
with persist v63.9.0 and CIRISServer 0.7.11 together. Both ends need the update.

**Catching up costs a slow device far less.** Taking in one message needs about a fourth of the processor time it
needed (persist v63.9.0).

**Less work without a connection.** With the app in the background or without a network a node could keep a whole
processor core busy with asking nobody. That is gone. And what two devices both have they no longer offer each other
over and over (#1060).

**Less work for whoever knows many.** Each quarter of an hour every connected device made its node go through all it
has from the front, once for each other device it was connected to. Seats with many devices felt it as bursts of load.
That is gone (#1060).

**Adding each other works on slow devices too.** Where both did it in the same moment, and one device was busy, now
and then neither saw the other's request (#1281).

**Strangers do not end a call.** Whoever sends a relay more than it can deal with, or the node that is called, no
longer holds up the calls that go through it, and its address is blocked for a while, for 10 minutes at first and
an hour at the most. That comes with leviculum v0.36.0+ciris.5; take it on relays first. A relay behind a proxy that
has a public address has to allow any number of connections from one address (`max_per_source: Some(0)`), as before:
then it blocks none.

# v47.10.1: a picture that does not shrink when the Wi-Fi hesitates

**Wi-Fi stops for a few tenths of a second now and then.** Edge took that for a line that is full and told the
camera to send less, for 15 to 39 seconds, and often the next stop came before that was over. In a call between a
phone and a computer the picture was small for more than half of the time, on a line with room for a large one.
Edge tells the two apart now: after a stop of less than half a second nothing changes, and after a longer one the
limit is gone again within three seconds (#1273). A line that is really full is handled as before.

Only an app that goes by what Edge tells it about the picture's size sees a difference.

**Whose node it is, stays with those who know.** A node that anyone can reach told anyone who asked whose it is,
also where its owner had set that to private. That was so since 47.2.3 (#1275). Now it tells only those who have the
owner's contact code, the owner's own devices, and people the owner has added or accepted. With an app from before
this release nobody can be added by code whose node is both announced and private.

**Adding somebody arrives.** It could happen that whoever added was told that it is done, and the other never saw
the request: two connections asked for the same thing at once, got in each other's way and gave up. Or both added
each other at the same moment, and the question got lost between the two connections. There is one such exchange
with each device at a time now, and it is tried on for as long as the two are connected. And a private person
who had a contact already could not be added by anybody else by code; now they can.

**A correction to the table of 47.10.0 below:** in the calls "through a relay" the devices found a direct path
after some seconds. So that line says nothing of a call that stays on a relay.

# v47.10.0: video calls with four people

**Nobody loses a voice because a picture does not fit.** In a call of three and more, each device takes the
others' streams from whoever has room for them. One without room for a picture refused the whole stream, sound
included, and often nobody took that listener on again: they heard one of the others no more, to the end of the
call. Whoever has no room for a picture now gets the voice at once and before anything else, and the picture
comes back when there is room (#1256). The rule was checked in a formal model, which found a case the first
version of it missed.

**Pictures as large as the narrowest line takes.** Often one device has a link to each of the others and passes
their pictures on. When its line was full, only its own camera was told to send less. The others went on as
before, and most of what they sent was lost in the middle.
Whoever passes pictures on now tells each of the others how large theirs may be, with the same share for all
(#1265). With four people on real nodes, all connected through one of them, in five calls or more of three minutes
for each line: how many of all the pictures there could be were shown to the others.

| four people, each one's line | shown | cameras off |
|---|---|---|
| 10 Mbit/s | 100% | never |
| 5 Mbit/s | 98 to 100% | 0 to 1% of the time |
| through a relay, 5 and 10 Mbit/s | 100% | never |
| 3 Mbit/s | 0 to 6%, the voice goes on alone | 84 to 92% |

Three people: 100% at 5 and at 10 Mbit/s. In 73 calls no voice was lost.
They are small where the line is: some 100 to 250 kbit/s each at 5 Mbit/s, for the voices take a good part of it.

**A camera that does not flicker.** What an encoder is told to send changed up to twice a second, down to
nothing and up again. It hears of less at once now, and of more step by step, after there was room for a while. It
remembers what the line carried and what it did not. Where a line has no room for any picture for twelve seconds,
it is told so, and the voice goes on alone until there is room again (#1265).

**A camera stayed off on a line that was free.** After a large picture had filled a line for a moment, the rate
could go back to a measure from the first second of the call, less than the voices alone need. The app was told
that no picture fits, sometimes for the rest of the call. This was so in earlier releases as well.

**Several on one line.** Where the devices reach each other through one of them, all they send goes over its
line. Each found its size there by itself, and who was large stayed large. Whoever is held to a limit says so to
the others now, and who has more gives way.

**Every picture went out twice.** Each listener has a second source in reserve, and that one sent the picture
as well as the sound. It sends the sound alone now (#1259).

**Answering takes a second and a half less** after a pause, or after a ring of more than 15 seconds, once the app
uses it: the link for sound and picture can be opened while it still rings (#1263). Neither side learns from it
whether the other can be reached, or refuses calls.

**After a restart** of one of the two, a direct connection no longer goes dead for the other, once both have this
release (leviculum 0.35.0+ciris.8, leviculum#136).

**All in the call need it.** For pictures in a call of three or four every device needs this release, and an app
that supports it. With a device on 47.8.0 among them, voices are whole and pictures between the others get lost
(#1267); a host should offer the voice alone then.

**A report about somebody who has left** a room reaches its members (persist v63.6.2).

**Known.** On a line that is full, pictures are smaller than they could be, and not all of the same size: a target
that rises slowly is the price for one that is steady. At 3 Mbit/s with one in the middle there is room for hardly
any picture; every voice is whole. It still takes a little longer to let somebody in the more calls a chat has had.

# v47.9.1: a call starts quickly, however many there were before

**Every call in a chat took longer to begin than the one before.** Each call left keys and records behind, and to
let somebody in Edge looked through those of all earlier calls, one by one. After fifty calls in one chat it took
8 to 9 seconds from answering until both were in, and past 20 seconds nobody got in at all. In 47.9.0 it was
about twice as slow as in 47.8.0. Edge now looks only at what can still be used, and persist v63.6.1 reads only
the records of the call in question (#1262, CIRISServer#1143).

Between two whole nodes, one call after another in one chat, seconds from answering until both are in:

| calls | 47.9.1 |
|---|---|
| 1 to 10 | 0.7 |
| 41 to 50 | 0.9 |
| 91 to 100 | 1.5 |
| 191 to 200 | 2.9 |

A chat that had become slow is quick again with the first call after the update: 13.5 seconds before, 1.5 after.
**Both people need this release.** Where only one has it, the other's device still looks through everything, and
in a chat with many calls they may not get through to each other.

**Known.** It still grows a little with the number of calls. The first call after a pause, or after a ring of more
than 15 seconds, takes about 1.5 seconds longer, because the link for sound and picture is opened only then
(#1263).

# v47.9.0: calls with several people, and 4K

**Joining at once.** When three or four devices joined a call within a few seconds, two members often let
them in at the same moment. The call's keys split in two, and somebody heard nobody to the end of the
call; two people with a second device could meet it as well. The member second in turn waited two
seconds for the first one's decision, which can take six seconds to make and more to arrive. A device
says now that it begins, on the call's own links; the others wait for it, and one that has begun as well
gives way (#1245, CIRISServer#1120). The same holds when somebody leaves. Every device in the call needs this
release for it: with one older one among four, three of 29 calls split and hardly anybody heard the others, with two
of them all three did.

**Rooms of five and more** are read in a fraction of the time, with persist v63.6.0 (CIRISServer#1121).

**Large pictures, up to 4K.** A sharp picture, or a shared screen full of text, is a million bytes and more.
Edge cut it into pieces of 245 bytes, each signed and sealed; they left in one burst, overran the queues
on the way, and the sound waited behind them. Of pictures of 200 KB one in fifteen arrived, and the image
stood still. A piece is 8 KB now and each link divides it for itself; a picture is sealed bit by bit, with
the sound going on in between; and what gets lost on the way is asked for again within milliseconds.
Between two devices on one machine a 4K call runs both ways at once, 30 pictures a second with one of
2 MB each second, and nothing is missing: the sound is 10 ms late at most (#1251, #1247, CIRISServer#1123).
All in the call need this release for it; with an older one among them pictures stay under 1 MB.

**On a narrow line** a call used to fall apart: what a picture had too much stood in queues that Edge could
not see, in the computer's network buffer and in the router, with the sound behind it. Edge now lets only so
much of a picture out as the line takes, the other end says what arrives when, and the camera is told how much
to send. The sound goes first and never waits. In our tests a call that begins with four times what the line
carries loses no sound, and when somebody else takes most of the line for a while the picture is whole again
within a few seconds. When the line is free the call goes back to its full sharpness (CIRISServer#1130).
Between whole nodes, 60 seconds each, both ways at once:

| line | sound | pictures |
|---|---|---|
| home network, 21 and 40 Mbit/s of picture | 100% | 100% |
| 100 Mbit/s that loses 0.5%, 21 and 40 Mbit/s of picture | 100% | 100% |
| 25 Mbit/s that loses 1% | 100% | 100% |
| 10 and 5 Mbit/s, a call that begins with 21 | 100% | 100% |
| 100 Mbit/s of which only 5 are left for 25 seconds | 99.9% | 97.5%, whole again after 5 seconds |

**Where not even the voices fit**, single sounds are left out and the rest comes in time. Four people who
only talk need about 1.2 Mbit/s up each (#1259), three about 0.8. With 1 Mbit/s four hear 98% of each other,
95 in 100 sounds within 0.22 s, and with half of that two thirds.

**In calls of three and more** one device passes on for the others. If its clock was half a second ahead of the
speaker's, it passed on nothing. It no longer matters whose clock says what.

**A picture that is lost for good** no longer stays broken. Whoever misses it says so, and the camera at the
other end makes a fresh one.

**A joiner that is being let in** no longer gives up after twenty seconds. While somebody in the call is
reached it waits on, a minute at most (#1249, CIRISServer#1121).

**A new group is there at once.** Its invitations and keys were more letters than a link took in a minute, and
the rest waited for the next: six groups in a row took up to 75 seconds (CIRISServer#1121).

**No letter is lost on the way.** A server that passed a letter on and was told "not now" by the recipient had
kept no copy, and a device that came back to many waiting letters got some of them only the next time it
connected. The server keeps each one until it has arrived, and tries again within seconds
(CIRISServer#1130). This matters most while some devices still have the older version.

**A line that becomes slower.** The sound of a call no longer stops for good when the line's delay grows,
as from Wi-Fi to a mobile line (#1244).

**Direct paths on slow lines.** Two devices that found a direct path measured how large a packet it
carries for 0.6 s, which is less than an answer takes on a line of 200 kbit/s. The link then went on with
the smallest packets, at a fraction of the line's speed (leviculum#133). It waits for the answer now.

**After a restart at home.** Where one device had the other's address, by a contact code, a first message
could wait five seconds after the other restarted: the server then knew the way to the first one only
through the second (#1243).

**Blocking.** Somebody who is blocked gets no answer from this node, and their mail is taken only into a
room both are in (#1181). A device that leaves a room lets go of its keys there (#1202).

**Known.** In a call of three and more with pictures on narrow lines somebody can lose another's picture and
sound to the end of the call (#1256); a host should offer pictures between two until that is mended.

If a call's keys do split, a device on the losing side stays without sound until a new call is
started; entering the same call again does not help (#1246). The cure needs a new rule and comes later.

# v47.8.0: messages arrive whole, and a new device gets everything

**A message and its text.** A chat message travels as a row with its text beside it. The two could part in
three ways, and then a message showed two to three minutes late, or as one that cannot be read.
A device that had just stored the row passed it on before the text was stored too. A device that had
just joined a room got the text before it could tell that the sender belongs to the room, and dropped
it. And the one quick repeat could go into a link that was being replaced. Now a row is passed on only
with its text, a text whose sender cannot be judged yet waits on the device and is kept as soon as the
room can be read, and what is still missing is asked for again within seconds and on every new link
(#1230).

**A second device on a slow line.** While a device joins, rows arrive before the ones they depend on and
are refused at first. Edge asked again three times, and on a slow line that was over before the
deciding row came: the new device had the chats and never the contact. There is no such limit now;
the gaps between two asks grow instead (#1231). And rows a peer may have only from now on are offered
to it at once after a change of link, where it could take ten minutes (#1229).

**A session that went silent.** A cure in 47.7.0 let a peer's requests go before a session's own answers.
When they came faster than the store could answer, no answer ever left: the peer asked again, and
that kept it so. What is ready goes out first now, and neither side can hold up the other for good.
The order is checked in a small model as well (#1227).

**New messages first.** After a long absence a device catches up on its history. What is written meanwhile
goes ahead of that (#1213). A server that is full no longer fetches again what it has just put
back (#1222).

**Calls.** When somebody left the room during a call, one of the two who stayed could stop hearing the
other ten seconds later, for the rest of the call, and nothing said why. A member's number in a call is
its place in the room; when it moved, each device made its picture of the call anew and forgot whom it
was sending to. It keeps that now, and a listener that gets nothing asks again within two seconds. The
same held for somebody joining (#1235). The devices that stayed also nearly always decided a leave
twice, because they waited half a second for a decision that takes up to four to arrive. They wait
three now (#1212). And a call's own messages no longer stand behind files on the same direct link
(#1228).

**A server that restarts.** Its users' devices are connected again after about half a second, where it took
five (leviculum 0.35.0+ciris.6). Two people with no other way between them had a link through it that
was gone, and neither end knew: each found out when something it wrote got stuck, and what was written
meanwhile could wait for the next routine repeat, half a minute later. Now both ends drop such a link
as soon as they are connected again and dial anew (#1214). A message sent at that moment was read
within 3.2 s in 16 of 16 restarts; before, it took 4.6 to 43 s. If the server goes away again within ten
seconds, the devices wait about 5 s before they try it again, and the message takes 6 to 8 s.

**A direct link that one end closes.** The other end was not told: the notice was lost with the path, and
that end went on sending into the closed link for ten seconds and more. After a restart, where both ends
dial at once and one of the two links is closed, a first message now and then took 12 s and more. The notice
now goes out before the path does, and once more through the server (#1030, leviculum 0.35.0+ciris.6).
With such a link the known way to the other was gone too, and a node was not let ask for it again for
twenty seconds after it had last asked, though that had been answered. Now it asks at once. And of two
links to one peer over a direct path, the one that is kept keeps the path as well (#1214).

**Measured** with a ciris-server build on each:

| | 47.7.1 | 47.8.0 |
|---|---|---|
| A new device over a line of 200 kbit/s lists the contact | 5 of 11 rounds | 10 of 10 |
| The same over a mobile line, slowest device | 7 s | 3.6 s |
| Messages written as a new device joins are on all four devices, text included | 15 of 16 rounds | 16 of 16, in 3 to 4 s |
| The server between two people restarts, no direct link: a message sent at that moment is read after | 4.6 to 43 s, 16 restarts | 2.1 to 2.5 s, 8 restarts |
| One of two in a home network restarts: the first message to them is read after | 20 of 60 over 5 s, nine of them 33 to 42 | 7 of 30 over 5 s, longest 5.6 (#1243) |
| The app is killed and starts again: starts whose first message takes more than 5 s | 0 of 80 | 0 of 128 |
| A call on slow and ordinary lines rings | 12 of 12 (slow) | 48 of 48, after 3 to 4 s |
| While a direct link stands, media the server carries in a call | not measured | none |

Not measured on a running server yet: a full server. That rests on the tests of this repository.

**Known.** Where one of two has a line of its own to the other, as in a home network, the first message
after a restart can take five to six seconds (#1243). A direct link can be given up on a slow line because a
packet comes late (leviculum#131). When the line becomes much slower during a call, the sound can stop until
it is fast again (#1244). All three are in 47.7.1 as well.

persist v63.4.2 and CIRISVerify v26.1.0 are unchanged; no wire change.

# v47.7.1: a direct link on the first try behind a router without a pattern

A home router that gives every destination a new port, close to the last one, could look predictable by
chance. The node then guessed sixteen ports, all wrong, and that try was lost. Two people whose link
came up only on the second try, a minute later, were such a pair. The node now asks for steps that agree,
and opens its many sockets in the same try as the guess (leviculum 0.35.0+ciris.5). Only the side behind
such a router has to be updated.

A wrong guess also counted as a final failure, and that side waited more than an hour before it tried
again. It is a miss now, tried again after about a minute, at both ends (#1217).

persist v63.4.2 and CIRISVerify v26.1.0 are unchanged; no wire change.

# v47.7.0: the new network stack, WebSocket, and a phone that keeps up

**The network stack.** Edge moves to leviculum 0.35.0+ciris.4. Two people behind home routers now
get the best path between them, tried in a fixed order: the same network, then IPv6, then the public
address, then the techniques a hard NAT needs. Before, all addresses were tried at once and the first
to answer won, often the way out through the router and back. The order is the one the strategy model
checks (leviculum `docs/direct_link/Strategy.tla`). What the probes learn is now used: the NAT type
that servers and live direct peers see, and whether this node can be dialled from outside. A punch
that fails is tried again soon where the evidence says another try can go otherwise, where it used to
leave the pair on the relay for an hour. `RnsLink::direct_links()` counts how attempts end by NAT
class, so a host can see which networks keep links on the relay.

**The user's router is the user's.** A node can ask the router for a port per direct link as well as
for its listeners, which is what turns many relayed links into direct ones. It does so only on the
user's yes, given while the node runs or at build, and a no closes every port at once. Every other
technique is on by default, because none of them changes anything on the router. A server with a
public address of its own asks nobody. On an iPhone, and on Android outside UPnP, the switch finds no
router yet (leviculum#125).

**WebSocket.** A node can accept WebSocket peers and dial them (docs/WEBSOCKET.md), so a browser or
a WASM host has a way in. Nothing listens until the host names an address. A node that itself runs as
WASM still needs a driver of its own (#1206).

**A phone that keeps up (#1205).** A phone that woke opened several sessions, each walking the whole
store at once while the rows its owner was waiting for were dropped at a full queue; and its clock
stood still while it slept, so a fresh request could read as too old. A walk now gives way to the
peer's frames, one walk runs at a time on a node that is no seat, and the clock is read afresh.

**Shaped links.** A shaped link carries real data in at most half of its cells per ten-minute window.
A long sync spent all of it in five minutes, and then a contact request or a chat message waited for
the window to roll. Sync now leaves up to 256 cells of every window to them, so a message leaves
within seconds. And while a link had nothing left to spend, the other side kept asking for rows that
were already queued; each copy was queued again and took more than half of the next window. A row now
waits once. Nothing changes in what an observer sees (FSD/TRANSPORT_TIERS_MODEL.md, T5).

**Calls.** When somebody left a room during a call, the two that stayed could stop hearing each other
for good. Both committed the removal at once, which forks the call's group, and one of them decides
such a fork with a further commit. The other waited only two seconds for it, so on a slow network it
decided too, and from the second round on each named where the other branch had begun and not where
it was, which decides nothing. The other now waits eight seconds, longer each time, and a commit
names each branch by its head. Which branch stands is decided as before: by the commit that names
both, never by a digest, an instant or the order of arrival (CC 5.1).

**The first message after a restart.** A link that stood less than a minute counts as a failed one, and
the wait before the next dial doubles. It ran from the moment the link died, so a contact who
restarted a few times was called back after 1, 2, 4, 8, 16, then 32 seconds, and the first message
waited that long. The wait now runs from when the link came up: dials to one peer stay as far apart as
before, and a contact whose link outlived the wait is called back after about a second (#1211).

**Persist 63.4.2 and CIRISVerify 26.1.0**, with their store migrations on open. After a restart a node
goes over what it shares with a peer before it offers what is new, and persist read the room again for
every message on the way. It reads it once now: with 500 messages in the chat the first message after
a restart took 10 to 12 seconds on 47.6.3 and takes about 2. The time still grows with the chat
(#1213).

No wire change. A 47.6 node and a 47.7 node link both ways. Hosts: new arms on `InterfaceConfig`,
`DirectFailure` and `BlobWait`; `..Default::default()` on a full `RnsDirectConfig` literal; always
pass the user's own answer to `with_port_mapping`.

# v47.6.3: device lists reach contacts; shaped links you can measure

A person's contacts are now handed that person's device list on the real store. One of the four
store reads it needs was never connected, so every contact was owed nothing; it now reads persist's
list, under the Kernel's rule from persist 63.3 (#1178).

A host can now tell which class each shaped link agreed and measure it: a counter per agreed class
(`mesh_shape_agreed_seat` and the rest), an INFO line per shaped link with its class and rate, and
cell counters per class, sent and received, real and cover. Two serve seats should show
`mesh_shape_agreed_seat`, and about 23.6 cells a second each way per seat link.

persist v63.3.0 and the rest of the stack are unchanged; no wire change.

# v47.6.2: the host hears that an envelope waits

When no link answers for an envelope's recipient and no forwarder is up, the envelope is kept and
goes when one appears. The host used to hear nothing until it expired, up to two hours later. It now
hears `SendOutcome::Waiting` at once (not final; the final outcome still follows), and a refused
mail claim is logged once by link and recipient. Found through Server's add-device later-invite
scenario, where envelopes to a joiner's not-yet-seated room key waited unseen; the host now
addresses those to the joiner's node key (CIRISServer#1073).

`SendOutcome` gains a variant: a host's exhaustive `match` needs the new arm. persist v63.3.0 and the
rest of the stack are unchanged; no wire change.

# v47.6.1: adding a device no longer hangs

A new device dials its owner's node as a stranger, so their link starts as first contact. The owner
promotes the link as soon as the device's route arrives, and the promotion rewrites the link's
transcript hash. The device switches only when it reads the promotion message. A join request it
signed just before that carried a proof over the old hash, and the owner, already on the new one,
refused it without an answer, or kept it while answering on a link the device had left. Under load
this lost about one join in twenty.

The owner now checks a request's proof over the link's current transcript and the transcript it
had before its promotion. Both belong to that one link, so a request still cannot be replayed from
another. persist v63.3.0 and the rest of the stack are unchanged; no wire change.

# v47.6.0: persist 63.3

47.6.0 moves Edge to persist v63.3.0, with CIRISVerify v25.2.0 and Kernel 0.8.3 pinned beside it.
The store migrates once on open (V315, node-local: the trust-root acceptances a node held keep the
head each named).

What changes for a running node:
- A later trust-root bundle that has its count is in force as soon as the node holds it. The seats
  and pinned routes Edge reads follow it with no acceptance step, and the shaper's seat list names
  all of its seats.
- A room's members are people. A node stands in a room through its owner (an owner binding scoped
  to the room). Edge already read a node's standing that way for calls, chat and files.
- The store refuses a row signed by a peer this node refuses (CC 3.4). Edge counts it locally and
  does not tell the sender why.

Not in this release: a successor bundle still short of its count goes to everyone as pending in
persist 63.3, but Edge carries bundles only in a link's accord set, root first. Carrying pending
bundles waits for persist 63.3.1 (which hands them out) and #1188 (which tells Edge which peers can
read them).

No wire change. Hosts change nothing.

# v47.5.4: a seat's eight shaped links, split

A node holds at most eight shaped links, and from 47.5.4 that includes a seat's links to other
seats. A seat keeps the other seats in force, at most four, for seat links and the rest for every
other peer, so seats never take every slot and people never crowd out the seats. With three seats
that is two seat links and six others. A peer past its share is answered off: its link stays up
unshaped, and its rows, chat and relay are still served (referring it to a peer with free slots is
#1108). Past five seats not every seat pair is shaped; #1191 tracks keeping the shaped seat graph
connected. The numbers are table T4 of `FSD/TRANSPORT_TIERS_MODEL.md`.

The shaper also learns which peers are seats. Before, it was never told, so two seats ran at the
`server` class. A host passes every serve node of the trust root it holds in
`WireConfig::serve_seats` (or later with `Node::set_serve_seats`); the shaper joins that with the
store's seats in force and reads again every 60 s. A seat that should shape at the seat class runs
`ShapingPolicy::for_node(BudgetClass::Seat, true, false).with_position(ShapingPosition::Offering)`.

persist v63.2.1, CIRISVerify v25.0.0, leviculum v0.34.0+ciris.7 and the Kernel are unchanged. No
wire change, no store migration. One new host setting (empty by default) and one new call.

# v47.5.3: no successor bundle on a link; person lookups that overlap

47.5.3 stops a node handing a successor trust bundle to a peer on a link's first frames. A node
on persist 62.10 or older that got one could not start again. Only the root bundle goes now, by
default (`WireConfig::accord_bundles`); a host ships a successor in its release. A bundle left out
is counted as `mesh_accord_bundle_withheld`. A node still takes a successor a peer sends.

It also carries #1184. Two person lookups by one node to the same peer no longer
leave the second waiting a minute: they take turns. A lookup the host abandons no longer marks that
person as being looked up until restart. persist v63.2.1 and the rest of the stack are unchanged.
No wire change, no host API change, no store migration.

# v47.5.2: three fixes on 47.5.1

47.5.2 is 47.5.1 with three fixes. A seat whose peers' owners have just become decidable no longer
re-reads its whole feed for every phone link every 30 s while fresh rows arrive (#1182). A call
joiner whose standing read waits is asked again on the call's clock and reads the key (#1180). A
host waiting in `next_frame` is told when the call ends. persist v63.2.1, CIRISVerify v25.0.0,
leviculum v0.34.0+ciris.7 and the Kernel (0.7.14) are unchanged. No wire change, no host API
change, no store migration.

# v47.5.1: persist v63.2.1

47.5.1 is 47.5.0 with persist moved to **v63.2.1**, which reads two first key records of one owner
key as one founding: a person registered twice keeps a decided self roster, so owner reads and room
mail no longer stall. It also carries the fixes made on main after the 47.5.0 tag: the persist
adapter reads this node's device list and the lists it lacks (#1178, contacts get lists once persist
63.3 lands), and doc corrections. CIRISVerify v25.0.0, leviculum v0.34.0+ciris.7 and the Kernel
(0.7.14) are unchanged. No wire change, no host API change, no store migration.

# v47.5.0: calls on MLS groups, persist v63.2.0

47.5.0 moves calls onto MLS groups (on by default), and the stack to **persist v63.2.0**
(CIRISKernel **kernel-v0.7.14**), **CIRISVerify v25.0.0** and **leviculum v0.34.0+ciris.7**.
A 63.1 store opens as it is. See CHANGELOG.md for the full list.

**For hosts.**
- `SendOutcome` has a new variant, `RateLimited`: the recipient is there, its link refused the
  envelope for its rate. Wait out the window (at most 60 s) before sending again; do not treat it
  as `NoRoute`.
- persist 63.x reads whether a withdrawn copy stays on this device from the device keys the host
  reports (`Engine::set_local_device_keys`). Report them at start and whenever this device's keys
  change, the empty set where the node holds no person's device key. Until then nothing withdrawn
  is cut.
- Two 47.5 nodes are needed for a call: a 47.4 node is not in a 47.5 call.

**Wire.** The sealed-envelope ack gains status byte 3 (rate limited), and a device-list notice may
carry a list hash. A 47.4 node does not decode either; it treats them as a lost answer.

# v47.4.4: port mapping covers the facilitator's second port

47.4.4 is v47.4.3 with one fix (#1135). A node that serves the direct-link facilitator with its
second port (`serve_second_port`) and has router port mapping on now asks the router for UDP
`serve_facilitator + 1` as well as the listeners and the first port. Before, the second port stayed
closed behind a home router, so the facilitator could not tell a peer how its NAT maps. A host
changes nothing: `with_port_mapping(true)` and the direct config it already passes are enough.
persist v62.10.0, unchanged. No wire break, no migration.

# v47.4.3: a second device gets its room key through an unlisted relay

47.4.3 is v47.4.2 with one change taken back. 47.4.2's last commit stopped covering the parties of
rows that name this node's own identities. Through a node that is not a listed serve seat, a
person's first device then never received the room key its second device forwarded
(`add_device_then_contact` in the server harness: posting answered `community.seating` for as long
as the run lasted). The peer's identities and this node's own are one set again, and a seat
is recognised by its identity reference only: both of 47.4.2's last changes are taken back, so this
is the code the harness passed and the field phone test ran. Everything else in v47.4.2 stands, including the roll-out notes
below. persist v62.10.0, unchanged. No wire break, no migration.

# v47.4.2: persist v62.10.0

47.4.2 is v47.4.1 with persist moved to **v62.10.0** by tag, which brings CIRISKernel **kernel-v0.6.25**.
CIRISVerify v23.16.0 and leviculum v0.34.0+ciris.6 are unchanged. No wire break, no migration.

**For hosts.** The store port gains `row_facts`, `serve_seats` and `node_identities`, each with a
default that keeps the old whole diff; `FeedItem` gains `facts` (a store that builds feed items adds
`facts: None` or its reading). The persist adapter implements all three.

## Fixed
- A person's node is no longer sent the whole key directory of the federation (CC 5.2: an automatic
  diff is not a request). A peer that is not a serve seat is offered a key record, occurrence or
  owner binding placed for everyone only when it requires it:
  - the row names one of the peer's identities, one of this node's own, or a serve seat;
  - it proves the signer of a row the peer is sent;
  - it belongs to a party named by a row the peer is sent that names the peer's person (the other
    side of a consent or a contact).

  A serve seat is still offered everything, by any node. Every peer still gets revocations, whoever
  they name. Rows of every other family (the accord and its invocations, root grants, mesh config,
  consent and the rest) move as before: this release narrows the key plane only, which was the whole
  of the flood measured in the field. The rule also holds between two nodes that are not seats. A
  fresh node with no contacts now ends up holding its own rows, its owner's, the seats' key plane
  and the proofs of what it receives, instead of every key record the seat holds.
- A node that is not a seat does not verify or write a key-plane row placed for everyone unless it
  asked for the row or requires it under the same rule. This holds even when the peer still sends
  everything. Rows it asked for (the ids a PERSON_ROWS fetch offered, and any row naming an identity
  it fetched) are taken on whichever link they arrive, however late. It never refuses a revocation.
- `suspend(deadline)` returns within its deadline. Link closes run all at once, and the closes and
  the transport stop are bounded by the deadline. A stop that runs late finishes on its own, and
  `resume` waits for it before it reopens the transport.

## Rolling it out
- **Seats first.** The bandwidth fix is on the serving side: a seat still on 47.4.1 or earlier keeps
  sending the whole key directory, to old and new devices alike. A seat on 47.4.2 stops sending it
  to every device at once, whatever the device runs.
- **Devices.** An upgraded device does not verify or write the rows an old peer floods, though each
  still crosses the link once, and again when that peer walks its feed from the start (after it
  restarts), because the device does not keep them. With both ends upgraded nothing unrequired is
  sent.
- **Not a listed seat.** A node the bundle in force does not list as a serve seat is narrowed like
  any device, both ways. It still gets the proofs of every row it is sent, and fetches a person's
  or a key's rows with PERSON_ROWS (`fetch_person_from`).
- **Contacts.** A contact's or a room member's later key-plane rows (a new device) reach a device
  from a seat with the first row that device signs, or by PERSON_ROWS; they are not sent unasked.

## Counters to watch
- On a seat: `mesh_advertise_not_required` (key-plane rows not offered to a peer that does not
  require them), `mesh_advertise_proof_ids` (rows offered as proofs), and
  `mesh_advertise_commons_unnamed` (rows of other families, offered as before, that name none of
  the peer's identities).
- On a device: `mesh_row_not_required` (rows received and not applied; zero against an upgraded
  seat).

# v47.4.1: persist v62.9.0

47.4.1 is v47.4.0 with persist moved to **v62.9.0** by tag, which brings CIRISKernel **kernel-v0.6.23**.
CIRISVerify v23.16.0 and leviculum v0.34.0+ciris.6 are unchanged. No wire break, no edge API change,
no migration.

**For hosts.** Persist v62.9.0's seat reading ignores an occurrence's build cite (CC 3.3.6), and the
file-tree manifest row is admitted. Persist's new producers and reads are additive; nothing is removed.

# v47.4.0: persist v62.8.0

47.4.0 pins persist **v62.8.0** and CIRISVerify **v23.16.0** by tag (leviculum v0.34.0+ciris.6 and
CIRISKernel unchanged). No wire break, no migration.

**For hosts.**
- `RoomsWire::mint_for_recipients(room, now_ms, recipients, signer_roster)` and
  `grant_current_to(room, minter, recipients, signer_roster, now_ms)` take the heads of this device's
  own voice key roster, the roster seating the room key it signs with: the tips whose head the host
  gives as `GrantAt::PrivateRoom.voice`. Pass it empty where that key is its voice's first key.
- `GrantOut` gains `signer_roster`. Write each grant with persist's
  `ask::produce::key_grant_signed(&room_key_pen, &g.signer_roster, ..)`; a grant signed by an added
  room key that does not cite it concludes nothing.
- `NodeStanding::Through` gains `signing_key`. A host that matches on it must add the field or `..`.
- Persist v62.8.0 reads a row only from statements whose signer is proven. A row whose signer's key
  record or occurrence has not arrived stays stored and reads once it does; nothing is refused for it.
  `Engine::voice_readings(row_id)` says why a row does not read.

## Fixed
- A dialled node puts its dialler's key record, verified by the request proof, before it takes the
  dialler's owner rows.

# v47.3.2: persist v62.7.0

47.3.2 is v47.3.1 with persist moved to **v62.7.0** by tag. Leviculum v0.34.0+ciris.6, CIRISVerify and
CIRISKernel are unchanged, and there is no wire break and no edge API change.

**For hosts.** Persist's migration V309 fills new index columns the first time a store opens, so the first
start after upgrading takes longer on a large store. After that, persist's seat and audience lookups read
indexes instead of scanning.

# v47.3.1: a seat's memory stays bounded as peers come and go; persist v62.6.1

47.3.1 is pinned to persist **v62.6.1** by tag and leviculum **v0.34.0+ciris.6** (CIRISVerify
`v23.15.0` and CIRISKernel 0.6.22 unchanged). No wire break, no migration.

**For hosts.**
- A seat takes this release: before it, every peer that ever connected kept megabytes of
  replication state for the life of the process.
- `WireConfig` gained a public field, `kept_sessions: KeptSessionsConfig { max, idle_ms }`. A host
  that builds `WireConfig` field by field must add it, or use `..Default::default()`.
- `MeshHandle::replication_sessions()` reads live, kept, evicted and expired sessions and the
  bytes kept.

## Fixed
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

## Added
- `MeshHandle::replication_sessions()`: live and kept sessions per lane, the kept entries'
  bytes, and the evicted and expired totals. Counters `mesh_node_repl_kept_evicted` and
  `mesh_node_repl_kept_expired`.
- `WireConfig::kept_sessions: KeptSessionsConfig { max, idle_ms }` (`mesh::kept`).

## Changed
- **Persist v62.6.1** by tag (e5350dfc). A drop-in, no migration.
  - A node key claimed by another node is answered "no" by persist itself (persist#1326), so
    edge no longer reads `identity_types_of` for it. A claim persist cannot place still reads
    "cannot say".
  - A fresh direct link no longer drops for about a minute while a contact's room forms
    (persist#1327). A room key's half-signed in-room owner binding made "may this link go
    direct" read no until its second signature arrived.
  - The kept scan shares rows between generations, with a budgeted row cache (persist#1330
    step 1).

# v47.3.0: router port mapping and the local-network consent switch; persist v62.6.0

47.3.0 is pinned to persist **v62.6.0** by tag and to leviculum **v0.34.0+ciris.6** (CIRISVerify
`v23.15.0` and CIRISKernel 0.6.22 unchanged). No wire break, no migration: a 47.3.0 node and
47.2.x nodes are peers.

**For hosts.**
- Nothing changes unless the host turns something on. Port mapping is off by default.
- Every local-network use (port mapping, LAN auto-discovery, broadcast or multicast UDP, an
  interface to a LAN address) needs `RnsConfig::with_local_network_consent(reason)`, set from the
  user's own answer. Without it, `RnsLink::new` refuses with a message that names the fix. See
  docs/LOCAL_NETWORK.md (quick start first) and docs/PORT_MAPPING.md.
- A host that built AutoInterface or a broadcast or LAN interface before must now pass consent.

Pinned to persist v62.6.0 and leviculum v0.34.0+ciris.6 (v0.34.0+ciris.5 plus leviculum#101's
router port mapping, unchanged except that it is off by default). No wire break, no migration.
Router port mapping and every other local-network use now need the user's consent, recorded
by the host in one switch.

## Added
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


## Changed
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

# v47.2.3: direct-link timing, and a code dial learns whose node it reached; persist v62.5.3

47.2.3 is pinned to persist **v62.5.3** by tag (CIRISVerify `v23.15.0` and CIRISKernel 0.6.22
unchanged). No wire break: `OWNER_ROWS` is a new request kind, and a 47.2.2 node refuses it as
unknown, which the dialler counts `mesh_owner_rows_not_got`.

**For hosts.**
- A person's node and a seat both take this release.
- A host with its own `StorePort` inherits `own_owner_rows` and `admit_peer_owner` as
  `Unavailable`; the persist adapter answers both.

## Fixed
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

## Changed
- **Persist v62.5.3** (seat gathers keep the rows they load). No API change, no migration.

# v47.2.2: a link goes direct only after the node's person accepted the contact; persist v62.5.2

47.2.2 is pinned to persist **v62.5.2** by tag (CIRISVerify `v23.15.0` and CIRISKernel 0.6.22
unchanged). Nothing on the wire changed: a 47.2.2 node and 47.1.x nodes are peers.

**For hosts.**
- A person's node takes this release, not 47.2.0 or 47.2.1: those go direct with anyone who can
  reach an announced node through a relay, which shows that node's public address before its
  person accepted the contact.
- A seat is not affected by that defect and may stay on 47.2.1.
- A direct link now needs both people to have chosen each other. The requester proposes when
  it adds the contact; the responder refuses (`direct_request_refused_no_standing`) until its
  person accepts, and then proposes itself.
- A host with its own `StorePort`: `may_show_route` is gone and `may_go_direct` replaces it.

## Fixed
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

## Added
- **Why a link is not proposed on is counted.** At attribution the direct-link core counts the
  link's path: `direct_link_seen_forwarded` (the only kind proposed on),
  `direct_link_seen_neighbour`, `direct_link_seen_direct`, `direct_link_seen_unknown`. A
  proposer whose own store cannot say counts `direct_standing_waiting` each time it asks.
  Before, a node that never proposed counted nothing at all.

## Changed
- `StorePort::may_show_route` is gone; `may_go_direct` takes its place with a different
  meaning. A host with its own store port answers the new question or inherits the default
  (`may_show_address`).
- **Persist 62.5.2** (`ask::reads::may_show_address`; `may_show_route` unchanged and no longer
  a gate).

# v47.2.1: a person who does not announce gets their mail at a seat; persist v62.5.1

47.2.1 is pinned to persist **v62.5.1** by tag (CIRISVerify `v23.15.0` and CIRISKernel 0.6.22
unchanged). Nothing on the wire changed: a 47.2.1 node and 47.1.x nodes are peers.

**For hosts.** Take this release, not 47.2.0, on a seat.
- 47.2.0 refuses the mail claim of a person who does not announce, and holds their mail for
  good (fixed below).
- On a seat that holds a thousand nodes, 47.2.0 still paid a full route read for every dial
  made while the store was changing, and re-read every refused row on each re-ask pass.

## Fixed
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

## Changed
- **Persist 62.5.1.** Three store reads a seat repeats are cheaper, with no change to what
  they answer:
  - `node_at` (which node stands at a destination, asked by every dial) looks only at the
    nodes that hold an occurrence at that destination, one or two, where it read every node's
    route (about 1,300 on a seat). It stays cheap while the store is changing, which the dial's
    own kept answer (47.2.0) does not cover.
  - A row is hashed once when it is loaded and kept until it changes; it was hashed on every
    read from every path.
  - A re-ask pass re-reads only the rows that changed since the last one.

# v47.2.0: direct links work on the real store, and a seat stops paying for work nobody asked for; persist v62.5.0

47.2.0 is pinned to persist **v62.5.0** by tag (CIRISVerify `v23.15.0` and CIRISKernel 0.6.22
unchanged). Nothing on the wire changed: a 47.2.0 node and 47.1.x nodes are peers. Persist
62.5.0 adds the read direct links need (`ask::reads::may_show_route`) and removes the store work
a seat repeated for every feed page: the bundle lineage is read once, and one scan and one
audience context are shared by every caller until the store changes. It adds one migration
(V307, a store generation).

**For hosts.**
- Set a facilitator (`RnsConfig.direct`, `WireConfig.direct`) or no pair behind NAT goes direct.
  Nothing else is needed: the runtime names the node to the direct-link core.
- The load lever on a feed walk is now a wait, not a smaller page. The token
  `mesh_load_page_lowered` is gone; `mesh_load_page_paused` replaces it.
- Renamed: `ShedPlan::page_cap` is `page_pause_ms`, `ShedPlan::of` takes the tier alone,
  `DriverPulse::page_cap` is `page_pause_ms`.
- A seat's counter totals are right however many peers it has met; before this release they
  silently stopped counting new peers' sessions at about 300 peers.
- On a seat that holds more than 1,024 rows a stranger may not have, set
  `driver.replicate.max_withheld` above that count and `reask_max_interval_ms` to minutes
  (CIRISEdge#1093): a re-ask of an overflowed set still re-walks the whole feed.


## Fixed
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

# v47.1.3: relayed strangers are not dialled, late rows are taken, recipient claims are checked; persist v62.3.2

47.1.3 is pinned to persist **v62.3.2** by tag (CIRISVerify `v23.15.0` and CIRISKernel 0.6.22
unchanged). Nothing on the wire changed: a 47.1.3 node and 47.1.x nodes are peers. Persist
62.3.2 pages a person's owned node's key record and route with the person's rows, so a contact
added through a forwarder can reach the person's node (CIRISServer#949).

**For hosts.** A node no longer dials a destination merely because a relay announced it
(`DialAnnounced::DirectOnly` is the default). Call `MeshHandle::want_peer` for every node you
need a link to behind a relay: room members' nodes, contacts' nodes, the person's other devices.


## Changed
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

## Added
- **`MeshHandle::set_owned(bool)`**: a node claimed after its start holds mail for recipients
  that are away from then on, with no restart. `MeshConfig::owned` was read only at the start,
  so a seat claimed later refused (`mesh_mail_refused`) until it was restarted.

## Fixed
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

# v47.1.2: persist v62.3.1 (seat CPU after restart)

47.1.2 is 47.1.0 re-pinned to persist **v62.3.1** by tag. No edge code changed; the wire is unchanged.

## Fixed
- **A seat no longer spends an hour at full CPU after a restart.** Persist 62.3.0's same-self
  audience check (`node_of_same_owner`) walked the owner and person of every key in a row's
  audience for every row and peer, about 490 directory calls per row against 27 at 62.1.1.
  Canonical-1 ran all four cores for about an hour after it rolled to 47.1.0. Persist 62.3.1
  reads each peer's standing once per audience context, below 62.1.1's cost. Edge's adapter
  loads a fresh context per page, so it needs no change.

# v47.1.0: files over 1 MiB, and room key grants in the rc23 shape, on persist v62.3.0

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

## Files: Added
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

## Files: Changed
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

## Files: Fixed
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

## Room key grants: Added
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

## Room key grants: Changed (host API)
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


# v47.0.3: persist v62.1.1, and the fixes found in the 0.6 rollout

47.0.3 is 47.0.2 re-pinned to persist **v62.1.1**, with fixes found in the 0.6 rollout. Persist
v62.1.1: a node no longer reads itself unowned after a half-voiced addressed row lands
(CIRISPersist#1315), and a private room's file reaches its members' nodes over the blob plane
(CIRISPersist#1312). CIRISVerify `v23.15.0` and CIRISKernel 0.6.22 (through persist) are
unchanged. Nothing on the wire changed: a 47.0.3 node and 47.0.1 / 47.0.2 nodes are peers.

## Fixed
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

## Changed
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

## Known limits (unchanged from 47.0.2, plus)
- **A person's new device does not yet get a private room's earlier epochs** (#1085). Built,
  and held for the grant shape the Constitution ruled at rc23 (CC 3.3.2: a grant is addressed
  to the voice with a `recipient_key`), which needs a persist release.
- **Files over 1 MiB** wait on persist 62.2's file reads (edge 47.1.0).
- **A dialler never on the far end's call roster** is no longer barred after two refusals: it
  re-dials about every 8 s, one link at a time, while its call wants that peer.

# v47.0.2: a replication session survives one row's audience fault

47.0.2 is 47.0.1 with one replication fix. Pins are unchanged (persist `v62.1.0`, CIRISVerify
`v23.15.0`, CIRISKernel 0.6.22 through persist). A 47.0.2 node and a 47.0.1 node are peers.

## Fixed
- **A replication session no longer ends on one row's audience read.** When the store answered
  an audience read (may this peer be sent this row?) as corrupt, the session to that peer
  ended for good while its link stayed up: rows stopped in both directions while sealed mail
  and calls went on. On code-linked pairs this stalled chat in about one run in five. Such an
  answer is now about the rows asked: those rows wait and are asked again when the store
  changes (`mesh_driver_audience_fault`, wait `audience_read_fault`), a faulted page is asked
  again row by row, and the session goes on. Every corrupt answer that still ends a session is
  logged with the store's own words.

## Known limits (unchanged from 47.0.1, plus)
- **A private room's file bytes do not cross nodes over the blob plane** at persist v62.1.0:
  the blob gate never places a node in a private room's audience (CIRISPersist#1312). Files of
  at most 16 KiB ride in their row and cross.

# v47.0.1: MLS rooms, disclosures and the bulk link, on persist v62.1.0

47.0.1 is the release Server 0.6.0 is built on. It is pinned to persist
`v62.1.0` and CIRISVerify `v23.15.0` by tag, with CIRISKernel 0.6.22 through persist, and
follows the Constitution's text at v1.0-rc23-pre17. **A 47.0.1 node is not a peer for a 47.0.0
node:** persist 62.1.0 and 62.0.4 refuse each other's trace rows, and the MLS rows changed
shape. Run 47.0.1 on every node that takes part.

## Added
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

## Fixed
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

## Known limits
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

# v47.0.0: a clean mesh

**47 is a clean mesh: no JSON and no JCS between nodes, and a signed row is opaque bytes the
store hands over and takes back unchanged.** It is built on persist v62.0, CIRISVerify 23.9.0 and CIRISKernel 0.6. No older peer is
supported: a 47 node does not talk to a 45 node. 46.0.0 was never tagged or released; its one
change, the removal of the store-and-forward queue, is part of 47.0.0 and is listed below.

## Removed (API break)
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

## Changed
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

## Added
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

## For hosts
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

# v45.3.1 — a member no longer reads a capped peer's queue as its own

A relay in a call with a capped publisher read the publisher's slow confirmations as its own
uplink backlog, throttled itself and dropped its listeners; after the cap lifted, budgets climbed
back slowly. Now a node needs two of its links to agree before it calls its own uplink backed up,
and the budget cuts to just under what the uplink delivers (estimated from how fast the
backlog grows) and probes back up quickly, instead of sawtoothing far below the cap. Found by the
server's call matrix; tuned on model R35.

# v45.3.0 — calls through a capped uplink stay live and come back

Detail in CHANGELOG.md. Builds on leviculum v0.34.0+ciris.5; persist and Verify unchanged.

- **A node reads its own uplink's backlog** and keeps one sending budget for everything it
  sends: call control first and never held, then audio, then video, then everything else. Room
  removals, revocations, keys, halts and other rows that change who may see what are never held
  behind video; bulk always gets a share and never arrives in a burst.
- **Nothing is sent, delivered or relayed once it is past 800 ms old** (the live-media staleness
  budget): a listener hears late media as a gap, not seconds behind the room.
- **A relay judges what it forwards chunk by chunk.** The marker that says where a video frame
  ends is sealed end to end, so a relay cannot see frame boundaries: when it must hold or drop
  media it does so per chunk, and one lost chunk can cost a listener the whole frame.
- **Video recovers at once after a stall:** edge tells the app (`keyframe_wanted`) when its own
  video resumes after held frames, and the app's encoder sends a fresh picture.
- **More NATs connect directly:** a node now learns what kind of NAT it is behind from two
  observers on the canonical (its dial port and the next one), so the direct-path punch can aim.
  The canonical must publish and allow that second UDP port.
- **A relay is kept only on the publisher's own word.** When a publisher's uplink queues, its
  relays have nothing fresh to pass on; a listener keeps such a relay only while the publisher's
  signed word says its media is late (a signed backlog stamp, or a stale chunk the publisher
  signed). A relay's own claim counts for nothing, so a relay that lies about its upstream and
  sends nothing is dropped within the usual silence bound, and one that holds media back to make
  it look stale is dropped within seconds. Listeners that moved to a relay come back to the
  publisher once its uplink clears.
- **Scheduling inside the Reticulum layer** (leviculum ciris.5): control and removals leave
  before media, audio before video, stale media is dropped in the queue, and bulk keeps a share.
- **Logs that say why:** `RUST_LOG=ciris_edge::alm_decision=debug,ciris_edge::stamp=debug`
  shows every relay decision and every backlog stamp (key ids only).
- **Known:** audio on a capped uplink is not yet re-measured with the scheduler; a publisher
  clock that steps back and stays reads late until the room's key changes; a small bulk row
  behind large transfers waits for them at the bulk share.

- **One address rule for direct links:** a node proposes, answers and escalates a direct path
  only with a known peer that shares a room with it or that it names as a contact, and never
  while anonymous, and it re-reads the rule whenever that standing changes. **Behaviour change:**
  `direct_link_accept = identified_only` now behaves as `room_peers`.
- **Peer reach.** `Edge::peer_reach(node_key_id)` answers whether this node can reach a peer
  now, and how: `Live`, `Dialable`, `Unreachable` (exactly the #971 undialable check) or
  `Unknown`, with the link's last inbound age, the path and its hops, the transit pair, and
  whether the link is direct. Exposed through PyO3 and UniFFI.

# v45.2.1 — a call follows its room, and every build lane compiles

**2026-11-25.** **PATCH.** Pins unchanged: persist v61.4.4, CIRISVerify v22.2.4, leviculum
v0.34.0+ciris.4. No migration, no wire change. Detail in CHANGELOG.md.

- **A call follows its room's group.** A member who joined a call a moment before their app
  applied a membership change (someone was just added or removed) sat one step behind the others
  for good: the call's addresses come from the group's epoch, so it dialled addresses nobody
  listened on, and only restarting the app cleared it. Six nodes joining at once did not form a
  call in two minutes. A call now reads the stored group every 250 ms and rolls to it (measured
  under a quarter of a second), then redials every member; a failed roll is counted
  (`av_call_roll_failed`) and logged, never swallowed.
- **A publisher whose only direct listener is gone takes the next one back, even while it
  relays for others.** The rule for that case was switched off by any other commitment on the
  uplink, a relayed standby for another member included, so about one time in four the member
  that should have been taken back was refused for some 30 s. Relay work no longer blocks it;
  the publisher's own other streams still keep their room.
- **A member who drops out is read as lost.** An app that dropped a call without leaving kept
  answering on the call's address, and since 45.2.0 its peers redialled it and held that link for
  good, so it was never reported lost. A dropped call now leaves its addresses and closes its
  links, and a link that arrives for a call a node is not in is closed, not left open. To be read
  as having LEFT, an app still calls `leave_with`.
- **A room that cannot be refreshed still opens** from the handle already held (counted and
  logged), where it would have refused every open.
- **Every build lane compiles.** v45.2.0's own CI failed four lanes: a feature gate had come off
  the leviculum link module, so a build without the Reticulum transport did not compile. Builds
  that enable it (CIRISServer's) were not affected.
- Calls remain supported for up to four members; six and more are the work of 45.3.
- **Known, and measured on this release: through a capped uplink, media arrives late.** With one
  member's whole uplink capped at 250 kbit/s in a four-member call, every link stays up and about
  84 % of that member's frames are delivered, but half of them more than 6 s after they were sent
  and one in twenty more than 11 s after (the server's matrix on 9a810d2; the kernel queued about
  11 s and dropped nothing). Edge queues media it cannot send where it should drop what is already
  stale, and a receiver judges a frame's age from when it arrived, not from when it was sent.
  Uncapped calls are unaffected (1 to 2 ms). Pacing with control first, and age judged end to
  end, are the first work of 45.3.

# v45.2.0 — group calls on member relays

**2026-11-25.** **MINOR.** Pins: persist v61.4.4 by tag (`ciris-persist==61.4.4`, commit 5ef264f3),
CIRISVerify v22.2.4, leviculum **v0.34.0+ciris.4** (was v0.34.0+ciris.3). No migration. Call
control gains frames and events; nodes on 45.1.x keep working in calls as before. The host-facing
call and relay tokens are frozen for 45.x in `docs/calls_relay_tokens.md`. Detail in CHANGELOG.md.

- **A call's members forward for one another.** Every call runs the tree controller: a publisher
  starts with two direct children and widens as its uplink shows room, members beyond that hear it
  through a member relay, and servers never relay call media, audio included. Each host decides
  whether its member relays (`CallOptions::relay`); a room where nobody relays still hears every
  publisher directly, with no gap.
- **A weak uplink sheds, and recovers.** A stalled uplink keeps one direct child and the rest are
  relayed (heard about 90 % through a 90 s cap). A kept child that is lost mid-cap is replaced in
  about 5 s. When the cap lifts the publisher re-opens by probing, one child every 10 s once its
  uplink has drained, and every member is back direct in about 35 s (it was more than 70 s). Under
  a cap that stays, its probes get rarer (up to 32 s apart).
- **Receivers move themselves.** A receiver whose media arrives 300 ms late moves to a relay; one
  whose own downlink is the slow part does not.
- **Nothing in a call waits on the host.** A member whose app stops reading frames (backgrounded,
  a busy UI) keeps answering control, keeps its parent and keeps relaying; what its host missed is
  counted (`av_frame_dropped_host_not_reading`). A control frame the transport delivered is never
  shed with media.
- **A slow acknowledgement is not a dead link.** Under a capped uplink the one child a publisher
  still fed saw its sends go unacknowledged for three seconds and retired its direct path to the
  publisher, cutting everyone behind it off for up to 14 s. A link whose peer is plainly alive
  (its media arrived within 2 s) is now kept, and still ends at 30 s if the peer truly stopped
  acknowledging (`link_stall_held_peer_alive`).
- **A publisher sheds a child only on a congestion verdict**, never because another stream it
  relays admitted someone; and a child it shed does not ask it straight back.
- **Direct links:** leviculum v0.34.0+ciris.4 brings port prediction, many-socket punches, a
  second observer and nomination with a shared secret; its Channel keeps a link through a queue
  (per-attempt receipts, a learned timeout held to the stale bound, RACK loss detection, pacing
  from the path's minimum round trip, a path move judged by the old path's round trip).
- **`README.md` says why each piece exists**, in plain words, with the Constitution, CEWP and the
  kernel linked.
- **Changed with leviculum v0.34.0+ciris.4:** a device answers a direct-connection request only by
  probing a helper server (facilitator) of its own, never one the other side names. A device with
  none named, or with proposing switched off by its operator (which resolves none), no longer
  accepts direct connections.
- **Supported size: calls of up to four members.** Measured on the server's capped-uplink matrix
  (one member's whole uplink capped for 90 s, one run per cell): at four members every bar passes
  at 250 and 300 kbit/s (no link torn down, no gap, 85 % and 96 % heard through the cap, everyone
  back direct within about 30 s of the lift). At six members a capped uplink still tears links
  down and about 81 % is heard at 300 kbit/s, and one six-member call did not form when everyone
  joined in the same instant. Hosts should limit a call to four members on 45.2.0; six and more
  are the work of 45.2.1.
- **Known, for 45.2.1:** call events to a host that is not reading are dropped past 64 (now
  counted, `av_call_event_dropped_host_not_reading`, and logged once per call); pair-preserving
  delivery follows. Two members that lose the same relay can promote each other for one round
  before admission refuses the second. When an uplink is capped, the first ten seconds lose about
  half of that publisher's media while the shed and the relays settle; after that about 90 % is
  heard.

# v45.1.10 — where the bytes go, who the links are, and Python leaves the release

**2026-11-22.** **PATCH.** Pins: persist v61.4.4 by tag (`ciris-persist==61.4.4`, commit 5ef264f3),
CIRISVerify v22.2.4 (was v22.2.0), leviculum v0.34.0+ciris.3. No migration, and no wire change for
any node on the mesh today. Detail in CHANGELOG.md.

- **Every byte on the wire has a transport and a plane** (`transport_wire_bytes_{in,out}_total`),
  so a seat's egress can be read as replication, resources, shaping, A/V, link control or the
  remainder. The application-envelope counters keep their meaning.
- **Links and peers, for sizing a seat:** `links_active` by transport, distinct identified peers
  over 1 h and 24 h, the top peers by bytes as a bounded salted list, and how long links live by
  why they closed. No address or peer identifier leaves the node.
- **Range fingerprints, step A:** the wire members are read, replication frames are counted by
  kind, and the passive receiver ships **off** (`CIRIS_EDGE_RANGE_FINGERPRINTS_ANSWER=1`).
  Nothing sends a fingerprint yet. The sender, which is what cuts a seat's listing traffic,
  is the next step.
- **A send no longer dies on a pooled link the peer just closed** (#947): it reships once on a
  fresh link.
- **Edge stops shipping Python.** The release is a Rust crate by tag plus UniFFI bindings, 10
  assets where there were 15: no wheels, no `android-wheels.tar.gz`, no `ios.tar.gz` (that one
  was the BeeWare PyO3 build; the native iOS output is the xcframework). The `pyo3` feature
  stays in the crate, tested, because CIRISServer builds it into its own wheel.
- **Verify v22.2.4 and persist v61.4.4**, moved together; `url` 2.5.9 (RUSTSEC-2026-0592).

# v45.1.9 — attribution: why each memo read, and how big each walked set is

**2026-11-21.** **PATCH.** Pins: persist v61.4.3 by tag (`ciris-persist==61.4.3`, commit 157ee52c),
CIRISVerify v22.2.0, leviculum v0.34.0+ciris.3. No migration, no wire change. Detail in CHANGELOG.md.

- **Every memoised read says why it read** (`memo_reads`: hit, joined, miss, ttl, invalidated)
  across the owner, announce, own-set, key-plane and accord-relay memos; the send set extends
  its `advertise` family. So a cost spike reads as "this memo, for this reason", not as "something
  read the store".
- **Gauges for the sets the hot paths walk** (`structure_sizes`): send-set parts, memo sizes, sweep
  cursors, parked signers, store-feed inboxes.
- **persist v61.4.3:** the caller-label cap is 128, so edge's and the server's labels both fit.
- Telemetry only: no memo answers differently (independently reviewed).

# v45.1.8 — a late reply is not lost, and a lost reply is listed again

**2026-11-21.** **PATCH.** Pins unchanged: persist v61.4.2 by tag, CIRISVerify v22.2.0, leviculum
v0.34.0+ciris.3. No migration, no wire change. Detail in CHANGELOG.md.

- **The contact stall of 2026-11-20 (#1020).** A loaded canonical's replies to a peer's rounds came
  after those rounds ended, were dropped as `round_mismatch`, and the canonical had already listed
  past the rows they named. Now the peer keeps a late reply's refs and asks for them next round
  (once per hash), and an abandoned round asks again, once, for what it never got. The canonical
  rewinds its listing to where a lost reply's listing began: only back, never to the beginning.
- **The round-ended line names its round id**, so a late reply can be matched to its round.
- **A link-up that times out is named at INFO** (link, peer if attributed, plane, still up, age;
  20 a minute node-wide), not only counted (#1019).
- Reviewed before tag; the review's two findings (a lock-order inversion, a rollback queue that
  could skip rows) are fixed. Each fix has a witness that fails with it removed.

# v45.1.7 — call telemetry, chat reactions and threads

**2026-11-19.** **PATCH.** Pins: persist v61.4.2 by tag (`ciris-persist==61.4.2`, `tag v61.4.2, commit 213a1c86`),
CIRISVerify v22.2.0, leviculum v0.34.0+ciris.3. No migration. Detail in CHANGELOG.md.

- **`call_legs`: what each live call leg is doing, for the call screen's "?" panel.** One row per
  member, stream and media kind, as `ciris.edge.call.*` series, each its own catalogue row: path
  (`direct` or `relayed`, the relay's key id, carrier, punched, NAT types `unknown` on 45.1.x),
  rtt, bitrate send and receive, frames lost, chunks skipped, jitter, reorder depth and codec.
  Read from `Edge::metrics().snapshot().call_legs`. Live legs only, at most 64 rows, owner-session
  only by Eric's decision, no addresses; nothing new runs per chunk.
- **Chat reactions and flat threads.** `chat_message_reply_in` names a thread's root
  (`replies_to_attestation_id`) and refuses a thread in a thread; `chat_reaction_in` writes a
  `chat:reaction:v1` with the emoji sealed, taken back by withdraw; `reactions_for` reads them,
  earliest per (person, target, emoji). A reply carries a file as a message does. Features `chat:reactions` and `chat:threads`.
- **An agent node proposes direct links through its first bootstrap peer** when no facilitator
  is named and the bundle's is gated (test trust root): calls between members two hops apart
  through the seat get legs.
- **A call leg born on a punched interface reads punched** in `leg_info` and `call_legs`
  (it read `Interface` before).
- **Three `call_legs` corrections from review:** a link forwarded through a punched transport
  peer reads `relayed`; a release or skip at a reorder deadline is published without waiting for
  another packet; send and receive bitrate both count the chunk's plaintext payload.
- **Five more from review:** a revised thread root keeps its replies in one thread; a reaction
  counts only on a message of this room (on its current form); a member-chosen timestamp can no
  longer overflow the jitter maths; a churned stream's loss count is freed; a share's rows name
  its codec.
- **persist v61.4.2:** the capsule proxy routes 34 directory methods it used to refuse, among them
  `list_live_consent_grants_by`. Wire-compatible; ABI 13.
- **Witnessed:** red with each fix undone, green here.

# v45.1.6 — a call starts on every agent install, and a refused wrap is carried again

**2026-11-18.** **PATCH.** Pins unchanged: persist v61.4.1 by tag (`ciris-persist==61.4.1`),
CIRISVerify v22.2.0, leviculum v0.34.0+ciris.3. One additive wire member. Detail in CHANGELOG.md.

- **A split home's call is signed by the node.** On every agent install (agent key ≠ node key)
  `POST /v1/chat/<room>/call` returned 503 `call.plumbing`: the stream was bound by the agent, not
  its publisher, the node. `Edge::node_signer()` is now the node's signer (the host's
  `Edge::set_node_signer` / `EdgeBuilder::node_signer`, else the transport's own, else the Edge's),
  and the call binds and co-scrubs with it. No host change is needed on an agent install.
- **The wrap courier books what the recipient did (CIRISEdge#1014).** It booked a round's end as
  `admitted` though the recipient had refused the wrap (its roster had not landed) and never
  retried. A row is now settled by the recipient's next answer, and a refusal is retried on the
  backoff. A Diff names the offered rows its sender refused and backs off from (`withheld`, only
  for offers of at most 64 refs; a pre-45.1.6 peer ignores it).
- **Witnessed:** a split-home call and a wrap refused before the roster lands, each red at 45.1.5
  and green here.
- **Known:** CIRISEdge#1000, #996, #1002, #1009, #1010, #1012, and the six-node owner-key staircase.

# v45.1.5 — a member's messages in a star room open for everyone

**2026-11-16.** **PATCH.** Pins unchanged: persist v61.4.1 by tag (`ciris-persist==61.4.1`),
CIRISVerify v22.2.0, leviculum v0.34.0+ciris.3. No wire change. Detail in CHANGELOG.md.

- **A minter carries its key-grant wraps to a room member that is not its peer.** persist serves
  a wrap to its recipient only, and in a star room members are not each other's peers, so a
  non-founder's wraps never left its node and newcomers read its messages `not_granted`. The
  wrap courier sends exactly those wraps, each passing persist's `may_receive`, in one ordinary
  round to that member. It is woken by the host's kicks, bounded (6 attempts, backoff from 10 s
  to 5 min) and booked as `wrap_courier_{sent,admitted,refused,gave_up}`.
- **`not_in_audience` is transient, as persist says.** It is indexed on its audience gate and
  released by the room's roster events. The #858 cap still bounds one that nothing releases.
- **Witnessed:** a two-node, non-peer room, red at 45.1.4 and green here (the minter sends only
  the recipient's wraps). The audience refusal witness is also red then green.
- **Known:** CIRISEdge#1000, #996, #1002, #1009, a mesh6 blob-fetch miss (to be filed), and the
  six-node owner-key staircase (to be re-measured).

# v45.1.4 — a new node reaches its seat, and a member's early row lands

**2026-11-15.** **PATCH.** Pins unchanged: persist v61.4.1 by tag (`ciris-persist==61.4.1`),
CIRISVerify v22.2.0, leviculum v0.34.0+ciris.3. No wire change. Detail in CHANGELOG.md.

- **A new node back on a second transport identity is not locked out of a seat**
  (CIRISEdge#1004, seat side). With no Key row for the node, the seat could not confirm that the
  second identity owned the key, kept the first-come Advisory bind, and tore down every link
  from the new identity before its Key row could land. On `UnknownKeyId` the seat now accepts the
  announce's own fingerprint-and-signature ownership proof (Stage 1's #636 proof). It is used
  only over a resident that is not Rooted, so Rooted routes keep the #337 protection unchanged. A
  stale announce from another identity no longer refreshes the resident's LRU stamp.
- **A recovery round no longer starves a node's own Key** (CIRISEdge#1005, node side). It
  replaced the tick's ordinary round. A contact key re-queued every pass made every tick a
  recovery round, so the node's own rows were never offered. The ordinary round now follows it in
  the same tick, at most one round timeout more. Recovery rounds are booked apart
  (`recovery_rounds`), never as "first sync complete".
- **A member's row that beats their acceptance lands once it arrives** (CIRISEdge#1006).
  `not_a_community_member` / `not_a_family_member` are transient again. With `retry_after_roster`
  they are indexed on their group's audience gate, so the roster or widening that lands (through
  the choke, the local widener or `RosterLanded`) re-asks the row at once. A writer who really
  was removed still falls to the terminal schedule at the transient cap.
- **Witnessed:** three witnesses, each red at 45.1.3 and green here: a loopback seat, a scheduler
  round, and a three-person star room. There are unit witnesses for a roster supersede, the
  family plane, the first roster and the cap bound.
- **Known:** CIRISEdge#1000, CIRISEdge#996, CIRISEdge#1002, and owner keys reaching a six-node
  room in about 600 s. #1005 may have been that staircase's cause; it is to be re-measured on
  45.1.4.

# v45.1.3 — a node's responder no longer wedges

**2026-11-14.** **PATCH.** Pins unchanged: persist v61.4.1 by tag (`ciris-persist==61.4.1`),
CIRISVerify v22.2.0, leviculum v0.34.0+ciris.3. No wire change. Detail in CHANGELOG.md.

- **A task holding a sweep permit no longer asks for another** (CIRISEdge#998). A stranger's
  announced-testimony Pull held its permit across a walk that could take a second one; two such
  Pulls held both permits and waited for each other. The store feed and the key-plane listing
  park behind the gate while holding their locks, so every responder on every plane on that node
  waited too. In six-node harness runs that lasted minutes; the production seat showed only
  stalls up to 4.5 s. The permit is now taken around the paged store read only.
- **A peer added after start counts into the host's metrics.** Before 45.1.3 every coordinator
  added after the runtime started had no metrics bag, so on a server-composed node, which starts
  with no peers, the initiator-side replication counters read zero. Those are served from
  pushes, `replication_io`, first sync and the peer's wire level. This predates 45.1. Served
  means rows sent, pushed or delivered, once each.
- **Debug builds guard the class:** a nested permit acquire panics under test and logs an error
  naming both sites otherwise.
- **Witnessed:** a deadlock witness red at 45.1.2 (first of 50 attempts) and green here, and a
  guard witness; the full integration gate ran in debug with the guard live.
- **Known:** CIRISEdge#1000 (a responder step has no deadline of its own), CIRISEdge#996 (A/V
  relay-leg loss under CPU contention; relay is off on the server), and owner keys reaching a
  six-node room in about 600 s (the key-plane memo's revalidation; after the v62 refactor), and CIRISEdge#1002 (an initiator
  round's opening step runs outside the round timeout).

# v45.1.2 — rooms of three or more read their history

**2026-11-14.** **PATCH.** Pins: persist v61.4.1 by tag (exact, Python too:
`ciris-persist==61.4.1`), CIRISVerify v22.2.0, leviculum v0.34.0+ciris.3. Detail in CHANGELOG.md.

- **Python hosts install `ciris-persist==61.4.1`**; a 61.4.0 wheel is refused at init.
- **A body sealed before a newcomer held its author's key now opens** (persist 61.4.1,
  CIRISPersist#1271: acts-for-author binding, heal on read, no migration).
- **A one-chunk blob with two routable holders is fetched once**, instead of the endgame's
  duplicate striking both holders out within milliseconds.
- **A pull with nobody to fetch from parks** and is woken by its room's scope install (read
  through the scope address table's generation, because the scope lifecycle is host-built) or by
  a holder claim for its blob; the park register is bounded at 256 by default and counts drops
  (`blob_pull_refusals[park_register_full]`).
- **Consecutive failed route fetches back their destination off** (CIRISEdge#993): the first
  failure is free (the E1 / #964 one-retry contract), then 5 s doubling to 5 min; cleared by a
  successful fetch or a verified announce (`link_seal_route_fetch_backed_off`).
- **Known:** CIRISEdge#996 (A/V relay-leg chunk loss under CPU contention, present at 45.1.0; relay
  is off on the server), and owner keys reaching a six-node room in about 600 s (the key-plane
  memo's revalidation; after the v62 refactor). And CIRISEdge#998: in six-node runs one node's
  replication responder can wedge for minutes while its initiator keeps running (present at
  45.1.0); the next fix on this line.

# v45.1.1 — the persist pin by tag

**2026-11-14.** **PATCH.** Persist is pinned by its tag `v61.4.0` instead of by rev `0568ebf3`.
It is the same commit, so nothing a host runs changes. A consumer that pins persist by tag now
resolves a single persist source. Everything in v45.1.0 below applies unchanged.

# v45.1.0 — the long-term support line: two wheels that never hang, quorum rooms that widen in the mesh, the seat's counters

**2026-11-13.** **MINOR. LTS** for a mesh of at most 100 nodes, until the persist v62 refactor;
bug fixes only after this tag. Pins: persist v61.4.0 (exact, Python too:
`ciris-persist==61.4.0`), CIRISVerify v22.2.0, leviculum v0.34.0+ciris.3. MSRV 1.92.

**Consumer notes** (detail in CHANGELOG.md):
- **The persist requirement is `ciris-persist==61.4.0`**; any other wheel is refused at
  `init_edge_runtime` with `capsule_version_skew`. Migrations V214 and V215 (the cosign hold
  tables) run at the first open.
- **Two-wheel hosts no longer hang (CIRISEdge#988).** Every store view runs inside persist's
  library through the ops proxy; edge never runs its own copy of persist's store code on the
  wheel's backend. Init refuses a persist without the ops capsules. Before: v45.0.2 + persist
  61.2.3 failed 12 of 12 witness runs and hung 9 of 320 reproduction runs. After: 80 of 80 and
  0 of 320 on local builds, 20 of 20 and 0 of 80 with the persist 61.4.0 tag-CI wheel.
- **Trust reads no longer fail open through the proxy (CIRISPersist#1268)**, and a read that
  persist answered with its timeout fallback is never kept.
- **Quorum rooms widen and remove inside the mesh (persist #1252).** Cosign rows are decision
  rows; an act has one ref across versions; a `withdraws` that arrives first waits for its target.
- **The responder's line reads `refused: N, duplicate: D, rejected: R`**; `refused` keeps its old
  meaning for this release.
- **Seat counters**: advertise rows by class and arm, round openers, replication rows and bytes per
  plane, peer activity and link up/down by class, first sync, wire level, and persist reads by
  caller (complete in a single binary only; across two wheels only edge's side of the capsule, until
  CIRISPersist#1270). **No seat CPU saving is claimed**; the
  counters are what this release buys for the seat, and measurement follows.
- **Out, kept for after the refactor:** the held-inert store, the shared first-contact page, the
  key-plane memo fix, the push filter (F3), the narrowed first-contact read.

# v45.0.0 — video in room calls, the fewest store reads, a late joiner's history, exact pins

**2026-11-10.** **MAJOR.** Pins: persist v61.2.2 (exact, Python too), CIRISVerify v22.2.0
(rusqlite 0.41.1 / libsqlite3-sys 0.39.1, RUSTSEC-2026-0459 cleared), leviculum v0.34.0+ciris.3.
MSRV 1.92.

**Consumer notes** (detail in CHANGELOG.md):
- **BREAKING: exact persist pin, `ciris-persist==61.2.2`.** Edge loads only the persist capsule it
  was built against (capsules are named `@<persist version>` since CIRISPersist#1242); any other
  wheel is refused at `init_edge_runtime` with `capsule_version_skew`. A server pins the same
  version.
- **BREAKING: `hybrid_policy` accepts `"strict"` only** (CIRISEdge#957); anything else is
  `verify_policy_violation`.
- **BREAKING: `membership::WidenOutcome::NeedsCosign`.** A widening one voice short of the room's
  protocol is this outcome, not an `Err`; an exhaustive match adds the arm. Counts wait on
  CIRISPersist#1250.
- **BREAKING: the bundle path is on by default (#881, CIRISEdge#971).**
  `enable_bundle_bootstrap_peers` is gone; opt out with `disable_bundle_bootstrap_peers: true`. A
  default node asks each held bundle seat for its required set by subject Pull, never a whole-plane
  diff.
- **`Edge::arm_room_groups` (CIRISEdge#970)** arms room groups once on a running Edge, so calls work
  on agent-hosted nodes.
- **The fewest store reads (CIRISEdge#971).** An idle round reads nothing: the receive diff answers
  from an in-memory holdings index, key-plane listings are cached under a per-listing read budget,
  and every edge store read names its caller (CIRISPersist#1235). Levers:
  `BridgeConfig::holdings_index` (env `CIRIS_EDGE_HOLDINGS_INDEX=0`), `holdings_audit_every`,
  `feed_probe_spacing`. Gauges: the `holdings_index.*`, `holdings_index_gauge.*`,
  `sweep_permits.<site>`, `bundle_pull.*` and `replication_reach` families.
- **A host that writes to the store behind edge must follow the write with a kick
  (`round_now`/`round_now_all`) or `note_local_write(s)`, or its rows reach peers up to 5 s
  later; use `note_local_write(s)` where decision-row events matter** (CIRISEdge#971, the feed's
  probe spacing).
- **A late joiner gets its groups' history** (CIRISEdge#968), and the #968 contact waits A and B
  are gone (a local write reaches the next round; a dropped first round is asked again soon).
- **A named shaping class is the device, not the opt-in** (CIRISEdge#969): `home` / `phone-*`
  shape layer links only unless `shaping_opt_in` (or `shaping_opt_in_cellular`) is `True`;
  `shaping_set_device_state` keeps an opt-in the call leaves out.
- **A/V media rides unordered datagrams** (leviculum#102), with the node-wide lever
  `set_av_datagrams_enabled` (default on, gauge `av_datagrams_enabled`).
- **A node that is someone's occurrence and has no owner-binding at the holder is no longer
  listed to strangers** (CIRISEdge#971, CC 5.4.6). Its `IdentityOccurrence` and
  `TransportDestination` rows reach the node itself, the identity it is an active occurrence of,
  that identity's owned nodes and that identity's other active occurrences. Anyone else is booked
  the new withhold token `identity_row_occurrence_unowned`. Agent and user keys are not narrowed
  (CIRISEdge#897). A host that reads the withhold ledger by token must add this one. A node whose
  route should be public needs its owner's announce (`POST /v1/federation/announce`).
- **A host that drives its own `InboundRouter`** now gets the #968 re-ask: a round whose reply was
  dropped unattributed runs again when the peer attributes.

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
- **leviculum v0.34.0+ciris.3:** `LinkHandle::try_send_seq` (and `NodeCore::send_on_link_seq`)
  returns the Channel sequence a message went out under, and the new `LinkSeqStats` (via
  `ReticulumNode::link_seq_stats`: `last_sent_sequence`, `oldest_unacked_sequence`,
  `delivered_through(seq)`) proves that message and everything before it were delivered; edge uses
  it for the leave / replace / end_stream bindings. `LinkStats` is unchanged, there is no wire
  change, and the `send_on_link` error mapping is unchanged.

**Known limits:**
- A round started before a peer's replies can be attributed still waits out its 15 s timeout, once
  per new device (CIRISEdge#977).
- A row released at a node that only responds on that plane is asked for again only when the
  offering peer next lists it (CIRISEdge#978).
- A device's owner Pull to a bundle seat delivers a sibling node's occurrence only once the seat
  holds the device's root acceptance and the device holds the owner's binding of that sibling. Both
  are Attestation-plane rows the bundle Pulls do not carry; they arrive by the consent path
  (CIRISEdge#979).

# v44.1.2 — FountainHoldingClaim retired from the wire

**2026-11-09.** **PATCH** on the LTS line. Pins are unchanged from v44.1.1: persist v61.0.5,
CIRISVerify v22.0.0, leviculum v0.34.0+ciris.1. The wire vocabulary is **v1.0.3** (CC rc17 a08db38).
Its one change retires a kind nothing in production emits, so no deployed peer loses traffic.

**What server must do:**
- Re-pin its wire-vocabulary gate to `e0ffb58b0f15938c186f6a4eaa0fbf7393a8a10b9d18378e56b658c25f85a2b6`.
- Move the `bench-results` mesh benchmark off `holonomic::swarm_rarity::{FountainHoldingClaim,
  HOLDING_CLAIM_DOMAIN}` and `FountainSwarmRuntime` in 0.5.246. They still build on 44.x and are
  removed on the next line that may break.

- **Rejected at decode** (CIRISEdge#959): an envelope naming `FountainHoldingClaim` fails the typed
  envelope decode as an unknown kind, is dropped by name (`retired_wire_kind`), and never reaches
  dispatch, the converged view or a swarm runtime.
- **The converged view reads converged-to-nothing.** Its only feed was that kind. The readers stay
  as public API.
- **Python requires `ciris-persist>=61.0.5,<61.1`** (was `<62`). Some capsules read persist's Rust
  layout with no ABI check, and 61.1.0 adds trait methods, so a pip pairing with it could misdispatch.

See CHANGELOG.md for the detail.

# v44.1.1 — the 1,400-byte shaped frame, contact first

**2026-11-09.** **PATCH** on the LTS line. Pins are unchanged from v44.1.0: persist v61.0.5,
CIRISVerify v22.0.0, leviculum v0.34.0+ciris.1. No wire break. A v44.1.0 peer offering a 16 KB frame
agrees at 1,400, because the agreement takes the smaller frame.

**What server may do:**
- Pass a code's PQC commitment through `contact::resolve_contact_with_commitment` and
  `contact::discover_with_commitment` (CIRISEdge#964). The old calls are unchanged and pass none.
- Turn canonical shaping back on (`CIRIS_DEVICE_KIND=server`). Shaped first contact is now about
  5.5 s relayed at `server`, down from 65.6 s.
- Read the new gauge `direct_link_request_held`.

- **The shaped frame is 1,400 B** (CIRISEdge#963, CC 5.4.3 rc17 a3dd97a; measurements in 6563fd6).
- **Contact rows leave first** (CIRISEdge#962), with sync guaranteed at least one real frame in four.
- **A code's PQC commitment binds a fetched key record** (CIRISEdge#964, CC 5.3.3.5 item 6). This is
  the additive half; refusing with no anchor waits for the v62 handshake.
- **A direct-link proposal that arrives before its room is held for up to 4 s**, instead of costing
  60 s with no direct leg.
- **macOS test instruments corrected:** the establish budget, the suspend suite's TCP table, and A/V
  backpressure.

See CHANGELOG.md for the detail.

# v44.1.0 — what moves to a peer

**2026-11-08.** **MINOR** on the LTS line. Pins persist **v61.0.5** (048f0993), CIRISVerify v22.0.0 and
leviculum **v0.34.0+ciris.1** (cfe450ec). Python requires `ciris-persist>=61.0.5,<62`.

**What server must do:**
- Mirror `SERVE_ADVERTISE_POLICY_HASH` = `14aedf2590745dbac03b9f1f859085c43ead0ce0c67e46d10321d88257aded09`.
- Take the `no_route` outcome in `replication_round_outcomes_total`, and handle `RoundEvent::NoRoute`
  anywhere it matches exhaustively.
- Set `ReplicationRuntimeConfig::recognised_seats` from `Edge::recognised_seats()` on a Rust host. The
  PyO3 path sets it. Without it a node reads seats from the directory alone.
- Build the shaping policy with `ShapingPolicy::for_device`.
- Pull the leased levers (`pull_shed_lever`, `walk`, `page`, `bulk`). A lever left alone sits at 0.

- **No walk in the read path.** A person-store fixture of 11k rows took 233 s to `keyed` in both
  directions, and read the store 480 times.
  - **The 233 s was the walk.** An invitation names its invitee only in `subject_key_ids`, which no
    index reads, so it reached the peer when the peer's walk reached the tip, a page a round. This
    node's own proposals, acceptances and declines are now required reads, by author.
  - **A peer that is neither a seat nor its owner's has no walk.** It starts at the tip, 60 s back so
    that a row written just before its link came up is a new row, and reads new rows from there.
    History is one full page a minute (`history_page_every`), and a plane that fits one page reads as
    before. Every row is still reached: a row older than the margin that no index reads, such as a
    third party's invitation written while the peer was away, waits at most `rows / 1024` minutes.
    Past its first round a contact costs one plane read a round, whatever the plane's size.
  - **What names the reader moves at any age.** The required read takes grants, key grants and roster
    events on their own pages, so a flood of rows naming a peer cannot push them off, reads a grant's
    `withdraws` through the grant, and reads the record and roster events of each group the peer is in
    when that set changes. A third party's `membership:proposal:v1` naming the reader, the one row no
    `to(...)` read reaches, is read by subject through persist 61.0.5's
    `list_attestations_naming_by_dimension`, newest first from the head every round within a 256-row
    budget, so it moves on the first round at any age.
  - **The 480 reads were mostly a scan.** `membership::pending_proposals_for` walks the plane, and a
    host polling a pair room called it about 1.6 times a second. `chat::pair_proposal_for` now reads
    the room's index through `membership::pending_proposal_in`. The inbox still scans: nothing
    indexes a row by subject (a persist ask).
- **One tokio and one sqlite per process.** On a PyO3 host edge's calls run inside a runtime edge
  owns, so edge's copy of persist code never spawns on a runtime persist's `.so` built (a linux +
  postgres SIGSEGV in every edge-runtime script, CIRISPersist#1231 for the root). A source-built edge
  on Linux binds persist's bundled sqlite (CIRISEdge#50 class); a release wheel already shares it and
  the preload is a no-op there.
- **The onion relay's replay set is a bounded hold** (CIRISEdge#955, CC 5.3.3.5 E1 rule 9): at most
  62,134 tags a period, under 8.3 MiB with the last period's; past it a packet is refused
  `onion_replay_set_full`, never evicted. A node that turned on the Anonymous Tier offers no relay
  and is never referred as a proxy (CC 5.4.6).
- **The seat roster reads on a PyO3 host.** A directory capsule lists only the accord set, so the roster
  read used to fail every 30 s; the bundle's seats now stand and withdrawals still apply.
- **The wire vocabulary is v1.0.2** (CC rc17 db0d051): `WIRE_VOCABULARY_HASH` = `38bd4847…`, with
  `GoalDeclaration` and `GoalRetirement` retired, as CC 3.1.9.7 already said.
- **The weekly bench mesh's A/V legs ride direct links,** as production's do. The threat model and README
  are regenerated for the 44.x line (CIRISEdge#956).
- **leviculum 0.34.** The Resource window is `WindowPolicy::ByMedium`: `Adaptive` on TCP, UDP, Auto and
  Local under 1 s round trip, `Current` everywhere else, decided per resource, so a radio hot-plugged
  later stays `Current` and there is no radio exception. This ends the cliff past about 31 ms.
  Direct-link `Glare` costs no doubling; `InterfaceLost`, `HeldTooLong` and `PeerFellBack` back off as
  a failed attempt, with `direct_link_failed_glare`, `_interface_lost` and `_peer_fell_back` new and
  `HeldTooLong` on `_held`. A send over the Channel limit reads `frame_over_channel_limit` and a
  shaped frame over it is dropped by name (`link_shaping_frame_too_large`) with the link left up: it
  used to close the link. Edge's upgrade guard stays, for pre-0.34 peers.
- **The load tier leaves forwarding alone; the host gets leased levers** (`FSD/CIRIS_MESH.md` §7.7).
  `ServiceTier::lever`'s `Bulk` → `Pause` and `Lever::Pause` are gone: nothing read them.
- **Shaping.** Every node can shape on a direct link. A shaped link is one direct hop: a link a
  forwarder carries is never offered shaping. Eight shaped links do not stop new connections: at the
  bound a shaped-only or anonymous node refuses by name with referrals, and any other node runs the
  link unshaped. A failed bulk dial refuses by name and never rides a shaped link.

- **What moves to a peer (CC 5.2, `CLM-moves-requested-required-appropriate`).** A row moves when
  it is requested, or required, and appropriate, never because it is federation-tier. Until now a
  single `consent:replication` grant made a peer a mirror: every federation row passing the audience
  gates was offered, oldest first, so a new contact was offered 11,662 rows (42 MB) and a fresh grant
  at the tip was not held after five minutes.
  - **Two seats** on the active roster keep the anti-entropy walk, unchanged.
  - **Every other peer** starts with the required read, by index and ahead of any walk: the live
    grants naming it, the rows addressed to it or its person, its own rows, and this node's
    allegiance rows.
  - **A contact, or a seat and a node that is not one,** is then offered of the walk only what is
    required or appropriate and live: the family's own `Global` or capability tier, the accord family,
    rows `may_receive` gives it as its own, about it or in its cohort, rows of a public group it
    belongs to, what a stranger is handed, tombstones, a duty's appointments, a root's charter, and the
    class a grant names, of this node's own rows.
  - **Nothing else changed.** A person's own nodes are not contacts. The fetch twin and the subject
    Pull are untouched: a row not offered, a superseded row included, moves on request. The key,
    occurrence, route and revocation planes are the required set of CC 5.4.6 already and read their
    own publish sets.
  - **Pinned:** `SERVE_ADVERTISE_POLICY_HASH` = `14aedf2590745dbac03b9f1f859085c43ead0ce0c67e46d10321d88257aded09` (the Attestation `advertise` cell).
    **CIRISServer must mirror this pin.** `advertise_awaits_request` counts the rows that wait.
  - **`session:claim` is placed at its community.** Edge places none. A claim at `federation` is no
    longer offered to a contact, and the placement is the emitter's to fix.
- **A late subject Pull keeps its Deliver.** v44.0.0 gave an exchange one late wait, so a Deliver
  behind a late Summary still got only the caller's wait and was dropped. Each step now gets
  `PULL_LATE_WINDOW`. The caller's wait, the re-asks and the bound of 16 per peer and plane are
  unchanged.
- **A round that fails says why.** `anti-entropy round ended` carries `outcome` and `error`, and the
  no-route, coordinator and closed-inbound paths log at INFO, at most once per `(peer, kind)` in five
  minutes. `replication_round_outcomes_total` gains `no_route`: an offline client is no longer booked
  as `error`. Rounds behave as before.
- **A new peer's first Attestation round is not lost to attribution.** It left with the bootstrap
  planes, the peer dropped frames it could not attribute until A's route row landed, and A sat out
  the round timeout: 11 s of contact on the rig. The round now waits until the peer's empty `Diff`
  says it lacks nothing on Key, IdentityOccurrence and TransportDestination, asked in that order,
  for at most five seconds. A round's end was not enough: the peer had refused the route for a key
  still landing. The round timeout is unchanged. Only a peer added while the scheduler runs is held,
  so a restart's peer list never is, and at most eight at once; a plane is asked again when its round
  ends, on a doubling wait, through the round gate.
- **A blob serve does not hold the inbound loop.** `spawn_background_listeners` awaited dispatch in
  the loop, so on a PyO3 host one chunk serve, 9.7 s on a real run, held every frame behind it. A
  replication frame is routed in the loop, in arrival order, so a `(peer, plane)` never reorders.
  Everything else runs on its own task, as `Edge::run` always did, at most 256 at once, and past that
  a frame is dropped and counted. Two chunk serves run at once. `edge.blob_chunk_fetch.link` names
  the link a scoped fetch rides, after the lease.
- **A lost round's rows are in the next round.** The watermark moved when a round listed, so a round
  lost after that left its rows behind it until the re-sweep came round. A round that does not
  complete now puts the watermark back and the next round lists them again, at most three times
  running, so a peer that always fails cannot pin a walk on one page. The required rows of CC 5.2 are
  listed every round either way.
- **The retired-plane line logs at debug at the hot-add door,** which a host's reconcile can reach
  on every pass. Nothing was scheduled either way.
- **Tests.** The superseded-binding witness injects a binding newer than the announce it outranks,
  and C announces on every run. The direct-links transport fixture redraws a port taken before its
  bind. The 44.0.0 notes carry the tag's date.

# v44.0.0 — the group plane as rows, calls on the ALM mesh, a phone that sleeps

**2026-11-06.** **MAJOR** from v43.4.1, and the **long-term support line** while persist does its
refactor (Eric, 2026-11-05). Pins CIRISPersist **v61.0.4** (tag, e7ead8fc), CIRISVerify **v22.0.0**
(cbcd957) and leviculum **v0.33.0+ciris.1** (a3dc12cd). Python requires `ciris-persist>=61.0.4,<62`,
which declares `ciris-verify>=22,<23`. Under pyo3 every door call runs inside the wheel, so an older
61.0.x wheel loads clean and keeps its old verdicts: only that floor excludes it. CC v1.0-rc15
namespace manifests stay vendored at ace6b74 (189 families, 1244 vectors, registry df79a1dd); the
wire and the behaviour follow rc17 text, which the CC cuts on this tag.

**A coordinated cut.** A v43.x peer cannot interoperate with a v61 node:

- the six framed group kinds (`Family`, `Community`, the two widenings, the two revocations), the
  member listing and the framed `KeyGrant` are refused `federation_envelope_kind_retired` in both
  directions; a room's record and roster now travel only as rows;
- a key record or revocation that v59/v60 signed with an offset-form instant (`+00:00`, six
  digits) is refused on form until its signer re-signs it under v61 (CC 2.6.2 strict);
- an A/V chunk without the v2 trailer, or a binding part a v43 node never sends, is dropped
  (`av_chunk_unbound` / `av_chunk_trailer_invalid`): old and new nodes cannot exchange media;
- the `DIRECTORY_ABI_VERSION` is 12 and `SERVE_ADVERTISE_POLICY_HASH` moved.

Upgrade the canonical, the servers and every agent node together.

## What the LTS changes for a holder of v43

- **`SERVE_ADVERTISE_POLICY_HASH` = `83099f472ec6f9d378753239802393915aa7645f3ec25088c0fcf8f1db70b34d`**
  (`ead63aac…` on v43). It moved three times in this cut: the v61 retired planes (`5904b100…`), first
  contact on a held live binding (`cb8e0728…`), and the per-recipient trace consent (`83099f47…`).
  CIRISServer mirrors the last value.
- **`ApplyOutcome::Refused` gains a required `class: Option<&'static str>`**, the label
  `refused_then_admitted` is booked under. A host that matches it exhaustively or constructs it adds
  the field (`retry_after_standing`, for one, from persist 61.0.2 below).
- **The `Transport` trait gains `attach_load_ladder`.** It has a no-op default, so an implementer
  keeps compiling, and only `ReticulumTransport` needs it: the ladder's tier then reaches the shapers
  and the shed levers.
- **`EdgeDeviceState` has two new required fields, `shaping_opt_in_cellular` and `client_only`**
  (UniFFI; CC 5.4.3 per-class opt-in, E17). Both default to `false` on PyO3's
  `shaping_set_device_state`; a UniFFI host must set them. A person's opt-in on a phone is per class:
  `shaping_opt_in` for Wi-Fi, `shaping_opt_in_cellular` for cellular, and both survive a network move.
- **`ReticulumTransportConfig` gains four fields:** `device`, `steer_roster_relays`,
  `relay_establish_budget` and `forward_admission`. There is no `Default` impl, so struct literals
  must add them.
- **`av_call::CallDeps` gains three required fields** (below). `widen_community` and
  `revoke_community_member` take `pens: &[&LocalSigner]`.
- **The wake sequence is `resume`, then `round_now_all`** (Python: `resume()`, then `kick()`). There
  is no `catch_up_now`: `resume` brings the node back, and the kick makes this node's rounds run now
  instead of on the next tick. The first such round is what `wake_first_round_duration_seconds`
  measures.
- **Direct links propose by default** (below), `direct_link_proposing="off"` being the operator's
  switch.
- **`TransportError` gains `NoDialCandidate { key_id }`.** It is not `non_exhaustive`, so a host that
  matches it exhaustively adds the arm. It reads `unreachable` to every caller outside replication.
- **`RootingDirectory::live_reticulum_bindings` is gone** (it never reached a tag, only candidates of
  this cut). Four methods replace it: `live_binding_rows` (one read, no fold and no revocation read),
  `live_bindings_of(key_id)`, `binding_stands(row)` and `binding_changes(cursors, page)`. Every one has
  a default, and the defaults stand nobody up: `binding_stands` is `false`. A directory that wants
  persisted standing implements all four; the blanket impl over `FederationDirectory` does.

## The event path, for a long support window (CIRISEdge#947, #943, `FSD/EVENT_PATH_MODEL.md`)

- **Decapsulation leaves the event path and the node-wide mutex (#947).** A handshake's last part
  used to run the KEX under the `links` mutex on the event loop. It now moves the link to `Keying`:
  the receiver order runs on the event path, up to `DECAP_WORKERS_MAX` (4) workers decapsulate off it,
  and the event loop applies the outcome. A ticket gives each link one outcome, and an outcome for a
  link a suspend already closed is dropped. Frame events on a keying link wait whole and replay in
  order; a link that outruns `KEYING_HELD_FRAMES_MAX` (256) is refused by name and never trimmed.
- **The receiver order is per link, per sender, node-wide last** (CC 5.3.3.5 E1 rule 9), and the
  route request runs the same order before its parse. It used to charge the node-wide budget first,
  so one prober could spend what honest strangers needed. Each rate charges only its own budget: a
  frame refused per link or per sender spends nothing node-wide.
- **A responder's first words leave the event path too.** `link_keyed` sent the announce and bundle
  on the loop, and a keyed peer that withheld its proofs could hold every link's traffic for seconds.
- **A handshake that beats its identify is judged by its sender, not the race.** It waits for the
  identify, bounded by `IDENTIFY_GRACE` (1 s) and `DEFERRED_HANDSHAKES_MAX` (128), then re-runs the
  gate.
- **Standing has its own budgets and queue, drained first** (a Rooted binding, or a key owning its
  binding with a seat on the active roster, a room or a contact). An announce earns none.
- **Standing is read from persisted bindings at boot.** It came from the live `peers` map, which a
  restart empties, so every ordinary peer behind a hop was a stranger after a restart. The store is
  authority for the route, never for trust, so a row must prove what a live binding proves: Rooted is
  the row's claim and a chain that roots here, otherwise the key hybrid-signed this route. A direct
  TCP client re-announces on interface-up and always rebound on its own; this is the case behind a
  hop.
- **That read is one bounded pass, paid for by what changed.** As first written, each 30 s tick
  spawned a pass over every live route: at the production copy's 18,060 routes a pass outlasted its
  tick and they stacked, ~15 MB a tick, linear to 1,326 MB. Now one pass runs at a time, and a tick
  that finds one running is skipped and counted. A pass stops at 10 s and is cut at 20 s. A tick drains
  persist's route and attestation admission cursors, which a local write moves as an apply does, and
  judges only the keys they name. A paced sweep walks the whole list every 10 min for what the cursors
  cannot show. A row that proved nothing is memoised for 30 min, and a change naming its key ends the
  memo. The fold and the revocations are read last, for a row that proved something. A read the store
  did not serve leaves nobody standing, as before, and so does 10 min without a change read.
- **The constants the model moved** (each with a real-path or mutation witness):
  `DECAP_QUEUE_STRANGER` 32 → 256, its own window budget, asserted at compile time;
  `DECAP_QUEUE_STANDING` 64 → 1024; `MAX_TRACKED_SWEEP_CURSORS` 512 → 8192;
  `STRANGER_KEYED_LINKS_MAX` = 512, oldest out by name (`link_seal_refused_stranger_cap`), since the
  handshake rate alone held 3,072 keyed links against leviculum's 1,024 envelope;
  `REPLY_NODE_BYTES` = 64 MiB (below).
- **The reply lane (#943).** A responder's driver sent its replies inline, so a reply the reverse
  path held held every frame behind it on that plane: 9.5 s measured on the real path, 79 s in the
  field. There is now one FIFO lane per (peer, kind), and the driver stays the only stepper. Past the
  lane's bound a frame that wants an answer is shed unstepped
  (`responder_rounds_total{outcome="reply_shed"}`), a Deliver never is, and a reply that outlives an
  initiator's wait is not sent (`reply_expired`). Every lane draws on one 64 MiB node budget; past it
  a body-reading frame goes unanswered (`reply_shed_node`) while a Summary or Pull is still answered.
- **A dialler cannot be starved by a dead peer.** A send held its `RoundGate` permit for the whole
  establish timeout, so one dead peer stopped every other round (0 rounds to a live peer in 14 s,
  25 after). A send now holds its permit for a round's budget and re-queues, under an outer bound of
  180 s.
- **A refused dial comes back off the beat** (CC 5.4.6). A 30 s tick against a 10 s sliding window
  locks into the closed part. After a round whose dial failed, the next is drawn from 0.5 to 1.5
  cadences; the healthy tick does not move, and a kick waits at most 45 s behind the draw.
- **A node asks for the path to a peer it wants** (#945's late joiner). A relay stops rebroadcasting
  an announce after its grace for up to an hour and replays nothing to a client that joins later, and
  edge's dial never asked: a relay still holding the path gave no route. A dial, a call and a pinned
  first contact with no path now raise a request and wait 3 s, one ask per destination per 20 s. It
  does not wait for a probe either, which may be 15 min off: a wanted peer's route landing on the
  admission cursor raises the ask within a tick, and its announce clears the backoff the ordinary way.
- **A peer with no dial candidate backs off, on a server too (#794).** `send` answered `Unreachable`,
  which classed `Other`; on a server, which wires store-and-forward under `PendingOrLive`, it answered
  `Queued`, so the round read as sent, waited out its reply and ended `timed_out`, the only outcome
  the production copy books. Every plane swept before every send, on every tick and kick, and the
  queue filled with frames of rounds already over. A replication frame is no longer queued, and no
  candidate is the typed `NoDialCandidate`, which classes no-route. A ban is its own error, reached
  only with a candidate in hand. A host's prime now emits `PathLearned`, since no announce may follow
  one.
- **A released row is fetched by hash (#776).** Past one page a release could not reach a row behind
  the watermark. The release queues up to 64 rows per (peer, plane) and the kicked round sends a
  Fetch of them; a Fetch that goes unanswered falls back to the ordinary round.
- **Sweeps:** a failed read holds the cursor and counts `advertise_read_failed` instead of reading
  as the end of a plane; a rewind leaves a caught-up peer's head at the tip; evictions count
  (`advertise_watermark_evicted`). Four of the eight live planes take a cursor (Attestation,
  TransportDestination, LocationProof, AccordQuorumEvidence).

## Trace sharing is its own consent, per recipient

- Announcing and sharing traces are two consents (Eric). A `trace:` row of this node's or its
  owner's authorship reaches a peer only on a live `consent:replication` grant naming that peer or
  its owner and covering the row's dimension, on the advertise and the direct fetch alike
  (`trace_recipient_withholds`). Before this, one grant covering `trace:` reached every serve-capable
  consent peer, including a canonical holding only an announce grant.
- Relays keep flowing: a row another key authored is its producer's flow. A cohort placement is the
  audience gate's, so a born-`self` trace still reaches the owner's second device. No migration:
  existing grants and promoted rows are not touched.
- A fetch with no peer is refused for a row with an audience gate; no production caller passes one.

## Telemetry (`docs/TELEMETRY_CATALOGUE.md`)

- **Every bundle field is catalogued** in `crate::telemetry::TELEMETRY_CATALOGUE`: a `ciris.edge.*`
  name, kind, unit, bounded labels and an exposure. A closed label is present at zero from the first
  snapshot, so a missing series means this build lacks it. Edge has no exporter and no recorder; the
  host reads the bundle.
- **One field is public-safe:** `node_alive`. Everything else is operator-only and the server
  enforces it. A 1 Hz poller of `envelopes_sent_total` reads a shaped node's real activity directly.
- **Shaped real traffic is not a live counter:** real frames and row wait wait in a per-class window
  (600 s, 3600 s for `phone-cellular`), rounded to 16 frames, only for a class holding three links.
- **New instruments** cover the event loop, the keyer, seal holds, the reply lane, the inbox, ladder
  ticks, the shapers, refusal memory, decision rows and ALM, with log targets `edge.event_loop.slow`,
  `edge.alm.decision`, `edge.alm.failover`, `edge.call.ended`, `edge.refusal.terminal`,
  `edge.shaping.seat_lost` and `edge.direct_link.posture`.
- **`persisted_standing`** counts the refresh: `persisted_standing_passes`, `_pass_ms`,
  `_passes_skipped`, `_passes_cut`, `_read_failures`, `_changes_judged`, `_sweeps`, `_rows_walked`.
  **`direct_link_upgrade_guarded`** is below.
- **`replication_envelopes_served_total` counts at the send.** It was booked at the bridge's fetch,
  and an initiator's proactive push fetches before anything has left, so a node with no links reported
  rows served (+2,024 attestation and +1,398 transport_destination in 909 s on the production copy).
  It is booked at the coordinator now, per envelope of a Deliver whose send returned, on all three
  send doors. The receipt ledger's `removal_offer` still books at the fetch.

## persist v61.0.0 — the group plane rides the Attestation plane (CIRISPersist#991, #1148, #1122, #1123)

- **A room's record and roster are rows.** A family's or community's record, a widening, a removal
  and a resignation are `group:roster:v1` / `membership:widening:v1` / `membership:removal:v1` /
  `membership:resignation:v1` rows on the Attestation plane, placed at the group
  (`cohort_scope` `family` / `community`). Persist mints them from the signed object a `put_*`
  stores, so the local doors are unchanged. Edge's own group-plane machinery (the `group_plane`
  module, `GroupPlaneGate`, the gated sweep, `list_families..listings`, `apply_family..`) is
  deleted: a retired framed kind is never advertised, point-read, held or scheduled
  (`EnvelopeKind::is_retired_plane`), an inbound one is refused terminal, and the runtime drops
  (peer, retired kind) pairs at start and on every `register`/`set_peers`. The rows keep the framed
  planes' reach: advertised by every holder, served per peer by persist's `may_receive` alone
  (members' nodes, live invitees' nodes, the named member's node), withheld as
  `group_record_not_member_or_invitee`. The accord-relay invalidation the framed `Family` /
  `FamilyMembershipRevocation` doors ran now runs on an admitted family group row.
  *Why:* one plane, one audience rule, no second copy of the roster fold at edge. *Operator:*
  nothing to configure; a mixed fleet does not replicate rooms, so cut together.
- **The serve_policy cells for the six group kinds, the listing and `KeyGrant` say `retired`.** The
  hash moved here first (`ead63aac…` → `5904b100…`; the final value is at the top). *Operator
  (CIRISServer):* mirror the final pin beside persist's `REPLICATION_POLICY_HASH`.
- **A row refused `not_in_audience` parks on what gates it (CIRISPersist#1148).** v61's replicated
  doors ask `may_receive` for this node's own key before any door runs, and answer the retryable
  `NotInAudience`. Edge books it terminal (the per-row backoff: quiet for `TERMINAL_BASE`, doubling
  on a repeat, never a loop) and parks the row on ONE gate: `audience:group:<the room or family it
  is placed at>`, else `audience:owner:<its attester>`, remembering the offering peer. An admitted
  `group:roster` / `membership:*` row opens its group; an owner binding opens both its keys; a
  `consent:replication` grant opens its author's owner axis. The release kicks the offering peer's
  round at once, so a room row that arrived a round early lands right after the room record
  (witness `a_room_row_refused_not_in_audience_lands_right_after_the_room_record_1148`). The
  key-grant door's `recipient_not_in_audience` parks the same way (matched on the detail until
  CIRISPersist#1184 types it). A host that writes locally releases with
  `FederationDirectoryReplicationBridge::release_audience(group_or_key)` or
  `release_bound_signer`. `DimensionRejected` now follows persist's `RETRYABLE` set (empty: every
  reason terminal, including v61's `group_plane_row_shape` and `partnership_shape_retired`);
  `GroupDissolved` is terminal.
- **An agent key announces no route (CIRISPersist#1122).** Persist refuses a route at an
  `agent`-typed key (`transport_destination_agent_key`) and deletes every such route at open.
  Edge's `self_route` names the refusal (Deferred) instead of the #888 warning. *Operator:* an
  agent-embedded node runs its transport under the NODE identity: `init_edge_runtime(...,
  use_node_identity=True, node_identity_dir=...)` (CIRISEdge#541). An agent deployment left on the
  actor key publishes no route and is unreachable.
- **A signed instant is `.sssZ` and nothing else (CC 2.6.2).** Every edge producer renders the
  canonical millisecond form: `self_route` bumps a re-signed route one millisecond (not one
  microsecond) and renders `asserted_at` / `retired_at` through persist's `render_signed_instant`;
  `chat::build_community` truncates `founded_at` and every founder's `joined_at`;
  `content_occurrence` truncates the local occurrence's `asserted_at`; the announce write-through's
  unsigned route truncates its instant. *Operator:* the first open after the upgrade runs persist's
  instant-form pass (V211) over every stored attestation row, so a large node's first boot is
  slower; a host that signs key records or revocations re-signs them on v61 before replicating.
- **`founder_only` is refused above the family (CIRISPersist#1123, CC 4.5.13).** A community record
  that names it is refused `founder_only_above_family`; a room already stored under it admits
  exactly one event, the escape to another protocol. Edge's fixtures and `chat::build_community`
  callers move to `majority`; a multi-member room is widened or pruned only with the members'
  cosignatures (below). *Operator (CIRISServer):* a room stored under `founder_only` refuses every
  event but a resignation until it migrates, by one supersede per room (`founder_only` → `majority`,
  members unchanged, chained `prev_head_digest`, signed by a founder's person key). The server has no
  door for it yet, pair rooms are `unanimous` and untouched, and families keep `founder_only`. Since
  61.0.2 the migration does not make members moderators.
- **Consent-gated routes retire** (CC rc15 5.4.6, 5.3.4 amended). v43.4.0's switch, rule, memo and
  the `route_not_consented` withhold reason are gone: a forwarder holds no contact grant, so there
  is nothing to gate on. CIRISEdge#911's "default on" plan is superseded (CIRISPersist#1165 was
  reverted before persist's release). The sealed request/acceptance that carries a route is
  CIRISEdge#922.
- **Carried by pin, no edge code:** `subject_outside_audience` replaces AV-84's `named_subject`
  (CIRISPersist#1161; edge's `ThirdPartyRow` witness names it); partnership halves are
  `consent_record` rows (#1126); a serve seat needs an announced owner (#1101,
  `Engine.serve_seat_owner_announced`); `register_self_federation_key` is idempotent on restart
  (#1146); the raw-pubkey `takedown_notice` Contribution is gone; every Postgres checkout is bounded
  (#1166; `PoolExhausted` is a variant of four exhaustive enums); the canonical read storm on a
  SQLite store is fixed (pinned indexes, V212, ANALYZE at open; CIRISPersist#1177). The canonical
  storm's root cause was persist's, not edge's: #930 below is the edge-side memo, not the fix.
- **Tests:** `chat_message_federates`' three-member room stays `#[ignore]`d for the cosign flow;
  `kick_three_peers_740` rounds on the eight scheduled planes.

## persist 61.0.1, 61.0.2, 61.0.3, 61.0.4

- **61.0.1 (c28af914):** an invitee's node receives a group's record while its proposal is live
  (#1193; on 61.0.0 no non-founder joiner's node could, in any family or room, so 61.0.0 was never an
  adoptable pin). `KeyGrantRefused` carries the plane's reason typed (#1184), and edge's key-grant
  park reads it in place of the detail string. A family's record and membership events project like
  the retired framed planes, so a removal reaches every member (#1182).
- **61.0.2 (60bafd60):** duties are appointments (#1195): a room's moderators are its founders and
  those holding a `delegates_to`, no longer the whole roster. A `unanimous` removal needs every other
  active member (#1192). Edge: `takedown_unauthorised` reads transient, told apart from the token's
  other bodies by its `communities` member, and `roster_consensus_insufficient` takes the new
  `RetryAfterStanding` class, because a delegate's act can arrive before its appointment.
- **61.0.3 (7894b39c):** a founder can take down what a chat row binds into its room (#1199). A
  moderator's signature alone removes nobody, in any protocol (#1200). `RetryAfterStanding` stays,
  because a moderator's widening can still outrun its `delegates_to`; it names no dependency, so the
  #858 cap moves it to the terminal schedule, re-asked at most every six hours. A node on 61.0.3
  refuses a moderator's removal from an older node, so the fleet's rosters can differ until all
  upgrade: one more reason this cut is coordinated.

- **61.0.4 (e7ead8fc):** a route fold reads each key's owner once (#1222). It asked per pair of
  claimants on a destination, and one production destination holds 3,281 keys. It also adds a SQLite
  statement cache.

## A crowded destination no longer costs a node its CPU

A standing check read its whole destination folded, at about 10.7M reads for the production
destination above. The pass bound dropped the check, the row stayed at the head of the sweep, and
every later pass repeated it: an idle node read about 4,000 times a second for as long as it ran. A
check now folds only that key's rows, and a row leaves the sweep before it is judged, so a row that
outlasts the bound costs one pass. Anyone can mint this shape, so the fix does not rest on the rows
being cleaned up.

## A subject Pull keeps an answer that comes after its wait

An exchange closed when its caller's wait ran out, so a peer slower than that had every answer
dropped as answering no round. The wait is unchanged and re-asks go out on it; the exchange listens
on for 120 s (`PULL_LATE_WINDOW`), at most 16 per peer and plane. Pull outcomes log at INFO.

## CIRISVerify 22.0.0 (20.2.0 → 22.0.0)

- **`ciris_verify_core::holonomic` is `::substrate`** (CC 6.1), no alias; every item under it is
  unchanged. Edge's `ciris-keyring` / `ciris-crypto` / `ciris-verify-core` move to v22.0.0 and
  `ciris-crypto` gains the `key-grant` feature to match persist's set.
- **The trust root is the accord-authorized GenesisBundle** (21.0.0; CIRISVerify#176, #69):
  `genesis_bundle::authorization_digest` moved from persist, `verify_genesis_bundle` checks the baked
  A1/B1/C1 roster, `TrustRootValidator` selects the highest verified version. DNS sources, the
  steward key, licence JWTs and the revocation list are removed; every deployment is community until
  licensure rows (CC 4.4.3.8) are evaluated. `VerifyConfig` loses `dns_*` / `trust_model` /
  `dns_transport`; `GetStewardKey` → `GetTrustRoot`.
- **Keyring reopen (CIRISVerify#311):** storage opens the tier a key already lives in; only a fresh
  alias gets the best tier. Automatic supersession is gone from the plugin and Secure Enclave genesis,
  and a node whose software-tier key a pre-20.3.0 keyring archived as `*.superseded-pre-v8` reopens
  with the same key (verify restores the archived files on open) instead of failing to boot.
- **`k256` / `p256` 0.14** (RUSTSEC-2026-0387 cleared, crypto-bigint 0.7); public items carrying
  those types moved. RUSTSEC-2026-0346–0349, 0367–0369, 0381, 0382, 0385, 0386 fixed by upgrade.

## leviculum v0.33.0+ciris.1 (leviculum#91–#94; the punch fix)

- **Relay steering (#91, #92).** The node records every relay a destination was heard through
  (`relay_routes`, bounded 4 × 1024) and `connect_via(dest, key, relay, establish_timeout)` sends the
  link request to that relay with one attempt per budget. Two links to one destination through
  different relays can be up at once. `NodeEvent::RelayRouteLearned`; `request_path_on(dest,
  interface)` asks one relay. Edge's relay tier (below) rides it.
- **Timed frames (#94).** `try_send_timed(data, ttl)` retransmits only until the deadline, then an
  expired marker keeps the sequence whole; a receiver drops a frame older than its ttl (age measured
  above the fastest delivery seen). Wire `0xFD01` / `0xFD00`, understood only by 0.33+, so edge sends
  timed media only to v0.33 peers.
- **Forward admission and link stats (#93).** `set_forward_admission(hook)` sees each link request a
  transport node would forward and answers `Refuse` or `Admit { max_bytes_per_s, max_packets_per_s }`
  (per-link token buckets); `forwarded_links()` meters payload bytes, packets and drops per direction.
- **The stricter punch.** A direct link completes only once one address is proven both ways (an
  ack from it and a punch heard from it). This answers the 2026-10-31 one-sided punch; proposing
  stays off (below).
- Source break at the pin: `PacketDropped` grew fields; `Error::NoRouteViaRelay` is new.

## Mobile background: suspend and resume (leviculum#90)

- **`Edge::suspend(deadline) -> SuspendReport` / `Edge::resume()` / `is_suspended()`**, the same on
  `ReticulumTransport`, and `PyEdge.suspend(deadline_secs) -> dict` / `resume()` / `is_suspended()`.
  Suspend stops edge's background loops (durable dispatcher, sweeps, pruner), refuses sends with
  `TransportError::Suspended` (in-flight ones cancelled), closes every link, parks the listener with
  no timer, and stops the leviculum node (`ReticulumNode::stop_shared`): every socket and listener
  closes and the event loop and traffic-counter thread end, so a node with a TCP server suspends
  fully (`quiescent: true`, `node_tasks: 0`). Resume restarts the node under the original interface
  indexes (`start_shared`), so a TCP client's tunnel-synthesize re-runs with the same tunnel id and
  the path back comes by the same tunnel; the listener announces; the loops respawn. Idempotent.
- **No new config field.** The interim `ReticulumTransportConfig::suspendable` was removed before
  the cut (leviculum#95 does not reproduce): every node boots exactly as on main.
- The replication scheduler and the durable dispatcher treat `Suspended` as skip-quietly, no
  backoff; a round the suspend cancels is not charged. Decision-row events (below) do not fire while
  suspended; rebuild from the last cursor on resume. *Operator (a phone host):* call `suspend` from
  `enter_background(deadline)` and `resume` from `enter_foreground()`; `PyEdge.close()` now signals
  the transport shutdown too.

## #930 — key-plane listings answer from a per-subject memo

- The four per-subject key-plane listings (Key, IdentityOccurrence, Revocation,
  IdentityOccurrenceRevocation) re-read every subject of their set on every peer round; on the
  canonical the two revocation planes walk `Projection::Global` (7,226 keys): about 800 mostly empty
  indexed reads a second. Each plane now memoizes each subject's refs, invalidated from persist's
  admission cursor (`list_attestations_since` from where it stopped): a `key:record` row drops that
  key, a `key:revocation` drops the Revocation plane, an occurrence or a withdraws of one drops its
  occurrence key, a carrier drops the occurrence-revocation plane. The cursor is the store's, so a
  local `put_revocation` / `put_public_key` invalidates like a replicated row. A 600 s TTL rebuild
  bounds what the cursor cannot see; one lock per plane makes N concurrent rounds one fill.
- **This is not the canonical storm fix.** The storm was CIRISServer's equivocation query over
  persist's `Live` view and is fixed in persist v61 (CIRISPersist#1177). #930 removes edge's own
  share of the read load.
- New `EdgeMetrics::key_plane_sweep` family (`key_plane_listings`, `key_plane_sweeps`,
  `key_plane_subject_reads`, `key_plane_memo_hits`, `key_plane_read_failures`,
  `key_plane_sweep_ms`, `key_plane_probe_reads`, `key_plane_probe_rows`,
  `key_plane_probe_failures`, `key_plane_invalidated`, `key_plane_rebuilds`), in the bundle and the
  PyO3 snapshot. A sweep that starts reading every subject again names itself.

## A/V: chunk source authentication (CC 5.3.3.2.3; `docs/av_chunk_auth_wire.md`)

- **Every chunk names its publisher.** A room call's stream DEK is derived from the room's MLS
  exporter, so every member can open every stream and the inner AEAD proves only "from the room".
  At stream start and every epoch roll the publisher mints an ephemeral Ed25519 chunk key and binds
  it in a `StreamKeyBinding` (version `0x01`, room, publisher, join nonce, stream id, epoch, key),
  hybrid-signed (Ed25519 + ML-DSA-65, the ML-DSA half 3309 bytes at parse) by its federation
  identity. A receiver checks the room, re-derives the stream id, MLS membership and the hybrid
  signature against persist's directory once per binding; each chunk then costs one map lookup and
  one Ed25519 verify, no persist read.
- **The first chunk's format.** The binding rides as size-bounded parts after the stream hello on
  every leg, on every leg at each roll (under the lock that seals chunks, before the epoch's first
  chunk) and every 10 s; a receiver that holds no binding for `(stream, epoch)` drops the chunk
  `av_chunk_unbound`. A leg that has just carried a binding settles for 150 ms so the chunk behind
  it is retried, not dropped.
- **The v2 trailer with `source_ms`.** The trailer is
  `u64_be(source_ms) ‖ Ed25519.sign(chunk_key, header ‖ source_ms ‖ inner_aead)` (72 bytes; domain
  `ciris-edge:av-chunk-sig:v2`; a v1 trailer does not verify). The signed timestamp is the ALM C1
  latency input: a receiver measures each path above the fastest delivery seen for the stream, so
  host clock offset cancels and a relay cannot make its path look faster. The per-frame plaintext
  budget is the link's Channel limit less 156 bytes (244 on a base-MTU link, 1140 on a punched one).
- Receivers and member relays (`CallOptions::relay`) verify before anything else; a relay forwards
  only chunks whose verified publisher is the link's peer, and bindings travel only on
  member-to-member A/V legs (a non-member forwarder sees link-sealed frames, opaque). Refusals are
  stable tokens (`AvAuthRefusal::as_str`: `av_chunk_unbound`, `av_chunk_trailer_missing`,
  `av_chunk_trailer_invalid`, …) used as log reasons and `av_plane` labels; fixed-seed KAT vectors
  in the doc and `kat_vectors_are_deterministic`.
- **Rust surface:** `av_call::CallDeps` gains `signer: Arc<LocalSigner>`, `verifier: Arc<dyn
  StreamKeyVerifier>` (`av_chunk_auth::DirectoryKeys` wraps a persist directory) and `load:
  Option<Arc<SharedLadder>>`; `Edge::join_call` fills them. `Call::chunk_auth_counts` reports the
  check. Enforced at once (above).

## ALM stage 2 — live calls on the mesh (`FSD/CIRIS_MESH.md`; `docs/alm_calm_wire.md`)

- **The relay flood is gone; C3 subscribe/admit replaces it.** Every call runs the closed-loop
  controller (`av_call/alm.rs`): this node's stream is parent 0, every other stream has a C4
  selector over its publisher and the member relays that offer it; a relay forwards only to the
  members it admitted, only what arrives from its own parent, once. Roster membership gates
  candidacy (fail-closed, before admission; CC 5.4.6 / E1 item 1 / 6.1.6). A small room starts as
  the full mesh and measurement sheds to member relays; a member no one can reach directly is simply
  never offered by its publisher, so roster relays carry it before any canonical.
- **The CALM frame** (`"CALM" 0x01 kind body`; CAPS, SUBSCRIBE, UNSUBSCRIBE, ADMIT, REFUSE, SHED,
  OFFER) rides the call's A/V links inside the E1 seal, capability-gated: the responder sends CAPS
  first on the reverse direction; a pre-C3 peer keeps the old mesh and the legacy first-hand relay.
  Must-arrive frames are resent off the data path for up to 2 s (`alm_c3_resent`) and an unanswered
  subscribe is withdrawn; a C3 frame settles its leg 50 ms so the chunk behind it is not refused.
  KATs per message kind in the doc.
- **Stale media expires.** Media rides leviculum's timed frames to v0.33 peers (per class:
  codec-opaque/audio vs layered video); a receiver drops inbound media older than 800 ms and a
  sender-side expiry is reported to the queue as a drop so the hop counter never desyncs. A chunk at
  exactly the call's budget goes untimed (`av_sent_untimed_full`). A congested leg is shed to the
  base layer until clean; a leg resuming from idle retries its first chunks for 400 ms
  (`MEDIA_RAMP`).
- **Direct first (FSD R1).** A relay never out-scores the publisher while a direct path exists and
  gives way when the publisher becomes viable; the canonical is a separate last tier never scored
  against members, audio-only (≤ 5 % of measured; FSD 6.4 V2), never video. Silence counts only
  while the stream is active on another path; a closed link is the hard down signal.
- **Roster relays for identity dials (R2).** When a dial has no one-hop path, edge tries roster
  relays (a room peer or consented contact) through `connect_via`, one attempt each, then the
  default path (the canonical) last (`alm_relay_tier_roster` / `_failed` / `_default`).
- **Forward admission at a transport node.** `ForwardAdmission` is the `set_forward_admission` hook:
  C2 by link count against configured capacity, per-link token buckets, Admit-close at service tier
  ≥ 1 with never-shed exemptions, refreshed from `forwarded_links()` once a second into the
  `load_ledger`. `ForwardAdmissionConfig { per_link_bytes_per_s, per_link_packets_per_s,
  capacity_pps, max_links, commit_fraction (0.65), admit_close_on_tier }` on the transport config;
  no PyO3 kwarg yet (defaults: uncapped, unknown capacity).
- **The meter reads what a path owed (#945).** An epoch roll is a resync, not a loss burst: it used
  to read as a gap of about 2^32, which sat every path Degraded for about 5.9 s after each room
  commit and could move a healthy direct parent onto a relay. A standby's skipped layers are not
  loss; its loss is read against the primary, chunk by chunk. A shed layer on a primary is not loss:
  a gap in the dense hop counter is, and each parent owes the base and audio the other delivered.
- **Only the publisher the binding names holds depth 0 (#945 item 2).** An OFFER is attributed by
  the link but not signed, so a member could rename the publisher and be asked for the stream. A
  depth-0 claim is now checked against the stream's verified key binding and dropped whole otherwise
  (`alm_offer_refused:not_publisher` / `:unbound`). A receive rule, no wire change.
- **A closed link fails over a primary at once.** "Subscribed" read as "heard", so a Down flipped to
  Recovering before the failover saw it, and the call sat on a dead parent for 1.5 s of silence. Only
  a chunk that arrived after the verdict clears Down.
- **An opaque chunk has no layers** (CC 5.3.3.2.1): `seal_av_inner` refuses anything but `{0,0,0}`
  on `0xFF` by name.
- **Sender-side detection for a layer-only refuser (Eric, 2026-11-05).** A herd losing only layers
  holds still by design: children can't tell it from a shed, so the sender sees and curtails it.
- **Witnesses:** the closed-loop sim (S1–S6, LS4; S1-mut must fail), `alm_mesh_stage2` on loopback
  RNS, `av_call_805` A8/forge, 12/12 pinned to two cores. Still one hop by construction: no A/V
  leg crosses the canonical (known limits).

## A/V: a call's own control traffic is not congestion (#945)

- **The periodic binding re-announce no longer reads as congestion.** Every 10 s a publisher re-sent
  its hybrid-signed binding, about ten Channel messages per leg with only a yield between them. That
  filled the window, media was refused, the RTT spiked, and the egress meter took the smoothed RTT for
  the uplink: a call learned a ceiling and shed its members on a schedule, each cycle resetting the
  staleness that would have let the ceiling go. The parts are now 50 ms apart
  (`REANNOUNCE_PART_GAP`), on the publisher's re-send and a relay's pass-through. A setup binding keeps
  its pace: someone is waiting on it. On a 2-core load the mesh witnesses went from 3 of 11 failing to
  12 of 12 passing, with no sheds and no ceilings.
- **A measured ceiling goes stale.** A few seconds of congestion used to silence a publisher for the
  rest of its call: each congested window lowered the ceiling toward what was sent, each shed sent
  less, and nothing could lift it. Shedding under real congestion stays. A ceiling with no congested
  window for 30 s is now forgotten, and each one learned again stands twice as long, up to 240 s. A
  forwarder flagged for over-claiming keeps its ceiling.
- **A publisher's measured ceiling is never read below one stream:** it is the one path nothing
  replaces. Only the measurement gives way; an advertised cap and the uplink's other streams still
  bind. Offers round, so one stream of room reads as one stream.

## #926 — a link whose Channel lands nothing is closed

- The stall guard (`transport::link_stall`) counts Channel sends that land zero fragments because
  the window never opened; a landed fragment or a delivery proof ends the run. Three zero-landing
  sends (`STALL_MAX_ZERO_SENDS`), or a run of 30 s (`STALL_BOUND`), make the link dead: it leaves
  the reverse-path pick and both pools and is closed, so the next send re-dials. A dead link on a
  punched interface is retired to its relayed path (leviculum#83) instead. Family
  `EdgeMetrics::link_stall`: `link_stall_zero_landed_send`, `link_stall_closed`,
  `link_stall_retired_direct`. Witness: a punched link that stops acking is retired.

## Direct links: proposing is ON by default

- Direct-link proposing, held off since 2026-10-31 (the one-sided punch), is on by default: both conditions landed, leviculum v0.33's two-sided punch (an address must both ack and be heard) and the #926 stall guard. `off` stays available.
- When the host names no facilitator, edge uses the genesis bundle's first serve node (`ip` hint,
  host and port: a canonical answers as a facilitator on UDP at its dial's own port), under the #661
  gate, so a test node never probes production. `direct_link_accept` stays `room_peers`.
- **Glare (leviculum#96).** Two peers proposing at once refuse each other (`REJECT_BUSY`, `Rejected(2)`)
  before the host sees it. Edge breaks the tie with the link's direction: only the link's initiator
  proposes on it; the responder yields and proposes itself after `GLARE_WAIT` (30 s) without the
  initiator's proposal, so a peer that replied once still comes direct. Every retry edge schedules is
  jittered ±25 %. leviculum's own background re-proposal after a timeout or failed punch stays on its
  fixed backoff; the in-leviculum half is asked in leviculum#96.
- **No Resource starts on a link with an upgrade in flight.** The two ends do not move at the same
  instant and moving lowers the link's MTU, so a Resource advertised to a peer that already moved is
  cut for the old MTU: every part is refused, and leviculum holds this end's move on the transfer with
  no deadline. On the first cross-NAT run that lasted until the inbound reaper ended it at 120 s. The
  identity pool now passes over an upgrading link and a send already on one gets `Busy`, whose path is
  the Channel and the bounded retry (`direct_link_upgrade_guarded`: `upgrade_guarded_pool`,
  `upgrade_guarded_ship`). Nothing waits, and the guard ends at the outcome or at `UPGRADE_GUARD_BOUND`,
  every phase of a session at its deadline. A `Timeout` later than any session could be is
  `direct_link_failed_held` in `direct_link`: the wedge, on a peer or a retry the guard cannot see.
  It does not see leviculum's own re-proposals on the proposing side, a segmented transfer that began
  before the upgrade, or a peer without this guard (leviculum#98 below).
- **The inbound reaper leaves a punched link under a live call.** The punched interface closes with
  the identity link it was punched for, and that link is inbound on the side that did not dial it,
  where media never touches it. So the reaper closed it at its idle bound and cut a live call. A link
  on a punched interface whose peer holds a live A/V link now counts as busy. A punched link with no
  call ages, so the reaper still ends a wedge.
- Server 0.5.245 restores its facilitator default to `bootstrap`; the agent's default is on from its v44 pin.

## The load ladder (`FSD/CIRIS_MESH.md` §7; Eric 2026-11-01)

- **`Edge::set_load_pressure(LoadPressure) -> ServiceTier`**, `Edge::service_tier()`,
  `Edge::load_ledger() -> LoadLedger`; PyO3 `set_load_pressure("normal"|"warning"|"critical") ->
  int`, `service_tier() -> int`, `load_ledger_json()`. The host's sampler says Normal / Warning /
  Critical; edge maps it to tier 0 (full ops), 1 (audio and files: video on relayed legs shed, new
  relay work refused, non-obligation rounds stretched) or 2 (chat and contacts: relayed audio shed
  LIFO make-before-break, bulk paused, the node's own call audio-only), may hold a higher tier from
  its own signals (relay commitment, A/V queue age, transit pps), raises at once and steps down one
  tier per cooldown (60 s from 2, 120 s from 1). Federation duty is never shed locally.
- `CallEvent::LoadTier`, `VideoUnavailable`, `VideoRestored`; tokens `load_tier:{0,1,2}` with their
  causes in the ladder's counters; the `load_ledger` reports tier, total transit pps/bps and the
  top-10 forwarded links.

## Quorum carriage (`FSD/QUORUM_AND_PENDING_DECISIONS.md`; CIRISConstitution#198 §5)

- **Edge evaluates no quorum.** It carries rows and their cosignatures byte for byte and tells the
  host which rows landed; every "is this enough?" is persist's door's answer.
- **Cosigned room roster changes.** `community_roster::RosterEvent::{widening, revocation}` are the
  exact bytes persist verifies; `cosign(event, pen) -> RosterCosignature`; `assemble(dir, event,
  signatures)` hands the first as authority and the rest as `cosignatures`, in order, unaltered.
  `widen_community` / `revoke_community_member` now take `pens: &[&LocalSigner]` (the single-pen
  form is gone). `membership::MembershipWidener` offers ONE voice (a room of one, a `founder_only`
  family) and logs the refusal elsewhere. A short set is refused `roster_consensus_insufficient`
  and surfaced verbatim.
- **The decision-row event and cursor** (`decision_rows`): `ReplicationRuntime::subscribe_decision_rows()`
  fires a `DecisionRowRef` when a decision-relevant row is admitted through the choke, when the
  bridge's widener writes a widening (`proposal_id` set: the pair is complete), or when the host
  reports a local write (`note_local_write(&row, written_after)` / `note_local_writes_since`).
  A local write also kicks the Attestation plane at once (carriage C1). `DecisionCursor` is
  persist's `(admitted_at, attestation_id)` serve position, text `"{rfc3339-ms}|{id}"`;
  `decision_rows_since(dir, cursor, limit)` rebuilds after a suspend or a lagged receiver.
- **Window basis (CC correction, 2026-11-02):** a window is measured by each node from when it
  first held the proposal (CC 3.3.6.3), never from a cosignature's signed instant; edge stamps
  nothing. CIRISPersist#1189 is superseded; #1190 (a narrowed cursor read), #1191 (callable
  `mirror` / `cosigned` evaluators) and #1173 are open.
- Witness `tests/quorum_carriage_v44.rs`: a 4-node room; two of three cosigns land alike everywhere,
  one of three lands nowhere, a stripped cosign is refused where it is carried.

## Link shaping (CC 5.4.3 rc17; `docs/LINK_SHAPING_COST.md`)

- **The server class is on by default** (Eric, 2026-11-02, final). `FLEET_DEFAULTS`: `server`
  7,000 B/s on (18.1 GB/month per link each way, 145 GB at the cap); `home` 2,800, `phone-wifi`
  1,400 and `phone-cellular` 350 B/s opt-in. *Operator:* a server passes `shaping_class="server"`
  (it names the device too, `DeviceKind::Server`); a person's opt-in at any class, cellular
  included, shapes every identity link and survives a Wi-Fi ↔ cellular move
  (`DeviceState::with_network`); with no class a node shapes only its onion layer links, i.e. none
  while the tier is dormant. The mobile surface exposes `shaping_set_device_state`,
  `shaping_status`, `shaping_class_table` (UniFFI; bindings regenerated).
- **Two planes: bulk over 64 KiB rides an unshaped link of its own.** A message needs the bulk plane
  when its link is shaped and it is bulk by kind (`ContentFetch`, `ContentBody`, `BlobChunkFetch`,
  `BlobChunkBody`, the wire spelling) or over `SHAPED_ROW_MAX_BYTES` = 64 KiB (about 20 s at the
  server class's 3.5 KB/s real rate) or beyond one window's real-frame budget. It takes the
  freshest unshaped link or dials one with no offer, marked bulk so rows never use it; fetches are
  bulk so the reply has an unshaped way back. A peer reachable only over the shaped link it dialled
  in (a NAT'd phone) gets its bulk in shaped-budget fragments, slow but never failing
  (`link_shaping_bulk_on_shaped_fallback`); `Delivered` means every fragment left, single-flight by
  envelope digest, a failed bulk dial stands 120 s per peer. A pinned first-contact dial offers no
  shaping (a server-class node could not onboard over a pairing pin before this).
- **The bounded share policy** (`ShapedSharePolicy`, Eric 2026-11-04: "shape with shaped peers if
  possible, otherwise refuse and offer unshaped"). `BoundedWithFloor` (default): at most 8 shaped
  links less the layer reserve, each at the full class rate; a ninth shaping peer's row link is
  refused `link_shaping_home_elsewhere` on both sides (class byte `home-elsewhere` on the wire; a
  43.x peer reads it as malformed and closes too), its row sends fail by name for 120 s, its bulk
  still completes on an unshaped link. The accepted leak: the refused peer's bulk link is visible
  until homing (CIRISEdge#935). `DivideNoFloor` is the other arm (cap ÷ links, publishes N).
- **Referrals at the bound (Eric, 2026-11-04).** The refusal carries up to `MAX_REFERRALS` (3)
  nodes with capacity for the peer to home on for first contact and consent, preferring non-canonical
  announced nodes with free slots and relay offering on (offering relay is the consent to be
  referred). The refused peer verifies each route, dials, and completes there
  (`a_refused_peer_homes_on_a_referral_and_its_contact_completes_there`). A referred stranger learns a
  home node's route, an accepted trade.
  `MIN_LAMBDA` is a floor, never off, so an opted-in cellular link on a 16 KB frame is shaped.
- **The seat class (CC 5.4.3 rc17).** `BudgetClass::Seat` (`"seat"`, `SEAT_BYTES_PER_S` 33,000: 2
  frames/s at 16 KB, about 85 GB/month per link each way) between serve seats, outside the eight. It
  takes proof at both ends; operator config is no proof. Its offer travels as `server`, so a 43.x
  peer or a non-seat takes the lower class. **The seats follow the active canonical roster** with no
  restart (the bundle plus every conferred key, less every #377 tombstone, refreshed every 30 s by a
  timer that ends with the listener): a canonical conferred later gets the class, and a retired one
  loses the class and its exemption from the bound; such a link closes and renegotiates. A policy
  change compares offers against the frame this node quoted at, so a link no longer closes because
  lambda rounded a few bytes up.
- **A typed status for hosts (E8).** `Edge::shaping_status`, `peer_shaping`, `onion_status`,
  `shaping_policy`, `set_shaping_policy`, `set_device_state`; PyO3 `shaping_status_json`,
  `peer_shaping_json`, `onion_status_json`, `shaping_set_device_state`. Read from the running
  transport when asked; `relays_answering` is `None` until a deal is installed: no measure, not a
  zero.
- **Shed levers on shaped slots (E15).** Tier 1 refuses a new shaped link from a peer owed nothing,
  with referrals, and reports zero slots at once. Tier 2 closes such links newest first, one a
  second, and pauses the slow path for non-owner peers. An obligation peer is the owner, the owner's
  devices, the send set and an active seat, read at decision time, and a read that fails sheds
  nothing. A link this node dialled is not shed. Cover is never shed. `apply_service_tier` reaches
  the shaper through `attach_load_ladder`.
- **Coalescing and honest delivery.** A `0x02` multi-body frame (`u16 len ‖ body` repeated) is sent
  only to a peer that announced the `SHCP` capability on a fresh shaped link (a 43.x peer never
  receives one): the 4-node `group_record_reach_758` crawl went from 791 real frames to 340. A row's
  `ship` on a shaped link waits for its frames to LEAVE (FIFO tickets, capped 60 s, unsent bodies
  retracted on timeout) before `Ok`, so a reaped link no longer loses a row counted Delivered; the
  reaper measures a shaped link's quiet against its frame gap's p99; a bare frame in the window
  between the two ends installing their shapers is delivered, not refused.
- **Timeouts derived from λ.** On a shaped link the anti-entropy round interval follows the frame
  gap (`PACING_INTERVAL_GAPS` 7.75) and a per-wait timeout is at least `PACING_WAIT_GAPS` 4.74
  gaps, so ticks no longer queue behind rounds that each take several gaps. Measured: a five-plane
  round fits the interval with coalescing and does not without it.
- The tokens: `link_shaping_offered`, `_agreed`, `_unshaped`, `_refused_unshaped_peer`,
  `_home_elsewhere`, `_refused_malformed`, `_dropped_wrong_kind`, `_frames_real`, `_frames_cover`,
  `_cover_received`, `_queue_deferred`, `_send_failed`, `_bulk_refused`,
  `_bulk_on_shaped_fallback`; log reasons `link_shaping_bulk_fallback_timeout` /
  `_interrupted`. `CIRIS_EDGE_TEST_SHAPING=server` runs any suite under the fleet default.

## The Anonymous Tier, wired dormant (CC 5.4.6; `FSD/ONION_ROUTING.md`; `docs/onion_packet_wire.md`)

- **`outfox-xwing-v1`**, edge's submission for CC 5.4.6 item 3: fixed 15,200-byte packets (six
  1,168-byte slots + an 8,192-byte body), hop KEM draft-connolly X-Wing-06 with its SHA3-256
  combiner (libcrux `XWingKemDraft06`; the split form over RustCrypto ML-KEM + x25519-dalek proven
  byte-identical), LIONESS body per hop with a 16-byte zero check at the exit
  (`onion_body_tampered`), chained 16-byte slot commitments (`onion_next_slot_mismatch`),
  HKDF-SHA3-256 and AES-256-GCM; identifier
  `onion_xwing06_hkdf_sha3_256_aes256gcm_lioness_shake256`. Fixed-seed KATs for the CC and
  CIRISVerify. The tier is row-plane only: `join_call` and A/V dials refuse
  `onion_anonymous_no_media`.
- **Activation gate.** The runtime runs only when the operator opts in (`OnionPolicy::enabled`,
  default off; `onion_set_enabled` / `onion_status` on the mobile surface) AND the layer deal reports
  three answering relays per layer (nine conferred `infra:relay` standings across the three layers;
  CIRISPersist#1119). Until the CC pins the packet and persist ships the `onion_hop_pubkeys` reader
  (CIRISPersist#1181 is open and not in 61.0.3; the transit pair stands in today) every node answers
  `onion_tier_not_opted_in` or `onion_tier_unavailable_floor` and relays nothing
  (`RELAY_DORMANT`). The pseudonym / rendezvous gate is CIRISPersist#1149. Relays run on shaped
  links only, inside the layer reserve of the 8-link cap.

## What is dormant

Shipped and off, each with its own gate:

- **The Anonymous Tier:** off until opted in, the packet pinned, nine relays conferred and
  `onion_hop_pubkeys` shipped. Layer links are not dialled. Anonymous mode stays held.
- **Shaping on a canonical:** the `server` class default is on, but a canonical stays off until
  measured, per-node; turning it on is Eric's go, and nothing claims the canonical shapes.
- **`DivideNoFloor`:** a non-default share policy.
- **`ForwardAdmission` limits:** the hook runs, uncapped per link with unknown capacity, until a
  host configures it.

## What is unmet

Known at the tag, each tracked:

- **#945 item 4 (sole black hole).** With `idle_aware_silence` on, a parent and standby that both
  drop look like an idle stream; closing it needs a signal that the publisher is sending. Items 1-3,
  link close and primary gaps are in this tag.
- **E4.** A scoped (derived-address) link is never shaped, though CC 5.4.3 item 4 requires it at
  rungs 2 and 3. A scoped body on such a lane is unshaped until then. Next release.
- **E5.** Bulk is chosen by kind as well as size, so a small attachment takes the bulk link where the
  CC's rule is size alone. Deferred: a shaped fetch could cap chunk pulls at one per gap, measure
  first.
- **leviculum#98 (a Resource across the move).** The guard above covers what edge can see. The
  held side's `deferred` still has no deadline in leviculum, and the Resource's part size still follows
  the current link MTU.
- **leviculum#97 (`stop_shared`).** A link landing between edge's close pass and the node stopping
  stays frozen, so that suspend runs to its deadline and reports `quiescent: false`. Low rate; edge
  cannot close a link on a stopped node.
- **CIRISEdge#939** (displacement to a shaped peer below, the carriage axis) and **#940** (rc17
  "who carries what": the consent-free set on stranger links, the forwarder's yes, owned routes).
  v44 ships the bound, the refusal and referrals. A shaped link to a stranger is not yet confined to
  the consent-free set by edge.
- **CIRISEdge#935.** Stable top-k homing across seats isn't built, and refused peers home on
  referrals in the order given, so the row spill stays visible until then.
- **Rooms at persist:** votes count by key, not by person (CIRISPersist#1198); `quorum:M/N` below M
  cannot seat a second member (#1201); the last-founder rule holds a plain room's founder (#1202).
  Moderation windows are v62 (#1173).
- **Onion:** rooms over the tier (CC#202) and every gate under "dormant" above.

## Known limits

- **A relay with no floor can wait 30-240 s after a real shed.** The one-stream floor is a
  publisher's. A relay's ceiling lifts only when it goes stale, so a child it shed under real
  congestion waits that long to be taken back, longest for a relay that has re-learned the ceiling.
- **A/V across real NATs is unproven.** The first cross-NAT run found the upgrade wedge and the reaper
  above; no end-to-end call across real NATs has been shown on this tag.
- **A/V through the canonical is not end to end.** A/V legs are still one hop by construction (a
  derived address answers only a one-hop neighbour), so two hard-NAT phones whose only common node is
  the canonical get no leg; the roster-relay tier and the audio-only canonical policy apply where a
  member relay or a punched path exists. Media over identity links through a transport node is the
  next stage (`FSD/CIRIS_MESH.md` §2.5–2.6, §4.4).
- **No defensive dropping.** Shaped frames ride the leviculum Channel, so an adversary's drop becomes
  a delay and nothing at the shaping layer tolerates or detects it (`FSD/TRANSPORT_TIERS_MODEL.md`
  §9.4, open question 7).
- `ForwardAdmissionConfig` has no PyO3 kwarg, and the decision-row, cosign and `release_audience`
  surfaces are Rust-only. CIRISServer links the crate, so this reaches a Python-only host alone.
- Homing, when it lands, is stable top-k, rebalanced only on a roster change (Eric, 2026-11-04):
  rotation was a measured net loss (`FSD/TRANSPORT_TIERS_MODEL.md` §9.2).

**For readers of persist rows:** `hard_case` rows replicate from persist v60, so a local admin read must filter `emitter_key_id` to this node, or a peer's admin decision counts as this node's. A top-level null envelope member is refused (`envelope_member_null`). Genesis `finish` and `plan` take a `GenesisScratch`.

# v43.4.1 — a contact's key is asked of the contact, and relayed routes stop costing rounds

**2026-10-31.** **PATCH** from v43.4.0. Pins CIRISPersist **v59.1.2** (verify v20.2.0 unchanged).

- **A parked row's Key is asked of the peer that offered it.** v43.4.0 put every row parked on an
  absent signer Key into the set reserved for keys a person is waiting on. That set is capped at 64
  and drained in name order, one per round. On the cross-NAT harness, 778 parks, mostly gate-peer
  keys nobody serves, filled it, so the contact's owner key was never asked. That key also signs the
  contact grant, so the receiver couldn't verify the request. A park now routes its Key to the peer
  that offered the row, and the priority set is kept for people.
- **A route a peer merely relayed is held on its absent Key but never asked about.** A relay offers
  every announced node's route (CC 5.3.4 I5), so a node parks hundreds of routes for nodes it will
  never reach, and each ask would replace that peer's whole replication round. A route offered by its
  own node still asks, and so does a relayed route whose node this node sends to (a contact's node,
  once the contact grant names it).

# v43.4.0 — direct links that recover, traces that ship, files in chats

**2026-10-30.** **MINOR** from v43.3.0. Pins CIRISPersist **v59.1.2** (verify v20.2.0 unchanged).

- **persist v59.1.2: a phone resolves its owner (CIRISPersist#1162).** On a node that reaches persist
  through the directory ops proxy (the pyo3 `init_edge_runtime` path: phones and agent-embedded nodes),
  every `AttestationQuery` read failed with "method execute_attestation_query has no DirectoryOp". The
  phone never resolved or pushed its own owner-binding, and a desktop it contacted read its owner as
  `CONTACT UNRESOLVED`. The proxy now carries the query (and three occurrence/composer reads). Both
  sides must be on 59.1.2. Edge carries the fix by pin.

- **A room peer that refused before it joined the room is asked again (#920).** On the live mesh, the
  room's creator proposed a direct link while the joiner was not yet in the room, and the joiner
  refused. Two bugs then kept the pair room relayed for good:
  - the refusal was pinned to that link forever;
  - the joiner's replies went back over the creator's link (the reverse path), which never proposed.

  Now a refusal backs the peer off like a timeout, with leviculum's 60 s per-link proposal cooldown
  as the base, and a reverse-path send proposes too. The link comes up direct on the first send after
  the cooldown once both nodes share the room.
- **Two nodes behind one NAT come up direct.** The agent's local mesh then showed both nodes
  reporting the same public IP, and both punches failing: a home router that doesn't hairpin never
  delivers a punch sent to its own public address. leviculum (CIRISAI fork c6d0a224) now exchanges each
  side's host candidate in the upgrade signals (an optional `"l"` key, byte-identical to rns-rs when
  absent). When both public IPs match, each side punches the other's host candidate as well.
- **The trace send set reads the agent's consent on a split home.** The owner's
  `consent:replication` grant names the agent, but the bridge read consent by the node's wire key,
  whose set is empty. Every round narrowed to first contact, and no `trace:*` row ever shipped.
  `ReplicationRuntimeConfig::consent_subject_key_ids` names whose consent the send set reads. Empty
  falls back to `local_key_id`.
- **A chat message carries a file in the room.**
  - `chat_message_attachment_in` names a file already shared into the room
    (`FIELD_ATTACHMENT`), with an optional sealed caption.
  - `ChatMessage.attachment` reads it back.
  - A revision keeps the attachment.

# v43.3.0 — chat revisions, direct links for room peers, and no lost first Resource

**2026-10-29.** **MINOR** from v43.2.3. Pins CIRISPersist **v59.1.1** (verify v20.2.0 unchanged).
Carries v43.2.2 and v43.2.3 forward to main.

- **A whole envelope that overtakes its link's handshake is held, not lost.** A Resource on a fresh
  link can reach the receiver ahead of the link's last handshake part. It was held until the link was
  keyed, but only up to 256 KiB, so any first Resource over 256 KiB was dropped
  (`link_seal_dropped_before_keys`) after its sender had counted it delivered. The identity hold had
  the same bound. Both now fit one frame of the largest size edge carries per link, and a node-wide
  bound (`HELD_BYTES_NODE_MAX`) keeps links that never finish their handshake from pinning memory.
  This was the macOS failure in `link_pool_819` on the v43.2.3 tag run.
- **An author revises, withdraws or recants a chat message (CIRISPersist#1155).**
  - `chat_message_supersede_in`, `chat_message_withdraw_in` and `chat_message_recant_in` each name
    the message's current head. They are born in the room at federation tier and written with
    `put_attestation`, not shared.
  - Withdraw and recant carry a closed `ComposerReason` code, since a room-scope row is plaintext
    to every holder.
  - `rows_in_room` folds a message out only on its author's own composer (`composer_is_authors`)
    and drops another member's. Before, any participant's composer hid the row it named.
  - `ChatMessage.edits` names a revision's predecessor; `widens` is now set only on a widening.
- **A room peer reached through a server is brought direct (#915).** After a send to a peer this
  node shares a room with ships over a link that crosses a transport node, edge proposes bringing
  that link direct, without waiting on the outcome. It proposes only to room peers, because a proposal
  reveals this node's public address.
- **`init_edge_runtime` takes direct-link settings.** The new kwargs are `direct_link_facilitator`
  (`"host:port"`), `direct_link_serve_port` (UDP) and `direct_link_accept` (`"room_peers"` |
  `"identified_only"` | `"off"`). They default to the previous behaviour.

# v43.2.3 — release assets publish again

**2026-10-29.** **PATCH** from v43.2.2. Pins CIRISPersist **v59.1.1** (verify v20.2.0 unchanged).
No wire or API changes.

- **Link shaping keeps absolute deadlines (#905).** The Poisson cover timer slept a fresh interval
  from each wake, so on a loaded host every late wake thinned the window and the real share drifted
  above ρ. Each emission is now due at the previous deadline plus the drawn wait (or now plus the
  wait, if the previous deadline is more than one window old).
- **The owner-binding witness accepts either bounded path** (`owned_devices_route_682`): the
  binding reaches the dark pair either admitted by the receiver or pushed to it, and macOS takes
  the second path. The receiver-side rung now has its own deterministic witness,
  `the_receivers_own_owner_admits_a_sibling_binding_on_the_rung_727`.
- These two tests failed the macOS lanes of the v43.2.0, v43.2.1 and v43.2.2 tag runs, so none of
  those published release assets.

# v43.2.2 — live chat between two people's nodes, end to end

**2026-10-28.** **PATCH** from v43.2.1. Pins CIRISPersist **v59.1.1** (verify v20.2.0 unchanged).

- **persist v59.1.1: `principals_of` keeps a peer node's owner.** A node lost its owner whenever the
  room's creator held an unagreed, identity-signed occurrence row for it (a #932 H1 mistaken for a
  #889 revocation). A pair-room invitation was then `NotInAudience` for the invitee's node, and edge's
  bridge withheld it on every round (`attestation withheld — the recipient is not in the row's
  audience … membership:proposal:v1`). Edge carries the fix by pin; no edge code changes.
- **persist v59.1.1: a pair room's later messages open.** Both nodes of a pair room mint epoch 0, so
  a blob fetched after its grants met two granting minters and was bound to its author (a person
  key, holding no DEK): every later conversation turn read `not_granted`. persist's
  `epoch_minter::resolve` now keeps the granting minter whose principals include the author. Edge
  carries the fix by pin.
- **A relay also hands a published owner's live root acceptance to a first-contact peer (#907).**
  v43.2.1's subject Pull relayed a contact's announced owner-binding but not their root
  acceptance, so a node that met a person only through the canonical could resolve their node but
  never a root in common with it, and the pair room was never keyed. The relay now also admits
  `delegates_to(owner → R)` at federation scope (`trust:accepts:v1`) when the acceptor is an owner it
  publishes and the acceptance is live.
- **A key a person is waiting on is asked before background repair (#904).** A contact paste
  (`request_key_body`) is asked in the next recovery round, ahead of routed repair names, through
  `ReplicationDirectory::request_signer` (a bounded priority set apart from the repair queue).
- **A host that reuses a running Edge can arm its blob plane: `Edge::arm_fold_host`.** An
  agent-embedded server node reuses the Edge the pyo3 runtime built, which arms neither the scope
  address table nor a chunk source. Every room blob pull then refused `NoAddressTable`, no peer could
  fetch a body from the node, and room address installs did nothing. `arm_fold_host(chunk_source,
  scope_native)` arms both, set-once, on the built (or running) Edge; the inbound loop reads the
  chunk source per frame. Witness `a_running_edge_armed_late_serves_and_pulls_the_room_body`.
- **A store-gate refusal on axis 1 or 2 is retried.** Who may hand this node bytes, and whether it
  is in their audience, read directory facts that can still land, so these refusals now book a retry
  instead of ending the pull. Axis 3 (the operator declined) stays terminal. The axis-1 refusal logs
  which side lacked the room.
- **The blob puller's "me" is the node.** Handed the actor's key id on a split home
  (`use_node_identity`), the puller uses `Edge::advertised_key_id` instead, with a warning; the store
  gate had been resolving the actor's principal and refusing every room blob.
- **The mutual-peer relay witness is deterministic** (`attributed_allegiance_659`): its macOS race
  failed the v43.2.0 and v43.2.1 tag runs, so neither published release assets.

# v43.2.1 — a contact's announced device arrives on request, not twenty minutes later

**2026-10-27.** **PATCH** from v43.2.0 (persist v59.1.0, verify v20.2.0 unchanged). Unblocks
CIRISAgent 2.17.0 (live chat between two fresh nodes whose only shared peer is the canonical).

- **A conferred server answers a stranger's Attestation subject Pull with the subject's announced
  testimony (#907).** After a contact add, a fresh node held the contact's owner key but not their
  announced `delegates_to(owner → node)` binding, so a directed consent grant had no recipient node.
  The canonical held the binding but refused the Pull ("not publicly pullable"), and its oldest-first
  advertise reached today's rows about twenty minutes later. A requester that is not the subject now
  passes the same gate as a public-plane identifier lookup (a shared trust root, the per-requester
  lookup limiter) and is answered with the subject's own owner-bindings and root acceptances at
  `cohort_scope: federation`, keeping only the rows the fetch gate would serve that requester. The
  fetch gate stays the whole disclosure decision (#752's rule: a live announced binding of a node the
  server publishes), so this changes timing, never reach, and every listed ref is fetchable.
  Takes effect where the canonical runs it. Witness
  `a_strangers_subject_pull_gets_the_announced_binding_only_907`; the server's
  `a_contacts_announced_owner_binding_arrives_on_a_subject_pull` passes on it and fails on v43.2.0.

# v43.2.0 — two strangers connect: the pre-seal route fetch; reciprocal link shaping

**2026-10-22.** **MINOR** from v43.1.1 (persist v59.1.0 unchanged). CC 1.0-rc9 → rc10 text: the
pre-seal route fetch (5.3.3.5 E1, CIRISConstitution#172, `CLM-pre-seal-route-fetch`) and link
shaping (5.4.3, `CLM-link-shaping`).

It also carries everything in the v43.1.2 hot patch (below): attribution when two keys claim one
transport destination (#888), the chunk-pull stall fix (#887), and the 2026-10-24 advisory bumps (#890).

## Link shaping (CC 5.4.3 rc10; CLM-link-shaping) — off by default

Reciprocal per-link traffic shaping, negotiated right after the transit KEX. A shaped link
carries constant-size frames (the link's channel payload MDU) at Poisson times in BOTH
directions, whatever either end has to say: real frames when the per-link budget admits one
and the queue holds one, cover frames otherwise. A wire observer sees the same stream idle or
busy; link existence and setup stay visible (the CC says so). It replaces the never-built
universal 1.4 KB envelope rule.

- **Negotiation.** With a non-`off` class the dialler sends a `SHAP` offer as the link's first
  SEALED frame (class, its frame size, the frames/s it can afford on this link under its
  node-wide cap, ρ, W) and waits for the peer's offer (10 s). The responder answers with its own
  offer, bare, then both resolve the two offers by one pure function: the lower byte rate at the
  smaller frame, the smaller ρ, the longer W. Either side `off` ⇒ the link runs unshaped, by
  agreement (`link_shaping_unshaped`); a node with `require_shaped_links` closes it by name
  instead (`link_shaping_refused_unshaped_peer`). There is never a half-shaped link: a bare
  frame on a shaped link, a shaped frame on an unshaped one, or a Resource on a shaped link is
  refused and the link closed (`link_shaping_dropped_wrong_kind`). A 43.1 peer never sees an
  offer unless this node's class is on; its silence leaves the link unshaped.
- **Budget classes** (per-link bytes/s, steward knobs): `server` 7000, `home` 2800,
  `phone-wifi` 1400, `phone-cellular` 350, `off`. The node-wide cap (default eight links' worth)
  bounds the sum of agreed rates; below one frame per 10 s an offer is `off`, never a trickle.
- **Data path.** Only identity-plane links; A/V and scoped links never enter the shaper. On a
  shaped link every outbound frame is cut to shaped-frame bodies and queued on the link's
  shaper (bounded, 4096 bodies; a full queue defers the send, nothing is dropped); the Resource
  lane is not used. Each frame is `SHPF` ‖ kind ‖ length ‖ body ‖ random pad, sealed. The
  receiver drops cover (`link_shaping_cover_received`) and routes a real body as the frame it
  carries.
- **Knobs.** `init_edge_runtime(shaping_class=..., shaping_rho=0.5, shaping_window_seconds=600,
  shaping_node_cap_bytes_per_s=..., require_shaped_links=False)`; Rust
  `ReticulumTransportConfig::with_shaping`. UniFFI hosts get the knobs in a follow-up.
- **Metrics.** New `link_shaping` family: `offered`, `agreed`, `unshaped`, `frames_real`,
  `frames_cover`, `cover_received`, `queue_deferred`, `send_failed`, and the refusals above.
- The ρ / W defaults per class (ρ 0.5; W 600 s, 3600 s for `phone-cellular`) come from the
  measured grid in `docs/SHAPING_RHO_W_2026-10-22.md` (288 cells on edge's production Poisson
  scheduler and budget meter, real T2 row sizes).

## Also in this release

- **#881 — an unclaimed node rounds with the bundle's serve nodes by itself (opt-in).** With
  `bundle_bootstrap_peers=True` on `init_edge_runtime` (Rust: `ReplicationRuntimeConfig::
  enable_bundle_bootstrap_peers`) the replication runtime adds the baked bundle's seated serve
  nodes as initiator peers on the bootstrap planes (Key, IdentityOccurrence, TransportDestination
  and their two revocation planes), merged into every peer set the host gives it (`start`,
  `set_peers`), independent of consent. Those planes already have everyone-reach for announced
  nodes (#682) and admit unattributed receipt (#402), so nothing new is exposed; a fresh device
  then receives its owner's announced route row from a canonical with no host-side Pull. Off by
  default and off under a test trust root, so a runtime outside the production mesh never rounds
  against a canonical it cannot reach. The host's explicit subject Pull stays correct and may remain.
- **#882 (CC rc9 I3) — the #659 floor's exemption is narrowed.** Before Rooted, a self-authored
  row crosses to an Attributed peer only if it is one of this node's allegiance facts
  (owner-binding, acceptance, self-charter), or its data subject is that peer itself (its
  consent grant, a row addressed to it), or it is placed in a cohort (self, family, community,
  affiliations) whose membership audience the peer already passed: a self holding claim reaches the
  owner's other device (CC 6.1.5.3) and an invited stranger who joined a community receives its
  rows (CC 3.1.3.2); a self-authored consent grant, score or content row about a third party at
  federation scope stays behind the floor (`recipient_not_rooted`) until Rooted. Pair
  rooms are unchanged on the rows they send to the peer; the Server's chat ladder on this tag
  decides whether the subject carve tightens further.
- **CC vendoring stays at rc8.1 (`157039d`).** Edge's namespace matcher is persist's
  (CIRISPersist#924), and persist v59.1.0 vendors rc8.1; re-vendoring rc9 here alone diverges on
  the two rc9 families (`identity:occurrence_revocation`, `transport:canonical_rebind`). The
  move to rc9 rides persist's rc9 adoption.
- UniFFI hosts: the shaping knobs are not yet on the UniFFI builder (Python only); follows.

## Field fixes

- **#867 — a dialled link binds the seal to its wire id.** After an establishment retry leviculum
  re-keys the dialler's link under a fresh id while `connect` returned the original; under E1 the
  handshake bound the stale id and the responder the wire id, so the link was refused at its first
  sealed frame. Edge now moves its per-link state onto the wire id once a dial establishes, on the
  identity, scoped and A/V dial paths (`link_rekeyed_to_wire_id`). Needs leviculum
  `v0.31.1+ciris.1` (`ReticulumNode::wire_link_id`, CIRISAI/leviculum#86).
- **#879 — the dialler binds the responder's on-link announce.** A responder never identifies to
  its dialler, so the dialler dropped every on-link announce as `announce_frame_link_unidentified`.
  It now binds the announce when its transport key names the destination it dialled (the link proof
  already authenticated that). Both directions are counted (`peer_binding.announce_frame_bound`) and
  witnessed on the sealed exchange.
- **#875 — operator log lines say whether a cited issue is history or open work.** Every issue
  citation in a WARN, ERROR or `drop_inbound` string now reads `history: CIRISEdge#N` (closed) or
  `tracked: CIRISEdge#N` (open), 283 in all, enforced by `tests/log_citations.rs` over
  `tools/log_citations.py`. The no-route dial lines are WARN, once per peer per ten minutes with the
  suppressed count.
- **#863 items 4 and 7 (A/V spine).** A link dialled to a scoped address that establishes just after
  its epoch is sealed keeps its plane (the scope table remembers retracted addresses for
  classification only; a sealed epoch still receives nothing). A derived dial (scoped or A/V) tries
  each of the peer's distinct transport keys when a link proof is refused, so a peer that rotated
  its transport identity stays reachable.
- **#887 — a slow holder is no longer retired by one stall.** A chunk fetch that timed out counted
  as a transport error strike, and a pull runs eight lanes against a strike limit of three. One
  stall on a single holder (a restarted requester, a congested reverse path) timed out three lanes
  together, retired the only holder for the whole pull, and every later chunk failed with "no holders
  left". This is what failed the bigfile resume witness on the 43.0, 43.1 and 43.2 branches. A
  timeout is now silence, measured in wall-clock time: the holder is retired only after it has
  answered nothing for `error_strike_limit` per-request windows (90 s by default), so overlapping
  timeouts of one stall count once and a holder that never answers is still retired (#616's bound).
  Refusals and other transport errors still strike. The chunk timeout is the typed
  `TransportError::Timeout`, and an answer that lands after its fetch timed out is kept for one more
  window: the retry takes it without asking the holder again, where before it was discarded after
  its whole transfer was paid (`blob_dag_chunks` counts `answer_timed_out`, `late_answer_kept` and
  `late_answer_used`). On the holder, a repeat request for a chunk whose answer is still being sent
  to the same requester starts no second transfer (`serve:coalesced_in_flight`). Without that, each
  requester timeout added another full ~1 MB send of a chunk already in flight, and a restarted
  requester (same key) doubled the load again on top of the answers still headed to its dead
  process. On two cores the transfers then outlasted the reverse path's 45 s cap, were abandoned and
  restarted, and the resume stalled. The witness now passes pinned to two cores, slower than any
  failing CI run.

## The pre-seal route fetch (CC 5.3.3.5 E1; CLM-pre-seal-route-fetch)

v43.1.1 let two peers seal with no canonical when each HOLDS the other's own hybrid-signed route
row (from any source). Two strangers on a bare mesh hold only each other's announce, and an
announce cannot carry a post-quantum transit pair, so v43.1.1 refused that dial by name
(`link_seal_refused_no_pair`). Now:

- **The dialler**, holding no pair authenticated to the node it means to reach (no Rooted
  binding, no copy of its signed row, no pairing pin) and a path to it, opens the link and sends a
  **route request** (`CTKR`: the dialled key id, and whether it holds that key's record) as the
  link's first frame. It waits for the answer, checks BEFORE any write that the row is signed by
  and about the dialled key, admits the carried key record (when it asked for one) through
  persist's key door, puts the row through persist's authenticated admission, and resolves the
  pair exactly as a held copy is resolved (CLM-seal-authenticated-pair: signer, #1103
  fingerprint, in-row separation, signature re-verified). Only then does its `CTKX` handshake go
  out. A row signed by or about another key, a non-answer, a timeout, or a refusal from the
  responder is a named refusal (`link_seal_refused_route_*`); the link closes and nothing is
  stored. A successful fetch is counted `link_seal_pair_route_fetch` and said once per peer.
- **The responder** answers only for its own occurrence key, only with its own live
  hybrid-signed `transport_destination` row carrying a pair (`CTKA` frames, the one unsealed
  frame set besides the handshake), plus its own `key:record:v1` row when the dialler said it
  holds none (a stranger cannot verify a hybrid signature without the signer's public record;
  that row is the same public, self-signed row the key plane replicates to everyone). The
  receiver order runs before the request is read past its tag: once per link, then node-wide
  (32 per 10 s). It serves nothing and buffers nothing until the handshake seals the link; its
  announce and bundle follow sealed, as before. The handshake budget runs from the request
  (30 s) so the answer and the dialler's handshake both fit.
- A no-path target with no pair is still `NoRouteToPeer`; A/V leg dials still need a held pair
  (the identity link exists by then). The pairing pin (CC 3.2 (f)) stays the failover for two
  nodes that cannot exchange a single public frame.
- Witnesses (`tests/link_seal_e1.rs`): two strangers seal after the fetch; a fresh stranger
  fetches the key record with the route; a non-answer refuses the link; an answer signed by
  another key is refused and never stored; nothing is served before the seal; a request over
  the receiver order is refused before it is read and a bare announce supplies no pair. The
  v43.1.1 witness that a pair-less dial is refused became the receiver-order witness; the
  pairing-pin and #722 negative-control witnesses were re-pointed at the new behaviour (the
  pin still writes nothing; the #393 item-2 gate still refuses a row from a peer with no
  verified route, even though the transport now delivers it).
- New `link_seal` labels: `link_seal_route_request_sent`, `link_seal_route_requested`,
  `link_seal_route_answered`, `link_seal_pair_route_fetch`, and the refusals
  `link_seal_refused_route_{request,rate_limited,not_ours,unavailable,answer,answer_signer,answer_unverified,timeout,closed,send}`.

# v43.1.2 — a link whose identity two keys claim is attributed to the key its handshake names

**2026-10-24.** **PATCH** from v43.1.1 (persist v59.1.0 unchanged). Hot patch for CIRISEdge#888,
seen in production between two people's nodes on ciris-server 0.5.235.

## The fault

An install that split its pre-split agent key from its node key left both keys holding a live,
signed, rooted `transport_destination` row for one Reticulum destination. Edge attributed an
inbound link to the first matching key of a `HashMap` walk. When that was the agent key, the
dialler's transit KEX, which runs as the node key, was refused on every handshake as
`link_seal_refused_claim_mismatch`. No sealed link formed, rounds timed out, and chat never
connected. A restart did not help, because the stale row is in the store.

## The fix

- **Attribution is chosen, not stumbled on.** Every key bound to a link's proven transport
  identity is a candidate. The link is attributed to the key the dialler's KEX claims when that
  key is itself bound to the identity: the directory corroborates the claim instead of
  contradicting it. Otherwise it goes to the one `node`-typed key, since a node key is the
  transport identity and an actor key never is. Otherwise it goes to the lowest key id, so the
  choice is the same on every pass. The rule never admits a key the old matcher would not have
  picked; it only stops the pick being arbitrary.
- **A link attributed before its claim arrived is re-attributed, not refused.** When the claim
  check finds the claimed key among the identity's bindings, the link moves to it, and the frame
  in hand is attributed as the link now is. A claim naming a key that is not bound to the identity
  is still refused (`a_claim_that_is_not_the_links_peer_is_refused_e1`).
- **Links this node dialled** choose by destination with the same rule, minus the claim.
- **An agent-typed transport key is named, not yet refused.** The steward's ruling: an agent does
  not announce at a transit key; it is reached through its node's binding. A transport running
  under an `agent`-registered key logs one ERROR naming it. Its route is still published on this
  line. Agent-typed transport keys were the model before the actor/node split (#541), so refusing
  them would drop nodes still running that way off the mesh. Attribution already makes an agent row
  lose every tie to a node key, which is the #888 fix. Refusing the publish is a dated fleet-floor
  change.
- **Observable.** `peer_binding` counts `peer_binding_attribution_shared`, `_by_claim` and
  `_by_node`. One WARN per identity per ten minutes names every bound key, the choice and the
  rule.

## Also: a slow holder is no longer retired by one stall (#887, backported from 43.2)

This patch's own CI hit #887: the bigfile resume witness failed with "no holders left". It is a
production bug on this line too, so the 43.2 fix is backported unchanged.
- A chunk timeout no longer counts as an error strike; a holder is retired only after answering
  nothing for 90 s, so one stall across a pull's eight lanes can no longer retire the only holder.
- An answer that lands after its fetch timed out is kept for the retry.
- A holder sends one body per (requester, chunk) at a time, so retries no longer pile duplicate
  ~1 MB transfers onto a congested link.

**Advisories (published 2026-10-24).** Lockfile patch bumps fix RUSTSEC-2026-0385 (ctutils 0.4.5),
RUSTSEC-2026-0386 (tokio 1.53.3) and RUSTSEC-2026-0387 for crypto-bigint 0.7 (0.7.7). RUSTSEC-2026-0387
for crypto-bigint 0.5.5 is ignored with its reason: it is reached only through elliptic-curve 0.13 in
CIRISVerify's crates and openmls, has no 0.5 fix, and shipped unchanged in v43.1.1 (#890).

The data-plane side, where a newer route retires the older one at admission, is CIRISPersist#1122.
Until it lands, the stale agent row stays in stores and this rule keeps it from taking the link.

Witnesses: `tests/link_seal_e1.rs` binds a second key to the dialler's transport identity at the
responder, once agent-typed and once as a second node key. Both deliver the dialler's frame
attributed to its node key with no claim mismatch. Against v43.1.1's attribution both fail on
every run: the dialler's send is refused. Unit tests cover the rule and the agent-key route
refusal.

# v43.1.1 — two peers connect with no canonical; a skipped row is never stranded; evidence rows name their code

**2026-10-21.** **PATCH** from v43.1.0 (persist v59.1.0 unchanged). Three field findings from
CIRISServer's v43 adoption, and the conformance fix.

## Two peers connect with no canonical (CC 3.3.6.2 + E1 + 5.3.4, rc9 `c8f0d12`)

Under the per-link seal a dial is keyed from the dialled node's transit pair, and that pair
travels on exactly one row: the node's own hybrid-signed `transport_destination`. An RNS announce
carries the transport identity, never the pair. v43.1.0 resolved the pair only from a *Rooted*
binding, and nobody relayed signed route rows, so two persons' nodes that heard each other's
announces could never seal, never exchange their allegiance facts, and never root (CIRISServer's
T2). The CC never required Rooted for the pair; it requires a pair **authenticated to the identity
dialled**:

- **Pair sources, in order** (`PeerTransitResolver::resolve_authenticated`): a live Rooted binding;
  else the dialled node's **own hybrid-signed route row** (signer = the dialled key, the #1103
  fingerprint, the in-row separation, the signature re-verified at use); else, for first contact,
  the pairing pin (CC 3.2 (f)). A bare or unsigned announce never supplies a pair. The source is
  logged once per peer at INFO and counted (`link_seal_pair_rooted` / `_self_signed_row` / `_pin`).
- **A held signed route is relayed.** The TransportDestination plane now offers every held route
  that is a node's own signed statement and carries a pair, not only this node's own. The #682
  reach gate still withholds an unannounced node's row from everyone but its owner's nodes. Any
  mutual peer therefore hands two nodes each other's pair; a canonical is one source of route rows,
  never a required party.
- Rooted governs what a peer is *served* (#659), not whether two keys may speak. Until a peer is
  Rooted, only the bootstrap kinds, the allegiance facts and the first-contact plane cross.
- **Not in this release:** two nodes with *no* mutual peer and no contact code hold only each
  other's announce, which cannot carry the pair. The CC ruled (E1 rc9 `64a1d1c`) that such a
  dialler's first frame is a route request and the responder answers with its own signed route
  row, the one public thing besides the handshake that crosses unsealed, with the pairing pin as
  the failover. That frame ships in 43.2 (CLM-pre-seal-route-fetch). Until then two strangers on
  a bare mesh reach each other through any mutual peer or a pairing code.
## Replication

- **A row skipped as not advertisable is never stranded behind the advertise watermark.** The
  per-(peer, plane) watermark tracked the *read*, so it passed a row the projection filter
  rejected and only the rolling re-sweep came back to it. Each watermark now records the earliest
  position before a skipped row, and when an advertise input changes (the self-publish set, the
  per-kind publish selector, the cohort) every watermark that passed a skipped row rewinds, so
  the next round re-reads it.
- **The advertise says what it did.** Per round, per peer, one summary line
  (`listed = not_advertisable + withheld + duplicate + offered`, the watermark before and after,
  the pass); each skipped row at DEBUG with its id, dimension, attester and reason; self-publish
  set changes at INFO; re-sweep cycles at INFO (WARN once past 15 min); a previously skipped row
  finally offered at DEBUG. Counters: `EdgeMetrics::advertise`.
- **Allegiance witnesses** (`tests/attributed_allegiance_659.rs`): two persons' nodes, and one
  owner's two devices, root through their own allegiance facts over real sealed links. Every
  "attestation withheld" line now names the row (`attestation_id`, `dimension`).

## Transport

- **A Resource that beats the handshake is held sealed and delivered once the link is keyed.**
  A Resource and the Channel ride different event planes, so under load a dialler's first
  Resource could complete at the responder before its last handshake part and was dropped
  (`link_seal_dropped_before_keys`), with the far end waiting out its timer. It is now held
  (bounded) and opened in order (`link_seal_held_before_keys`).

## Evidence

- **Evidence rows name the implementing `src/` symbol; tests are witnesses** (CIRISEdge#410 §3,
  CIRISConformance `test_583_field_conformance_manifest.py`). v43.1.0's test-evidenced rows
  (`EDGE_CC_TEST_EVIDENCE`) named `tests/…#test`, which test_583 refuses. Each row now carries the
  function or type that enforces its claim (`impl_anchor`, the one emitted into
  `evidence/CIRISEdge.cc_impl.tsv`) and its witness tests (`witness`, recorded in Rust, not
  emitted), one row per (claim, implementing symbol). New guards: every impl anchor is a `src/`
  item that exists (`every_evidence_impl_anchor_names_a_src_symbol`), and every emitted row passes
  test_583's shape rule (`every_emitted_evidence_row_names_a_src_symbol_583`).

# v43.1.0 — A/V calls: the host call API on the sealed transport

**2026-10-20.** **MINOR** from v43.0.0. Additive API on the v43 sealed transport. **Persist v59.0.0 → v59.1.0**
(bundle only: the baked genesis bundle is the v4 amend, so a fresh production node opens with the
canonical's transit pair Rooted; no code, ABI or digest change).


## Also in this release

- **`TransportError` gains `LinkProofRefused`**; exhaustive downstream matches need an arm.
- **Bootstrap logging:** a dial refused for want of a peer's transit pair (`link_seal_refused_no_pair`,
  the normal state until two people learn each other's pair through the canonical) is said once per
  peer at INFO, then at DEBUG, and is re-armed when the pair resolves. It was ~18 WARN lines per peer.
  The metric still counts every refusal.
- **Security updates:** `rustls-webpki` 0.103.16 (RUSTSEC-2026-0382, distrusted intermediates
  accepted in certificate verification) and `webpki-roots` 1.0.10 (RUSTSEC-2026-0381). The 0.26.11
  webpki-roots shim that verify still pulls forwards to 1.0.10 and is waived by name; `basic-toml`
  (uniffi build tool, unmaintained) is waived.
- **CI:** the darwin-aarch64 wheel build gets 75 min per attempt (v43.0.0's tag published no
  assets: the build of persist v59 outran 30 min).

## The host call API (#805 items 5–6, A11)

- **`Edge::join_call(room, …)` → `Call`.** A call is a room's stream set. It publishes the caller's
  stream, subscribes to the other attendees' streams, and has frames, events, layer policy,
  attendance and leave. Every call leg rides a v43 sealed link and uses the link's transit keys; the
  call holds no key of its own.
- **The call record is a CEG attestation.** Each attendee authors ONE `chat:call:v1` row (attester =
  subject = that attendee), placed at room scope like a chat row. Attendees are the union of
  subjects over the call's rows. **Attendance is read by `call_id`, never by current membership**, so
  a member removed from the room stays an attendee. An attendee's own withdrawal folds.
  `join_call_as` refuses a row that is not the actor's own (`CallError::ActorIsNotTheSubject`).
- **Python:** `Edge.join_call(room, keep="unkept", relay=False)` returns a `Call` with every Rust
  verb. `frames()` and `events()` are async iterators of dicts. Arguments are validated at the
  boundary (ValueError), and refusals carry a stable token prefix.
- **A/V stream keying:** one DEK per (stream, room epoch) from the room's MLS group
  (`STREAM_DEK_LABEL = "ciris-stream-dek/v1"`, CC 5.1 rc8). The stream label is spelled
  `"av-" + lowercase hex`. **The chunk seq is the epoch-local stream counter (#846 part 1): reset at
  every epoch roll, refused past u32.** That is an A/V wire change from v43.0.0, which had no host
  call API, so no deployed caller is affected.
- **Not in this release:** A9, the in-band signed tree head (CIRISEdge#878).

## Peer bindings: a key that is not the destination's (v43 InvalidProof)

A dial checks the link proof against the Ed25519 that this node holds for the peer. CIRISServer's
canonical boot prime stored the canonical's FEDERATION key at its named destination. When it won
its boot race against the trusted-peer prime, every dial to the canonical failed with leviculum's
`InvalidProof`, and nothing healed it. That is the one joiner out of two that never completed first
contact. A named destination hash commits to the one transport identity that can prove a link to
it, so edge now catches the wrong key in four places, each counted on the new `peer_binding`
metric family (PyO3 and UniFFI snapshots):

- **Heal:** when the owner's announce for the SAME named destination carries a transport identity
  that reproduces the destination and the stored key does not, the stored key is replaced. Trust is
  kept (`peer_binding_transport_key_healed`). The route-supersession decision now takes both keys as
  inputs. A key that could itself be the destination's is never touched, and a non-owner is still
  refused first.
- **Dial:** if leviculum holds an announce-learned identity for the destination that reproduces it
  and differs from the binding, the dial uses leviculum's key (`peer_binding_dial_key_from_announce`).
- **Named:** a proof that fails against the binding is `TransportError::LinkProofRefused
  { key_id, target_dest }` (`peer_binding_link_proof_refused`; error class `link_proof_refused`). It
  was reported as `Timeout(30s)`, returned at once.
- **`ReticulumTransport::prime_peer(key_id, dest_hash, transport_pubkey64)`:** the production prime.
  It takes the full 64-byte transport identity (`x25519 ‖ ed25519`, as the announce and the signed
  `transport_destination` row carry it) and refuses one that does not reproduce `dest_hash`
  (`peer_binding_prime_refused`). **CIRISServer must move both boot primes to it.**
  `inject_rooted_peer_for_test` stays for tests only. PyO3's `prime_peer` (32-byte Ed25519) is
  unchanged.

## Evidence (CIRISConstitution#172)

The CC claims now have generated manifest rows (`EDGE_CC_TEST_EVIDENCE`, guarded by
`every_test_evidence_anchor_names_a_test`):
- CLM-first-contact-seal-key-bound and CLM-pairing-payload-transit-pin (3.2);
- **CLM-transport-edge (5.3.3.5)**: the #872 withhold is lifted, because an audit found no unsealed
  edge send on an RNS link;
- CLM-wholeness-witness and CLM-member-commitment-unique (6.1.1);
- CLM-bundle-seeds-transit-pairs (5.3.4) and CLM-serve-seat-announced (5.3), as supporting rows.

## Also

- A fresh device reaches its owner's node in two hops through a bundle-seeded canonical (new
  witness). The bundle alone seeds only the seated serve nodes.
- E4: a room call between two members behind a facilitator runs over a punched interface (loopback
  witness; traversal of a real NAT is not exercised).
- The CLM-registry-wire layout witness now seals a chunk_seq within u32.

# v43.0.0 — the sealed transport: every RNS frame under a hybrid transit seal; persist v59.0.0

**2026-10-20.** **MAJOR** from v42.0.0. **Fleet break, all or nothing (CC 5.3.3.5 E1, rc9):** a
node on v43 exchanges nothing with a node that does not run the seal. Old nodes cannot talk to the
mesh until they upgrade. CIRISManager carries the fleet upgrade with the new agent release.

## The seal (CC 5.3.3.5 E1, CIRISConstitution#172)

- **One hybrid KEX per RNS link, as its first frame.** The CC 3.3.6.2 transit KEX (X25519 +
  ML-KEM-768, bound to the link's `link_id`) runs before any edge frame. Every frame after it, on
  the Channel, Resource, request and response lanes in both directions, is sealed (AES-256-GCM,
  a key per direction, a counter per lane, a 128-frame replay window). The RNS link itself stays
  classical and is not relied on for post-quantum confidentiality. There is no classical fallback
  and no caller-supplied key. A/V's outer seal uses the link's keys, so a link runs one KEX.
- **Dialler:** resolves the dialled node's transit pair (Rooted only) before connecting. With none,
  the dial is refused by name and never made. A target with no path is `NoRouteToPeer`.
- **Responder:** serves nothing until the handshake completes, then seals. Each failure is a named
  refusal that closes the link: no handshake, a non-handshake first frame, an oversize or malformed
  handshake, a classical-only suite, a claim mismatch, or a frame that fails to open. All are
  counted on the new `link_seal` metric family (PyO3 and UniFFI snapshots).
- **First contact is unowned but never anonymous (CC 3.2 adding-a-device (e)).** An unattributed
  initiator may complete the seal. That link carries only the first-contact plane, and the
  request's signer, its carried key record and the handshake's initiator key must be one key.
  `first_contact_matching_code` derives the six-digit code from that key; hosts should use it.
- **Pairing-code pin (CC 3.2 (f)).** For offline or LAN-only first contact, the owner's pairing
  payload carries the owner node's transit pair as `PairingTransitPin`. It keys that one link only,
  and is never stored or resolved as Rooted. **CIRISServer must carry `PairingTransitPin` in its
  device-join pairing payload** (~1.6 KB base64: a large QR or a LAN hand-off).
- **Bootstrap (CC 5.3.4):** the genesis bundle v4 (`serve_transport_destinations`, persist v59)
  seeds the seated serve nodes' transit pairs Rooted at first open. A quorum `canonical_rebind`
  supersedes a seeded pair; a unilateral rotation is refused.
- **Offline emit for the bundle re-mint:** `ciris_edge.emit_transport_destination(engine,
  identity_path, node_key_id, …)` (and the harness `edge_node emit-transport-destination`) signs a
  node's transport_destination row, transit pair included, from its own custody with no network.
  It refuses a row without a pair. **Ceremony order:** canonical operators emit, the 3-of-3 final
  genesis re-mints the v4 bundle, then releases carrying that bundle ship with the seal.
- **Standard LXMF clients (Sideband and similar) get nothing.** There is no public classical lane.
- MTU: the seal costs 25 bytes per frame (the base-MTU Channel payload goes from 425 to 400).

## persist v58.0.0 → v59.0.0

- **Key plane as rows.** Keys, revocations, identity occurrences and occurrence revocations travel
  only as their `key:record:v1` / `key:revocation:v1` / `identity:occurrence:v1` / withdraws /
  `identity:occurrence_revocation:v1` rows, on their own planes (bootstrap and global reach kept,
  family checked on serve and apply). Framed objects are refused, terminally, as
  `federation_envelope_kind_retired`, and booked per kind. First contact carries `key_record_row`.
- **Steward gate (#1099):** a roster key of the same user may act as steward. New typed refusals
  carry retry dispositions: `self_roster_pending` retries; `key_plane_refused`,
  `asserted_at_stale` and `genesis_evicted` stop.
- **#1103:** key registration doors refuse a key id that is not `<label>-<fp>`. Edge's production
  paths already derive every id.
- **peer_remove** sets the backend's node key as the attester (persist v57 #988 contract).
  `EdgeBuilder::from_keyring_seed_dir` declares it; the host must register it before removing peers.
- `DIRECTORY_ABI_VERSION` 10. **`SERVE_ADVERTISE_POLICY_HASH` moves `68c5298b…` →
  `ead63aac63f6736b12084a07278557b7b273e6a98c9d52b77504f512d9fc5439`; CIRISServer mirrors it.**
- CC v1.0-rc8.1 vendored (157039d). Six advisories on verify 20.2.0's transitive zip / zbus are
  waived with reasons (deny.toml).

## Also

- **#876:** an initiator round is no longer closed by an empty Deliver while its own Diff is
  unanswered (forward-port of v41.1.1).
- **CC 6.1.1:** a repeated leaf is refused before hashing a witness root or `member_commitment`
  (`unique_merkle_root`, `first_repeated_source_id`).
- **A/V transport (#805):** direct links, the relay-leg reaper fix (#863), the link-sequence and
  link-id guards (#866/#867 interims), tag-less chunk refusal, one occurrence key id for both KEX
  halves (#541). The host call API is NOT in this release; it follows.

# v42.0.0 — persist v56.0.0: bounded reads, the transit-KEX pair on the wire, and seven CC evidence rows

**2026-10-14.** **MAJOR** from v41.1.0. Edge adopts persist v56.0.0. **No fleet floor:** a v55
node admits, stores and re-serves every v56 row, so v41 and v42 nodes mix. Public API change:
`chat::rows_in_room` takes the `dimension` it reads
(`rows_in_room(directory, participants, room, dimension)`). CIRISServer calls only the wrappers
(`commits_from`, `key_package_from`, `welcome_from`), whose signatures are unchanged. The Python
floor moves to `ciris-persist>=56,<57`. No persist ABI constant moved.
Ladder triple: **edge v42.0.0 · persist v56.0.0 · verify v20.1.0** (leviculum v0.30.0+ciris.1).

## persist v56.0.0 — typed bounded reads (CIRISPersist#1001, #1071)

- **Every wide read edge made is now a paged `AttestationQuery`.** That covers 11 sites:
  - durability `reports_of`;
  - the chat proposal and decline lookups;
  - `rows_in_room`;
  - the invite inbox's replied set (one `dimension_any_of` walk);
  - the own owner-binding read;
  - the subject-holdings axes;
  - the announce-row read;
  - the harness's key-plane and leak reads.

  Each reads only the dimension and types it uses, page by page (`FOLD_PAGE`), instead of
  every row about a key.
- **A read the backend does not serve is named, never empty.** `Pages::next` maps `NotServed` to
  an error.
  - The subject-holdings axis serves empty for that round and logs whether the refusal is
    permanent (`Unsupported`, e.g. persist's ops proxy under pyo3) or transient.
  - The announce read becomes `Unresolved`, which is never memoized. The witness is
    `a_refused_announce_read_is_unresolved_and_never_memoized_1001`.
  - The own owner-binding read pushes nothing and warns once per process.
- **Chat rooms filter their room client-side, as before.** A room's rows sit at two scopes: the
  author's original at `self`, and its share at the room's scope. A persist `scope()` filter would
  drop the originals the fold needs. A target-only filter is logged for persist v57.

## persist v56.0.0 — also in the pin

- **Transit-KEX pair on the TransportDestination binding** (#1077, CC 3.3.6.2). Persist now
  admits and resolves `transit_kex_pubkeys`. Edge does not publish or use a pair yet; that is the
  A/V cut.
- **trace_format v2.8.0 admission** (#1089). Edge reads no trace members.
- **rustls 0.23.46** (RUSTSEC-2026-0346 and -0347), lockfile only.

## CC evidence: seven rows the CIRISServer manifest hosted, now published here (#872)

`evidence/CIRISEdge.cc_impl.tsv` gains seven rows. Each one is generated from
`field_conformance::EDGE_CC_CLAIM_CONFORMANCE` with a pure check that drives the live symbol, and
`edge_field_conformance` runs them:
- CLM-namespace-realtime (5.3.3.2.1);
- CLM-chunklayer (5.3.3.2.4);
- CLM-liveness (5.3.3.4);
- CLM-welcome-wrap (5.4.4);
- CLM-announce-suppress (5.4.6), re-anchored to `ScopePrivacyAnnouncePolicy::decide`, which is
  what the node installs;
- CLM-registry-replication (6.1.5.1);
- CLM-deterministic-alm (6.1.6).

Four rows are **withheld** because edge does not meet the CC text yet:
- CLM-holder (5.3.2.1): a ContentMiss emits `withdraws`, and the 2-holder parallel cap is not
  implemented.
- CLM-consent-counter (3.4.7.2): an `AuthorizedReview` role is never signal-eligible after its
  window.
- CLM-registry-wire (5.3.3.2.3): a 48-byte header-only wire is refused rather than read as opaque.
- CLM-transport-edge (5.3.3.5): E1's CIR2 negotiation; CIRISConstitution#172 is open.

Each stays staged on #872 until it is fixed.

# v41.1.0 — membership at the affiliations tier

**2026-10-13.** **MINOR** from v41.0.0. `membership::GroupScope` gains **`Affiliations`**
(`cohort_scope: affiliations`). persist v54.0.0 (CIRISPersist#1034, CC 4.4.3.2.8) refuses a
membership proposal for a group declared `affiliations` when it is addressed as `community`
(`federation_affiliation_cohort_mismatch`). On v41.0.0 a host could only address an affiliation as a
community, and `GroupScope::of_row` returned `None` for an `affiliations` row, so the invite list,
accept and widen paths could not see one. An affiliation is a community record and runs the
community machinery at its own tier, so `Affiliations` names its group with `community_key_id` and
widens through the community roster, exactly as `Community` does. A host passes the room's declared
tier. **API:** `GroupScope` gains a variant. An exhaustive `match` on it outside edge needs an
`Affiliations` arm (CIRISServer is the one known consumer, and asked for it). No pin changes.
Ladder triple: **edge v41.1.0 · persist v55.0.0 · verify v20.1.0** (leviculum v0.30.0+ciris.1).

# v41.0.0 — persist v55.0.0 + CIRISVerify v20.1.0: one holding claim, key grants as rows, typed refusals that park or end, and the P0 telemetry on main

**2026-10-13.** **MAJOR** from v40.1.0. Edge adopts persist v55.0.0 (CIRISConstitution v1.0-rc7,
through v54.0.0 and v54.1.0) and CIRISVerify v20.1.0. A v55 node and a v54 node exchange neither
holding claims nor key wraps (below): **upgrade the fleet together.** Public API changes:
`durability::file_custody` returns a typed error, `BlobPuller::key_grant_admitted` takes persist's
`KeyGrantAdmission`, `ApplyOutcome::Refused` gains `awaits_signer`, three public enums gain a variant
(#813), and the UniFFI `metrics_snapshot()` keys move to the bundle's field names (#848).
`EdgeMetricsBundle.durable_queue_depth` (and `EdgeMetrics::durable_queue_depth`) is **gone**
(#845): it counted enqueues, never the resident depth. Read the resident depth from
`Edge::durable_queue_depth().await` (UniFFI `queue_depth()`); the cumulative per-class count is
`durable_enqueued_total`.
Ladder triple: **edge v41.0.0 · persist v55.0.0 · verify v20.1.0** (leviculum v0.30.0+ciris.1).

## persist v55.0.0 — one holding claim, key grants as rows

- **The fleet moves together.** A v55 node and a v54 node exchange neither holding claims nor key
  wraps: v55 retired the `holds_bytes` claim (the holding claim is `custody:ack:v1`, at the
  content's own scope) and the key-grant SET (one `scores` row per recipient on
  `key_grant:{axis}:v1`). A v55 node does not read a v54 `holds_bytes` claim, and refuses a v54 set
  (`set_retired` / `attestation_type_unregistered`); a v54 node admits neither v55 row. During a
  mixed fleet, discovery of bytes held only by v54 peers, and every key a v54 peer wraps, waits until
  those peers upgrade.
- **The holding claim is re-acked.** A v55 claim lapses 72 h after it was signed unless renewed.
  `PersistGroupContentStore::spawn_holding_claim_reack` starts persist's re-ack sweeper over the
  store's engine (a host's Rust `Engine` view starts nothing on its own; persist's Python engine
  starts its own); `edge_node` starts it and stops it on exit.
- **`EdgeConfig::holds_bytes_ttl_seconds` and `DEFAULT_HOLDS_BYTES_TTL_SECONDS` are INERT**
  (deprecated; removed at the next MAJOR). persist's custody fold owns the claim's liveness.
- **`BlobPuller::key_grant_admitted` takes persist v55's `KeyGrantAdmission`** (`{axis,
  recipient_key_id, attestation, projected, pending}`; it was `wraps_offered` / `wraps_written`). A
  parked pull wakes on a wrap projected to this node.
- **`blob_swarm::meaning::is_holds_bytes_type` matches the whole retired `holds_bytes:` stem**
  (persist's `RETIRED_HOLDING_CLAIM_STEM`), not only the rc6 `holds_bytes:sha256:` + 8-hex
  spelling: every spelling is possession and never meaning, as persist refuses every spelling.
- **Key grants are routed by dimension.** A key-grant row (`scores` on `key_grant:{axis}:v1`) goes to
  persist's key-grant door (its projection wakes a parked pull); a retired v54 SET goes there too,
  for the typed `set_retired`. Key-grant rows travel only by persist's `may_receive` refers-to
  delivery to the recipient's own node; a subject's Pull still carves them (G2).
- **Room file DAGs sealed by a v55 writer are stream-keyed.** The pull adopts their chunks under
  persist's `BlobProvenance::for_stream_keyed_chunk()` (no community epoch, no minter) and waits for
  their `key_grant:stream:v1` keys before promoting, as for a self/family DAG; a room DAG sealed per
  chunk before v55 pulls as before. A chunk that landed bound to the community epoch before the
  stream's key rows (persist's promote refuses it, `blob_stream_keyed_chunk_community_epoch`) is
  evicted, re-fetched and re-adopted once per pull attempt, then promoted again; a refusal at the
  chunk adopt, or a second one at the promote, is terminal (`DagPullRefusal::StreamKeyedChunkCommunityEpoch`,
  tag `dag_stream_keyed_chunk_community_epoch`) and an edge bug. `GroupContentError` gains the typed
  `StreamKeyedChunkCommunityEpoch`. A sealed DAG's manifest is adopted `LocalOnly` and announced at
  promotion.
- **Refusal dispositions (replication).** Terminal: `federation_malformed_row`,
  `federation_attestation_type_unregistered`, `federation_payment_processor_identifier`,
  `federation_dimension_rejected` for `registered_family_held_shut` / `ledger_l1_binding_violation`,
  `KeyGrantRefused` for `malformed` / `set_retired` / `wrap_algorithm_not_v2` / `signer_not_self` /
  `signer_not_minter` / `signer_not_author` / `signer_not_stream_owner` (edge's table until
  CIRISPersist#1064's predicate),
  and every steward-purge token except a retryable `purge_unauthorised` reason (persist's
  `unauthorised_reason::is_retryable`) and `takedown_content_unbound`, which stay transient.
- **New metric family `durability_custody`** (`EdgeMetricsBundle`, the UniFFI counters and the
  PyO3 `metrics_snapshot()` dict): what each durability pass found, per file in this node's audience
  — `filed_here`, `already_here` (since v55 the write doors file the claim as they store),
  `filed_none`, `report_refused`, `repair`, `withheld` (bytes a takedown or purge withholds:
  no `here` filed, no repair). `DurabilitySweep` gains `already_here` and `withheld`.
  **Merge note for #820 (local/820-p1c):** the catalogue completeness gate needs a spec for this
  family — a counter with a closed `outcome` label drawn from an enum of the six tags above.
- **`blob_swarm::durability::file_custody` returns `CustodyFileError`** (was `String`): persist's
  custody refusal stays typed, and `CustodyFileError::withheld_notice()` names the takedown when
  persist refused a `here` about withheld bytes (`PurgeRefused` with
  `steward_purge::token::BLOB_PURGED`). The durability pass reads a withheld blob off persist's
  deficit (`DurabilityDeficit.withheld`) and books it `withheld`: nothing filed, nothing repaired.
- **`blob_pull_refusals` gains `disk_pressure`**: a store door that refused the bytes under disk
  pressure (persist's `DiskPressureProxyRefused`; v55 runs `would_hold` on the chunk doors too) is
  booked by name, once per refused pull, instead of an unnamed `StoreFailed`. Still not retried.

## persist v55.0.0 — what edge checked and needed no code

- **`ledger:*` rows** (#753) now refuse `federation_signer_not_acting_for` (retryable, plane
  `"ledger"`) and `federation_dimension_rejected` / `ledger_l1_binding_violation`. Both reach the
  attestation door's one refusal mapping: the first parks on the held signer like every acts-for
  refusal (#858 index), the second is terminal. Witness:
  `bridge::tests::v55_ledger_refusals_follow_persists_dispositions`.
- **Matcher answers that moved** (`key_grant:{axis}:v1`, `membership:{widening|removal|resignation}:v1`,
  the ledger and settlement leaves, `holds_bytes:sha256:*` no longer a family): edge asks persist's
  `namespace::matcher::match_family` and `registry::authority_for` directly and keeps no table of
  its own, so the answers move with the pin. The rc6 carrier exception
  (`RC6_RETIRED_CARRIERS_ADMITTED_UNTIL_989`) is deleted in the integrated v55: no rc6 carrier
  spelling is admitted, and edge reads that refusal (`attestation_type_unregistered`) as terminal.
- **Slice C doors.** The sealed-DAG pull adopts its manifest `local_only` and promotes with
  `announce`; a byte write of purged content is `blob_purged`, read as withdrawn at every door
  (v54.1, below).
- **CIRISVerify v20.1** moved the accord invoke signing domain to `ciris.accord_invoke.v2`
  (LIFECYCLE stays v1). Edge neither canonicalizes nor verifies accord invoke rows: they go to
  persist's door as bytes; edge's only `accord:invoke` row is a test seed.

## persist v54.0.0 / v54.1.0 — typed refusals that park or end (#862, #858 fix 7)

- **Pins.** `ciris-persist` v53.1.4 → v55.0.0 (through v54.0.0, v54.1.0); `ciris-verify-core`,
  `ciris-keyring`, `ciris-crypto` v19.0.0 → v20.1.0. pyproject `ciris-persist>=55,<56`.
- **`ScrubsRehydrated`** (persist v54) maps to `Admitted` on the bridge and at the first-contact
  Key door, which now reuses the bridge's one exhaustive mapping (it read `ScrubsRehydrated` and
  `Superseded` as `KeyRefused`).
- **Typed signer refusals.** `AttesterKeyUnknown` parks on the named signer and its Key's admit
  releases it; `SignerDoesNotActFor` is indexed on the held signer and released by the binding or
  occurrence that makes it act, on the terminal schedule from its second refusal;
  `SignatureInvalid` and `FederationTierUnverified` are terminal. `ApplyOutcome::Refused` gains
  `awaits_signer: Option<AwaitedSigner>` (`Key` | `ActsFor`). `InvalidReplaced` is admitted and
  releases rows parked on that key.
- **Terminal by persist's ruling:** the licensure reasons no later row repairs
  (`named_edge_not_license_delegation`, `named_edge_not_onto_emitter`, `authority_acts_by_quorum`,
  `not_authority_at_receipt`), `accord_proposal_nonce_reused`, `federation_trace_dimension_invalid`,
  and the steward purge tokens (`purge_tombstoned`, `trace_run_kind_mock`, …) but the exceptions
  named above.
- **A purged blob is refused as a withdrawn one, at every door.** persist's `BlobError::Purged`
  reaches the wire as `MissReason::Withdrawn`, the DAG membership as `Withdrawn`, and the readers as
  `GroupContentError::Purged` → `UnopenedReason::Withdrawn`. It was `PolicyDenied` at the serve door,
  which demoted the peer and walked to the next holder.
- **A withdrawn, purged or revoked DAG chunk ends the pull terminally.** The DAG fetcher's gone
  miss is `DagFetchError::Gone` (new `DagByteFetch::fetch_typed`, defaulted), and every
  `DagFetchStop::Gone` site ends `PullOutcome::Refused` with no retry booked. Before, it ended
  `FetchFailed` and climbed the retry ladder though every holder is bound by the same verdict.

## Since v40.1.0 on main

- **The v40.0.x P0 telemetry, forward-ported (#848).** One field list,
  `EDGE_METRICS_BUNDLE_FIELDS`, destructures `EdgeMetricsBundle` exhaustively; the UniFFI
  `metrics_snapshot()` is now `EdgeMetricsBundle::flatten()` (key `f`, detail `f.<label>`), and its
  hand-written projections (`insert_park_ledger`, the A/V ledger, `durable.enqueued_total.*`,
  `transport.packets_dropped_total`, `transport.known_destination_evictions`,
  `blob.serve_legacy_dag_walks_total`) report under their bundle field names. The PyO3 dict projects
  the same bundle (it omitted 22 fields). New: `replication_round_duration_seconds` (by kind),
  `sweep_permit_wait_seconds`, the #853 responder telemetry, `recovered_links_total`,
  `unclaimed_ship_refused_total`, PyO3 `link_count()` / `link_list()`.
- **A fresh node parks what it cannot verify, once (#858, #860).** A separate park ring
  (`DEFAULT_MAX_PARKED = 65_536`), one log line per signer per window, held-signer occurrence
  refusals park, transient refusals escalate after three capped windows, and the host release hook
  `release_signer` / `release_bound_signer` (bridge and `ReplicationRuntime`). The #776 binding
  release fires on admitted rows only, not on duplicates. Park-ledger metrics in every binding.
- **The A/V spine on the live node (#805 item 4, #813, #720).** `LinkPlane::Av`, a bounded per-link
  queue with a gap report, `ReticulumTransport::open_av_link` / `take_av_arrivals`, the `av_plane`
  ledger. `LinkPlane`, `LegOutcome` (`Oversized`) and `AvDispatcherError` (`ChunkTooLarge`) gain a
  variant. Open follow-ups: #863.
- **The #854 review round two (#859)**, the responder closes idle inbound links (#853/#854), the dial
  pools shrink (#819/#821), bounded v40 sweeps (#817/#818), the serve gate on persist's
  chunk→manifest link (#771/#812), resident `durable_queue_depth` (#845).
- **Python hosts can see edge's logs** — `ciris_edge.init_logging()` (#814/#815).
- **leviculum v0.30.0+ciris.1** (#825), source-compatible for edge.
- **MLS: libcrux panics isolated and short KeyPackage keys refused (#823); libcrux-kem ≥ 0.0.10**
  through the CIRISAI openmls fork (#822/#857), which clears RUSTSEC-2026-0330/0331. Wire unchanged.

**Follow-ups (not in this cut).**
- persist v55's I52 allows an in-cohort `Announce` for a self/family adopt; edge still keeps those
  adopts `LocalOnly` and files the holding claim itself after the pull (`BlobPuller::report_here`,
  `put_custody_ack` at the row's scope). Same claim, same scope; adopting the allowance is a
  separate decision.
- `durability_custody` needs its catalogue spec when this branch meets #820 (above).

# Unreleased — CIRISEdge#805 item 8: call members behind NAT reach each other directly

**Branch `local/805-8-direct-links`** (from `local/main-next`; leviculum v0.30.0+ciris.1, no pin change).
Additive API: `ReticulumTransportConfig::direct_links` / `with_direct_links`
(`transport::direct_path::{DirectLinksConfig, DirectAccept}`), `ReticulumTransport::{
subscribe_direct_path_events, direct_path_state, direct_link_interface, fall_back_from_direct}`,
`LeviculumAvSender::is_direct`, two new `EdgeMetricsBundle` fields. No wire change of edge's own.

- **What it does.** An A/V leg dials a member's derived address, which answers only a one-hop
  neighbour, so two members behind NAT could never link directly (#805 item 8). `open_av_link` now
  first proposes a leviculum direct-link upgrade (leviculum#70) on the IDENTITY link to that member;
  on success the two nodes share a punched UDP interface and the A/V dial reaches the member over
  it. CC 5.4.6 makes the direct path a MUST wherever the endpoints can bring it direct.
- **The peer's replication goes direct too.** The upgraded link is the member's identity-plane
  link, so after a punch everything that rides it (replication rounds, Delivers, the scoped-body
  carrier) runs over the punched interface, not through the transport node. That is what CC 5.4.6
  asks for: the forwarder drops out wherever the endpoints can go direct.
- **Bounded.** One deadline (`DIRECT_PATH_BUDGET`, 20 s) covers the identity-link dial, the
  proposal and its outcome; past it, or on any failure, the A/V dial proceeds exactly as today. A
  failed punch costs a facilitator round trip and leviculum's 60 s per-link cooldown, nothing else.
  The A/V leg born on a punched interface runs at the base MTU (Channel 425, chunk budget 341).
- **Defaults.** Proposing needs a facilitator (none by default; a configured one means "propose",
  no second switch). Accepting is ON for ROOM PEERS ONLY (`DirectAccept::RoomPeers`): a direct
  path is the more private one (no relay member sees the call's traffic, timing or volume), and
  the only party that learns this node's address is someone it shares a room with
  (`ReticulumTransport::should_accept_direct`). `DirectAccept::Off` is the operator override.
  `DirectAccept::IdentifiedOnly` (leviculum's node-wide policy, which discloses the address to ANY
  identified link peer) exists for tests and an explicit operator choice only. `RoomPeers` rides
  leviculum's host-decided accept (`AskHost`, leviculum#82): each request is held, nothing probed
  or sent, until edge answers by the room rule; an unattributed link is refused.
- **leviculum pinned by rev** `a1d75799` (CIRISAI/leviculum `ciris/82-83-direct-host`, on
  v0.30.0+ciris.1): adds #82 (`AskHost`, `DirectLinkRequested`, `accept_direct_link` /
  `reject_direct_link`) and #83 (`retire_direct_link`). Additive; a tag pin at the fork's next
  release.
- **MTU.** leviculum lowers a link moved onto a punched interface to MTU 1400 (Channel 1321) and
  never raises it; `DirectPathEvent::Established` carries the Channel limit before and after, which
  item 5's `CallEvent::BudgetChanged` reads (#720).
- **New metric family `direct_link`** (`EdgeMetricsBundle`, the UniFFI counters as
  `direct_link.<label>`, the PyO3 `metrics_snapshot()` dict): `direct_link_proposed`,
  `_propose_refused`, `_skipped_neighbour`, `_skipped_backoff`, `_skipped_no_link`, `_established`,
  `_failed_rejected`, `_failed_probe`, `_failed_timeout`, `_failed_punch`, `_lost`,
  `_leg_fell_back`, `_request_accepted`, `_request_refused`; and the gauge `direct_links_active`
  (both projected by `EdgeMetricsBundle::flatten`: `direct_link.<label>` counters and the
  `direct_links_active` gauge).
  **Merge note for #820 (local/820-p1c):** the catalogue completeness gate needs specs for this
  family — a counter with a closed `outcome` label drawn from an enum of the fourteen tags above,
  and a gauge with no labels.

# v40.1.0 — leviculum v0.29: known-destinations backpressure, off-lock resource assembly, and the two pressure signals in the metrics snapshot

**2026-10-05.** **MINOR** from v40.0.3. Persist v53.1.4 and verify v19.0.0 unchanged; no wire change. Additive API:
`Transport::{attach_metrics, attached_metrics, refresh_metrics}` (defaulted),
`ReticulumTransport::known_destination_evictions()`, `EdgeMetrics::is_same_bag`, two new
`EdgeMetricsBundle` fields. `EdgeMetrics::set_known_destination_evictions` takes a source id.
Ladder triple: **edge v40.1.0 · persist v53.1.4 · verify v19.0.0**.

| | v40.0.3 | v40.1.0 |
|---|---|---|
| leviculum-core / -std / -lxmf | `tag = "v0.27.0+ciris.1"` | **`tag = "v0.29.0+ciris.1"`** (82a9d601) |

**leviculum v0.28 + v0.29 bring** (CIRISEdge#809; no public fn signature changed — leviculum's parse
of every pub fn across the three crates: 1479 before, 1530 after, none removed or altered):
- **leviculum#49 — known-destinations capacity backpressure.** The identity cap evicts UNRETAINED
  destinations first, least-recently-used (was: lowest hash, which could evict a load-bearing
  destination before a QA runner's throwaway); each flush holds the on-disk file to the cap instead
  of resurrecting what memory evicted; retain and last-use state reach the file; pruning is reported
  by the catalogued `KNOWN_DESTINATIONS_PRUNED` event and `ReticulumNode::known_destination_evictions()`.
- **leviculum#71 — off-lock resource assembly** (`assemble_resources_off_lock`, default on): a
  finished transfer is assembled by a worker, not under the core lock. A receiver-side
  `ResourceCompleted` can now arrive after its link went stale; at edge that is safe by construction
  — the completion routes through attribution on its link id, and the chunk puller's pending map is
  keyed on `(blob, chunk sha)` with the body verified against the sha, so a late reply resolves a
  live waiter for the same content or drops (`AlreadyHeld` on a retried chunk; no double adopt).
- Codex round four on the resource path: request deadlines are renewed only by received packets
  (a finished local assembly no longer extends an unrelated request); the completion proof goes out
  on an active OR a stale link (the rule retransmits already used), so a valid transfer no longer
  fails for the sender when the link staled during assembly; the resource queue is keyed by arrival
  order and by link — enqueue, cancel and close are logarithmic, not a scan under the lock.
- Upstream master +164: links over asymmetric paths to Python RNS 1.5 peers now form (a link-request
  proof whose hop count disagrees with the frozen tables is re-balanced as RNS 1.5 does, Codeberg
  #330, without deleting the route it corrects); a local link routes its resource proof to the
  destination, not back to the initiator; a resource receiver paces its part timeout by the parts it
  actually sees; a sender waiting on a peer that stopped answering no longer outlives its caller's
  deadline; a path used five minutes ago no longer expires early.
- `ResourceError` gained `PartRequestTimeout` and `ProofTimeout` (sender-side timeouts that were
  `Timeout`); edge names only `TransferInProgress` and folds the rest into `ShipError::Other`, so
  nothing silently stopped matching. `NodeEvent::PacketDropped` is new.

**The two pressure signals reach the snapshot (#809 item 3).**
- `EdgeMetrics::transport_packets_dropped` — one increment per `NodeEvent::PacketDropped` whatever
  its `DropReason` (duplicate, no path, IFAC, announce replay / rate limit / over-max-hops); the
  reason rides a DEBUG line, never a per-packet WARN (attacker-paced noise, the #460 lesson).
- `EdgeMetrics::known_destination_evictions` — leviculum's identity-cap eviction count, mirrored
  per transport (each `ReticulumTransport` has a process-unique source id) and SUMMED on read, so
  one transport's refresh never overwrites another's and the cumulative value never moves backward.
  Refreshed on the announce tick and by every snapshot read (`Transport::refresh_metrics`).
- Both appear in PyO3 `metrics_snapshot()` (`transport_packets_dropped`,
  `known_destination_evictions`) and in the UniFFI counters (`transport.packets_dropped_total`,
  `transport.known_destination_evictions`).

**The transport's counters now reach production at all.** `ReticulumTransport::with_metrics` had
no production caller, so every counter the transport increments from its event loop — not only
the two above but #530 `announce_intake_evictions` and #627 `link_before_binding` — read zero on
every real node since they shipped. `EdgeBuilder::build` now attaches the Edge's bag to every
transport (`Transport::attach_metrics`, default no-op) before any listener can exist, covering
`spawn_background_listeners`, `Edge::run`, and hosts that call `listen` themselves; a transport a
caller built with its own bag (`with_metrics(Some(..))`) has that bag ADOPTED as the Edge's
(`Transport::attached_metrics`), and transports built with DIFFERENT bags are refused by
`build` (`EdgeError::Config`) rather than returning an Edge that undercounts. Found across five
Codex rounds on #810.

**Not in this release — #809 item 2, the retain pins.** leviculum#49's design assumes edge feeds
persist's `is_load_bearing` verdicts through `retain_destination_data`, and edge never has: every
destination edge knows is unretained, so at the identity cap (50 000 default; 1 000 compact) the
canonical and the accord holders are as evictable as a throwaway, LRU protecting the busy rather
than the load-bearing. The pins (`Unknown` counts as load-bearing, fail-secure), with a compact-cap
witness, land as the next MINOR.

# v40.0.3 — persist v53.1.4: an upgraded canonical boots Rooted

**2026-10-05.** **PATCH** from v40.0.2. Verify v19.0.0 and leviculum v0.27.0+ciris.1 unchanged; no
edge code change.
Ladder triple: **edge v40.0.3 · persist v53.1.4 · verify v19.0.0**.

| | v40.0.2 | v40.0.3 |
|---|---|---|
| ciris-persist (Cargo, both entries) | `tag = "v53.1.1"` | **`tag = "v53.1.4"`** (41fa5548) |
| ciris-persist (wheel floor) | `>=53.1.1,<54` | **`>=53.1.4,<54`** |

**Why.** The bridge's dry run of CIRISServer 0.5.221 on production data found that an UPGRADED canonical
boots PreGenesis: persist refused canonical-1's seat in `ciris-canonical`
(`membership_founding_member_unsigned`) because the held July key record carries one accord scrub
and the bundle's three-scrub record arrives at an EQUAL `valid_from`, which the supersede path
refused. Persist v53.1.4 adds the equal-instant authority repair in `verify_canonical_supersede`
(the refusal becomes an admit) and makes key-row UPDATEs keep `additional_scrubs`. A fresh home was
never affected. CIRISServer 0.5.222 pins this release.

**Persist v53.1.2–v53.1.4 refusals, and edge's exposure.** The range adds typed refusals on several
doors; edge calls two of them, and both already fail loud: `put_custody_ack`
(`custody_ack_malformed` when a named target is not the held row's community or group — edge passes
the row's own `group_of(row)`, which is exactly that target; `custody_ack_here_node_key_unknown` only
for an engine with no derived key, which edge never builds) and the stream-keyed chunk append
(`stream_elsewhere`), where a refused seal evicts the unsealed stream and returns the mapped error.
The new `carrier_withdraws_not_the_holder` cannot fire from edge: its `ContentMiss` withdrawal is an
edge envelope that never reaches persist's admit, and a file withdraw is author-signed on its own row.

# v40.0.2 — persist v53.1.1: the baked final-genesis bundle, the chunk→manifest link, and a withdrawn DAG refused from every door

**2026-10-05.** **PATCH** from v40.0.1. Verify v19.0.0 unchanged; no edge API change.
Ladder triple: **edge v40.0.2 · persist v53.1.1 · verify v19.0.0**.

| | v40.0.1 | v40.0.2 |
|---|---|---|
| ciris-persist (Cargo, both entries) | `tag = "v53.0.1"` | **`tag = "v53.1.1"`** |
| ciris-persist (wheel floor) | `>=53.0.1,<54` | **`>=53.1.1,<54`** |

**Persist v53.1.x brings** (no wire change since v53.0.1):
- the baked final-genesis bundle (v53.1.1) and the genesis import door
  (`install_genesis_bundle_roster_json`), which CIRISServer 0.5.221 uses to adopt the new root;
- CIRISPersist#979: a chunk→manifest link (`federation_dag_chunks`, written by persist at seal and
  promote, never from a pointer's `stream_id`); a chunk is Withdrawn once every manifest holding it
  is withdrawn, and the read and peer-serve doors refuse through it; evicting a withdrawn manifest
  also evicts its exclusively-held chunks; `Engine::chunks_of_manifest` / `dag_contains_chunk`.

**The one edge change.** Under #979 a withdrawn DAG answers `Withdrawn` from every door that reads it:
`stream_chunks`, a manifest serve, and the chunk serve door. Edge's serve gate already mapped the
chunk door, but its membership check swallowed the other two on the cold path (a listing error was
skipped; the manifest-serve fallback read `Withdrawn` as "not a DAG"), so the same door answered
`Withdrawn` with a warm per-file cache and a false `ChunkNotInNamedDag` cold
(`self_dag_field_path_717` caught it). `chunk_in_named_dag` now answers Member / NotMember /
Withdrawn, and a withdrawn DAG's chunk is refused `Withdrawn` on both paths, the refusal the fetcher
aborts on rather than hunting for another holder.

**Test fix:** `family_files_wire_736`'s forwarder leg now waits (bounded) for Q1's key after the bytes
are held; through a forwarder the key arrives 11–46 ms after them, and opening immediately raced it.
The #800 stall in that leg is unchanged and tracked.

**Not in this patch:** the #771 adoption proper (replace the #766 per-file serve cache with
`dag_contains_chunk`; the two-node withdraw-and-evict witness). That lands as a MINOR. The revocation
register stays armed for the case persist cannot backfill: a withdrawn DAG with no link (pre-V176, or
held only by a relay that never promoted it).

# v40.0.1 — six durability fixes from the v40.0.0 review: outsider claims, unread audiences, repair counts, withdrawn files, a blocking sweep, and an unbounded room

**2026-10-04.** **PATCH** from v40.0.0. Same pins (persist v53.0.1, verify v19.0.0), no API change.
Ladder triple: **edge v40.0.1 · persist v53.0.1 · verify v19.0.0**. Adopt this rather than v40.0.0.

A review of the v40.0.0 PR (#802) found six defects in the #763 self/family durability code:

- **An outsider's self/family holding claim was counted** on a runtime with no scope table (the default
  `SwarmRuntimeOptions`): the gate's unarmed `Announce` ran before the cohort decision. Self/family
  holdings are now decided by persist's cohort audience first, with or without a table, and are
  withheld when there's no directory to ask (CC 5.2: delivered, never discovered). The "no table means
  open" default still holds for the tiers the table governs: federation, community, unknown scope.
- **An unreadable cohort audience fell through to the tuple's eviction.** The converger's target is
  now `Full(n)` / `Tuple` / `Unknown`, and `Unknown` keeps the content for that tick.
- **A fully held file asked for repair forever.** The full-holding target compared `SignatureOnly`
  claims, weighted at half a holder (the #582 weighting, which guards deletes), against the audience
  size, and left out the local copy. It now counts each signed holder once, plus the local copy.
- **A withdrawn cohort file was kept or repaired.** The full-holding branch ran before consent; a
  `Revoked` content now skips it, so `EjectHardDelete` stays its retry path.
- **The durability sweep blocked the puller.** It ran inline in the receive loop, so on a large drive
  new rows were dropped (the bounded sink filled) and retries and key wakes waited. It now runs as its
  own task, one at a time.
- **A room past 4096 files was never fully swept.** The bounded sweep restarted every room at its
  head. It now saves its room and page cursor and resumes there, wrapping around.

Witnesses: `a_cohort_claim_is_refused_from_an_outsider_without_a_scope_table_802`,
`a_fully_held_cohort_content_is_kept_not_repaired_802`,
`a_revoked_cohort_content_is_not_kept_by_the_full_holding_branch_802`,
`the_durability_pass_rolls_past_its_file_budget_802`. Each fails with its fix reverted. The unread-audience
case has no direct witness (no failing-directory double exists).

# v40.0.0 — persist v53 + CIRISVerify 19: one audience resolver, stream-epoch file keys, durability at every tier, device classes that follow the hardware, and build standing on both planes

**2026-10-03.** **MAJOR** from v39.1.0. Ladder triple: **edge v40.0.0 · persist v53.0.1 · verify v19.0.0**.
A clean cut: persist v53 has no cross-version compatibility with v52 on new trust-root acceptance edges,
so a fleet moves together.

## The pins

| | v39.1.0 | v40.0.0 |
|---|---|---|
| ciris-persist (Cargo, both entries) | `tag = "v52.0.2"`, `version = "52"` | **`tag = "v53.0.1"`, `version = "53"`** → `85fa53a4` |
| ciris-persist (wheel floor) | `>=52.0.2,<53` | **`>=53.0.1,<54`** (never the 53.0.0 retraction leak) |
| CIRISVerify (`ciris-keyring`, `ciris-crypto`, `ciris-verify-core`) | `tag = "v18.0.0"` | **`tag = "v19.0.0"`** (one `ciris-verify-core` in the graph) |
| `REPLICATION_POLICY_HASH` (persist) | — | **`1860451cf166879431dadf433422f6fdb43a911b5c889b0f55ca491262393869`** (persist S1) |
| `CONSENT_GRAMMAR_HASH` (persist) | — | **`4d473eac6f2bfde1a78b01e9a2ac8442fc9adb5207c7adeb51d509215b79e843`** (persist S1) |
| `SERVE_ADVERTISE_POLICY_HASH` (edge) | `e3070d53…` | **`68c5298b4bb48bbf8ffdb7ef881b71386b3db6ba8c6026b8bb61ec454ebe3850`** |
| `DIRECTORY_ABI_VERSION` | 7 | 7 (the `DirectoryOp` digest moved: `TrustDirectionHeldAmong`) |

**Riders:** re-pin the three hashes; set the host's real `device_class` at every provisioning site
(below); infrastructure communities must be founded under a `substrate_persist` key unless Rooted.

## Who receives what: persist S1 is the only audience resolver (#761)

Every send and receive decision on the serve gate (advertise and fetch) goes through persist's
`replication_audience::may_receive` (cohort kinds) and `may_receive_group_plane` (membership planes,
with `live_invitees_of`). Group records and all five membership planes are gated; key-grant sets reach
a device only through the audience, never just because they name it. Edge's own `is_public_group`
stand-in and its proposal/reply audience checks (#955/#756) are retired. Edge keeps only the transport
carve: under first contact, a ceremony row that persist says refers to the stranger may reach them
before rooting.

- **Node class decides self/family reach.** Personal (`phone` | `laptop`) devices get all the owner's
  cohorts; server-class (`server` | `embedded` | `service` | `agent`) nodes get no self/family content,
  though the owner's rooms still reach them (CC 3.3.7). An owned node with no live occurrence gets no
  self content.
- **Public groups.** A community is public only if it is Rooted, or if `cohort_subkind ==
  infrastructure` AND its key record carries `substrate_persist` on the serving node (SecReview F2).
  The accord family, the deployment's WA family and conferring families stay public.
- **Membership ceremony.** A proposal reaches every node of the invitee's person; an acceptance or
  decline reaches the proposer's nodes; `affiliations`-scoped room proposals count as live invitations.

## Device class follows the hardware (#799)

`provision_engine_occurrence` used to compare only keys, so every node first provisioned as `server`
stayed `server` forever. Under S1 that would have cut people off from their own self/family content
on their own phones and laptops.

- Same keys, different class → re-signed and published with the new class, keeping `valid_until`, and
  reported as `Provisioned::Reclassed { from, to }`. Different keys → still `Drifted`, untouched. An
  unknown class is refused.
- `ensure_content_occurrence` (the split-node path) reclasses an unsigned row the same way. A row
  signed by its OWNER with a different class returns non-error `Provisioned::ReclassNeedsSigner { from,
  to }` and is left untouched (only the owner can re-issue it; logged once). A device reclassed into
  its owner's self audience gets the self keys already held, so files published while it was
  mislabelled open after the reclass.

## File keys: one per (stream, epoch) (#797, #791; persist #969)

- The `key_grant:stream:v1` plane is replicated, emitted and wakes a parked pull. Manifest v4 carries a
  per-chunk epoch and the pull adopts each chunk at it (an adopt batch never crosses an epoch). v2 DAGs
  still pull and read (end-to-end witness via persist's test-only v2 writer).
- Each epoch ends in a zero-length terminator chunk (seq 2^62 + epoch): fetched, adopted and served;
  counted in receipt K; skipped by `FileRow::chunks()`; an empty extent at the end of the range layout.
- One `sealed_dag_readiness(sha, own_key_id, aad)` call replaces the per-chunk grant probe, for v2 and
  v4 alike.
- `blob_chunk_key_not_yet_granted` is `GroupContentError::ChunkKeyPending` /
  `UnopenedReason::AwaitingKey` (`is_pending()`): wait, don't deny. A wrong-AAD read of a v4 DAG is
  `SealMismatch`.
- The `holds_bytes` carrier is matched exactly: `^holds_bytes:sha256:[0-9a-f]{8}$`.

The per-chunk key-grant stream (~2.4 sets/s) that bounded time-to-readable for big files is gone.

## Durability at every tier (#763, CC 6.1.5.3)

- A completed self/family pull files this node's `custody:ack:v1` `here` through persist's door, under
  the row's AAD (a DAG only once every chunk is held).
- A 15-minute durability sweep (`PullConfig.durability_interval`; `None` disables it) re-files stale
  `here`, files `none` for a lost copy, and repairs rarest-first over persist's deficit. It repairs a
  lost chunk and a whole lost file (eviction keeps the key grants).
- Self/family holdings are announced to, and holding claims admitted from, persist's cohort audience
  only. Full holding below 26 audience nodes, tuple at 26 and above. A server-class node leaves its
  owner's self files alone.
- **Retraction holds on every holder.** A custody report is a holding, never a reference: persist
  v53.0.1 stops counting it as a content binding, and edge's `referenced_shas` and revocation register
  skip it. So a withdrawn file reads `Withdrawn` on every device that reported `here`, and the chunk
  source refuses peers `Withdrawn`. Edge never files or repairs `here` for a withdrawn file.
  New counter: `blob_serve_refusals["withdrawn"]` (`observability::BLOB_SERVE_REFUSED_WITHDRAWN`).

## Build standing on both planes (#786, #793; CIRISVerify 19)

`bundle_gate` evaluates a pipeline's standing as CC 3.1.2.1 requires, from the READER's trust root:
persist's capability walk first (`PipelineBlessing::conferred`, Delegation or FamilyQuorum; the walk's
AccordCoScrub maps to `accord_role`), then the accord co-scrub (`is_infra_attest_effective` →
`accord_role`). It refuses only when both say no (`BundleGateRefusal::PipelineWithoutStanding`). A
cached verdict now keeps only the bytes' verification and re-checks standing at every use, so a
withdrawn grant or a dropped root reaches a cached peer (#793). Verify 19 moved the pipeline's key id
into the manifest's signed row; the old read would have refused every v19 bundle as malformed.

## Rust surface (breaking)

- `RootingDirectory::verify_peer_build_bundle(reader_key_id, presenter_key_id, bytes)`,
  `gated_save_provenance(…, key_id, reader_key_id, …)`, `verify_bundle_with_directory_rows(…,
  &PipelineBlessing)`; new `bundle_gate::pipeline_blessing`; removed `verify_key_record_from_row`.
- `BundleGateRefusal`: −`MalformedPipelineRecord`, −`NoAccordAnchors`, +`PipelineWithoutStanding`;
  now `#[non_exhaustive]`.
- `content_occurrence::Provisioned` gains `Reclassed`, `ReclassNeedsSigner`; now `#[non_exhaustive]`.
- New (additive): `GroupContentError::ChunkKeyPending`, `UnopenedReason::AwaitingKey`,
  `PullConfig::durability_interval`, `BlobPuller::durability_sweep`, `blob_serve_refusals`.

## Known, open

- #771: a withdrawn DAG's chunks are refused only where the revocation register is armed (every
  production chunk source is); full eviction of a withdrawn DAG's chunks needs persist's chunk→manifest
  link (CIRISPersist#979).
- #800: an intermittent 240 s stall in the family-files forwarder leg (2/2 pass on re-run).
- #801: witness the withdrawn-serve counter at the responder, not by calling `EdgeMetrics` directly.
- #796: first contact with an offline peer still dials every plane once.

# v39.1.0 — a peer with no route is backed off, per peer and through every kick, instead of retried twice a second

**2026-10-02** (PR #795, CIRISEdge#794). **MINOR** from v39.0.0: additive only, so a host adopts it with
no code change. Ladder triple: **edge v39.1.0 · persist v52.0.2 · verify v18.0.0**. Pins unchanged.

## The bug (CIRISEdge#794, production canonical)

Rounds toward peers with no transport route (`transport: no route to peer … has_path=false`) ran ~2/s:
every cadence tick and every kick ran a round for every kind toward an offline device, with no backoff,
and each logged a WARN (575–692 suppressed per ~5 min). Kicks were the larger source: every row
admitted from any peer fires a propagation kick (#636) toward every other peer.

## What changed

- **Per-peer backoff.** Only `TransportError::NoRouteToPeer { has_path: false }` (typed) enters it.
  Every other round error behaves as before. All of a peer's coordinators share one state, so an
  offline device costs one probe, not a round per kind. The schedule is 30 s doubling to a cap
  (default 15 min), each delay drawn uniformly from [0, window] (full jitter). One coordinator probes
  when the delay expires; an abandoned probe releases its claim.
- **Kicks don't bypass it.** The check runs in the coordinator task before it asks the #740 round
  gate for a permit, and `RoundNow` (and the host's kick / round_now / sync_and_await), `Propagate`
  (#636) and `Kick`/`try_kick` (#778) all reach a coordinator there. A skipped coordinator never holds
  or waits for a permit, and an ignored kick doesn't reset the cadence.
- **Reset on evidence.** A learned path, an established link (the new `Transport::subscribe_reachability`
  stream; Reticulum emits path-learned on a verified announce and link-up on `LinkIdentified`), or any
  inbound frame from the peer clears it and runs every plane at once. The inbound-frame clear runs
  before routing, so #778's release kick toward that peer is never swallowed.
- **Never dropped.** The peer stays in the send set and catches up when it returns.
- **The probe is still discovery.** At the pinned leviculum, a dial with no path broadcasts the link
  request on every interface, which is how a directly attached neighbour that never announces gets
  found. Each probe is still a real round, so that broadcast continues, on the backoff schedule.
  (The default cap is at the low end of the 15–30 min band for that reason.)
- **Visible.** The replication snapshot lists backed-off peers with their current delay, next attempt
  and failed probes. One INFO line logs entry and one logs exit, with the reason (`path_learned`,
  `link_up`, `inbound_frame`, `expiry`). The per-round WARN for no-route is DEBUG.

## Rust / Python surface (all additive)

- `replication::no_route_backoff` (re-exported): `NoRouteBackoffEntry`, `BackoffExit` (both
  `#[non_exhaustive]`), `NO_ROUTE_BACKOFF_INITIAL`, `DEFAULT_NO_ROUTE_BACKOFF_CAP`.
- The cap: `ReplicationScheduler::with_no_route_backoff_cap`, `SchedulerHandle::{set_,}no_route_backoff_cap`,
  `ReplicationRuntime::set_no_route_backoff_cap`, Python `ReplicationHandle.set_no_route_backoff_cap`.
  It's settable at runtime and applies from each peer's next window. `SchedulerConfig` is unchanged.
- Snapshot: `SchedulerHandle` / `ReplicationScheduler` / `ReplicationRuntime::no_route_backoff()`,
  Python `ReplicationHandle.no_route_backoff()`.
- `Transport::subscribe_reachability()` has a default body returning `None`, so external `Transport`
  impls compile unchanged and are cleared by inbound frames and expiry. New `ReachabilityEvidence`,
  `PeerReachable` (`#[non_exhaustive]`); `SchedulerHandle::note_reachable` for hosts with their own
  evidence.

## Known, open

- #796: on FIRST contact with an offline peer, every plane's first round is already dialling before
  any learns there's no route, each waiting the 5 s no-path timeout once. That now happens once per
  backoff entry instead of every tick and kick.

# v39.0.0 — a pulled file is readable when it says it is: no Stored and no delivery receipt until every chunk opens here, and a key's arrival wakes the waiting pull

**2026-10-02** (PR #787, CIRISEdge#779). **MAJOR** from v38.1.1 (error types change shape; below).
Ladder triple: **edge v39.0.0 · persist v52.0.2 · verify v18.0.0**. Pins unchanged.

## The bug (CIRISEdge#779, from the server's 256 MiB self-file run)

A pulled self/family chunk DAG was promoted, reported `Stored` and receipted as soon as every chunk's
**bytes** were held, while chunk **key grants** were still arriving (in seq order, ~2.4/s). A streamed
`FileRow::chunks()` read then died at the first chunk without this node's wrap, with `NotGranted`, after
195 MiB. The refusal also named the **file's** sha, not the chunk's, which sent the first diagnosis the
wrong way.

- **The gate.** At `invisible_encrypted` (self/family), once every chunk is held and before promotion,
  the pull checks each chunk for this node's at-rest wrap: one `get_at_rest_grant` metadata read per
  chunk, nothing decrypted. Any missing wrap returns `DagAwaitingKey` and books a retry. No delivery
  receipt (CC 5.3.3.6) is emitted until the file is `Stored`. `community_dek` is not gated (its chunks
  open under the manifest's epoch grant).
- **The wake.** A parked DAG records what it waits on (each missing chunk's sha; the manifest's sha or
  the pointer epoch on the manifest arm). When the bridge admits a key_grant set that writes this node a
  wrap, the DAG is woken and re-pulled from a fresh ladder on the puller's next tick: one coalesced
  re-pull per DAG per tick (1,024 grants → one pull), held over (never lost, never concurrent) if a pull
  is in flight, in a bounded register. So a grant stream that stalls longer than the whole retry ladder
  still ends `Stored`. Before the wake, such a file would have stayed unpromoted for good.
- **The ladder.** A retry that finds fewer chunks missing resets the attempt count; only consecutive
  stalls spend attempts. It stays bounded, since the missing count can only fall once per chunk.
- **The refusal names the chunk.** `open_range`'s `NotGranted` carries the refused chunk's `seq` and
  sha.

The root cost of the key-grant stream (one DEK and one grant set per chunk) is persist's,
CIRISPersist#969 (CC 5.3.3.1: one DEK per (stream, epoch)), in persist v53.

## Rust surface (breaking)

| Change | Kind |
|---|---|
| `group_content::GroupContentError::NotGranted` gains `chunk: Option<RefusedChunk>` | **breaking**: construction, and any pattern without `..` |
| `group_content::GroupContentError` is `#[non_exhaustive]` | **breaking**: an exhaustive `match` needs a `_` arm (taken now so the next variant isn't another MAJOR) |
| `chat::UnopenedReason` is `#[non_exhaustive]` | **breaking**, same reason; `NotGranted { detail }` now names the chunk |
| `group_content::RefusedChunk { seq, sha256_hex }` | new, `#[non_exhaustive]` |
| `blob_swarm::PullSink::key_grant_admitted(&KeyGrantAdmission)` | new |

## Also

- The CI flake in the new manifest-arm witness was the test's observation, not the product:
  `retry_booked` reads false in the instant between a due retry leaving the ledger and its pull booking
  the next rung. The test now waits on "not booked and nothing dispatched" (6/30 failures before, 0/30
  after, at `--test-threads=16`).
- Filed along the way: #788 (`mutual_initiators_both_complete_rounds_634`, one CI failure, not
  reproduced), #791 (the `holds_bytes` carrier must be matched exactly, for the persist v53 cut).

# v38.1.1 — a replication round no longer nests its tracing span without bound (a canonical stack overflow); persist v52.0.2: a postgres reconnect no longer aborts a separate-wheel host

**2026-10-02** (persist CIRISPersist v52.0.2). **PATCH** from v38.1.0. Ladder triple:
**edge v38.1.1 · persist v52.0.2 · verify v18.0.0**.

| | v38.1.0 | v38.1.1 |
|---|---|---|
| ciris-persist (Cargo, both entries) | `tag = "v52.0.1"` | **`tag = "v52.0.2"`** → `21572bb3` (a merge over the certified `21595591`, identical tree `4bbed7fb`) |
| ciris-persist (wheel floor) | `>=52.0.1,<53` | **`>=52.0.2,<53`** |
| ABI constants, policy hashes, manifest, vocabulary, Rust surface | — | unchanged |

- **The stack overflow (CIRISEdge#790, production).** `run_one_coordinator_forever` held a
  `Span::enter` guard for each `anti_entropy_round` across the round gate's and the round's awaits.
  While the task was parked, its span stayed on that worker thread's span stack, so every round later
  polled on that worker opened as its child. The chain only grew: 9,495 spans deep on the canonical
  (server 0.5.218 / edge v38.1.0), 678 KB log lines, then SIGSEGV on the guard page 50 minutes after
  deploy. A span closing while still on another worker's stack could also panic the coordinator task
  inside tracing-subscriber, killing its (peer, kind) silently. Both rounds now `.instrument(span)`
  their future; no guard lives across an await. The class gate `no_span_guard_is_bound_in_src_790`
  fails the build if any `span.enter()` / `.entered()` guard is bound anywhere in `src/` (it fails on
  v38.1.0, naming both lines). The server's stopgap (CIRISServer#715, which disables the callsite)
  can be removed on adopting this release.
- **The abort (CIRISServer#705, CIRISPersist#354).** On a host that loads `ciris_edge` and
  `ciris_persist` as separate wheels, edge's own runtimes awaited persist's postgres pool. When the
  pool opened a new connection, persist's connector, built in persist's library with its own copy of
  tokio, found no persist reactor on edge's thread and panicked across the library boundary. Edge's
  std then aborted the process. Persist's connector now hops to persist's own runtime when called
  from such a thread, and a panic there returns an error instead of unwinding. The server wheel (one
  library) was never affected.
- **Still to do on edge's side:** CIRISEdge#783 (stop taking the raw backend from the deprecated
  `outbound_queue_capsule` for verify/rooting; audit every edge runtime that drives persist I/O).
- Also on main since v38.1.0: the mesh harness fixes #781 (closes #768) and #784 (closes #782; M=4 green
  alone). They're harness-only, plus a `UnopenedReason::NotGranted` doc correction (#772).

# v38.1.0 — a device that joins a room late gets its key: the re-wrap is sent, never-rotated rooms are re-wrapped, and an early occurrence is re-asked the moment its binding lands

**2026-10-01** (PRs #774, #775, #777, #778; persist CIRISPersist v52.0.1).
**MINOR** from v38.0.0 (new public API in #775/#778; `SchedulerCommand` becomes `#[non_exhaustive]`, a
break for a downstream exhaustive `match`, which nobody has: v38 was not yet adopted). Ladder triple:
**edge v38.1.0 · persist v52.0.1 · verify v18.0.0**.

## The pins

| | v38.0.0 | v38.1.0 |
|---|---|---|
| ciris-persist (Cargo, both entries) | `tag = "v52.0.0"` | **`tag = "v52.0.1"`** → `4608c4d9` (a merge over the certified `9f502e43`, identical tree `8be04057`) |
| ciris-persist (wheel floor) | `>=52,<53` | **`>=52.0.1,<53`** (the server needs 52.0.1's session-liveness fix) |
| ABI constants, policy hashes, manifest, vocabulary | — | unchanged (persist 52.0.1 is a PATCH: no wire, ABI or migration change) |

## The bug (CIRISEdge#768): a member's device that arrives after a room's epoch is minted never gets the key

Found by the mesh harness, which now stands up again (#769). In a pair room, the second person's
device read `NotGranted` forever whenever the publisher minted epoch 0 before it had admitted that
device's node occurrence (a race in the arrival order; one green mesh run in five was luck). Four
causes, each fixed with a witness that fails on the pre-fix code:

- **#774: the backend didn't know its own node key.** A steward-registered node never told its shared
  persist backend which key is its own (`Engine::from_shared_with_local` doesn't; persist learns it only
  in `register_self_federation_key`, which `provision_engine_occurrence` skips for a registered node),
  so persist's #916 re-wrap skipped every epoch the node had minted. `PersistGroupContentStore::from_shared_hybrid`
  now sets it from the engine's own signer, the minter the re-wrap compares, and is correct under the
  actor/node split (#541) too. The persist-side gap is CIRISPersist#966.
- **#775: edge never sent the re-wraps.** Persist's re-wrap writes grant rows and marks the epoch dirty.
  Sending them is "the pending-KeyGrant loop every host runs", and edge had no such loop
  (`emit_pending_key_grants` had zero call sites). The replication runtime now owns one emitter per
  sealed-content engine (`replication::key_grant_emitter`):
  - it is woken by the bridge when it admits an IdentityOccurrence or owner-binding Attestation;
  - wakes are coalesced (250 ms debounce; a burst of wakes is one pass);
  - a scheduler-cadence backstop does a dirty-only pass (≈0.2 ms at 100 rooms, debug), so the timer
    never runs the full sweep;
  - apply never signs;
  - it shuts down with the runtime.
- **CIRISPersist#967 (persist v52.0.1): never-rotated rooms were invisible to the re-wrap walk.**
  `community_dek_communities()` read only the pointer table, which gets a row on an epoch bump. Every
  pair room is epoch 0 forever. Persist now unions the key-state table. Edge's never-rotated-room
  witness is un-ignored in this release.
- **#776 / #778: an occurrence refused because it arrived before its owner binding waited out a 20 s+
  backoff.** The bridge now indexes such a refusal on its signer. When the binding (or occurrence) that
  resolves the signer is admitted, it releases exactly that signer's rows and fires a bounded
  per-coordinator kick (`SchedulerCommand::Kick`), so the row is re-asked at once rather than on the
  next cadence. A re-refusal for another reason returns to normal backoff (no kick loop).

## Also

- **`UnopenedReason::NotGranted` is not terminal** (#772): its doc no longer says "no amount of waiting
  changes it". It clears when a late wrap arrives. Treat it as retryable for a recently pulled or
  recently joined room.
- **CI** (#777): the linux test lanes link with line-tables-only debuginfo; the pyo3-full lane had run
  out of disk mid-link.
- **persist v52.0.1 also carries:** session liveness (`handler_for` judges the signed `valid_until`, so
  a superseding renewal stays live), and #964 (`persist_row_hash` renders a truncated instant the way
  chrono renders the µs read-back, so a re-offered pg row reads `Unchanged`).

## Rust surface

- New: `replication::key_grant_emitter` (`spawn_key_grant_emitter`), `SchedulerHandle::try_kick`,
  `SchedulerCommand::Kick { peer_key_id, kind }`, the bridge's `install_release_kick`.
- `SchedulerCommand` is now `#[non_exhaustive]`.

## Known, open

- **#768 closes on the mesh**: three consecutive green K=1 M=2 runs on this release.
- **#779**: a pulled chunk DAG is reported before every chunk's key has arrived (a 256 MiB self file
  read stops part-way with `NotGranted`). Fix in flight. Root cost: CIRISPersist#969 (persist mints a
  DEK per chunk; CC 5.3.3.1 requires one per (stream, epoch)), targeted for persist v53.
- **#773**: `canonicalize` at 16 KiB +6.7% instructions across the v52 adopt (small bodies −15–19%).

# v38.0.0 — persist v52: membership by consent, invitations that reach strangers, group records only to members and invitees, receipts for every file, family files, and a 2 GiB pull within ~2× of the wire

**2026-09-30** (PR #754 + lanes #755, #759, #760, #764, #765, #769, #770; persist CIRISPersist v52.0.0).
**MAJOR** from v37.1.0. Ladder triple: **edge v38.0.0 · persist v52.0.0 · verify v18.0.0**.

## The pins

| | v37.1.0 | v38.0.0 |
|---|---|---|
| ciris-persist (Cargo, both entries) | `tag = "v51.3.0"` | **`tag = "v52.0.0"`** → `5ce36224` (a merge over the certified `ab339195`, identical tree `bb3cc676`) |
| ciris-persist (wheel floor) | `>=51.3,<52` | **`>=52,<53`** (the directory ABI moved) |
| `DIRECTORY_ABI_VERSION` | 6 | **7** (#784: a revocation names its subject by `revoked_key_sha256_ed25519_raw`; `revoked_key_id` optional) |
| capsule `DirectoryOp` digest | `9050c899…` | `bd3273da…` (`RevocationsForSubject` appended) |
| `SERVE_ADVERTISE_POLICY_HASH` | `b86a7042…` | **`e3070d5327d6518b7ef50b0988f1af92790e2ea4efb9833cc4213a4127fc41b0`** |
| verify crates, other ABI constants, `REPLICATION_POLICY_HASH`, `CONSENT_GRAMMAR_HASH`, `TRANSFORM_ALGEBRA_HASH`, manifest, `ENVELOPE_VOCABULARY_SHA256` | — | unchanged |

**Riders:** wheel floor `>=52,<53`; re-pin `SERVE_ADVERTISE_POLICY_HASH`; see the Rust surface below.

## Membership by consent (CIRISPersist#955, CIRISConstitution#133: "nobody joins a family or community without their own consent")

A group is founded by its opener alone; everyone else joins by proposal → acceptance (signed by the
joiner's person; a device may sign) → widening (signed by a founder's person). A pair room keeps its
end state (both people founders): the opener founds, proposes the peer with the `founder` role, the
peer's node accepts, and the opener's node widens on the acceptance's arrival.

- **Host API:** `membership::{propose, reply, pending_proposals_for, widen_on_acceptance, widen}`,
  `MembershipWidener`, `MembershipError::is_retryable`; `chat::{open_pair_room, pair_proposal_for,
  accept_pair_proposal, decline_pair_proposal}`; set `ReplicationRuntimeConfig::membership_widener` to
  the opener's PERSON signer. A decline is terminal (`membership_declined`, answered by persist).
- **Invitations reach strangers (#756):** under first contact a node also serves a proposal naming
  `owner_of(peer)`, and the invitee's reply to a proposal held here that the peer's person issued;
  exempt from the Rooted floor (CC rc6 3.1.3.2: readable "without that node holding the group's
  roster"). `FSD/FIRST_CONTACT.md` §2.4, I22.
- **Apply classes:** `retry_after_consent` (transient, the `*_unresolved` rules) and
  `membership_consent_refused` (terminal).

## A group record reaches only its members and live invitees (#758, #762; CC 5.4.6)

v52's opener-only founding made edge advertise a founder's groups; on the public record plane that
told every peer a private group existed. A Community/Family record now reaches a peer only when its
person is a live member or the invitee of a live proposal held here; everyone else is withheld as
`group_record_not_member_or_invitee`. **Public groups are exempt** and reach every node as before:
communities with subkind `infrastructure`, the accord/charter family, and the configured WA family
(`replication::public_group::is_public_group`, the stand-in for persist v53's
`replication_audience::is_public_group`), so trust-root resolution is unaffected. The membership
planes (widening/revocation/listing) are unchanged pending persist's `may_receive` (CIRISEdge#761).
§2.5, I23.

## Files

- **Receipts for every file (#755):** the STH comes from persist's `produce_stream_sth` (the one
  place edge builds it); inline files use `inline_blob_stream_id` (one leaf), so every file is
  receiptable; `FileRow::received_by` reports when (`list_stored_delivery_receipts_for`).
- **Family files over the wire (#759, #736):** a family's files cross to the other members' devices
  through the real puller, delivered never discovered (no `holds_bytes`), a non-family node served
  nothing; persist #960 (v52) resolves family audience from the roster. Edge fixes found on the way:
  `BlobMeaning::serve_scope` judges a crossed file by its widening row, not the author's `self` row
  (CIRISServer's `chunk_scope` has the same bug; switch to it); `PublishedFile::unresolved` names
  members with no device.
- **Batched adopt (#765):** the DAG pull adopts through persist's `adopt_sealed_chunks`
  (`PullConfig::dag_adopt_batch_chunks`, default 16). Adopt time per chunk is flat across a 2 GiB
  stream (table on CIRISPersist#957).
- **Linear serving (#770, #766):** the chunk-of-file check uses a bounded per-file cache instead of
  listing the stream per chunk (645 → 30 ms/chunk at 2 GiB).
- **Measured** (release, two nodes on loopback, ratio to a raw leviculum transfer on the same link):
  256 MiB **1.87×**, 2 GiB **2.16×** (6.4 MB/s; v36.0.0 was 36.6×). The rest is the serving node's
  per-chunk signing and shipping (CIRISEdge#742, the chunk-bytes encoding, a coordinated wire cut).

## Also

- **Revocations (#784):** a digest-only revocation clears the key-keyed caches wholesale.
- **Mesh harness (#769, #767):** stands up under persist's W5 again (39 → 1 contract violation); the
  remaining gap, blob pulls in the harness, is #768.
- Follow-ups filed: #761 (membership planes' audience, persist ruling), #771 (a withdrawn DAG's chunks
  stay servable), #742 (chunk-bytes encoding).

## Rust surface (why MAJOR)

- persist v52's API (ABI 7; the revocation subject digest; new trait methods, none implemented by edge).
- New `membership` module and `chat` pair-room functions; `ReplicationRuntimeConfig::membership_widener`.
- `WithholdReason` gains `GroupRecordNotMemberOrInvitee` (non-exhaustive since v37.0.0).
- `receipts::stream_sth_for_file` builds through persist; `Received::at` is a `DateTime`.
- `PullConfig::dag_adopt_batch_chunks`; `BlobPuller::pull_inline_with`; `PublishedFile::unresolved`;
  `BlobMeaning::{referencing_rows, serve_scope}`.

# v37.1.0 — a relay serves a third party's announced owner-binding at first contact (CC 5.4.6 public roster)

**2026-09-30** (CIRISEdge#752 → PR #753; for CIRISServer#701). **MINOR** from v37.0.0. persist `v51.3.0`
(floor `>=51.3,<52`), verify `v18.0.0`, every ABI constant unchanged. **Re-pin:**
`SERVE_ADVERTISE_POLICY_HASH` `e4c4d625…` → **`b86a7042ad9ccc81d7e54abc9b9a2fb8d8a415e7d1c85be025484292150347eb`**.

CC 5.4.6 (CIRISConstitution#111): a person's device roster is public exactly for the devices announced,
and announcing IS carrying the owner-binding at federation scope. With CIRISServer#701's
`KindPublishSelector` a relay (the canonical) already published announced nodes' keys and occurrences,
but #671's first-contact rule served only the relay's OWN allegiance facts, so a stranger peered only with
the canonical could never list anyone's announced devices.

- **The rule:** a first-contact peer is also served an Attestation that is an owner-binding
  (`ownership:responsible_party:node:v1`), at `cohort_scope: federation`, LIVE (the #682 announce gate's
  liveness, now one shared read `live_announcing_rows`), and whose subject node is in the relay's Key or
  IdentityOccurrence publish set. Advertise and the direct-fetch twin agree; the subject Pull is unchanged.
  With no selector set, first contact is exactly #671's.
- **Still withheld:** consent grants, self-plane rows, bindings at `self` (unannounced), bindings of nodes
  the relay does not publish. The #659 Rooted floor still applies (rows about others go only to Rooted
  peers; the public roster is public at FEDERATION scope).
- **Witness** `tests/relay_roster_752.rs`: stranger X peered only with relay C admits D's key, occurrence
  and `O → D`, and `nodes_owned_by(O)` at X lists D; the four negatives hold; with the rule disabled X gets
  no binding and cannot admit D's occurrence. FSD `FIRST_CONTACT.md` §2.3, invariant I21.

# v37.0.0 — a self-room chunk DAG pulls its chunks on the real replication path; a chunk is served only under the file it belongs to

**2026-09-30** (CIRISEdge#717 field regression → PR #751). **MAJOR** from v36.1.0 (`WithholdReason` gains a
variant and becomes `#[non_exhaustive]`). No pin or hash moves: persist `v51.3.0` (floor `>=51.3,<52`),
verify `v18.0.0`, every ABI constant and hash unchanged.

## The regression (found by CIRISServer's native selffiles ladder on v36.1.0: 22/25)

On the owner's second device the three ≥ 1 MiB self files stayed as their manifests: the DAG walk adopted
each manifest, then every chunk request came back `BlobChunkMiss`. v36.1.0's pipelined fetcher asked for
every piece as `(sha, sha)`, so a chunk request named the CHUNK as its blob; the serving node's scope gate
resolves a request's scope from a row that references the blob, and rows reference the manifest, never a
chunk. D1 booked 85 `blob_scope_undeterminable` withholds for 85 requests; each walk ended `FetchFailed` and
retried forever from the held manifest. Edge's witnesses missed it because the bench's chunk source answered
one fixed scope for every sha, and the other DAG tests called the DAG doors directly.

- **Fix:** every request names the file's address: the manifest as `(dag, dag)`, each chunk as
  `(dag, chunk)`, so the gate judges the row that references the file (withdrawing that row now refuses
  the chunks too).
- **The widening that fix would open, closed in the same release:** with the gate judging the NAMED file,
  a request naming file X could otherwise fetch a chunk of file Y. The serving side (`PersistBlobChunkSource::read_chunk`)
  now serves `(dag, chunk)` only when `chunk` belongs to that DAG in its own store (sealed: the stream named
  by a row referencing the file, whose cohort/community must match the row; plaintext: the manifest at the
  file's address), else it refuses `WithholdReason::ChunkNotInNamedDag`, booked in the withhold ledger and
  `blob_serve_refusals`. The wire answer stays `BlobChunkMiss { PolicyDenied }` like every other serve-gate
  refusal (no gate identity to the peer, no new wire value for older peers).
- **Witness** `tests/self_dag_field_path_717.rs`: the person authors a 1.3 MB file on device A (A
  co-signs), the `file:v1` row reaches device B through B's replication bridge with the pull sink wired, and
  B's real puller fetches over Reticulum; A's chunk source answers scope only from a referencing row, as the
  server does. Fails on v36.1.0 with the field's shape (manifest inline, 0 chunks); passes, byte-identical.
  The cross-file request is refused; the check disabled, the test fails.
- **Field:** the server's selffiles ladder, built against this fix: **25/25**, 131 chunk bodies, 0 withholds.

## Rust surface (why MAJOR)

- `WithholdReason::ChunkNotInNamedDag` (new) and **`WithholdReason` is now `#[non_exhaustive]`**: an
  exhaustive downstream `match` needs a `_` arm once (CIRISServer: `src/operator_surface.rs`
  `WithholdSeverity::of`). After this, new refusal reasons are not breaking changes.

# v36.1.0 — the chunk-DAG pull runs 7–18× faster: chunk replies on the arrival link, pooled links, eight chunks in flight

**2026-09-30** (CIRISEdge#739 → PR #749, lane 7 of #734). **MINOR** from v36.0.0. No pin or hash moves:
persist `v51.3.0` (floor `>=51.3,<52`), verify `v18.0.0`, every ABI constant and hash unchanged.
**Riders:** a pin bump only.

## Measured (release build, two nodes on loopback; ratio = pull time ÷ a raw leviculum transfer of the same bytes on the same link)

| size | raw link | v36.0.0 | v36.1.0 |
|---|---|---|---|
| 256 MiB | 12.3–14.2 MB/s | 0.41 MB/s (30.1×) | **5.5–5.8 MB/s (2.3–2.5×)** |
| 2 GiB | 12.6–13.0 MB/s | 0.34 MB/s (36.6×) | **3.8 MB/s (3.4×)** |

Each change attributed separately (64 MiB, one chunk at a time): replying on the arrival link 0.4 → 1.1
MB/s (517 ms less per chunk); pooled links instead of a dial per chunk → 1.2 MB/s; eight chunks in flight
4.6× on top. Chunks in flight at 256 MiB: 1 → 1.2, 4 → 3.7, 8 → 5.5–5.8, 16 → 5.0–6.4 MB/s; the default is
8 (`DEFAULT_DAG_*_IN_FLIGHT`).

- **Chunk replies ride the link the request arrived on.** v36.0.0 answered every `BlobChunkFetch` through
  the durable outbound queue (a ~1 MB sqlite row per chunk, claimed on a 500 ms idle poll): 1,025 queue
  rows for a 256 MiB pull, now 0. The durable queue is the fallback only when no live link exists.
- **Pooled scoped links with per-exchange leases;** no re-dial per chunk; the dial gate is honoured.
- **K chunks in flight** with a byte budget; order by `seq`; holder selection reused.
- **A pull that fails part-way keeps what its in-flight fetches verified,** so a resume refetches only
  what is missing (the tampered-chunk witnesses hold `[0, 2, 3, 4]` and refetch one chunk).
- **Resume after a kill** (256 MiB): killed at 50 %, the resume adopts the rest, skips what is held,
  byte-identical, each chunk adopted exactly once.
- Per-phase clocks and a chunk ledger in `EdgeMetrics`; an answered chunk request no longer logs WARN
  (8,193 lines per 2 GiB pull).
- Witness `tests/bigfile_739.rs`: 256 MiB resume variant in CI; the 2 GiB tables by hand. It fails on a
  **stall** (no new chunk held for 95 s, the sum of the scoped establish, Resource no-progress and
  per-request clocks plus adopt slack), not on wall time: a debug build on two cores lands ≈ 0.7 chunks/s,
  which a 600 s deadline to 50 % could not meet (CIRISEdge#749; the step's budget is 50 min).
- An answer on a scoped lane this node dialled is named `OwnScopedLane` (DEBUG) instead of the
  `UNATTRIBUTED` WARN it logged once per chunk: its destination is the peer's derived address, which the
  peers map never holds (#728). Nothing was dropped; the chunk bodies were always delivered on their
  signature and correlation (CIRISEdge#749).

## What is left (the 2× target is not met at 2 GiB), each filed

persist `adopt_sealed_chunk` grows with the store (25 → 201 ms/chunk; CIRISPersist#957, in v52 with a
batched `adopt_sealed_chunks`); persist's signing form clones the JSON value tree (CIRISPersist#958, in
v52); leviculum decompresses each reply under the node lock (leviculum#71); chunk bytes travel as a JSON
integer array, cheap on the wire after compression but ~half the per-chunk CPU and ~12 MiB transient
per chunk in flight (CIRISEdge#742, a coordinated wire cut). v37.0.0 adopts persist v52 and re-runs the
2 GiB bench against 2×.

# v36.0.0 — files of any size up to ~2.5 GiB, pulled chunk by chunk, read by range, published from a stream, with delivery receipts; persist v51.3.0

**2026-09-30** (PR #733 adopt + lanes of CIRISEdge#734: #741, #743, #746, #747). **MAJOR** from v35.0.0.
Ladder triple: **edge v36.0.0 · persist v51.3.0 · verify v18.0.0**.

## The pins

| | v35.0.0 | v36.0.0 |
|---|---|---|
| ciris-persist (Cargo, both entries) | `tag = "v51.1.0"` | **`tag = "v51.3.0"`** → `412a679f` (a merge over the certified `9d406712`, identical tree `5396f436`) |
| ciris-persist (wheel floor) | `>=51.1,<52` | **`>=51.3,<52`** (edge calls the #947 doors v51.3 adds) |
| CIRISVerify crates | `v18.0.0` | unchanged (one copy each of verify-core / keyring / crypto) |
| ABI constants, `REPLICATION_POLICY_HASH`, `CONSENT_GRAMMAR_HASH`, `TRANSFORM_ALGEBRA_HASH`, manifest `0.3.0`, `ENVELOPE_VOCABULARY_SHA256`, `SERVE_ADVERTISE_POLICY_HASH` | — | **all unchanged** (diffed from source, verified empty) |

**Riders:** move the wheel floor to `>=51.3`, and see the Rust surface below. No hash re-pin.

## #717 — a chunk-DAG file pulls as its chunks (closes #717)

v34.1.0 refused a stream pointer by name; the pull now walks the DAG through persist v51.3's doors: adopt
the manifest → open it as this node (`NotGranted` ⇒ `DagAwaitingKey`, retried) → bound the plan (stream,
`total_size` vs the pointer's size, chunk count, the storage bound) → fetch chunks by sha, held ones
skipped (a pull resumes) → promote to `chunk_dag`. Every refusal is named and counted in
`blob_pull_refusals` (`dag_*`, `no_epoch`). A plaintext (commons) DAG goes through
`put_blob_chunks_signing` and announces `holds_bytes`; it keeps a 64 MiB in-memory bound because that
door is one-shot (CIRISPersist#952). Witnesses: 1 MiB plaintext and 1.3 MiB sealed self files
byte-identical on the second device; tampered manifest / chunk, over-cap and pre-key negatives.
Measured on CIRISServer's native selffiles ladder at v34.3.0 as 22/25 with exactly the ≥ 1 MiB files
missing; those are this release's.

## #735 — community DAGs, holder to holder (PR #741)

A 1.3 MiB `community_dek` file pulled by C from B (a member that promoted it), never from the author;
epoch rotation, tampered chunk and non-member negatives. Fixed on the way: `NoEpoch` is counted, and a
resumed sealed pull reports its `holds_bytes` claim from the claim index.

## #737 — read by range and by chunks (PR #743)

`FileRow::open_range(store, viewer, offset, len)`, `FileRow::chunks()` (one item per chunk, `seq`
order), `FileRow::layout()`. `open` above persist's 64 MiB whole-read cap returns
`FileError::AboveWholeReadCap` instead of persist's cap error. Witness: a 100 MiB file read on the second
device with peak live allocation ~4 chunks (counting allocator), ranges across chunk boundaries, EOF
refusals by name.

## #744 — publish from a stream (PR #747)

`files::publish_stream(…, reader, declared_len, …)` seals chunk by chunk; the `file:v1` row crosses
only after the last chunk lands; a reader that yields a different length is refused by name
(`FileError::DeclaredLengthMismatch`) and its encrypted chunks are evicted. `publish(bytes)` is a thin
wrapper, so there is one seal path. Measured: a 2 GiB publish in 72.6 s (release) at 4.9 MiB peak live
allocation. **Ceiling:** one file maxes out near 2.5 GiB because persist stores the sealed manifest
inline under its 1 MiB cap (CIRISPersist#954, persist v52).

## #738 — CC 5.3.3.6 delivery receipts for chunked files (PR #746)

`files::publish` puts the file stream's STH through persist's anti-equivocation gate and carries it on
the row; the receiver, on promote, puts that STH into its own store (persist recomputes the root from
the chunks it pulled) and emits exactly one node-signed `delivery_receipt:{stream_id}:v1` row at the
file's cohort; the author admits it (`receipt_*` refusals named and counted in `delivery_receipts`),
`FileRow::received_by` lists them, and the bridge stops re-offering a row a peer receipted in full
(`re_offer_suppressed_receipted`). Self and community witnessed. Receipts for inline files, receipt
timestamps and the family lane wait on persist v52 (CIRISPersist#953).

## #712 — an owner's withdraw of a node-authored file lists as Withdrawn

Mirrors persist #945: a `withdraws` with `withdraws_admission_rule` set is final whoever signed it.

## Rust surface (why MAJOR)

- `FileRow::open` / `open_described` return `FileError` (was the store's error); new variants
  `Unopened(UnopenedReason)`, `AboveWholeReadCap`, `RangeNotSatisfiable`, `DeclaredLengthMismatch`, `Read`.
- `PullOutcome::StreamPointerNeedsDagPull` is gone (the pull succeeds); `DagAwaitingKey` and `DagRefused`
  are new.
- New: `files::publish_stream`, `FileStreamWrite`, `FileRow::{open_range, chunks, layout, received_by}`,
  `GroupContentStore::{open_range, layout, seal_chunked_stream}`, `receipts` module; metrics
  `delivery_receipts`, `re_offer_suppressed_receipted`, `dag_*` / `no_epoch` refusal tags.

# v35.0.0 — three peers no longer deadlock the blocking pool: the state-provider read path is async and a kick is bounded

**2026-09-29** (CIRISEdge#740 → PR #745). **MAJOR** from v34.3.0 (Rust API break below). No pin or hash
moves: persist `v51.1.0` (wheel floor `>=51.1,<52`), verify `v18.0.0`, every ABI constant,
`REPLICATION_POLICY_HASH`, `CONSENT_GRAMMAR_HASH`, `SERVE_ADVERTISE_POLICY_HASH` unchanged.

## The deadlock (found by CIRISServer's native ladder)

A node with THREE peers wedged on its first replication fan-out. `StateProvider::local_refs` was a sync
method; the directory adapter bridged it with `block_in_place` + `Handle::block_on` on a persist read
that itself needs a blocking-pool slot. A fan-out runs peers × kinds rounds at once: 3 × 14 = 42 > 32
slots, so every slot held a parked hand-off and no read could start. Two peers (28) fit, which is why
every two-node witness was green. Startup is itself a fan-out (every coordinator fires its first tick
on spawn), so the node wedged before any kick.

- **The bridge is gone:** `StateProvider` and `StateApplier` are `#[async_trait]`; the directory adapter
  awaits persist directly. No `block_in_place`/`block_on` remains on a round path (the remaining sites
  are FFI entry points, the process entry and test code; listed in PR #745).
- **A kick is bounded:** one semaphore (`RoundGate`) in the scheduler covers `round_now_all`,
  `sync_and_await`, `Propagate` and the startup tick. Default `max(1, max_blocking_threads / 2)` (16 on a
  32-slot pool; a compile-time assert keeps > 8 slots for persist's readers + writer); configurable as
  `SchedulerConfig::max_concurrent_rounds`; over-limit rounds wait, never drop;
  `ReplicationRuntime::round_bound()` reports bound, in flight, peak, waited.
- **Witness** `tests/kick_three_peers_740.rs`: four real Reticulum nodes, three peers, self room,
  `max_blocking_threads(32)`. On v34.3.0: 3 of 42 rounds after 240 s, wedged at startup. Fixed: 42
  startup + 42 kicked rounds in ~5 s. FSD `CIRIS_EDGE_TRANSPORT.md` §4.5, invariant 10.

## Breaking Rust surface

- `StateProvider` / `StateApplier` implementors must be `async` with `#[async_trait]`.
- `Session::start_round` and `Session::on_message` are `async`.
- `SchedulerConfig` gains `max_concurrent_rounds` (struct literals need `..SchedulerConfig::default()`).
- CIRISServer implements neither trait; its `tests/trace_round_e2e.rs` calls
  `DirectoryStateAdapter::local_refs` and drives `Session` synchronously, so it needs `.await`s.

# v34.3.0 — a link belongs to one plane; unannounced devices of one owner exchange and recover directly

**2026-09-29** (CIRISEdge#728 → PR #730, closes #722; CIRISEdge#727 → PR #729). **MINOR** from v34.2.0. No pin
or hash moves: persist `v51.1.0` (wheel floor `>=51.1,<52`), verify `v18.0.0`, every ABI constant,
`REPLICATION_POLICY_HASH`, `CONSENT_GRAMMAR_HASH` and `SERVE_ADVERTISE_POLICY_HASH` (`e4c4d625…`)
unchanged. **Riders:** a pin bump only.

## #728 — a link belongs to one plane (the actual cause of #722)

CIRISServer's native selffiles fixture delivered 0/25 rows over a direct link. Read with timestamps,
the item-2 refusals were three lines in the first second, before the peer's route landed; the
whole-run starvation was that D2 had dialed D1's **self-room derived address**, and D1's send path
then chose that link as "the peer's live inbound link" for identity-plane replication Delivers. D2
dropped every one as UNATTRIBUTED, because a scoped address is an arrival discriminator, not a peer
identity. One link pool was serving two planes.

- Every link is classified `LinkPlane::{Identity, Scoped}` at establishment on both ends
  (`NodeEvent::LinkEstablished` names the destination; the `ScopeAddressTable` reverse index knows
  every derived address this node holds), stored beside the peer association.
- Identity-plane sends (`Transport::send`, the #532 idle pool, the responder CANN/CBND push) select
  only identity-plane links; with none live they dial the identity destination as before. Scoped
  sends keep #718's choice.
- An identity-plane frame (`CRPL`/`CANN`/`CBND`) arriving on a scoped link is refused by name,
  `identity_frame_on_scoped_link`, counted in the new `EdgeMetrics::transport_inbound_drops`
  (snapshot + PyO3), logged throttled with link, dest and scope.
- Witness `tests/link_plane_728.rs`: self room installed on both nodes, B dials A's derived address
  and holds A's identity route, A's identity-plane rows admit within 4 sweeps; fails on v34.2.0 with
  the field's UNATTRIBUTED drop. FSD: `CIRIS_EDGE_TRANSPORT.md` §3.5.
- Follow-up: #731 (initiator-side `arrival_scope` names the peer's member address).

## #727 — owner-binding carve-out (maintainer-approved; I14 stays the designed path)

Two devices of one owner that claim before announcing deadlocked under the #682 announce gate: each
withheld its route until it held the other's owner-binding, which the send-set gate withheld in turn
(≈320 `identity_row_node_not_announced` per side, nothing ever crossed).

- **Admission:** an owner-binding whose attester is this node's OWN owner (`owner_of(self)`, from its
  own directory) is admitted on any link after `verify_row_hybrid_signature` against the attester's
  registered keys. Any other attester takes the ordinary path. Admission invalidates the #682 memo.
- **Send:** a node pushes only its OWN binding, as a bootstrap-plane Deliver, on a link it dialed
  (`MAX_OWNER_BINDING_PUSH = 4`), and **answers** a newly admitted sibling with its own binding on the
  frame's reply path, on `admitted` only, never `held`. A stranger's link gets nothing; a binding
  whose attester is not our owner is refused by name (`owner_binding_*` under `first_contact_outcomes`).
- The unannounced pair now converges in **2 sweeps**, the same as the announced control. Recovery of
  a wiped device (seed + owner key) re-converges in 13 sweeps through the ordinary path: a wiped
  device is unowned in its own directory until its own binding arrives (CC 3.2), so the rung does not
  apply to it. FSD: `FIRST_CONTACT.md` §2.1.1.

## Rust surface

- New `EdgeMetrics::transport_inbound_drops` map; new `first_contact_outcomes` labels
  `owner_binding_*`; `LinkPlane` is internal.

# v34.2.0 — a scoped body rides the identity-plane link when no direct path exists; the #722 refusal names what it holds

**2026-09-29** (CIRISEdge#718 → PR #723; CIRISEdge#722 → PR #725). **MINOR** from v34.1.0. No pin or hash
moves: persist `v51.1.0` (wheel floor `>=51.1,<52`), verify `v18.0.0`, every ABI constant,
`REPLICATION_POLICY_HASH`, `CONSENT_GRAMMAR_HASH`, `SERVE_ADVERTISE_POLICY_HASH` (`e4c4d625…`) and
the wire vocabulary hash are unchanged. **Riders:** a pin bump only.

## #718 — CC 5.4.6 (rc6 `4fd2e9e`, CIRISConstitution#132 ruled): scoped bodies through a forwarder

Two members that reach each other only through a non-member transport node (two phones behind the
canonical) now exchange room bodies.

- **Send:** one choice per send from leviculum's path table (`ReticulumTransport::scoped_path_shape`,
  `choose_scoped_carrier`): a member at one hop gets the derived address, exactly as before; a member
  behind a forwarder gets the identity-plane link with the room discriminator inside the link
  encryption. Never a fallback after a failed direct send. Counted in `blob_scoped_carriers`.
- **Wire:** `BlobChunkFetch.scope_discriminator: Option<[u8; 16]>` in the signed body, inside the
  E2E link; absent ⇒ bytes unchanged.
- **Admission:** `BlobScopeRouter::scoped_arrival` checks the discriminator against the same
  `ScopeAddressTable` the arrival path uses and requires this node's own address in the room;
  `DiscriminatorUnheld` and `DiscriminatorOnDerivedAddress` are refused by name. Every downstream
  gate then runs unchanged on the stamped arrival scope.
- **What the forwarder sees:** endpoints, timing, sizes (CC 1.13.3.1's conceded non-goal); nothing
  naming the room. Verified in leviculum at the pin: link keys are HKDF over the endpoints'
  ephemeral secret; a forwarder retains a link table and forwards link data by id.
- **No direct handoff exists yet:** the transport-destination row carries only the RNS hash and
  leviculum has no NAT traversal (leviculum#70 filed, DCUtR shape). The ciphertext-relay branch is
  the shipped behaviour.
- FSD: `CONTENT_TRANSFER.md` rung R5′, `CIRIS_EDGE_TRANSPORT.md` §3.4. Evidence row
  `CLM-scoped-body-identity-link`. Witness `tests/scoped_body_identity_link_718.rs` fails on
  v34.1.0 with the field's `NoRouteToPeer` errors.
- Follow-up: CIRISEdge#724 — a derived-address dial is a no-path link request leviculum broadcasts
  on every interface.

## #722 — the item-2 refusal now says what the receiver holds

The field report (CIRISServer's native selffiles fixture: Resource-carried frames on the direct
reverse-path link refused at #393 item 2 while packets pass) was traced, and the premise was refuted
from code and a live witness: both inbound arms reach the same `attribute_and_deliver`, and a receiver
that holds the peer's hybrid-signed route admits Resource-carried rows
(`tests/reverse_link_resource_binding_722.rs`). The packets that "pass" are the #402 bootstrap
carve-out kinds. No hybrid-signed row fits 8 fragments at MTU 500 (an ML-DSA-65 signature is 3,309
bytes), so signed rows have always gone Resource-first; the Channel-first cap stays 8.

What this release adds: the item-2 WARN carries `held_signed_route=…` (`none`, or the held
destination when it differs from the link's), and the silent over-cap Channel-first skip is a named
debug line plus the `channel_first_skipped_over_cap` counter. The field operand is still open on
#722; this operand settles it on the next run.

## Rust surface

- `WithholdReason` +2 variants (`ALL_REASONS` 46→48); `PullOutcome` unchanged from v34.1.0.
- New metrics maps `blob_scoped_carriers`; new counter `channel_first_skipped_over_cap`.
- `BlobChunkFetch` gains an optional field (serde-default; wire-compatible).

# v34.1.0 — multi-fragment frames on a small-MTU link; a chunk-DAG manifest never lands as the file

**2026-09-29** (CIRISEdge#716 → PR #719; CIRISEdge#717, partial → PR #721). **MINOR** from v34.0.0:
two fixes found by CIRISServer's native fixture. No pin or hash moves. Ladder triple: **edge v34.1.0 ·
persist v51.1.0 · verify v18.0.0**.

## The pins

Unchanged from v34.0.0: persist `v51.1.0` (wheel floor `>=51.1,<52`), verify `v18.0.0`, every ABI
constant, `REPLICATION_POLICY_HASH`, `CONSENT_GRAMMAR_HASH`, `SERVE_ADVERTISE_POLICY_HASH`
(`e4c4d625…`). **Riders:** a pin bump only.

## #716 — frames larger than one packet deliver on a small-MTU link

Edge cut multi-fragment frames to the link's packet MDU (431 bytes at the 500-byte base MTU), but
every fragment rides the link **Channel**, whose limit is 6 bytes smaller
(`CHANNEL_ENVELOPE_HEADER_SIZE`). Leviculum refused each full-size fragment `TooLarge`, reported as
`stalled="link_send_error"` at fragment 0, so every multi-fragment frame stalled while
single-packet frames delivered. The Resource fallback could not rescue it when the link's one
outgoing-resource slot was busy. Docker's TCP links negotiate a large MTU, which is why the mesh
never showed it; the server's loopback fixture did.

- All four fragmenting call sites (Channel-first, Busy interleave, `CANN` announce push, `CBND`
  bundle push) now cut to `link MDU − CHANNEL_ENVELOPE_HEADER_SIZE`, imported from leviculum.
- Witness: `tests/reverse_link_716.rs`, B dials A and A answers over B's link. It fails on v34.0.0
  with the field signature (`mdu=431 … fragments=470 fragments_sent=0 stalled="link_send_error"`).
- Follow-up: CIRISEdge#720, checking whether A/V chunks are sized against the same limit.

## #717 (partial) — a pulled chunk-DAG blob is refused by name, never stored as its manifest

A second device pulling a self file whose sealed size crosses 1 MiB fetched the pointer's sha as
one blob and stored the chunk-DAG **manifest** (~500 bytes of JSON) as the file. The puller now:

- refuses a pointer that carries `stream_id` as `PullOutcome::StreamPointerNeedsDagPull` **before**
  fetching anything, so nothing is stored and nothing is retried;
- counts that and the existing whole-blob `SizeMismatch` refusal in a new metric,
  `blob_pull_refusals{size_mismatch, stream_pointer_needs_dag_pull}`, also in the PyO3 metrics dict.

Large self files still do not open on a second device. That waits on persist v51.3.0
(CIRISPersist#947: open the sealed manifest's chunk list, adopt each chunk, promote the manifest
row to `chunk_dag`), which edge adopts with the full DAG pull. Until then the failure is named and
counted instead of a 200 serving the wrong bytes.

## Rust surface

- `PullOutcome` gains `StreamPointerNeedsDagPull { stream_id, declared }`. It is not
  `#[non_exhaustive]`; no known downstream crate matches on it (CIRISServer's `PullOutcome` is its
  own type).
- `EdgeMetrics` gains `blob_pull_refusals`.

# v34.0.0 — identity rows follow the announce; per-kind publish sets; first contact on the opaque plane

**2026-09-29** (CIRISEdge#682, #678 → PR #713; CIRISEdge#683 → PR #714). **MAJOR** from v33.1.0: the
serve-advertise policy hash moves, and three public types change shape (below). No persist or verify
move. Ladder triple: **edge v34.0.0 · persist v51.1.0 · verify v18.0.0**.

## The pins

| | v33.1.0 | v34.0.0 |
|---|---|---|
| ciris-persist / wheel floor | `v51.1.0` / `>=51.1,<52` | unchanged |
| CIRISVerify crates | `v18.0.0` | unchanged |
| ABI constants, `REPLICATION_POLICY_HASH`, `CONSENT_GRAMMAR_HASH` | — | unchanged |
| **`SERVE_ADVERTISE_POLICY_HASH`** | `6fbf0282…` | **`e4c4d6253afe686a01eec073da343b74b11af6da6cd26c16a6ef0aacc9804569`** |

**Riders:** re-pin `SERVE_ADVERTISE_POLICY_HASH`. Nothing else.

## #682 — an owned node's identity rows follow its announce (CC 5.4.6)

An owned node's `IdentityOccurrence` and `TransportDestination` rows reach every peer only while
the node is **announced**: the owner-binding `owner → node` is live at `cohort_scope: federation`
(written there, or widened there by persist's `widen_audience`). Otherwise they reach only the
owner's own nodes (`nodes_owned_by(owner)`).

- Keyed on the row's occurrence key, so relayed rows are gated too. Enforced on all three serve
  axes: advertise, the direct-fetch twin, and the subject Pull.
- Withhold tokens: `identity_row_node_not_announced`; `identity_row_announce_unresolved` (an
  ambiguous owner or a read error) fails closed.
- Unowned nodes (a canonical, a bare server) serve as before. `Key` is not gated.
- Read from persist state, never from a host flag; memoized per sweep and invalidated by the
  ownership events plus an admitted owner-binding widening.
- `FSD/FIRST_CONTACT.md` §2.1, I13, I14.

## #678 — per-kind publish sets

`KindPublishSelector` returns a plane's `SelfOwn` publish set by kind, so a host can relay a third
party's anchored key record while withholding its occurrences and routes. Exposed as
`with_kind_publish_selector`, `ReplicationRuntimeConfig::kind_publish_selector`, and PyO3
`start_replication(..., publish_sets_by_kind={"key": [...]})`. Unnamed kinds and an unset selector
behave as before.

## #683 — first contact on the opaque plane (`FSD/FIRST_CONTACT.md` §2.2, I15–I19)

A new device can ask its owner's first device to let it join before that device has ever seen its
key.

- **Requester:** `Edge::send_opaque_request_introducing(dest, kind, payload, timeout_ms)` attaches
  this node's own self-signed key record and a fresh 32-byte random `challenge`, and returns an
  `OpaqueExchange { response, introductions }`. An answer's introduced keys are admitted only if it
  answers a pending request to that signer (unguessable correlation) and arrives on the transport
  the request went out on. Keys are admitted before the verify; attestations are admitted after it,
  through the replication apply door, so the owner memo invalidates.
- **Receiver, before the verify:** shape check (the record names the envelope's signer and is
  self-signed), then budgets (per sender 3 / 10 min and 12 / day, per link 6 / 10 min, node-wide
  32 / h), then persist's proof of possession, then the replicated Key door. Each refusal is named,
  counted in `first_contact_outcomes`, and gets no answer. Admission grants no trust, and the key is
  never advertised.
- **Answering:** `Edge::register_opaque_answerer(kind, |ctx| OpaqueAnswer)` sees
  `ctx.first_contact` and may attach key records and attestations; on a first contact edge adds
  this node's own record. The answer rides the requester's arrival path
  (`Transport::send_on_reply_path`, falling back to by-key).
- **I14 (deployment precondition):** a device-join answer must carry the owner's binding to the
  approving device, and the owner's binding to the new device once minted.
- **I19 (the remaining limit):** persist binds `key_id` inside the registration envelope but never
  derives it from the public key, so an attacker on the path at first contact can still substitute
  a record. The challenge and the transport check stop off-path forgery. They do not stop an
  on-path attacker.
- Without a key record, request and answer wire bytes are unchanged.

## Breaking Rust surface

- `InboundFrame` has a new pub field, `reply_path`. Struct literals must add it (`None`).
- `WithholdReason` has two new variants and is not `#[non_exhaustive]`.
- `ReplicationRuntimeConfig` has a new pub field; `..Default::default()` literals are unaffected.
- `Transport` has a new provided method, `send_on_reply_path`; implementors inherit the by-key
  default.

## Not in this cut

#679 ask 1 (a `Refused` reply as wire version `0x04`) stays deferred. Per
`FSD/STRUCTURAL_REFUSALS.md` §1 it waits for ask 2 (the park, v31.1.0) to be measured on the
canonical, and no such measurement exists yet.

# v33.1.0 — files::rename, and adopt persist v51.1.0 (the custody view)

**2026-09-29** (CIRISEdge#702 server ask, PR #711; CIRISPersist#942 → v51.1.0 at `3488557`).
**MINOR** from v33.0.0. It adds `files::rename`, adopts persist v51.1.0, and adds the custody view
that persist version exposes. Every public API change is additive. Ladder triple: **edge v33.1.0 ·
persist v51.1.0 · verify v18.0.0**. The graph has one `ciris-persist`, and one each of
`ciris-verify-core`, `ciris-keyring` and `ciris-crypto`.

## The pins

| | v33.0.0 | v33.1.0 |
|---|---|---|
| ciris-persist (Cargo, both entries) | `tag = "v51.0.0"` → `d7f3a40` | `tag = "v51.1.0"` (`version = "51"`) → `3488557328` |
| ciris-persist (wheel floor) | `>=51,<52` | **`>=51.1,<52`** (edge calls `blob_custody`, which v51.0 lacks) |
| CIRISVerify crates | `v18.0.0` | `v18.0.0` (persist did not move it) |
| `DIRECTORY_ABI_VERSION` / signer / outbound / executor ABI | 6 / 1 / 1 / 1 | unchanged |
| `REPLICATION_POLICY_HASH`, `CONSENT_GRAMMAR_HASH`, `TRANSFORM_ALGEBRA_HASH`, manifest `0.3.0`, `ENVELOPE_VOCABULARY_SHA256` | — | unchanged (diffed from source at the tag) |

**Riders:** move the wheel floor to `>=51.1`. No rider hash needs re-pinning.

## `files::rename` (#702, FSD/CONTENT_TRANSFER.md §6.7.2)

```rust
files::rename(directory, store, signers, room, old: &FileRow, new_name: Option<&str>, replaces: &str)
    -> Result<PublishedFile, FileError>
```

- **Nothing is written to the bytes.** The new `file:v1` row points at the same blob, and only the
  description changes.
- **The AAD rule.** The new row keeps `old`'s `attesting_key_id` and `asserted_at`, because the
  bytes' AAD names both. The rename signs its own time as the envelope member `renamed_at`, which
  follows the pattern of persist's `widened_at`. So `open` and `describe` are unchanged, and a
  same-name rename cannot collide with the row it replaces.
- **The descriptor is re-sealed.** `GroupContentStore::redescribe` is new, and its default refuses.
  It opens the current description as this node, under the prior row's AAD. It then swaps `name`,
  keeps `format` and `codec`, and re-seals through `seal_descriptor_for_blob`. At the plaintext
  tier the new name goes in clear on the row instead.
- **`replaces` is a CC 2 `supersedes` by the same attester.** It is created at federation tier,
  like withdraw's `withdraws`, and has the shape `{references_attestation_id, supersession_reason:
  "rename", differs_in: ["name"], replacement_attestation_id}`. It is written only after the new
  row has crossed, and `replaces` must name `old`'s file in the same room over the same blob. The
  drive's Live listing shows the new row; `IncludeSuperseded` also shows the prior, as
  `Superseded`, still carrying its old name.
- **Only the author can rename.** Rename uses `FileRow::author_signer`. The #941 owner fallback does
  **not** apply: persist lifts rule 1 for `withdraws` only, a `supersedes` must come from the same
  attester, and the byte AAD names that attester. The owner of a node that authored a file gets
  `NotAuthor`; to change the name they withdraw the file and publish it again.
- **RN4 finding (by design, and pinned):** the old row and the new row present the same row AAD.
  As a result, the renamed descriptor also opens under the old row's columns. What tells two rows
  of one claim apart is their signatures and their lifecycle, not the AEAD. Against any other
  author, any other instant or any other blob, it is refused crypto-class, exactly as under D8.
  Binding a descriptor to a single row would need a caller AAD on `seal_descriptor_for_blob`, and
  CC 3.3.13 does not call for one.
- **Noted, not fixed:** persist's Live view and edge's `lifecycle_of` hide a composer's target only
  when the composer has the same attester. A #941 owner-`withdraws` is therefore admitted, but the
  file it withdraws still lists as Live.

## The custody view (CIRISPersist#942)

`FileRow::custody(store, viewer)` calls the new default-refusing `GroupContentStore::custody`,
which reaches `Engine::blob_custody`. It reports tier, size, whether this node holds the bytes,
access per person, announced holders and `copies_observable`. For `self` and `family`,
`copies_observable` is always false: copies elsewhere cannot be seen by design.

- The view describes the blob, not a row. So a renamed row gets the same answer as the row it
  replaced.
- A viewer who cannot open the bytes gets `NotGranted`.
- It goes through the store so that hosts keep one handle and one error type.

## Witnesses

These run on real sqlite, in `tests/blob_federation_e2e.rs::files`:

- RN1 `a_renamed_file_lists_under_its_new_name_over_the_same_bytes`
- RN2 + RN5 `a_stranger_cannot_rename`
- RN3 `a_plaintext_rename_rides_in_clear`
- RN4 `a_renamed_descriptor_opens_only_under_the_claims_binding`
- `a_files_custody_is_its_blobs_and_a_rename_does_not_move_it`

RN1 and RN3 fail when the `supersedes` write is removed.

# v33.0.0 — adopt persist v51.0.0 + CIRISVerify 18.0.0: a file's name opens only with its bytes, the owner retracts what their node wrote, the relay-delivery score admits

**2026-09-29** (CIRISPersist#943 → v51.0.0 at `d7f3a40`; CIRISVerify v18.0.0; CIRISConstitution#129 rc6 `651140a`;
CIRISEdge#698, #941, #638 item 2, #694, #701, #703, #706; CIRISPersist#920, #922/#923, #924, #926,
#928, #931, #937/#938/#939, #941). **MAJOR** from v32.1.0: persist is a MAJOR (nobody adopts
v50 — this cut carries its surface too), the wheel floor moves, `DIRECTORY_ABI_VERSION` moved 5→6
at v50, and edge's own public API breaks (below). Ladder triple: **edge v33.0.0 · persist v51.0.0 ·
verify v18.0.0** (one `ciris-persist`, one `ciris-verify-core` / `ciris-keyring` / `ciris-crypto` in
the graph).

## The pins

| | v32.1.0 | v33.0.0 |
|---|---|---|
| ciris-persist (Cargo) | `tag = "v49.0.0"` | `tag = "v51.0.0"` (`version = "51"`) → `d7f3a4054033` |
| ciris-persist (wheel floor) | `>=49,<50` | `>=51,<52` |
| CIRISVerify crates | `v17.1.0` | `v18.0.0` (`version = "18"`, lockstep) |
| `DIRECTORY_ABI_VERSION` | 5 | **6** (at v50; executor/outbound/signer stay 1) |
| `REPLICATION_POLICY_HASH`, `CONSENT_GRAMMAR_HASH`, `TRANSFORM_ALGEBRA_HASH`, manifest `0.3.0`, Yubico root | — | unchanged |
| `ENVELOPE_VOCABULARY_SHA256` (persist's; edge pins none) | `a6a84cc9…` | `c9558c98…` |
| vendored CC registry | rc5 `a4d29a6`, 148 families, 962 vectors | rc6 `651140a`, 149 families, 968 vectors, `registry_sha256` `c22dc087…` |

Riders re-pin the wheel floor and the ABI; no replication/consent hash moves. Every constant was
re-diffed from source at the tag after the merge (16 review fixes landed between the release branch
and `d7f3a40`): nothing moved. persist's capsule op/result digests grew (`PutLineageHeadCosign` /
`LineageCosignOutcome` appended) with `DIRECTORY_ABI_VERSION` still 6.

## The sealed descriptor (#698, CC 3.3.13, CIRISConstitution#114)

In the encrypted case a file's `{name?, format, codec?}` is sealed under **the bytes' own DEK**
(persist's `seal_descriptor_for_blob`, AAD = the blob's address digest) into
`BlobPointer.sealed_descriptor`; the pointer carries `size` and `content_digest` in clear and no
clear format, codec or row `filename`. **The store decides, after persist resolves the tier** —
`SealRequest.description: Option<Description>` replaces `media_type`; an encrypted write hands
persist no media type at all. Plaintext tier: format/codec in clear, nothing sealed. Chat bodies
carry no description (the dimension is the format).

Reader: `FileRow::describe(store, viewer) -> Descriptor` opens the descriptor ALONE under the row's
AAD (persist's `open_descriptor_for_blob(sha, viewer, sealed, caller_aad)`, the #923 amendment in the
tag) — the drive-listing path CIRISServer asked for on #702; the door authenticates the blob, so
absent bytes still read `NotFetched`. `FileRow::open_described` = `open` + `describe`, `Opened { bytes,
descriptor }`. `Descriptor::{Clear, Opened, Sealed}`; `Ok` never `Sealed`. `GroupContentStore::
open_descriptor` takes the same `OpenRequest` as `open`.
`FileRow::try_from_row` refuses two descriptions (or none) by name (`NotAFile`); `from_row` drops
them with a WARN. **Seal location: inside edge's `content` pointer, not a `media` member** — a
v50 reader refuses a sealed `media` struct, so persist's `media` adoption (#638 item 3) waits for a
fleet floor ≥ v51.

Both #923 amendments are in the tag and closed here. **D8:** a pointer transplanted onto another row
is refused AT THE DOOR under row 2's AAD, and under no AAD at all — crypto-class, never
`NotGranted`. **D9:** persist wraps a stream's manifest and every chunk to one recipient set and
`Engine::seal_stream_scoped` emits `chunk_key_grant_emissions` (TESTED, I34b); edge seals only through
that Engine door, and its D9 witness checks every granted occurrence holds a grant on every chunk.
Witnesses D1–D5, D8–D10 (+ D6 on real sqlite at both encrypted tiers; D7 inside D2) —
`tests/blob_federation_e2e.rs::files::*`, `files::tests::*`.

## The owner retracts what their node wrote (#941, CIRISPersist#941, CC 3.4.7.3)

`files::withdraw` falls back to the actor in hand when it is the authoring node's single live
owner; persist judges it: the issuer's owner-binding must be in force at the row's instant and no
other owner's (A→B→A and a backdated re-binding refused, a hand-off admitted). A stranger still gets
`FileError::NotAuthor`. Mixed fleet: a v50 node refuses what a v51 node admits. Follow-up: edge's
`owner_binding_attestation` keys its id by the node alone, so a hand-off's second binding collides
with the first's id.

## A declared size is checked (#638 item 2, CC 5.3.2.5)

The puller refuses bytes whose length is not the stored length the pointer's `size` implies at its
tier (`PullOutcome::SizeMismatch`), verified against persist's recorded `BlobHead.size_bytes` at both
encrypted tiers. The pre-hash streaming cap is still open.

## rc6 registry, relay delivery admits (CIRISConstitution#129, #706)

The CC registry re-vendors byte-for-byte at `651140a`; `capacity:relay_delivery:v1` — edge's
production A/V delivery score — now admits under persist's `match_family` and the CC reference
(`the_production_relay_delivery_dimension_admits`); the 968-vector replay agrees with zero
divergences. rc6 drops `cc_version` from the grammar preimage; mirrored.

## rc6 trust-root set (CIRISPersist#937/#938/#939)

No edge code: `PutLineageHeadCosign` dispatches inside persist through the ops capsule, edge
produces no `trust:accepts:v1` edge and no trust-root community. The charter fixtures carry
`attach_window_secs` / `witness_cadence_secs` / `witness_quorum` at persist's shipped defaults; a
key root holds no lineage, so T4a is not armed for it and every ladder/bridge witness stays green.

**A stalled trust root still Roots** (T7 + T4): v51 serves a stalled community with `live: false`
(v50 returned nothing); it is valid but non-admitting — `trust_root_valid` ignores `live` by design
and persist refuses the new member at `admit_community_change`. `rooted_with` reads only `.valid`,
so pairs attached before a stall stay Rooted (`FSD/FIRST_CONTACT.md` I12). No edge gate added.

## Carried from the v50 pre-stage

- **MLS state opens on disk under persist's content master** (#694, CIRISPersist#920):
  `open_mls_state(engine, path) -> (ScopeStateProvider, MlsStateCustody)`; a TPM-less host is
  `Software`, durable across reopen; `ephemeral()` only on persist's refusal.
- `BeyondDepthCap` is a named delegation-gate verdict (#701; wire token `beyond_depth_cap`).
- The revocation recompute walks at each row's recorded admission depth (#703, V157).
- Replicated `Community` rows go through `apply_replicated_community` (persist#931).
- `SignedCommunity` cosignatures/lineage (#926); `NodeIdentityFused/Changed` terminal; the synced
  door's typed outcome (#917).
- persist v51 also moves postgres projections inside the attestation transaction (#933).

## Breaking (edge API)

`SealRequest.media_type` → `description`; `BlobPointer` gains five optional members (struct
literals must name them); `FileWrite.codec`; `FileRow.codec`; `PullOutcome::SizeMismatch`;
`GroupContentStore::open_descriptor(OpenRequest)` (defaulted); `FileRow::describe`; `open_mls_state` takes the `Engine`.

# v32.1.0 — durable MLS state over persist's sealed store, rejoin after restart, one boot re-address call (CIRISEdge#676)

**2026-09-26** (PR #691; CIRISEdge#676 for CIRISServer#630 / #623; persist v49.0.0 #911). MINOR
from v32.0.0 — new public surface, no pin, ABI, hash or wheel-floor move, no rider re-pin. Ladder
triple unchanged: **edge v32.1.0 · persist v49.0.0 · verify v17.1.0**. Design:
`FSD/MLS_STATE_AT_REST.md` (written before the code).

## The key root is persist's (#911)

`mls::scope_state::open_mls_state(path)` opens `XChaChaKvStore::open_mls_state` — persist's
`encrypted_kv` keyed from the node's one hardware-sealed seed under `mls-state-at-rest-v1` — off
the async worker via `spawn_blocking`. No seed → `MlsStateUnavailable::HardwareCustodyUnavailable`
by name, and **nothing opens**; the only fallback edge offers is `ScopeStateProvider::ephemeral()`
(a random one-shot key, in memory). Edge derives no passphrase from a room id — the
CIRISServer#630 `open_in_memory(room_id)` shape is what this removes.

## The snapshot is the durability mechanism (ask (a), on record on #676)

openmls 0.8.1's libcrux `Provider` fixes its storage to a private `MemoryStorage`, so a per-method
`StorageProvider` over the KV would need edge's own `OpenMlsProvider` — ~60 synchronous KV
round-trips per commit — for the durability the existing snapshot (`group_state_put/get`, one
sealed write per commit) already gives. The "DEFERRED to v6.1.0" note is retired. What was **not**
durable and now is: pending-join key material (`stash_key_material` / `restore_key_material`),
per-member add instants (`member_joins`, persisted beside the ledger before the head moves), and
the room index (`persisted_room_ids`). Revisit only if openmls lets a provider's storage be
supplied.

## Rejoin after restart, in `decide`

A tree member that publishes a KeyPackage **after** its recorded add is a restart signal →
`SelfRoomAction::Rejoin(members)` (remove, then add with the fresh KeyPackage), ranked after
`Abandon`/`Remove` and before `Add`. `decide()` is unchanged for callers passing no signal;
`decide_with_republished` + `republished_members` (`latest_key_package_at`) are the new surface. A
forged re-publish is impossible: the KeyPackage row is self-signed and only the member can place it.

## One boot call

`mls::boot::readdress_persisted_rooms(store, groups, lifecycle, lens, classify)` walks the room
index, restores each group, classifies (host classifier first, then `chat:*` → community,
`family:*` → family, a `user` id → self room), snapshots through persist's authorized roster fold,
installs the addresses (falls to `refresh_members` when already held — idempotent by the
lifecycle's own verb), and returns a `ReaddressReport` (installed / skipped, by name). The host
calls it once at boot; CIRISServer#630 carries the wiring (path, boot call, driving `decide` with
the republish signal, stash/restore around a join, what each error means). No pyo3 binding in this
cut — the host ask is on #630.

## Threat check (FSD §5)

State-file theft: sealed under the hardware seed. Rollback of the state file: a stale epoch is
refused by peers; forward secrecy holds. Cross-room key reuse: per-room namespaces. Downgrade via
`HardwareCustodyUnavailable`: edge opens nothing. Witnesses S1–S8 as named in the FSD §7 table —
round-trip across two opens of the same path, rejoin without a Welcome, the named degraded
posture (this host has no TPM, so the degraded branch ran; a TPM host takes the durable branch),
N rooms re-addressed at boot, stash/restore of pending-join material.

Gates: `mls:: self_room:: chat:: cohort_addressing:: scope_lifecycle::` units; `storage_provider_e2e`,
`chat_two_person_community`, `chat_message_federates`, `chat_harness_dx`, `blob_federation_e2e`,
`realtime_av_spine_e2e`; `check --all-targets`; clippy `-D warnings` on the CI combos.

# v32.0.0 — roster standing is the consensus protocol; the family converges; a member may list themself (persist v49.0.0, verify v17.1.0)

**2026-09-26** (CIRISPersist#908, #907, #909, #910, #911, #912, #913, #915; CIRISVerify#207/#292/#293/#223).
**MAJOR** from v31.1.0: two new replicated kinds move `REPLICATION_POLICY_HASH` and edge's
serve/advertise manifest, so every rider re-pins. Ladder triple: **edge v32.0.0 · persist v49.0.0 ·
verify v17.1.0** (one `ciris_crypto` / `ciris-verify-core` / `ciris-keyring` in the graph — the two
pins move together).

## The pins (riders re-pin; no ABI move)

| Pin | v31.1.0 | v32.0.0 |
|---|---|---|
| persist `REPLICATION_POLICY_HASH` | `9d62d3a8…` | `5501d6b9621e0af400ed89c0c803515b33c084676be5cd5182c3629277d9714a` |
| persist `CONSENT_GRAMMAR_HASH` | `07a677bb…` | `8230589131945c4b4db3c2e7ca2187e6c02543cd8f084b0f8862eb951d2c82ac` |
| persist `ENVELOPE_VOCABULARY_SHA256` (`listed` joins the signed vocabulary; edge does not pin it) | `4d7054a6…` | `a6a84cc9d5f4d6bd6295cfc78b42bce35145d2bb9ff14391bfe32ab027116a6a` |
| edge `SERVE_ADVERTISE_POLICY_HASH` (two new plane rows) | `d6e4f0df…` | see `serve_policy.rs` |
| wheel floor | `ciris-persist>=48,<49` | **`ciris-persist>=49,<50`** |

All four persist ABI constants unchanged (`DIRECTORY_ABI_VERSION` 5); both capsule digests grew.

## #908 — roster standing is the group's `consensus_protocol` (persist-side; edge classifies)

A membership widening or revocation, community or family, now counts only when its signers have
standing under the group's protocol at the row's `effective_at` — `founder_only`, `unanimous`,
`majority`, `quorum:M/N`, `reverse_quorum`, `weighted:*`/`custom:*` from the `policy_blob`; only
founders in `infrastructure` rooms — or is a member removing themself, or a moderator whose
appointment was live at that instant. Rows carry `cosignatures` (each hybrid-verified over the same
envelope; skip-if-empty, so single-signed bytes are unchanged). A change that leaves the group
founderless is never admitted; no ending is retroactive. Edge's roster reads already go through
persist's authorized fold (`active_community_members`, `is_active_community_member`, …), so the
standing rules land here by construction; edge produces single-authority rows (`cosignatures`
empty), exactly what a `founder_only` room admits from a founder. **New refusal class**
`ApplyRefusalClass::RosterAuthorityUnauthorized` (`roster_authority_unauthorized`, terminal);
persist's one retryable rule, `roster_authority_not_established`, classifies as
`RetryAfterRoster`. `community_roster`'s module doc no longer says the protocol is unenforced.

## #910 — the family converges: `FamilyMembershipWidening`, the 18th kind

The family twin of v31.0.0's community widening: append plane, structural, `Global` projection,
bodies held, V2 framing, content-hash-indexed, swept via
`list_signed_family_membership_widenings_since` on the three-part
`(family, member, effective_at)` resume id, applied through `put_family_membership_widening`. The
family revocation PK gains `effective_at` (a removed member can be re-added and removed again);
its resume id is the same triple. `SignedFamily` / `SignedCommunity` gain `supersede_proof`: a
differing group record under an occupied id applies only with a proof that passes against the
receiver's own prior roster — edge carries the field through its apply path and its producers set
`None` (amendments come from persist's `supersede_*_with_quorum`).

## #912 — CC 2's `listed`: `CommunityMembershipListing`, the 19th kind

A per-membership opt-in **the member chooses** (`Some("public")` lists, absent clears; forward-only;
counts only within the member's current membership span — a pre-join listing is inert, a re-added
member is unlisted until they list again). Signer binding `SelfOwn` on persist's side: only the
member lists themself, no founder/moderator/quorum can. **Wire reach = the room's membership
planes and no wider** (a listing row reveals its signer is in the room; CC 2: the roster is never
globally enumerable) — `listed_members` is the host-gated output of persist's fold, not the rows'
reach. Edge sweeps/applies it like the membership planes (`list_signed_community_membership_listings_since`,
`put_community_membership_listing`, three-part resume). Edge reads `listed_members` nowhere; a
capsule consumer (the server) gets a host-side op from persist's next cut.

## Verify v17.1.0 — strict Ed25519, and three keyring corrections

- **Strict Ed25519 verification** (#207 item 1): small-order / torsion-component `A` and `R` are
  rejected; the permissive rule accepted a universal forgery. No honest signer is affected.
  Edge's surfaces are byte-identical between v16.1.0 and v17.x (`HardwareSigner`, keyring, crypto
  public lines), so the adopt is the pin. Persist's `verify_strict` is the one Ed25519 rule on
  both floors (#913).
- **#292** the keyring no longer archives the node key it minted seconds earlier when Secure
  Enclave falls back to software (CIRISServer#608's "edge cannot open the node key"); **#293**
  challenge-less Android Key Attestation (GenerationCustody); **#915** Android generation custody
  on persist's side; **#223** validation's consensus-source comparison.

## #911 (for CIRISEdge#676) — the MLS-state store root exists

`XChaChaKvStore::open_mls_state(path)` keys an `encrypted_kv` from persist's one hardware-sealed
seed under `mls-state-at-rest-v1`; sync/blocking (call from `spawn_blocking`); no seed →
`KVError::HardwareCustodyUnavailable` (the named degraded posture; never a passphrase fallback).
Edge's openmls `StorageProvider` over it, rejoin-after-restart in `decide`, and the one boot
re-address entry point are the next PR (#676), not this cut.

## Also: #907 caller admission reads the fold (a widened member is admitted, a re-added member is
admitted again); **#909** `AttestationFilter::lifecycle` hides retracted rows from every drive
listing; **#917** (typed outcome on the attributed sync door) is **not** in v49 — next persist cut.

Gates: `replication:: community_roster:: chat:: blob_swarm:: group_content:: observability::`
units incl. `field_conformance` + `serve_policy`; test-anchor lane modules; `active_roster_e2e`,
`bridge_combinator_e2e`, `replication_wire_proptest`, `chat_message_federates`,
`group_content_end_to_end`, `conformance_vectors_v19`, `accord_carrier_verify`; the first-contact
ladder; `check --all-targets`; clippy `-D warnings` on the five CI combos. E4 forward-path pins
for both new kinds (the listing signed by the member it names).

# v31.1.0 — the bytes plane tells the truth, the Attestation plane refuses by name, and a refusal that cannot converge parks

**2026-09-25** (PRs #681, #684, #685, #686; CIRISEdge#680, #669, #459, #679). MINOR from v31.0.0.
Ladder triple unchanged: **edge v31.1.0 · persist v48.0.0 · verify v16.1.0** — no pin, ABI, hash or
wheel-floor move; **no rider re-pin** (no manifest row changed). Leviculum moves to
**v0.27.0+ciris.1**. The persist verify-v17 adopt (CIRISPersist#913) is the next cut, not this one.

## #669 — persist's withdrawn-bytes surface, adopted for real (PR #684)

v30.3.0's note claimed edge's `Withdrawn` was reachable from persist's serve door; it was not —
persist's typed `BlobError::Withdrawn` (v47.2.0, CC 2.3 at the bytes plane) fell into the
fail-closed wildcard as `PolicyDenied`, which tells the peer this node HAS the bytes and is
declining, so the fetcher hunted on to the next holder to be told the same thing.

- `blob_swarm`: `BlobError::Withdrawn → ChunkSourceRefusal::Withdrawn` (the one refusal a
  fetcher ABORTS on) at every serve/read site; `MissReason::Withdrawn` on the wire; the
  `every_persist_serve_refusal_is_mapped` pin names it.
- `group_content`: a withdrawn blob is a typed `GroupContentError::Withdrawn`, not `Substrate(..)`.
- Eviction goes through `Engine::evict_blob` — persist retracts this node's live `holds_bytes`
  claims (a hybrid-signed `withdraws` each; a refused retraction ABORTS and the bytes stay), then
  deletes. Before, edge deleted first and left a live claim naming bytes it no longer held.
  `BlobEvictor::evict_blob_bytes → EvictReport { withdraws_emitted, blob_deleted }`.
- Witnesses: `a_withdrawn_reference_from_the_persist_door_is_withdrawn_on_the_wire`,
  `a_withdrawn_blob_is_a_typed_withdrawn_answer`,
  `a_refused_retraction_evicts_nothing_and_an_admitted_one_reports_the_order`.

## #459 — the Attestation plane refuses by name (PR #685)

persist's `AttestationRefusalReason` (live since persist v36.0.0, decided PRE-write) is adopted the
way v15.9.0 adopted the Key plane's: `attestation_outcome_to_apply` maps the closed reason set —
`AlreadyPresentIdentical → ApplyOutcome::Duplicate` (the genesis re-offers that read as refusals),
`ConflictingAttestation` terminal, `StoreConflict` transient — and the attributed door's
`Conflict` error is named rather than surfaced as `federation_backend` / raw SQL text. New ledger
`attestation_apply_refusals_by_reason` (FFI bundle key of the same name); the pin
`attestation_outcome_to_apply_maps_the_closed_reason_set` reds on any persist widening.
**Filed:** CIRISPersist#917 — the attributed SYNC door (`put_attestation_synced`) has no typed
pre-write outcome, so a decoration-only re-delivery books as a refusal there where the
unattributed path books a duplicate; edge maps both doors today and closes the asymmetry when
persist answers.

## #679 — structural refusals park instead of spinning (PR #686)

The canonical re-refused rows from senders whose keys it never admitted — 107 refusals / 6 h,
each a full deserialize + verify + admission — and the loop hid real refusals in
`apply_refusals_by_kind`. `FSD/STRUCTURAL_REFUSALS.md` puts each of the issue's three asks on the
side where the choice lives:

- **Ask 2, shipped:** the receiver **parks** a row whose signer's Key it does not hold
  (`refusal_backoff::record_waiting_on_at`, indexed by signer) — quiet on the terminal schedule,
  not the transient one — and **releases** every row parked on a signer the moment that signer's
  Key admits through the choke (`park_or_release` at `apply_envelope_bytes`). Counters
  `rows_parked_on_signer` / `signer_releases`. Witnesses:
  `an_attestation_from_an_unknown_attester_is_parked_on_that_signer`,
  `a_key_admitted_through_the_choke_releases_the_rows_parked_on_it`.
- **Ask 3, rejected as a sender gate:** the Key plane is `SelfOwn` — a sender never carries a
  third party's key, so the only sender-side precondition it could evaluate is already true for
  every row it admitted; the precondition is decidable only at the receiver, which is the park.
- **Ask 1, designed and deferred:** refuse-with-reason is a wire change — a
  `ReplicationMessage::Refused { kind, refusals: [{hash, reason, retry}] }` riding the CRPL v3
  round (no sequence numbers) — proposed in the FSD with its threat check and version gating, to
  ship with the next serve-advertise re-pin. #679 stays open for it.

## #680 — leviculum v0.27.0+ciris.1 (PR #681)

Upstream +465 commits (incl. upstream 0.9.0). One compile break: `CooperativeStamper::generate`
takes a `&StampCancel` (cancellable). Nothing in edge matches `ResourceError::Cancelled`.
Follow-up: re-measure leviculum#57 (link accumulation ratio) on this version.

Gates: each PR green on its own CI; the merged tree rebuilt as one — `replication:: blob_swarm::
group_content:: observability::` units, the test-anchor lane modules, clippy `-D warnings` on the
five CI combos.

# v31.0.0 — a room's roster converges both ways: persist v48.0.0 (CIRISPersist#860 / #905), the 17th kind

**2026-09-24** (CIRISPersist#860 — edge's ask from #608/#613 — and #905; CIRISEdge#672). **MAJOR**
from v30.3.1: a new replicated kind moves `REPLICATION_POLICY_HASH` and edge's serve/advertise
manifest, so every rider re-pins. Ladder triple: **edge v31.0.0 · persist v48.0.0 · verify v16.1.0**.

## The pins (riders re-pin all three; no ABI move)

| Pin | v30.3.1 | v31.0.0 |
|---|---|---|
| persist `REPLICATION_POLICY_HASH` | `c1082c12…` | `9d62d3a86f7a0ab955969256a10c8160da73a390953ba3c87167a2da96828a19` |
| persist `CONSENT_GRAMMAR_HASH` (kind list is in the hash; grammar unchanged) | `ed2b0f2c…` | `07a677bbcdff236e2018f0786e8d9b0d0ef6b5b7cc2b871d41459e26ff8864a9` |
| edge `SERVE_ADVERTISE_POLICY_HASH` (new plane row) | `8249e30b…` | `d6e4f0dfccbf02d274b7c76a70f8b3af8548d177fffaeed699efe3bd423b1df0` |
| wheel floor | `ciris-persist>=47,<48` | **`ciris-persist>=48,<49`** |

All four persist ABI constants unchanged (`DIRECTORY_ABI_VERSION` 5); verify/keyring stay v16.1.0.

## #860 — the widening plane (`CommunityMembershipWidening`, the 17th `EnvelopeKind`)

The community record is not a principal. A roster grown through `add_community_member` used to
rewrite the record in place — a fork at every peer (`CommunityRosterFork`), so a widening was a
*local truth*; and a room with no key row of its own (every pair room edge makes) could not be
revoked from (the revocation FK named `federation_keys`). Persist v48.0.0 fixes both: **V151**
re-points the membership-revocation FKs at the group tables (rooms and families are keyless
identifiers), and adds **`federation_community_membership_widenings`**, the append-plane mirror
of the revocation. A roster is now the fold of record + widenings − revocations by
`effective_at` (a removal wins a tie; a record member counts from the record).

- **Edge wires the plane exactly like the revocation it mirrors**: appended LAST in
  `EnvelopeKind::ALL` (order is hashed); structural (`KindPolicy`, peer-blind — never behind the
  send set, audience or Rooted floor); `Global` projection (every holder of the room's record
  must fold the same events); bodies held (`retention_for`: a member folds the roster locally);
  V2 framing; content-hash-indexed (`persist_index_kind` → `CommunityMembershipWidening`) with
  `list_signed_community_membership_widenings_since` as the sweep read, resumed on the three-part
  `(community, member, effective_at)` id (`ServedCommunityMembershipWidening::resume_pair`);
  applied through `put_community_membership_widening`. The revocation's resume id is the same
  triple now (its PK gained `effective_at`: a re-added member can be removed again).
- **`community_roster::community_membership_widening` signs the WIDENING ROW** —
  `{community_key_id, member_key_id, joined_at, effective_at = joined_at, role}` via persist's
  `CommunityMembershipWidening::signing_envelope` — never the grown record (the v47 shape is
  refused with the signature reason). A roster that moved between read and write no longer
  invalidates a widening; a re-add of an active member is `Ok(false)` and writes nothing.
- **`revoke_community_member`**: the "room must be a registered key" pre-check is gone (V151);
  the already-removed short-circuit asks persist's one fold (`is_active_community_member`), so a
  re-added member is removable again. `a_room_that_is_not_a_registered_key_cannot_revoke_yet`
  (the v44.6.0 characterization) is replaced by
  `a_keyless_room_can_revoke_and_a_re_added_member_can_be_removed_again`;
  `a_widening_signed_over_the_row_survives_a_moved_roster` inverts the v47 stale-roster pin.
- **E4 forward-path pins** seed the group row on both nodes (V151: a membership plane's row
  needs its room/family to exist); the widening gets its own pin.

## #905 — the promotion sweep sees a claimed machine's consent (persist-side; server-facing)

`Engine::load_active_egress_grants` and the crossing's `check_grant_covers` now take a grant by
PRINCIPALS (the machine's own, or its bound steward's naming it in `for_key_id`); V152 keys
`consent_peer_set` by `for_key_id`. No edge code change; the server's production ladder should
read `offerable>0` for an owned agent.

## #672 — the test-anchor block minter is persist's

`tests/anchor_block_generate.rs` deleted; re-mint with
`cargo run --example mint_test_anchor --features test-anchor` in persist (byte-identical Ed25519
values for the shared seed; a seventh `CIRIS_TEST_TRUST_ROOT_MINTED_BY` line).

Gates: `replication::` + `community_roster::` + manifest pins 439/439 (and under `test-anchor`);
`active_roster_e2e`, `bridge_combinator_e2e`, `replication_wire_proptest`,
`chat_message_federates`, `group_content_end_to_end`, `conformance_vectors_v19`; the first-contact
ladder 2/2; `field_conformance` 5/5; `check --all-targets`; clippy `-D warnings` on the five CI
combos.

# v30.3.1 — first contact: a node's own allegiance facts cross the consent gate too (CIRISEdge#671)

**2026-09-24** (CIRISEdge#671, split from #659; measured by CIRISServer on the production-shaped
ladder against v30.3.0). PATCH from v30.3.0 (adopted by nobody yet). Ladder triple unchanged:
**edge v30.3.1 · persist v47.3.0 · verify v16.1.0**; no pin, ABI, hash or wheel-floor move.

**The bug.** #668 exempted a node's own allegiance facts (owner-binding, acceptances) from the
Rooted floor so two fresh peers could come to Root each other. That exemption sits *behind* the
#396 item-1 send-set gate, which withheld the **whole** Attestation plane from any peer the node
had not consented to. Production's canonical consents to no agent, so it never handed any agent
its own owner-binding and acceptance; no agent could read it as Rooted; nobody served it
`trace:*` — `peer_roots=0` at the agent, `recipient_not_in_send_set: 4` at the canonical.

**The fix — `Reach::FirstContact`.** A peer in no send set is no longer refused a
`ResolvedRecipient`; it is minted one whose reach the audience gate confines to **exactly this
node's allegiance facts**: authored by a self-publish identity, `delegates_to`, and either
persist's owner-binding shape (`is_owner_binding_envelope`) or a `trust:accepts:v1` edge, at
`federation` audience. Every other row toward that peer still books `recipient_not_in_send_set`
(same token, same counter, minus the four rows). The advertise gate view now carries
`delegation_purpose` so the advertise and the fetch twin judge the same envelope. Never minted for
the node itself. Counter `first_contact_recipients` on the bridge. **Rooted is still not consent**:
a Rooted pair with no grant is served nothing about others (CC 3.3.7).

**`FSD/FIRST_CONTACT.md` (new)** — the complete pair-level state space: the two axes (link ×
consent), the closed sets that cross at each rung, the pair state machine with every regression,
production's topology walked step by step, the gate order, nine invariants each with a witness,
the certification rungs still owed, and the six ciris.ai First-Contact Protocols mapped to the
mechanism that realises each.

Witnesses: `bridge::a_peer_outside_the_send_set_is_served_exactly_this_nodes_allegiance_facts_671`
(advertise + fetch twin; the self-authored non-allegiance row and a third party's row withheld;
then Rooted without a grant — the set does not widen). The ladder's shared-root rung now builds
**production's topology** (B consents to A, A consents to nobody): A's allegiance lands on B with
no consent, B reads A as Rooted and serves A a row it holds about another, A serves B nothing
about others and its `recipient_not_in_send_set` ledger moved. `consent_membership_fan_out_bound`
keeps its assertion under the amended contract.

# v30.3.0 — the end-to-end: a valid root is as attested as its holders (persist v47.3.0, CIRISPersist#901)

**2026-09-24** (CIRISEdge#659, CIRISPersist#901 / #903; RCA CIRISServer#632). MINOR from v30.2.0.
Ladder triple: **edge v30.3.0 · persist v47.3.0 · verify v16.1.0** — all four persist ABI constants
and `CONSENT_GRAMMAR_HASH` unchanged from v47.1.0; wheel floor `ciris-persist>=47,<48` unchanged.

## The leg edge composes over

persist `trust_root_valid` now judges every charter holder's key record where the root is judged:
**Layer A** = the structural hardware-evidence check with no clock; **Layer B** = the YubiKey PIV
chain walk where the judging node pins a root (`layer_b: None` for TPM / Secure Enclave /
StrongBox — never a refusal); `holders_hardware_attested` is folded into `valid`. Edge's
`rooted_with` reads `.valid` and re-derives nothing, so the ruling lands in the serve floor by
construction. **Consequence:** a Key-kind root whose holder's record carries no hardware evidence
is not valid ⇒ two peers accepting only it are Attributed, never Rooted ⇒ each is served nothing
but the other's self-authored facts. Replicated key records that *carry* evidence are
structurally checked where they land (persist §3.5); a row with none is admitted, never
downgraded — edge's Key plane needs no change.

- Witness: `bridge::a_common_root_whose_holder_is_unattested_is_not_rooted_901` — same walk, same
  charter shape, same acceptances; the evidence column is the only difference (unattested ⇒ not
  Rooted, attested ⇒ Rooted). Persist's I154–I158 prove the leg itself.
- **The first-contact ladder is green against v47.3.0** with evidence-carrying holder records —
  the end-to-end for #659: a self-signed, owned peer is Attributed on its announce, its rows are
  admitted, the owners accept a root whose holder is attested, the pair is Rooted, and it is
  served.

## Fixture consequence (test code only)

Every edge fixture key record now carries persist's own Layer-A-valid mock evidence
(`hardware_attestation::test_support::fresh_accord_holder_evidence`): `bridge::tests::fixture_key_record`
and the ladder's `Ident::mint_record`. That helper is gated on persist's `test-anchor` feature, so
the **dev-dependency** on `ciris-persist` now enables it — cargo unifies dev-dependency features
into `cargo test` / `--all-targets` builds only, so no release artifact changes and edge's own
`test-anchor` feature is untouched.

## Also in persist v47.2.0 (adopted; no edge code change)

- CC 2.3 at the bytes plane: `BlobError::Withdrawn { sha256_hex, attestation_id, withdraws_id }`
  (kind `blob_withdrawn`) from `read_blob_as` / `read_blob_range_as` / `serve_blob_to_peer` —
  edge's `MissReason::Withdrawn` / `ChunkSourceRefusal::Withdrawn` are now reachable from
  persist's serve door; `Engine::evict_blob(sha)`; the resolver sees both reference shapes
  (`evidence_refs` or a typed `BlobPointer`). Python: `RuntimeError("blob_withdrawn: <sha>")`.
- `TrustRootVerdict` gains `holders_hardware` / `holders_hardware_attested` (additive,
  `serde(default)`).

Gates: bridge module 152/152; ladder 2/2 (63 s); `rooting_chain_walk`; the test-anchor ALLOW
path; `accord_carrier_verify` / `agent_mode_init` / `delegation_reads_e2e` /
`conformance_vectors_v19`; `check --all-targets`; clippy `-D warnings` on the CI combos.

# v30.2.0 — attribution is not trust: the trace plane relights

**2026-09-24** (PRs #660, #663, #664, #666, #667, #668; CIRISEdge#659, #661, #662; RCA CIRISServer#632). MINOR from
v30.1.0, which no host adopted (CIRISServer pins v29.5.0 → this). Ladder triple: **edge v30.2.0 ·
persist v47.1.0 · verify v16.1.0** — no pin move, no ABI move.

## #659 — attribution = `owns_key ∧ hybrid binding`; `Rooted` is a valid root in common; nothing is served below it

Since 2026-09-18 no production agent's row landed on the canonical. Item 1 of the attribution gate
required `Rooted`, which persist's `root_binding` decides by walking the key's scrub chain to a
hard-coded anchor — *conferral*, true only of canonicals — so every agent answered
`NotRootedAtSteward` and was never attributed; the self-attribution hole that had stood in for the
path (CIRISServer#607) closed that day.

- **`SourceKeyId::from_attributed_binding(key_id, owns_key)`** replaces `from_rooted_binding(key_id,
  provenance, owns_key)` (BREAKING for a direct caller; the FFI and every in-tree transport are
  updated). Provenance is not an input. The E3 spoof stays refused: `PubkeyMismatch ⇒ owns_key=false`.
- **`Rooted` is a pair property, computed** — `rooted_with(peer)` in the bridge: owner-binding →
  owner's acceptance → a valid root in common (persist `owner_of` / `trusted_roots_of` /
  `trust_root_valid`), memoized per sweep and **never stored**, so `withdraws`, halts,
  `bounded_until` and a restart all re-evaluate it. An unowned node is its own trust subject.
- **The serve floor**: an Attributed peer delivers (persist admits its rows) and is served nothing
  until Rooted — `WithholdReason::RecipientNotRooted` (`recipient_not_rooted`), the last gate in
  `audience_withholds` so a more specific refusal keeps its name. `Rooted` is standing, never
  sufficient: `trace:*` keeps its conferral gate; trust weighting and audience are untouched
  (`FSD/CIRIS_EDGE_TRANSPORT.md` §5.4.1 invariant 1 and the four from the threat check).
  **One exemption, found by the ladder (#668):** replication is pull-based, so "the peer delivers
  its allegiance rows" *means* "we let it pull the rows we authored about ourselves" — the
  owner-binding and the owner's acceptance, the rows that establish Rooted. A floor over those
  deadlocked two fresh peers forever (each withheld what would have made it Rooted with the
  other). Rows authored by the node's **self-publish identities** cross to an Attributed peer;
  everything the node holds **about others** stays behind the floor.
- **Observability**: the cold-start rooting rejection kind at a throttled `warn` per key; the
  attribution-miss hint no longer claims a "churn downgrade" for a peer that was never conferred;
  (#667) every dropped frame logs its attribution operands unthrottled at `debug`, and the
  bootstrap door logs both identities (federation key, transport destination).
- **FSD**: §5.1–§5.4.1 — the three-state machine (Identified → Attributed → Rooted), the Rooted
  walk, the allegiance objects, the rulings and their resolutions.

Witnesses: `route_table_e2e::identified_link_from_an_advisory_key_owning_peer_is_attributed_659`
and `reply_to_a_nat_d_initiator_rides_the_live_inbound_link` (real two-node links; a peer scrubbed
by a steward outside the anchor is attributed `Some(B)` — both assertions were `None`);
`bridge::rooted_with_holds_only_for_a_valid_root_in_common_through_the_owners`;
`bridge::an_attributed_but_unrooted_peer_in_the_send_set_is_served_nothing` (the exemption, and a
set-based "newly served" once a common root lands). Fourteen "served to P" tests went red on the
floor and pass with the fixtures rooting the pairs they consent — the contract change, not
collateral. **The first-contact ladder as an edge e2e** — `tests/first_contact_ladder_659.rs`, two
nodes on real Reticulum links, the peer shaped like every production agent (self-signed, owned,
subject-bound records, #406 route): under a shared root B's rows land on A (Attributed) and A's on
B (Rooted), both directions; under different roots A's own facts cross, what A holds about ANOTHER
is withheld across N rounds **with A's `RecipientNotRooted` ledger moved** (the floor fired — an
absence alone is not a witness), and it arrives the moment B's owner also accepts A's root. In the
CI Reticulum lane next to `route_table_e2e`.

**Consequence to state plainly:** under the floor the canonical serves nothing to a peer until their
owners accept a common root — today's status quo for agents, so no regression, but "traces flow"
(this cut) and "the mesh serves" (server step 2 + the canonical owner's acceptance) are two
milestones. Persist's part of ruling (1) is CIRISPersist#901 (holder-hardware leg), accepted.

**Still owed on #659, next cut:** the genesis-shaped / split-installed rungs of the ladder (the
two-node rungs are in; #666 did the CC 3.3.6.2 comment sweep — it names the authenticated
binding, not an admit-not-drop doctrine).

## #661 — no baked production canonical dial while a test trust root is active

`init_edge_runtime` fell back to the baked genesis dial set whenever the engine had no canonical
hints — which a fresh test node never has — with no check of the test anchor; harness agents dialed
the production canonical and registered on the real directory. The dial set now follows persist's
own condition (`ciris_verify_core::test_anchor::test_trust_root_override`, behind `test-anchor`):
`baked_canonical_dials_allowed(explicit, test_anchor_active)`, with a new kwarg
`init_edge_runtime(..., baked_canonical_dials: Optional[bool] = None)`. A skipped fallback is
logged at WARN. Truth table pinned.

## #662 — a full responder inbox names the driver's phase, is counted by role, and the driver never ends

The canonical dropped attributed peers' Attestation frames with "Responder inbox full" (76/day) and
the log could not say why. A responder has one drain and its inbox fills while that drain is busy —
in a reply send to a churned peer, or inside an apply that hybrid-verifies every row of a peer whose
rows are all refused and re-offered each round. **`DriverPhase {idle, stepping, sending}`** is read
at the drop site with its duration; **`replication_inbound_backpressure_drops_by_role`** (Python:
same key) counts under the role. The driver's `Err` arm — unreachable today, but a driver that ends
leaves a registered slot nobody drains — no longer ends the driver. Inbox depth deliberately
unchanged: the next canonical log says which mechanism.

# v30.1.0 — adopt persist v46.5.0 + v47.0.0 (the drives open), and a file over 1 MiB is a chunk DAG

**2026-09-23** (PR #658; CIRISEdge#633, CIRISPersist#893/#897/#797). MINOR from v30.0.0, which no
host adopted (CIRISServer stayed on v29.5.0), so the shape changes below cost nobody a second adopt.
Ladder triple: **edge v30.1.0 · persist v47.1.0 · verify v16.1.0**. All four persist ABI constants
and `CONSENT_GRAMMAR_HASH` are unchanged; the wheel floor moves to `ciris-persist>=47,<48` because
persist's cut is a MAJOR.

## Adopt: persist v47.1.0 — the adopters' asks (CIRISPersist#861, #842)

- **`BlobError::SealDidNotOpen`** (#842, edge's ask) — "did not open" is typed. `PersistGroupContentStore::map_err`
  string-matched persist's prose (`contains("decrypt")`) to keep `SealMismatch` distinct from
  `NotGranted`; it now matches the variant. The substitution witness still binds.
- **Both membership-removal doors are idempotent** on every backend (#861): a repeat community removal
  is a no-op with **no second DEK rotation**; a repeat family removal is a no-op unless it moves the
  removal earlier. Nothing in edge worked around the old `UNIQUE` failure, so nothing is removed here.

## Adopt: the community and family drives are open (CIRISPersist#893, persist v46.5.0)

The §4.3 read gate's targeted arms compared the row's PRODUCER against the caller's room set, so no
member could read their own room, and v30.0.0 refused targeted rooms by name. V150 adds
`cohort_target`, a generated column over the same envelope aliases the write gate validates, and
both gate twins key on it per arm. **`FileError::DriveGateUnavailable` is deleted** — an exhaustive
match on `FileError` loses an arm. `files::in_room` takes every room kind through one gate.
Witness: the community leg of `a_self_rows_pull_asks_the_authors_nodes_and_never_the_claim_index`
(R10: the room's file, only the room's file, and not in the owner's self drive).

## Adopt: `affiliations` is a room at every gate (CIRISPersist#897, persist v47.0.0)

- **`With::Affiliations { community_key_id }`**, `EncryptedCohort::Affiliations { .. }` and
  `RoutesTo::Affiliations { .. }` name the affiliation (BREAKING shape; the unit variants are gone).
  persist's `Audience::Affiliations` did the same, and refuses a room-less placement.
- Edge's serve arm keys on the row's room, exactly as `Community`. Witness:
  `bridge::an_affiliations_row_is_served_to_the_named_affiliations_members_only` (member served,
  other affiliation withheld, commons control served; fails on both the pre-v47 `true` arm and
  the interim fail-closed arm).
- `FSD/CONTENT_TRANSFER.md` §4.1 (needful/rightful) census: every cell ✓.

## Adopt: a roster not held yet is not "not a member" (CIRISPersist#797)

persist now refuses a targeted write as `MembershipUnresolved` when this node does not HOLD the
cohort's roster, and as `NoCommunityMembership` / `NoFamilyMembership` only when the held roster
excludes the writer. Edge's #522 refusal ledger had ridden both as one transient class. Now:
`retry_after_roster` (transient, any scope) and `not_a_community_member` / `not_a_family_member`
(terminal). **Metric token change**: `retry_after_community_roster` / `retry_after_family_roster`
are gone; a dashboard keyed on them reads the two new terminal tokens plus `retry_after_roster`.

## A file over 1 MiB is a sealed chunk DAG (CIRISEdge#633, `FSD/CONTENT_TRANSFER.md` §6.7)

One required method on `GroupContentStore` (one implementor in-tree), no signature change to `files`.

CC 2.6.1.3 bounds a signed envelope at 1 MiB, and persist's `DEFAULT_INLINE_BYTES_CAP` is the same
number for the same reason — the signed thing is the sized thing. Above it the bytes cannot ride
inside the row, and `files::publish` refused by name: the file door worked at every cohort and only
up to a megabyte, which is a notes app rather than a drive.

- **`GroupContentStore::seal_chunked`** — `put_blob_chunk_scoped` per 256 KiB segment, then
  `seal_stream_scoped`. The pointer carries **`stream_id: Some(..)`, whose presence IS the answer to
  "is this chunked"**, and `content_sha256` is the MANIFEST's — what a reader opens and what the row
  cites.
- **`files::publish` routes at the bound.** One call, either shape, same `SealedContent`. A caller
  writes a note and a video the same way.
- An empty DAG is refused rather than sealed: a manifest over no chunks is content that opens to
  nothing.

**Nothing upstream was ever blocking this.** Every persist door existed at the version edge already
pinned — Q1 shipped in v44.5.0, Q2 is settled, the scoped DAG in #832/#838 — so CIRISPersist#821 was
never the gate, only edge's wiring. The FSD carried that wrong attribution for a day; grepping the
resolved source is what corrected it.

Witness: `a_file_over_the_inline_bound_is_chunked_and_still_opens` publishes ~1 MiB + 4 KiB + 137
bytes (a deliberately ragged tail, where an off-by-one in the split would land), asserts the pointer
is chunked and the tier is still `InvisibleEncrypted`, that **no holder claim exists** (CC 5.2 does
not care how many chunks it took), that the drive lists it as an ordinary file, and that it opens
**byte for byte**.

## Also: `FSD/CONTENT_TRANSFER.md` §4.1, the needful/rightful rule

Found on the way to #897: `bridge.rs` served an `affiliations` row to **any** peer, while persist's
hold path refused to send it anywhere. That is the fail-OPEN direction, and nothing reports it. §4.1
is new: the **needful/rightful** rule. For each scope, who is sent a
row and who may read it must be one predicate with several consumers. It includes a gate × scope
census, which found four gates spelling `affiliations` as a broad tier. §5.1 had also claimed
affiliations was "DONE" with no witness for it, and is corrected.

**What remains on #633:** the cross-node fetch. The puller adopts a whole blob; a DAG needs
`adopt_sealed_chunk` per chunk against the manifest, under the same store gate. Until then a DAG is
written, listed and opened on the node that sealed it, and a far node reads `not_fetched` — the
honest state, not a silent gap.

# v30.0.0 — adopt CIRISPersist v46.4.0: the drive read becomes a gated query, and the handshake goes into the room it names

**2026-09-23** (PR #657, CIRISEdge#646 §6.8 + CIRISEdge#656). **MAJOR**, and the reason is a fact
rather than a diff shape: **CIRISServer 0.5.215 has adopted v29.5.0** (`tag = "v29.5.0"` in its
`Cargo.toml`), so `files::in_room`'s contract has a holder, and its signature moves here. The house
rule is to pick the bump from who adopted the version being amended — checked this time by grepping
the downstream pin rather than assuming, which is what caught it.

Upstream is additive: persist v46.4.0 moves no ABI constant, verify stays v16.1.0, the wheel floor is
unchanged.

**Breaking, for a Rust consumer:**

| was | is |
|---|---|
| `files::in_room(dir, &room, limit) -> Result<Vec<FileRow>, String>` | `files::in_room(engine, &room, caller_occurrence_key_id, limit, after) -> Result<DrivePage, FileError>` |

`FileError` gains `Drive`, `DriveGateUnavailable` and `TooLargeForInline`; it is not
`#[non_exhaustive]`, so an exhaustive match needs the new arms.

## The drive read

v29.5.0 listed a drive by walking `list_attestations_since` — persist's **replication** cursor — and
filtering client-side, because `AttestationFilter` had no `cohort_scope` axis. Two consequences, both
now gone:

- **The limit bounded the wrong set.** Ask for 50 and filter afterwards and you get however many of
  that global page happened to be this room's files; on a busy node, none. And since every call
  restarted at the beginning, files on later pages were invisible *permanently* rather than late.
- **The read was caller-ungated.** The replication cursor composes no §4.3 visibility predicate —
  correct for replication, wrong for a reader's door — so on a shared device a caller naming another
  person's identity could enumerate their file rows. v29.5.0 carried that as a documented host
  precondition.

persist v46.4.0 (CIRISPersist#891) adds the axis to the **gated** door, which had been filtered,
cursor-paged and §4.3-gated since v4.0. The door was never missing; the axis was.

```rust
files::in_room(engine, &room, caller_occurrence_key_id, limit, after) -> DrivePage
//                                                          was (dir, &room, limit) -> Vec<FileRow>
```

The limit now bounds the answer, the substrate gates the caller in one spelling, and the filter can
never widen: persist composes §4.3 *after* it, so naming a room you are not in returns nothing. The
64-page walk and the host precondition are both deleted.

## Targeted rooms are refused by name (CIRISPersist#893)

The gate's `self` arm compares by principal and works. Its `community` and `family` arms **cannot
match any row edge can write**: AV-84 requires a targeted row to name its own PRODUCER in
`attested_key_id`, the gate compares that column against the caller's room set, and the intersection
is empty by construction — so no member can read their own room's rows.

`files::in_room` returns **`FileError::DriveGateUnavailable`** for those rooms rather than the empty
list the gate produces (a silently empty drive is indistinguishable from a room with no files), and
rather than falling back to the ungated cursor (a function that takes a caller must not hand back
rows it did not gate).

Edge's ruling, posted on #893: give the read gate the envelope's cohort target. **The correct
predicate is already shipped twice and both spellings key on the row's community** — persist's own
`is_audience_of` and edge's CC 5.2 serve gate. The §4.3 gate is the one asking a different question.
Admitting on "shares a room with the producer" instead would be a transitive widening — a member of
any one of my rooms would see rows from all of them — and would put the local read door in
contradiction with both shipped spellings at once.

Also in v46.4.0: `adopt_sealed_chunk_json`, which **edge does not need** (it calls the `Engine` door
in Rust); a Python consumer adopting a chunk DAG does.

## The handshake goes into the room it names (CIRISEdge#656)

`self_room::decide` returns `PublishKeyPackage` and `Add`, and **neither could be executed through
the public API**: `key_package_attestation` and `welcome_attestation` derive a *pair* room from
`(author, recipient)`, while a self collective's group id is the owner's key id. So the KeyPackage
landed in `chat:pair:v1:<hash>`, the adder looked in the self room, and the creator held a row it
could not see — `Added(0)` forever, the room stuck at one member, **every step logging success**.
Measured on CIRISServer's `selffiles` ladder, where it is the one thing between `mine_on_b` (green)
and `opened_on_b`.

- **`key_package_attestation_in(author, &room, key_package, asserted_at)`** and
  **`welcome_attestation_in(author, &room, recipient_key_id, welcome, epoch, asserted_at)`**, where
  `room` is a **`ScopeRoom`** — not a bare id:

  ```rust
  let room = self_room::room(&owner_fed_id);          // or ScopeRoom::family(fid) / ::community(id)
  let kp = chat::key_package_attestation_in(&node_signer, &room, &kp_bytes, Utc::now()).await?;
  let w  = chat::welcome_attestation_in(&node_signer, &room, joiner, &welcome, epoch, Utc::now()).await?;
  ```

  The kind has to survive into the row, because each one names its room under a different envelope
  member: a family row must carry `family_key_id`, which is what persist's widen door and write gate
  read. A bare string would have been written as `community_key_id` for every room — two spellings of
  one fact, which is what `ScopeRoom` exists to end.

  `welcome_attestation_in` takes **both** the room and the joiner. One parameter answered "which room"
  and "for whom" only because a pair room IS its two members; a room with three cannot express it that
  way, and the creator places one Welcome per joiner into the same room. The recipient rides the
  signed envelope.
- **`welcome_for(dir, from, room, recipient)`** — picks the Welcome addressed to you.
  `welcome_from` returns the *last* one in the room, which is right for a pair and wrong for a
  collective. A pair-era Welcome carries no recipient member and is matched only when the room IS
  that pair, so legacy handshakes keep working and a wider room never hands a joiner someone else's.

The pair-deriving producers stay, as wrappers, so every current caller compiles.

## Review fixes (PR #657)

- **A short page is a value, not a log line** (two rounds of review, and the second was the one that
  mattered). The first fix replaced a fixed 64-page ceiling — which silently returned the newest
  16,384 rows for any larger limit — with a budget derived from `limit` plus fixed slack, and a WARN
  when it was spent. That is still wrong, because **a caller cannot branch on a WARN**: `belongs_to`
  drops rows the gate admitted that are not this room's, so a caller admitted to more than one self
  room can spend the budget on another room's newer rows and get a short `Ok` back with no way to
  tell it from a small drive.

  **And the resume cursor must be the last row CONSUMED.** Taking `limit` matches out of a larger
  backing page and then resuming from the end of that page skips every unreturned match in it —
  silently, and permanently, because pagination never goes back. The query therefore asks for exactly
  what is still wanted, so the whole page is always consumed and persist's `next_cursor` means what it
  says. Edge will not mint a cursor of its own to work around it: a cursor edge builds is a second
  spelling of persist's ordering, and it would page wrongly the day that ordering changed. Witness —
  `a_resumed_drive_listing_never_steps_over_a_file` pages a three-file drive one file at a time;
  against the pre-fix shape it returns **1 of 3**.

  `in_room` now returns **`DrivePage { files, resume }`**. `resume` is the contract: **`None` means
  the room is exhausted**, anything else means there is more — whether the walk stopped at `limit` or
  at its budget. A caller wanting everything loops until it is `None`; one wanting a screenful ignores
  it; neither can mistake a short page for a small drive. `after` takes the cursor back, so the drive
  paginates. The page budget stays as a bound on work per call, and is no longer load-bearing for
  correctness.

Witness: `a_self_rows_pull_asks_the_authors_nodes_and_never_the_claim_index` reads the drive back
through the gated door, gets nothing for a stranger's room, and is refused by name for a community
room; `a_handshake_row_is_placed_in_the_room_it_names_not_a_derived_pair` pins #656. Pins: persist
**v46.4.0**, verify v16.1.0, leviculum v0.26.0+ciris.1.

# v29.5.0 — the self room's rule, one name for every room, and one door for a file at any cohort

**2026-09-22** (PR #655, CIRISEdge#646 §6.3 + §9). MINOR: three new modules, no pin move
(persist v46.3.1, verify v16.1.0), ABI constants unmoved, no behaviour change to any existing path.

## `scope_room::ScopeRoom` — the names, once

Three facts have to agree for a cohort's bytes to move: the scope the content names, the group id
the content names, and the group id the lifecycle installs under. The last two are not the same
string (a community's addresses live under `cohort:`), and when the router spelled one and the
installer the other, every community holder read as not-in-group and every arrival as a group
mismatch — silently, both sides (CIRISEdge#616/#619). That is a naming disagreement, so the fix is a
single name: `ScopeRoom::{Community, SelfCollective, Family}` answers `scope()`,
`content_group_id()`, `table_group_id()`, `cohort_target_field()`, `row_scope_token()` and
`widen_to()`, and `blob_swarm::scope` and `cohort_addressing` now delegate to it. **The table's key
is the pair `(CohortScope, group_id)`**, so the scope already discriminates and only communities
carry a prefix — settled here rather than left to each caller.

## `self_room` — the rule nobody could write twice

A community room is created by a person inviting another. A self room must appear the moment an
identity has a second device, with **no human act** — and if two devices each create one they derive
different secrets and address each other at destinations nobody registered: correct by every local
check, dark on the wire, the CIRISEdge#646 shape.

- `roster(identity, lens)` — the directory's answer (`nodes_owned_by`, the same walk the send set's
  node half uses). The MLS tree is what this node has converged to; the difference is the work.
- `decide(own, roster, held, rival) -> SelfRoomAction` — **pure and total**: `Create` (the
  canonical-first node, lowest key id), `PublishKeyPackage`, `Add`/`Remove` (the tree is driven
  toward the directory in both directions), `Abandon{in_favour_of}`, `Idle`, `SoleDevice`,
  `NotInRoster`. The host performs the IO the decision names — the same split `ScopeLifecycle`'s
  verbs use, and what keeps two hosts from disagreeing about who creates.
- **Concurrent creation is settled, not prevented.** In an unconverged directory two rooms appear;
  preventing that needs a coordination round the substrate has no way to run. Settling it needs only
  a total order, and `CommitClaim` already is one (earliest instant, ties on the lowest committer key
  id — the CIRISEdge#604 rule one level up). Both nodes abandon the same room from either arrival
  order, and a losing room is abandoned *before* it spends an epoch adding anyone.
- `snapshot(group, identity)` — the lifecycle's install, keyed by the room. No person-to-node walk
  and so no `unresolved` set: a self room's tree already holds nodes.
- The bootstrap needs no room: KeyPackage, Welcome and Commit are ordinary `self`-placed rows, which
  since v29.3.0 reach the owner's own nodes with no grant between them. Only the bytes need the room.

## `files` — one door, any cohort

A file is a row that cites bytes, and every piece already existed — but the composition differs per
cohort in ways that are silent when wrong: a `self` row carries no cohort target while a `family` row
must carry `family_key_id`; persist's group slot takes the community at `community` and the **owner**
at `self`; a local-tier authored row replicates nowhere until it crosses. Get one wrong and you have
a file that is correct on the writer's node and unreachable everywhere else.

```rust
files::publish(&*dir, &store, signers, &FileWrite {
    room: &self_room::room(&owner),        // or ScopeRoom::community(room_id)
    bytes, media_type, filename, asserted_at,
}).await?;                                  // seals, authors (citing), crosses
```

Read side: `files::in_room(dir, room, limit)` is the drive listing (CIRISServer#615 §3) and
`FileRow::open(store, viewer)` returns the bytes or an `UnopenedReason` — with **`NotFetched` as a
first-class state**, which is what a drive shows as "on another device". Commons stays its own verb
(`attestation_bind::publish`): this door takes a room, so it cannot be the thing that accidentally
publishes a family photo.

**The R4 witness now uses the door end to end** — `a_self_rows_pull_asks_the_authors_nodes_and_never_the_claim_index`
publishes through `files::publish` and pulls the **crossed** row, instead of the hand-rolled
60-line producer it carried in v29.4.0. That the test could not have been written without hand-rolling
one is what said the DX was missing.

## Local vs crossed — written down (FSD §6.9)

Two columns both say "self" and they answer different questions: `cohort_scope` says *who may hold
it*, `tier` says *whether it is in the stream at all*. Persist's **E5 invariant** settles it
structurally — `list_attestations_since` is `… AND tier = 'federation'`, so a local-tier row never
appears in any federation stream — which means **a `self` row replicates iff it has crossed.** Every
content producer authors at `(self, local)` and crosses; that is not a self-only rule (a community
message authors at `(self, local)` too), the self room's only difference being that its crossing
target is the owner's own devices. Consequences now stated rather than assumed: skipping the crossing
is a lost file, not a local one; the drive lists crossed files only; and every device re-advertises
the collective's rows, so B re-offers A's self rows to C rather than star-routing through the author.
`PublishedFile::crossed` reports a crossing that PARKED awaiting an actor signature — authored,
reaching nobody, recoverable — with a WARN, because `Ok` alone would read as shipped. Files over the
1 MiB inline bound are refused by name (`FileError::TooLargeForInline`) naming the door they wait on.

## The two persist asks, in context (FSD §6.7, §6.8)

Written into the design rather than carried in conversation: **§6.7** the sealed chunk DAG for
content above CC 2.6.1.3's 1 MiB envelope bound (CIRISPersist#821 Q1/Q2 → CIRISEdge#633) — until it
lands the file door works at every cohort and only up to 1 MiB; **§6.8** a `cohort_scope` + dimension
axis on `AttestationFilter` (CIRISEdge#352) so the drive read is a bounded query rather than a walk
whose cost scales with everything else the node holds. §10 now separates what persist has **done**
(the send set, the re-grant, `speaks_for`, the `family_key_id` carrier, the read-side self gate —
none of which blocks self replication) from those two.

## Review fixes (PR #654, six findings — all real)

- **Revocation is never blocked by a bootstrap wait.** `decide` returns `Remove` before `Add`: an add
  waits on the newcomer's KeyPackage row (another node, asynchronously) while a removal needs only
  this node, so the old order let a late KeyPackage hold a **revoked device inside the tree**,
  deriving every epoch that followed.
- **`publish` refuses a seal readable by nobody.** An encrypted tier that resolves no grantable
  occurrence produced a row that crossed and bytes that replicated and a permanent `NotGranted` for
  everyone including the author — reported as success. Now `FileError::ReadableByNobody`, checked
  before the row is authored; a PARTIAL loss is not refused (one member without content-KEM keys must
  not block the rest) but is surfaced in `PublishedFile::excluded` and a WARN. The door's errors are
  typed throughout (`FileError::{Seal, ReadableByNobody, Author, Cross, Row}`).
- **The drive read pages to its limit.** `list_attestations_since` limits the GLOBAL plane before the
  room filter runs, so on a busy node a drive showed too few files — or none — and files past the
  first page were invisible *forever*, since every call restarted at the beginning. `in_room` now
  walks the `(admitted_at, attestation_id)` cursor until `limit` matches or the plane is exhausted
  (bounded at 64 pages).
- **A self listing matches its identity.** `self` rows carry no cohort target, so the filter accepted
  every self-scoped file — on any node holding more than one identity's rows (any server) that is one
  person's file metadata in another's drive. Now matched on the pointer's group slot, which persist
  fills with the owner at that tier (pinned by the e2e), and an unattributable row is skipped.
- **The stall kind decides the retry.** `LadderStall::is_self_resolving()` — each arm answering its
  own doc's promise — so a terminal stall no longer consumes the bounded retry ledger while reporting
  "still waiting", and `DirectoryUnreadable` surfaces as `StoreFailed` (a broken local directory is
  this node's fault, not the row's) instead of a holder-rung refusal.
- **A self row that outruns its author's directory records is retried.** Its group id comes from the
  author's identity, so "no group id" while the author is still converging is a wait, not a refusal —
  the terminal `NoMeaning` left the blob unfetched forever after convergence, since nothing re-applies
  the row. New `PullOutcome::AuthorUnresolved { attempts, retrying }`, distinct from both
  `NoMeaning(GroupWithoutId)` (a row that names no group at all) and `NoOtherNode` (the rung below).

Tests: `scope_room` (4), `self_room` (7, the creator rule's contest, convergence and revocation
ordering), `files` (4), `contact::a_stall_says_whether_waiting_repairs_it`,
17/17 blob e2e legs, `chat_message_federates` 29/29, clippy `-D warnings` on CI's three feature sets.

Ladder pair: **edge v29.5.0 + persist v46.3.1** (verify v16.1.0, leviculum v0.26.0+ciris.1).

## Also in this cut — R4 and R5, the source rule and the projector (§6.2)

Developed as v29.4.0 and folded in here rather than tagged separately, so no release note describes a
version nobody can consume.

Before this cut a self/family row that reached the owner's second device stopped at the first rung
it met: `BlobMeaning::project` refused it `GroupWithoutId` (it looked for a community id), and had
it projected, `pull_one_inner` would have asked `list_holders` — which holds nothing for these
tiers by construction (CC 5.2, persist I52) — and read `NoHolders`, the wrong rung.

- **R5 — the group-id rule.** `BlobMeaning::project` reads the group, in order, from the pointer's
  group slot (persist's own convention: the **owner's** key id at `self`, the **family's** at
  `family`), then the envelope's cohort target through persist's `envelope_cohort_target` (four
  aliases; `family_key_id` canonical, CIRISPersist#887; a disagreement is the new
  `MeaningRefusal::GroupIdAmbiguous`), then for a `self` row the author's identity the puller
  resolved (`project_with(row, sha, Some(identity))`). No new signed field.
- **Two facets.** `BlobMeaning::key_plane()` — the pointer's group — beside `scope()`, the row's
  placement (persist#878 applied to edge's gates). Holder source, the scope-address route and the
  store gate's **trust** axis follow the key plane; audience, adopt disposition and announce follow
  the placement. The one shape where they differ: the owner's own copy of a room message, placed
  `self`, sealed under the room's DEK — a room member may hand it over, and it is reached on the
  room's address, not a `self` table entry nobody installs.
- **R4 — the source rule.** For an `InvisibleEncrypted` key plane the puller resolves the row's
  author to the person and their nodes (`contact::resolve`, CC 4.4.3.2.4.1(b)) and asks those;
  `list_holders` is never consulted. None resolved, or the directory not converged on the author, is
  `PullOutcome::NoOtherNode { retrying }` — a device coming online is a retry. Counter
  `blob_pull_sources{scope:source}` (`self:author_nodes` … `federation:claim_index`) in the metrics
  snapshot and the PyO3 dict.
- `store_gate::announce_is_possible` now asks persist's `suppresses_holds_bytes` (#646 ask 1).
- #443: `multiplicity.rs` doc block reads CC-governed (ratified, CC 1.0-rc4 part 6) — no value change.

**Witness:** `blob_federation_e2e::a_self_rows_pull_asks_the_authors_nodes_and_never_the_claim_index`
— alice's phone (a second device: own node key, alice's owner binding, alice's occurrence) pulls a
file alice's first node sealed at the invisible tier: no holder claim exists anywhere, the source is
the author's nodes, `OwnNode` clears the trust axis, and the pull reaches the router, which on a
legacy node refuses by name. Plus `meaning::facets_646` (three), `store_gate::trust_is_asked_of_the_key_plane_and_announce_of_the_placement`,
`pull::pull_source_tags_are_a_closed_set`. The e2e harness gains `device_of(owner, device)`.

**What `mine_on_b` reads now:** on a legacy node `FetchFailed("NO scope address table")`; on a
scope-native node `blob_group_not_installed { scope: self }` — R5, until the self room (§6.3) lands.
Never `NoHolders`, never `GroupWithoutId`.

# v29.3.1 — repin CIRISPersist v46.3.1: a claimed node reads its own config again

**2026-09-22** (PR #653, CIRISEdge#652 / CIRISPersist#888 / CIRISServer#624). PATCH: a pin move only —
no edge source changes, ABI constants unmoved, verify stays v16.1.0, wheel floor `>=46,<47`.

persist v46.3.1 (CIRISPersist#889) fixes the read-side `self` gate: since #873 a **claimed** node
could not read its own `self`-scoped rows (`config:*`) because the gate compared the caller's
*resolved* identity to the row's *raw* target. On the server that was `GET /v1/config → {}` on a
claimed node and a 500 on the second announce (CIRISServer#624, blocking CIRISAgent#1184). The
server's persist pin is capped by edge's exact `tag =`, so the fix reaches it only through this tag.

Persist's crate-level `admits` gained a `dimension` parameter; edge does not call it (edge's own
`swarm::scope` gate of the same name is unrelated), so the bump is source-compatible — verified by
`cargo check --all-targets` and CI's three clippy combos against v46.3.1.

Ladder pair: **edge v29.3.1 + persist v46.3.1** (verify v16.1.0, leviculum v0.26.0+ciris.1).

# v29.3.0 — adopt CIRISPersist v46.3.0: a self row reaches the owner's second device (R2), and the send set learns its reach

**2026-09-22** (PR #650, CIRISPersist#884 / CIRISEdge#646). MINOR: persist v46.3.0 is additive; the
wheel floor stays `>=46,<47` (all four ABI constants unmoved). Carries **CIRISVerify v16.1.0**
(v16.0.0 removed the orphan `hw_token::get_token_signer` stub, which edge never called; v16.1.0
adds `create_federation_identity_in`) — edge's three verify pins move in lockstep, one copy each of
verify/keyring/crypto.

**Rung R2 of `FSD/CONTENT_TRANSFER.md` §5.3 — the rung under every other rung.** A `self` row
authored on one of the owner's nodes never reached the owner's other node: the send set was the
consent projection alone, and an owner's consent to their own node is a CC 3.2 category error, so
no grant ever named it. Persist v46.3.0 ships `send_set_for(k, cohort_scope)` — the consent set ∪
the **nodes** hosting every occurrence of `k`'s principals (self), ∪ the nodes of every active
family member (family) — resolved by persist from the occurrence plane to nodes, never occurrence
keys (CC 4.4.3.2.4.1(b)).

Edge consumes it in the one place recipients are minted:

- `ResolvedPeerSet` is widened by `send_set_for(local, self)` and `send_set_for(local, family)`
  (`widened_by_self_collective`), and every `ResolvedRecipient` now carries its **`Reach`** —
  `Consent` (every scope, as before), `SelfCollective` (the owner's own nodes: `self`/`family` rows),
  `Family` (family members' nodes: `family` rows only). `recipient()` stays the only minting door.
- The per-row audience gate (`audience_withholds`, advertise AND fetch twin) checks
  `reach.admits(audience)` before the principal/membership walk: a family member's node is never
  handed this node's `Global` rows, and a family node never sees a `self` row. Withheld as
  `RecipientNotInSendSet` with the axis named. On the fetch twin the recipient is now resolved
  before the audience gate so both twins see the same reach.
- `collective_routed_recipients` counter + DEBUG `attestation plane served by the SELF-COLLECTIVE`;
  the send-set resolution logs `consent / owner_routed / collective_routed / complete`.

Witnesses: `the_owners_second_node_is_a_recipient_with_no_grant_between_them` (the R2 row), the
reach matrix, the widening's labelling, and `a_collective_routed_recipient_is_refused_rows_outside_its_reach`.

**What persist v46.3.0 also fixed, which edge only needed to stop assuming:** the content-axis
`key_grant` set is signed by the sealing NODE while the adopted row names the PERSON, so every
second device retired the set as "not the author" — now `speaks_for(signer, author)` (shared
principal), and `is_audience`'s self arm compares principals. `minter_of_blob(sha)` exists for the
community source rule; the self/family source rule (§6.2) reads the author off the row and is the
next edge cut, with the self room (§6.3) behind it.

ABI constants unmoved (`DIRECTORY 5`, `SIGNER 1`, `OUTBOUND_QUEUE 1`, `ASYNC_EXECUTOR 1`). Pins:
persist **v46.3.0**, verify **v16.1.0**, leviculum v0.26.0+ciris.1. Wire unchanged (v3). Ladder
pair: **edge v29.3.0 + persist v46.3.0**.

# v29.2.0 — `ScopeLifecycle::refresh_members`: same epoch, more members, nothing unaddressed

**2026-09-22** (PR #649, CIRISEdge#648). MINOR: one additive verb on the lifecycle, one on the table.

A room's roster is installed from `snapshot_for_nodes`, which resolves persons to nodes through
the directory. A member whose occurrence announce has not reached this node yet lands in
`unresolved`; the resolved subset is installed and the room works for everyone who resolved. When
that announce arrives later, **MLS has not moved**: same epoch, one more member. Neither existing
verb covers that — `install` refuses a held group, `advance` needs a new epoch — and
`remove_group` + `install` drops every live address and this node's own registration to repair a
table that was merely incomplete. The late member stayed unaddressed for the life of the epoch,
with every log line reading healthy (the CIRISEdge#646 shape, again).

- **`ScopeAddressTable::refresh_current(scope, group, epoch, secret, members) -> MembershipRefresh`**:
  derives and admits the members the CURRENT slot lacks, drops the ones the roster no longer names
  (current epoch only — an older epoch keeps its roster until its seal), and leaves every member
  present on both sides byte-for-byte where it was. The secret is **checked, not trusted**: every
  held member is re-derived and compared, and a mismatch (`ExporterSecretMismatch`) refuses the
  whole call before anything moves. A non-current epoch is `EpochNotCurrent` — a refresh never
  rotates. Atomic under the write lock.
- **`ScopeLifecycle::refresh_members(scope, snapshot) -> TransitionOutcome`** (and the raw
  `members_refreshed`): refuses a snapshot that omits this node **before** the table moves (that is
  a `leave`, not a refresh), then calls `refresh_current`. **No sink call**: our own address at this
  epoch is the one already registered, and the table proved it byte-for-byte. `TransitionOutcome.derived`
  counts only the newly admitted members. INFO line `scope lifecycle REFRESHED …` with
  `added` / `removed` / `unchanged`.
- Composition for a host: on a roster re-resolution at an unchanged epoch, call `refresh_members`;
  on an epoch change, `advance` as before. The same verb is what the self room needs when an
  occurrence resolves late (`FSD/CONTENT_TRANSFER.md` §6.3).

Tests: `scope_addressing` (admit-and-keep, current-epoch-only drop, non-current refused, foreign
secret refused before mutation, shared install refusals) and `scope_lifecycle` (late node admitted
with registration untouched, roster omitting us refused before the table moves, superseded epoch
refused). Pins and wire unchanged. Ladder pair: **edge v29.2.0 + persist v46.1.0**.

# v29.1.0 — adopt CIRISPersist v46.1.0: the provenance reads the key plane from the pointer, and edge deletes its builder

**2026-09-21** (PR #645). MINOR: the wheel floor stays `>=46,<47`; no edge API moves.

v46.1.0 (CIRISPersist#878/#883) implements the rule the #878 discussion settled, with the guards a
caller could not write:

- a typed `BlobPointer` at the bytes **is** a reference, so a row that cites by pointer is accepted;
- the **POINTER is authoritative for the key plane** (tier, community, epoch) — the owner's own
  second node holds a `self` row pointing at community-DEK ciphertext, and reading the tier off the
  scope answered `InvisibleEncrypted` for it;
- the **ROW's placement stands** as the access grant. The pointer never widens a cohort: reading a
  wider audience off it would grant party-to the signer never signed for. A `community` row's
  pointer must name the cohort the row is **signed** for, a pointer persist cannot read is a
  refusal rather than absence, conflicting pointers at one sha are refused, and the floor check
  binds tier to placement.

**Edge deletes `sealed_provenance`.** The pull path calls
`BlobProvenance::from_attestation(row, &sha, pointer.epoch, None)`; persist now owns the one
spelling of a rule edge had implemented privately, and adds three checks edge could not. `minter`
stays `None` — the minter is the SEALING node, and a puller neither minted the epoch nor is told
who did, so persist derives it from the admitted `key_grant` set. The two tests that pinned the
axes now exercise persist's constructor.

This closes the arc that began with v29.0.0's two review P1s: edge's half (chat rows cite their
blob, CIRISEdge#646) shipped there; persist's half (the key plane comes from the pointer) is here.

ABI constants unmoved (`DIRECTORY 5`, `SIGNER 1`, `OUTBOUND_QUEUE 1`, `ASYNC_EXECUTOR 1`); one copy
each of verify/keyring/crypto. Pins: persist **v46.1.0**, verify v15.2.0, leviculum v0.26.0+ciris.1.
Wire unchanged (v3). Ladder pair: **edge v29.1.0 + persist v46.1.0**.

# v29.0.0 — adopt CIRISPersist v46.0.0: the epoch's minter is named, and the puller reads provenance off the row

**2026-09-21** (PR #644). MAJOR because persist is: the wheel floor moves to `ciris-persist>=46,<47`.

**v46.0.0 (#876 / #877).** The adopt door recorded the referencing row's AUTHOR as the epoch's
minter, while the seal path and the `key_grant` set key everything by the SEALING NODE. For a chat
row — authored by a person, sealed by their node — the two halves of `(community, minter, epoch)`
were written from different axes, so every cross-node community body read `NotGranted` with the
viewer and its wrap both correct. `BlobProvenance` gains `minter_key_id: Option<String>`: named by
the producer, else derived from the one admitted `key_grant` set that granted this node a wrap, and
never guessed when two minters are live. Admitting a set also REBINDS a row whose recorded minter
holds neither DEK state nor grants, so bytes already stored heal without a re-send.

**Edge takes the fix at the one call site that would have written the same defect.** The puller's
sealed-adopt path built its provenance inline with `author_key_id: row.attesting_key_id` and a
comment reasoning that the author's cascade minted the epoch — #876's premise exactly. It is now
one private builder, `blob_swarm::pull::sealed_provenance`, with **`minter_key_id: None`**: this
node did not mint the epoch and is never told who did, so persist derives the minter from the one
admitted `key_grant` set that granted it a wrap, and a row already stored against a wrong minter
heals on the next set. Two axes, two sources, named in the builder's docs: the ROW is authoritative
for authorship and placement, the POINTER for the key plane (community, epoch, **tier**). Two tests
pin both. (The three harness fixtures that hand-build a provenance now NAME the minter — the sealing
engine — the same distinction seen from the producer side.)

**Chat blobs are not special (CIRISEdge#646).** Every chat row now carries its blob's sha in
`evidence_refs` beside the typed `BlobPointer` — the pointer says how to OPEN the bytes (tier,
epoch, community, field), the citation is the RELATION every consumer reads: persist's
`attestations_binding_content` / `envelope_binds_content`, and edge's own revocation register,
whose module docs had already named this residual and its closure ("producers carry the sha in
`evidence_refs`", as CIRISVerify#281 did for manifests). A pointer-only row was invisible to all of
them. `chat_row` cites structurally — any envelope member that deserializes as a `BlobPointer` — so
attachments and any future blob-bearing chat row are covered by construction, and a row with no
blob gains no empty array. Producer-side only; existing rows stay valid and the pointer is
unchanged.

`BlobProvenance::from_attestation` is **not** used yet, and that is a finding, not a preference:
it requires the sha in `evidence_refs` while every edge producer references its blob with a typed
`BlobPointer`, and it resolves the tier from the ROW's `cohort_scope` while a chat row sits at
`self` scope with its body sealed under the room's DEK. Using it refused every chat row after the
bytes were already downloaded, and where it did not, adopted community-DEK ciphertext as
`InvisibleEncrypted`. #646 closes the first half — edge's rows now cite — but the tier axis is
persist's: filed as **CIRISPersist#878**, and edge switches to the constructor when it resolves the
tier from the pointer. (Both P1s caught by Codex review on PR #644; both real.)

All four ABI constants unmoved (`DIRECTORY 5`, `SIGNER 1`, `OUTBOUND_QUEUE 1`, `ASYNC_EXECUTOR 1`);
one copy each of verify/keyring/crypto; JSON wire compatible (the break is the Rust struct literal).
Pins: persist **v46.0.0**, verify v15.2.0, leviculum v0.26.0+ciris.1. Wire unchanged (v3).
Ladder pair: **edge v29.0.0 + persist v46.0.0**.

# v28.0.0 — adopt CIRISPersist v45.0.1: an occurrence resolves to its principal; size on every holder claim

**2026-09-20** (PR #643). MAJOR because persist is: the wheel floor moves to `ciris-persist>=45,<46`.

**v45.0.1 (#873 / #875) — the last inch of `arrived`.** `lookup_identity_for_occurrence` was `LIMIT 1`
with no order, so a claimed node (its boot self-occurrence AND its owner's login anchor both correct)
resolved to *itself*, `would_hold` saw a node "not party" to a room its owner founded, and every
community blob a non-author pulled was refused at adopt (`StoreFailed(NotPartyTo)` in the puller).
Now `active_identities_for_occurrence` (plural, newest binding first), ordered lookups on all three
backends, `audience_memberships` unioning every principal. Edge has no code on this path — the refusal
surfaced from persist's adopt door, which is where it belongs; it should not surface at all now.

**v45.0.0 (#871 / #874) — the multimedia Source struct.** The `holds_bytes` claim carries `size`,
bound into the signed bytes (CC 5.3.2.5 / AV-89): both blob doors pass the length they store and
refuse a claim declaring another; **the ingest door refuses a claim without one** — a mixed fleet's
pre-v45 holder claims are refused by a v45 node, so cross the fleet together. `paths::MEDIA`,
`ENVELOPE_VOCABULARY_SHA256` re-pin (persist's; edge's CC 0.7 `WIRE_VOCABULARY_HASH` is a separate
pin and unmoved), V149 `blob_renditions`, `list_holders_sized`, `store_plaintext_local`, PyO3
mirrors. Edge's only touch: the two hand-built holder-row fixtures pass the length (edge mints no
holder claims of its own; persist's doors do).

All four ABI constants unmoved (`DIRECTORY 5`, `SIGNER 1`, `OUTBOUND_QUEUE 1`, `ASYNC_EXECUTOR 1`);
one copy each of verify/keyring/crypto. Pins: persist **v45.0.1**, verify v15.2.0, leviculum
v0.26.0+ciris.1. Wire unchanged (v3). Ladder pair: **edge v28.0.0 + persist v45.0.1**.

Follow-on worth taking: the puller can bound each fetch by the claim's `size` before hashing
(`list_holders_sized`), as CC 5.3.2.5 asks of every consumer.

# v27.0.0 — the half-wired states are unconstructible: `answers_scope` (serve) and `SealedContentWiring` (receive) (CIRISEdge#640, the third and fourth hooks)

**2026-09-20** (PR #642). The ladder on v26.2.0 got the holder routed and dialed, and the creator
dropped the fetch twice over: `BlobChunkFetch received but no BlobChunkSource wired` (an optional
builder hook left unset — DEBUG, counted nowhere), then, once wired, `blob_serve_scope_undeterminable`
(persist's source answers `chunk_scope = None` by design). Three of the four host gaps in this arc
were optional hooks with no observable but a dropped frame. Both sides of the seam now refuse the
half-wired state at build time instead of at the ladder.

**Serve side.** `BlobChunkSource::answers_scope() -> bool` (default `false`): a source that overrides
`chunk_scope` with a real projection declares it. `scope_native_chunk_source_gate` at build:
`scope_native_addressing` without a chunk source, or with one whose `answers_scope()` is false, is
refused with the hook and the override named. `PersistBlobChunkSource` stays `false` — a scope-native
host wraps it (`BlobMeaning::project` over a referencing row, the same projection the puller routes
with). `blob_serve_refusals` by branch (`blob_serve_scope_undeterminable`, …, `no_chunk_source_wired`)
beside `blob_route_refusals` in the snapshot and pyo3 dict; the unwired drop is WARN and counted.

**Receive side — breaking for Rust hosts.** `ReplicationRuntimeConfig::{engine, pull_sink,
revocations}` become one field, `sealed_content: Option<SealedContentWiring { engine, pull_sink:
Option, revocations: Option }>`. The server's rule, spelled as a type: the engine projects `key_grant`
wraps into grants for this node's occurrences; sealed bytes arrive only through the puller and their
withdrawals only through the revocation register, so `pull_sink ⇒ engine` and `revocations ⇒ engine`
— a puller or a register with no engine (the 0.5.207–0.5.213 shape: every member `NotGranted` with
the row present) is no longer constructible. The runtime's start line prints `sealed_content=…` as
edge's own truth about its doors. Migration: wrap the three in one struct at the one place you set
them; `None` only for a node that neither pulls nor opens sealed content.

`docs/CHAT_HARNESS_INTEGRATION.md` §0 carries both duties beside the three lifecycle verbs.
Pins unchanged: persist v44.8.1, verify v15.2.0, leviculum v0.26.0+ciris.1. Wire unchanged (v3).

# v26.2.0 — scope-native blob routing: the refusal is the branch; members are nodes (CIRISEdge#640)

**2026-09-20** (PR #641). The chat ladder on v26.1.1 / persist v44.8.1 reached the last rung
before `arrived=1`: the holder was found and refused `blob_holder_not_in_group` — because the
host had never driven the scope lifecycle (no `install` on the keyed room) and the router folded
"the group was never installed" into "not a member" (#433: a refusal reason is the branch, never
a disjunction).

- **`ScopeRouteRefusal`** splits: `GroupNotInstalled { scope_kind, group_id }` /
  `HolderNotInGroup { …, current, previous, next }` / `HolderSealedOut { …, sealed_epoch,
  current }`, decided by ONE diagnostic read, `ScopeAddressTable::member_status`
  (`GroupNotInstalled` / `Addressable{epoch, role}` / `NotAMember{live}` / `SealedOut{sealed_epoch,
  live}`; a seal now remembers whom it sealed out). A straggler addressable at a non-send epoch is
  **routed at that epoch** instead of refused. Tags: `blob_group_not_installed`,
  `blob_holder_not_in_group`, `blob_holder_sealed_out`; counted by branch in
  `blob_route_refusals` (snapshot + pyo3 dict); the pull-side WARN prints `installed_groups=[…]`
  beside a missing-install refusal.
- **Members are nodes.** `cohort_addressing::snapshot_for_nodes(&group, &lens)` walks a room's
  person roster to nodes through the contact ladder's one resolution and returns the snapshot the
  lifecycle takes plus `unresolved` (members whose nodes are not known yet). `snapshot` is
  documented as the raw MLS roster.
- **A read for diagnosis.** `ScopeAddressTable::groups()` / `ScopeLifecycle::groups()` /
  `BlobScopeRouter::installed_groups()`: every installed group with its live epochs, current
  member count and last sealed epoch. The lifecycle logs `INSTALLED` / `ADVANCED` with operands.
- `docs/CHAT_HARNESS_INTEGRATION.md` §0: arming scope-native addressing is not driving it — the
  three verbs the host owns, with the persons→nodes step.

Pins unchanged: persist v44.8.1, verify v15.2.0, leviculum v0.26.0+ciris.1. Wire unchanged (v3).

# v26.1.1 — adopt CIRISPersist v44.8.1: holder claims index with the row

**2026-09-19** (PR #639). persist v44.8.1 (#870/#872): `put_blob_with_scope` and
`adopt_sealed_blob_at` wrote the `holds_bytes` holder claim without the post-write
`signed_wire_index` hook, so the claim was advertised (the summary reads the row) but
unfetchable (the packer resolves through the index) until the holder's next restart — edge's
`#429 advertised-then-unfetchable` lines on the sender, `NoHolders` on every puller, chat bodies
`not_fetched` across nodes. Both doors now index the claim after commit on sqlite and postgres,
with a from-disk gate (I114) on every `INSERT INTO federation_attestations`. Edge changes nothing
but the pin: the `#429` packer warning and the puller's `NoHolders` back-off were the correct
reads of a row that was not there.

All four persist ABI constants unmoved (`DIRECTORY 5`, `SIGNER 1`, `OUTBOUND_QUEUE 1`,
`ASYNC_EXECUTOR 1`); wheel floor `>=44,<45` stands; one copy each of verify/keyring/crypto.
Pins: persist **v44.8.1**, verify v15.2.0, leviculum v0.26.0+ciris.1. Wire unchanged (v3).

# v26.1.0 — the keys are the keys: attribution on the transport identity, through the binding (CIRISEdge#636) — and production speed

**2026-09-19** (PR #637). CIRISServer#612's chat ladder on v26.0.0 read `bound=0`. The server's
rows made the defect exact: every node holds **two keypairs** — the **federation key**
(`federation_keys.pubkey_ed25519`, what the announce and the Key record carry) and the **RNS
transport identity** (`x25519 ‖ ed25519`, minted by the transport keystore, what the link
handshake proves) — bound only by the signed `SignedTransportDestination` row. #626's bootstrap
door compared `record.federation_pubkey == link.transport_ed25519`, and #627's Stage 1 compared
the same two objects for ownership. Never equal on any node (`94GA…` vs `Q1y2…`): a peer's own
record on its own attributed link was a `Mismatch` and dropped, every third-party record relayed
on an un-attributed link was dropped, those links never attributed, and every non-bootstrap frame
on them died — `bound=0` since v25.3.0. The premise had been read off a **test injector**.

**The model, named once** — `transport::identity_model`: `TransportIdentityPub` (the RNS keypair's
public halves, hash = `sha256(pub64)[:16]`), `key_id_binds_pubkey` (a federation key id's
fingerprint IS its pubkey's — `derive_key_id`), `TransportBinding` (*federation key ↔ transport
identity*, from a verified announce or an admitted TD row), and the pure `decide_bootstrap_door`.
**One resolver**, `reticulum::transport_binding_of(key_id)`: peers map (announce-verified) first,
then the stored TD row (persist-admitted). `ResolvedPeer.signing_key` is now `transport_ed25519` —
it was the transport half all along and read as the federation key more than once.

**The door, corrected.** Attributed link ⇒ `NotApplicable` (attribution *was* a binding match; no
belt). Un-attributed identified link ⇒ resolve the keys the Deliver names; a verified binding
holding THIS link's transport identity ⇒ `Attributed{key_id, source}`; else `Unbound` — delivered
un-attributed, admitted on its own signature, the binding it carries attributes the *next* frame.
**The door never drops** (`bootstrap_key_not_this_link` / `bootstrap_record_not_held` are gone);
nothing inside a Deliver is trusted before admission. Stage 1 ownership: `key_id_binds_pubkey ∧
self-signature`. Decisions counted in `bootstrap_door_outcomes` (`attributed`/`unbound`/
`not_applicable`) and logged with every operand (`link_transport_identity_hash`, `named_keys`,
`bindings_held`, `decision`).

**Production speed** (the timeline's findings 2–3, CIRISServer#612 §5):
- **Channel sends absorb pacing.** Every fragment on a link Channel now rides
  `LinkHandle::send` (leviculum's own pacing wait) under a 3 s/fragment, 15 s/frame bound, through
  ONE helper (`send_fragments_on_channel`) for reverse-path replies, the `CANN` announce and the
  `CBND` bundle. `try_send` read the Channel's `PacingDelay` as failure — the `fragments=1
  fragments_sent=0` signature behind ½–⅚ of rounds timing out.
- **Channel-first for small replies.** A reverse-path reply of ≤ 8 fragments goes straight on the
  Channel (reliable, sequenced, interleaving) instead of a one-per-link Resource transfer; bigger
  frames keep the Resource path with the Channel as busy fallback.
- **Kick and propagate.** `ReplicationHandle.kick(peer_key_id=None)` / `round_now_all()` fires
  rounds now after you publish; a round that admits rows kicks every other peer on that plane
  (`SchedulerCommand::Propagate`, 500 ms debounce per plane) so rows hop in round-trips, not
  cadences. A quiet mesh stays quiet.
- **First transient back-off 60 s → 20 s** (`refusal_backoff::TRANSIENT_BASE`): an ordering refusal
  re-asks right after the missing row lands. (The +601 s in the timeline was mostly rounds not
  completing — finding 2 — with the 60 s base as the floor.)

Pins unchanged: persist v44.8.0, verify v15.2.0, leviculum v0.26.0+ciris.1. Wire unchanged (v3).
FSD: `CIRIS_EDGE_TRANSPORT.md` §5.4.0 (the key objects), §5.4/§5.4.1/§5.5 corrected.

# v26.0.0 — one round, one id, one direction: the replication registry un-fused (CIRISEdge#634)

**2026-09-19** (PR #635). CIRISServer#607's fourth layer, found by the chat ladder's in-process
probe (CIRISServer#612 / CIRISEdge#634): the registry keyed coordinators by `(peer, kind)` with
no role, so a peer's round-open was delivered into OUR initiator's channel — drained only while
the scheduler was driving a round — and no responder was ever built. The joiner's KeyPackage
never reached the creator; the `BackPressure` log blamed "a responder reply". Every mutual peer
pair had this; v25.2.0 passed only because slower attribution landed the frame mid-round.

**Wire — CRPL v3 (`0x03`).** `MAG ‖ 0x03 ‖ FLAGS ‖ ROUND(8, BE)`: bit 0 says whether the
sender is the round's initiator or its responder; `ROUND` is minted by the initiator and echoed
by the responder. v1/v2 frames are still decoded and served as LEGACY. Sequence numbers and
retransmission are NOT new here — every frame already rides leviculum's Channel; v3 adds the two
facts no leviculum primitive gives an above-MDU multi-frame exchange over pooled links.
`FSD/REPLICATION_ROUND_CORRELATION.md` is the spec; `FSD/CIRIS_EDGE_TRANSPORT.md` §5.4.2 is the
round layer under the link-state table, every row with its proving test.

**Registry — two tables.** `responders[(peer, kind)]` and `initiators[(peer, kind)]`. A reply
(`FROM_RESPONDER = 1`) goes only to the initiator's live round inbox or is dropped VISIBLY
(`RouteOutcome::ReplyDropped { reason }`: `no_initiator` / `no_round_in_flight` /
`round_mismatch`); an initiator-marked or legacy frame goes only to the responder, built on first
contact. `RoutedToResponder` / `RoutedToInitiator` replace `Routed`. Three counters:
`replication_routed_to_responder_total`, `replication_routed_to_initiator_total`,
`replication_reply_dropped_total`; `BackPressure` names the ROLE whose inbox is full.

**Coordinator.** An initiator has no standing inbox: a round inbox that lives from `begin_round`
to `end_round` / `abandon_round` (timeout ⇒ inbox dropped + session reset — nothing parks for the
next round), plus an on-demand inbox for `Pull` replies. A responder rebinds on a new round id
(or a legacy `Summary`) and resets — it never inherits a stuck round. An initiator round completes
only on `Deliver_R ∧ Diff_R`, in either order (frames of one round may ride different links).

**Floor.** `0x03` is refused by pre-v26 receivers, so a v26 node *initiates* only to v26 peers
(the round times out, counted) while it *answers* every pre-v26 initiator as before. No data is
isolated — a pre-v26 node keeps pulling on its own rounds; the floor is on who opens. The server
release carries edge on every node it runs.

Verified: the runtime-level reproduction (`mutual_initiators_both_complete_rounds_634`) fails on
v25.4.0 with `alice={TimedOut: 1}` and passes here. Pins unchanged: persist v44.8.0, verify
v15.2.0, leviculum v0.26.0+ciris.1.

# v25.2.0 — adopt CIRISPersist v44.7.0 — the same-key rebind; attribution never resolves to self

**2026-09-18** (`b520bcb`, PRs #622 + #623). persist v44.7.0 (#864): a holder heals its own
pre-#659 key record in place; edge routes `ReplicatedKeyOutcome::Rebound` → `Admitted`,
`RebindChangesRecord` → Terminal, `NotSelfSigned`/`RecordAbsent` → Transient. persist's memory
backend now runs the real key plan, so four bridge tests moved onto a production-minted fixture
(`minted_key_record`). #621/#623: `LinkAttribution::ResolvedToSelf` — inbound attribution never
resolves to the local key; `RouteOutcome::RefusedSelf` — no responder is ever built for self
(defence-in-depth to CIRISServer#607). Neither persist ABI hash moved; verify stays v15.2.0.

# v25.1.0 — commits converge across the mesh; the room's group feeds the scope router

**2026-09-17** (`b3f7d0e`, release PR #620 over #618 + #619). **#604 closed**: chat commits had
never crossed the mesh (only KeyPackage/Welcome rode the plane) — now `chat:commit:v1` rows carry
them and concurrent commits converge by CC 3 (earliest `claimed_at`, lowest key id; the loser
re-proposes; no coordinator). **#616 closed**: one key definition for a room's address-table entry
(a silent mismatch — `cohort:{id}` vs the bare `community_key_id` — had every community lookup
missing on send and serve); the router reads the lifecycle's live table and rebinds on epoch
change (CC 5.4.3); two swarm scheduler defects fixed (error strikes; endgame self-race). MINOR.

# v25.0.0 — pull on attestation, N-member rooms, evict-on-withdraws, chat's seal leaves MLS

**2026-09-17** (`60771b1`, release PR #617 over #613/#614/#612/#615). **BREAKING**:
`chat::Body::Unopened { reason: String }` → typed `UnopenedReason`; `BlobPointer` gains `epoch`;
`chat::RoomKey` deleted (content is sealed by persist's community DEK; the per-room MLS group
STAYS as the CC 5.4 addressing root — the hard cut was narrowed after checking CC 5.4.1/5.4.3/5.4.6).
#601: an admitted referencing row becomes a bounded, gated fetch (`BlobPuller`); commons pulls
end-to-end, community pulls stop at #499's router until v25.1.0. #606: a `withdraws` reaches bytes
on edge's side — the register re-derives `check_withdraws_admission` against the local target at
act time, serve says `Withdrawn`, the converger reads consent. #608: send-by-room, roster
constructor, widen/revoke producers (invite/revoke gated on CIRISPersist#860). Rider note:
CIRISServer#602.

# v24.3.0 — adopt CIRISPersist v44.5.0 + v44.6.0

**2026-09-17** (`ea34fa3`, PR #611). `publish_self_occurrence` takes `valid_until`, so the heal for a
plane-absent legacy row carries the operator's expiry through (persist#855). The bridge send set is
`consent_peers_by_principals(local)` — consent is authored by the human, for THIS machine
(persist#857 / #609). `edge_node` stewards its agent via `self_at_login` instead of owner-binding
it (CC 3.2). `CONSENT_GRAMMAR_HASH` re-pinned (`for_key_id`); verify → v15.2.0 in lockstep.

# v24.2.0 — adopt CIRISPersist v44.4.0 — the occurrence is PUBLISHED

**2026-09-16** (`647271e`, PR #607). Closes persist#851: `provision_engine_occurrence` publishes the
node's occurrence through the gated door (`Engine::publish_self_occurrence`) so a far peer can fold
it into `key_grant` admission; the e2e `federate()` reads it off the signed plane, no hand-copy.
Fixed a latent double derivation: `LocalSigner::from_hardware_parts`'s `key_id` is the keystore
ALIAS (`derive_key_id`'s input), edge passed its derived id. The owner binding is a precondition of
publishing; `edge_node` binds the engine key. Carries the never-tagged v24.1.0 (`d684227`, PR #605,
persist v44.3.0: `EnvelopeKind::KeyGrant`, `key_grant:*` rows on the Attestation cursor).

# v24.0.0 — the secure blob surface, end to end

**2026-09-11** (`f4f72f0`, PR #598; #596 + #595 + #597). Chat is blob-native: every body is sealed
under the room's community DEK and referenced by a `BlobPointer` on the row. **`BlobMeaning`**: no
blob without a signed referencing attestation; `holds_bytes` is possession and is refused as
meaning by name (#597). The store gate on three axes (provenance → audience → consent), armed via
`PersistBlobStorePolicy` (#581/#595). Revocation revokes delivery. BREAKING for riders
(CIRISServer#590).

# v23.1.1 — adopt CIRISPersist v44.1.1 — edge was pinned to a BRICKING release

**2026-09-11** (`c9a6e72`). Persist v44.1.0 could brick a directory; v44.1.1 is the fix. Carries the
never-tagged v23.1.0 (`173de32`, persist v44.1.0 — stream ownership and position-bound chunks).

# v23.0.0 — adopt CIRISPersist v44.0.0 + CIRISVerify v15.1.0 — the secure blob surface

**2026-09-10** (`681d599`, PR #593). MAJOR upstream: community-scope video writable (each chunk its
own CRBLOB envelope under the DAG's DEK, content-addressed by ciphertext sha). Verify → v15.1.0 in
lockstep; all four FFI ABI constants unchanged; wheel floor `>=44,<45`. The v44 manifest-size break
does not reach edge (checked: `total_size == Σ ChunkRef::size` holds by construction).

# v22.0.0 — adopt CIRISPersist v43.0.0; the first blob's serve half

**2026-09-10** (`5d24cbe`, PR #588). Persist v43: encrypted blobs at rest behind a `StorageFloor`;
edge exposure nil (no blob writes yet). #587 serve half: `BlobChunkSource` had zero implementations
and three seam faults (ungated `get_blob_range`, a `block_on` that panics in-runtime, no requester);
now `Engine::serve_blob_to_peer` via `serve_result_to_chunk`, async, with the verified envelope's
`signing_key_id`. Writer half blocked on CIRISServer#25 step 1 (blessed CI keys). Floor `>=43,<44`.

# v21.1.0 — adopt CIRISPersist v42.1.0

**2026-09-08** — Currency, and a read-path speedup edge actually uses. A
MINOR: same major, all four ABI constants unchanged, verify stays v15.0.0, the
`>=42,<43` floor holds.

**CIRISPersist#818 — a dimension-prefix filter compares bytes.** SQLite's
`LIKE` is case-insensitive for ASCII, so `list_scores` / `list_attestations`
returned different row sets depending on the backend underneath, and sqlite
was the wrong one under CC 3.1.7 R3 (a dimension is a case-sensitive byte
string, enforced at the write door since v42.0.0). Edge emits only lowercase
dimensions, so no edge read returned a wrong row — but the predicate is now
correct on every backend, which is the property edge relies on.

**CIRISPersist#817 — dimension reads were O(rows the node authored).** Both
dimension axes compiled to a per-row `json_extract`, so a read for one
dimension parsed every row its attester ever wrote. V137 indexes the generated
`dimension` column that V106 added and nothing used; no table rebuild. **This
one reaches edge directly:** `messages_in_room` and the chat readers filter by
`chat:*` dimension, and now they are index-served instead of a corpus scan.
Pinned upstream by an `EXPLAIN` plan assertion, not a timing.

**CIRISEdge#579 — the cohabitation lane now carries the verify pin.** All six
cohab cells on the v21.0.0 tag run died at pip-install with
`ResolutionImpossible` — *"ciris-persist 42.0.0 depends on ciris-verify<16
and >=15.0.0; the user requested ciris-verify==14.2.0"* — before a single test
ran. Edge's `extract-substrate-pins` job deliberately omitted a verify
override, on reasoning that was true and still wrong: persist pins the right
`ciris-verify` transitively, but the conformance matrix carries its own
explicit `ciris-verify==14.2.0`, which the override never touched, and an
explicit pin beats a transitive range. The first persist firewall to cross a
verify major exposed it. The job now emits `ciris-verify>=15,<16` derived from
the `ciris-keyring` Cargo tag — persist's own firewall shape, a plain PyPI spec
(the Python project is not at the repo root), and no conflict with
ciris-server, whose wheel carries no `ciris-verify` dependency. The v21.0.0
release itself was unaffected: 15 assets, manifest and upload green.

Verified: the tag derefs to `00bc08e`; one copy each; clippy `-D warnings`
clean on pyo3-full `--all-targets`; lib + integration suites, cargo exits
captured.

# v21.0.0 — adopt CIRISPersist v42.0.0 + CIRISVerify v15.0.0

**2026-09-07** — A MAJOR, because it amends a held contract: CIRISServer is on
v20.3.0 (CIRISServer#545 closed), and this cut moves the wheel floor to
`ciris-persist>=42,<43` and re-pins the whole CIRISVerify graph to v15. A
consumer holding persist 41 or verify 14 in the same process cannot take it
without moving too.

## What persist v42.0.0 refuses that v41 admitted — and whether edge is exposed

persist numbered this MAJOR for two refusals of previously-valid input plus
the verify re-pin. Edge was checked against each; every dimension edge emits
and every roster edge authors was read, not assumed.

**CIRISPersist#811 — an agent member whose only incoming edge is a plain
(unmarked) conferral is no longer steward-bound; its community is refused at
the write gate.** Edge is **not exposed in production.** Edge's only authored
community is the pair chat room (`chat::pair_community`), which rosters the
two *owners* — users, as `founder` — never agents; and persist's rule exempts
node members outright ("a node cannot accept for itself, so any delegation
naming it is still custody"). Edge calls none of `is_steward_bound`,
`steward_bindings_of` or `live_delegation_granters`, so the predicate/fold
drift the changelog describes never ran in edge. The residual risk was test
fixtures rostering an agent under a plain `delegates_to`; the full suite ran
against v42 and **none reddened** — nothing needed fixing.

**CIRISPersist#814 part 3 — `config:admission` / `config:transport` rows above
`self` are refused.** Not exposed: edge names no `config:*` dimension anywhere.

**CIRISPersist#815 — dimensions are case-sensitive, per segment.** Not exposed:
every dimension edge emits is lowercase (`chat:message:v1`,
`chat:key_package:v1`, `chat:welcome:v1`, `capacity:relay_delivery:v1`,
`ownership:responsible_party:node:v1`). Confirmed by execution, not inspection:
`chat_message_federates` and `chat_two_person_community` drive real admission
of every `chat:` row against v42 and pass.

All four persist ABI constants are unchanged, so the floor moves for the
major alone.

## CIRISVerify v15.0.0 — the break is `#[non_exhaustive]`, and it's the one edge asked for

The v14.2.0 → v15.0.0 diff is *additive* in code — `FedCode::new(kind, key_id,
pubkey)` with `with_transport_hint` / `with_alias_hint` / `with_group_key_id` /
`with_owned_nodes` / `with_ml_dsa_65_pubkey_sha256`, `OwnedNode::new(key_id,
transport_pubkey)`, and `AdmittedHybridKey::admit(&code, pulled)`. The MAJOR
is that `FedCode` **and `OwnedNode`** are now `#[non_exhaustive]`, which
reddens every struct literal of either. Edge had thirteen `FedCode` literals
(`contact.rs` ×9, `role_matrix_gauntlet.rs` ×2, `tests/chat_harness_dx.rs`
×2) and one `OwnedNode`; all now use the constructors. Worth knowing for the
next such bump: `cargo check --lib` did not catch any of them — every literal
was in test code, and only `--all-targets` compiles that. Both changes are exactly what CIRISVerify#274
asked for after v14.2.0 broke twelve of those same literals in a *minor*.

`AdmittedHybridKey::admit` is now the **only** constructor of a hybrid
registration input, and it fails closed when the code carries no commitment —
so an unchecked input cannot exist to be passed anywhere. `CodeAdmission`'s
doc points hosts there instead of at the free function they merely had to
remember to call.

All three verify crates (`ciris-verify-core`, `ciris-keyring`, `ciris-crypto`)
move to v15.0.0 in lockstep, matching persist v42's own pin; `cargo tree -i`
shows one copy of each.

## Verification

The persist tag was verified from the remote to deref to the exact tree this
was built and tested against (`refs/tags/v42.0.0^{}` → `13aa634`) before the
pin flipped from rev to tag. clippy `-D warnings` clean on pyo3-full
`--all-targets`; **1461 lib + 1867 integration tests (67 binaries)**, every
cargo exit captured; `cargo tree -i` shows one copy each of persist 42.0.0 and
the verify trio 15.0.0.

## Nothing else moved

leviculum stays v0.25.0+ciris.1. No public edge API changed shape; the break
is entirely the floor and the linked substrate graph.

# v20.3.0 — adopt persist v41.2.0 + leviculum v0.25.0; the dial outlives its round (#568); the pyo3 envelope helper signs hybrid (#573); the rotation seal names its hazard (leviculum#52)

**2026-09-05** — Additive at every public surface. Two substrate adopts, one
transport fix, one FFI fix.

## Adopts

**CIRISPersist v41.0.0 → v41.2.0.** Two minors, both currency for edge. All
four ABI constants unchanged across both, verify stays v14.2.0, so the
`ciris-persist>=41,<42` wheel floor holds. v41.1.0 (#807) fixes
`list_widening_candidates` offering an announced node's owner-binding as a
widening candidate forever. v41.2.0 (#810) adds `rejected` to the mirrored
CIRISLens `TaskStatus` vocabulary with a SQLite V136 rebuild. **Edge drives
none of the affected APIs** — no `TaskStatus`, no lens tables, none of the
lens features enabled.

**leviculum v0.24.0+ciris.1 → v0.25.0+ciris.1.** Three things matter here:

- **leviculum#64 unbreaks our own wheels.** The upstream catch-up (+92) brought
  a BLE interface declaring `bluer`/`dbus` unconditionally; both pull
  `libdbus-sys`, which builds on neither macOS nor Windows. leviculum's own
  changelog names the consumer: *"CIRISEdge's darwin and win_amd64 wheels
  resolve this crate as a git dependency and would have failed at build
  time."* The deps are now target-gated.
- **leviculum#63 gives us the instrument for #568** (below).
- **leviculum#52** is addressed below.

## CIRISEdge#568 — a round no longer destroys the link it paid for

The first fix for #568 (v20.2.0) addressed the missing-signer race. Re-measured
on the two-node ladder, the number did not move: **181 s and 210 s**. The
owner's key was on the peer at 31 s, so the key was never the bottleneck. This
is a second, independent mechanism.

**What it is.** The scheduler abandons a round at `DEFAULT_ROUND_TIMEOUT`
(10 s). A peer with a known path is allowed `LINK_ESTABLISH_TIMEOUT` (30 s) to
establish. The dial ran **inline inside the round's future**, so a cold dial
could never finish inside the round that started it — that is arithmetic, not
load — and abandoning the round **dropped the half-established link**. Every
retry began cold; the peer converged only when it dialled us. The observed
shape matches exactly: first Attestation round to a fresh peer times out at
+10 s, next completed round lands ~150 s later — five 30 s cadence ticks.

This is the #532 establish:identify gap one layer up. #532 stopped N
coordinators discarding *each other's* links; nothing stopped a round
discarding *its own*.

**The fix.** The dial runs in a spawned task holding a cloneable `DialCtx`, so
abandoning a round abandons the **wait**, not the **link**. The task runs to
completion and publishes into `reusable_dialed_link` — `dial_and_identify`'s
existing "PUBLISH LAST" step — so the next round takes the fast reuse path
instead of dialling cold again.

`DialCtx` is a context struct rather than a `Weak<Self>` because
`ReticulumTransport::new` returns `Self`: a self-handle would need installing
at every construction site, and a site that forgot would silently lose the
detach. The dial-gate permit is acquired **inside** the task, since a permit
held by the caller would be released on cancellation while the dial it gates
still ran — leaving #532's single-flight property true only for callers that
survive.

**Measurement, not inference.** `ladder.owner_binding_converged` now records
leviculum#63's `retry_queued` / `retry_queue_cap` / `retry_dropped_total`
beside `elapsed_ms`. A slow convergence with a flat retry queue and one with
`dropped_total` climbing are different bugs that read identically as a
stopwatch value — leviculum reported that exact pattern from the live canonical
(*"the retry queue climbed past its warning threshold and began discarding
traffic while the log read as quiet"*). The next run distinguishes them.

**What is not claimed:** that the 181/210 s numbers are now fixed. The unit
tests pin the mechanism; only a mesh run measures the outcome. One run each was
not a regression call in either direction, and it is not a fix call either.

## leviculum#52 — the rotation seal docstring named the wrong hazard

Audited against leviculum's finding that `seal` retires the old IFAC key for
inbound, so sealing with no dwell after `activate` strands in-flight traffic
(~50% packet loss on a zero-dwell rotation upstream, `drops_ifac` incrementing
exactly once each time).

**Edge is exposed as the API surface, not as a driver.** It wraps and
re-exports the three phases (`ifac_install_next` / `ifac_activate_next` /
`ifac_seal_rotation`), and **nothing in edge sequences them** — no
`activate → seal` pair in `src/`, `tests/` or `src/bin/`. Edge cannot commit
the defect itself; it hands it to the operator. Two things it told that
operator were wrong.

**The docstring named the wrong hazard.** Both seal wrappers said "call after
the convergence window". That window is about *membership* — every member
holding the new key. Sealing also retires the old key for *inbound*, so it
rejects packets already on the wire under the old mask, sent by the members
that **did** re-key. An operator who followed the instruction correctly still
stranded traffic. Worse than no guidance, because it read as complete. Both
docstrings now name the drain hazard as distinct from membership, state that
install/activate are make-before-break and only seal breaks, and quote the
upstream evidence.

**Seal breaks inbound only, so the gauge points the other way.** leviculum
consults the alternate key on the inbound path alone (`verify_ifac`);
`apply_ifac` never reads it. A node's seal rejects old-masked traffic arriving
*from peers* — upstream's failing run showed `drops_ifac` at the relay,
rejecting a member's in-flight output. `retry_queued` counts *this* node's
**outbound** backlog, so reaching zero licenses this node's **peers** to seal,
not this node. The true precondition — every peer's `retry_queued` is zero —
is not observable from any one node. Under lockstep rotation (the only mode
edge supports, since nothing sequences the phases) each node polling its own
gauge to zero approximates it. The gauge is now on `PyEdge` and documented as
a **fleet proxy, never a measurement of what this node's own seal will
reject**. The retry queue is the long pole: packets are masked before
enqueueing, re-sent verbatim, count-capped (1024) with no time bound.

**A default — a conservative choice, not a derivation.**
`DEFAULT_IFAC_ROTATION_DWELL` = `RESOURCE_TRANSFER_TIMEOUT` (120 s), exported
as `default_ifac_rotation_dwell_ms()`. The drain window is bounded by peers'
retry-queue residency, which has no time bound, so there is no principled
number to derive; 120 s reuses edge's committed answer to how long traffic can
legitimately remain in flight. (An earlier draft justified it by transfer
duration and leviculum#62 — wrong: old-masked bytes stop being generated at
`activate`, and #62 is receiver-side reassembly.) 10 s was proposed; 10 s is
shorter than every in-flight window edge already asserts. It is the *safe*
default: ejecting a compromised member is a reason to go lower on purpose and
accept the drops.

**Two clocks, not to be harmonized.** `install → activate` waits on key
*distribution* — `DEFAULT_CONVERGENCE_WINDOW` (300 s); activating early only
degrades stragglers, since upstream keeps the old key accept-only.
`activate → seal` waits on packet *drain* — `DEFAULT_IFAC_ROTATION_DWELL`
(120 s), the only one whose failure is silent. The pre-fix prose collapsed both
into "the convergence window"; a later cleanup equalising the two constants
would reintroduce the hazard. Retry-queue residency, the drain's long pole, is
bounded by neither a clock nor any deterministic quantity: no TTL, head-of-line,
airtime-paced, and the 1024 cap bounds *depth* — a packet at the front of a
quiet link leaves only once 1024 arrive behind it.

**No `seal_after_drain` helper, deliberately.** It would have to invent a
policy for the queue never draining, and both answers belong to the operator:
block forever and the member being excluded stays admitted indefinitely; time
out and seal anyway and the hazard returns, buried in a function whose name
promises it cannot happen.

**No test, stated plainly.** Nothing in edge sequences the IFAC trio, so there
is zero coverage and nothing to regress from. `scope.rotation` and
`conformance.rotation_frame_loss` drive the MLS epoch advance and the
scope-address table, not IFAC. Per upstream the natural test is a ~50% flake; a
test worth having is a soak.

Upstream Reticulum's IFAC is static config with no rotation ceremony, so there
is no prior art and no ecosystem number to borrow — leviculum's 500 ms is a
loopback floor it disclaims as a deployment value.

## CIRISEdge#573 — the pyo3 envelope helper signs hybrid

`Edge.build_signed_inbound_envelope` hard-coded `None` for the PQC half, so
since **v19.0.0** — when every signature became the full hybrid — it could not
build a single envelope on the wheel that ships it. Its doc justified the
omission with two claims that were both false on this wheel.

Nothing here caught it because the Rust twin the doc names as its counterpart
(`tests/trust_short_circuit.rs::FedKey::local_signer`) *had* been moved to
hybrid. The two codepaths the doc calls identical had silently diverged, and
the only caller of the broken one is Python.

`pqc_seed_bytes` (optional, 32 bytes) now builds the PQC half. The seed is
**taken, not derived** from `seed_bytes`: a derivation convention has to be
known identically by whoever REGISTERS the ML-DSA pubkey and whoever SIGNS with
it, and when they disagree the only symptom is a verify refusal at the far end
with nothing pointing at the cause. `Edge.derive_ml_dsa_65_pubkey_base64` gives
the matching `federation_keys` pubkey from the same code that signs.

The argument stays optional so the classical-only refusal remains reachable and
loud. Surfaced by CIRISConformance#91; unblocks `test_230_intake_gate` and
`test_520_wire_vocabulary::test_tier1_and_opaque_variants_accepted`, whose
xfails are keyed on the exact refusal token rather than blanket markers.

---

# v20.2.1 — republish v20.2.0's artifacts past a stale registry guard

**2026-09-04** — No code change. v20.2.0 is byte-identical in behaviour; this
tag exists because **v20.2.0 shipped with no artifacts and no GitHub Release**.

## What happened

The v20.2.0 tag run's `Generate + sign build manifest` job failed its pre-flight:

```
##[error]No deployed stewards in registry response (AV-28 ephemeral-mode guard)
```

That skipped the tag-gated artifact upload, so no release was created at all.
Every other edge-side job on that tag was green — all five feature combos, the
network gauntlet, test-anchor, clippy + fmt, every mobile lane, all four wheels,
the XCFramework, bench, cargo-deny, pin-skew and the uniffi drift gate.

**The registry was healthy.** `/v1/steward-key` has moved to the CEG 0.2 accord
bundle and no longer returns `stewards` in any form:

```json
{"bundle": {"holders": [3], "authorizations": [2], "serve_nodes": [1],
            "consensus_protocol": "quorum:2/3", "family_key_id": "humanity-accord"},
 "bundle_fingerprint": "sha256:12d7fc…", "charter_root_key_id": "humanity-accord",
 "served_by": {"node_key_id": "75c29fcc…", "accepts_this_root": false}}
```

There is no `deployed` flag anywhere, so the guard's `data.get("stewards", [])`
produced `[]` and hard-refused a registry carrying a full 2-of-3 quorum. This is
the second time this response has moved out from under that guard; the first
move (v0.8.1 singleton → per-install list) is recorded in the step's own comment.
Both times the failure mode was a silent mis-parse presenting as a security
refusal.

The tag could not be rebuilt in place: a tag run uses the workflow file at the
tag's ref, so re-running v20.2.0 re-runs the same stale guard — and a published
tag is not moved. This tag carries the same code with a guard that reads the
current shape.

## The guard, rewritten (PR #571)

AV-28's intent is unchanged: refuse to sign a release manifest against a registry
with no real root. Under the bundle shape that means holders present **and the
bundle's own declared quorum actually met** — parsed from `consensus_protocol`
and checked, never assumed, because a bundle carrying one signature under
`quorum:2/3` is exactly the ephemeral state the guard exists to catch. An
unparseable protocol refuses rather than guessing a threshold. The v0.8.x shape
still works so a registry rollback cannot red the lane, and an unrecognised
*third* shape fails closed naming the keys it saw.

Verified against the live registry response plus seven fault injections: quorum
not met, no holders, no charter root, unparseable protocol, both old-shape arms,
and an unknown shape. Live passes and emits `A1,B1,C1`; every degraded case
refuses.

`served_by.accepts_this_root` is surfaced as a warning and deliberately does not
gate — `false` is normal for an unauthenticated read.

## Unrelated, still red

The six `cohabitation / conformance` cells fail on PyPI retention:
`ciris-server==0.5.176` has aged off the index. That is a CIRISConformance
matrix pin and reds every sibling repo's tag run, not just edge's.

Downstream is unaffected; Rust consumers pinning v20.2.0 lose nothing by staying
there.

---

# v20.2.0 — persist v41 write-origin doors, the #568 announce race, the fedcode v3 edge half

**2026-09-04** — Adopts CIRISPersist v41.0.0 and CIRISVerify v14.2.0. A MINOR:
v20.1.1 was never adopted downstream (CIRISServer was on v18.14.0), so no
consumer held the meaning anything here changes.

## persist v41 — origin-aware write budgets (CIRISEdge#569, CIRISPersist#804)

`put_attestation_with_origin` is the one required trait method, and edge
implements `FederationDirectory` nowhere, so no call site broke. All four ABI
constants are unchanged (`DIRECTORY_ABI_VERSION` stays 5) and
`ENVELOPE_VOCABULARY_SHA256` did not move — **the pyproject wheel floor still
moves to `>=41,<42`**, because a major always moves it: that line means "the
wheel co-resident in this process is the crate edge linked", independent of ABI.

Origin is a property of the **call**, not of the row: the AV-76 quota runs at
tier 0, ahead of any signature check, so `attesting_key_id` is only a claim
there. Metering the node's own emissions as a stranger's is what #804 measured
at 652 of 900 chat sends refused.

| site | door |
|---|---|
| `bridge::apply_attestation` | `put_attestation_synced` when attributed, unchanged otherwise |
| `realtime_av_alm/delivered.rs` | `put_attestation_authored` |
| `edge_node.rs` ×4 (owner binding, consent grant, both chat puts) | `put_attestation_authored` |

`source_peer` was reaching the #425 choke as a **trace field** and being dropped
before the door; it is now threaded through `dispatch_apply`. Edge vouches for
exactly what persist asks for and no more — *which identity its transport
authenticated* — and persist bounds the privilege itself via `shares_cohort_with`
against its own rosters, so routing a stranger through the privileged door cannot
widen their budget.

The chat/share path needed no change: persist's `assemble_and_put` and
`widen_audience` already take the authored door.

Doors are tested by the budget they **select**
(`peer_quota_observation().tracked_peers`), never by a refusal count — a refusal
count measures the burst window's refill.

## CIRISEdge#568 — the announce race

A node's announce bundle rides two planes with no ordering between them, so an
owner→node binding was routinely delivered a round before the owner key that
verifies it: **33 s one direction, 90 s (three rounds) the other**, the largest
single item in a 3 min 33 s claim-to-message timeline.

The recovery machinery already existed and was off by one line —
`should_note_missing_signer` gated on the Key plane's retention, and
`ServeTier::None`, what every ordinary claimed node runs at, is `Bodies`. It was
dead in precisely the common case and live only for conferred mesh servers.

Retention was never the predicate. `HashFirst` means "never arrives"; `Bodies`
means "arrives, at a latency nobody bounded". Both are the same fact about the
row — *it named a key this node does not hold* — so the predicate is now that
fact and the function is deleted rather than left returning a constant.

`ladder.owner_binding_converged` puts the number on the mesh artifact per
direction; the race was produced on every run and observed by nothing, because
every ladder leg read the peer's owner from the roster.

## fedcode v3 — the edge half (CIRISVerify#272)

`CodeAdmission` now carries `ml_dsa_65_pubkey_sha256` and is `#[non_exhaustive]`.
Without it the code's commitment died at edge's boundary and
`ContactResolution::ReadyFromCode` could not produce a conformant hybrid
registration. Review notes filed as CIRISVerify#274.

---

# v20.1.1 — republish v20.1.0's artifacts on a locked dependency graph

**2026-09-03** — No code change. v20.1.0 is byte-identical in behaviour; this
tag exists because **v20.1.0 shipped with no artifacts**.

## What happened

`tinyvec 1.13.0` published broken —

```
error: could not compile `tinyvec` (lib) due to 1 previous error
note: `vec` is imported here, but it is a module, not a macro
```

— and `Cargo.lock` was gitignored, so CI re-resolved ~700 crates on every run
and picked it up unreviewed. Every compiling job on `main` and on the v20.1.0
tag went red on a tree that had been green minutes earlier, including the
tag-gated artifact upload. So the v20.1.0 release carries no wheels, no
XCFramework, no Android/iOS bundles and no signed build manifests.

The tag could not simply be rebuilt: `v20.1.0` points at a tree that predates
the lockfile, so it would re-resolve and break again — and a published tag is
not moved.

## The fix

`Cargo.lock` is now committed, which **is** the pin (`tinyvec 1.12.0`) without
adding a phantom direct dependency on a crate no edge code imports. An
explicit upper bound would have been whack-a-mole across the whole transitive
graph, and unsatisfiable the day another dependency needs the newer version.

Edge ships binaries and a hybrid-signed build manifest, so a build whose
dependency graph nobody pinned was attesting to something that could not be
reproduced. Dependency updates are now a reviewable commit
(`cargo update -p <crate>` in its own PR), handled case by case.

**Downstream is unaffected**: cargo ignores a dependency's lockfile, so
CIRISServer and CIRISAgent resolve their own graphs exactly as before. Rust
consumers pinning the v20.1.0 tag lose nothing by staying there; adopt v20.1.1
only if you want the published artifacts.

Everything in v20.1.0 stands — chat attribution is the attester
(CIRISEdge#564), on persist v40.0.0.

# v20.1.0 — chat attribution is the attester, never a claim (CIRISEdge#564)

**2026-09-03** — SECURITY. Reported by CIRISServer against v20.0.0.

## The defect

`ChatMessage::from_row` preferred the envelope's `on_behalf_of_key_id` over
`attesting_key_id`:

```rust
let author_key_id = env.get(FIELD_ON_BEHALF_OF)...
    .map_or_else(|| a.attesting_key_id.clone(), str::to_owned);
```

That member sits inside the attester's **own signed envelope**, so the
signature proves only that *the attester wrote that string* — never that the
named key authored anything. Any member of a room could set it to another
key's id and have the message render as that person's words; CIRISServer's
repro shows a row emitted under `bob-v1` coming back with the reader's owner
as `author` and `mine: true`.

Two things made it worse. The precedence was backwards for the v19+ model —
the human attests, `on_behalf_of_key_id` is documented "read, never written",
so the branch never taken for edge's own rows was the only attacker-controlled
one. And it contradicted edge's own crypto: `open_body` binds the seal to
`attesting_key_id`, so a row could decrypt as the attester and display as the
claim.

## The fix

- **`ChatMessage::author_key_id` is the ATTESTER** — the key whose hybrid
  signature persist verified against its registered pubkeys. `from_row` never
  reads authorship out of an envelope member.
- **`ChatMessage::on_behalf_of_claim: Option<String>` (NEW)** carries the raw
  member, named as what it is: an unverified claim by the attester.
- **`messages_in_room` promotes a claim only when a live owner binding backs
  it** (`owner_of(attester) == claim`) — the legitimate pre-v39 shape, where a
  node speaks for its owner. A node can satisfy that for its own owner and for
  nobody else, so the promotion is unforgeable. Fail-closed: an unresolvable or
  ambiguous owner promotes nothing. One owner walk per distinct attester.

**A minor, not a major.** `author_key_id`'s meaning changes (it no longer
returns the claim) and `ChatMessage` gains a public field — but v20.0.0 was
never adopted downstream, so no consumer holds the old meaning. Consumers that
defended themselves by projecting `attesting_key_id` — as CIRISServer does —
are already correct and can now use `author_key_id` directly.

## Witness

`a_forged_on_behalf_of_claim_projects_the_attester` builds a **properly
signed** forgery (the claim goes inside the envelope and the row is re-signed,
because mutating after signing is refused by `PromotionMovedThePreimage` — the
substrate working, not the attack), then asserts `from_row` attributes to the
attester, surfaces the claim separately, and that `messages_in_room` promotes
nothing without an owner binding.

Local: chat 22/22, lib 1447 passed, clippy `-D warnings` clean. Pins unchanged
(persist v40.0.0, verify v14.1.0, leviculum v0.24.0+ciris.1).

# v20.0.0 — a widening carries the claim's instant (adopt CIRISPersist v40.0.0)

**2026-09-03** — BREAKING, and the break is upstream's: persist v40.0.0
(CIRISPersist#801, reported by CIRISServer while adopting v39.0.0) fixes a
defect v39.0.0 shipped — `widen_audience` treated `asserted_at` as placement
bookkeeping and re-minted it, so a widening's signed instant was *when it was
placed*, not *when the claim was asserted*. Because a widening is the only row
a peer ever sees (a `self` row is structurally undiscoverable, CC 5.2), the
claim's own instant was unrecoverable off-node. v40 carries it verbatim and
gives the placement its own signed member, `widened_at`.

Persist calls it a MAJOR because `paths::WIDENED_AT` re-pins
`ENVELOPE_VOCABULARY_SHA256`. Edge does not assert that hash, and the four
persist hashes edge *does* pin are unchanged, as are all four ABI constants
and the wire vocabulary hash. Verify stays at v14.1.0 and leviculum at
v0.24.0+ciris.1 — one copy of each.

## What edge changes

- **`build_widening` takes the placement instant.** `attestation_bind`'s
  widening path passes ONE `now` to both `build_widening` (which signs it as
  `widened_at`) and `stamp_and_canonicalize`, so the act is recorded once
  while the claim's `asserted_at` is carried off the prior rather than
  re-minted.
- **The chat seal binds the claim's instant again.** v19.0.0 keyed the body
  under room + author + epoch and deliberately *excluded* the instant, because
  v39's re-stamping meant a key derived from it would open the author's own
  `self` copy and nothing else. v40 removes that constraint, so the HKDF info
  is room + author + **claim instant** + epoch: a ciphertext lifted onto any
  other row — another author's, another room's, or the same author's at a
  different instant — no longer opens. `seal_body` / `open_body` take the
  instant; `ChatMessage::from_row` reads it off the envelope, where a widening
  now carries the prior's.

**This is a wire break for chat.** A message sealed by v19.0.0 does not open
under v20.0.0 — its key was derived without the instant. Chat shipped one day
earlier with no deployed corpus, and the failure is honest
(`Body::Unopened { reason }`), not a crash, so there is no compatibility path.

## Witness

`a_widening_carries_the_claims_instant_and_records_its_own` asserts the
guarantee the seal now rests on, against real sqlite: the widening's
`asserted_at` equals the prior's verbatim, the column agrees, `widened_at` is
present, canonical (`.sssZ`) and not before the claim — and the far end opens
the widened row, which is the row it actually receives.

Pins: ciris-persist v40.0.0 (wheel floor `>=40,<41`), CIRISVerify v14.1.0,
leviculum v0.24.0+ciris.1.

# v19.0.0 — Promotion is two verbs and the ACTOR signs (adopt CIRISPersist v39.0.0)

**2026-09-03** — BREAKING. Adopts CIRISPersist v39.0.0 (CIRISEdge#562,
CIRISPersist#799): the one promotion primitive is gone and two operations
stand where it stood. `share` / `publish` now compose `enter_mesh` (tier
crossing over the SAME bytes — the actor's signature stays the base scrub,
the node may only APPEND a co-scrub with `cosigned_at`) and `widen_audience`
(a `supersedes` the ACTOR signs at a strictly wider `cohort_scope`; the prior
row is untouched). Design record: `docs/FSD_REPLICATION_DX.md` §0/§3 and
persist's `FSD/PROMOTION_PRESERVES_THE_ACTOR_SIGNATURE.md` (read its §11).

## What broke, and why it had to

Under persist ≤ v38 `promote_attestation` re-signed every promoted row with
the NODE's key, cleared every co-scrub, and rewrote `cohort_scope` inside the
signed envelope — so the fabric became the author of an actor's claim, and a
row attested by anyone but the node was refused at every peer while promotion
returned `Ok`. Edge's `share` rode it, and the chat producer named the node as
attester with the human as `on_behalf_of_key_id` to survive it.

## Edge's surface (`replication::attestation_bind`)

- `share(dir, row, With, CrossingBasis, Signers)` / `publish(dir, row,
  CrossingBasis, Signers)`. `Signers { node, actor }` — the node is CUSTODY,
  the actor (the attester's signer, when in hand) SIGNS. `custody_for` decides
  who signs from the row (edge's copy of persist's `Engine::custody_for`
  table): signed at write by another key → the node co-scrubs; unsigned and
  attested by this node → the node signs as the actor; unsigned by another
  key with no signer → `AwaitingActor`; the WRONG key in hand → refused.
- **A widening share yields TWO rows.** `share(self-row, With::Community
  { .. })` leaves the original at `(federation, self)` (replicated to the
  owner's own devices, never advertised) plus a `supersedes` at `community`
  — the row the peer receives. `Shared::Placed { attestation_id }` carries
  the NEW row's id. `Shared::AlreadyThere` / `AwaitingActor` are typed; a
  narrowing is refused by name (`share_plan`, pure, before any directory).
- `With::MyFamily { family_key_id }` / `With::Community { community_key_id }`
  NAME their cohort (AV-45: a placement is a membership claim about one
  cohort). `EncryptedCohort` likewise.
- `CrossingBasis` — the `transmission_principle` axis rides the CALL
  (`ProducerAuthority` or a named `ConsentGrant`), validated against the
  stored grant; never a reseal member.
- **`Flow` is deleted.** `Crossing.ci` is persist's nine-axis
  `ContextualIntegrity` (CC 4.5.1.1: sender, data_subject, recipient_see,
  recipient_revoke, recipient_receive, information_type,
  transmission_principle, temporal_lifecycle, content), verified at the
  crossing and refused by axis name. `describe_crossing` is persist's own.
  `Crossing.routes_to` / `discoverable` say what edge does with it; `entered`
  / `widened` carry both verb outcomes verbatim.
- Removed: `promote_to_scope`, `describe_flow`, `already_promoted_verdict`,
  `truncate_to_micros`.

## Chat is ENCRYPTED — community tier is always encrypted

- **The body is sealed under the room's MLS record secret** (`RoomKey`, the
  group's record exporter; ciphersuite `0x004D` X-Wing) with
  XChaCha20-Poly1305, keyed through HKDF over the room, the author and the
  epoch. What crosses the wire — and what the relay and every non-member
  node holds — is ciphertext inside a signed envelope. There is no plaintext
  producer: `chat_message_attestation(author, recipient, body, at, key)`.
  `messages_in_room(.., key)` opens; a row that will not open is
  `Body::Unopened { reason }`, never dropped and never returned as text.
  A wrong key, a rotated epoch, another author's row or another room does
  not open (`a_wrong_key_epoch_or_context_does_not_open_the_body`).
- **The MLS handshake rides the room — directory-only MLS.** The joiner
  (`PairRole::Joiner`, the greater fed-ID) shares its KeyPackage as a
  community-scoped row (`chat:key_package:v1`); the creator admits it and
  shares the Welcome (`chat:welcome:v1`); the joiner joins. Both rows are
  ordinary rows the person signs (full hybrid), admitted against their
  directory record — that is what binds the MLS credential to the person —
  and served by the audience gate to exactly the other member's nodes.
  `mls::cohort_group::{key_package_to_bytes, key_package_from_bytes}` is the
  KeyPackage byte codec the harness used to hand-roll.
- The mesh harness now runs the handshake over the mesh (`ladder.open_chat`
  reports role, KeyPackage/Welcome sizes and waits, epoch), seals the
  message, and the receiver OPENS it with its own copy of the room key —
  failing the leg on a leaked self copy OR any chat row carrying the
  plaintext (`plaintext_on_wire`).

## Trust is derived, never read — the durable-store heal re-walks the chain

Found by the no-fallback rule: with every peer now hybrid, a peer whose
steward is NOT in this node's anchor was being attributed anyway. Its own
`SignedTransportDestination` (which `self_route` writes with
`binding_provenance: Rooted`) replicated into this node's directory, and the
#432 divergence heal treated the store's `Rooted` as this node's trust —
authenticated as "the peer said so", never walked against the anchor. That is
the confused-deputy shape #337 closed for bare rows, wearing a signature, and
it was masked only while classical-only peers could not publish the row at
all. `heal_or_report_attribution_miss` now re-runs `root_binding` (with the
key's registered pubkey — `RootingDirectory::registered_pubkey_ed25519_base64`,
new) under the transport's hybrid policy before upgrading, and a store claim
whose chain does not root here is `DivergenceHeal::StoreClaimUnrooted`:
logged, not laundered. `tests/route_table_e2e.rs`'s #393/#353 witnesses now
inject the peer as ADVISORY (`inject_advisory_peer_with_transport_identity_for_test`,
new) and are green for the reason they state — they had been green because
the peer was hybrid-pending.

## Every signature is the FULL hybrid — no classical-only fallback

`identity::sign_bound_hybrid` and `identity::sign_envelope` REFUSE a signer
without its ML-DSA-65 half, naming what was being signed. The old
warn-and-continue produced rows and envelopes every Strict verifier refused
one hop later with the cause lost. Every test and bench fixture moved to a
hybrid signer with the matching pubkey on its record.

## Discovery and chat waits kick the round — `sync_and_await`

`ReplicationRuntime::round_now(peer)` fires an anti-entropy round toward a
peer NOW (`SchedulerCommand::RoundNow`; a kick during a round is held and
runs right after; the scheduled tick resets so a kick never doubles a round).
`sync_and_await(peer, budget, is_present)` is the anti-entropy twin of
`pull_and_await` for rows a subject Pull cannot ask for by identifier —
another person's owner binding, the rows they placed in a room you share —
and re-kicks on every admission until the walk resolves, so the Key →
attribution → Attestation chain runs back to back instead of one plane per
cadence tick. The discovery leg and every chat wait use it.

## Pair rooms are authored at standup

Each node authors its pair room with every roster owner before replication
starts, so a peer's message or handshake row is admissible the moment it
arrives (AV-45 proves membership against the room the row names; an unknown
room was a transient refusal costing a round).

## Chat (`chat`)

- `chat_message_attestation(author: &LocalSigner, recipient, body, at, key)` —
  the AUTHOR attests and signs, **at write** (persist FSD §5.4 OQ-2, answered
  by edge: an unsigned row has nothing to co-scrub and a key rotation strands
  it). The node is custody. `on_behalf_of_key_id` is read for pre-v39 rows,
  never written.
- The room member is `community_key_id` (persist's canonical cohort-target
  alias — its widening carries the placement under that name).
- `pair_community(a, b, founded_at)` / `signed_pair_community(.., authority)`
  — the two-person room as a record, **both people `founder`s under
  `unanimous`**: each is an authority root and so a zero-hop named moderator
  by construction (§11.11 — persist refuses to federate an unmoderated
  community), not by the accident of a protocol setting. The harness, the
  tests and the bridge witnesses all open rooms through it; pinned by
  `both_members_of_the_pair_room_are_moderators` against persist's own
  `moderators_of`.
- `messages_in_room(dir, participants, room)` lists by the humans who speak
  and FOLDS `supersedes`: one message per thing said. `ChatMessage.widens`
  names the `self` row a widening supersedes.

## CC 2.6.2 — signed instants are canonical, millisecond

Every instant edge signs (`bind_attestation_envelope`, the chat producer, the
A/V delivery producer) renders through persist's `render_signed_instant`
(`YYYY-MM-DDTHH:MM:SS.sssZ`) and truncates the typed column through
`truncate_to_substrate_resolution` (now 1 ms). Consumers windowing on a raw
`Utc::now()` can drop a row stamped "at" that instant by up to 1 ms —
truncate the bound the way the producer truncates the row.

## CC 5.2 — the AUDIENCE gate on attestation rows (found by the first v19 mesh run)

Persist v39 admits `(federation, self)` at the crossing, so a self-scoped row
now EXISTS on the wire — and edge's `SelfOwn` projection filter was
producer-keyed and peer-blind (publish-own). Measured: the owner's `self` copy
of a chat message landed on ANOTHER person's node; the receiver leg passed
because it accepted any row with the right body. The roster planes had a
per-peer owner-axis test since #523; the attestation rows did not.

`bridge.rs#audience_withholds` now asks CC 5.2's question per recipient, on
the advertise AND the direct-fetch twin: a `self` row is served only to nodes
whose PRINCIPAL is the row's principal (persist's
`admission_identity_for_writer` — a person is their own, a node's is its
owner); a `family` / `community` row only to members' nodes (persist's
`list_*_for_member`); a row naming no cohort, or a principal that will not
resolve, is withheld and booked (`RecipientNotInSendSet`). Memoized per sweep.
Witnessed on a real memory backend (self → the owner's other node only;
community → members' nodes only; malformed → nobody). The harness receiver now
requires the WIDENING and fails the leg on a leaked `self` copy
(`leaked_self_rows` in the census).

## Mesh harness

`ladder.send_message` now authors with the OWNER's signer, shares with
`Signers { node, actor: Some(owner) }`, reports the whole `Crossing` (nine
axes, both outcomes, `routes_to`) in the census, and the receiver expects the
row ATTESTED BY THE PEER'S HUMAN — the widening — keyed on the sender's id,
and reports any leaked `self` copy.

Pins: ciris-persist v39.0.0 (`>=39,<40` wheel floor), CIRISVerify v14.1.0
(unchanged, one copy), leviculum v0.24.0+ciris.1 (unchanged).

# v1.1.0 — Routing-table FFI flip-on (CIRISEdge#44)

**2026-05-30** — Closes 5 of the 8 routing-table read surfaces that
shipped as documented `Vec::new()` stubs in v0.15.0. The CIRISAI/
leviculum fork is bumped to a feature branch that exposes the
underlying NodeCore accessors publicly on the `ReticulumNode` async-
runtime wrapper.

## What v1.1.0 flips on

The Portal Network screen + federation-maintainer diagnostics now
get real values from:

- `routing_path_table(max_hops)` — every known path-table entry,
  filtered by hop cap. `peer_key_id` is resolved against edge's
  rooted-peer map (the CIRISEdge#15 cold-start authenticated path);
  `expires_at` is a wall-clock projection of leviculum's monotonic
  `expires_ms`.
- `routing_path_to(destination_hash)` — single-row lookup by 16-byte
  destination hash.
- `routing_path_drop(destination_hash)` — drop one entry. Idempotent
  (POSIX `rm -f` ergonomics).
- `routing_path_drop_via(transport_identity_hash)` — drop every path
  whose `next_hop` matches; useful when a transport peer is known
  to be down.
- `routing_rate_table()` — per-identity announce rate / violations /
  ban-until snapshot. `announce_freq_per_min` is `0.0` (leviculum's
  rate-table export doesn't store the sliding-window rate; consumers
  that need a curve sample `last_ms` across snapshots).

## What stays Vec::new() (forever, in this Leviculum fork)

The remaining 3 routing reads continue to return empty for
structural reasons:

- `routing_tunnels()` — the CIRISAI/leviculum fork does not maintain
  a tunnels collection (only `tunnel_synthesize_hash` for control-
  destination routing).
- `routing_announce_table()` — the in-flight announce retry queue is
  scoped to the driver event loop and not surfaced on `ReticulumNode`
  at any visibility level.
- `routing_reverse_table()` — leviculum's `ReverseEntry` stores
  `(timestamp_ms, receiving_interface_index, outbound_interface_index)`
  keyed by packet hash, which doesn't project to Edge's pinned
  `EdgeReverseEntry { source_hash, destination_hash, last_seen_at }`
  wire schema. Closing this needs a Leviculum design pass, not just
  a visibility widening.

The wire shapes stay pinned so a future Leviculum cut can flip on
real values without binding-side churn.

## Leviculum bump

`Cargo.toml` `reticulum-core` / `reticulum-std` pin advances from
`a7e11028` to `d8e44bc7` (CIRISAI/leviculum feature/edge-44-public-
accessors branch). The branch adds 6 public methods on
`reticulum_std::driver::ReticulumNode`:

- `path_table_entries() -> Vec<PathTableExport>`
- `rate_table_entries() -> Vec<RateTableExport>`
- `get_path_clone(&DestinationHash) -> Option<PathEntry>`
- `remove_path(&DestinationHash) -> bool`
- `drop_all_paths_via(&DestinationHash) -> usize`
- `now_ms() -> u64` (for wall-clock anchoring of the ms-stamped exports)

No new types — all returned shapes are existing `pub` structs from
`reticulum_core::{transport, storage_types}`.

## Test surface

- `tests/routing_ffi.rs` — 23 tests pass. The 8 ex-stub tests are
  updated to exercise the real Leviculum reads (empty-table behaviour
  on a freshly-built transport, idempotent drop ergonomics, bad-length
  typed errors).
- The 3 forever-stubbed reads (tunnels / announces / reverse) keep
  their empty-Vec assertions with updated rationale comments.

# v1.0.0 GA — Agent 3.0 / CEWP

**2026-05-30** — Federation transport tier of the seven-repo CIRIS
Epistemic Web Platform (CEWP) Agent 3.0 stack.

CIRISEdge is the federation transport substrate that makes
**"no datacenters required"** and **"switching cost approaches zero"**
true on the wire. v1.0 is the GA cut — every architectural surface
the v0.5.0 → v0.20.1 waterfall built lands here, anchored against
the CEWP-aligned substrate (ciris-persist v3.6.3 + ciris-verify
v4.4.2), with the seven-invariant security contract (AV-43 → AV-49)
structurally mitigated. No new features in this cut — v1.0.0 is the
ship label + the consolidated release record.

## What v1.0 ships

### Transport — production-grade, byte-equivalent

- **Reticulum** (canonical mesh; primary) — multi-medium reach via
  Leviculum (CIRISAI/leviculum fork): TCP-server / TCP-client / UDP /
  RNode (LoRa) / Local (AF_UNIX cohabitation IPC) / AutoInterface
  (LAN multicast discovery) / I²P (gate present, runtime impl deferred
  post-v1.0). Per-interface sub-features (`transport-reticulum-*`)
  with an umbrella feature for the full set.
- **HTTPS** (fully-equivalent transport, not a degraded fallback) —
  server-side TLS via `axum-server` + rustls; client-side TLS via
  `reqwest`/rustls. Three auth lanes: **mTLS** (Subject CN +
  Ed25519 SPKI must match a `federation_keys` row via
  `FederationCnVerifier`); **bearer token** (federation-key-signed
  JWT, EdDSA); **dev self-signed** (rcgen-minted ephemeral cert
  for the conformance harness, loud-warns on bind). Every
  `MessageType::*` round-trips byte-equivalent to Reticulum.

### MessageType registry — the wire surface

- **InlineText** — outbound Classify + Scrub + AES-GCM-encrypt
  pipeline so cleartext never crosses the wire (`send_inline` /
  `send_durable_inline`).
- **FederationAnnouncement**, **DeliveryAttestation**,
  **DeliveryRefusalAttestation** — the federation gossip + delivery-
  receipt surfaces.
- **ContentFetch** / **ContentBody** (Inline + External wire shapes)
  / **ContentMiss** — content-addressable byte transport over the
  federation wire (CIRISEdge#21 v0.8.0; External shape added at
  v0.20.1 #52 — `kind == "external"` discriminator routes edge to
  skip AV-13 + SHA gates because the consumer's client fetches
  external bytes directly per MEDIA_SHARING.md §2.6).
- **ContributionSubmit** — including the `takedown_notice` subject_kind
  (TVEC / GIFCT-CIP / NCMEC `legal_basis` fast-path) and `key_grant`
  subject_kind (addressed point-to-point) sub-routes
  (v0.20.1 #52). Unknown subject_kinds fall through unchanged.
- **StewardDirective**, **GoalDeclaration**, **GoalRetirement** —
  federation-tier governance + goal-lifecycle wire (CIRISEdge#41).
- **Withdraws** (CEG §10.1.2) — the federation-issued withdraw
  primitive.

### FFI surface

- **UniFFI** single-UDL source (`udl/ciris_edge.udl`) generates
  Python + Kotlin Multiplatform + Swift bindings via
  `uniffi::generate_scaffolding` (CIRISEdge#36 GO):
  - **Peer-mgmt** CRUD: `peer_add` / `peer_remove` / `peer_set_alias` /
    `peer_set_trust` / `peer_set_notes` / `peer_set_policy` (#26).
  - **Transport-mgmt**: `transport_list` / `transport_add` /
    `transport_remove` / `transport_health` (#25).
  - **Links**: `link_list` / `link_open` / `link_teardown` /
    `link_request` (#32).
  - **Routing-table**: paths / blackhole (durable per
    CIRISPersist#120) / rate / tunnels / announce / reverse (#33).
  - **Identity reads** (#31) + **observability snapshot** (#28).
- **PyO3** for cohabitation primitives (the GO-spike carve-out):
  - `init_edge_runtime` with **7 PyCapsule** extractions
    (federation_directory + outbound_queue + keyring_signer +
    runtime_handle + blob_storage + local_signer + trust_scoring).
  - **Tier 3 reads**: `peer_reachability` / `fetch_content` /
    `subscribe_feed`.
  - **6 AsyncIterator subscribe_*** event streams (announces /
    link_events / interface_events / path_events / resource_events /
    verified_feed) over `tokio::sync::broadcast::Receiver` via
    `pyo3-async-runtimes` (#34).
  - **`peer_sas` / `peer_sas_digits`** — Short Authentication String
    (SHA-256 + BIP39 English wordlist; protocol constant
    `ciris-edge::peer-sas::v1\0` locked) for MITM-resistant
    out-of-band peer verification (#47).
  - **`metrics_snapshot`** — typed observability surface (#28).

### Cohabitation — "each capsule one job"

- **7-PyCapsule discipline**: `federation_directory_capsule` +
  `outbound_queue_capsule` + `keyring_signer_capsule` +
  `runtime_handle_capsule` + `blob_storage_capsule` +
  `local_signer_capsule` + `trust_scoring_capsule`. The split
  between the **hardware-rooted hybrid signer** (P-256 + ML-DSA
  under `hardware_hsm_only`) on `keyring_signer_capsule` and the
  **32-byte Ed25519 Reticulum transport identity** on
  `local_signer_capsule` is what makes AV-43 closure structural
  rather than a runtime check (#43).
- **Cross-cdylib libsqlite3 unification** (CIRISPersist#136 wheel
  fix + edge v0.19.7 closure of CIRISEdge#50): persist's manylinux
  wheel dynamically links the system libsqlite3 (matching `cargo
  install`); the auditwheel sidecar at `ciris_persist.libs/`
  bundles a copy. Five sibling traits (FederationDirectory /
  OutboundQueue / TrustScoring / BlackholeRules / LocalSigner) are
  structurally protected against cross-cdylib vtable null-slot
  crashes — the wheel-tier SIGSEGV root cause.

### Posture — CEWP L0/L1 tier model

- **AgentMode** `{Client, Proxy=L0, Server=L1}` per FSD
  `FEDERATION_SCALING_MODEL.md` + CIRISNodeCore `FSD/CEWP.md`:

  | Mode    | Listener | Out-queue | Disk budget | Trust recursion |
  |---------|----------|-----------|-------------|-----------------|
  | Client  | no       | 256       | 0           | 0               |
  | Proxy   | yes      | 4096      | 256 GB (L0) | 0 (strict)      |
  | Server  | yes      | 65536     | 1 TB  (L1)  | 1 (FoF)         |

- Disk budgets **advisory at edge** — persist (or the host) enforces;
  edge does not store anything (apophatic bound §1.4 "Not a storage
  layer").
- Trust recursion depth threaded into `TrustScoring::trust_score`
  (replacing v0.19.6's hardcoded `0`); L2+ depths deferred
  post-v1.0.
- **`bootstrap_peers` + canonical reseed semantics** (#46) —
  bootstrap peers re-seeded on every Edge start; operator can flip
  trust state and the flip survives restarts; `peer_remove(hard=true)`
  on a canonical peer returns typed `CANNOT_REMOVE_CANONICAL_PEER`.

### Compliance — CIRIS 3.0 wire types

- **testimonial_witness preservation** (#37 v0.16.0): edge propagates
  the field verbatim across federation forwarding and signs it as
  part of canonical envelope bytes; edge does **not** interpret the
  opaque payload. M-1 rendered as architecture: the wire crate must
  never silently re-interpret what a higher tier has signed (AV-44).
- **key_boundary `{scope}` slot** (#38 v0.16.0): wire-form scope
  slot `process | tenant | channel | cohort | data_class` extending
  the AV-17 invariant string. Signature-to-scope binding enforcement
  deferred post-v1.0 (declared-not-enforced at GA — wire surface
  stable for downstream consumers; AV-45).
- **cohort_scope refusal at outbound_enqueue** (#48-A v0.19.1, full
  closure v0.19.6 against CIRISPersist#127): edge structurally
  enforces the wire-format locality dividend. Self/family-scoped
  Contributions never leave the producer's enclosing federation.
  Source-of-truth lives in persist's
  `federation_peer_metadata.policy_blob.cohort_scope`.
- **trust short-circuit at dispatch_inbound** (#48-B v0.19.6 against
  CIRISPersist#123): edge consumes the `TrustScoring` trait;
  envelopes whose verified `signing_key_id` scores below
  `trust_threshold` drop, fire a `EventKind::TrustShortCircuited`
  moderation signal, and increment `inbound_dropped_low_trust`. The
  v0.20.0 RC1 cohabitation residual closed via the 7th capsule (AV-48).
- Five sibling traits structurally protected against cross-cdylib
  vtable null-slot crashes via persist's dynamic libsqlite3
  unification (v0.19.7).

### Substrate pins (locked)

- **ciris-persist v3.6.3** (8-release line 2026-05-29 → -30:
  #117 / #118 / #119 / #120 / #121 / #122 / #123 / #127 / #129 /
  #130 / #132 / #133 / #134 / #136).
- **ciris-verify v4.4.2** (lockstep — both `ciris-keyring` and
  `ciris-crypto`).

### Tests

- **~417 passing** across the full feature surface:
  wire-correctness / verify-enforcement / replay-rejection /
  authenticated-resolution / identity-boundary / multi-medium-reach /
  spec-drift / links / routing / peer-mgmt / SAS / cohort-scope /
  trust-short-circuit / multimedia / cohabitation / UniFFI /
  HTTPS-init / per-MessageType-HTTPS-roundtrip.
- **CIRISConformance harness** pinned at the CEWP-aligned matrix
  (the four cells: Reticulum-only, Reticulum+HTTPS coexistence,
  HTTPS-only, HTTPS-with-mTLS).

### Threat model — v1.0 security contract

The seven AV invariants AV-43 through AV-49 are **the v1.0 security
contract**. Each is structurally mitigated; see
`docs/THREAT_MODEL.md` §10 for the full Posture Summary GA block.

- **AV-43** Federation transport identity 32-byte vs 65-byte hybrid
  split (dual-capsule extraction + LocalSignerHardwareAdapter).
- **AV-44** testimonial_witness preservation invariant (Option-wrapped
  wire field; canonical bytes via persist).
- **AV-45** key_boundary `{scope}` wire form shipped; cohort_scope
  persist-backed; key_boundary-scope-to-signature binding deferred
  post-v1.0.
- **AV-46** Schema-level separation of operator opinion
  (`federation_peer_metadata`) from federation attestation
  (`federation_keys`).
- **AV-47** UniFFI pre-init invariant — typed `NotInitialized` rather
  than panics.
- **AV-48** Trust short-circuit at dispatch_inbound; cohabitation
  cohab residual CLOSED via the 7th capsule.
- **AV-49** Multimedia tier transport semantics — takedown fast-path
  observability; BlobBody::External non-fetch contract; L1-as-CDN-edge
  opt-in OFF by default.

## Closed in the v1.0 line

The full waterfall from v0.13.0 through v1.0.0:

- **#19** AccordCarrier authority verification at the transport layer
- **#20** Per-install steward addressing in gossip topology
- **#21** MessageType::ContentFetch + ContentBody + ContentMiss
- **#22** Surface PeerResolver + ContentFetch + reachability for the
  CIRIS Epistemic Commons Framework UI
- **#23** HTTPS transport hardening — every wire type over TLS,
  mutual auth, cert mgmt
- **#24** Leviculum interface diversity — TCP / UDP / Local / RNode /
  I²P / AutoInterface as separately-configurable transport features
- **#25** Transport management pymethods
- **#26** Peer management pymethods + manual seed + peer probe
- **#27** Cross-transport federation conformance
- **#28** Observability — tracing spans, metrics counters,
  diagnostic pymethods
- **#29** Per-medium reachability substrate
- **#30** PyEdge FFI surface for CIRISAgent 2.9.4 Network screen
- **#31** Identity FFI surface — display_name / identity_hash /
  pubkeys / QR / ratchet
- **#32** Links FFI surface
- **#33** Routing-table FFI surface
- **#34** AsyncIterator event-stream FFI
- **#35** pyo3-stub-gen — generate `.pyi` type stubs
- **#36** UniFFI spike — single-source FFI for Python + Kotlin + Swift
- **#37** testimonial_witness preservation primitive
- **#38** key_boundary `{scope}` slot (D26)
- **#39** ProbePatternObserver — edge-side Counter-RII detection
- **#40** Persist v2.7.0 → v2.8.0 currency
- **#41** MessageType::GoalDeclaration + GoalRetirement
- **#42** CEG 0.1 landed — Edge's §5.4 + §10.1 transport substrate
- **#43** Cohabitation pubkey-shape mismatch (32B vs 65B) — AV-43
- **#45** agent_mode init param (client / proxy / server)
- **#46** bootstrap_peers + canonical-peer reseed semantics
- **#47** SAS helper for peer verification UI
- **#48** Trust short-circuit at dispatch_inbound + cohort_scope
  refusal at outbound_enqueue
- **#49** PyEdge HTTPS transport-init surface (mTLS + bearer + dev
  self-signed)
- **#50** send_durable_inline_text reactor crash — wheel-tier
  libsqlite3 unification closure
- **#51** v0.20.0 RC1 — CEWP infrastructure cut (trust_scoring_capsule +
  L0/L1 tiers)
- **#52** v0.20.1 — multimedia tier transport (last feature cut
  before GA)

## Cross-repo coordination

The persist line shipped 13+ cuts in 36 hours alongside this v1.0
push, locking the CEWP-aligned substrate:

- **v3.0.0** anchor (4/3/1 triple with verify v4.0.0)
- **v3.1.0** #117 peer-mutation (`add_peer_record` / `remove_peer_record` /
  `update_peer_*` + `TrustClass` + `PeerPolicyBlob`)
- **v3.1.1** #118 `put_edge_detection_event` + #119
  `local_signer_capsule`
- **v3.2.0** #120 `BlackholeRules` durable trait + V052
  `cirislens.blackhole_rules` table
- **v3.3.0 / 3.3.1** #121 / #122
- **v3.4.0 / 3.4.1 / 3.4.2** #123 `TrustScoring` trait + #127
  `peer_metadata_for` + verify pin recovery
- **v3.5.0 → 3.5.4** #125 + #128 + #129 `trust_scoring_capsule` (7th
  cohab capsule) + #130 + #132 / #133 libsqlite3 dynamic-linkage chain
- **v3.6.0** #134 multimedia substrate (MEDIA_SHARING / CEG 0.3)
- **v3.6.1** #133 darwin-wheel CI refinement
- **v3.6.3** #136 auditwheel `--exclude` for the cross-wheel libsqlite3
  fix

The verify v4.4.2 cut recovered the v4.3.0 PyPI publish failure,
restoring cross-wheel installability for the persist v3.5.4+ chain.

## What's next

- **v1.0.x patch line** for:
  - D14 multi-provider WisdomAdvice aggregation (CIRISEdge#37
    follow-on).
  - D18 verify → edge linkage (CIRISEdge#37 follow-on).
  - Leviculum-fork accessor exposure (#44; gap-stubs functional).
- **v1.1.x**:
  - ~~L2+ trust recursion depths.~~ *(Retro-note, 2026-08: the depth knob
    shipped as `EdgeConfig::trust_recursion_depth` — default 0/0/1 for
    Client/Proxy/Server, `src/edge.rs` — threaded per CIRISEdge#51; L2+
    CEWP *tier* semantics remain deferred, and no persist `TrustScoring`
    impl yet honors any depth — CIRISPersist#748.)*
  - L1-as-CDN-edge full HTTP fetch (the prefetch stub at v0.20.1 is
    wire-shape + dispatch-path locked; full implementation deferred).
- **Production deployments** per
  [`docs/HTTPS_DEPLOYMENT.md`](HTTPS_DEPLOYMENT.md) and
  [`docs/PYPI_PUBLISH.md`](PYPI_PUBLISH.md).

---

*Earlier releases (v0.1.0 through v0.20.1) are documented in their
respective commit messages and the architectural surfaces enumerated
in `MISSION.md` §11.*
