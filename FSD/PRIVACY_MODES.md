# FSD — Privacy modes: the first-run choices, what each one gives, what each one costs

**Status:** proposed, for lock by Eric and the CC. Nothing here was built or run for this document.
**Direction:** Eric, 2026-11-04: "make sure the first run wizard choices are clear - with benefit and
downside. … There should be 3 lists of items that change as the choices change: features, performance,
and privacy level - base is all features, good privacy. If they enable shaped traffic by default, slower
performance, same features, if they disable anything BUT shaped traffic then live features drop off,
performance drops further, but privacy increases, and then finally if they enable onion routing,
performance drops further but features are I think the same as shaped traffic only. Validate/check - the
choices and impacts need to be clear, and what can be transported over shaped links."

**Sources, in order of authority:** CC rc17 (`constitution/part_5_transport_substrate.md` 5.3.3.5, 5.4.3,
5.4.6; `part_1_foundation.md` 1.13.3.x); this repo's `FSD/TRANSPORT_TIERS_MODEL.md` and `FSD/CIRIS_MESH.md`;
CIRISClient#272 and its CSDs; CIRISServer `compose.rs`, `config_reconcile.rs`, `auth/bootstrap.rs`,
`media_gate.rs`; the inputs Server, Client and the CC reader sent while this was written.

**Citations.** `edge:` means `/home/emoore/CIRISEdge-onion`, branch `feat/onion-v44` at 1eeeb14 with its
uncommitted edits, 2026-11-04. Line numbers will move; symbols are given with them. **[inf]** marks an
inference from the code or arithmetic that no one has measured. **[model]** marks a model output, not a
live mesh. Transfer durations here are what a person waits; this document makes no estimate of build work.

**Rung numbers.** Eric's order: 1 Standard, 2 Shaped, 3 Shaped only, 4 Shaped only with anonymous
publishing. The CC reader's note numbers the same four 0–3. This document uses 1–4.

**The one sentence:** the ladder's order is right, but its steps are not the same size: rung 2 changes
how rows travel and only toward peers who also shape, rung 3 is the expensive step because it cuts off
every peer who does not shape, and rung 4 protects one thing only today, the path from a public post to
you. Rooms over the onion are the tier's goal (§4.1), not something it does.

---

## 1. Verdict on the ladder

| # | The assumption | Verdict | What is true, and the cite |
|---|---|---|---|
| 1 | "Base is all features, good privacy" | **True for home and phone; not for a server** | CC 5.4.3 fleet defaults: shaping is on by default for `server`, off otherwise. The default rung is **per class**: a server starts at rung 2 (§6.1). `edge:src/transport/link_shaping.rs:287` `FLEET_DEFAULTS`. |
| 2 | Server shapes by default | **Not yet true in the running product** | CIRISServer `compose.rs:5442` sets `shaping: Default::default()`, which is `off` (`link_shaping.rs:505`). Edge has the default; server does not pass the class. |
| 3 | Rung 2: "slower performance, same features" | **True for the feature list, with two new limits** | Calls and files still work and are not hidden. But (a) a row link past a peer's eight shaped links is refused, never run unshaped: rows to that peer fail by name for 120 s (`link_shaping_home_elsewhere`; `reticulum.rs:9705`) and the fallback order is not built (CIRISEdge#935). (b) Slower only toward peers who also shape: a peer offering `off` leaves the link unshaped and just as fast (`agree`, `link_shaping.rs:833`), and also just as exposed. |
| 4 | Rung 2 shapes "the rows" | **Not all of them** | A scoped link is never shaped (`shaping_applies_to`, `reticulum.rs:526`). Rows on the identity link are shaped; a body on a scoped lane (a direct member address, a file chunk pull) is not. CC 5.4.3 item 4 says "ordinary rows are shaped". Disagreement, §8 Q3. |
| 5 | Rung 3: "live features drop off" | **Understated** | Rung 3 also loses every contact who does not shape, directly, for every feature (§3.1). At fleet defaults that is nearly every home and phone. |
| 6 | Rung 3: "performance drops further" | **Half true** | Row delay is the same as rung 2: same timer, same links. What drops is everything that was on the bulk link: files, attachments of any size, large catch-up (§2.3). |
| 7 | Rung 3 exists | **No** | `require_shaped_links` is a partial start: it does not stop bulk, calls, scoped lanes or inbound unshaped links (§3.4). |
| 8 | Rung 4: "features … the same as shaped traffic only" | **False as worded** | Rows and rooms are the same, but a public post through the tier is signed by a pseudonym with no standing, read as a stranger's (CC 5.4.6 item 9); a post must fit one onion packet (`edge:src/onion/packet.rs:87`, 8,174 B); layer links take up to four of the eight slots (`link_shaping.rs:391`). Corrected wording in §4.2. |
| 9 | Rung 4: "performance drops further" | **True for public posts only** | About 13–57 s per post by class [inf]; rooms and contacts do not ride the tier (CC 5.4.6 item 2), so they are no slower than rung 3 (§4.3). |
| 10 | Each rung adds privacy | **True, but rung 4 is a different kind** | Rungs 2 and 3 are about links. Rung 4 is about one kind of publication. Nothing on the ladder removes (a) which links exist or (b) that your groups exist (§5.1). |
| 11 | A straight ladder | **Two more settings cross it** | Announce and relay offering are separate and interact with it (§5.4, §6.5). Turning shaping on at home is what starts handing the node's route to strangers, because free slots are reported only on shaped links. |
| 12 | The CC's latency figures (1.6 s, 4 s, 8 s, 26–32 s) | **They do not describe the 16 KB frame** | They are the row delay at a 1,400 B frame (`docs/SHAPING_RHO_W_2026-10-22.md`, the table: (frames+1)/λ). On TCP the link MDU is 16,272 B and the measured gap at `server` is 2,325 ms (commit 1eeeb14). Frame gaps are 2.3 / 5.8 / 11.6 / 46.5 s. `docs/LINK_SHAPING_COST.md` mixes both (2.3 s, then 4 s, 8 s). §8 Q1. |
| 13 | Onion needs "9 conferred relays" | **Stricter than the CC** | CC 5.4.6 item 4: floor is three per layer, and other relays are capped at ⌈2 × conferred⌉ per layer. So the minimum is nine relays of which three are conferred. |

Corrections to the CC reader's note, for review. These rest on the text, not on taste:

- "Who you talk to is encrypted end to end" cannot be said at any rung. CC 1.13.3: privacy "does **not**
  mean metadata privacy, communication-graph privacy, or unobservability"; 1.13.3.1: "Cohort scope hides
  *content*, not *contact*." The sentence here is "what you say is encrypted end to end".
- The shrinking list drops (d), the publisher of a federation-scope item, at rung 2. Shaping does not
  hide it: a shaped node's public post is signed by its own key and handed to a storage node. (d) goes
  only at rung 4. Corrected list in §5.1.
- "Requires rung 2 [shaped only]" is a wizard rule this FSD adopts, not CC text. CC 5.4.6 item 4 shapes
  the layer links "while the fleet default of CC 5.4.3 continues to govern its other links". §8 Q9.
- "No blobs above the shaped budget's reach; small images only" needs care: edge treats every attachment
  as bulk by kind whatever its size, and has a slow fragmented path the CC does not name (§2.2, §8 Q2).

---

## 2. What can be transported over shaped links

### 2.1 Three limits, not one

1. **The row limit, 64 KiB** (`SHAPED_ROW_MAX_BYTES`, `link_shaping.rs:361`): edge's own, larger messages
   leave for the bulk link. The CC's limit is the next one.
2. **The window's reach**, `ceil(ρ·λ·W)` real frames (CC 5.4.3 item 3; `Agreement::reach_frames`):
   129 frames, about 2.1 MB per 10 minutes at `server`; §2.4 for the others.
3. **The kind**: `ContentFetch`, `ContentBody`, `BlobChunkFetch`, `BlobChunkBody` are bulk at any size
   (`BULK_MESSAGE_TYPES`, `link_shaping.rs:347`).

There is also a fourth, unplanned one on phones: a sender waits at most 60 s for a queued row to leave
(`ROW_LEAVE_MAX`, `link_shaping.rs:1529`), then retracts and retries. At the 46.5 s `phone-cellular` gap,
about one single-frame row in four needs a retry, a two-frame row usually does, and a 64 KiB row
(5 frames) almost never leaves in 60 s, so its retries do not converge. On `phone-wifi` a 5-frame row
leaves in time a bit over half the time. [inf, from `leave_budget`, `link_shaping.rs:1235`.] Must be fixed
for rungs 2 and 3 on phones (§7, E7).

### 2.2 The table

"Shaped?" means: when both ends shape and a slot is free. At rung 1, and toward any peer who does not
shape at rung 2, everything is unshaped and works as it does today.

| What | Typical size | Shaped link? | Rung 2 above the limit, or if it is not a row | Rung 3 (as specified, §3.3) | Rung 4 |
|---|---|---|---|---|---|
| Text message, room post | mean row 8.5 KB (T2 sample) | **Yes**, 1 frame | Unshaped only on a scoped lane (§1 row 4) | Shaped | Same as rung 3. Rooms never ride the tier (item 2). |
| Reaction, read marker, control | 55–220 B bodies | **Yes**, coalesced (`KIND_MULTI`) | n/a | Shaped | Same |
| Contact request and acceptance, invitation, group key wrap | bounded, sealed | **Yes**; a stranger may carry them (CC 5.4.6) | n/a | Shaped, only to a peer who shapes (§3.1) | Same for your own identity |
| Consent, revocation, halt, tombstone | small | **Yes** | n/a | Shaped | Same |
| Add a device (pinned first contact) | a few frames | **No**: dials with no offer (`send_first_contact_pinned`, `reticulum.rs:5749`) | Unshaped, one exchange | **Carve-out**: stays unshaped, stated (§3.3) | Same |
| Public post | row | **Yes** | n/a | Shaped, signed by you | Through the tier: fits one packet, 8,174 B, signed by a pseudonym (§4) |
| Small image, as a row | ≤ 64 KiB | **In the CC, yes; in the code, no** if it is an attachment | Attachments are bulk by kind, so they take the bulk link at any size | Slow path (§2.3) | Slow path; not through the tier |
| Larger image, file | 256 KiB chunks (`group_content/store.rs:726`); media up to 16–100 MB (`media_gate.rs`) | **No** | Bulk link, unshaped, visible as bulk. A NAT'd peer with no dialable link: slow path, counted `link_shaping_bulk_on_shaped_fallback` | Slow path (§2.3), one chunk at a time | Same as rung 3 |
| Voice note | about 240 KB a minute at 32 kbit/s [inf]; audio ≤ 16 MB | **No** (a file) | Bulk link | Slow path: a one-minute note takes 70 s at `server`, 6 min `phone-wifi`, 23 min `phone-cellular` | Same as rung 3 |
| Call, audio or video | live | **Never** (CC 5.4.3 item 4; `LinkPlane::Av`) | Unshaped, works, not hidden | **Refused by name** (to build). Not fragmented: live media cannot wait for a timer. | **Refused**: `onion_anonymous_no_media` |
| Live stream, watch or publish | live | **Never** | Unshaped, works, not hidden | **Refused by name** (to build) | **Refused** |
| Replication catch-up | rows ≤ 1,024 per plane; Deliver ≤ 512 KiB (`session.rs`) | **Yes up to 64 KiB**; a larger Deliver is not | Bulk link | Slow path. A 512 KiB Deliver is 32 frames: 2.5 min `server`, 12 min `phone-wifi`, and most of an hour's budget on `phone-cellular`. | Same as rung 3 |
| Blob catch-up, drive sync | as files | **No** | Bulk link | Slow path | Same as rung 3 |
| Cover, key exchange, shaping offer | n/a | Cover yes; the handshake and offer happen before shaping begins | n/a | Same; link setup is always visible (item 5) | Same |

**Headline.** Rows ride shaped links. Everything that is a file, of any size, leaves them at rung 2 and
crawls at rung 3. Live media is never on them and stops at rung 3.

### 2.3 At rung 3, are files impossible or just slow?

**Slow, not impossible, if the CC allows it.** The mechanism exists: `bulk_on_shaped`
(`reticulum.rs:8859`) carries a message in shaped-budget fragments, paced by the same timer, so the link
stays one size and one rate. A witness carries 1 MiB (`tests/link_shaping_e1.rs:727`, at a raised test
rate). Today it is the last resort for a peer no unshaped link can reach. Rung 3 makes it the only path.

The CC's Two planes rule says a chunked blob above the budget's reach rides an unshaped link, and names
no shaped fallback. A chunk (256 KiB) fits one window at every class, so "a sealed chunk travels whole,
fragmented to a shaped link's frame size" (Fragment unit) reads as permitting it chunk by chunk. §8 Q2
asks the CC to say so.

Two defects stop it being usable as it stands:

- **It starves the rows.** The fallback shares the link's FIFO queue (`enqueue_within_queue`,
  `link_shaping.rs:1367`) and feeds up to the queue's 4,096 frames at once, about 66 MB. A message sent
  behind a large file waits behind all of it and times out at 60 s. Rows must go first (E3).
- **A long message restarts from zero.** A link drop means the whole envelope is retried
  (`run_bulk_fallback`, `reticulum.rs:14981`). Files are safe because each 256 KiB chunk is its own
  envelope, so a drop costs at most one chunk. A chunk pull's own timeout is unverified at these rates
  [inf].

### 2.4 The numbers per class

Frame 16,272 B (`FSD/TRANSPORT_TIERS_MODEL.md` §1). A link runs at the lower class of its two ends: a
server talking to a phone on Wi-Fi moves at `phone-wifi`.

| | `server` | `home` | `phone-wifi` | `phone-cellular` | Basis |
|---|---|---|---|---|---|
| Timer gap: the wait for a row, mean | **2.3 s** (measured 2,325 ms) | 5.8 s | 11.6 s | 46.5 s | frame ÷ rate, §1 row 12 [inf except server] |
| The CC's stated figure | 1.6 s | 4 s | 8 s | 26–32 s | CC 5.4.3 (1,400 B frame) |
| 95th percentile wait | 7 s | 17 s | 35 s | 2.3 min | Exp, 3 gaps [inf] |
| A reply, two ends | 5–7 s | 12–17 s | 23–35 s | 1.5–2.3 min | 2–3 gaps [inf] |
| Real bytes moved | 3.5 KB/s | 1.4 KB/s | 700 B/s | 175 B/s | ρ × rate |
| Window's reach | 129 frames, 2.1 MB in 10 min | 840 KB in 10 min | 420 KB in 10 min | 630 KB in 60 min | `LINK_SHAPING_COST.md` |
| 64 KiB row | 19 s | 47 s | 94 s | 6 min | sustained |
| 1 MB by slow path | **5 min** | 12 min | 24 min | 95 min | sustained; a quiet link's first window is up to twice as fast |
| 10 MB by slow path | **48 min** | 2 h | 4 h | 16 h | sustained, link up throughout |
| Cover, one link, month, each way | 18.1 GB | 7.3 GB | 3.6 GB | 0.9 GB | `FLEET_DEFAULTS` |
| Cover, eight links, month, each way | 145 GB | 58 GB | 29 GB | 7.3 GB | same; both ways is double |
| Battery | n/a | n/a | not measured | not measured | see below |

Cover is spent "whether or not anything real is sent" (CC 5.4.3). The eight-link figure is the ceiling. A
phone holding two links costs a quarter of it [inf]. A pooled shaped lane idle for 120 s closes
(`DEFAULT_LINK_POOL_IDLE_BOUND`, `reap_idle_pooled_links`), so cost follows open links.

**Battery and data on a phone: unmeasured, [inf].** With eight links on `phone-wifi` a frame leaves every
1.5 s, and on `phone-cellular` every 5.8 s; a radio given that traffic does not sleep (CC 5.4.6 item 1:
"a radio that never sleeps"). The wizard says "uses more battery" with no figure until there is a
measurement. A suspended phone has no sockets (CIRIS_MESH P-R4), so cover stops with it and shaping says
nothing about a phone's sleep and wake pattern [inf].

**Catch-up, measured at `server`:** a four-node bootstrap takes 53 s unshaped; shaped, rounds are p90 35 s,
p99 165 s, max 221 s (`LINK_SHAPING_COST.md`). Those are per round, so they are not directly comparable
with the 53 s total, and no shaped whole-bootstrap time is on record. Scaled by rate, a round's p99 is
about 7 min at `home`, 14 min at `phone-wifi`, 55 min at `phone-cellular` [inf, linear]. Nothing below
`server` has been measured.

---

## 3. Rung 3 consequences

### 3.1 Peers who do not shape: unreachable directly, for everything

The link runs at the lower of two offers, so a node requiring shaping closes the link when the peer is
`off` (CC 5.4.3 item 1; `peer_offer`, `link_shaping.rs:2185`; witness `tests/link_shaping_e1.rs:508`,
`link_shaping_refused_unshaped_peer`). That is every feature, text included, because no link exists.

- **Who that is.** At fleet defaults only servers shape, so a shaped-only home or phone reaches servers
  and people who also opted in. Every other contact is out of direct reach. **This is the largest
  consequence on the ladder and it was not in the direction as given.**
- **Contact requests too.** A contact request to a peer who does not shape fails the same way: the link
  through a forwarder is still a link to them. A mailbox would avoid it (CC 5.4.6 "a mailbox it keeps for
  a sleeping peer"), but that path is deprioritised (#169) [inf for this use].
- **Rooms survive partly.** A room's rows reach you through any member who shapes, so a room with one
  shaping member still flows. A 1:1 chat with a non-shaping contact has no such carrier. [inf]
- **The wizard must count them.** Before rung 3 is chosen on a node that has contacts: "4 of your 11
  contacts can't be reached in this mode". Knowing that needs a per-peer shaping fact (E8). At first run
  there are no contacts, so the wizard says it in words.

### 3.2 Eight peers, and a full node

- **Eight links at a time** (CC 5.4.3 the bound). Rung 3 has no unshaped link to spill onto, so a ninth
  peer waits for a slot to free; a lane idle for 120 s frees one. Relay offering spends the same slots
  (§5.4).
- **A full peer.** Past its eight, a peer refuses your row link and offers a bulk link "where one exists"
  (CC 5.4.3). A shaped-only node has none, so that peer is unreachable until a slot frees or a referral
  homes you elsewhere. "Homing does not re-address a row" (`LINK_SHAPING_COST.md`): the refused send still
  fails by name for 120 s. Displacement is #939, the fallback order #935.
- **The class leaves less room on a phone.** Rung 3 at `phone-cellular` is possible, and it is the extreme
  case: 175 B/s real toward each peer, up to 7.3 GB a month each way at the cap, 46 s a row, and row
  retries (§2.1). Lawful, stated, and not recommended; the wizard says so.

### 3.3 What rung 3 means, normatively

A node at rung 3 (setting `net.shaped_only`):

1. MUST NOT carry any row, file or media on an unshaped link in either direction, except rule 5.
2. MUST close, by name, an identity link whose peer does not shape, dialled or inbound.
3. MUST refuse calls and live streams by a stable token, and say so at the choice (CC 5.4.3 Two planes, as
   the CC applies it to anonymous mode).
4. MUST carry files only by the slow path, chunk by chunk, rows first.
5. MAY open one unshaped exchange to add a device (the pinned first contact). The client states it. The
   frames before shaping starts on any link (the key exchange, the route fetch, the offer) are inherent.
6. MUST NOT silently fall back. Every refusal surfaces, in the person's words, against the contact.

The scoped plane must be settled for rule 1 (§8 Q3). This FSD's proposal: at rung 3 scoped lanes are not
opened; scoped bodies ride the shaped identity link. Today the CC permits that only "when no direct path
exists" and otherwise says a substrate MUST prefer the derived address, so this needs a ruling.

### 3.4 Does shaped-only exist today?

**Partly.** `ShapingPolicy::require_shaped_links` (`link_shaping.rs:192`), exposed as a PyO3 argument
(`src/ffi/pyo3.rs:6005`). No host sets it. Its behaviour:

| Case | What happens today | Rung 3 needs |
|---|---|---|
| I dial a peer who answers `off`, or does not answer in 10 s | Closed by name (`offer_shaping`, `reticulum.rs:12006`) | The same |
| A peer's explicit `off` offer reaches me | Closed by name | The same |
| A peer dials me and sends no offer (every `off` peer: `offer_shaping` returns early, `reticulum.rs:11931`) | **Nothing happens; the link runs unshaped.** The responder only reacts to an offer. The comment at `reticulum.rs:11727` ("a peer that requires shaping closes it on its side") is not what the code does. | A deadline, then close |
| I send bulk | **A bulk link is dialled, no offer** (`settle_plane`, `reticulum.rs:11737`) | Refuse the dial, so the existing fallback runs |
| A peer dials me a bulk link | **Accepted, unshaped** | Close |
| A call or stream | **Opens**; only the tier refuses media (`media_allowed`) | Refuse by name |
| Scoped lane | **Opens**, never shaped | §3.3 |
| Turning it on with unshaped links running | **They stay**: `set_policy` only examines shaped links (`link_shaping.rs:1644`) | Close them |

---

## 4. Rung 4: the Anonymous Tier

### 4.1 What it protects

**The path from a public post to you, and nothing else.** "The tier carries federation-scope publication.
Other scopes are not routed through it." (CC 5.4.6 item 2.) It "hides who published a federation-scope item
from the nodes that store it, from the directory, and, with shaping, from an observer of the network"; "the
tier hides the path from the pseudonym to the person, which is the whole of what it hides" (item 9).
Room chat is out of scope. Contacts under your own identity are out of scope.

**The goal, which is not a present claim.** Eric, 2026-11-04: "yes we need rooms over onion, that is the goal
for the onion tier, the way the mesh works now the shaped traffic provides us a self-growing mesh to carry the
onion traffic". Rooms over the onion are the tier's stated direction. They are not what the CC text covers and
not what the code does. **Normative: the wizard states only what is true at activation, never the goal as a
present claim.** Every line of this document's user-facing wording describes publication-only scope. If the scope
changes, §4, §5 and §6.3 change with it, and until then no client copy mentions rooms over the onion except to say
they are not covered.

What the goal would have to settle, for the record (the numbers belong to `FSD/ONION_ROOMS_MODEL.md`, not here):

- **CC scope.** Item 2 says "Other scopes are not routed through it". A CC question is filed. The carrier rule is
  closer than item 2: "a relay in the Anonymous Tier that has not opted out" already counts as a carrier that has
  said yes, though the next sentence still limits a scoped body to "a consented contact or, as last resort, a
  serve seat".
- **Fit.** A mean row is 8.5 KB and a packet body is 8,174 B (`edge:src/onion/packet.rs:87`), so an ordinary room
  row does not fit one packet.
- **The carrier mesh.** Relays must shape, so the self-growing mesh grows only as people move to rung 2. At fleet
  defaults only servers shape. That makes uptake of rung 2 and of relay offering the supply for this goal. It is a
  reason to get those choices right; it is not a reason to pre-select them or to sell them on it.

### 4.2 Features: the corrected statement

"**Anonymous publishing has the same features as shaped only, and these differences:**"

| | Rung 3 | Rung 4 |
|---|---|---|
| Calls, streams | Refused | Refused: `onion_anonymous_no_media` while the tier is active (`edge:src/onion/runtime.rs:202`; `av_call.rs:373`, CC 5.4.3). Same outcome, separate mechanism. |
| Rooms, contacts under your identity | Over shaped links | Unchanged (item 2). **Read with Q4:** item 10 describes "an anonymous peer" that never dials a contact. This FSD reads that as the pseudonym, not the person's node. |
| Your public posts | Signed by you, with your standing | **New choice per post.** Through the tier: a fresh pseudonym, no occurrence, no standing, composed as a stranger's by every reader (item 9). Your reputation does not attach, and you can bind it later only by a signed row. |
| Size of a public post | 64 KiB | **8,174 B body, one packet** (`BODY_CAPACITY`, `edge:src/onion/packet.rs:87`). A pseudonym row carries its key record inline (item 9), modelled at about 17,000 B (`docs/ONION_TIER_MODEL_2026-10-22.md` line 82). **So a pseudonym row does not fit one packet** [inf], and `onion_publish` builds one packet (`reticulum.rs:7345`). Blocker: E9. |
| Files, images on a public post | Slow path | Not through the tier [inf from the packet size] |
| Slots for contacts | Eight | Up to four held for layer neighbours while they wait (`DEFAULT_LAYER_RESERVE_LINKS`) |
| Being reached anonymously | n/a | A rendezvous route, hourly, one seat's mailbox (items 6, 10). Not built (CIRISPersist#1149 open). |
| Relaying | n/a | On by default once the tier runs: servers and homes always; a phone on Wi-Fi while charging (item 1). A phone at the cap spends about 29 GB a month. |

**Anonymous mode and the onion: proposed as one rung; Eric decides (Q11).** In the code they are one thing:
"anonymous mode" is the tier being active on a node, under one setting, `OnionPolicy::enabled` (`policy.rs`).
Media is confined only while the tier is `active`, not merely enabled, so a person who opted in while the tier
is unavailable can still make calls. Rule: the wizard records the choice as **pending** until `active`, and does
not say the node is anonymous before then. Under rung 3 the calls are refused anyway.

### 4.3 Performance

Rows and rooms: as rung 3. A public post, three hops with a 2 s mean hold per hop (`mix_mean_delay_ms`):

| Publisher class, relays at `server` | Gaps | Holds | One post [inf] |
|---|---|---|---|
| `server` | 3 × 2.3 s | 6 s | **13 s** (model: 13.8 s, `ONION_TIER_MODEL` §e) |
| `home` | 5.8 + 2 × 2.3 s | 6 s | **16 s** |
| `phone-wifi` | 11.6 + 2 × 2.3 s | 6 s | **22 s** |
| `phone-cellular` | 46.5 + 2 × 2.3 s | 6 s | **57 s** |

Seat relays would shorten the inter-relay gaps. Targeted delivery to a rendezvous is six hops plus a mailbox
fetch: 41 s at `server` and 135 s at `phone-wifi` **[model]**. The packet is 15,296 B, one frame on TCP; on a
400 B interface it is about 39 [inf].

### 4.4 What it does not hide

Item 8, stated in the choice: a relay can count packets sent to one rendezvous in a period; the set you hide
among is only the traffic your relays carry in a window, "with few users per relay the anonymity set is
small"; below ten answering relays per layer the client says the set is small (`small_set`). It does not
hide which links you hold, that you run the tier from a node with any unshaped link (item 8), your groups,
or your identity on anything not published through it. A pseudonym is not no one: "a sender is never
unattributed" (item 9).

### 4.5 Activation gates

The tier is **dormant in v44** (Eric, 2026-11-02). All must hold before the wizard offers it as working:

| Gate | State |
|---|---|
| CC pins the packet (item 3) | Not pinned. `docs/onion_packet_wire.md` is edge's submission. |
| Relay floor | Nine relays with at least three conferred (§1 row 13). `edge:FSD/ONION_ROUTING.md`: one today. |
| Hop key | `HOP_KEY_SOURCE = TransitStandIn` until persist 61.0.x (`onion/hop_key.rs:43`) |
| Fold reader for candidates | Not built; needs `INFRA_RELAY` and the markers |
| Exit door, pseudonym gate, rendezvous row and mailbox | Pending persist; CIRISPersist#1149 open |
| A post fits | E9 |
| A caller | `onion_publish` has no caller in the tree and no PyO3 or server route (`grep`, 2026-11-04) |
| Over-the-wire loopback | Not done |

**What the wizard shows until then:** the rung is present, disabled, labelled "Not available yet", with one
line of what it will do and why it cannot yet ("This needs at least 9 relays on the network; there are N"
from `onion_status`). It records nothing. If a client cannot read the status, it shows the same with no
count. It never shows a working toggle.

---

## 5. Privacy level: what each rung hides, from whom

### 5.1 The list that shrinks

**What stays visible:**

- (a) which links exist, and who is reachable where
- (b) that your groups exist, their rough size, and when they change
- (c) timing and volume on unshaped links
- (d) who published a public post

| Rung | Still visible |
|---|---|
| 1 Standard | a, b, c everywhere, d |
| 2 Shaped | a, b, d; c on every link that is not shaped: calls, files, peers who don't shape, scoped lanes |
| 3 Shaped only | a, b, d |
| 4 + anonymous publishing | a, b; d only for posts you do not send through the tier |

**Nothing on the ladder removes (a) or (b).** CC 1.13.3.1; 5.4.3 item 5: "Shaping hides timing and volume
inside a shaped link, not which links exist".

### 5.2 By who is looking

| Who | Every rung | Rung 2 adds | Rung 3 adds | Rung 4 adds |
|---|---|---|---|---|
| **Someone watching your connection** | Cannot read what you say (AEAD + DEK). Sees your links, when they open, your groups' traffic (1.13.3.3) | On shaped links, not timing or size. Sees a constant stream at a rate that shows only device class | No call or file to see, because none happens. Unshaped links no longer mark you: you are "a node that shapes every link" (item 5) | Sees shaped links as before; onion packets are shaped-frame bodies (item 5) |
| **A global observer of every link** | Opt-in only (1.13.3.4). Graph, timing, group size and churn available | Timing and size hidden on shaped links only. Not unobservability | Not unobservability either: the graph of links remains | "A passive observer of every link does not learn who published" a public post through the tier. Only that, and only among the crowd (item 8) |
| **A contact** | Sees everything you send them, and your route once they accept | Learns the real share, bounded by ρ, and the timing of your real frames smeared over W (`SHAPING_RHO_W`) | The same | The same; they do not learn a pseudonym is you unless you bind it |
| **A relay or forwarder** | Link ciphertext; that a link crossed it (5.4.6) | What a wire observer learns, no more | The same | Each onion hop learns only the next hop (item 3); can count packets to one rendezvous (item 8) |
| **The canonical or any node holding your rows** | "reads every attestation row and every structural fact it holds"; cannot read sealed bodies (1.13.3.3) | Unchanged | Unchanged | Sees the last relay, never the publisher, for tier posts only (item 5). Its view of your rooms and identity is unchanged |

### 5.3 The words

Per CC 1.13.3.3, every representation states the default protection and its residual limit. No comparisons,
no product names, no "more private", no "anonymous" outside rung 4's own description. Each line below is
parameterised; numbers come from the node (§6.6).

- **Standard.** "What you say in your groups is encrypted and outsiders can't read it. Someone watching the
  network can see who your device connects to, that your groups exist and roughly how big they are, and when
  you are active."
- **Shaped.** "On links where both sides shape, a watcher can't see when you send or how much. It still sees
  the link itself, and anything beside it: calls, large files, and people who don't shape. Messages wait about
  {gap}. It uses up to {gb} GB a month each way, whether you send anything or not."
- **Shaped only.** "Everything goes through shaped links, so calls and files can't give you away. It still
  shows who you connect to and that your groups exist. No calls, no streams. Files are very slow: about {t1mb}
  per megabyte. You can only reach people who also shape: {n} of your contacts can't be reached."
- **Anonymous publishing.** "Public posts you choose to send this way go through three relays under a new
  pseudonym, so someone watching every link doesn't learn they are yours. The pseudonym has no reputation.
  Rooms and contacts are not covered. It hides you only among the traffic on those relays, which is small
  today. Posts take about {t} and must be short."

### 5.4 Relay offering: a separate choice that interacts

Relay offering is "offers to carry for others", on by default for servers and homes and for a phone only on
Wi-Fi while charging (`relay_offering`, `edge:src/onion/policy.rs`; CC 5.4.6 item 1).

- **The concession.** CC 5.4.6: "an owner who turns relay offering on hands the node's route to strangers for
  first contact and consent, three at a time to peers a full node refuses … a referred stranger learns such a
  node's route, and roughly where it is, without being a contact." On a home connection that is the home's
  address and rough location. It must be said at the choice.
- **It is tied to shaping.** Free slots are reported only on shaped links (`capability_body`), so a home at rung
  1 is never referred, whatever the default says. **Moving to rung 2 is what starts the referrals**, and it does
  so silently under today's default. The wizard shows relay offering on the same screen as the rung, right after
  it, whenever rung ≥ 2.
- **It spends the same eight slots.** A referred stranger holds a slot your contacts could use. At rung 3,
  where a slot is the only way to reach anyone, that matters most. Proposed default: off at rung 3 for home and
  phone; the person may turn it on. §8 Q10.
- **It must not contradict announce.** The CC refers "announced nodes", and "announces" in 5.4.6 means an owner
  binding at federation scope. The code's test is presence in the peer table (`pick_referrals`,
  `reticulum.rs:14755`), which is the Reticulum announce [inf]. A home with `net.announce_ownership` off and relay
  offering on would be referred while "never listed". Rule: relay offering is not offered on an unannounced node
  until E10 checks the binding.
- **`FSD/CIRIS_MESH.md` §3.2 is stale here:** it says the endpoint "MUST be served only to the offering node's
  send set". CC rc17 and Eric's 2026-11-04 ruling supersede it for referrals.
- **Anonymous relaying is different.** Rung 4 relaying is default-on so that "running a relay identifies no one"
  (1.13.3.3 guidance). The wizard does not conflate them: one choice for "help others reach each other", and its
  rung 4 relaying is stated as part of rung 4.

---

## 6. The wizard contract

### 6.1 Client's four questions

1. **Default rung is per class.** Home and phone: rung 1 preselected. Server: rung 2 preselected. A server
   operator sees the same ladder with Shaped selected and its cost stated: "145 GB a month each way at most".
2. **"Disable anything but shaped traffic" is a new control**, `net.shaped_only`, shown as rung 3. It is not
   announce, which stays its own control. It says "calls and streams" and never "planes".
3. **Calls at rung 2 still run, unhidden,** and the privacy list says so in those words.
4. **Onion and anonymous mode: proposed as one rung, unresolved.** Eric decides (§8 Q11). Either way it is shown as
   "Not available yet" (§4.5).

### 6.2 The choices

The wizard is a sequence of `choice` items in the `self` circle. Position: a new step **Privacy**, immediately
after **Join the federation** (`YOU → JOIN_FEDERATION → PRIVACY → AI → COMPLETE`; without AI,
`YOU → JOIN_FEDERATION → PRIVACY → COMPLETE`). It is a step rather than more on the Join screen because that
screen already carries announce, traces, scoring and location, and this one needs a live preview.

| Order | Choice | Options | Default | Control |
|---|---|---|---|---|
| 1 | Be findable by your federation ID | on / off | Off. Server: as the seat requires. Not offered to minor or undeclared accounts | `net.announce_ownership` (exists) |
| 2 | How your device connects | Standard / Shaped / Shaped only / Anonymous publishing (disabled) | Per class, §6.1 | `net.shaping_opt_in`, `net.shaped_only`, `net.anonymous_mode` |
| 3 | Help others connect | on / off | Per §5.4. Shown only when rung ≥ 2 and announced | `net.relay_offering` |

The radio is one control over those three keys, so a contradictory combination cannot be chosen. Names are
proposed; server owns them.

Each option MUST carry, on the option itself, before it is chosen:

```yaml
kind: choice
circle: self
id: privacy.link_mode          # stable, one tag per option
options:
  - value: shaped
    title_key: ...             # short, localised
    benefit_key: ...
    downside_key: ...          # never empty, the default option included
    params: {gap_s, gb_month_link, gb_month_cap, t_1mb}
    lists:                     # the delta against the current selection
      features:    [{key, change: same|added|lost}]
      performance: [{key, value}]
      privacy:     {hides: [...], does_not_hide: [...]}
    available: true
    unavailable_key: null      # for rung 4: the reason, and the counts
```

**The quoted obligation, CC 5.4.3:** "**The choice is explained before it is made (normative).** A client that
offers the setting states the give and the take in plain words at the moment of choosing: what shaping hides
(the timing and size of what rides the shaped link, from an observer of that link) and what it does not (the
fact of the link, and anything on an unshaped link beside it); the latency it adds (the Poisson timer's mean
below: about 1.6 s on a server, 4 s at home, 8 s on a phone on Wi-Fi); and the cover traffic it costs (the byte
budget below, spent whether or not anything real is sent). A default is never silent about its cost."

### 6.3 The three lists

The preview recomputes on every selection, from the table. `{…}` are served parameters. Numbers shown here are
`home`.

| | 1 Standard | 2 Shaped | 3 Shaped only | 4 + Anonymous publishing |
|---|---|---|---|---|
| **In plain words** | Everything works. Your messages are private; your patterns are not. | Everything works, a bit slower. Your patterns are hidden with others who shape. | Your patterns are hidden everywhere. Most of what makes it feel live is gone. | As shaped only, and you can post publicly without it tracing to you. |
| **Benefit** | Fastest, cheapest | When and how much you send is hidden, on shaped links | No call or file can give you away; you look like a node that shapes everything | A public post doesn't lead back to you |
| **Downside** | Anyone watching can see when you're active | Slower messages, data used all the time, calls and files not hidden | No calls or streams, very slow files, contacts who don't shape are out of reach | Posts have no reputation, must be short, and hide you only in a small crowd |
| **Features: messages, rooms, reactions** | All | All | To people who shape | To people who shape |
| **Features: calls, streams** | Yes | Yes, not hidden | **No** | **No** |
| **Features: files, images, voice notes** | Yes | Yes, not hidden | **Very slow** | **Very slow** |
| **Features: people who don't shape** | All | All, not hidden | **Can't reach directly** | **Can't reach directly** |
| **Features: at once** | No limit in this choice | Eight shaped, rest unshaped or refused | **Eight** | **Eight, four when relaying is waiting** |
| **Features: public posts** | Yes | Yes | Yes | Also pseudonymous: short, no reputation |
| **Performance: message** | Tens of ms | {gap} (5.8 s) to shapers; instant otherwise | {gap} | {gap}; public post through the tier 16 s |
| **Performance: 1 MB file** | Link speed | Link speed | {t_1mb} (12 min) | {t_1mb} |
| **Performance: first contact** | §6.4 | §6.4 | §6.4 | §6.4 |
| **Performance: catch-up** | Fastest (53 s, 4 nodes, measured at server) | Several times slower, p99 round 7 min [inf] | Slowest; large batches on the slow path | Same |
| **Performance: data** | What you use | Up to 7.3 GB a month per link, 58 GB at most, each way | Same | Same, more if relaying |
| **Performance: battery** | Normal | More | More | More |
| **Privacy: hidden from outsiders** | What you say | + when and how much, on shaped links | + everywhere, no unshaped links | + who published, for tier posts |
| **Privacy: still visible** | a, b, c, d | a, b, d; c beside shaped links | a, b, d | a, b |

The base rung MUST state its own cost: "Someone watching can see when you are active". Its `downside_key` is not
empty.

### 6.4 First contact in the performance list

| Stage | Rung 1 | Rung 2, 3 |
|---|---|---|
| Found at all | Needs them to announce. An unannounced person is found only by a code they gave you. | Same |
| Lookup | A subject Pull costs 5 of 60 lookups a minute, so 12 a minute at most; a throttled answer looks like "not found" (#936, #937) | Same, plus two gaps per round trip: 12 s `home`, 23 s `phone-wifi`, 93 s `phone-cellular` [inf] |
| Request reaches them | Seconds, over the canonical's forwarding [inf] | One gap if they shape; rung 2 instant if not; **rung 3 refused if not** |
| They accept | A person, then one link time | A person, then one gap |
| Direct link | Only after acceptance | Same; shaped if both shape |

No end-to-end first-contact time has been measured at any rung. The list says "slower" with the gap, not a total,
until it has.

### 6.5 Announce crosses the ladder

Announce answers *who can find me*; the rung answers *what a watcher learns*. They are independent: every rung is
available either way, except that relay offering waits on announce (§5.4). `net.announce_ownership` is opt-in and
default false (`config_reconcile.rs:207`). Off, a bare federation ID does not find the node. It is the setting
that matters most for reach, and the rung does not change it.

### 6.6 Who supplies what

- **The node serves the rung table,** beside `GET /v1/setup/consent-disclosure` and in the same envelope and locale
  rules, so copy cannot drift. Proposed: `GET /v1/setup/privacy-choices`.
- **The node reports the link class.** The client does not know it. A phone host reports its facts through
  `shaping_set_device_state`; the node derives the class (`DeviceState::budget_class`) and the served table is
  already evaluated for it, phone rows carrying both Wi-Fi and cellular figures.
- **Writes:** a route usable before and after claim, proposed `POST /v1/setup/privacy-choices`.
- **Edge to server:** a typed status with class, rate, gap, shaped links, free slots, and `OnionStatus` including
  `confines_media`. Edge has `ReticulumTransport::onion()`, `shaping_policy()`, `set_shaping_policy()`,
  `set_device_state()` in Rust and `onion_status()` in UniFFI, none through PyO3 or `Edge`. E8 names the surface.
- **Queue:** the wizard runs before a session exists, so these are not rows on a live circle. Same item shape,
  served at `/v1/setup/*` before claim, carried into the `self` queue after (CIRISServer#851, not built).

### 6.7 When a choice applies

- **Shaping and shaped-only apply at once, before the claim.** They are local transport settings, nothing needs
  signing, and waiting would leak the first links. The wizard says what already happened: the node may have
  connected before this screen, and links opened earlier are not undone.
- **The record follows the claim.** Before the claim the choice is held in setup state. After it, it becomes an
  owner-signed `config:*` row read at compose. Consent is authored after the claim because
  `author_consent_embedded` refuses on an unclaimed node; this differs in timing and that is deliberate.
- **Per node, never per person.** A phone and a desktop can differ. Add-device inherits nothing silently: the new
  device gets its own choice, with its own class and costs, with the other device's rung shown only as information.

### 6.8 Per device

| | Home | Phone on Wi-Fi | Phone on cellular | Server |
|---|---|---|---|---|
| Default rung | 1 | 1 | 1 | 2 |
| Class | `home` | `phone-wifi` | `phone-cellular` | `server` |
| Shows | §6.3 | Both Wi-Fi and cellular figures | Same, cellular first | §6.3, server figures |
| Rung 3 | Offered | Offered | Offered, "not recommended": 46 s a message, 7.3 GB at most | Offered |
| Relay default | On when rung ≥ 2 and announced, off at rung 3 | Only on Wi-Fi while charging (P-R1) | Off | On |

**A phone's opt-in follows it.** `DeviceState::with_network` keeps `shaping_opt_in` across a move: a person who
chose Shaped on Wi-Fi is shaping on cellular, at the cellular cost, up to 14.6 GB a month both ways. So a phone's
option MUST state both figures at the choice. There is no "Wi-Fi only" setting. §8 Q8.

### 6.9 States

| State | Behaviour |
|---|---|
| Node-client path (`hasAgent = false`) | Same step, same route; the copy is the node's |
| Remote client | The node's class and the node's figures, labelled as the node's, not this device's |
| Minor account | Announce not offered (CC 5.4.6, 3.4.13 Q5). Rungs 1–3 offered. Relay offering not offered: it would hand a minor's route to strangers. Rung 4 not offered pending §8 Q5 |
| Undeclared age | As minor |
| Node cannot serve the table | No fallback copy. "Your privacy settings couldn't be loaded; your node stays at its default." The default holds, the wizard may finish, and an unanswered item waits in the `self` queue, so a default's cost is still stated |
| Rung 4 not available | §4.5 |
| Rung 3 with contacts, later change | Counts the unreachable first (§3.1) |

### 6.10 Changing it later

Same items, same words, in CSD-032's surface; every choice is reversible.

| Change | Effect on running links | Live? |
|---|---|---|
| Rung 1 → 2 | New links shape. **Running unshaped links stay unshaped until they close** (`set_policy`); E2 closes them, so the promise holds at once | Live, `set_shaping_policy` |
| Rung 2 → 1 | Shaped links stop and close, redial unshaped: a brief interruption | Live |
| Rung 2 → 3 | Unshaped links close; calls end, with a warning; transfers move to the slow path | Live (E1) |
| Rung 3 → 2 | New links may be unshaped | Live |
| Rung → 4 | Layer links open; records as pending until `active` | Live: `onion().set_policy`, `onion_refresh` |
| Class change (Wi-Fi ↔ cellular) | A link above the new rate closes and redials; a lower one keeps its agreement until it closes | Live, `set_device_state` |
| Relay offering | Reports zero at once, peers stop ranking it. Forwarding itself (`transport.node`) is boot-structural | Offering live; forwarding on restart |
| Announce | Boot-structural | Next boot |

Previously offered routes cannot be recalled: turning relay offering off stops referrals, and strangers who hold the
route keep it. The wizard says so.

---

## 7. What must be built

**Edge**

| # | Item | Rung | v44? |
|---|---|---|---|
| E1 | `shaped_only`: deadline on inbound no-offer links, refuse bulk dials and inbound bulk, refuse media and streams by token, close unshaped links on turning on (§3.4) | 3 | Later |
| E2 | Close running unshaped row links on an upgrade | 2 | v44 |
| E3 | The slow path yields to rows; a file transfer does not hold a chat | 3; also rung 2 NAT case | Later |
| E4 | Scoped bodies on the shaped identity link at rung 3 (after Q3) | 3 | Later |
| E5 | Bulk by kind exempts small attachments ≤ 64 KiB, so "small images" ride as CC 5.4.3 says (after Q2) | 2, 3 | v44 if ruled |
| E6 | `#935` fallback order and `#939` displacement | 2, 3 | Tracked |
| E7 | `ROW_LEAVE_MAX` scaled to the class, or a class row limit | 2, 3 on phones | v44 |
| E8 | A typed status surface for hosts: class, gap, slots, per-peer shapes or not, `OnionStatus` | all | v44 |
| E9 | Publication fits: multi-packet publication or a larger body; pin with the CC | 4 | Later |
| E10 | Referrals test the federation-scope owner binding | 2 | v44 |
| E11 | Correct `docs/LINK_SHAPING_COST.md` gaps and the `reticulum.rs:11727` comment | n/a | v44 |
| E12 | Onion gates, §4.5 | 4 | Later |
| E13 | Rooms over the onion: after the CC scope answer and `FSD/ONION_ROOMS_MODEL.md`: scoped bodies through the tier, row fit, the room's delivery path, then the wording of §4, §5 and §6.3 | 4 | Later; the tier's goal |

**Server**

| # | Item | Rung | v44? |
|---|---|---|---|
| S1 | Compose reads a `config:*` privacy setting; a server passes the `server` class. Today it is `off` | 2 | v44 |
| S2 | `/v1/setup/privacy-choices` read and write, pre- and post-claim, table evaluated for class and locale | all | v44 |
| S3 | Live re-apply through edge; settings per §6.10 | all | v44 |
| S4 | Pending items carried into the queue (#851) | all | With #851 |
| S5 | Media and stream routes answer the refusal tokens in plain words | 3, 4 | Later |
| S6 | Rung 4 pending state and status | 4 | Later |

**Client**

| # | Item | Rung | v44? |
|---|---|---|---|
| C1 | PRIVACY step, radio, three lists, states of §6.9, tags and strings, not before 0.5.239 | all | With S2 |
| C2 | Device facts to the node | phones | With S2 |
| C3 | Later-change surface in CSD-032 with the warnings of §6.10 | all | With S2 |
| C4 | Per-contact "doesn't shape" marker; refusals in contact view | 3 | Later |
| C5 | Add-device choice in CSD-093 | all | With S2 |

**CSDs.** A new first-run card owns the whole order and every choice; the client assigns its number from
`FSD/CSD/numbers.tsv`. CSD-082 and CSD-083 reduce to their passes, with CSD-084's screens referenced. CSD-045,
CSD-032 and CSD-093 point at it. CIRISClient#272 closes against the card.

**What ships in v44:** rungs 1 and 2 selectable; rung 3 and rung 4 listed, disabled, with reasons. Unless Eric pulls
it in, rung 3 is later because it is the one rung with new edge behaviour on every plane and CC questions open.

---

## 8. Open questions

For the CC:

1. **Timer figures.** CC 5.4.3's 1.6 / 4 / 8 / 26–32 s are the row delay at a 1,400 B frame; at the real 16 KB frame
   the gap is 2.3 / 5.8 / 11.6 / 46.5 s. *Proposed: correct the CC; the wizard shows the served value, because a
   stated cost must not understate.*
2. **The slow path.** May a chunk ride a shaped link when no bulk link exists? Is "small images" by size, against
   edge's rule by kind? *Proposed: yes, chunk by chunk; by size up to the row limit.*
3. **Scoped lanes.** Item 4 says ordinary rows are shaped; code shapes only the identity plane. At rung 3, may a
   scoped body ride the identity link when a direct path exists? *Proposed: yes at rung 3.*
4. **Item 10.** Does "an anonymous peer" mean the pseudonym or the whole node? *Proposed: the pseudonym; read the
   other way, rung 4 cuts every direct contact.*
5. **Minors and rung 4.** May a minor publish through the tier? *Proposed: no until ruled.*
6. **Rooms over the onion.** Item 2 limits the tier to federation-scope publication; Eric's goal is rooms. Filed on
   CIRISConstitution. Until answered, the wording here stays publication-only (§4.1).

For Eric:

7. **Shaped only at first run.** It works best once most contacts shape. *Proposed: listed, disabled, in v44.*
8. **Phones.** Should Shaped have "on Wi-Fi only"? Today the opt-in follows the phone onto cellular.
9. **Rung 4 without rung 3.** The CC permits anonymous publishing with other links unshaped. This FSD requires rung
   3 first, which costs a publisher every non-shaping contact. Keep it? Rooms over the onion would raise this again.
10. **Relay at rung 3.** Off by default for home and phone?
11. **Onion and anonymous mode, one rung or two?** With Client's question 4. Code has one flag. Two rungs would mean a
    per-post onion that leaves calls working, against the CC's row-plane rule while the tier is active. *Proposed:
    one.*
12. **Homes.** With shaping off for homes, rung 2 protects little beyond the canonical link. The ruling stands; the
    wizard says "protects you with others who shape". Enough?

---

## 9. Validation record

Checked by reading the code and CC text at the citations, 2026-11-04. Figures recomputed from the class rates, frame
16,272 B, ρ 0.5, W 600/3,600 s. No test, build, mesh run or measurement was made. Measured figures are the 53 s
bootstrap, the round percentiles and the 2,325 ms gap; everything else marked [inf] or [model] is not. Not verified:
the blob pull timeout at slow-path rates; whether `ctx.peers` is restricted further than a Reticulum announce; the
exact size of a pseudonym row; end-to-end first contact at any rung; battery at any class.

## 10. Change log

- 2026-11-04: first draft, with Server's, Client's and the CC reader's inputs; Eric's rooms-over-onion goal recorded as a goal, not a claim.
