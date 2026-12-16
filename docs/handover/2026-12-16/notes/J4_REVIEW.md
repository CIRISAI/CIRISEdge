# J4 review: the disclosure carrier at 9d6b028f (diff d53b4fa5..9d6b028f)

Read with git only (`git show 9d6b028f:<path>`, `git diff d53b4fa5 9d6b028f`); no working files in
~/CIRISEdge-471 touched, no builds. Persist read at the pinned checkout
(`~/.cargo/git/checkouts/cirispersist-*/c2da494`, v62.0.4 per the lock at 9d6b028f).

**No path found by which a disclosure set or an opening reaches a peer `may_receive` would not answer
Yes for.** 11 findings: 2 high, 3 medium, 6 low. None of them is a confidentiality leak; the
top two are about whether things keep working (liveness), and one also gives an asker a way to tell
cases apart.

---

## 1. HIGH: a store error on `get_for_peer` wedges the whole peer session forever, and an asker can tell that from a Miss

- src/store_port/persist.rs:1185-1196 maps every `DisclosureError` from
  `statement_for_peer_by_statement` to `PortError::Unavailable`.
- src/mesh/driver.rs:687-700 runs `get_for_peer` inside `ctx.retry`.
- src/mesh/driver.rs:489-520 (`retry`) loops on `Unavailable` with no limit (5 s backoff cap,
  `MAX_STORE_BACKOFF_MS`). It returns only on success, `Corrupt` or shutdown.
- The run loop awaits `handle` inside the select arm (driver.rs:886-925), so while one Get retries,
  the session does nothing else: no frames in, no outbox flushed, no Haves.

Persist's error set is not only transient store failures:
- `DisclosureError::Audience(AudienceError::Gather(rows::Error::{PastLimit, LaneLimit, ScanLimit,
  Undecodable, NotARowStatement}))`, `Seats(..)` and `Bundles(..)` are deterministic for a given row
  (persist src/ask/audience.rs:540-548 returns them as `Err`, not as Waiting or Undecided).
- `DisclosureError::AtRest` ("opening a disclosure at rest failed") is deterministic once the stored
  disclosure cannot be opened.
- Edge itself treated the same audience errors as non-transient before this change:
  `audience_error` (persist.rs:619-623) maps everything except directory reads to `Corrupt`. The old
  serve path asked `may_receive` and stopped the session with `Stop::Corrupt`; the new path retries
  forever.

Sequence:
1. Node S holds row X. X's placement read deterministically fails, for example with a causal past
   over persist's limit.
2. Peer P sends `Want{X}`. A Have is not needed: any id may be wanted.
3. S's session for P runs `Action::Get{X}` → `Unavailable` → retries every 5 s for the life of the
   link. It counts `mesh_get_unavailable` and `store_unavailable` on each try.
4. Replication between S and P stops in both directions until the link drops. The next link asks
   again and wedges again.
5. Every honest peer that learns of X and wants it from S hits the same wedge.

Q2 side effect: for that class of row, "held" (no answer at all, and the session goes silent) differs
from "unknown, not for you, waiting" (a `Miss`).

**It would not be a bug if** every `DisclosureError` that `statement_for_peer_by_statement` can
return were a transient store failure. The persist error enum and edge's own `audience_error` say
otherwise. The fix shape is to classify like `audience_error`: a directory read failure is
Unavailable, anything else is a Miss (`None`) plus a named count, or `Corrupt`.

## 2. HIGH: the late reader's per-row bound stops holding when more rows are wanted than the book remembers; every sweep re-wants every row to every session, and Fetch never runs

- src/mesh/late_reader.rs:156-169: `LateBook::put` is an LRU of `rows` = 4096 (default, line 72).
- `act` (line 253) calls `attempt`, which `put`s on every listing, including TooSoon and Capped. So
  each pass touches every listed row.
- If the store lists W > 4096 rows, row X's entry has been evicted by the time the sweep comes back
  to X. `attempt` then sees a fresh entry: `tries == 0` → `Attempt::Rewant`.

Consequences:
- The "3 per id per 24 h" bound becomes "1 per sweep". A sweep is (statements held / 2048) passes,
  and a pass runs on every store change (5 s gap) or on the 60 s tick.
- With tries always reset to 0, `Attempt::Fetch` is never reached. A set over 16 KiB is then never
  fetched for any row in such a backlog.
- Each Rewant goes to every session (node.rs `NodeLateHost::rewant`, broadcast). Want traffic is
  W × sessions per sweep.

Sequence:
1. An author writes 5,000 public (`Audience::Everyone`) blinded rows and never presents their sets,
   or the sets are over 16 KiB with no bulk link in reach.
2. Every node that replicates them lists all 5,000 in `disclosures_wanted_since`. Persist's `wanted`
   is Yes: a digest is missing, the row is placed for the node, no tombstone, no withdrawal.
3. On a node holding about 10k statements, a sweep is 5 passes (about 25 s under steady changes).
   Every 25 s each of the 5,000 rows is re-wanted from every connected peer, forever.

A legitimate late joiner holding a large history bare hits the same wall. That is the case the late
reader exists for.

**It would not be a bug if** the store could never list more than 4096 wanted rows. Nothing bounds
that. The book needs to remember spent rows beyond its LRU, or the pass needs to stop acting once
the book is full.

## 3. MEDIUM: a reader on a shaped-only path gets nothing where it used to get the bare row (a regression)

This is the presented-size case.
- persist `statement_for_peer_by_statement` presents the set whenever it is ≤ 16,384 bytes
  (`PRESENTED_SET_MAX`).
- src/mesh/bulk.rs `lane_of` adds `PRESENTED_SET_ALLOWANCE` only to choose the bulk lane while a
  bulk link is up.
- With no bulk link, a row of bare length L with 64 KiB − 16 KiB < L ≤ 64 KiB is laned Identity. It
  is then served to a reader as L + set > 64 KiB. src/mesh/peer.rs:2817-2824 passes a Row over
  `MAX_SHAPED_MESSAGE` to the shaper, which refuses it by name and tells the peer it is not available
  (a Miss).
- A non-reader holder on the same path is sent the bare row. Before 9d6b028f the reader got the bare
  row too; now a reader gets a Miss on every retry.
- The reader does not hold the row at all, so its late reader never lists it.

The author lists this under known limitations in J4_REPORT; it is not in the lead's known list, so
it is reported here.

**It would not be a bug if** no row of that size class ever carried a set, or shaped-only readers
never wanted such rows. The edge could also serve the bare statement when the presented one would
not fit the link: `get` is the bare read, and the late reader recovers the set later.

## 4. MEDIUM: the late reader never rescans from None on a binding or seat event, and it polls the store at idle

- src/mesh/late_reader.rs:227-249: the cursor resets only on the pass after one that reached the end
  (`at_end`).
- The wakes are `sh.changed` and `sh.admitted` (node.rs hookup, `vec![sh.changed.subscribe(),
  sh.admitted.subscribe()]`), plus the 60 s tick (line 344).
- None of them resets the cursor. When a binding or roster row lands, the pass continues from where
  the cursor stands. Rows that just became readable sit anywhere in statement-id order, so those
  before the cursor wait for the sweep to finish.

Sequence:
1. A node holds S statements, and the cursor is at the midpoint.
2. A roster row lands that makes room R's held-bare rows readable; their ids fall before the cursor.
3. The rows are reached after S/2 / 2048 further passes. On the canonical (about 10^6 statements) and
   with no further changes, that is about 245 ticks, roughly 4 h.

Polling: when nothing has changed and nothing is wanted, the 60 s tick (parked only while "quiet")
still pages 8 × 256 statements every minute, forever. It wraps to None at the end, and each
statement costs persist `edition2_statement` + `load_row`, and `may_receive` for blinded rows. Under
steady churn (the canonical), a pass runs every 5 s: about 400 statement reads/s spent re-checking
rows. This cuts against the zero-idle-reads programme.
- The events exist: the store change that admits a binding or roster row is the moment to reset to
  None.
- Retries that are due are a time-ordered queue, not a reason to sweep.

**It would not be a bug if** placement could change only for rows after the cursor, or stores stayed
small. Neither is true: persist scans in statement-id order (its doc says so), and the canonical is
large. Fix: reset the cursor to None when a binding, roster or seat row is admitted, and drive the
due retries from the book instead of a store sweep.

## 5. MEDIUM: fetch slow-loris: an asked peer can hold a pending fetch slot forever with zero-byte pieces

- src/mesh/wire/disclosure.rs:196-222 (`on_piece`): a piece with `offset == buf.len()` and an empty
  `bytes` passes the order check and moves `deadline_ms` forward by `FETCH_TIMEOUT_MS`.
- There is no limit on total time and no progress requirement.

Sequence:
1. Node N's late reader begins `DiscFetch` on peer M's unshaped link (`disc_ask`, blob.rs:1789-1830).
2. M sends `DiscPiece{tag, offset: 0, total: 4 MiB, bytes: []}` every 59 s.
3. The pending entry never expires; one tag or link_down is the only way out.

Impact:
- With 4 links, or 4 such peers, M fills `MAX_PENDING` = 16 node-wide. `begin` then returns None for
  every honest peer, and `disc_ask` returns 0.
- The late reader falls back to Rewant, which cannot carry a set over 16 KiB. The over-16-KiB path is
  starved.
- Memory is bounded at 16 × 4 MiB (`MAX_DISC_SET_LEN`), fine on a server but notable on a phone.

**It would not be a bug if** every peer that can be asked were trusted. They are any attributed
unshaped-link peer. Requiring progress (non-empty pieces), an overall deadline per fetch, or a pieces
budget would close it.

## 6. LOW-MEDIUM: re-wants tell every connected peer which rows this node reads

- src/mesh/replicate.rs:2159-2187 (`on_want_again`) sends `Want{ids}` on every session.
  `NodeLateHost::rewant` broadcasts to all subscribers (node.rs ~2988-2995).
- Ordinary Wants go only to a peer that advertised the id. A re-want goes to peers that never did,
  including bare holders that are not readers.

Sequence:
1. Node N gains a binding into room R.
2. Its late reader re-wants R's statement ids from every session.
3. A seat or relay that holds R's rows bare (not a reader) sees N ask for exactly R's rows right after
   the binding, and learns that N now reads R.

No opening moves, and the answer is a Miss. What leaks is audience membership, as metadata.

**It would not be a bug if** a row's readership were not sensitive, or if re-wants went only to peers
whose Have named the id. RowBook or `known` could supply that. The fetch path (`disc_ask`, up to 3
peers) has the same property, with a narrower fan-out.

## 7. LOW: one refusal from our own store marks a presenter refused for that row permanently, including transient causes

- blob.rs `BlobIn::DiscKept` (≈1612-1622): any non-Kept answer calls `note_refused`.
- persist `keep_set` (src/ask/disclosures.rs:205-210) answers `NotInAudience` whenever
  `may_receive(row, presenter) != Yes`. That includes our store not yet holding the presenter
  node's binding to its owner key (`peer_holds_one_of`), which is our gap, not the presenter's.
- `was_refused` then skips that peer for the row in every later `disc_ask` (blob.rs:1805-1809), until
  the 4096-entry FIFO evicts it.

Sequence:
1. N fetches R from M.
2. M's binding row has not reached N yet, so `put_disclosures` returns `NotInAudience` → refused.
3. M's binding arrives. N never asks M again.
4. If M is the only holder of a set over 16 KiB, R stays bare.

**It would not be a bug if** `NotInAudience` were final. Only `Erased`, `Withdrawn` and
`NotOpened`/`NoTier` are.

## 8. LOW (latent): the default `get_for_peer` is an ungated `get`, and it is now the only serve gate

- src/store_port.rs:1029-1036: the default is `self.get(id)`.
- With `Purpose::Serve` / `ServeItem` removed from replicate.rs, a `StorePort` that does not override
  `get_for_peer` serves every held statement to any peer that wants its id. Bare only, so no
  openings, but audience-scoped rows leak.
- In production today only `PersistStore` exists, and it overrides. The test stores `Flaky`
  (driver.rs:1659) and `Gate` (peer/tests.rs:1102) inherit the open default.

**It would not be a bug if** no second production store, wrapper or decorator ever appears. A
fail-closed default (`Unavailable`, like the other three new verbs) costs nothing.

## 9. LOW: MemStore is more permissive than persist where tests could hide a production difference

src/store_port/mem.rs:
- `get_for_peer` (1073-1096) never checks `State`, so a Waiting row is served. Persist answers
  `None`.
  - The new driver test `a_want_for_a_statement_may_receive_cannot_decide_is_answered_with_it`
    asserts that a `wait_until` row is served. That encodes the opposite of production for a waiting
    row.
- `get_for_peer` never presents a set, so no MemStore test exercises presented bytes on the Want path.
- `fetch_disclosures` (≈988-1006) ignores `withdrawn`. Persist answers empty, so `None`.
- `put_disclosures` (≈1008-1040) ignores `State`. Persist's `may_receive(presenter)` is not Yes for a
  waiting row. It also keeps any set when no commitment was registered, whereas persist always opens
  the set against the payload digests.

None of this is a production leak (MemStore is `cfg(any(test, feature = "mesh-harness"))`). The risk
is a green MemStore test standing in for behaviour persist refuses.

**It would not be a bug if** every receive-side and serve-side property were also witnessed live.
Today the waiting-row serve and the withdrawn-row fetch are not.

## 10. LOW: a broadcast `Lagged` drops re-wants while the try is charged

- driver.rs:915 ignores `RecvError::Lagged`. `REWANT_BACKLOG` = 64 lists (node.rs).
- A pass sends one list per row and can list up to 2048 rows. Every list counts as "reached"
  (`tx.send` returns the receiver count), so no refund.
- A session that is busy, for example stuck in finding 1's retry or in a slow apply, misses lists,
  and those rows spend one of their 3 tries without asking that peer.

**It would not be a bug if** passes never listed more than 64 rows faster than a session drains.
Counting `Lagged(n)` by name would at least make it visible.

## 11. LOW: test assertions that prove less than their names (Q5)

The known one, the persist `Waiting | Held` precondition (diff around src/store_port/persist/live_disclosure.rs, `matches!(put,
PutOutcome::Waiting { .. } | PutOutcome::Held { .. })`), is not repeated here. Others:
- `a_late_reader_gets_the_set_from_the_peer_that_holds_it` (live_disclosure.rs) waits for "B holds the
  set" and asserts `mesh_disclosure_rewant >= 1`.
  - It does not assert that the set came through the re-want Row (versus a bulk fetch) or with A as
    presenter.
  - It does not assert that B held the row bare first.
  - Any path that delivers the set passes it.
- `a_late_reader_wants_a_row_again_once_its_disclosure_is_readable` (node/tests.rs) asserts only that
  A served through `get_for_peer`. It never checks that B received or applied anything.
- replicate.rs `..._does_not_hold_is_counted_and_a_given_one_is_sent_unasked` replaces the old
  No/Waiting outcome test.
  - That follows the design: the gate moved to the store.
  - The No and Waiting cases are now covered only by the persist live test whose waiting fixture is
    the known one being tightened. Until that lands, no test anywhere shows a held, waiting row being
    refused on the Want path.
  - The comment's `PerLinkCountsSumToTheNode` property reference was dropped.

---

## Checked and found sound

**Q1: every way out of the node:**
- Only two production sites build `Frame::Row`:
  - `accord_first_frames` (src/mesh/accord.rs:293): persist's `accord_set`, which is public bundle and
    holder records read bare.
  - `serve_row` (src/mesh/replicate.rs:3042-3071), fed solely by `Action::Get` → `get_for_peer`
    (driver.rs:687).
- Plain `get` (persist.rs `edition2_statement`) returns bare bytes, so no other path can carry an
  opening.
- persist `statement_for_peer_by_statement` (src/ask/disclosures.rs:587-612) returns `None` unless
  `may_receive == Yes`, and presents only when `fetch` gives `Disclosed`.
- `DiscFetch` is served through `fetch_disclosures(frame's peer, row)` (blob.rs:1751-1757, 2883-2907)
  and answered on the same `(link, tag)`.
  - `LinkHandle`s are monotonic, never reused (rns.rs:547-557).
  - A link is attributed once (node.rs ~3772, `attributed` set only when None).
  - Blob frames on unattributed links are dropped (blob.rs:1147-1151), and so are those on shaped
    links (blob.rs:1707).
  - `link_down` clears `disc_out`, `disc_waiting`, `disc_tickets` and the serving entries, so a late
    `DiscServed` finds no link (`hub.out(link)` None) and goes nowhere.
- There is no cache of presented bytes keyed without the peer:
  - the outbox is per session;
  - RowBook and `known_class` hold ids and families only;
  - the accord plan is shared but bare and public.
- `late_once` is per session, so a late Row is taken only from the session that was asked.
- On a fold, the losing link's served state is dropped with the link; nothing moves to the other
  link.

**Q2:** every non-serve DiscFetch outcome gets one `DiscMiss`: unknown, not for you, waiting, empty,
erased, sealed, shed, store error, encode failure. `wait` is counted locally only. On the Want path,
`None` and too-large both give a Miss in the batch. The exception is finding 1.

**Q3, the receiver:**
- Sets come in only on fetches this node began, keyed `(link, tag)`; unknown tags are ignored, and
  unsolicited Rows outside the accord window are dropped.
- Pieces must be in order with an unchanging, non-zero total ≤ 4 MiB; decode allows ≤ 4096 entries;
  `have == total` is required.
- `put_disclosures` presenter = the link's peer recorded at `begin`. Persist `keep_set` refuses
  `NoRow`, `NotInAudience` (presenter `may_receive`), `Withdrawn`, `NotOpened` (the set must open
  against the payload's digests) and `NoTier`.
- The Row path applies with `ctx.peer` (driver.rs:768-776) through
  `apply_replicated_statement_from`.
- Accord intake on an unattributed link applies with the placeholder presenter `link:unattributed`
  (node.rs:4326). Persist can then keep a set only for an `Everyone` row, still opened against the
  digests. That is not a leak and not a forged provenance a reader relies on, but strictly it is
  "not the sending peer".
- Bounds: pending 16 node-wide and 4 per link, serving 16 and 4, `late_once` 64, refused 4096. Link
  loss mid-set drops the partial buffer and counts a timeout. Finding 5 is the gap.

**Q4, the late reader:**
- Attempts are refunded only when nobody was reached.
- Fetch asks at most 3 distinct unshaped peers, skipping refused and pending ones.
- A rewant session is dropped once the channel closes.
- The gaps are findings 2, 4, 6 and 10.

**Q5:** beyond the known `Waiting | Held`, see finding 11. The other added `>= 1` counters in driver,
node and live tests are reached-at-least-once witnesses with exact checks next to them. They are not
weakened from an earlier `==`.
