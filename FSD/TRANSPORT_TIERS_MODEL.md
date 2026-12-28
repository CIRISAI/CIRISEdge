# FSD — Transport tiers: the shaped tier as edge 47.0.1 runs it, a quantitative model

**Revision for edge 47.0.1, 2026-12-01.** This revision replaces the model of 2026-11-04 (git
`3e0de457`, "the previous revision" below), which described an older frame design. **The 16 KiB
file bound is ruled:** CC 5.4.3 at CIRISConstitution `v1.0-rc23-pre10` (commit `dccf0569`),
`constants.tsv` C078 `shaped_file_max_bytes`. This document is the vendored source CC cites for
`shaped_file_max_bytes` and `large_row_bytes`.

**Revision for edge 47.5.4, 2026-12-20:** a seat's eight shaped links now include its seat links,
split between the other seats and everyone else (§5a, table T4); the "seat links outside the eight"
wording below is replaced where it stood.

**Status:** model, not a measurement. Every table below is the output of
`tools/models/transport_tiers.py` (`python3 -I tools/models/transport_tiers.py`; standard library,
closed-form, no random draws, no network, no cargo), pasted verbatim. The script copies each
constant from the code with the source constant named beside it, and checks itself against the
code's own unit tests (`reach_and_queue_bounds_match_the_design_for_each_class` in
`src/mesh/shape/shaper.rs`) and the doc comment of `monthly_cover_bytes_each_way` in
`src/mesh/shape/mod.rs`; it refuses to print if any of them disagree.

**Sources, in order of authority:** CC 5.4.3 (rc23-pre10); `src/mesh/shape/mod.rs` (every constant
of the shaper's design lives there); `src/mesh/shape/shaper.rs` (the schedule, the budget, the
lanes); `src/mesh/shape/cell.rs` (the cell codec); `src/mesh/shape/book.rs` (the link bound);
`src/store_port/plane.rs` (the frame limit and the kernel's plane rule); `src/mesh/wire/shaper.rs`
(`carriage_of`, which frame rides which lane or is refused); `docs/SHAPING_WIRE_FORMS.md`.

**Derived vs given.** A figure is *given* when it is a constant in the code or in CC; *derived*
when the script computes it from given figures. Each table says which columns are which. **[inf]**
marks an inference not checked by running code.

The one sentence: **a shaped link sends one 1,400-byte cell (1,426 sealed) at Poisson times at its
class rate, whatever is queued; at most half of a window's cells may be real; a 16 KiB file crosses
it only inside its row, as 15 cells, which takes 3 s on average on a `server` link and 60 s on
`phone-cellular`; anything larger rides an unshaped link or does not cross.**

---

## 0. What changed from the previous revision

| Previous revision (2026-11-04) | Edge 47.0.1 | Source |
|---|---|---|
| shaped frame 16,272 B (the link MDU), payload 16,248 B | **cell** of 1,400 B before the seal, 1,426 B sealed; 1,392 B of message per cell | `SHAPED_CELL_BYTES`, `SEAL_OVERHEAD`, `cell_capacity` |
| "a 64 KiB Deliver is 5 frames" | a message is split across cells; the largest row (65,600 B) is **48 cells** | `Agreement::cells_for` |
| `SHAPED_ROW_MAX_BYTES` 64 KiB in `link_shaping.rs` as the shaped row maximum | two bounds, kept apart: **`shaped_file_max_bytes` = 16 KiB** by the file's whole size, and **`large_row_bytes` = 64 KiB** by the row's encoded length; the shaped link's largest frame is **65,600 B** | `MAX_SHAPED_FILE_BYTES`; kernel plane rule; `SHAPED_FRAME_LIMIT` |
| `src/transport/link_shaping.rs` (`feat/onion-v44`) | `src/mesh/shape/` (`mod.rs`, `shaper.rs`, `cell.rs`, `book.rs`); `link_shaping.rs` no longer exists | tree at 47.0.1 |
| the floorless divided cap (cap ÷ N per link) as ruling 1, bounded arm as ruling 5 | every shaped link runs at its class's **full** rate; a node holds at most 8 shaped links (the bounded arm, now the only arm); from 47.5.4 a seat's seat links are inside the eight (§5a) | `book.rs` `DEFAULT_MAX_LINKS`; CC C076 |
| the `seat` class "proposed, 2 frames/s" | `seat` ships at 33,000 B/s, 23.6 cells/s, gated on seat proof; from 47.5.4 inside the eight, in a seat share (§5a) | `RATE_SEAT`; `book.rs` |
| one message per frame vs coalescing (an open design choice) | coalescing is how it works: a cell packs segments of as many queued messages as fit, contact lane first | `Shaper::pack` |
| cover counted in frames | cover counted in cells; on-the-wire cost adds 216 B per cell | `WIRE_OVERHEAD_PER_CELL` |

Sections A to H of the previous revision (slow shaped under the divided cap, the seat class at
1 to 10 frames/s, rotation vs Poisson, canonical homing k of M, peer of last resort, CPU, the
bounded-arm recomputation) are **retired**: each was computed on the 16,272-byte frame and, for A,
D and E, on the divided cap, and none of their tables holds for the cell. §6 says what of each still
stands. They remain readable in git at `3e0de457:FSD/TRANSPORT_TIERS_MODEL.md`.

---

## 1. Constants and where each comes from

| Symbol | Value | Source (code constant, or CC) | Given / derived |
|---|---|---|---|
| cell, before the seal, header included | 1,400 B | `src/mesh/shape/mod.rs` `SHAPED_CELL_BYTES`; CC C073 `shaped_frame_bytes` | given |
| smallest cell a link may agree | 96 B | `mod.rs` `MIN_CELL_BYTES` | given |
| seal | 26 B | `mod.rs` `SEAL_OVERHEAD` | given |
| cell header (kind, version, `used`) | 4 B | `mod.rs` `CELL_HEADER_LEN` | given |
| segment header | 4 B; 8 B on the first piece of a split message (adds `total` u32) | `cell.rs` `segment_overhead` | given |
| message bytes per cell | 1,392 B (1,388 B in the first cell of a split message) | `shaper.rs` `Agreement::body_capacity`, `cells_for` | derived |
| wire framing per cell | 216 B = 26 seal + 107 packet header + 83 proof | `mod.rs` `WIRE_OVERHEAD_PER_CELL` | given |
| longest message the shaper takes | 65,600 B = 64 KiB + 64 B frame header | `mod.rs` `MAX_SHAPED_MESSAGE` | given |
| shaped frame (row) limit | 65,600 B | `src/store_port/plane.rs` `SHAPED_FRAME_LIMIT` | given |
| largest file over a shaped link | 16,384 B by whole size | `mod.rs` `MAX_SHAPED_FILE_BYTES`; CC C078 `shaped_file_max_bytes` | given (ruled) |
| large row | 65,536 B by encoded length | CC 5.4.3 `large_row_bytes`; the kernel's `planes::plane` via `plane.rs` `row_plane` | given |
| class rates | seat 33,000; server 7,000; home 2,800; phone-wifi 1,400; phone-cellular 350 B/s | `mod.rs` `RATE_SEAT`, `RATE_SERVER`, `RATE_HOME`, `RATE_PHONE_WIFI`, `RATE_PHONE_CELLULAR` | given |
| ρ, the real share | 0.5 | `mod.rs` `DEFAULT_RHO_MILLI` = 500 | given |
| window W | 600 s; 3,600 s for phone-cellular | `mod.rs` `DEFAULT_WINDOW_S`, `CELLULAR_WINDOW_S` | given |
| λ, cells per second | rate ÷ 1,400 | `shaper.rs` `Agreement::lambda` | derived |
| real-cell budget per window | ⌈ρ·λ·W⌉, at least 1 | `shaper.rs` `Agreement::reach_cells` | derived |
| contact run | at most 3 contact cells in a row while sync waits | `mod.rs` `CONTACT_RUN_MAX` | given |
| shaped links per node | 8 in all; a seat keeps min(other seats, 4) of them for seat links | `book.rs` `DEFAULT_MAX_LINKS`; CC C076 | given |
| month | 30 days = 2,592,000 s | `mod.rs` `MONTH_SECONDS` | given |
| a 16 KiB file inside its row | 15 cells | CC 5.4.3 (informative text under "Why 16 KiB") | given by CC; the frame range it implies is derived |

```text
-- T0 the cell and the bounds (from the code)
                                quantity                                 value                                                  source
----------------------------------------  ------------------------------------  ------------------------------------------------------
                    cell before the seal                               1,400 B                                mod.rs SHAPED_CELL_BYTES
               cell on the wire (sealed)                               1,426 B                                         + SEAL_OVERHEAD
                  segment space per cell                               1,396 B          cell.rs cell_capacity (cell - CELL_HEADER_LEN)
         message bytes, one-cell message                               1,392 B                                 shaper.rs body_capacity
       message bytes, first / later cell                       1,388 / 1,392 B                                    segment header 8 / 4
        wire bytes per cell, all framing                               1,616 B                            + WIRE_OVERHEAD_PER_CELL 216
                shaped frame (row) limit                   65,600 B = 48 cells        plane.rs SHAPED_FRAME_LIMIT = MAX_SHAPED_MESSAGE
                   shaped_file_max_bytes                 16,384 B (whole size)                  mod.rs MAX_SHAPED_FILE_BYTES; CC 5.4.3
                         large_row_bytes                65,536 B (encoded row)                             CC 5.4.3; kernel plane rule
                a 16 KiB file in its row  15 cells = frame of 19,485..20,876 B                          CC 5.4.3; range from cells_for
16,384 B alone (no row, no frame header)                              12 cells                                  lower bound, cells_for
          rho / window / cellular window                  0.5 / 600 s / 3600 s  DEFAULT_RHO_MILLI, DEFAULT_WINDOW_S, CELLULAR_WINDOW_S
                   shaped links per node           8 in all, seat links inside                               book.rs DEFAULT_MAX_LINKS
                a seat's seat-link share       other seats in force, at most 4                      book.rs seat_share, SEAT_SHARE_MAX
 contact cells in a row while sync waits                        at most 3 in 4                                  mod.rs CONTACT_RUN_MAX
```

**Reading.** A full cell holds 1,396 B of segments; the segment header takes 4 of them (8 in the
first cell of a message that is split), so a cell carries 1,392 B of message, or 1,388 B in a split
message's first cell. The 15 cells CC gives for a 16 KiB file in its row hold a frame of 19,485 to
20,876 B, that is the 16,384 B file plus 3,101 to 4,492 B of row envelope and frame header **[inf]**:
the row's encoded overhead is CC's figure, not measured here. The file's bytes alone would be 12
cells, the lower bound.

---

## 2. The shaper

**The cell.** A shaped link carries nothing but cells, in both directions: exactly `cell_bytes`
before the seal (1,400 B, or the link's part size less the seal where smaller; the two ends take
the smaller, never below 96), header included, sealed whole on the channel lane, 1,426 B sealed.
Byte 0 is the type, inside the AEAD: `0x00` cover, `0x01` data. A data cell holds segments (lane,
flags, length, and on a split message's first piece the total), then random pad to the cell size;
a cover cell is header and pad. Real and cover cells are the same length and look the same to
anyone who cannot open the seal (`docs/SHAPING_WIRE_FORMS.md`).

**The schedule.** Cells leave at times that are the previous time plus a fresh exponential gap of
mean 1/λ, λ = the agreed bytes per second ÷ the cell size. The gaps come from a seeded ChaCha20
generator held by the shaper; padding draws from its own stream, so what is queued never moves the
next time (`shaper.rs`, module doc and `exp_gap_us`; the test
`the_emission_schedule_does_not_depend_on_what_is_queued`). The schedule is a Poisson process at λ
on every link, idle or busy; `inter_cell_gaps_fit_the_exponential_by_a_ks_test_for_each_class`
checks the gaps against Exp(λ) per class.

**The real-cell budget.** At each time the cell is real if the window's real-cell budget has room
and a message waits, otherwise cover. The budget is ⌈ρ·λ·W⌉ cells per window per direction
(`Agreement::reach_cells`). A message needing more cells than the budget is refused for good
(`mesh_shape_beyond_reach`); one over 65,600 B is refused (`mesh_shape_too_large`); a full lane
refuses the new message by name and keeps what it holds (`mesh_shape_lane_full`, retryable). A lane
holds max(budget × 1,392 B, 64 KiB) (`lane_queue_bytes`).

**The two lanes.** Contact (small messages that answer or unblock someone, and chat) and sync
(everything else). A cell is packed contact first, but after `CONTACT_RUN_MAX` = 3 cells in a row
that carried contact and no sync, the next cell goes sync first while sync has anything waiting, so
contact takes at most three cells in four (`Shaper::pack`). Sync leaves the last
`Agreement::contact_reserve` cells of the window's budget to contact: 256, and at most one in five
(T5). One cell packs segments of as many queued messages as fit. A `Row` that still waits in the
lane is not queued again when the peer asks for it again (`mesh_shape_row_still_queued`). `carriage_of` (`src/mesh/wire/shaper.rs`) puts `Have` on sync; `Want`,
`Miss`, `Request`, `Response`, the sealed frames and `Object` on contact; a `Row` on the lane its
family names; and never carries `Hello`, `Call` or `Blob` frames on a shaped link.

```text
-- T1 the schedule and the real-cell budget per class (lambda = rate / 1,400 cells/s; reach = ceil(rho lambda W))
         class     B/s  lambda cells/s  mean gap ms  code mean_gap_ms   W s  cells/W  real cells/W  real msg B/s max  real KiB/W
--------------  ------  --------------  -----------  ----------------  ----  -------  ------------  ----------------  ----------
          seat  33,000         23.5714         42.4                42   600   14,143         7,072            16,407       9,614
        server   7,000          5.0000        200.0               200   600    3,000         1,500             3,480       2,039
          home   2,800          2.0000        500.0               500   600    1,200           600             1,392         816
    phone-wifi   1,400          1.0000       1000.0              1000   600      600           300               696         408
phone-cellular     350          0.2500       4000.0              4000  3600      900           450               174         612
real msg B/s max = reach x 1,392 / W: the sustained real throughput one link allows each way; a window whose real budget is spent sends cover until it rolls
```

**Reading (derived from the class rates, the 1,400 B cell, ρ and W).** λ runs from 0.25 cells/s
(phone-cellular, a 4 s mean gap) to 23.6 cells/s (seat, 42 ms). The real budget is half the cells
of a window: 1,500 per 600 s on `server`, 450 per hour on `phone-cellular`. The integer
`mean_gap_ms` the code reports agrees with 1,000/λ except for `seat`, where the code floors 42.4 to
42. The seat budget is 7,072 (the ceiling of 7,071.4; the code's test notes the design text rounds
it down). Sustained real throughput per link, each way, is at most 3,480 B/s on `server` and 174 B/s
on `phone-cellular`; every class's budget exceeds the 48 cells of the largest row, so no class
refuses a 65,600 B frame as beyond reach.

---

## 3. The two size bounds and the frame limit

CC 5.4.3 rc23-pre10 (C078 and the `large_row_bytes` row) and edge 47.0.1 state three different
quantities. They are kept apart on purpose.

1. **`shaped_file_max_bytes` = 16 KiB (16,384 B), by the file's WHOLE size (its `size` member).**
   A file larger never crosses a shaped link, whole or in chunks. A file of at most 16 KiB crosses a
   shaped link only inside its row, and only where one end of the link is shaped-only; a file uses
   the unshaped link wherever one exists. No form splits a file across rows for the shaped tier,
   and none reassembles one. A shaped-only node refuses a larger file by name
   (`mesh_shape_file_too_large`: a file row at the shaper, a pull at the shaped-only node where the
   size is first known); every other node fetches it over an unshaped link and never sees the
   refusal. Code: `MAX_SHAPED_FILE_BYTES` (`src/mesh/shape/mod.rs`), checked first in `carriage_of`
   before the kernel's rule (which still says 64 KiB for files until it ships the change, per the
   constant's own doc comment).
2. **`large_row_bytes` = 64 KiB (65,536 B), by the row's ENCODED length.** Between an offering pair
   (both ends offer shaping, neither asks for it) a larger row rides the unshaped (bulk) link. With
   no bulk link up, a non-file row over 64 KiB toward such a peer is refused
   `mesh_plane_refused_no_bulk_link`. The plane of a file's bytes is decided by bound 1 on the
   file's whole size, never by this one. Code: the kernel's `planes::plane`, reached through
   `row_plane` in `src/store_port/plane.rs`.
3. **The shaped link's largest frame (row): 65,600 B = 64 KiB + 64 B of frame header.** Code:
   `SHAPED_FRAME_LIMIT` (`src/store_port/plane.rs`), the `frame_limit` of
   `LinkShaping::ShapedOnly`, and `MAX_SHAPED_MESSAGE` (`src/mesh/shape/mod.rs`) in the shaper; a
   segment's `total` is at most 65,600 (`docs/SHAPING_WIRE_FORMS.md`). On a shaped-only link a row
   over this limit is refused `mesh_plane_refused_frame_limit`. At the 1,400 B cell it is 48 cells.

The row of a large file carries no bytes and rides a shaped link as any row does (CC 5.4.3, "Two
planes"). Blob frames never cross a shaped link at any size (`Carriage::Never`).

---

## 4. Time on the link

A row of k cells, enqueued on an otherwise idle link with its window's budget unspent, leaves in k
successive Poisson ticks. Because the schedule is memoryless, the wait for the first tick is a full
Exp(λ) gap whenever the row arrives, so the time to the last cell is the sum of k exponential gaps,
Erlang(k, λ): mean k/λ, and 95th percentile χ²(2k, 0.95)/2 gaps (the Gamma(k, 1) quantile; the
script computes it by bisection on the Erlang CDF). That is 21.886 gaps for k = 15 and 59.935 gaps
for k = 48. Inputs: λ per class (§2), k = 15 from CC, k = 48 from `cells_for(65,600)`.

```text
-- T2 time on an unloaded link: k cells = sum of k exponential gaps (Erlang k); p95 = chi-square(2k, 0.95)/2 gaps = 21.886 gaps at k = 15, 59.935 at k = 48, 2.996 at k = 1
         class  1-cell mean  1-cell p95  15-cell row mean  15-cell row p95  48-cell frame mean  48-cell frame p95  48 <= reach
--------------  -----------  ----------  ----------------  ---------------  ------------------  -----------------  -----------
          seat        0.04s       0.13s             0.64s            0.93s               2.04s              2.54s          yes
        server        0.20s       0.60s             3.00s            4.38s               9.60s              12.0s          yes
          home        0.50s       1.50s             7.50s            10.9s               24.0s              30.0s          yes
    phone-wifi        1.00s       3.00s             15.0s            21.9s               48.0s              59.9s          yes
phone-cellular        4.00s       12.0s             60.0s            87.5s                3.2m               4.0m          yes
15-cell row = a 16 KiB file carried inside its row (CC 5.4.3); 48-cell frame = the largest row, 65,600 B. Unloaded: the row is the only real traffic, the window's budget is unspent; the first cell waits a full Exp gap (the schedule is memoryless), so the count is k gaps either way
```

**Reading (derived).** A 16 KiB file in its row takes on average 0.64 s on `seat`, 3.0 s on
`server`, 7.5 s on `home`, 15 s on `phone-wifi` and 60 s on `phone-cellular`; at the 95th
percentile 0.93 s, 4.4 s, 10.9 s, 21.9 s and 87.5 s. These agree with CC 5.4.3's "Why 16 KiB"
paragraph to its rounding (CC prints 0.6 s and 87.6 s; 15 × 42.4 ms is 0.64 s and 21.886 × 4 s is
87.54 s). The largest row, 48 cells, takes 9.6 s on `server` (12 s p95) and 3.2 min on
`phone-cellular` (4.0 min p95), which is why a file over 16 KiB does not ride the shaped tier even
though the frame limit would admit a 64 KiB one: a 64 KiB file would take four times the 16 KiB
figures. **What lengthens these:** other real traffic on the same link (it shares the ticks;
contact takes at most three cells in four while sync waits), and a spent window, which sends cover
until it rolls. A long sync spends its share at the full cell rate in half a window and then waits
out the other half. Until 47.7.0 it spent contact's share too:

```text
-- T5 a long sync and a message behind it: the sync spends its allowance at the full cell rate, then waits for the window
         class  budget cells/W  spent after  then silent for  kept for contact  = messages/W  a message's wait  sync rows/W  sync rows/h
--------------  --------------  -----------  ---------------  ----------------  ------------  ----------------  -----------  -----------
          seat           7,072         5.0m             5.0m               256            64             0.17s        1,704       10,224
        server           1,500         5.0m             5.0m               256            64             0.80s          311        1,866
          home             600         5.0m             5.0m               120            30             2.00s          120          720
    phone-wifi             300         5.0m             5.0m                60            15             4.00s           60          360
phone-cellular             450        30.0m            30.0m                90            22             16.0s           90           90
a message and a sync row are 4,900 B = 4 cells. Without the reserve a message that comes once the budget is spent waits out the silent time; with it, its own cells
```

**Measured (2026-12-23, three seats on one machine, 17,100 signed rows on one of them, 47.7.0
before the reserve).** Each link sent 7,072 real cells in five minutes, then only cover, as T1 says.
While it was silent the receiver asked three times more for the 272 rows it was waiting for, and the
sender queued each copy: 816 rows a link, more than half of the next window. The first window moved
1,451 rows, the second 950. A row now waits once.

---

## 5. Cover cost

A shaped link sends at its class rate in each direction whatever is queued, so its byte cost is
fixed by the class: rate × 2,592,000 s of cell bytes per month each way, or × 1,616/1,400 on the
wire (`monthly_cell_bytes_each_way`, `monthly_cover_bytes_each_way`). On an idle link all of it is
cover. With the real budget fully spent, ⌈ρ·λ·W⌉ of each window's λ·W cells are real and the rest
are still cover, so cover never falls below half. Inputs: class rates, the 1,400 B cell, 216 B of
wire framing per cell, ρ, W, the 30-day month, `DEFAULT_MAX_LINKS` = 8.

```text
-- T3 cover per month each way (30-day month; a shaped link sends at its class rate whatever is queued)
         class  cells M/mo  idle link: cover GB (cell bytes)  idle link: cover GB (wire)  cover share, real budget spent  min cover GB (wire)  x8 links GB (wire)
--------------  ----------  --------------------------------  --------------------------  ------------------------------  -------------------  ------------------
          seat       61.10                             85.54                       98.73                             50%                49.36                   -
        server       12.96                             18.14                       20.94                             50%                10.47               167.5
          home        5.18                              7.26                        8.38                             50%                 4.19                67.0
    phone-wifi        2.59                              3.63                        4.19                             50%                 2.09                33.5
phone-cellular        0.65                              0.91                        1.05                             50%                 0.52                 8.4
idle link: every cell is cover. Real budget spent: the window carries reach real cells and the rest is still cover, so the link's bytes never change, only the share that is cover. Wire = cell + 216 B (26 seal + 107 packet header + 83 proof, mod.rs WIRE_OVERHEAD_PER_CELL). Seat links are counted per link here; T4 puts them inside a seat's bound
```

**Reading (derived).** One idle `server` link costs 18.1 GB of cell bytes a month each way, 20.9 GB
on the wire; a node at the eight-link bound on `server` sends 167.5 GB a month each way on the wire
and receives the same. `phone-cellular` at eight links is 8.4 GB a month each way on the wire
(8,377,344,000 B, the figure in the code's doc comment). A `seat` link is 98.7 GB a month each way
on the wire; from 47.5.4 a seat holds at most four of them inside its eight (§5a). The previous revision's per-link figures (server 18.1, home 7.3,
phone-wifi 3.6, phone-cellular 0.9 GB) were cell bytes and are unchanged; its ×8 totals (145 / 58 /
29 / 7.3 GB) did not count wire framing.

---

## 5a. A seat's eight, split (edge 47.5.4)

Eric's ruling of 2026-12-20: a node caps at 8 shaped links, and "the 8 includes canonicals, so it
needs to split between canonical shaping and non-canonical shaping". The split ruled: a seat's
share is the other seats in force, at most `SEAT_SHARE_MAX` = 4; every other peer gets the rest
(never fewer than 4); neither share borrows the other's free slots. A node that is not a seat keeps
all 8 for its links. Past either share the peer is answered off: the link stays up unshaped and its
rows, chat and relay are still served; sending the referral to a peer with free slots is
CIRISEdge#1108. Inputs: T3's per-link wire figures, `server` as the highest class a non-seat peer
can agree with a seat.

```text
-- T4 a seat's 8 shaped links, split (edge 47.5.4): seat share = min(seats - 1, 4), non-seat share = 8 - seat share
seats in force  seat links  non-seat links  every seat pair shaped  shaped seat graph (first come)  worst GB/mo each way, 47.5.3  worst GB/mo each way, split
--------------  ----------  --------------  ----------------------  ------------------------------  ----------------------------  ---------------------------
             1           0               8                     yes                        complete                           168                          168
             2           1               7                     yes                        complete                           266                          245
             3           2               6                     yes                        complete                           365                          323
             4           3               5                     yes                        complete                           464                          401
             5           4               4                     yes                        complete                           562                          479
             6           4               4              no: 4 of 5               can strand a seat                           661                          479
             8           4               4              no: 4 of 7               can strand a seat                           859                          479
            10           4               4              no: 4 of 9               can strand a seat                         1,056                          479
            12           4               4             no: 4 of 11               can strand a seat                         1,254                          479
            20           4               4             no: 4 of 19               can strand a seat                         2,043                          479
worst GB = seat links x 98.7 (seat, wire) + non-seat links x 20.9 (server, the highest class a non-seat peer can agree with a seat); 47.5.3 had seat links outside the bound, so a seat's shaped links were unbounded (seats - 1 + 8). A seat pair past the share stays linked UNSHAPED, not cut. Slots go first come, so from 6 seats the shaped seat graph can split: 5 seats that met first fill each other's 4 slots, and a later seat finds every one full and gets no shaped seat link at all (its rows still flow unshaped). A rule for WHICH seats pair (each seat's ring neighbours) would keep it connected; not needed at three seats. A non-seat peer past its share is answered off: its link stays up unshaped and every row, chat and relay on it is still served; the referral to a peer with free slots is CIRISEdge#1108
```

**Reading (derived).** At three seats a seat holds 2 seat links and 6 others, at most 323 GB a month
each way on the wire, against 365 GB with seat links outside the bound; from five seats the worst
case stops at 479 GB however many seats are added, where before it grew by 98.7 GB per seat. The
cost of the cap: from six seats not every seat pair is shaped (a pair past the share stays linked
unshaped), and because slots go first come, the five seats that meet first can fill each other's
four and leave a later seat with no shaped seat link at all. A pairing rule (each seat's ring
neighbours by a hash of the roster) would keep the shaped seat graph connected; it is not needed at
three seats and is not built.

**Where the seat list comes from (47.5.4).** Before 47.5.4 the node passed every link to the book
with no seat facts, so two seats never agreed the `seat` class in the field (they ran at `server`
inside the eight). From 47.5.4 the shaper's seat list is the host's list (`WireConfig::serve_seats`,
`Node::set_serve_seats`: every serve node of the trust root the node holds) joined with the store's
seats in force, less the node itself, read again every 60 s.

---

## 6. What of the retired sections still stands

- **A (slow shaped under the divided cap) and its floorless arm.** Retired. There is no divided
  cap: each link runs at its class's full rate, so a link's rate is a class constant and says
  nothing about how many links its node holds. The replication-round questions A asked (fixed
  15 s / 30 s timers against a shaped gap) now read against §4: a request/reply pair of one-cell
  messages on `server` is two gaps, 0.4 s on average.
- **B (the seat class at 1 to 10 frames/s).** Retired; `seat` ships at 33,000 B/s (§2, §5).
  B's quota arithmetic is not recomputed here.
- **C (rotation vs Poisson).** The conclusion stands and is what ships: an independent Poisson
  process per link (`shaper.rs`); fixed slots were not adopted. C's frame-based tables are retired.
- **D (canonical homing, k of M) and E (peer of last resort).** Not modelled in this revision: edge
  47.0.1 has no homing selector in `src/`, and D's hash arithmetic was independent of the frame but
  its combination with A (D.5, H.2, H.3) was not. Retired pending a homing design.
- **F (CPU).** Retired with its per-frame figures; at 1,400 B per cell the work per cell is one
  timer wake and one seal or open, and nothing here re-measures it.
- **H (the bounded arm).** Its premise is now the design (§0); its tables were on the old frame and
  are retired.
- **Prior art** (Tarzan, the anonymity trilemma, Changing of the Guards, Herd, Loopix; citations in
  the previous revision §9). Still the reasoning behind a bounded link count at a constant class
  rate and per-link Poisson timing; the active-dropper item (no defensive dropping in the shaper)
  stays open.

---

## 7. Divergences noted while reading the code

These are recorded, not resolved; each is a reading of the 47.0.1 tree.

1. `src/onion/carriage.rs` `MAX_SHAPED_FILE` is still 64 KiB ("the largest file ... a shaped link
   (and so the tier) carries"), and the onion carriage check refuses only above it. The ruled bound
   is 16 KiB (`MAX_SHAPED_FILE_BYTES`).
2. `carriage_of` (`src/mesh/wire/shaper.rs`) lets a file row of at most 16 KiB ride the shaped link
   toward an OFFERING peer with no bulk link up (the 47.0.0-pair behaviour, per its comment). CC
   5.4.3 says a file in its row crosses a shaped link only where one end is shaped-only, and uses
   the unshaped link wherever one exists; where none exists between an offering pair CC is read
   here as refusing, and the code carries it **[inf]**.
3. The kernel's own file bound (persist, `planes::SHAPED_FILE_MAX_BYTES`, re-exported as
   `plane.rs` `SHAPED_FILE_MAX`) is 64 KiB until persist ships the change, per the doc comment on
   `MAX_SHAPED_FILE_BYTES`; edge's check runs first and wins.

---

## 8. Assumptions register

| Where | Assumption | Effect if wrong |
|---|---|---|
| §1, §4 | a 16 KiB file in its row is 15 cells (CC's figure; frame 19,485 to 20,876 B) | at 12 cells (bytes alone) the times fall by a fifth; at 16, rise by a fifteenth |
| §4 | the link is otherwise idle and the window's budget is unspent | other traffic shares ticks; a spent window adds up to half a window of wait to sync (T5), and to contact only once contact has spent its own reserve |
| §4 | each tick carries the next cell of the row (the row is the only real message) | with contact traffic waiting, a sync-lane row gets at least one cell in four |
| §2, §5 | the link agreed the class defaults at the 1,400 B cell | a smaller agreed cell (part size) raises λ at the same rate and adds cells per row |
| §5 | 216 B of wire framing per cell (`WIRE_OVERHEAD_PER_CELL`) | the wire columns scale with it; the cell-byte column does not |

---

## 9. Running it

```text
python3 -I tools/models/transport_tiers.py
```

No random draws; the output is byte-identical across runs. Its first line is:

```text
CIRISEdge shaped tier, edge 47.5.4 (model revision 2026-12-20); closed-form, no random draws
```

To re-pin a constant, change the block at the top of the script (each constant names its source),
run it, and paste the five tables into §1, §2, §4, §5 and §5a. The script asserts the code's own test
values first; a re-pin that disagrees with the code stops it.
